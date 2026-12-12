use std::sync::Arc;
use std::time::Duration;

use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;

use crate::apiserver::api_server::{ApiServer, ApiServerOpts};
use crate::config::server_config::{IxtrServerConfig, ResolverMode};
use crate::dns::dnssec::trust_anchor::root_trust_anchors;
use crate::dns::dnssec::{DnssecValidator, StandardDnssecValidator};
use crate::dns::resolver::{IterativeResolver, Resolver, RootHintStore};
use crate::server::context::AppContext;
use crate::server::dns_metrics::{
    self, DNS_CACHE_ENTRIES, DNS_CACHE_EVICTIONS, DNS_RECORD_COUNT, DNS_ZONE_COUNT,
};
use crate::server::dns_server::{IxtrServer, IxtrServerOpts};
use crate::server::store::{DnsStore, DnsStoreMemory};
use crate::server::zone_registry::ZoneRegistry;
use crate::utils::fd_limit;
use crate::utils::logger::{AsyncLogger, ComponentLogger, JsonLogger, LogLevel, LogRecord, Logger};
use crate::utils::metrics::MetricsRegistry;
use crate::utils::time::{Clock, RealClock};

pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    // Collect warnings during env parsing; emit them through the logger once it's ready.
    let mut config_warnings: Vec<String> = Vec::new();
    let config = IxtrServerConfig::from_env(|msg| config_warnings.push(msg.to_string()));

    // Bootstrap logging happens before the tokio runtime exists, so it goes straight
    // to a synchronous JsonLogger; there is no request volume yet to make blocking
    // I/O here a concern.
    let bootstrap_logger =
        JsonLogger::new(std::io::stderr(), Arc::new(RealClock), config.log_level);
    for w in config_warnings {
        bootstrap_logger.log(LogRecord::new(LogLevel::Warn, w));
    }

    // Fail fast: iterative mode without a hints source is a misconfiguration.
    if config.resolver.mode == ResolverMode::Iterative && config.resolver.root_hints_path.is_none()
    {
        bootstrap_logger.log(LogRecord::new(
            LogLevel::Error,
            "IXTR_RESOLVER_MODE=iterative requires IXTR_RESOLVER_ROOT_HINTS_PATH to be set",
        ));
        std::process::exit(1);
    }

    // A UDP query in flight may hold an upstream socket, a TCP connection
    // may hold one more besides its own, and the upstream socket pool keeps
    // idle sockets on every thread that sends queries: the UDP threads and
    // the runtime workers serving TCP. The margin covers listeners, log
    // output and the API server.
    let query_threads = config.udp.worker_threads * 2;
    let open_files_needed = config.udp.concurrent_max
        + config.tcp.max_connections * 2
        + config.upstream_socket_pool().max_idle_total(query_threads)
        + 64;
    match fd_limit::raise_open_files_limit() {
        Ok(Some(limit)) if limit < open_files_needed as u64 => {
            bootstrap_logger.log(LogRecord::new(
                LogLevel::Warn,
                format!(
                    "open file limit is {limit}, below the {open_files_needed} the configuration may need; raise the hard limit (e.g. ulimit -Hn or LimitNOFILE=) to avoid failed queries under load"
                ),
            ));
        }
        Ok(_) => {}
        Err(e) => {
            bootstrap_logger.log(LogRecord::new(
                LogLevel::Warn,
                format!("could not raise the open file limit: {e}"),
            ));
        }
    }
    // Growing the descriptor table here, before any thread starts, keeps
    // the first burst of upstream sockets from stalling on table growth.
    if let Err(e) = fd_limit::reserve_descriptor_table(open_files_needed as u64) {
        bootstrap_logger.log(LogRecord::new(
            LogLevel::Warn,
            format!("could not reserve the descriptor table: {e}"),
        ));
    }

    // Build the tokio runtime early so we can load root hints asynchronously before
    // constructing the server.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(config.udp.worker_threads)
        .enable_all()
        .build()
        .expect("failed to build DNS runtime");

    // AsyncLogger spawns its draining task via tokio::spawn, which requires an
    // active runtime context; rt.enter() makes rt the target of that spawn without
    // blocking on it. Request-path logging from here on never blocks on stderr I/O.
    //
    // Log lines enqueued in the final instants before process exit can be lost when
    // the runtime drops, since nothing here waits for the drain task to finish; this
    // is the standard tradeoff for a non-blocking logger and is accepted rather than
    // engineered around.
    let base_logger: Arc<dyn Logger> = {
        let _guard = rt.enter();
        Arc::new(AsyncLogger::new(bootstrap_logger))
    };
    let dns_logger: Arc<dyn Logger> =
        Arc::new(ComponentLogger::new(Arc::clone(&base_logger), "dns"));
    let http_logger: Arc<dyn Logger> =
        Arc::new(ComponentLogger::new(Arc::clone(&base_logger), "http"));

    let ctx = Arc::new(AppContext::new(Arc::clone(&dns_logger)));
    let mem_store = Arc::new(DnsStoreMemory::new());
    // Shared across the DNS-serving engine and the HTTP API server so zone writes
    // made through either surface are immediately visible to the other. Tagged as
    // the "http" component since every write to it is driven by the management API.
    let zone_registry = Arc::new(ZoneRegistry::new(Arc::clone(&http_logger)));

    // MetricsRegistry::spawn spawns its publish timer via tokio::spawn, which
    // requires an active runtime; block_on briefly enters rt's context to do so
    // without making the whole function async.
    let metrics_registry = rt.block_on(async { MetricsRegistry::spawn() });
    let metrics_handle = metrics_registry.handle();
    let registry_for_zone_count = Arc::clone(&zone_registry);
    metrics_handle.register_observable_gauge(&DNS_ZONE_COUNT, &[], move || {
        registry_for_zone_count.zone_count() as f64
    });
    let registry_for_record_count = Arc::clone(&zone_registry);
    metrics_handle.register_observable_gauge(&DNS_RECORD_COUNT, &[], move || {
        registry_for_record_count.record_count() as f64
    });
    let store_for_cache_entries = Arc::clone(&mem_store);
    metrics_handle.register_observable_gauge(&DNS_CACHE_ENTRIES, &[], move || {
        store_for_cache_entries.len() as f64
    });
    let store_for_evictions = Arc::clone(&mem_store);
    metrics_handle.register_observable_counter(&DNS_CACHE_EVICTIONS, &[], move || {
        store_for_evictions.evictions()
    });
    // Seeds every counter/histogram series at zero so /metrics lists
    // the full set of known metrics from process startup, not only
    // once each one's first observation arrives.
    dns_metrics::register_all(&metrics_handle);
    crate::apiserver::http_metrics::register_all(&metrics_handle);
    // Publishes immediately so the above registration is visible to the
    // very first request to /metrics, rather than depending on the
    // periodic publish timer's next tick.
    metrics_handle.publish_now();

    // Load root hints and build the iterative resolver if needed. The hint
    // store is kept apart so it can be primed once the shutdown signal exists.
    // Shared by the iterative resolver and root priming, so both draw from
    // one socket pool.
    let upstream_transport = config.upstream_transport();
    let (iterative_resolver, root_hints): (Option<Arc<Resolver>>, Option<Arc<RootHintStore>>) =
        if config.resolver.mode == ResolverMode::Iterative {
            let path = config.resolver.root_hints_path.as_deref().unwrap(); // validated above
            let logger_ref = Arc::clone(&dns_logger);
            let store = rt.block_on(async {
                let store = Arc::new(RootHintStore::new());
                if let Err(e) = store.load(path).await {
                    logger_ref.log(
                        LogRecord::new(
                            LogLevel::Error,
                            "failed to load root hints; iterative resolution will fail until hints are refreshed",
                        )
                        .field("source", path)
                        .field("error", e.to_string()),
                    );
                }
                store
            });
            let resolver = Arc::new(Resolver::Iterative(Box::new(
                IterativeResolver::default()
                    .with_roots(Arc::clone(&store))
                    .with_transport(upstream_transport.clone())
                    .with_failure_backoff(config.resolver.failure_backoff()),
            )));
            (Some(resolver), Some(store))
        } else {
            (None, None)
        };

    // IxtrServerOpts::new builds a forwarding resolver if configured, or None otherwise.
    // For iterative mode it returns None (see ResolverConfig::build), so we inject the
    // pre-built resolver via with_resolver.
    let base_opts = IxtrServerOpts::new(&config, Arc::clone(&zone_registry))
        .with_context(Arc::clone(&ctx))
        .with_store(Arc::clone(&mem_store))
        .with_metrics(metrics_handle.clone());

    // IXTR_DNSSEC_VALIDATE is the operational kill switch: fall back to
    // NoopDnssecValidator without rebuilding the binary if a trust-anchor rollover
    // or a validation bug starts producing incorrect SERVFAILs.
    let server = if config.dnssec_validate {
        let validator = Arc::new(StandardDnssecValidator::new(root_trust_anchors()));
        finish_server(base_opts.with_validator(validator), iterative_resolver)
    } else {
        finish_server(base_opts, iterative_resolver)
    };

    let api = config.api.enabled.then(|| {
        ApiServer::new_with_opts(
            ApiServerOpts::new(&config, Arc::clone(&zone_registry))
                .with_logger(Arc::clone(&http_logger))
                .with_store(Arc::clone(&mem_store))
                .with_metrics(metrics_handle),
        )
    });

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // Publishes a final snapshot and stops the collector once shutdown fires.
    let mut rx_metrics = shutdown_rx.clone();
    let metrics = rt.spawn(async move {
        rx_metrics.changed().await.ok();
        metrics_registry.shutdown();
    });

    // Spawn background cleanup inside the DNS runtime.
    let cleanup_store = Arc::clone(&mem_store);
    let rx_cleanup = shutdown_rx.clone();
    rt.spawn(async move {
        cleanup_store
            .cleanup_loop(Duration::from_secs(60), rx_cleanup)
            .await;
    });

    // Keep the iterative resolver's root servers current (RFC 9609 priming).
    // Resolution starts from the loaded hints while the first priming runs.
    if let Some(store) = root_hints {
        let transport = upstream_transport.clone();
        let logger = Arc::clone(&dns_logger);
        let rx_priming = shutdown_rx.clone();
        rt.spawn(async move {
            store.keep_primed(transport, logger, rx_priming).await;
        });
    }

    // Spawn all DNS workers via the unified serve entrypoint.
    let dns = rt.spawn(server.serve(shutdown_rx.clone()));

    // HTTP API stays single-threaded (low-volume management traffic).
    let rx_api = shutdown_rx.clone();
    let logger_api = Arc::clone(&http_logger);
    let http = std::thread::spawn(move || {
        if let Some(api) = api {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("failed to build HTTP API runtime")
                .block_on(async move {
                    if let Err(e) = api.listen(rx_api).await {
                        logger_api.log(
                            LogRecord::new(LogLevel::Error, "api server error")
                                .field("error", e.to_string()),
                        );
                    }
                });
        }
    });

    // Main thread: wait for signals and coordinate shutdown.
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(handle_signals(shutdown_tx, Arc::clone(&base_logger)));

    rt.block_on(async {
        dns.await.ok();
        metrics.await.ok();
    });
    http.join().ok();
    Ok(())
}

/// Applies the pre-loaded iterative resolver, if any, and finishes server construction.
///
/// Split out so that the `IXTR_DNSSEC_VALIDATE` branch above only has to name the
/// validator type once per arm; the iterative-vs-forwarding resolver choice is
/// independent of which validator type `V` is in play.
fn finish_server<S: DnsStore, V: DnssecValidator, C: Clock>(
    opts: IxtrServerOpts<S, Resolver, V, C>,
    iterative_resolver: Option<Arc<Resolver>>,
) -> IxtrServer<C> {
    match iterative_resolver {
        Some(r) => IxtrServer::new_with_opts(opts.with_resolver(r)),
        None => IxtrServer::new_with_opts(opts),
    }
}

/// Waits for SIGINT, SIGTERM, or SIGHUP and acts accordingly.
///
/// SIGINT/SIGTERM broadcast the shutdown signal to all listeners.
/// SIGHUP is reserved for future config reload.
async fn handle_signals(shutdown_tx: watch::Sender<bool>, logger: Arc<dyn Logger>) {
    let mut sigint = signal(SignalKind::interrupt()).expect("failed to register SIGINT handler");
    let mut sigterm = signal(SignalKind::terminate()).expect("failed to register SIGTERM handler");
    let mut sighup = signal(SignalKind::hangup()).expect("failed to register SIGHUP handler");

    loop {
        tokio::select! {
            _ = sigint.recv() => {
                logger.log(LogRecord::new(LogLevel::Info, "received SIGINT, shutting down"));
                let _ = shutdown_tx.send(true);
                break;
            }
            _ = sigterm.recv() => {
                logger.log(LogRecord::new(LogLevel::Info, "received SIGTERM, shutting down"));
                let _ = shutdown_tx.send(true);
                break;
            }
            _ = sighup.recv() => {
                logger.log(LogRecord::new(LogLevel::Warn, "received SIGHUP, config reload not yet implemented"));
            }
        }
    }
}
