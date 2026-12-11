use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    Json, Router,
    http::StatusCode,
    middleware,
    routing::{get, post},
};
use tokio::sync::watch;

use super::auth::ApiKeyProvider;
use super::dns_sync::ServiceDnsSync;
use super::handlers::{metrics, records, services, zones};
use super::health_check::{ProbeTaskRegistry, RealProbeExecutor, probe_task_key};
// Re-exported so integration tests (external to this crate) can name the trait when
// injecting a controllable executor via `ApiServerOpts::with_probe_executor`.
pub use super::health_check::probe::ProbeExecutor;
use super::http_metrics;
use super::models::ErrorBody;
use super::service_registry::ServiceRegistry;
use crate::server::errors::IxtrError;
use crate::server::store::{DnsStore, DnsStoreMemory};
use crate::server::zone_registry::ZoneRegistry;
use crate::utils::logger::{Logger, NoopLogger};
use crate::utils::metrics::MetricsHandle;
use crate::utils::time::{Clock, RealClock};

/// Interval between passes of the periodic service-expiry cleanup.
const SERVICE_CLEANUP_INTERVAL: Duration = Duration::from_secs(60);

/// Probe-related state grouped so that non-probe handlers do not see individual
/// probe fields mixed in with DNS and registry state.
pub(crate) struct ProbeState {
    pub task_registry: Arc<ProbeTaskRegistry>,
    pub executor: Arc<dyn ProbeExecutor>,
}

impl Clone for ProbeState {
    fn clone(&self) -> Self {
        Self {
            task_registry: Arc::clone(&self.task_registry),
            executor: Arc::clone(&self.executor),
        }
    }
}

/// Shared application state injected into every API handler.
///
/// Holds the DNS store and management registries so handlers can read and write
/// records. Generic over the concrete store and clock types to avoid virtual
/// dispatch on the management traffic path and to allow time injection in tests.
///
/// Clone is implemented manually so the bounds `S: Clone` and `C: Clone` are
/// not required; cloning an `Arc` is always valid.
pub(crate) struct AppState<S: DnsStore, C: Clock> {
    pub store: Arc<S>,
    pub clock: Arc<C>,
    pub zone_registry: Arc<ZoneRegistry>,
    pub dns_sync: Arc<ServiceDnsSync<S>>,
    pub probe: ProbeState,
    pub logger: Arc<dyn Logger>,
    /// `None` disables the `/metrics` and `/metrics/prometheus` endpoints.
    pub metrics: Option<MetricsHandle>,
    /// Cloned into probe tasks so they can exit cleanly on shutdown.
    pub shutdown: watch::Receiver<bool>,
    /// Bearer token required for authenticated endpoints. `None` disables auth.
    pub api_key: Option<String>,
}

impl<S: DnsStore, C: Clock> Clone for AppState<S, C> {
    fn clone(&self) -> Self {
        Self {
            store: Arc::clone(&self.store),
            clock: Arc::clone(&self.clock),
            zone_registry: Arc::clone(&self.zone_registry),
            dns_sync: Arc::clone(&self.dns_sync),
            probe: self.probe.clone(),
            logger: Arc::clone(&self.logger),
            metrics: self.metrics.clone(),
            shutdown: self.shutdown.clone(),
            api_key: self.api_key.clone(),
        }
    }
}

impl<S: DnsStore, C: Clock> AppState<S, C> {
    /// Releases the resources one instance holds outside its own
    /// `ServiceRegistry` entry: aborts its probe tasks, then resynchronizes the
    /// domain's DNS answer to reflect its removal. Shared by explicit
    /// deregistration (`services::deregister_instance`) and the automatic expiry
    /// sweep (`cleanup_expired_services`); both cases end with the instance
    /// gone, so both need the same cleanup.
    pub(crate) fn release_instance_resources(&self, domain: &str, instance_id: &str) {
        self.probe
            .task_registry
            .remove(&probe_task_key(domain, instance_id));
        self.dns_sync.resync(domain);
    }
}

impl<S: DnsStore, C: Clock> ApiKeyProvider for AppState<S, C> {
    fn api_key(&self) -> Option<&str> {
        self.api_key.as_deref()
    }

    fn logger(&self) -> &dyn Logger {
        self.logger.as_ref()
    }
}

/// Builder for [`ApiServer`] dependencies.
///
/// # Example
/// ```no_run
/// # use std::sync::Arc;
/// # use ixtr::apiserver::api_server::{ApiServer, ApiServerOpts};
/// # use ixtr::config::server_config::IxtrServerConfig;
/// # use ixtr::server::store::DnsStoreMemory;
/// # use ixtr::server::zone_registry::ZoneRegistry;
/// # use ixtr::utils::logger::NoopLogger;
/// # let config = IxtrServerConfig::default();
/// # let store = Arc::new(DnsStoreMemory::new());
/// # let zone_registry = Arc::new(ZoneRegistry::new(Arc::new(NoopLogger)));
/// ApiServer::new_with_opts(
///     ApiServerOpts::new(&config, zone_registry)
///         .with_store(Arc::clone(&store)),
/// );
/// ```
pub struct ApiServerOpts<S: DnsStore = DnsStoreMemory<RealClock>, C: Clock = RealClock> {
    /// Dependencies whose Rust type is one of this struct's generic parameters.
    /// Grouped apart from [`ApiServerOptsConfig`] so that `with_store`/`with_clock`
    /// below only have to name these two fields, instead of every field on
    /// `ApiServerOpts`: adding a new plain config field never requires touching them.
    typed: ApiServerTypedDeps<S, C>,
    config: ApiServerOptsConfig,
}

struct ApiServerTypedDeps<S, C> {
    store: Arc<S>,
    clock: Arc<C>,
}

/// Construction-time settings whose type never changes across `with_*` calls.
struct ApiServerOptsConfig {
    address: String,
    zone_registry: Arc<ZoneRegistry>,
    service_registry: Arc<ServiceRegistry>,
    probe: ProbeState,
    logger: Arc<dyn Logger>,
    metrics: Option<MetricsHandle>,
    api_key: Option<String>,
}

// Convenience impl using the default type parameters.
impl ApiServerOpts {
    /// Creates opts with the address derived from `config` and an empty in-memory store.
    ///
    /// Override the store with `.with_store()` to share it with the DNS layer.
    /// `zone_registry` is a required argument, not a default-constructed field: this
    /// server typically runs alongside a DNS server that must observe the same zone
    /// writes, and defaulting it independently on each side risked ending up with two
    /// silently diverging registries. Pass the same `Arc<ZoneRegistry>` to both.
    /// The logger defaults to a no-op implementation; call `.with_logger()` to inject
    /// a real one.
    pub fn new(
        config: &crate::config::server_config::IxtrServerConfig,
        zone_registry: Arc<ZoneRegistry>,
    ) -> Self {
        let logger: Arc<dyn Logger> = Arc::new(NoopLogger);
        let probe = ProbeState {
            task_registry: Arc::new(ProbeTaskRegistry::new()),
            executor: Arc::new(RealProbeExecutor::new()),
        };
        Self {
            typed: ApiServerTypedDeps {
                store: Arc::new(DnsStoreMemory::new()),
                clock: Arc::new(RealClock),
            },
            config: ApiServerOptsConfig {
                address: config.api.bind_address(),
                zone_registry,
                service_registry: Arc::new(ServiceRegistry::new(Arc::clone(&logger))),
                probe,
                logger,
                metrics: None,
                api_key: config.api.api_key.clone(),
            },
        }
    }
}

impl<S: DnsStore, C: Clock> ApiServerOpts<S, C> {
    /// Replaces the default store with a caller-supplied one, changing the `S` type parameter.
    pub fn with_store<S2: DnsStore>(self, store: Arc<S2>) -> ApiServerOpts<S2, C> {
        ApiServerOpts {
            typed: ApiServerTypedDeps {
                store,
                clock: self.typed.clock,
            },
            config: self.config,
        }
    }

    /// Replaces the clock used by handlers for timestamp generation.
    pub fn with_clock<C2: Clock>(self, clock: Arc<C2>) -> ApiServerOpts<S, C2> {
        ApiServerOpts {
            typed: ApiServerTypedDeps {
                store: self.typed.store,
                clock,
            },
            config: self.config,
        }
    }

    pub fn with_api_key(mut self, key: Option<String>) -> Self {
        self.config.api_key = key;
        self
    }

    /// Returns the service registry these opts will construct the server with.
    ///
    /// Lets callers (e.g. tests) retain a handle to the registry before handing
    /// `self` to [`ApiServer::new_with_opts`], which consumes it.
    pub fn service_registry(&self) -> Arc<ServiceRegistry> {
        Arc::clone(&self.config.service_registry)
    }

    /// Replaces the logger used by the service registry and background probe tasks.
    ///
    /// Does not touch `zone_registry`: it was supplied explicitly to `new()` and is
    /// not tied to this logger, so replacing the logger must not silently replace it.
    pub fn with_logger(mut self, logger: Arc<dyn Logger>) -> Self {
        self.config.service_registry = Arc::new(ServiceRegistry::new(Arc::clone(&logger)));
        self.config.logger = logger;
        self
    }

    /// Enables `/metrics` and `/metrics/prometheus`, serving snapshots read from `handle`.
    ///
    /// Not defaulted in `new()`: constructing a [`MetricsRegistry`](crate::utils::metrics::MetricsRegistry)
    /// spawns a background task and so requires an active tokio runtime, which `new()` cannot
    /// assume it is called from. Callers that want metrics spawn the registry themselves and
    /// pass its handle here.
    pub fn with_metrics(mut self, handle: MetricsHandle) -> Self {
        self.config.metrics = Some(handle);
        self
    }

    /// Replaces the executor that runs health check probes.
    ///
    /// Defaults to [`RealProbeExecutor`], which opens real TCP connections and HTTP
    /// requests. Tests inject a controllable executor so an instance's readiness
    /// probe can be driven deterministically without a real listener.
    pub fn with_probe_executor(mut self, executor: Arc<dyn ProbeExecutor>) -> Self {
        self.config.probe.executor = executor;
        self
    }
}

pub struct ApiServer<S: DnsStore = DnsStoreMemory<RealClock>, C: Clock = RealClock> {
    address: String,
    store: Arc<S>,
    clock: Arc<C>,
    zone_registry: Arc<ZoneRegistry>,
    dns_sync: Arc<ServiceDnsSync<S>>,
    probe: ProbeState,
    logger: Arc<dyn Logger>,
    metrics: Option<MetricsHandle>,
    api_key: Option<String>,
}

impl<S: DnsStore, C: Clock> ApiServer<S, C> {
    pub fn new_with_opts(opts: ApiServerOpts<S, C>) -> Self {
        let dns_sync = Arc::new(ServiceDnsSync::new(
            opts.config.service_registry,
            Arc::clone(&opts.typed.store),
        ));
        ApiServer {
            address: opts.config.address,
            store: opts.typed.store,
            clock: opts.typed.clock,
            zone_registry: opts.config.zone_registry,
            dns_sync,
            probe: opts.config.probe,
            logger: opts.config.logger,
            metrics: opts.config.metrics,
            api_key: opts.config.api_key,
        }
    }

    /// Binds the configured address and returns the listener with its actual local address.
    ///
    /// Separating bind from serve lets callers (especially tests) retrieve the ephemeral
    /// port chosen by the OS when `address` ends with `:0`.
    pub async fn bind(&self) -> Result<(tokio::net::TcpListener, SocketAddr), IxtrError> {
        let listener = tokio::net::TcpListener::bind(&self.address)
            .await
            .map_err(|e| IxtrError::BindFailed {
                address: self.address.clone(),
                source: Box::new(e),
            })?;
        let addr = listener.local_addr().map_err(|e| IxtrError::BindFailed {
            address: self.address.clone(),
            source: Box::new(e),
        })?;
        Ok((listener, addr))
    }

    /// Serves the API on a pre-bound listener until the shutdown signal fires.
    pub async fn listen_on(
        &self,
        listener: tokio::net::TcpListener,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), IxtrError> {
        let state = AppState {
            store: Arc::clone(&self.store),
            clock: Arc::clone(&self.clock),
            zone_registry: Arc::clone(&self.zone_registry),
            dns_sync: Arc::clone(&self.dns_sync),
            probe: self.probe.clone(),
            logger: Arc::clone(&self.logger),
            metrics: self.metrics.clone(),
            // Clone so both AppState handlers and the axum shutdown future can hold a receiver.
            shutdown: shutdown.clone(),
            api_key: self.api_key.clone(),
        };

        // ServiceRegistry entries have no TTL-based expiry of their own (unlike
        // DnsStore entries): a service that stops renewing would otherwise sit in
        // the registry, keep its probe tasks running, and leave its DNS record
        // live forever. Run the same cleanup on a timer.
        tokio::spawn(service_cleanup_loop(
            state.clone(),
            SERVICE_CLEANUP_INTERVAL,
            state.shutdown.clone(),
        ));

        // Build the /api/v1 sub-router. PUT and PATCH are removed; POST is the
        // unified upsert verb for both record creation and replacement.
        let api_v1 = Router::new()
            .route(
                "/zones",
                get(zones::list::<S, C>).post(zones::create::<S, C>),
            )
            .route(
                "/zones/{zone}",
                get(zones::get::<S, C>).delete(zones::delete::<S, C>),
            )
            .route("/zones/{zone}/records", get(records::list::<S, C>))
            .route(
                "/zones/{zone}/records/{name}/{record_type}",
                get(records::get::<S, C>)
                    .post(records::upsert::<S, C>)
                    .delete(records::delete::<S, C>),
            )
            .route("/services", get(services::list::<S, C>))
            .route(
                "/zones/{zone}/services/{name}",
                get(services::get_group::<S, C>),
            )
            .route(
                "/zones/{zone}/services/{name}/instances",
                post(services::register_new::<S, C>),
            )
            .route(
                "/zones/{zone}/services/{name}/instances/{instance_id}",
                post(services::register_with_id::<S, C>)
                    .delete(services::deregister_instance::<S, C>),
            );

        let app = Router::new()
            // Unauthenticated liveness probe.
            .route("/healthcheck", get(healthcheck))
            // Outside /api/v1 because metrics are operational data rather than
            // a managed resource; the handlers still require the API key.
            .route("/metrics", get(metrics::json::<S, C>))
            .route("/metrics/prometheus", get(metrics::prometheus::<S, C>))
            .nest("/api/v1", api_v1)
            .fallback(not_found)
            .layer(middleware::from_fn_with_state(
                state.clone(),
                http_metrics::record_request::<S, C>,
            ))
            .with_state(state);

        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            // Wait for the shutdown broadcast; ignore errors (sender dropped = shutdown).
            shutdown.changed().await.ok();
        })
        .await
        .map_err(|e| IxtrError::BindFailed {
            address: self.address.clone(),
            source: Box::new(e),
        })
    }

    /// Starts the HTTP REST API server and listens until the shutdown signal is received.
    pub async fn listen(&self, shutdown: watch::Receiver<bool>) -> Result<(), IxtrError> {
        let (listener, _addr) = self.bind().await?;
        self.listen_on(listener, shutdown).await
    }
}

/// Sweeps the registry for services whose renewal window has elapsed and
/// releases their resources.
async fn cleanup_expired_services<S: DnsStore, C: Clock>(state: &AppState<S, C>) {
    let now = state.clock.now_unix_millis();
    for (domain, instance_id, _instance) in state.dns_sync.registry.cleanup(now) {
        state.release_instance_resources(&domain, &instance_id);
    }
}

/// Runs [`cleanup_expired_services`] on a fixed interval until shutdown.
async fn service_cleanup_loop<S: DnsStore, C: Clock>(
    state: AppState<S, C>,
    interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = tokio::time::sleep(interval) => cleanup_expired_services(&state).await,
            _ = shutdown.changed() => break,
        }
    }
}

/// Returns a plain-text 200 OK to confirm the server is alive.
async fn healthcheck() -> &'static str {
    "ok"
}

/// Catch-all for unmatched routes.
async fn not_found() -> (StatusCode, Json<ErrorBody>) {
    (StatusCode::NOT_FOUND, Json(ErrorBody::new("not found")))
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;
    use crate::apiserver::models::{ProbeKind, ProbeStatus};
    use crate::apiserver::service_registry::Instance;
    use crate::dns::dns_message::RecordType;
    use crate::server::store::{DnsStoreConfig, LookupResult};
    use crate::utils::logger::NoopLogger;
    use crate::utils::time::FakeClock;

    const DOMAIN: &str = "svc.example.test";
    const INSTANCE_ID: &str = "i1";

    fn test_state(clock: FakeClock) -> AppState<DnsStoreMemory<FakeClock>, FakeClock> {
        let logger: Arc<dyn Logger> = Arc::new(NoopLogger);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let store = Arc::new(DnsStoreMemory::with_config(DnsStoreConfig {
            clock: clock.clone(),
            max_bytes: 1024 * 1024,
        }));
        let registry = Arc::new(ServiceRegistry::new(Arc::clone(&logger)));
        AppState {
            store: Arc::clone(&store),
            clock: Arc::new(clock),
            zone_registry: Arc::new(ZoneRegistry::new(Arc::clone(&logger))),
            dns_sync: Arc::new(ServiceDnsSync::new(registry, store)),
            probe: ProbeState {
                task_registry: Arc::new(ProbeTaskRegistry::new()),
                executor: Arc::new(RealProbeExecutor::new()),
            },
            logger,
            metrics: None,
            shutdown: shutdown_rx,
            api_key: None,
        }
    }

    fn stale_instance() -> Instance {
        Instance {
            ip: "192.0.2.1".parse::<IpAddr>().unwrap(),
            ttl_server_secs: 60,
            ttl_client_secs: 30,
            last_renewed_at: 0,
            health_check_liveness: None,
            health_check_readiness: None,
            liveness: ProbeStatus::NotConfigured,
            readiness: ProbeStatus::NotConfigured,
        }
    }

    #[tokio::test]
    async fn cleanup_expired_services_clears_registry_and_removes_dns_record() {
        let clock = FakeClock::new(0);
        let state = test_state(clock.clone());
        state.dns_sync.registry.upsert_instance(
            DOMAIN,
            "example.test",
            "svc",
            INSTANCE_ID,
            stale_instance(),
        );
        state.dns_sync.resync(DOMAIN);

        // Past the 60s renewal window recorded in `stale_instance`.
        clock.set(61_000);
        cleanup_expired_services(&state).await;

        assert!(
            state
                .dns_sync
                .registry
                .get_instance(DOMAIN, INSTANCE_ID)
                .is_none()
        );
        assert!(matches!(
            state.store.lookup(DOMAIN, RecordType::A),
            LookupResult::Miss
        ));
    }

    #[tokio::test]
    async fn cleanup_expired_services_keeps_services_within_their_window() {
        let clock = FakeClock::new(0);
        let state = test_state(clock.clone());
        state.dns_sync.registry.upsert_instance(
            DOMAIN,
            "example.test",
            "svc",
            INSTANCE_ID,
            stale_instance(),
        );

        clock.set(30_000);
        cleanup_expired_services(&state).await;

        assert!(
            state
                .dns_sync
                .registry
                .get_instance(DOMAIN, INSTANCE_ID)
                .is_some()
        );
    }

    #[tokio::test]
    async fn cleanup_expired_services_aborts_probe_tasks() {
        let clock = FakeClock::new(0);
        let state = test_state(clock.clone());
        state.dns_sync.registry.upsert_instance(
            DOMAIN,
            "example.test",
            "svc",
            INSTANCE_ID,
            stale_instance(),
        );

        let handle = tokio::spawn(std::future::pending::<()>());
        let abort_handle = handle.abort_handle();
        state.probe.task_registry.update(
            &probe_task_key(DOMAIN, INSTANCE_ID),
            ProbeKind::Liveness,
            Some(handle),
        );

        clock.set(61_000);
        cleanup_expired_services(&state).await;
        tokio::task::yield_now().await;

        assert!(abort_handle.is_finished());
    }
}
