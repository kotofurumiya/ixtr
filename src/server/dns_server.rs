//! DNS server: socket binding, worker spawning, and shutdown orchestration.
//!
//! [`IxtrServer`] owns the shared [`QueryProcessor`] (via [`AnyQueryProcessor`])
//! and drives [`UdpServer`] / [`TcpServer`] listener tasks.  All DNS query logic
//! lives in [`QueryProcessor`]; this layer is responsible only for socket lifecycle
//! and task management.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;

use crate::config::server_config::IxtrServerConfig;
use crate::dns::dns_message::wire::RawDnsWire;
use crate::dns::dnssec::{DnssecTraverser, NoopDnssecValidator, validator::DnssecValidator};
use crate::dns::resolver::{Resolve, Resolver};
use crate::server::context::AppContext;
use crate::server::errors::IxtrError;
use crate::server::protocol::{QueryHandler, RateLimiter, RateVerdict, RequestContext, Transport};
use crate::server::query_processor::{AnyQueryProcessor, QueryProcessor, QueryResult};
use crate::server::store::{DnsStore, DnsStoreMemory};
use crate::server::transport::listener::{DnsListener, TcpServer, UdpServer};
use crate::server::transport::{TcpAcceptor, TcpConnection, UdpTransport, bind_tcp, bind_udp};
use crate::server::zone_registry::ZoneRegistry;
use crate::utils::logger::{JsonLogger, LogLevel, LogRecord, Logger};
use crate::utils::metrics::MetricsHandle;
use crate::utils::time::{Clock, RealClock};

/// Builder for [`IxtrServer`] dependencies.
///
/// Starts with defaults from `config`, then allows overriding via chainable methods.
/// Each override method is type-transforming: calling `.with_store(s)` changes the `S`
/// type parameter to the concrete type of `s`, eliminating dynamic dispatch until
/// [`IxtrServer::new_with_opts`] erases types via `Arc<dyn AnyQueryProcessor>`.
///
/// # Example
/// ```no_run
/// # use std::sync::Arc;
/// # use ixtr::server::dns_server::{IxtrServer, IxtrServerOpts};
/// # use ixtr::config::server_config::IxtrServerConfig;
/// # use ixtr::server::store::DnsStoreMemory;
/// # use ixtr::server::zone_registry::ZoneRegistry;
/// # use ixtr::utils::logger::NoopLogger;
/// # let config = IxtrServerConfig::default();
/// # let store = Arc::new(DnsStoreMemory::new());
/// # let zone_registry = Arc::new(ZoneRegistry::new(Arc::new(NoopLogger)));
/// IxtrServer::new_with_opts(
///     IxtrServerOpts::new(&config, zone_registry)
///         .with_store(Arc::clone(&store)),
/// );
/// ```
pub struct IxtrServerOpts<
    S: DnsStore = DnsStoreMemory<RealClock>,
    R: Resolve = Resolver,
    V: DnssecValidator = NoopDnssecValidator,
    C: Clock = RealClock,
> {
    /// Dependencies whose Rust type is one of this struct's generic parameters.
    /// Grouped apart from [`ServerOptsConfig`] so that each type-changing
    /// `with_*` builder below only has to name these four fields instead of
    /// every field on the options struct: adding a new plain config field never
    /// requires touching any of the type-changing builders again.
    typed: TypedDeps<S, R, V, C>,
    config: ServerOptsConfig,
}

struct TypedDeps<S, R, V, C: Clock> {
    store: Arc<S>,
    resolver: Option<Arc<R>>,
    validator: Arc<V>,
    rate_limiter: RateLimiter<C>,
}

/// Construction-time settings whose type never changes across `with_*` calls.
struct ServerOptsConfig {
    address: String,
    ctx: Arc<AppContext>,
    zone_registry: Arc<ZoneRegistry>,
    enable_cache: bool,
    cache_positive_ttl_override: Option<u32>,
    cache_negative_ttl_override: Option<u32>,
    enable_any_query: bool,
    tcp_read_timeout: Duration,
    tcp_max_message_bytes: usize,
    /// Number of independent worker tasks (SO_REUSEPORT socket count on Unix).
    n_workers: usize,
    /// Per-worker concurrent TCP connection budget.
    tcp_budget: usize,
    /// Maximum UDP queries processed at once off the receive loop, across all
    /// UDP workers.
    udp_concurrent_max: usize,
}

// Convenience impl using default type parameters.
impl IxtrServerOpts {
    /// Creates opts with all defaults derived from `config`.
    ///
    /// `zone_registry` is a required argument rather than a default-constructed
    /// field: this server is typically run alongside an
    /// [`ApiServerOpts`](crate::apiserver::api_server::ApiServerOpts) that must
    /// observe the same zone writes, so passing the registry in explicitly at
    /// construction time guarantees both sides share one instance instead of
    /// risking two independent, silently diverging registries.
    pub fn new(config: &IxtrServerConfig, zone_registry: Arc<ZoneRegistry>) -> Self {
        let logger: Arc<dyn Logger> = Arc::new(JsonLogger::new(
            std::io::stderr(),
            Arc::new(RealClock),
            config.log_level,
        ));
        let ctx = Arc::new(AppContext::new(Arc::clone(&logger)));
        let store = Arc::new(DnsStoreMemory::new());
        let resolver = config.resolver.build(
            &logger,
            config.resolver.transport(config.udp.worker_threads),
        );

        let n = config.udp.worker_threads;
        Self {
            typed: TypedDeps {
                store,
                resolver,
                validator: Arc::new(NoopDnssecValidator),
                rate_limiter: RateLimiter::new(config.udp.rate_limit_per_sec)
                    .with_slip(config.udp.rate_limit_slip),
            },
            config: ServerOptsConfig {
                address: config.udp.bind_address(),
                ctx,
                zone_registry,
                enable_cache: config.resolver.enable_cache,
                cache_positive_ttl_override: config.resolver.cache_positive_ttl_override,
                cache_negative_ttl_override: config.resolver.cache_negative_ttl_override,
                enable_any_query: config.query.enable_any_query,
                tcp_read_timeout: Duration::from_millis(config.tcp.read_timeout_ms),
                tcp_max_message_bytes: config.tcp.max_message_bytes,
                n_workers: n,
                tcp_budget: (config.tcp.max_connections / n).max(1),
                udp_concurrent_max: config.udp.concurrent_max,
            },
        }
    }
}

impl<S: DnsStore, R: Resolve, V: DnssecValidator, C: Clock> IxtrServerOpts<S, R, V, C> {
    /// Replaces the application context (logger and future cross-cutting concerns).
    pub fn with_context(mut self, ctx: Arc<AppContext>) -> Self {
        self.config.ctx = ctx;
        self
    }

    /// Replaces the logger by wrapping it in a new [`AppContext`].
    ///
    /// Convenience shorthand for `.with_context(Arc::new(AppContext::new(logger)))`.
    pub fn with_logger(mut self, logger: Arc<dyn Logger>) -> Self {
        self.config.ctx = Arc::new(AppContext::new(logger));
        self
    }

    /// Attaches a metrics handle to the application context.
    ///
    /// See [`AppContext::with_metrics`] for why this is not defaulted in `new`.
    pub fn with_metrics(mut self, metrics: MetricsHandle) -> Self {
        self.config.ctx = Arc::new((*self.config.ctx).clone().with_metrics(metrics));
        self
    }

    /// Replaces the default store, changing the `S` type parameter.
    pub fn with_store<S2: DnsStore>(self, store: Arc<S2>) -> IxtrServerOpts<S2, R, V, C> {
        IxtrServerOpts {
            typed: TypedDeps {
                store,
                resolver: self.typed.resolver,
                validator: self.typed.validator,
                rate_limiter: self.typed.rate_limiter,
            },
            config: self.config,
        }
    }

    /// Replaces the resolver, changing the `R` type parameter.
    pub fn with_resolver<R2: Resolve>(self, resolver: Arc<R2>) -> IxtrServerOpts<S, R2, V, C> {
        IxtrServerOpts {
            typed: TypedDeps {
                store: self.typed.store,
                resolver: Some(resolver),
                validator: self.typed.validator,
                rate_limiter: self.typed.rate_limiter,
            },
            config: self.config,
        }
    }

    /// Replaces the DNSSEC validator, changing the `V` type parameter.
    pub fn with_validator<V2: DnssecValidator>(
        self,
        validator: Arc<V2>,
    ) -> IxtrServerOpts<S, R, V2, C> {
        IxtrServerOpts {
            typed: TypedDeps {
                store: self.typed.store,
                resolver: self.typed.resolver,
                validator,
                rate_limiter: self.typed.rate_limiter,
            },
            config: self.config,
        }
    }

    /// Replaces the rate limiter, changing the clock type parameter.
    ///
    /// Use `RateLimiter::with_clock` to inject a [`FakeClock`] in tests for
    /// deterministic rate-limit behaviour without timing dependencies.
    pub fn with_rate_limiter<C2: Clock>(
        self,
        rate_limiter: RateLimiter<C2>,
    ) -> IxtrServerOpts<S, R, V, C2> {
        IxtrServerOpts {
            typed: TypedDeps {
                store: self.typed.store,
                resolver: self.typed.resolver,
                validator: self.typed.validator,
                rate_limiter,
            },
            config: self.config,
        }
    }
}

/// DNS server: binds sockets, spawns listener tasks, and drives shutdown.
///
/// All DNS query logic is delegated to the [`AnyQueryProcessor`] stored as
/// `processor`. This struct is responsible only for socket lifecycle and task
/// management.
///
/// Use [`IxtrServerOpts`] to configure and construct via [`IxtrServer::new_with_opts`].
pub struct IxtrServer<C: Clock = RealClock> {
    address: Arc<str>,
    ctx: Arc<AppContext>,
    processor: Arc<dyn AnyQueryProcessor>,
    tcp_read_timeout: Duration,
    tcp_max_message_bytes: usize,
    rate_limiter: Arc<RateLimiter<C>>,
    /// Number of independent worker tasks (SO_REUSEPORT socket count on Unix).
    n_workers: usize,
    /// Per-worker concurrent TCP connection budget.
    tcp_budget: usize,
    /// Maximum UDP queries processed at once off the receive loop, across all
    /// UDP workers.
    udp_concurrent_max: usize,
}

impl<C: Clock> Clone for IxtrServer<C> {
    fn clone(&self) -> Self {
        Self {
            address: Arc::clone(&self.address),
            ctx: Arc::clone(&self.ctx),
            processor: Arc::clone(&self.processor),
            tcp_read_timeout: self.tcp_read_timeout,
            tcp_max_message_bytes: self.tcp_max_message_bytes,
            rate_limiter: Arc::clone(&self.rate_limiter),
            n_workers: self.n_workers,
            tcp_budget: self.tcp_budget,
            udp_concurrent_max: self.udp_concurrent_max,
        }
    }
}

impl IxtrServer<RealClock> {
    /// Creates a server from a `IxtrServerConfig` and a zone registry.
    pub fn new(config: &IxtrServerConfig, zone_registry: Arc<ZoneRegistry>) -> Self {
        Self::new_with_opts(IxtrServerOpts::new(config, zone_registry))
    }
}

impl<C: Clock> IxtrServer<C> {
    /// Creates a server from explicit dependencies, erasing concrete types via
    /// `Arc<dyn AnyQueryProcessor>`.
    pub fn new_with_opts<S: DnsStore, R: Resolve, V: DnssecValidator>(
        opts: IxtrServerOpts<S, R, V, C>,
    ) -> Self {
        let tcp_keepalive_100ms =
            (opts.config.tcp_read_timeout.as_millis() / 100).min(u16::MAX as u128) as u16;
        // Build traverser before resolver is moved into handler. A validator that
        // ignores the chain gets none, so it costs no upstream queries. The chain
        // store is kept apart from the response cache because its entries are
        // not validated answers.
        let traverser = opts
            .typed
            .resolver
            .as_ref()
            .filter(|_| V::USES_CHAIN_DATA)
            .map(|r| DnssecTraverser::new(Arc::clone(r), Arc::new(DnsStoreMemory::new())));
        let mut handler =
            QueryHandler::new(opts.typed.resolver, Arc::clone(&opts.config.ctx.logger))
                .with_tcp_keepalive_100ms(tcp_keepalive_100ms)
                .with_any_query_enabled(opts.config.enable_any_query);
        if let Some(metrics) = opts.config.ctx.metrics.clone() {
            handler = handler.with_metrics(metrics);
        }
        let handler = Arc::new(handler);
        let processor: Arc<dyn AnyQueryProcessor> = Arc::new(QueryProcessor {
            ctx: Arc::clone(&opts.config.ctx),
            store: opts.typed.store,
            handler,
            traverser,
            validator: opts.typed.validator,
            zone_registry: opts.config.zone_registry,
            enable_cache: opts.config.enable_cache,
            cache_positive_ttl_override: opts.config.cache_positive_ttl_override,
            cache_negative_ttl_override: opts.config.cache_negative_ttl_override,
        });
        IxtrServer {
            address: Arc::from(opts.config.address),
            ctx: opts.config.ctx,
            processor,
            tcp_read_timeout: opts.config.tcp_read_timeout,
            tcp_max_message_bytes: opts.config.tcp_max_message_bytes,
            rate_limiter: Arc::new(opts.typed.rate_limiter),
            n_workers: opts.config.n_workers,
            tcp_budget: opts.config.tcp_budget,
            udp_concurrent_max: opts.config.udp_concurrent_max,
        }
    }

    /// Binds a single UDP socket (non-SO_REUSEPORT path, used in tests).
    pub async fn bind_udp(&self) -> Result<UdpTransport, IxtrError> {
        let (mut transports, addr) = bind_udp(&self.address, 1).await?;
        self.ctx.logger.log(
            LogRecord::new(LogLevel::Info, "UDP listener started")
                .field("address", addr.to_string()),
        );
        Ok(transports.remove(0))
    }

    /// Binds a single TCP listener (non-SO_REUSEPORT path, used in tests).
    pub async fn bind_tcp(&self) -> Result<TcpAcceptor, IxtrError> {
        let mut acceptors = bind_tcp(&self.address, 1).await?;
        let acceptor = acceptors.remove(0);
        self.ctx.logger.log(
            LogRecord::new(LogLevel::Info, "TCP listener started")
                .field("address", self.address.to_string()),
        );
        Ok(acceptor)
    }

    /// Processes one UDP datagram. Used by tests via `test_support::spawn_dispatch_loops`.
    pub async fn process_udp(&self, data: Vec<u8>, peer: SocketAddr) -> Option<Vec<u8>> {
        // Same rate limiting as the UDP listener: over the limit, drop the
        // query or, for a slipped one, send an empty truncated reply.
        match self.rate_limiter.check(peer.ip()) {
            RateVerdict::Allow => {}
            RateVerdict::Slip => {
                return RawDnsWire::build_truncated_reply(&data).map(RawDnsWire::into_bytes);
            }
            RateVerdict::OverLimit | RateVerdict::TableFull => return None,
        }
        let req_ctx = RequestContext::from_peer(peer.to_string());
        match self
            .processor
            .process_query_dyn(&data, Transport::Udp, &req_ctx)
            .await
        {
            QueryResult::Response(r) | QueryResult::FormerrResponse(r) => Some(r),
            QueryResult::Drop => None,
        }
    }

    /// Handles one TCP connection. Used by tests via `test_support::spawn_dispatch_loops`.
    pub async fn process_tcp(&self, conn: TcpConnection) {
        TcpServer::handle_connection(
            conn,
            Arc::clone(&self.processor),
            Arc::clone(&self.rate_limiter),
            self.tcp_read_timeout,
            self.tcp_max_message_bytes,
            Arc::clone(&self.ctx),
        )
        .await;
    }

    /// Binds all sockets and drives DNS listener tasks until `shutdown` signals `true`.
    ///
    /// Panics if a socket cannot be bound.
    pub async fn serve(self, shutdown: watch::Receiver<bool>) {
        self.bind()
            .await
            .expect("failed to bind DNS listeners")
            .serve(shutdown)
            .await;
    }

    /// Binds the UDP sockets and TCP listeners without serving yet.
    ///
    /// `bind_udp` / `bind_tcp` internally handle the Unix SO_REUSEPORT / non-Unix split,
    /// so this method is platform-agnostic. Binding to port 0 picks a free
    /// port, which [`BoundIxtrServer::udp_addr`] and
    /// [`BoundIxtrServer::tcp_addr`] report.
    pub async fn bind(self) -> Result<BoundIxtrServer<C>, IxtrError> {
        let n = self.n_workers;
        let (udp_transports, udp_addr) = bind_udp(&self.address, n).await?;
        self.ctx.logger.log(
            LogRecord::new(LogLevel::Info, "UDP listeners started")
                .field("address", udp_addr.to_string())
                .field("sockets", n as i64),
        );

        let tcp_acceptors = bind_tcp(&self.address, n).await?;
        let tcp_addr = tcp_acceptors[0]
            .local_addr()
            .map_err(|e| IxtrError::BindFailed {
                address: self.address.to_string(),
                source: Box::new(e),
            })?;
        self.ctx.logger.log(
            LogRecord::new(LogLevel::Info, "TCP listeners started")
                .field("address", tcp_addr.to_string())
                .field("listeners", n as i64),
        );

        Ok(BoundIxtrServer {
            server: self,
            udp_transports,
            udp_addr,
            tcp_acceptors,
            tcp_addr,
        })
    }
}

/// An [`IxtrServer`] whose sockets are bound but not yet served.
pub struct BoundIxtrServer<C: Clock = RealClock> {
    server: IxtrServer<C>,
    udp_transports: Vec<UdpTransport>,
    udp_addr: SocketAddr,
    tcp_acceptors: Vec<TcpAcceptor>,
    tcp_addr: SocketAddr,
}

impl<C: Clock> BoundIxtrServer<C> {
    /// The address the UDP sockets are bound to.
    pub fn udp_addr(&self) -> SocketAddr {
        self.udp_addr
    }

    /// The address the TCP listeners are bound to.
    pub fn tcp_addr(&self) -> SocketAddr {
        self.tcp_addr
    }

    /// Drives DNS listener tasks until `shutdown` signals `true`.
    pub async fn serve(self, shutdown: watch::Receiver<bool>) {
        use tokio::task::JoinSet;

        let BoundIxtrServer {
            server,
            udp_transports,
            tcp_acceptors,
            ..
        } = self;

        let udp_in_flight = Arc::new(tokio::sync::Semaphore::new(server.udp_concurrent_max));

        let mut set = JoinSet::new();
        for (i, transport) in udp_transports.into_iter().enumerate() {
            let udp = UdpThread {
                processor: Arc::clone(&server.processor),
                transport,
                rate_limiter: Arc::clone(&server.rate_limiter),
                in_flight: Arc::clone(&udp_in_flight),
                ctx: Arc::clone(&server.ctx),
            };
            let done = udp.spawn(i, shutdown.clone());
            set.spawn(async move {
                let _ = done.await;
            });
        }
        for acceptor in tcp_acceptors {
            set.spawn(
                TcpServer {
                    processor: Arc::clone(&server.processor),
                    acceptor,
                    rate_limiter: Arc::clone(&server.rate_limiter),
                    tcp_read_timeout: server.tcp_read_timeout,
                    tcp_max_message_bytes: server.tcp_max_message_bytes,
                    budget: server.tcp_budget,
                    ctx: Arc::clone(&server.ctx),
                }
                .serve(shutdown.clone()),
            );
        }

        while set.join_next().await.is_some() {}
    }
}

/// One UDP socket and what its thread needs to serve it.
///
/// Each socket is served on its own OS thread with a single-threaded runtime.
/// A query then runs start to finish on the thread that received it, upstream
/// exchange included, so serving it never wakes another thread. The kernel
/// spreads queries across the sockets by source address (`SO_REUSEPORT`).
struct UdpThread<C: Clock> {
    processor: Arc<dyn AnyQueryProcessor>,
    transport: UdpTransport,
    rate_limiter: Arc<RateLimiter<C>>,
    in_flight: Arc<tokio::sync::Semaphore>,
    ctx: Arc<AppContext>,
}

impl<C: Clock> UdpThread<C> {
    /// Starts the thread and returns a receiver that resolves once it stops
    /// serving, after `shutdown` signals `true`.
    ///
    /// Panics if the thread or its runtime cannot be created.
    fn spawn(
        self,
        index: usize,
        shutdown: watch::Receiver<bool>,
    ) -> tokio::sync::oneshot::Receiver<()> {
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .name(format!("ixtr-udp-{index}"))
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("failed to build UDP runtime");
                rt.block_on(self.serve(shutdown));
                let _ = done_tx.send(());
            })
            .expect("failed to spawn UDP thread");
        done_rx
    }

    async fn serve(self, shutdown: watch::Receiver<bool>) {
        let transport = self
            .transport
            .into_current_runtime()
            .expect("UDP socket is not shared before its thread starts");
        UdpServer {
            processor: self.processor,
            transport,
            rate_limiter: self.rate_limiter,
            in_flight: self.in_flight,
            ctx: self.ctx,
        }
        .serve(shutdown)
        .await;
    }
}
