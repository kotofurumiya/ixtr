use std::env;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::dns::resolver::{ForwardingResolver, Resolver, parse_upstream_addr};
use crate::utils::backoff::ExponentialBackoff;
use crate::utils::logger::{LogLevel, LogRecord, Logger};

/// Longest failure cache duration RFC 9520 §3.2 allows.
const MAX_FAILURE_CACHE_SECS: u64 = 300;

/// Reads an env var and parses it into `T`, falling back to `default`.
///
/// When `nonzero` is true, a successfully-parsed value of `T::default()` (typically zero)
/// is rejected and `default` is used instead. `on_warn` is called with a human-readable
/// message for each invalid or rejected value.
fn parse_env<T>(key: &str, default: T, nonzero: bool, on_warn: &mut impl FnMut(&str)) -> T
where
    T: std::str::FromStr + std::fmt::Display + PartialEq + Default + Copy,
    T::Err: std::fmt::Display,
{
    env::var(key)
        .ok()
        .and_then(|v| match v.parse::<T>() {
            Ok(n) if nonzero && n == T::default() => {
                on_warn(&format!("{key}=0 must be > 0, using default {default}"));
                None
            }
            Ok(n) => Some(n),
            Err(e) => {
                on_warn(&format!(
                    "{key}={v:?} is not valid, using default {default}: {e}"
                ));
                None
            }
        })
        .unwrap_or(default)
}

/// Reads an env var and parses it as a positive (> 0) integer, returning `None` when the
/// var is absent, zero, or unparseable. `on_warn` is called for invalid or rejected values.
fn parse_env_positive<T>(key: &str, on_warn: &mut impl FnMut(&str)) -> Option<T>
where
    T: std::str::FromStr + std::fmt::Display + PartialEq + Default + Copy,
    T::Err: std::fmt::Display,
{
    env::var(key).ok().and_then(|v| match v.parse::<T>() {
        Ok(n) if n == T::default() => {
            on_warn(&format!("{key}=0 must be > 0, ignoring"));
            None
        }
        Ok(n) => Some(n),
        Err(_) => {
            on_warn(&format!("{key}={v:?} is not a valid value, ignoring"));
            None
        }
    })
}

/// DNS query processing behaviour.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryConfig {
    /// Whether to allow QTYPE=ANY queries (RFC 8482 deprecated; default false).
    pub enable_any_query: bool,
}

// Explicit rather than derived: the false default is a security-relevant choice
// (RFC 8482 deprecated QTYPE=ANY to reduce amplification risk) and must remain visible.
#[allow(clippy::derivable_impls)]
impl Default for QueryConfig {
    fn default() -> Self {
        Self {
            enable_any_query: false,
        }
    }
}

impl QueryConfig {
    pub fn from_env() -> Self {
        let defaults = Self::default();
        Self {
            enable_any_query: env::var("IXTR_DNS_ENABLE_ANY_QUERY")
                .map(|v| v.to_lowercase() == "true")
                .unwrap_or(defaults.enable_any_query),
        }
    }
}

/// UDP transport settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UdpConfig {
    /// Bind host for the UDP listener (IP address or hostname).
    pub bind_host: String,
    /// Bind port for the UDP listener.
    pub bind_port: u16,
    /// Total worker threads for DNS listeners.
    pub worker_threads: usize,
    /// Maximum UDP queries processed at once outside the receive loop,
    /// across all UDP workers. Fastpath cache hits are not counted.
    pub concurrent_max: usize,
    /// Milliseconds to wait for a UDP datagram read before discarding it.
    pub read_timeout_ms: u64,
    /// Number of dedicated `send_to` worker tasks. Defaults to
    /// [`UdpConfig::default_send_workers`].
    pub send_workers: usize,
    /// Maximum queries per second accepted from a single source, an IPv4
    /// address or an IPv6 /64 (0 = disabled).
    pub rate_limit_per_sec: u32,
    /// Every Nth over-limit UDP query is answered with an empty truncated
    /// reply so the client can retry over TCP (0 = drop every over-limit query).
    pub rate_limit_slip: u32,
}

impl Default for UdpConfig {
    fn default() -> Self {
        let worker_threads = 4;
        Self {
            bind_host: "127.0.0.1".to_string(),
            bind_port: 53,
            worker_threads,
            concurrent_max: 4096,
            read_timeout_ms: 500,
            send_workers: Self::default_send_workers(worker_threads),
            rate_limit_per_sec: 100,
            rate_limit_slip: 2,
        }
    }
}

impl UdpConfig {
    /// Returns the UDP binding address as a `host:port` string.
    pub fn bind_address(&self) -> String {
        format!("{}:{}", self.bind_host, self.bind_port)
    }

    /// Returns the send worker count used when none is configured: one per
    /// worker thread.
    ///
    /// On loopback and fast links, `sendto` also runs the delivery to the
    /// receiving socket, so sending a reply costs more CPU than receiving the
    /// query. Fewer send workers than receive workers caps cache-hit
    /// throughput at what the send side can push, and replies queue in the
    /// unbounded send channels meanwhile.
    pub fn default_send_workers(worker_threads: usize) -> usize {
        worker_threads.max(1)
    }

    pub fn from_env(on_warn: &mut impl FnMut(&str)) -> Self {
        let defaults = Self::default();
        let bind_host = env::var("IXTR_DNS_BIND_HOST").unwrap_or(defaults.bind_host);
        let bind_port = parse_env("IXTR_DNS_BIND_PORT", defaults.bind_port, false, on_warn);
        let worker_threads = parse_env(
            "IXTR_DNS_MAX_THREADS",
            defaults.worker_threads,
            true,
            on_warn,
        );

        // Explicit value → clamp to minimum 1; unset/invalid → derive from worker_threads.
        let send_workers = env::var("IXTR_UDP_SEND_WORKERS")
            .ok()
            .and_then(|v| match v.parse::<usize>() {
                Ok(n) => Some(n.max(1)),
                Err(_) => {
                    on_warn(&format!(
                        "IXTR_UDP_SEND_WORKERS={v:?} is not a valid usize, using auto-calculated value"
                    ));
                    None
                }
            })
            .unwrap_or_else(|| Self::default_send_workers(worker_threads));

        Self {
            bind_host,
            bind_port,
            worker_threads,
            concurrent_max: parse_env(
                "IXTR_UDP_CONCURRENT_MAX",
                defaults.concurrent_max,
                true,
                on_warn,
            ),
            read_timeout_ms: parse_env(
                "IXTR_UDP_READ_TIMEOUT_MS",
                defaults.read_timeout_ms,
                true,
                on_warn,
            ),
            send_workers,
            rate_limit_per_sec: parse_env(
                "IXTR_DNS_RATE_LIMIT_IP_RPS",
                defaults.rate_limit_per_sec,
                false,
                on_warn,
            ),
            rate_limit_slip: parse_env(
                "IXTR_DNS_RATE_LIMIT_SLIP",
                defaults.rate_limit_slip,
                false,
                on_warn,
            ),
        }
    }
}

/// TCP transport settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TcpConfig {
    /// Bind host for the TCP listener (IP address or hostname).
    pub bind_host: String,
    /// Bind port for the TCP listener.
    pub bind_port: u16,
    /// Milliseconds to wait for a TCP read before closing the connection.
    pub read_timeout_ms: u64,
    /// Maximum simultaneous TCP connections. Extra connections are RST'd immediately.
    pub max_connections: usize,
    /// Maximum DNS message size (bytes) accepted over TCP.
    pub max_message_bytes: usize,
}

impl Default for TcpConfig {
    fn default() -> Self {
        Self {
            bind_host: "127.0.0.1".to_string(),
            bind_port: 53,
            read_timeout_ms: 500,
            max_connections: 1000,
            max_message_bytes: 4096,
        }
    }
}

impl TcpConfig {
    /// Returns the TCP binding address as a `host:port` string.
    pub fn bind_address(&self) -> String {
        format!("{}:{}", self.bind_host, self.bind_port)
    }

    pub fn from_env(udp: &UdpConfig, on_warn: &mut impl FnMut(&str)) -> Self {
        let defaults = Self::default();
        // TCP shares the bind host/port with UDP.
        Self {
            bind_host: udp.bind_host.clone(),
            bind_port: udp.bind_port,
            read_timeout_ms: parse_env(
                "IXTR_TCP_READ_TIMEOUT_MS",
                defaults.read_timeout_ms,
                true,
                on_warn,
            ),
            max_connections: parse_env(
                "IXTR_TCP_CONNECTIONS_MAX",
                defaults.max_connections,
                true,
                on_warn,
            ),
            max_message_bytes: parse_env(
                "IXTR_TCP_MESSAGE_BYTES_MAX",
                defaults.max_message_bytes,
                true,
                on_warn,
            ),
        }
    }
}

/// Selects the resolution strategy.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ResolverMode {
    /// Resolver disabled; all queries are answered from the local authoritative store only.
    #[default]
    Off,
    /// Forward all queries to a configured upstream recursive resolver (e.g. 8.8.8.8).
    Forwarding,
    /// Walk NS delegations from root hints without relying on an external recursive resolver.
    Iterative,
}

/// Upstream resolver settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolverConfig {
    /// Resolution strategy: `off` (default), `forwarding`, or `iterative`.
    pub mode: ResolverMode,
    /// Whether to cache upstream DNS responses (positive and negative, per RFC 2308).
    pub enable_cache: bool,
    /// When set, overrides how long positive upstream responses are retained in the resolver
    /// cache (seconds). `None` uses the minimum TTL from the answer records.
    /// Does not affect the TTL values returned to clients.
    pub cache_positive_ttl_override: Option<u32>,
    /// When set, overrides how long negative responses (NXDOMAIN / NODATA) are retained in
    /// the resolver cache (seconds). `None` derives the retention from the SOA minimum TTL
    /// per RFC 2308.
    /// Does not affect the TTL values returned to clients.
    pub cache_negative_ttl_override: Option<u32>,
    /// Upstream resolver addresses in priority order (e.g. ["8.8.8.8", "1.1.1.1:53"]).
    /// Only used when `mode = Forwarding`.
    pub upstreams: Vec<String>,
    /// Number of upstream UDP sockets per upstream address per worker thread.
    /// Only used when `mode = Forwarding`.
    pub socket_pool_per_thread: usize,
    /// Hard cap on total upstream sockets.
    /// Only used when `mode = Forwarding`.
    pub socket_pool_per_thread_max: usize,
    /// Source for iterative mode root hints: file path or HTTP(S) URL to an RFC 1035
    /// zone file. Required when `mode = Iterative`; read from `IXTR_RESOLVER_ROOT_HINTS_PATH`.
    pub root_hints_path: Option<String>,
    /// How long each upstream exchange waits for a reply (milliseconds).
    pub upstream_timeout_ms: u64,
    /// How long a query that failed upstream is answered with SERVFAIL without
    /// being sent upstream again, after its first failure (seconds). Each
    /// consecutive failure doubles the duration up to `failure_cache_max_secs`.
    pub failure_cache_secs: u64,
    /// Longest failure cache duration (seconds, at most 300 per RFC 9520 §3.2).
    pub failure_cache_max_secs: u64,
}

impl Default for ResolverConfig {
    fn default() -> Self {
        Self {
            mode: ResolverMode::Off,
            enable_cache: true,
            cache_positive_ttl_override: None,
            cache_negative_ttl_override: None,
            upstreams: Vec::new(),
            socket_pool_per_thread: 8,
            socket_pool_per_thread_max: usize::MAX,
            root_hints_path: None,
            upstream_timeout_ms: 5_000,
            failure_cache_secs: 5,
            failure_cache_max_secs: MAX_FAILURE_CACHE_SECS,
        }
    }
}

impl ResolverConfig {
    pub fn from_env(on_warn: &mut impl FnMut(&str)) -> Self {
        let defaults = Self::default();
        let mode = env::var("IXTR_RESOLVER_MODE")
            .ok()
            .and_then(|v| match v.to_lowercase().as_str() {
                "off" => Some(ResolverMode::Off),
                "forwarding" => Some(ResolverMode::Forwarding),
                "iterative" => Some(ResolverMode::Iterative),
                _ => {
                    on_warn(&format!(
                        "IXTR_RESOLVER_MODE={v:?} unknown, using default {:?}",
                        defaults.mode
                    ));
                    None
                }
            })
            .unwrap_or(defaults.mode);

        let upstreams: Vec<String> = env::var("IXTR_RESOLVER_UPSTREAMS")
            .map(|v| {
                v.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect()
            })
            .unwrap_or(defaults.upstreams);

        let socket_pool_per_thread = parse_env(
            "IXTR_RESOLVER_SOCKET_POOL_PER_THREAD",
            defaults.socket_pool_per_thread,
            true,
            on_warn,
        );

        let socket_pool_per_thread_max = parse_env(
            "IXTR_RESOLVER_SOCKET_POOL_MAX",
            defaults.socket_pool_per_thread_max,
            true,
            on_warn,
        );

        let root_hints_path = env::var("IXTR_RESOLVER_ROOT_HINTS_PATH")
            .ok()
            .filter(|s| !s.is_empty());

        let enable_cache = env::var("IXTR_RESOLVER_CACHE_ENABLE")
            .map(|v| v.to_lowercase() == "true")
            .unwrap_or(defaults.enable_cache);

        let upstream_timeout_ms = parse_env(
            "IXTR_RESOLVER_UPSTREAM_TIMEOUT_MS",
            defaults.upstream_timeout_ms,
            true,
            on_warn,
        );

        // RFC 9520 §3.2 bounds the failure cache duration to 1 s .. 5 min.
        let mut failure_cache_secs_within_rfc = |key: &str, default: u64| {
            let secs = parse_env(key, default, true, on_warn);
            if secs > MAX_FAILURE_CACHE_SECS {
                on_warn(&format!(
                    "{key}={secs} exceeds {MAX_FAILURE_CACHE_SECS}, using {MAX_FAILURE_CACHE_SECS}"
                ));
                MAX_FAILURE_CACHE_SECS
            } else {
                secs
            }
        };
        let failure_cache_secs = failure_cache_secs_within_rfc(
            "IXTR_RESOLVER_FAILURE_CACHE_SEC",
            defaults.failure_cache_secs,
        );
        let failure_cache_max_secs = failure_cache_secs_within_rfc(
            "IXTR_RESOLVER_FAILURE_CACHE_MAX_SEC",
            defaults.failure_cache_max_secs,
        );

        let cache_positive_ttl_override =
            parse_env_positive("IXTR_RESOLVER_CACHE_POSITIVE_TTL_SEC", on_warn);
        let cache_negative_ttl_override =
            parse_env_positive("IXTR_RESOLVER_CACHE_NEGATIVE_TTL_SEC", on_warn);

        Self {
            mode,
            enable_cache,
            cache_positive_ttl_override,
            cache_negative_ttl_override,
            upstreams,
            socket_pool_per_thread,
            socket_pool_per_thread_max,
            root_hints_path,
            upstream_timeout_ms,
            failure_cache_secs,
            failure_cache_max_secs,
        }
    }

    /// How long each upstream exchange waits for a reply.
    pub fn upstream_timeout(&self) -> Duration {
        Duration::from_millis(self.upstream_timeout_ms)
    }

    /// The schedule for how long a failed query is answered without going
    /// upstream again. A minimum above the maximum is lowered to the maximum.
    pub fn failure_backoff(&self) -> ExponentialBackoff {
        ExponentialBackoff::new(
            Duration::from_secs(self.failure_cache_secs),
            Duration::from_secs(self.failure_cache_max_secs),
        )
    }

    /// Builds a [`Resolver`] from this config if DNS resolution is enabled.
    ///
    /// Returns `None` when mode is `Off`, when iterative mode is requested (the caller
    /// must load a [`RootHintStore`] and inject the resolver via `with_resolver`), or
    /// when forwarding mode is requested but no valid upstream addresses are found.
    /// Logs warnings for conflicting or invalid settings.
    ///
    /// `worker_threads` is required for forwarding mode to size the socket pool correctly.
    pub fn build(&self, logger: &Arc<dyn Logger>, worker_threads: usize) -> Option<Arc<Resolver>> {
        if self.mode == ResolverMode::Off {
            return None;
        }

        if self.mode != ResolverMode::Forwarding && !self.upstreams.is_empty() {
            logger.log(LogRecord::new(
                LogLevel::Warn,
                "IXTR_RESOLVER_UPSTREAMS is set but resolver mode is not forwarding; upstreams will be ignored",
            ));
        }

        match self.mode {
            ResolverMode::Off => unreachable!(),
            // Iterative mode requires an explicit RootHintStore loaded by the caller and
            // injected via IxtrServerOpts::with_resolver. Return None here so that the
            // default opts do not accidentally start with an empty resolver.
            ResolverMode::Iterative => None,
            ResolverMode::Forwarding => {
                let upstreams: Vec<SocketAddr> = self
                    .upstreams
                    .iter()
                    .filter_map(|s| {
                        parse_upstream_addr(s).or_else(|| {
                            logger.log(
                                LogRecord::new(
                                    LogLevel::Warn,
                                    "invalid upstream address, skipping",
                                )
                                .field("address", s.clone()),
                            );
                            None
                        })
                    })
                    .collect();

                if upstreams.is_empty() {
                    logger.log(LogRecord::new(
                        LogLevel::Warn,
                        "DNS forwarding enabled but no valid upstream addresses configured; forwarding disabled",
                    ));
                    return None;
                }

                Some(Arc::new(Resolver::Forwarding(
                    ForwardingResolver::new(
                        upstreams,
                        self.socket_pool_per_thread,
                        self.socket_pool_per_thread_max,
                        worker_threads,
                    )
                    .with_upstream_timeout(self.upstream_timeout())
                    .with_failure_backoff(self.failure_backoff()),
                )))
            }
        }
    }
}

/// HTTP REST API settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiConfig {
    /// Whether to enable the HTTP REST API server (disabled by default).
    pub enabled: bool,
    /// The IP address or hostname to bind the HTTP REST API server to.
    pub bind_host: String,
    /// Port for the HTTP REST API server.
    pub bind_port: u16,
    /// Optional bearer token required for all API requests. None disables authentication.
    pub api_key: Option<String>,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind_host: "127.0.0.1".to_string(),
            bind_port: 8853,
            api_key: None,
        }
    }
}

impl ApiConfig {
    /// Returns the HTTP REST API binding address as a `host:port` string.
    pub fn bind_address(&self) -> String {
        format!("{}:{}", self.bind_host, self.bind_port)
    }

    pub fn from_env(on_warn: &mut impl FnMut(&str)) -> Self {
        let defaults = Self::default();
        Self {
            enabled: env::var("IXTR_API_ENABLE")
                .map(|v| v.to_lowercase() == "true")
                .unwrap_or(defaults.enabled),
            bind_host: env::var("IXTR_API_BIND_HOST").unwrap_or(defaults.bind_host),
            bind_port: parse_env("IXTR_API_BIND_PORT", defaults.bind_port, false, on_warn),
            // Empty string is treated as unset so operators can clear a previously-set key.
            api_key: env::var("IXTR_API_KEY").ok().filter(|v| !v.is_empty()),
        }
    }
}

/// Configuration for the Ixtr DNS server.
///
/// Groups all sub-configs by domain. `from_env()` assembles them from the environment;
/// callers that need defaults can use `IxtrServerConfig::default()`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IxtrServerConfig {
    /// The logging level for the server.
    pub log_level: LogLevel,
    /// DNS query processing settings.
    pub query: QueryConfig,
    /// UDP transport settings.
    pub udp: UdpConfig,
    /// TCP transport settings.
    pub tcp: TcpConfig,
    /// Upstream resolver settings.
    pub resolver: ResolverConfig,
    /// HTTP REST API settings.
    pub api: ApiConfig,
    /// Whether to cryptographically validate DNSSEC signatures on upstream responses
    /// (default true). This is an operational kill switch: set it to `false` to fall
    /// back to `NoopDnssecValidator` if a trust-anchor rollover or a bug in the
    /// validation path causes incorrect SERVFAILs.
    pub dnssec_validate: bool,
}

impl Default for IxtrServerConfig {
    fn default() -> Self {
        Self {
            log_level: LogLevel::Info,
            query: QueryConfig::default(),
            udp: UdpConfig::default(),
            tcp: TcpConfig::default(),
            resolver: ResolverConfig::default(),
            api: ApiConfig::default(),
            dnssec_validate: true,
        }
    }
}

impl IxtrServerConfig {
    /// Builds a configuration by overlaying environment variables onto the defaults.
    /// Variables are prefixed with `IXTR_`; unset variables fall back to [`Default`] values.
    /// `on_warn` is called once per invalid or unrecognized env-var value.
    pub fn from_env(mut on_warn: impl FnMut(&str)) -> Self {
        let log_level = env::var("IXTR_LOG_LEVEL")
            .ok()
            .and_then(|l| match l.to_lowercase().as_str() {
                "debug" => Some(LogLevel::Debug),
                "info" => Some(LogLevel::Info),
                "warn" => Some(LogLevel::Warn),
                "error" => Some(LogLevel::Error),
                _ => None,
            })
            .unwrap_or(LogLevel::Info);

        let udp = UdpConfig::from_env(&mut on_warn);
        // TCP shares the bind host/port from UDP so pass udp in.
        let tcp = TcpConfig::from_env(&udp, &mut on_warn);

        let dnssec_validate = env::var("IXTR_DNSSEC_VALIDATE")
            .map(|v| v.to_lowercase() != "false")
            .unwrap_or(true);

        Self {
            log_level,
            query: QueryConfig::from_env(),
            udp,
            tcp,
            resolver: ResolverConfig::from_env(&mut on_warn),
            api: ApiConfig::from_env(&mut on_warn),
            dnssec_validate,
        }
    }

    /// Returns the DNS binding address as a `host:port` string (UDP and TCP share one address).
    pub fn bind_address(&self) -> String {
        self.udp.bind_address()
    }

    /// Returns the HTTP REST API binding address as a `host:port` string.
    pub fn api_bind_address(&self) -> String {
        self.api.bind_address()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::logger::{Logger, NoopLogger};

    // Helper that sets an env var, runs `f`, then restores the previous value.
    fn with_var<F: FnOnce()>(key: &str, val: &str, f: F) {
        let prev = env::var(key).ok();
        unsafe { env::set_var(key, val) };
        f();
        match prev {
            Some(v) => unsafe { env::set_var(key, v) },
            None => unsafe { env::remove_var(key) },
        }
    }

    #[test]
    fn default_returns_hardcoded_values() {
        let c = IxtrServerConfig::default();
        assert_eq!(c.udp.bind_host, "127.0.0.1");
        assert_eq!(c.udp.bind_port, 53);
        assert_eq!(c.tcp.bind_port, 53);
        assert_eq!(c.log_level, LogLevel::Info);
        assert_eq!(c.resolver.mode, ResolverMode::Off);
        assert!(c.resolver.enable_cache);
        assert!(!c.query.enable_any_query);
        assert!(c.api.api_key.is_none());
        assert!(c.dnssec_validate);
    }

    #[test]
    fn bind_address_formats_host_and_port() {
        let mut c = IxtrServerConfig::default();
        c.udp.bind_host = "0.0.0.0".to_string();
        c.udp.bind_port = 1553;
        assert_eq!(c.bind_address(), "0.0.0.0:1553");
    }

    #[test]
    fn udp_send_workers_default_to_one_per_worker_thread() {
        let c = IxtrServerConfig::default();
        assert_eq!(c.udp.send_workers, c.udp.worker_threads);
        assert_eq!(UdpConfig::default_send_workers(8), 8);
        assert_eq!(UdpConfig::default_send_workers(0), 1);
    }

    #[test]
    fn from_env_overrides() {
        // IXTR_DNS_BIND_HOST
        with_var("IXTR_DNS_BIND_HOST", "0.0.0.0", || {
            assert_eq!(IxtrServerConfig::from_env(|_| {}).udp.bind_host, "0.0.0.0");
            assert_eq!(IxtrServerConfig::from_env(|_| {}).tcp.bind_host, "0.0.0.0");
        });

        // IXTR_DNS_BIND_PORT - valid
        with_var("IXTR_DNS_BIND_PORT", "1553", || {
            assert_eq!(IxtrServerConfig::from_env(|_| {}).udp.bind_port, 1553);
            assert_eq!(IxtrServerConfig::from_env(|_| {}).tcp.bind_port, 1553);
        });

        // IXTR_DNS_BIND_PORT - invalid value falls back to default
        with_var("IXTR_DNS_BIND_PORT", "not_a_port", || {
            assert_eq!(IxtrServerConfig::from_env(|_| {}).udp.bind_port, 53);
        });

        // IXTR_LOG_LEVEL - each valid variant, including mixed case
        for (input, expected) in [
            ("debug", LogLevel::Debug),
            ("DEBUG", LogLevel::Debug),
            ("info", LogLevel::Info),
            ("warn", LogLevel::Warn),
            ("error", LogLevel::Error),
        ] {
            with_var("IXTR_LOG_LEVEL", input, || {
                assert_eq!(
                    IxtrServerConfig::from_env(|_| {}).log_level,
                    expected,
                    "input: {input}"
                );
            });
        }

        // IXTR_LOG_LEVEL - unknown value falls back to default
        with_var("IXTR_LOG_LEVEL", "verbose", || {
            assert_eq!(IxtrServerConfig::from_env(|_| {}).log_level, LogLevel::Info);
        });

        // IXTR_RESOLVER_MODE - each valid variant
        for (input, expected) in [
            ("off", ResolverMode::Off),
            ("Off", ResolverMode::Off),
            ("OFF", ResolverMode::Off),
            ("forwarding", ResolverMode::Forwarding),
            ("FORWARDING", ResolverMode::Forwarding),
            ("iterative", ResolverMode::Iterative),
            ("ITERATIVE", ResolverMode::Iterative),
        ] {
            with_var("IXTR_RESOLVER_MODE", input, || {
                assert_eq!(
                    IxtrServerConfig::from_env(|_| {}).resolver.mode,
                    expected,
                    "input: {input}"
                );
            });
        }

        // IXTR_RESOLVER_MODE - unknown value falls back to default (Off)
        with_var("IXTR_RESOLVER_MODE", "recursive", || {
            assert_eq!(
                IxtrServerConfig::from_env(|_| {}).resolver.mode,
                ResolverMode::Off
            );
        });

        // IXTR_RESOLVER_CACHE_ENABLE - true variant
        with_var("IXTR_RESOLVER_CACHE_ENABLE", "true", || {
            assert!(IxtrServerConfig::from_env(|_| {}).resolver.enable_cache);
        });
        // IXTR_RESOLVER_CACHE_ENABLE - false variant (overrides default true)
        with_var("IXTR_RESOLVER_CACHE_ENABLE", "false", || {
            assert!(!IxtrServerConfig::from_env(|_| {}).resolver.enable_cache);
        });

        // IXTR_RESOLVER_CACHE_POSITIVE_TTL_SEC - valid positive value
        with_var("IXTR_RESOLVER_CACHE_POSITIVE_TTL_SEC", "300", || {
            assert_eq!(
                IxtrServerConfig::from_env(|_| {})
                    .resolver
                    .cache_positive_ttl_override,
                Some(300)
            );
        });
        // IXTR_RESOLVER_CACHE_POSITIVE_TTL_SEC - zero is rejected, falls back to None
        with_var("IXTR_RESOLVER_CACHE_POSITIVE_TTL_SEC", "0", || {
            assert!(
                IxtrServerConfig::from_env(|_| {})
                    .resolver
                    .cache_positive_ttl_override
                    .is_none()
            );
        });
        // IXTR_RESOLVER_CACHE_POSITIVE_TTL_SEC - invalid value falls back to None
        with_var(
            "IXTR_RESOLVER_CACHE_POSITIVE_TTL_SEC",
            "not_a_number",
            || {
                assert!(
                    IxtrServerConfig::from_env(|_| {})
                        .resolver
                        .cache_positive_ttl_override
                        .is_none()
                );
            },
        );

        // IXTR_RESOLVER_CACHE_NEGATIVE_TTL_SEC - valid positive value
        with_var("IXTR_RESOLVER_CACHE_NEGATIVE_TTL_SEC", "60", || {
            assert_eq!(
                IxtrServerConfig::from_env(|_| {})
                    .resolver
                    .cache_negative_ttl_override,
                Some(60)
            );
        });
        // IXTR_RESOLVER_CACHE_NEGATIVE_TTL_SEC - zero is rejected, falls back to None
        with_var("IXTR_RESOLVER_CACHE_NEGATIVE_TTL_SEC", "0", || {
            assert!(
                IxtrServerConfig::from_env(|_| {})
                    .resolver
                    .cache_negative_ttl_override
                    .is_none()
            );
        });
        // IXTR_RESOLVER_CACHE_NEGATIVE_TTL_SEC - invalid value falls back to None
        with_var(
            "IXTR_RESOLVER_CACHE_NEGATIVE_TTL_SEC",
            "not_a_number",
            || {
                assert!(
                    IxtrServerConfig::from_env(|_| {})
                        .resolver
                        .cache_negative_ttl_override
                        .is_none()
                );
            },
        );

        // IXTR_RESOLVER_UPSTREAM_TIMEOUT_MS: valid value, and zero falls back to the default
        with_var("IXTR_RESOLVER_UPSTREAM_TIMEOUT_MS", "1500", || {
            let resolver = IxtrServerConfig::from_env(|_| {}).resolver;
            assert_eq!(resolver.upstream_timeout(), Duration::from_millis(1500));
        });
        with_var("IXTR_RESOLVER_UPSTREAM_TIMEOUT_MS", "0", || {
            let resolver = IxtrServerConfig::from_env(|_| {}).resolver;
            assert_eq!(resolver.upstream_timeout(), Duration::from_secs(5));
        });

        // IXTR_RESOLVER_FAILURE_CACHE_SEC and _MAX_SEC: valid values, zero falls
        // back to the default, and values above RFC 9520's 5 minutes are capped
        for (min_input, max_input, expected_min, expected_max) in [
            ("30", "120", 30, 120),
            ("0", "0", 5, 300),
            ("3600", "3600", 300, 300),
        ] {
            with_var("IXTR_RESOLVER_FAILURE_CACHE_SEC", min_input, || {
                with_var("IXTR_RESOLVER_FAILURE_CACHE_MAX_SEC", max_input, || {
                    let backoff = IxtrServerConfig::from_env(|_| {})
                        .resolver
                        .failure_backoff();
                    assert_eq!(
                        (backoff.initial(), backoff.max()),
                        (
                            Duration::from_secs(expected_min),
                            Duration::from_secs(expected_max)
                        ),
                        "input: {min_input}, {max_input}"
                    );
                });
            });
        }

        // IXTR_TCP_CONNECTIONS_MAX - valid and invalid
        with_var("IXTR_TCP_CONNECTIONS_MAX", "500", || {
            assert_eq!(IxtrServerConfig::from_env(|_| {}).tcp.max_connections, 500);
        });
        with_var("IXTR_TCP_CONNECTIONS_MAX", "0", || {
            assert_eq!(IxtrServerConfig::from_env(|_| {}).tcp.max_connections, 1000);
        });

        // IXTR_UDP_CONCURRENT_MAX
        with_var("IXTR_UDP_CONCURRENT_MAX", "2048", || {
            assert_eq!(IxtrServerConfig::from_env(|_| {}).udp.concurrent_max, 2048);
        });

        // IXTR_TCP_READ_TIMEOUT_MS
        with_var("IXTR_TCP_READ_TIMEOUT_MS", "3000", || {
            assert_eq!(IxtrServerConfig::from_env(|_| {}).tcp.read_timeout_ms, 3000);
        });

        // IXTR_TCP_MESSAGE_BYTES_MAX
        with_var("IXTR_TCP_MESSAGE_BYTES_MAX", "8192", || {
            assert_eq!(
                IxtrServerConfig::from_env(|_| {}).tcp.max_message_bytes,
                8192
            );
        });

        // IXTR_DNS_RATE_LIMIT_IP_RPS - zero is valid (disabled)
        with_var("IXTR_DNS_RATE_LIMIT_IP_RPS", "0", || {
            assert_eq!(IxtrServerConfig::from_env(|_| {}).udp.rate_limit_per_sec, 0);
        });
        with_var("IXTR_DNS_RATE_LIMIT_IP_RPS", "50", || {
            assert_eq!(
                IxtrServerConfig::from_env(|_| {}).udp.rate_limit_per_sec,
                50
            );
        });

        // IXTR_DNS_RATE_LIMIT_SLIP: default 2, zero is valid (always drop)
        assert_eq!(IxtrServerConfig::default().udp.rate_limit_slip, 2);
        for (input, expected) in [("0", 0), ("5", 5)] {
            with_var("IXTR_DNS_RATE_LIMIT_SLIP", input, || {
                assert_eq!(
                    IxtrServerConfig::from_env(|_| {}).udp.rate_limit_slip,
                    expected
                );
            });
        }

        // IXTR_DNS_ENABLE_ANY_QUERY - true enables, anything else stays false
        with_var("IXTR_DNS_ENABLE_ANY_QUERY", "true", || {
            assert!(IxtrServerConfig::from_env(|_| {}).query.enable_any_query);
        });
        with_var("IXTR_DNS_ENABLE_ANY_QUERY", "false", || {
            assert!(!IxtrServerConfig::from_env(|_| {}).query.enable_any_query);
        });

        // IXTR_UDP_SEND_WORKERS - explicit positive value used as-is
        with_var("IXTR_UDP_SEND_WORKERS", "4", || {
            assert_eq!(IxtrServerConfig::from_env(|_| {}).udp.send_workers, 4);
        });
        // IXTR_UDP_SEND_WORKERS - explicit 0 clamped to 1
        with_var("IXTR_UDP_SEND_WORKERS", "0", || {
            assert_eq!(IxtrServerConfig::from_env(|_| {}).udp.send_workers, 1);
        });
        // IXTR_UDP_SEND_WORKERS - invalid value falls back to one per worker thread
        with_var("IXTR_UDP_SEND_WORKERS", "not_a_number", || {
            let c = IxtrServerConfig::from_env(|_| {});
            assert_eq!(c.udp.send_workers, c.udp.worker_threads);
        });

        // IXTR_API_KEY - set value is stored
        with_var("IXTR_API_KEY", "secret-token", || {
            assert_eq!(
                IxtrServerConfig::from_env(|_| {}).api.api_key.as_deref(),
                Some("secret-token")
            );
        });
        // IXTR_API_KEY - empty string treated as unset → None
        with_var("IXTR_API_KEY", "", || {
            assert!(IxtrServerConfig::from_env(|_| {}).api.api_key.is_none());
        });

        // IXTR_RESOLVER_ROOT_HINTS_PATH - set path is stored
        with_var("IXTR_RESOLVER_ROOT_HINTS_PATH", "/etc/named.root", || {
            assert_eq!(
                IxtrServerConfig::from_env(|_| {})
                    .resolver
                    .root_hints_path
                    .as_deref(),
                Some("/etc/named.root")
            );
        });
        // IXTR_RESOLVER_ROOT_HINTS_PATH - empty string treated as unset → None
        with_var("IXTR_RESOLVER_ROOT_HINTS_PATH", "", || {
            assert!(
                IxtrServerConfig::from_env(|_| {})
                    .resolver
                    .root_hints_path
                    .is_none()
            );
        });

        // IXTR_DNSSEC_VALIDATE - explicit false disables validation
        with_var("IXTR_DNSSEC_VALIDATE", "false", || {
            assert!(!IxtrServerConfig::from_env(|_| {}).dnssec_validate);
        });
        // IXTR_DNSSEC_VALIDATE - explicit true (redundant with default, but must parse)
        with_var("IXTR_DNSSEC_VALIDATE", "true", || {
            assert!(IxtrServerConfig::from_env(|_| {}).dnssec_validate);
        });
        // IXTR_DNSSEC_VALIDATE - unset defaults to true
        unsafe { env::remove_var("IXTR_DNSSEC_VALIDATE") };
        assert!(IxtrServerConfig::from_env(|_| {}).dnssec_validate);
    }

    #[test]
    fn build_returns_none_for_off_mode() {
        let config = ResolverConfig::default();
        assert!(
            config
                .build(&(Arc::new(NoopLogger) as Arc<dyn Logger>), 4)
                .is_none()
        );
    }

    #[test]
    fn build_returns_none_for_iterative_mode() {
        // Iterative mode requires explicit RootHintStore injection; build() returns None.
        let config = ResolverConfig {
            mode: ResolverMode::Iterative,
            root_hints_path: Some("/etc/named.root".into()),
            ..ResolverConfig::default()
        };
        assert!(
            config
                .build(&(Arc::new(NoopLogger) as Arc<dyn Logger>), 4)
                .is_none()
        );
    }

    #[test]
    fn build_returns_none_for_forwarding_with_no_upstreams() {
        let config = ResolverConfig {
            mode: ResolverMode::Forwarding,
            upstreams: vec![],
            ..ResolverConfig::default()
        };
        assert!(
            config
                .build(&(Arc::new(NoopLogger) as Arc<dyn Logger>), 4)
                .is_none()
        );
    }

    #[test]
    fn build_returns_resolver_for_forwarding_with_valid_upstream() {
        let config = ResolverConfig {
            mode: ResolverMode::Forwarding,
            upstreams: vec!["8.8.8.8:53".into()],
            ..ResolverConfig::default()
        };
        assert!(
            config
                .build(&(Arc::new(NoopLogger) as Arc<dyn Logger>), 4)
                .is_some()
        );
    }
}
