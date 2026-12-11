//! Shared test infrastructure for service e2e tests.
//!
//! The API server always requires a Bearer token (api_key=None rejects all
//! requests by design). Tests use `TEST_API_KEY` as the shared key and pass
//! it to both the server and the client config.

#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::Arc;

use ixtr::apiserver::api_server::{ApiServer, ApiServerOpts};
use ixtr::apiserver::service_registry::ServiceRegistry;
use ixtr::config::server_config::{ApiConfig, IxtrServerConfig, TcpConfig, UdpConfig};
use ixtr::config::service_config::IxtrServiceConfig;
use ixtr::server::store::{DnsStoreConfig, DnsStoreMemory};
use ixtr::server::zone_registry::ZoneRegistry;
use ixtr::test_support;
use ixtr::utils::logger::NoopLogger;
use ixtr::utils::time::{Clock, FakeClock, RealClock};
use tokio::sync::watch;

/// Default API key used by tests. Chosen to be a valid non-empty token.
pub const TEST_API_KEY: &str = "test-api-key";

/// A running test API server.
///
/// Generic over the clock implementation so the same struct serves both real-time
/// (`TestApiServer<RealClock>`) and time-controlled (`TestApiServer<FakeClock>`)
/// tests. For `FakeClock`, advance time with `srv.clock.set(millis)`.
///
/// `RealClock` is a zero-sized type, so `TestApiServer<RealClock>` carries no
/// overhead from the unused `clock` field.
pub struct TestApiServer<C: Clock = RealClock> {
    pub addr: SocketAddr,
    pub store: Arc<DnsStoreMemory<C>>,
    pub service_registry: Arc<ServiceRegistry>,
    pub clock: C,
    shutdown: watch::Sender<bool>,
}

impl<C: Clock> Drop for TestApiServer<C> {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
    }
}

fn test_server_config() -> IxtrServerConfig {
    IxtrServerConfig {
        udp: UdpConfig {
            bind_port: 0,
            rate_limit_per_sec: 0,
            ..UdpConfig::default()
        },
        tcp: TcpConfig {
            bind_port: 0,
            ..TcpConfig::default()
        },
        api: ApiConfig {
            bind_port: 0,
            ..ApiConfig::default()
        },
        ..IxtrServerConfig::default()
    }
}

/// Starts an API server protected by `TEST_API_KEY`.
pub async fn spawn() -> TestApiServer<RealClock> {
    spawn_with_key(TEST_API_KEY).await
}

/// Starts an API server that requires the given Bearer token on all requests.
pub async fn spawn_with_key(api_key: &str) -> TestApiServer<RealClock> {
    let store = Arc::new(DnsStoreMemory::new());
    let config = test_server_config();
    let opts = ApiServerOpts::new(&config, Arc::new(ZoneRegistry::new(Arc::new(NoopLogger))))
        .with_store(Arc::clone(&store))
        .with_api_key(Some(api_key.to_string()));
    let service_registry = opts.service_registry();
    let server = ApiServer::new_with_opts(opts);
    let (addr, shutdown) = test_support::spawn_api_server(server).await;
    TestApiServer {
        addr,
        store,
        service_registry,
        clock: RealClock,
        shutdown,
    }
}

/// Starts an API server whose clock is fully controlled by the caller.
///
/// Both the DNS store and the service handler share the same `FakeClock`
/// instance, so `srv.clock.set(millis)` affects both TTL expiry and
/// `last_renewed_at` timestamps recorded by the register handler.
///
/// Passing `start_millis = 0` is common for tests that measure relative time.
pub async fn spawn_with_fake_clock(start_millis: u64) -> TestApiServer<FakeClock> {
    let clock = FakeClock::new(start_millis);
    let store = Arc::new(DnsStoreMemory::with_config(DnsStoreConfig {
        clock: clock.clone(),
        max_bytes: 1024 * 1024,
    }));
    let config = test_server_config();
    let opts = ApiServerOpts::new(&config, Arc::new(ZoneRegistry::new(Arc::new(NoopLogger))))
        .with_store(Arc::clone(&store))
        .with_clock(Arc::new(clock.clone()))
        .with_api_key(Some(TEST_API_KEY.to_string()));
    let service_registry = opts.service_registry();
    let server = ApiServer::new_with_opts(opts);
    let (addr, shutdown) = test_support::spawn_api_server(server).await;
    TestApiServer {
        addr,
        store,
        service_registry,
        clock,
        shutdown,
    }
}

/// Instance id used by every test registration, so assertions can look up a
/// known instance instead of guessing the server-generated random one.
pub const TEST_INSTANCE_ID: &str = "test-instance";

/// Builds a minimal `IxtrServiceConfig` pointing at the given server address.
///
/// The caller is responsible for setting `.with_api_key()` to match the server.
/// Uses `TEST_INSTANCE_ID` as a fixed instance id so repeated registrations
/// renew the same instance instead of creating a new one each time.
pub fn service_config(addr: SocketAddr, name: &str, zone: &str) -> IxtrServiceConfig {
    IxtrServiceConfig::default()
        .with_api_url(format!("http://{addr}"))
        .with_name(name)
        .with_zone(zone)
        .with_instance_id(Some(TEST_INSTANCE_ID.to_string()))
}

/// Like `service_config` but pre-fills `TEST_API_KEY` as the Bearer token.
pub fn authed_service_config(addr: SocketAddr, name: &str, zone: &str) -> IxtrServiceConfig {
    service_config(addr, name, zone).with_api_key(Some(TEST_API_KEY.to_string()))
}

/// Builds the fully qualified domain for a zone-relative service name, mirroring
/// `apiserver::handlers::services::domain_for`.
pub fn domain_for(zone: &str, name: &str) -> String {
    if name == "@" {
        zone.to_string()
    } else {
        format!("{name}.{zone}")
    }
}
