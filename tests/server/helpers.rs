//! Shared test infrastructure for integration tests.
//!
//! Include from a test file with:
//!   mod helpers;
//!
//! Cargo compiles this file as an empty integration-test binary (0 tests), which
//! is intentional - the helpers are only useful when included as a module.

#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio::sync::watch;

use ixtr::config::server_config::{IxtrServerConfig, TcpConfig, UdpConfig};
use ixtr::dns::dns_message::{
    DnsHeader, DnsMessage, DnsQuestion, DnsResourceRecord, Domain, RecordClass, RecordType,
};
use ixtr::dns::dnssec::validator::DnssecValidator;
use ixtr::dns::resolver::{NoopResolver, Resolve};
use ixtr::server::dns_server::{IxtrServer, IxtrServerOpts};
use ixtr::server::store::{DnsStore, DnsStoreMemory};
use ixtr::server::zone_registry::ZoneRegistry;
use ixtr::test_support;
use ixtr::utils::logger::NoopLogger;
use ixtr::utils::time::RealClock;

/// A running test server with both UDP and TCP bound to ephemeral ports.
pub struct TestServer {
    pub udp_addr: SocketAddr,
    pub tcp_addr: SocketAddr,
    pub store: Arc<DnsStoreMemory<RealClock>>,
}

/// Starts a non-recursive server backed by `store` and authoritative for zones in
/// `zone_registry`, so tests can exercise zone-boundary NXDOMAIN/NODATA behavior.
pub async fn spawn_with_zone_registry(
    store: Arc<DnsStoreMemory<RealClock>>,
    zone_registry: Arc<ZoneRegistry>,
) -> TestServer {
    let config = test_config();
    let opts = IxtrServerOpts::new(&config, zone_registry)
        .with_store(Arc::clone(&store))
        .with_logger(Arc::new(NoopLogger));
    let server = IxtrServer::new_with_opts(opts);
    let (udp_addr, tcp_addr) = test_support::spawn_dispatch_loops(
        server,
        config.udp.concurrent_max,
        config.tcp.max_connections,
    )
    .await;
    TestServer {
        udp_addr,
        tcp_addr,
        store,
    }
}

/// Base config for all tests: ephemeral port 0, rate limiting disabled.
pub fn test_config() -> IxtrServerConfig {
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
        ..IxtrServerConfig::default()
    }
}

/// Starts a non-recursive server backed by a new empty store.
pub async fn spawn_non_recursive() -> TestServer {
    let store = Arc::new(DnsStoreMemory::new());
    spawn_with_config(test_config(), store).await
}

/// Starts a non-recursive server backed by the provided store.
pub async fn spawn_non_recursive_with_store(store: Arc<DnsStoreMemory<RealClock>>) -> TestServer {
    spawn_with_config(test_config(), store).await
}

/// Starts a server with a NoopResolver (has_resolver=true) backed by a new empty store.
///
/// Use this when the test pre-populates the cache and needs the server to set AD=1 for
/// Secure entries, but does not need real upstream forwarding.
pub async fn spawn_with_noop_resolver() -> TestServer {
    let store = Arc::new(DnsStoreMemory::new());
    spawn_with_resolver(store, Arc::new(NoopResolver)).await
}

/// Starts a server with a NoopResolver backed by the provided store.
pub async fn spawn_with_noop_resolver_and_store(
    store: Arc<DnsStoreMemory<RealClock>>,
) -> TestServer {
    spawn_with_resolver(store, Arc::new(NoopResolver)).await
}

/// Starts a server with the injected resolver (recursive mode), backed by a `RealClock` store.
pub async fn spawn_with_resolver<R: Resolve>(
    store: Arc<DnsStoreMemory<RealClock>>,
    resolver: Arc<R>,
) -> TestServer {
    let config = test_config();
    let opts = IxtrServerOpts::new(&config, Arc::new(ZoneRegistry::new(Arc::new(NoopLogger))))
        .with_store(Arc::clone(&store))
        .with_logger(Arc::new(NoopLogger))
        .with_resolver(resolver);
    let server = IxtrServer::new_with_opts(opts);
    let (udp_addr, tcp_addr) = test_support::spawn_dispatch_loops(
        server,
        config.udp.concurrent_max,
        config.tcp.max_connections,
    )
    .await;
    TestServer {
        udp_addr,
        tcp_addr,
        store,
    }
}

/// A server running the production UDP and TCP listeners, which serve
/// positive cache hits through the UDP fastpath that [`TestServer`] bypasses.
/// The listeners stop when this value is dropped.
pub struct ListenerServer {
    pub udp_addr: SocketAddr,
    pub tcp_addr: SocketAddr,
    shutdown: watch::Sender<bool>,
}

impl Drop for ListenerServer {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
    }
}

/// Starts the production listeners with the injected resolver (recursive
/// mode), backed by `store`.
pub async fn spawn_listener_with_resolver<R: Resolve>(
    store: Arc<DnsStoreMemory<RealClock>>,
    resolver: Arc<R>,
) -> ListenerServer {
    let config = test_config();
    let opts = IxtrServerOpts::new(&config, Arc::new(ZoneRegistry::new(Arc::new(NoopLogger))))
        .with_store(store)
        .with_logger(Arc::new(NoopLogger))
        .with_resolver(resolver);
    let bound = IxtrServer::new_with_opts(opts)
        .bind()
        .await
        .expect("failed to bind DNS listeners");
    let (udp_addr, tcp_addr) = (bound.udp_addr(), bound.tcp_addr());
    let (shutdown, shutdown_rx) = watch::channel(false);
    tokio::spawn(bound.serve(shutdown_rx));
    ListenerServer {
        udp_addr,
        tcp_addr,
        shutdown,
    }
}

/// Starts a server with an injected resolver and DNSSEC validator.
pub async fn spawn_with_resolver_and_validator<R: Resolve, V: DnssecValidator>(
    store: Arc<DnsStoreMemory<RealClock>>,
    resolver: Arc<R>,
    validator: Arc<V>,
) -> TestServer {
    let config = test_config();
    let opts = IxtrServerOpts::new(&config, Arc::new(ZoneRegistry::new(Arc::new(NoopLogger))))
        .with_store(Arc::clone(&store))
        .with_logger(Arc::new(NoopLogger))
        .with_resolver(resolver)
        .with_validator(validator);
    let server = IxtrServer::new_with_opts(opts);
    let (udp_addr, tcp_addr) = test_support::spawn_dispatch_loops(
        server,
        config.udp.concurrent_max,
        config.tcp.max_connections,
    )
    .await;
    TestServer {
        udp_addr,
        tcp_addr,
        store,
    }
}

/// Starts a server backed by any `DnsStore` implementation and an optional resolver.
///
/// Use this variant when you need a non-`RealClock` store (e.g. `FakeClock` for TTL tests).
/// Returns only the bound socket addresses; the caller retains their own `Arc` to the store.
pub async fn spawn_with_store_and_resolver<S: DnsStore, R: Resolve>(
    store: Arc<S>,
    resolver: Arc<R>,
) -> (SocketAddr, SocketAddr) {
    let config = test_config();
    let opts = IxtrServerOpts::new(&config, Arc::new(ZoneRegistry::new(Arc::new(NoopLogger))))
        .with_store(store)
        .with_logger(Arc::new(NoopLogger))
        .with_resolver(resolver);
    let server = IxtrServer::new_with_opts(opts);
    let (udp_addr, tcp_addr) = test_support::spawn_dispatch_loops(
        server,
        config.udp.concurrent_max,
        config.tcp.max_connections,
    )
    .await;
    (udp_addr, tcp_addr)
}

/// Starts a server with a fully custom config and store (no resolver).
///
/// Mirrors the production dispatch pattern from `main.rs`.
pub async fn spawn_with_config(
    config: IxtrServerConfig,
    store: Arc<DnsStoreMemory<RealClock>>,
) -> TestServer {
    let opts = IxtrServerOpts::new(&config, Arc::new(ZoneRegistry::new(Arc::new(NoopLogger))))
        .with_store(Arc::clone(&store))
        .with_logger(Arc::new(NoopLogger));
    let server = IxtrServer::new_with_opts(opts);
    let (udp_addr, tcp_addr) = test_support::spawn_dispatch_loops(
        server,
        config.udp.concurrent_max,
        config.tcp.max_connections,
    )
    .await;

    TestServer {
        udp_addr,
        tcp_addr,
        store,
    }
}

/// Builds an EDNS(0) query that advertises the given UDP payload size via an OPT record.
///
/// The OPT record uses the CLASS field to carry the client's buffer size (RFC 6891 §6.1.2).
pub fn build_edns_query(id: u16, domain: &str, qtype: RecordType, payload_size: u16) -> Vec<u8> {
    let name = Domain::new(domain);
    let question = DnsQuestion {
        size: name.wire_len() + 4,
        name,
        record_type: qtype,
        record_class: RecordClass::IN,
    };
    // OPT pseudo-RR: root name (1 byte) + TYPE(2) + CLASS=payload_size(2) + TTL(4) + RDLENGTH(2).
    let opt = DnsResourceRecord {
        name: Domain::new(""),
        record_type: RecordType::OPT,
        record_class: RecordClass::Unknown(payload_size),
        ttl: 0,
        rdata_length: 0,
        rdata: vec![],
        size: 1 + 2 + 2 + 4 + 2, // 11 bytes total
    };
    let mut header = DnsHeader::new();
    header.id = id;
    header.question_count = 1;
    header.additional_count = 1;
    DnsMessage {
        header,
        questions: vec![question],
        answers: vec![],
        authority: vec![],
        additional: vec![opt],
    }
    .to_bytes()
}

/// Builds a query with arbitrary header mutations applied before serialization.
///
/// Used for edge-case and RFC compliance tests that need non-standard header fields
/// (e.g. QR=1, unusual opcodes, non-default flags).
pub fn build_custom_query(
    id: u16,
    domain: &str,
    qtype: RecordType,
    mutate: impl FnOnce(&mut DnsHeader),
) -> Vec<u8> {
    let name = Domain::new(domain);
    let question = DnsQuestion {
        size: name.wire_len() + 4,
        name,
        record_type: qtype,
        record_class: RecordClass::IN,
    };
    let mut header = DnsHeader::new();
    header.id = id;
    header.question_count = 1;
    mutate(&mut header);
    DnsMessage {
        header,
        questions: vec![question],
        answers: vec![],
        authority: vec![],
        additional: vec![],
    }
    .to_bytes()
}

/// Sends a UDP query and returns the response, panicking on timeout (500 ms).
pub async fn udp_query(server_addr: SocketAddr, query: &[u8]) -> Vec<u8> {
    test_support::udp_send_recv(server_addr, query, 500)
        .await
        .expect("UDP query timed out after 500 ms")
}

/// Sends a UDP query and returns `None` if no response arrives within `timeout_ms`.
pub async fn udp_query_timeout(
    server_addr: SocketAddr,
    query: &[u8],
    timeout_ms: u64,
) -> Option<Vec<u8>> {
    test_support::udp_send_recv(server_addr, query, timeout_ms).await
}

/// Opens a new TCP connection, sends one query (RFC 1035 §4.2.2 framing), and reads
/// the response. The connection is closed after the exchange.
pub async fn tcp_query(server_addr: SocketAddr, query: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(server_addr)
        .await
        .expect("TCP connect failed");
    tcp_query_on(&mut stream, query).await
}

/// Sends a query and reads the response on an existing TCP stream.
///
/// Useful for testing multi-message connections or inspecting connection-level
/// behaviour (keepalive, timeout) without re-connecting.
pub async fn tcp_query_on(stream: &mut TcpStream, query: &[u8]) -> Vec<u8> {
    test_support::tcp_send_recv(stream, query).await
}
