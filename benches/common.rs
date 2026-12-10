//! Shared helpers for all DNS server benchmarks.
//!
//! Include from a bench file with:
//!   #[path = "common.rs"]
//!   mod common;

#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::sync::Mutex;

use ixtr::config::server_config::IxtrServerConfig;
use ixtr::dns::dns_message::{DnsMessage, RecordType};
use ixtr::dns::dnssec::ValidationState;
use ixtr::dns::resolver::Resolve;
use ixtr::server::dns_server::{IxtrServer, IxtrServerOpts};
use ixtr::server::store::{DnsStore, DnsStoreMemory};
use ixtr::server::zone_registry::ZoneRegistry;
use ixtr::test_support;
use ixtr::utils::logger::{Logger, NoopLogger};
use ixtr::utils::time::RealClock;

/// Builds a multi-thread Tokio runtime with `workers` worker threads.
pub fn build_runtime(workers: usize) -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
        .expect("failed to build tokio runtime")
}

/// Returns a bench config with ephemeral port 0 and `threads` worker threads.
pub fn bench_config(threads: usize) -> IxtrServerConfig {
    use ixtr::config::server_config::{ApiConfig, ResolverConfig, TcpConfig, UdpConfig};
    IxtrServerConfig {
        udp: UdpConfig {
            bind_port: 0,
            worker_threads: threads,
            concurrent_max: 4096,
            rate_limit_per_sec: 0,
            ..UdpConfig::default()
        },
        tcp: TcpConfig {
            bind_port: 0,
            max_connections: 1000,
            ..TcpConfig::default()
        },
        api: ApiConfig {
            bind_port: 0,
            ..ApiConfig::default()
        },
        resolver: ResolverConfig::default(),
        ..IxtrServerConfig::default()
    }
}

/// Pre-seeds a store with `n` realistic A records: `bench-{i}.fake → 127.0.0.1`.
///
/// Uses `insert_record` so each cache entry holds a proper DNS response wire
/// (question + answer), matching what the server would actually return on a hit.
pub fn seed_store(n: usize) -> DnsStoreMemory<RealClock> {
    let store = DnsStoreMemory::new();
    for i in 0..n {
        store.insert_record(
            &format!("bench-{i}.fake"),
            RecordType::A,
            vec![127, 0, 0, 1],
            3600,
            ValidationState::Indeterminate,
        );
    }
    store
}

/// Builds an A-query DnsMessage and its wire representation.
pub fn make_a_query(domain: &str) -> (DnsMessage, Vec<u8>) {
    let msg = DnsMessage::query(0, domain, RecordType::A);
    let raw = msg.to_bytes();
    (msg, raw)
}

/// Builds an IxtrServer with NoopLogger and no resolver.
pub fn make_server<S: DnsStore>(config: &IxtrServerConfig, store: Arc<S>) -> IxtrServer {
    let zone_registry = Arc::new(ZoneRegistry::new(Arc::new(NoopLogger)));
    let opts = IxtrServerOpts::new(config, zone_registry)
        .with_store(store)
        .with_logger(Arc::new(NoopLogger) as Arc<dyn Logger>);
    IxtrServer::new_with_opts(opts)
}

/// Builds an IxtrServer with NoopLogger and an injected resolver.
pub fn make_server_with_resolver<S: DnsStore, R: Resolve>(
    config: &IxtrServerConfig,
    store: Arc<S>,
    resolver: Arc<R>,
) -> IxtrServer {
    let zone_registry = Arc::new(ZoneRegistry::new(Arc::new(NoopLogger)));
    let opts = IxtrServerOpts::new(config, zone_registry)
        .with_store(store)
        .with_logger(Arc::new(NoopLogger) as Arc<dyn Logger>)
        .with_resolver(resolver);
    IxtrServer::new_with_opts(opts)
}

/// Binds a UDP server and spawns dispatch loops. Returns the server's bound address.
///
/// Callers are responsible for allocating their own client socket(s).
pub fn start_udp_server(rt: &tokio::runtime::Runtime, server: IxtrServer) -> SocketAddr {
    let (udp_addr, _tcp_addr) = rt.block_on(test_support::spawn_dispatch_loops(server, 4096, 1000));
    udp_addr
}

/// Binds and serves `server` through the production listener path
/// ([`IxtrServer::serve`]): one SO_REUSEPORT socket per configured worker,
/// fastpath hits answered inline, other queries in their own tasks, replies
/// through the shared send workers. Returns the UDP address.
///
/// The server runs until the runtime is dropped. Callers are responsible for
/// allocating their own client socket(s).
pub fn start_udp_server_reuseport(rt: &tokio::runtime::Runtime, server: IxtrServer) -> SocketAddr {
    let bound = rt.block_on(server.bind()).expect("bind failed");
    let addr = bound.udp_addr();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    // Never signal shutdown: the server lives as long as the runtime.
    std::mem::forget(shutdown_tx);
    rt.spawn(bound.serve(shutdown_rx));
    addr
}

/// Binds a TCP server and spawns its dispatch loop.
///
/// Returns a persistent client connection and the server's bound address.
pub fn start_tcp_server(
    rt: &tokio::runtime::Runtime,
    server: IxtrServer,
) -> (Arc<Mutex<tokio::net::TcpStream>>, SocketAddr) {
    let (_udp_addr, tcp_addr) = rt.block_on(test_support::spawn_dispatch_loops(server, 4096, 1000));

    let stream = Arc::new(Mutex::new(
        rt.block_on(tokio::net::TcpStream::connect(tcp_addr))
            .expect("client connect failed"),
    ));
    (stream, tcp_addr)
}

/// Sends one DNS-over-TCP query on a persistent connection and returns the response.
///
/// DNS over TCP prefixes each message with a 2-byte big-endian length (RFC 1035 §4.2.2).
pub async fn tcp_roundtrip(stream: Arc<Mutex<tokio::net::TcpStream>>, query: Vec<u8>) -> Vec<u8> {
    let mut s = stream.lock().await;
    test_support::tcp_send_recv(&mut s, &query).await
}

/// Builds a cyclic query sequence for the target cache hit percentage.
///
/// Hit queries target `bench-{i}.fake` domains (pre-seeded), miss queries target
/// `miss-{i}.fake` (not seeded).  The sequence length is the smallest value that
/// gives an exact integer number of hits and misses.
///
/// Supported `hit_pct` values: 0, 25, 50, 75, 100.
pub fn make_hit_rate_queries(hit_pct: u8) -> Vec<Vec<u8>> {
    match hit_pct {
        100 => vec![DnsMessage::query(0, "bench-0.fake", RecordType::A).to_bytes()],
        75 => vec![
            DnsMessage::query(0, "bench-0.fake", RecordType::A).to_bytes(),
            DnsMessage::query(0, "bench-1.fake", RecordType::A).to_bytes(),
            DnsMessage::query(0, "bench-2.fake", RecordType::A).to_bytes(),
            DnsMessage::query(0, "miss-0.fake", RecordType::A).to_bytes(),
        ],
        50 => vec![
            DnsMessage::query(0, "bench-0.fake", RecordType::A).to_bytes(),
            DnsMessage::query(0, "miss-0.fake", RecordType::A).to_bytes(),
        ],
        25 => vec![
            DnsMessage::query(0, "bench-0.fake", RecordType::A).to_bytes(),
            DnsMessage::query(0, "miss-0.fake", RecordType::A).to_bytes(),
            DnsMessage::query(0, "miss-1.fake", RecordType::A).to_bytes(),
            DnsMessage::query(0, "miss-2.fake", RecordType::A).to_bytes(),
        ],
        0 => vec![DnsMessage::query(0, "miss-0.fake", RecordType::A).to_bytes()],
        _ => panic!("unsupported hit_pct: {hit_pct}; use 0, 25, 50, 75, or 100"),
    }
}
