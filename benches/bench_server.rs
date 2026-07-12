//! End-to-end DNS server benchmarks - real UDP/TCP socket round-trips.
//!
//! Measures E2E latency across the full cache-hit spectrum for UDP/TCP.
//! All UDP benchmarks use SO_REUSEPORT (the production code path) and are run at
//! both workers=1 (minimum latency baseline) and workers=4 (production-like setup).
//!
//! Naming: server/{transport}/{scenario}/{dimension}
//!   - transport : udp | tcp
//!   - scenario  : cache_hit_{0..100} | forward
//!   - dimension : workers=N, recursive=on|off, latency=Xms, dns_api_coexistence
//!
//! Run with:
//!   cargo bench --bench bench_server
//!   cargo bench --bench bench_server -- --test  # smoke

#[path = "common.rs"]
mod common;

use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use tokio::net::UdpSocket;

use ixtr::dns::dns_message::DnsMessage;
use ixtr::dns::resolver::FakeResolver;
use ixtr::server::store::DnsStoreMemory;
use ixtr::server::zone_registry::ZoneRegistry;
use ixtr::utils::logger::NoopLogger;

use common::{
    bench_config, build_runtime, make_a_query, make_hit_rate_queries, make_server,
    make_server_with_resolver, seed_store, start_tcp_server, start_udp_server_reuseport,
    tcp_roundtrip,
};

/// UDP benchmarks without recursive resolution for a given worker count.
///
/// Uses SO_REUSEPORT (production code path) to exercise the real send-worker
/// architecture. Covers the full hit/miss spectrum (0/25/50/75/100 %).
fn bench_udp_no_resolver(c: &mut Criterion, workers: usize) {
    let rt = build_runtime(workers);
    let config = bench_config(workers);

    let (_, hit_raw) = make_a_query("bench-0.fake");
    let (_, miss_raw) = make_a_query("miss.fake");

    for (hit_pct, queries) in [
        (100u8, vec![hit_raw.clone()]),
        (75, make_hit_rate_queries(75)),
        (50, make_hit_rate_queries(50)),
        (25, make_hit_rate_queries(25)),
        (0, vec![miss_raw.clone()]),
    ] {
        let store = if hit_pct == 0 {
            Arc::new(DnsStoreMemory::new())
        } else {
            Arc::new(seed_store(100))
        };
        let addr = start_udp_server_reuseport(
            &rt,
            make_server(&config, store),
            workers,
            config.udp.read_timeout_ms,
        );
        let client = Arc::new(
            rt.block_on(UdpSocket::bind("127.0.0.1:0"))
                .expect("client bind failed"),
        );
        let n = queries.len();

        let mut g = c.benchmark_group(format!("server/udp/cache_hit_{hit_pct}/workers={workers}"));
        g.throughput(Throughput::Elements(1));
        g.measurement_time(Duration::from_secs(5));
        g.sample_size(200);
        let counter = Arc::new(AtomicUsize::new(0));
        g.bench_function("run", |b| {
            let (sock, qs) = (Arc::clone(&client), queries.clone());
            b.to_async(&rt).iter(|| {
                let (sock, qs) = (Arc::clone(&sock), qs.clone());
                let counter = Arc::clone(&counter);
                async move {
                    let idx = counter.fetch_add(1, Ordering::Relaxed) % n;
                    sock.send_to(&qs[idx], addr).await.unwrap();
                    let mut buf = vec![0u8; 512];
                    black_box(sock.recv_from(&mut buf).await.unwrap())
                }
            });
        });
        g.finish();
    }
}

fn bench_udp_no_resolver_workers1(c: &mut Criterion) {
    bench_udp_no_resolver(c, 1);
}

fn bench_udp_no_resolver_workers4(c: &mut Criterion) {
    bench_udp_no_resolver(c, 4);
}

/// UDP with recursive resolution (workers=1): resolver present but skipped on hits.
fn bench_udp_with_resolver(c: &mut Criterion) {
    let workers = 1;
    let rt = build_runtime(workers);
    let config = bench_config(workers);
    let (_, hit_raw) = make_a_query("bench-0.fake");
    let (_, miss_raw) = make_a_query("miss.fake");

    // cache_hit_100 - resolver present but never invoked on a full hit.
    {
        let resolver = FakeResolver::instant(
            DnsMessage::a_response(0, "bench-0.fake", [127, 0, 0, 1], 300).to_bytes(),
        );
        let addr = start_udp_server_reuseport(
            &rt,
            make_server_with_resolver(&config, Arc::new(seed_store(100)), resolver),
            workers,
            config.udp.read_timeout_ms,
        );
        let client = Arc::new(
            rt.block_on(UdpSocket::bind("127.0.0.1:0"))
                .expect("client bind failed"),
        );
        let mut g = c.benchmark_group("server/udp/cache_hit_100/recursive=on");
        g.throughput(Throughput::Elements(1));
        g.measurement_time(Duration::from_secs(5));
        g.sample_size(200);
        g.bench_function("run", |b| {
            let (sock, q) = (Arc::clone(&client), hit_raw.clone());
            b.to_async(&rt).iter(|| {
                let (sock, q) = (Arc::clone(&sock), q.clone());
                async move {
                    sock.send_to(&q, addr).await.unwrap();
                    let mut buf = vec![0u8; 512];
                    black_box(sock.recv_from(&mut buf).await.unwrap())
                }
            });
        });
        g.finish();
    }

    // cache_hit_75 - 25 % of queries hit the resolver.
    {
        let queries = make_hit_rate_queries(75);
        let resolver = FakeResolver::instant(
            DnsMessage::a_response(0, "miss-0.fake", [127, 0, 0, 1], 300).to_bytes(),
        );
        let addr = start_udp_server_reuseport(
            &rt,
            make_server_with_resolver(&config, Arc::new(seed_store(100)), resolver),
            workers,
            config.udp.read_timeout_ms,
        );
        let client = Arc::new(
            rt.block_on(UdpSocket::bind("127.0.0.1:0"))
                .expect("client bind failed"),
        );
        let n = queries.len();
        let mut g = c.benchmark_group("server/udp/cache_hit_75/recursive=on");
        g.throughput(Throughput::Elements(1));
        g.measurement_time(Duration::from_secs(5));
        g.sample_size(200);
        let counter = Arc::new(AtomicUsize::new(0));
        g.bench_function("run", |b| {
            let (sock, qs) = (Arc::clone(&client), queries.clone());
            b.to_async(&rt).iter(|| {
                let (sock, qs) = (Arc::clone(&sock), qs.clone());
                let counter = Arc::clone(&counter);
                async move {
                    let idx = counter.fetch_add(1, Ordering::Relaxed) % n;
                    sock.send_to(&qs[idx], addr).await.unwrap();
                    let mut buf = vec![0u8; 512];
                    black_box(sock.recv_from(&mut buf).await.unwrap())
                }
            });
        });
        g.finish();
    }

    // forward/latency=0ms - every query forwarded to FakeResolver (no upstream I/O delay).
    {
        let resolver = FakeResolver::instant(
            DnsMessage::a_response(0, "miss.fake", [127, 0, 0, 1], 300).to_bytes(),
        );
        let addr = start_udp_server_reuseport(
            &rt,
            make_server_with_resolver(&config, Arc::new(DnsStoreMemory::new()), resolver),
            workers,
            config.udp.read_timeout_ms,
        );
        let client = Arc::new(
            rt.block_on(UdpSocket::bind("127.0.0.1:0"))
                .expect("client bind failed"),
        );
        let mut g = c.benchmark_group("server/udp/forward/latency=0ms/recursive=on");
        g.throughput(Throughput::Elements(1));
        g.measurement_time(Duration::from_secs(5));
        g.sample_size(200);
        g.bench_function("run", |b| {
            let (sock, q) = (Arc::clone(&client), miss_raw.clone());
            b.to_async(&rt).iter(|| {
                let (sock, q) = (Arc::clone(&sock), q.clone());
                async move {
                    sock.send_to(&q, addr).await.unwrap();
                    let mut buf = vec![0u8; 512];
                    black_box(sock.recv_from(&mut buf).await.unwrap())
                }
            });
        });
        g.finish();
    }
}

/// TCP benchmarks on a persistent connection (workers=1).
fn bench_tcp_server(c: &mut Criterion) {
    let rt = build_runtime(1);
    let config = bench_config(1);
    let (_, hit_raw) = make_a_query("bench-0.fake");

    // recursive=off / cache_hit_100
    {
        let (stream, _) = start_tcp_server(&rt, make_server(&config, Arc::new(seed_store(100))));
        let mut g = c.benchmark_group("server/tcp/cache_hit_100/recursive=off");
        g.throughput(Throughput::Elements(1));
        g.measurement_time(Duration::from_secs(5));
        g.sample_size(200);
        g.bench_function("run", |b| {
            let q = hit_raw.clone();
            b.to_async(&rt).iter(|| {
                let stream = Arc::clone(&stream);
                let q = q.clone();
                async move { black_box(tcp_roundtrip(stream, q).await) }
            });
        });
        g.finish();
    }

    // recursive=on / cache_hit_100
    {
        let resolver = FakeResolver::instant(
            DnsMessage::a_response(0, "bench-0.fake", [127, 0, 0, 1], 300).to_bytes(),
        );
        let (stream, _) = start_tcp_server(
            &rt,
            make_server_with_resolver(&config, Arc::new(seed_store(100)), resolver),
        );
        let mut g = c.benchmark_group("server/tcp/cache_hit_100/recursive=on");
        g.throughput(Throughput::Elements(1));
        g.measurement_time(Duration::from_secs(5));
        g.sample_size(200);
        g.bench_function("run", |b| {
            let q = hit_raw.clone();
            b.to_async(&rt).iter(|| {
                let stream = Arc::clone(&stream);
                let q = q.clone();
                async move { black_box(tcp_roundtrip(stream, q).await) }
            });
        });
        g.finish();
    }
}

/// DNS throughput while the HTTP API server runs concurrently on a separate thread.
///
/// Measures whether having the HTTP management server active affects DNS query latency
/// or throughput. The two servers share a `DnsStoreMemory` via `Arc` and run on
/// separate runtimes (single-thread HTTP, multi-thread DNS).
///
/// No HTTP requests are issued during this benchmark; the measurement isolates
/// resource contention (thread scheduling, memory bandwidth, lock pressure) rather
/// than HTTP performance.
fn bench_dns_api_coexistence(c: &mut Criterion) {
    use ixtr::apiserver::api_server::{ApiServer, ApiServerOpts};

    let workers = 1;
    let rt = build_runtime(workers);
    let config = bench_config(workers);
    let store = Arc::new(seed_store(100));

    let server = make_server(&config, Arc::clone(&store));
    let addr = start_udp_server_reuseport(&rt, server, workers, config.udp.read_timeout_ms);
    let client = Arc::new(
        rt.block_on(UdpSocket::bind("127.0.0.1:0"))
            .expect("client bind failed"),
    );

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let api_config = config.clone();
    let api_store = Arc::clone(&store);
    let http_thread = std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async move {
                let zone_registry = Arc::new(ZoneRegistry::new(Arc::new(NoopLogger)));
                let api = ApiServer::new_with_opts(
                    ApiServerOpts::new(&api_config, zone_registry).with_store(api_store),
                );
                let _ = api.listen(shutdown_rx).await;
            })
    });

    // Give the HTTP server thread time to bind and enter its accept loop before
    // starting DNS measurements. A brief sleep here is acceptable because this is
    // setup code outside the measured benchmark loop.
    std::thread::sleep(Duration::from_millis(50));

    let (_, raw) = make_a_query("bench-0.fake");

    let mut g = c.benchmark_group("server/udp/cache_hit_100/dns_api_coexistence");
    g.throughput(Throughput::Elements(1));
    g.measurement_time(Duration::from_secs(5));
    g.sample_size(200);
    g.bench_function("run", |b| {
        let (sock, q) = (Arc::clone(&client), raw.clone());
        b.to_async(&rt).iter(|| {
            let (sock, q) = (Arc::clone(&sock), q.clone());
            async move {
                sock.send_to(&q, addr).await.unwrap();
                let mut buf = vec![0u8; 512];
                black_box(sock.recv_from(&mut buf).await.unwrap())
            }
        });
    });
    g.finish();

    let _ = shutdown_tx.send(true);
    http_thread.join().ok();
}

criterion_group!(
    benches,
    bench_udp_no_resolver_workers1,
    bench_udp_no_resolver_workers4,
    bench_udp_with_resolver,
    bench_tcp_server,
    bench_dns_api_coexistence,
);
criterion_main!(benches);
