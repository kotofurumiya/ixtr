//! Multi-worker DNS server benchmarks - sustained throughput under server-side parallelism.
//!
//! Benchmarks vary two dimensions independently:
//!   - worker count   : 1, 4, 8 (Tokio worker threads)
//!   - cache hit rate : 0 % (all misses), 75 % (realistic mix), 100 % (cache-only ceiling)
//!
//! Naming: throughput/udp/{scenario}/{dimension}
//!   - scenario  : cache_hit_{0|75|100}
//!   - dimension : workers=N
//!
//! Note: because both server and clients run in the same process on the same machine,
//! these results measure intra-process coordination overhead rather than true network
//! throughput. Useful for comparing worker-count configurations relative to each other,
//! not as absolute QPS figures.
//!
//! 8 clients each execute a tight send→recv loop for 500 iterations,
//! modelling persistent DNS clients (resolvers, load-balancers) hammering the server
//! continuously. This measures *sustained* QPS rather than burst headroom.
//!
//! Criterion reports three numbers automatically via `Throughput::Elements`:
//!   - time/iter  : wall-clock time for one full benchmark iteration
//!   - total queries processed per iteration : 8 × 500 = 4 K
//!   - thrpt      : derived QPS (elements/second)
//!
//! A second series, throughput/udp/beside_upstream/{slow|stalled}, measures cache-hit
//! throughput while other clients keep queries waiting on an upstream that answers
//! after 20 ms or not before the upstream timeout. The stalled case fills the
//! in-flight limit (`IXTR_UDP_CONCURRENT_MAX`), so it also covers queries dropped
//! beyond that limit.
//!
//! Run with:
//!   cargo bench --bench bench_throughput
//!   cargo bench --bench bench_throughput -- --test  # smoke

#[path = "common.rs"]
mod common;

use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use tokio::net::UdpSocket;

use ixtr::dns::dns_message::{DnsMessage, RecordType};
use ixtr::dns::resolver::FakeResolver;

use common::{
    bench_config, build_runtime, make_hit_rate_queries, make_server, make_server_with_resolver,
    seed_store, start_udp_server_reuseport,
};

// Concurrent clients kept constant across all configurations so each
// worker count is evaluated under identical client pressure.
const N_CLIENTS: usize = 8;

// Queries each client sends sequentially (send → recv → send → recv …) per iteration.
const N_QUERIES: usize = 500;

/// Benchmarks the server at `workers` worker threads with the given cache hit rate.
///
/// Each of the `N_CLIENTS` client tasks runs a tight send→recv loop for `N_QUERIES`
/// rounds. All client tasks run concurrently on the same Tokio runtime, so the
/// server sees `N_CLIENTS`-way parallel load throughout the iteration.
///
/// Criterion's `thrpt` line shows QPS directly:
///   thrpt: [X.X Kelem/s  X.X Kelem/s  X.X Kelem/s]
fn bench_workers(c: &mut Criterion, workers: usize, hit_pct: u8) {
    let rt = build_runtime(workers);
    let config = bench_config(workers);
    let queries = make_hit_rate_queries(hit_pct);
    let n_queries = queries.len();

    // Production listener path: one SO_REUSEPORT socket per worker thread.
    let addr = start_udp_server_reuseport(&rt, make_server(&config, Arc::new(seed_store(100))));

    // Pre-allocate one socket per client so each task receives only its own replies.
    let clients: Vec<Arc<UdpSocket>> = (0..N_CLIENTS)
        .map(|_| {
            Arc::new(
                rt.block_on(UdpSocket::bind("127.0.0.1:0"))
                    .expect("client bind failed"),
            )
        })
        .collect();

    let group_name = format!("throughput/udp/cache_hit_{hit_pct}/workers={workers}");
    let mut g = c.benchmark_group(group_name);
    // Total queries per iteration = N_CLIENTS × N_QUERIES.
    g.throughput(Throughput::Elements((N_CLIENTS * N_QUERIES) as u64));
    g.measurement_time(Duration::from_secs(15));
    g.sample_size(10);

    let counter = Arc::new(AtomicUsize::new(0));
    g.bench_function("run", |b| {
        let clients = clients.clone();
        let queries = queries.clone();
        b.to_async(&rt).iter(|| {
            let clients = clients.clone();
            let queries = queries.clone();
            let counter = Arc::clone(&counter);
            async move {
                // Spawn one task per client; each runs a tight send→recv loop.
                let handles: Vec<_> = clients
                    .into_iter()
                    .map(|sock| {
                        let queries = queries.clone();
                        let counter = Arc::clone(&counter);
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 512];
                            for _ in 0..N_QUERIES {
                                let idx = counter.fetch_add(1, Ordering::Relaxed) % n_queries;
                                sock.send_to(&queries[idx], addr).await.unwrap();
                                black_box(sock.recv_from(&mut buf).await.unwrap());
                            }
                        })
                    })
                    .collect();

                for h in handles {
                    h.await.unwrap();
                }
            }
        });
    });
    g.finish();
}

// Background clients sending queries that go upstream, one every millisecond each.
const N_UPSTREAM_CLIENTS: usize = 8;
const UPSTREAM_SEND_INTERVAL: Duration = Duration::from_millis(1);

/// Benchmarks cache-hit throughput while `N_UPSTREAM_CLIENTS` other clients keep
/// sending queries that wait `upstream_delay` on the upstream.
///
/// The background clients do not wait for replies, so queries keep piling up on a
/// stalled upstream until the in-flight limit is reached and the rest are dropped.
/// The measured clients only send names that are cached, so their throughput shows
/// how much the waiting queries hold them up.
fn bench_hits_beside_upstream(c: &mut Criterion, label: &str, upstream_delay: Duration) {
    let workers = 4;
    let rt = build_runtime(workers);
    let config = bench_config(workers);
    let resolver = FakeResolver::with_latency(
        DnsMessage::a_response(0, "upstream.fake", [127, 0, 0, 1], 300).to_bytes(),
        upstream_delay,
    );
    let addr = start_udp_server_reuseport(
        &rt,
        make_server_with_resolver(&config, Arc::new(seed_store(100)), resolver),
    );

    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    for client in 0..N_UPSTREAM_CLIENTS {
        let stop = Arc::clone(&stop);
        rt.spawn(async move {
            let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut n = 0u64;
            while !stop.load(Ordering::Relaxed) {
                // Distinct names so neither the cache nor query coalescing
                // answers them without waiting on the upstream.
                let name = format!("upstream-{client}-{n}.fake");
                let query = DnsMessage::query(0, &name, RecordType::A);
                let _ = sock.send_to(&query.to_bytes(), addr).await;
                n += 1;
                tokio::time::sleep(UPSTREAM_SEND_INTERVAL).await;
            }
        });
    }

    let clients: Vec<Arc<UdpSocket>> = (0..N_CLIENTS)
        .map(|_| {
            Arc::new(
                rt.block_on(UdpSocket::bind("127.0.0.1:0"))
                    .expect("client bind failed"),
            )
        })
        .collect();
    let hit = make_hit_rate_queries(100).remove(0);

    let mut g = c.benchmark_group(format!("throughput/udp/beside_upstream/{label}"));
    g.throughput(Throughput::Elements((N_CLIENTS * N_QUERIES) as u64));
    g.measurement_time(Duration::from_secs(15));
    g.sample_size(10);
    g.bench_function("run", |b| {
        b.to_async(&rt).iter(|| {
            let clients = clients.clone();
            let hit = hit.clone();
            async move {
                let handles: Vec<_> = clients
                    .into_iter()
                    .map(|sock| {
                        let hit = hit.clone();
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 512];
                            for _ in 0..N_QUERIES {
                                sock.send_to(&hit, addr).await.unwrap();
                                black_box(sock.recv_from(&mut buf).await.unwrap());
                            }
                        })
                    })
                    .collect();
                for h in handles {
                    h.await.unwrap();
                }
            }
        });
    });
    g.finish();
    stop.store(true, Ordering::Relaxed);
}

fn bench_hits_beside_slow_upstream(c: &mut Criterion) {
    bench_hits_beside_upstream(c, "slow", Duration::from_millis(20));
}

// Matches the default upstream timeout, so these queries never get an answer
// during the run.
fn bench_hits_beside_stalled_upstream(c: &mut Criterion) {
    bench_hits_beside_upstream(c, "stalled", Duration::from_secs(5));
}

// cache_hit_0 series - all misses (NXDOMAIN); shows worker scaling without fastpath.
fn bench_workers_1_hit0(c: &mut Criterion) {
    bench_workers(c, 1, 0);
}
fn bench_workers_4_hit0(c: &mut Criterion) {
    bench_workers(c, 4, 0);
}
fn bench_workers_8_hit0(c: &mut Criterion) {
    bench_workers(c, 8, 0);
}

// cache_hit_75 series - realistic traffic mix; shows how workers scale under forwarding load.
fn bench_workers_1_hit75(c: &mut Criterion) {
    bench_workers(c, 1, 75);
}
fn bench_workers_4_hit75(c: &mut Criterion) {
    bench_workers(c, 4, 75);
}
fn bench_workers_8_hit75(c: &mut Criterion) {
    bench_workers(c, 8, 75);
}

// cache_hit_100 series - cache-only ceiling; isolates concurrency overhead from miss cost.
fn bench_workers_1_hit100(c: &mut Criterion) {
    bench_workers(c, 1, 100);
}
fn bench_workers_4_hit100(c: &mut Criterion) {
    bench_workers(c, 4, 100);
}
fn bench_workers_8_hit100(c: &mut Criterion) {
    bench_workers(c, 8, 100);
}

criterion_group!(
    benches,
    bench_workers_1_hit0,
    bench_workers_4_hit0,
    bench_workers_8_hit0,
    bench_workers_1_hit75,
    bench_workers_4_hit75,
    bench_workers_8_hit75,
    bench_workers_1_hit100,
    bench_workers_4_hit100,
    bench_workers_8_hit100,
    bench_hits_beside_slow_upstream,
    bench_hits_beside_stalled_upstream,
);
criterion_main!(benches);
