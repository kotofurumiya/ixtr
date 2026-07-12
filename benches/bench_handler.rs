//! Benchmarks for the query processing stack - no sockets involved.
//!
//! Two layers are measured independently:
//!
//! **handler/**: `QueryHandler::handle`. Receives a pre-fetched `LookupResult`
//! and returns wire-format bytes. Covers the full hit/miss spectrum for both UDP
//! and TCP, plus forwarding with simulated upstream latency.
//!
//! **processor/**: `QueryProcessor` directly. Two sub-groups:
//!   - `fastpath/`: `wire_fastpath`, a synchronous cache hit without a full parse.
//!     Isolates hashmap lookup + 2 × Vec allocation + byte patch cost.
//!   - `fullpath/`: `process_query_dyn`, full parse → cache lookup → handler pipeline.
//!
//! Naming: {layer}/{transport}/{scenario}[/{dimension}]
//!   - layer     : handler | processor
//!   - transport : udp | tcp
//!   - scenario  : cache_hit_{0..100} | forward | fastpath/cache_{hit,miss} | fullpath/cache_hit
//!   - dimension : latency=Xms (forward only)
//!
//! Run with:
//!   cargo bench --bench bench_handler
//!   cargo bench --bench bench_handler -- --test  # smoke

#[path = "common.rs"]
mod common;

use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};

use ixtr::dns::dns_message::{DnsMessage, RecordType, wire::RawDnsWire};
use ixtr::dns::dnssec::{NoopDnssecValidator, ValidationState};
use ixtr::dns::resolver::{FakeResolver, NoopResolver};
use ixtr::server::protocol::{QueryHandler, RequestContext, Transport};
use ixtr::server::query_processor::{AnyQueryProcessor, QueryProcessor};
use ixtr::server::store::{DnsStoreMemory, LookupResult};
use ixtr::utils::logger::NoopLogger;
use ixtr::utils::time::RealClock;

/// Returns `true` when iteration `idx` should be a cache hit for the given hit percentage.
///
/// Encodes the cyclic hit/miss patterns used across all cache-hit benchmarks:
/// 100 % → always, 75 % → 3 of 4, 50 % → 1 of 2, 25 % → 1 of 4, 0 % → never.
fn is_hit(hit_pct: u8, idx: usize) -> bool {
    match hit_pct {
        100 => true,
        75 => idx % 4 < 3,
        50 => idx.is_multiple_of(2),
        25 => idx.is_multiple_of(4),
        0 => false,
        _ => panic!("unsupported hit_pct: {hit_pct}"),
    }
}

/// Benchmarks `QueryHandler::handle` across the full cache-hit spectrum for both transports.
///
/// The hit wire is built once before the benchmark loop; each iteration only pays the cost
/// of `Arc::clone` (an atomic increment) to construct the `LookupResult`, not the cost of
/// re-encoding a `DnsMessage`. This isolates handler throughput from fixture allocation.
fn bench_handler_hit_rate(c: &mut Criterion, hit_pct: u8) {
    let rt = common::build_runtime(1);

    // Pre-build the hit wire once; each iteration clones the Arc (cheap).
    let hit_wire = Arc::new(RawDnsWire::from(DnsMessage::a_response(
        0,
        "bench-0.fake",
        [127, 0, 0, 1],
        3600,
    )));

    // Wrap query in Arc so each iteration pays Arc::clone, not Vec::clone.
    let query_msg = Arc::new(DnsMessage::query(0, "bench-0.fake", RecordType::A));
    let query_raw = Arc::new(query_msg.to_bytes());

    let handler = Arc::new(
        QueryHandler::<NoopResolver>::new(None, Arc::new(NoopLogger)).with_tcp_keepalive_100ms(50),
    );

    for transport in [Transport::Udp, Transport::Tcp] {
        let transport_str = match transport {
            Transport::Udp => "udp",
            Transport::Tcp => "tcp",
            _ => unreachable!(),
        };
        let counter = Arc::new(AtomicUsize::new(0));
        let mut g = c.benchmark_group(format!("handler/{transport_str}/cache_hit_{hit_pct}"));
        g.throughput(Throughput::Elements(1));
        g.measurement_time(Duration::from_secs(10));
        g.sample_size(500);
        g.bench_function("run", |b| {
            b.to_async(&rt).iter(|| {
                let h = Arc::clone(&handler);
                let m = Arc::clone(&query_msg);
                let r = Arc::clone(&query_raw);
                let wire = Arc::clone(&hit_wire);
                let idx = counter.fetch_add(1, Ordering::Relaxed);
                let result = if is_hit(hit_pct, idx) {
                    LookupResult::RawWire {
                        wire,
                        state: ValidationState::Indeterminate,
                        elapsed_secs: 0,
                    }
                } else {
                    LookupResult::Miss
                };
                async move { black_box(h.handle(&m, &r, result, transport).await) }
            });
        });
        g.finish();
    }
}

fn bench_cache_hit_100(c: &mut Criterion) {
    bench_handler_hit_rate(c, 100);
}
fn bench_cache_hit_75(c: &mut Criterion) {
    bench_handler_hit_rate(c, 75);
}
fn bench_cache_hit_50(c: &mut Criterion) {
    bench_handler_hit_rate(c, 50);
}
fn bench_cache_hit_25(c: &mut Criterion) {
    bench_handler_hit_rate(c, 25);
}
fn bench_cache_hit_0(c: &mut Criterion) {
    bench_handler_hit_rate(c, 0);
}

// Miss + FakeResolver with no upstream delay: measures forwarding-path overhead only.
// Handler is constructed outside the loop; QueryHandler itself does no caching.
fn bench_forward_latency_0ms(c: &mut Criterion) {
    let rt = common::build_runtime(1);
    let query_msg = Arc::new(DnsMessage::query(0, "miss.fake", RecordType::A));
    let query_raw = Arc::new(query_msg.to_bytes());
    let fake_resp = DnsMessage::a_response(0, "miss.fake", [127, 0, 0, 1], 300).to_bytes();
    let resolver = FakeResolver::instant(fake_resp);
    let handler = Arc::new(
        QueryHandler::new(Some(Arc::clone(&resolver)), Arc::new(NoopLogger))
            .with_tcp_keepalive_100ms(50),
    );

    let mut g = c.benchmark_group("handler/udp/forward/latency=0ms");
    g.throughput(Throughput::Elements(1));
    g.measurement_time(Duration::from_secs(10));
    g.sample_size(500);
    g.bench_function("run", |b| {
        b.to_async(&rt).iter(|| {
            let h = Arc::clone(&handler);
            let m = Arc::clone(&query_msg);
            let r = Arc::clone(&query_raw);
            async move { black_box(h.handle(&m, &r, LookupResult::Miss, Transport::Udp).await) }
        });
    });
    g.finish();
}

// Miss + FakeResolver with 1 ms delay: simulates realistic upstream RTT.
fn bench_forward_latency_1ms(c: &mut Criterion) {
    let rt = common::build_runtime(1);
    let query_msg = Arc::new(DnsMessage::query(0, "miss.fake", RecordType::A));
    let query_raw = Arc::new(query_msg.to_bytes());
    let fake_resp = DnsMessage::a_response(0, "miss.fake", [127, 0, 0, 1], 300).to_bytes();
    let resolver = FakeResolver::with_latency(fake_resp, Duration::from_millis(1));
    let handler = Arc::new(
        QueryHandler::new(Some(Arc::clone(&resolver)), Arc::new(NoopLogger))
            .with_tcp_keepalive_100ms(50),
    );

    let mut g = c.benchmark_group("handler/udp/forward/latency=1ms");
    g.throughput(Throughput::Elements(1));
    g.measurement_time(Duration::from_secs(10));
    g.sample_size(200);
    g.bench_function("run", |b| {
        b.to_async(&rt).iter(|| {
            let h = Arc::clone(&handler);
            let m = Arc::clone(&query_msg);
            let r = Arc::clone(&query_raw);
            async move { black_box(h.handle(&m, &r, LookupResult::Miss, Transport::Udp).await) }
        });
    });
    g.finish();
}

// Fastpath: wire_fastpath called directly on a QueryProcessor, no socket, no async.
// cache_hit: seeded store → Some(patched_wire). Measures hashmap lookup + 2×Vec + patch.
// cache_miss: empty store → None.           Measures early-exit overhead only.
fn bench_processor_fastpath(c: &mut Criterion) {
    let query_raw = Arc::new(DnsMessage::query(0, "bench-0.fake", RecordType::A).to_bytes());

    {
        let store = Arc::new(common::seed_store(100));
        let processor: Arc<dyn AnyQueryProcessor> = Arc::new(QueryProcessor::new(
            store,
            None::<Arc<NoopResolver>>,
            Arc::new(NoopDnssecValidator),
            Arc::new(NoopLogger),
            true,
        ));

        let mut g = c.benchmark_group("processor/fastpath/cache_hit");
        g.throughput(Throughput::Elements(1));
        g.measurement_time(Duration::from_secs(10));
        g.sample_size(500);
        g.bench_function("run", |b| {
            let p = Arc::clone(&processor);
            let q = Arc::clone(&query_raw);
            b.iter(|| black_box(p.try_wire_fastpath(&q)));
        });
        g.finish();
    }

    {
        let store = Arc::new(DnsStoreMemory::<RealClock>::new());
        let processor: Arc<dyn AnyQueryProcessor> = Arc::new(QueryProcessor::new(
            store,
            None::<Arc<NoopResolver>>,
            Arc::new(NoopDnssecValidator),
            Arc::new(NoopLogger),
            true,
        ));
        let miss_raw = Arc::new(DnsMessage::query(0, "miss.fake", RecordType::A).to_bytes());

        let mut g = c.benchmark_group("processor/fastpath/cache_miss");
        g.throughput(Throughput::Elements(1));
        g.measurement_time(Duration::from_secs(10));
        g.sample_size(500);
        g.bench_function("run", |b| {
            let p = Arc::clone(&processor);
            let q = Arc::clone(&miss_raw);
            b.iter(|| black_box(p.try_wire_fastpath(&q)));
        });
        g.finish();
    }
}

// Fullpath: process_query_dyn on a seeded cache (async, no socket).
// Measures: full parse → cache lookup → QueryHandler pipeline.
fn bench_processor_fullpath(c: &mut Criterion) {
    let rt = common::build_runtime(1);

    let store = Arc::new(common::seed_store(100));
    let processor: Arc<dyn AnyQueryProcessor> = Arc::new(QueryProcessor::new(
        store,
        None::<Arc<NoopResolver>>,
        Arc::new(NoopDnssecValidator),
        Arc::new(NoopLogger),
        true,
    ));
    let query_raw = Arc::new(DnsMessage::query(0, "bench-0.fake", RecordType::A).to_bytes());

    let mut g = c.benchmark_group("processor/fullpath/cache_hit");
    g.throughput(Throughput::Elements(1));
    g.measurement_time(Duration::from_secs(10));
    g.sample_size(500);
    g.bench_function("run", |b| {
        let p = Arc::clone(&processor);
        let q = Arc::clone(&query_raw);
        b.to_async(&rt).iter(|| {
            let p = Arc::clone(&p);
            let q = Arc::clone(&q);
            let ctx = RequestContext::from_peer("127.0.0.1:1");
            async move { black_box(p.process_query_dyn(&q, Transport::Udp, &ctx).await) }
        });
    });
    g.finish();
}

criterion_group!(
    benches,
    bench_cache_hit_100,
    bench_cache_hit_75,
    bench_cache_hit_50,
    bench_cache_hit_25,
    bench_cache_hit_0,
    bench_forward_latency_0ms,
    bench_forward_latency_1ms,
    bench_processor_fastpath,
    bench_processor_fullpath,
);
criterion_main!(benches);
