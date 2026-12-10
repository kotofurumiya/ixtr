//! Query processor benchmarks for answers that carry DNSSEC signatures.
//!
//! A signed answer costs more to serve than an unsigned one when the client did
//! not set DO, because the proof records have to be removed (RFC 4035 §3.2.1).
//! Each scenario runs with a signed and an unsigned answer of the same shape so
//! the difference is visible. Clients send no EDNS, as most stub resolvers do.
//!
//! Naming: processor/{path}/{signed|unsigned}
//!   - path : fastpath_hit | fullpath_hit | forward
//!
//! Run with:
//!   cargo bench --bench bench_dnssec_serving

#[path = "common.rs"]
mod common;

use std::hint::black_box;
use std::sync::Arc;
use std::time::Duration;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};

use ixtr::dns::dns_message::{
    DnsMessage, DnsResourceRecord, Domain, RecordClass, RecordType, wire::RawDnsWire,
};
use ixtr::dns::dnssec::{NoopDnssecValidator, ValidationState};
use ixtr::dns::resolver::{FakeResolver, NoopResolver};
use ixtr::server::protocol::{RequestContext, Transport};
use ixtr::server::query_processor::{AnyQueryProcessor, QueryProcessor};
use ixtr::server::store::{CacheUpdate, DnsStore, DnsStoreMemory};
use ixtr::utils::logger::NoopLogger;
use ixtr::utils::time::RealClock;

const DOMAIN: &str = "signed.fake";

/// Builds an upstream answer for `DOMAIN` with one A record and, when `signed`,
/// an RRSIG sized like an RSA-2048 signature.
fn answer(signed: bool) -> DnsMessage {
    let mut msg = DnsMessage::query(0, DOMAIN, RecordType::A);
    msg.header.query_response = true;
    msg.answers.push(DnsResourceRecord::new(
        Domain::new(DOMAIN),
        RecordType::A,
        RecordClass::IN,
        3600,
        vec![127, 0, 0, 1],
    ));
    if signed {
        let mut rdata = vec![0u8; 18];
        rdata[1] = 1; // type covered: A
        rdata[2] = 8;
        rdata.extend_from_slice(b"\x04fake\x00");
        rdata.extend_from_slice(&[0xAB; 256]);
        msg.answers.push(DnsResourceRecord::new(
            Domain::new(DOMAIN),
            RecordType::RRSIG,
            RecordClass::IN,
            3600,
            rdata,
        ));
    }
    msg.header.answer_count = msg.answers.len() as u16;
    msg
}

fn label(signed: bool) -> &'static str {
    if signed { "signed" } else { "unsigned" }
}

fn cached_processor(signed: bool) -> Arc<dyn AnyQueryProcessor> {
    let store = Arc::new(DnsStoreMemory::<RealClock>::new());
    store.update(CacheUpdate::Positive {
        qname: DOMAIN.to_string(),
        qtype: RecordType::A,
        wire: Arc::new(RawDnsWire::from(answer(signed))),
        ttl_secs: Some(3600),
        state: ValidationState::Indeterminate,
    });
    Arc::new(QueryProcessor::new(
        store,
        None::<Arc<NoopResolver>>,
        Arc::new(NoopDnssecValidator),
        Arc::new(NoopLogger),
        true,
    ))
}

fn bench_fastpath_hit(c: &mut Criterion) {
    let query = DnsMessage::query(0, DOMAIN, RecordType::A).to_bytes();
    for signed in [false, true] {
        let processor = cached_processor(signed);
        let mut g = c.benchmark_group(format!("processor/fastpath_hit/{}", label(signed)));
        g.throughput(Throughput::Elements(1));
        g.measurement_time(Duration::from_secs(5));
        g.bench_function("run", |b| {
            b.iter(|| black_box(processor.try_wire_fastpath(&query)));
        });
        g.finish();
    }
}

fn bench_fullpath_hit(c: &mut Criterion) {
    let rt = common::build_runtime(1);
    let query = Arc::new(DnsMessage::query(0, DOMAIN, RecordType::A).to_bytes());
    for signed in [false, true] {
        let processor = cached_processor(signed);
        let mut g = c.benchmark_group(format!("processor/fullpath_hit/{}", label(signed)));
        g.throughput(Throughput::Elements(1));
        g.measurement_time(Duration::from_secs(5));
        g.bench_function("run", |b| {
            b.to_async(&rt).iter(|| {
                let p = Arc::clone(&processor);
                let q = Arc::clone(&query);
                let ctx = RequestContext::from_peer("127.0.0.1:1");
                async move { black_box(p.process_query_dyn(&q, Transport::Udp, &ctx).await) }
            });
        });
        g.finish();
    }
}

// The cache is disabled so every query takes the forwarding path.
fn bench_forward(c: &mut Criterion) {
    let rt = common::build_runtime(1);
    let query = Arc::new(DnsMessage::query(0, DOMAIN, RecordType::A).to_bytes());
    for signed in [false, true] {
        let processor: Arc<dyn AnyQueryProcessor> = Arc::new(QueryProcessor::new(
            Arc::new(DnsStoreMemory::<RealClock>::new()),
            Some(FakeResolver::instant(answer(signed).to_bytes())),
            Arc::new(NoopDnssecValidator),
            Arc::new(NoopLogger),
            false,
        ));
        let mut g = c.benchmark_group(format!("processor/forward/{}", label(signed)));
        g.throughput(Throughput::Elements(1));
        g.measurement_time(Duration::from_secs(5));
        g.bench_function("run", |b| {
            b.to_async(&rt).iter(|| {
                let p = Arc::clone(&processor);
                let q = Arc::clone(&query);
                let ctx = RequestContext::from_peer("127.0.0.1:1");
                async move { black_box(p.process_query_dyn(&q, Transport::Udp, &ctx).await) }
            });
        });
        g.finish();
    }
}

criterion_group!(
    benches,
    bench_fastpath_hit,
    bench_fullpath_hit,
    bench_forward
);
criterion_main!(benches);
