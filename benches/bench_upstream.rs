//! Upstream UDP exchange benchmarks: the cost of one query/reply round trip
//! through `DnsTransport` against a local upstream that answers at once.
//!
//! The upstream runs in the same process, so the numbers are dominated by
//! per-exchange socket handling and task scheduling rather than the network.
//! They are meant for comparing transport changes against each other.
//!
//! Naming: upstream/udp/concurrency=N
//!   - N tasks each run `EXCHANGES_PER_TASK` exchanges back to back on a
//!     4-worker runtime.
//!
//! Run with:
//!   cargo bench --bench bench_upstream
//!   cargo bench --bench bench_upstream -- --test  # smoke

#[path = "common.rs"]
mod common;

use std::net::SocketAddr;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use tokio::net::UdpSocket;

use ixtr::dns::resolver::DnsTransport;

use common::build_runtime;

const WORKERS: usize = 4;
const EXCHANGES_PER_TASK: usize = 100;

/// Minimal query: TXID 0xABCD, RD=1, one question for `a.` A IN.
const QUERY: [u8; 19] = [
    0xAB, 0xCD, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1,
];

/// Starts an upstream that answers every query with the query itself, QR set.
async fn start_echo_upstream() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                continue;
            };
            buf[2] |= 0x80;
            let _ = sock.send_to(&buf[..n], peer).await;
        }
    });
    addr
}

fn bench_udp_exchange(c: &mut Criterion) {
    let rt = build_runtime(WORKERS);
    let upstream = rt.block_on(start_echo_upstream());
    let transport = DnsTransport::default();

    let mut group = c.benchmark_group("upstream/udp");
    for concurrency in [1usize, 16, 64] {
        group.throughput(Throughput::Elements(
            (concurrency * EXCHANGES_PER_TASK) as u64,
        ));
        group.bench_function(format!("concurrency={concurrency}"), |b| {
            b.to_async(&rt).iter(|| async {
                let transport = &transport;
                let tasks: Vec<_> = (0..concurrency)
                    .map(|_| {
                        let transport = transport.clone();
                        tokio::spawn(async move {
                            for _ in 0..EXCHANGES_PER_TASK {
                                transport.exchange(&QUERY, upstream).await.unwrap();
                            }
                        })
                    })
                    .collect();
                for t in tasks {
                    t.await.unwrap();
                }
            });
        });
    }
    group.finish();
}

criterion_group!(benches, bench_udp_exchange);
criterion_main!(benches);
