//! RFC 5452: UDP source port randomisation for upstream queries.
//! https://datatracker.ietf.org/doc/html/rfc5452
//!
//! ## RFC Coverage
//!
//! RFC 5452 §9.2 requires that, alongside query ID randomisation (covered in
//! dns_rfc5452_forged_answer_resilience), the UDP source port of each
//! outgoing upstream query be unpredictable, so an off-path attacker cannot
//! guess both the port and the transaction ID needed to forge a response.
//!
//! ## What is tested here
//!
//! `ForwardingResolver` opens a socket for every upstream exchange and lets
//! the OS pick its ephemeral port. The tests check what an upstream sees:
//! concurrent queries arrive from distinct ports, and queries sent one after
//! another do not keep arriving from the same port. They do not measure the
//! entropy of the OS's port selection itself.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use ixtr::dns::dns_message::{DnsMessage, RecordType};
use ixtr::dns::resolver::{ForwardingResolver, Resolve};
use tokio::net::UdpSocket;

const QUERIES: usize = 8;

/// Spawns a UDP echo server that records the source port of every datagram it
/// receives, then sends the same bytes back to the sender with QR set, which
/// the resolver accepts as a reply to its query.
async fn spawn_recording_echo_upstream() -> (SocketAddr, Arc<Mutex<HashSet<u16>>>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let ports = Arc::new(Mutex::new(HashSet::new()));
    let ports_task = Arc::clone(&ports);

    tokio::spawn(async move {
        let mut buf = vec![0u8; 512];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                break;
            };
            ports_task.lock().unwrap().insert(peer.port());
            buf[2] |= 0x80;
            let _ = sock.send_to(&buf[..n], peer).await;
        }
    });

    (addr, ports)
}

/// Spec: RFC 5452 §9.2: UDP source port unpredictability for upstream queries.
/// Verifies:
/// - QUERIES concurrent upstream queries arrive from QUERIES distinct source ports.
#[tokio::test]
async fn rfc5452_concurrent_queries_use_distinct_source_ports() {
    let (upstream_addr, seen_ports) = spawn_recording_echo_upstream().await;
    let resolver = Arc::new(ForwardingResolver::new(vec![upstream_addr]));

    // Each query targets a distinct name so the in-flight query coalescer
    // does not merge them into a single upstream round trip.
    let handles: Vec<_> = (0..QUERIES)
        .map(|i| {
            let resolver = Arc::clone(&resolver);
            let query =
                DnsMessage::query(1, &format!("port-rand-{i}.test"), RecordType::A).to_bytes();
            tokio::spawn(async move { resolver.forward(&query).await })
        })
        .collect();

    for handle in handles {
        handle
            .await
            .expect("task panicked")
            .expect("upstream exchange failed");
    }

    let distinct_ports = seen_ports.lock().unwrap().len();
    assert_eq!(
        distinct_ports, QUERIES,
        "{QUERIES} concurrent upstream queries must leave from distinct source \
         ports (RFC 5452 §9.2), observed only {distinct_ports} distinct ports"
    );
}

/// Spec: RFC 5452 §9.2: each upstream query gets a source port of its own.
/// Verifies:
/// - Queries sent one after another do not all leave from the same port, as
///   they would if the resolver kept one socket open and reused it.
///
/// Known Limitation:
/// - The OS may hand a freed port out again, so the test does not require
///   every port to differ.
#[tokio::test]
async fn rfc5452_sequential_queries_do_not_reuse_one_source_port() {
    let (upstream_addr, seen_ports) = spawn_recording_echo_upstream().await;
    let resolver = ForwardingResolver::new(vec![upstream_addr]);

    for i in 0..QUERIES {
        let query = DnsMessage::query(1, &format!("port-seq-{i}.test"), RecordType::A).to_bytes();
        resolver
            .forward(&query)
            .await
            .expect("upstream exchange failed");
    }

    let ports = seen_ports.lock().unwrap();
    assert!(
        ports.len() > 1,
        "{QUERIES} sequential upstream queries all left from port {ports:?} (RFC 5452 §9.2)"
    );
}
