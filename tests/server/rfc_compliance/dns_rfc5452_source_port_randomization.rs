//! RFC 5452 -- UDP source port randomisation for upstream queries.
//! https://datatracker.ietf.org/doc/html/rfc5452
//!
//! ## RFC Coverage
//!
//! RFC 5452 §2.2 requires that, alongside query ID randomisation (covered in
//! dns_rfc5452_forged_answer_resilience), the UDP source port used for
//! outgoing upstream queries be unpredictable, so an off-path attacker cannot
//! guess both the port and the transaction ID needed to forge a response.
//!
//! ## What is tested here
//!
//! `ForwardingResolver` binds a fresh ephemeral-port socket per pool slot
//! (`DnsTransport::bind_socket`), delegating the actual port number to the OS
//! (`bind_socket` requests port 0). This test verifies that `POOL_SIZE`
//! concurrent upstream queries, which occupy `POOL_SIZE` distinct pool slots,
//! are observed by the upstream as coming from `POOL_SIZE` distinct source
//! ports. It proves the resolver never reuses a single fixed source port
//! across concurrent in-flight queries, which is a necessary precondition for
//! unpredictability; it does not itself measure the entropy of the OS's port
//! selection.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use ixtr::dns::dns_message::{DnsMessage, RecordType};
use ixtr::dns::resolver::{ForwardingResolver, Resolve};
use tokio::net::UdpSocket;

const POOL_SIZE: usize = 8;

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

/// Spec: RFC 5452 §2.2 -- UDP source port unpredictability for upstream queries.
/// Verifies:
/// - POOL_SIZE concurrent upstream queries occupy POOL_SIZE distinct pool slots.
/// - Each pool slot is observed by the upstream as a distinct source port.
///
/// Known Limitation:
/// - This confirms the resolver never reuses a single fixed source port across
///   concurrent queries, a necessary precondition for unpredictability; it does
///   not measure the entropy of the OS's port selection itself.
#[tokio::test]
async fn rfc5452_concurrent_queries_use_distinct_source_ports() {
    let (upstream_addr, seen_ports) = spawn_recording_echo_upstream().await;
    let resolver = Arc::new(ForwardingResolver::new(
        vec![upstream_addr],
        POOL_SIZE,
        usize::MAX,
        1,
    ));

    // Each query targets a distinct name so the server's in-flight query
    // coalescer (thundering-herd protection) does not merge them into a
    // single upstream round-trip, which would defeat this test.
    let handles: Vec<_> = (0..POOL_SIZE)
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
        distinct_ports, POOL_SIZE,
        "each of the {POOL_SIZE} concurrent upstream queries must occupy a distinct \
         pool slot and therefore a distinct source port (RFC 5452 §2.2), \
         observed only {distinct_ports} distinct ports"
    );
}
