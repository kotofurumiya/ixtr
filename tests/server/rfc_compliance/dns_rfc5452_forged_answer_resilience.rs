//! RFC 5452 -- Measures for making DNS more resilient against forged answers.
//! https://datatracker.ietf.org/doc/html/rfc5452
//!
//! ## RFC Coverage
//!
//! RFC 5452 (Measures for Making DNS More Resilient against Forged Answers)
//! specifies techniques that a resolver must implement to reduce the risk of
//! accepting a forged response from an attacker:
//!
//! - Query ID randomisation: the 16-bit transaction ID in outgoing queries must
//!   be chosen uniformly at random to make ID prediction harder.
//! - Source port randomisation: the UDP source port for outgoing queries must
//!   also be randomised.
//! - Response validation: the server must verify that each upstream response's
//!   question section matches the original query before caching, preventing
//!   cache poisoning (the anti-spoofing analogue of TXID validation).
//!
//! ## What is tested here
//!
//! TXID randomisation and ID mismatch rejection are internal to the
//! `ForwardingResolver` and cannot be observed at the integration test boundary.
//! These tests cover the observable anti-poisoning behaviour:
//!
//! - An upstream response whose question section does not match the original query
//!   is silently discarded from the cache; subsequent queries must not serve stale
//!   poisoned data.
//! - An upstream response with the correct question section is cached and served
//!   to subsequent clients.
//! - `ForwardingResolver` rejects a UDP datagram that carries the pending TXID
//!   but is not a reply to the query: QR clear, another OPCODE, or another
//!   question (RFC 5452 §3 lists the question section among the fields a
//!   reply must match).

use super::super::helpers;

use std::net::SocketAddr;
use std::sync::Arc;

use ixtr::dns::dns_message::{DnsMessage, RecordType, ResponseCode};
use ixtr::dns::resolver::{FakeResolver, ForwardingResolver, Resolve};
use ixtr::server::store::DnsStoreMemory;
use tokio::net::UdpSocket;

/// Spec: RFC 5452 -- anti-poisoning check on upstream response question section.
/// Verifies:
/// - An upstream response whose question section does not match the original query is not cached.
/// - A subsequent query for the same name is not served from a poisoned cache entry.
#[tokio::test]
async fn rfc5452_mismatched_question_response_not_cached() {
    let store = Arc::new(DnsStoreMemory::new());
    // Upstream returns a response for "other.test" when queried for "target.test".
    let poisoned = DnsMessage::a_response(1, "other.test", [1, 2, 3, 4], 300).to_bytes();
    let srv =
        helpers::spawn_with_resolver(Arc::clone(&store), FakeResolver::instant(poisoned)).await;

    // First query: the upstream response will be forwarded to the client but
    // rejected by the cache writer (QuestionMismatch).
    let q1 = DnsMessage::query(1, "target.test", RecordType::A).to_bytes();
    helpers::udp_query(srv.udp_addr, &q1).await;

    // Second query: the cache must be empty for "target.test"; the server
    // calls the resolver again and returns whatever it provides.
    let q2 = DnsMessage::query(2, "target.test", RecordType::A).to_bytes();
    helpers::udp_query(srv.udp_addr, &q2).await;

    // The response may be the poisoned bytes forwarded as-is or a SERVFAIL,
    // but the key invariant is that the cache was not poisoned.
    // We verify no NOERROR answer for "target.test" with the [1,2,3,4] IP
    // appears in a subsequent cache-only lookup (the store is clean).
    use ixtr::server::store::{DnsStore, LookupResult};
    assert!(
        !matches!(
            store.lookup("target.test", RecordType::A),
            LookupResult::RawWire { .. }
        ),
        "mismatched upstream response must not have been written to the cache (RFC 5452)"
    );
}

/// Spec: RFC 5452 -- correct upstream response is cached for reuse.
/// Verifies:
/// - An upstream response with a matching question section is forwarded to the client with NOERROR.
/// - The response is written to the cache.
#[tokio::test]
async fn rfc5452_correct_response_accepted_and_cached() {
    let store = Arc::new(DnsStoreMemory::new());
    let correct = DnsMessage::a_response(1, "cached.test", [9, 8, 7, 6], 300).to_bytes();
    let srv =
        helpers::spawn_with_resolver(Arc::clone(&store), FakeResolver::instant(correct)).await;

    // First query: upstream resolves the name and the cache is populated.
    let q1 = DnsMessage::query(1, "cached.test", RecordType::A).to_bytes();
    let raw1 = helpers::udp_query(srv.udp_addr, &q1).await;
    let msg1 = DnsMessage::from_bytes(&raw1).unwrap();
    assert_eq!(
        msg1.header.response_code,
        ResponseCode::NoError,
        "correct upstream response must be forwarded to the client"
    );

    // The cache must now hold the entry.
    use ixtr::server::store::{DnsStore, LookupResult};
    assert!(
        matches!(
            store.lookup("cached.test", RecordType::A),
            LookupResult::RawWire { .. }
        ),
        "correct upstream response must be written to the cache (RFC 5452)"
    );
}

/// Spawns a UDP upstream that answers each query with the query's own bytes,
/// QR set, then passed through `tamper`.
async fn spawn_tampering_upstream(tamper: fn(&mut Vec<u8>)) -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 512];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let mut reply = buf[..n].to_vec();
            reply[2] |= 0x80;
            tamper(&mut reply);
            let _ = sock.send_to(&reply, peer).await;
        }
    });
    addr
}

async fn forward_through(upstream: SocketAddr, qname: &str) -> bool {
    let resolver = ForwardingResolver::new(vec![upstream], 1, usize::MAX, 1);
    let query = DnsMessage::query(1, qname, RecordType::A).to_bytes();
    resolver.forward(&query).await.is_ok()
}

/// Spec: RFC 1035 §4.1.1, RFC 5452 §3: a reply must have QR set and match the query.
/// Verifies:
/// - An untampered echo with QR set is accepted, so the rejections below come
///   from the tampered field alone.
#[tokio::test]
async fn rfc5452_matching_reply_is_accepted() {
    let upstream = spawn_tampering_upstream(|_| {}).await;
    assert!(forward_through(upstream, "match.test").await);
}

/// Spec: RFC 1035 §4.1.1: QR distinguishes a response from a query.
/// Verifies:
/// - A datagram with the pending TXID and QR clear fails the exchange.
#[tokio::test]
async fn rfc5452_reply_with_qr_clear_is_rejected() {
    let upstream = spawn_tampering_upstream(|r| r[2] &= 0x7F).await;
    assert!(!forward_through(upstream, "qr.test").await);
}

/// Spec: RFC 1035 §4.1.1: the OPCODE is copied into the response.
/// Verifies:
/// - A reply whose OPCODE differs from the query's fails the exchange.
#[tokio::test]
async fn rfc5452_reply_with_other_opcode_is_rejected() {
    let upstream = spawn_tampering_upstream(|r| r[2] |= 9 << 3).await;
    assert!(!forward_through(upstream, "opcode.test").await);
}

/// Spec: RFC 5452 §3: the question section of a reply must match the query.
/// Verifies:
/// - A reply naming another QNAME fails the exchange.
/// - A reply carrying another QCLASS fails the exchange.
#[tokio::test]
async fn rfc5452_reply_with_other_question_is_rejected() {
    // The first label of "qname.test" starts at byte 13.
    let upstream = spawn_tampering_upstream(|r| r[13] = b'x').await;
    assert!(!forward_through(upstream, "qname.test").await);

    let upstream = spawn_tampering_upstream(|r| {
        let qclass_low = r.len() - 1;
        r[qclass_low] = 3;
    })
    .await;
    assert!(!forward_through(upstream, "qclass.test").await);
}
