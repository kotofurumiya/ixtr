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
//! - `ForwardingResolver` matches each UDP datagram that carries the pending
//!   TXID against the query (RFC 5452 §9.1). A datagram that is not a reply
//!   (QR clear, another OPCODE, another question) is discarded, and the wait
//!   continues for the real reply, so a forged datagram cannot fail the query.
//! - A failure reply without a question cannot be matched to the query, so it
//!   is used only when no reply echoing the question arrives in time.

use super::super::helpers;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ixtr::dns::dns_message::{DnsMessage, RecordType, ResponseCode};
use ixtr::dns::resolver::{DnsTransport, FakeResolver, ForwardingResolver, Resolve};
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

/// Spawns a UDP upstream that answers each query with every datagram
/// `replies` builds from it, in order. Loopback delivers them in that order on
/// the platforms these tests run on.
async fn spawn_upstream(replies: fn(&[u8]) -> Vec<Vec<u8>>) -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 512];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            for reply in replies(&buf[..n]) {
                let _ = sock.send_to(&reply, peer).await;
            }
        }
    });
    addr
}

/// The genuine reply: the query's own bytes with QR set.
fn echo(query: &[u8]) -> Vec<u8> {
    let mut reply = query.to_vec();
    reply[2] |= 0x80;
    reply
}

/// `echo(query)` passed through `tamper`, as an off-path attacker who guessed
/// the TXID might send it.
fn forged(query: &[u8], tamper: fn(&mut [u8])) -> Vec<u8> {
    let mut reply = echo(query);
    tamper(&mut reply);
    reply
}

/// A SERVFAIL reply to `query` with the question section left out.
fn servfail_without_question(query: &[u8]) -> Vec<u8> {
    let mut reply = echo(&query[..12]);
    reply[3] = (reply[3] & 0xF0) | u8::from(ResponseCode::ServerFailure);
    reply[5] = 0;
    reply
}

fn set_qr_clear(r: &mut [u8]) {
    r[2] &= 0x7F;
}

fn set_other_opcode(r: &mut [u8]) {
    r[2] |= 9 << 3;
}

/// Replaces the first QNAME byte; the first label of the name starts at byte 13.
fn set_other_qname(r: &mut [u8]) {
    r[13] = b'x';
}

fn set_other_qclass(r: &mut [u8]) {
    let qclass_low = r.len() - 1;
    r[qclass_low] = 3;
}

/// Forwards an A query for `qname` to `upstream` alone and returns the reply
/// the resolver settles on, with its TXID restored to the caller's.
async fn forward_through(upstream: SocketAddr, qname: &str) -> Option<Vec<u8>> {
    let resolver = ForwardingResolver::new(vec![upstream])
        .with_transport(DnsTransport::default().with_timeout(Duration::from_millis(300)));
    let query = DnsMessage::query(1, qname, RecordType::A).to_bytes();
    resolver.forward(&query).await.ok()
}

fn expected_echo(qname: &str) -> Vec<u8> {
    echo(&DnsMessage::query(1, qname, RecordType::A).to_bytes())
}

/// Spec: RFC 5452 §9.1: a reply must match the query's ID, name, class and type.
/// Verifies:
/// - An untampered echo with QR set is accepted, so the outcomes below come
///   from the tampered field alone.
#[tokio::test]
async fn rfc5452_matching_reply_is_accepted() {
    let upstream = spawn_upstream(|q| vec![echo(q)]).await;
    assert_eq!(
        forward_through(upstream, "match.test").await,
        Some(expected_echo("match.test"))
    );
}

/// Spec: RFC 5452 §9.1: a reply that does not match the query MUST be
/// considered invalid. RFC 1035 §4.1.1: QR marks a response, and the OPCODE is
/// copied into it.
/// Verifies:
/// - Datagrams with the pending TXID but QR clear, another OPCODE, another
///   QNAME or another QCLASS are each discarded, and the genuine reply that
///   follows is accepted.
#[tokio::test]
async fn rfc5452_forged_reply_does_not_displace_the_real_one() {
    let upstream = spawn_upstream(|q| {
        vec![
            forged(q, set_qr_clear),
            forged(q, set_other_opcode),
            forged(q, set_other_qname),
            forged(q, set_other_qclass),
            echo(q),
        ]
    })
    .await;
    assert_eq!(
        forward_through(upstream, "forged.test").await,
        Some(expected_echo("forged.test"))
    );
}

/// Spec: RFC 5452 §9.1.
/// Verifies:
/// - When only datagrams that do not match the query arrive, the query fails
///   instead of accepting one of them.
#[tokio::test]
async fn rfc5452_query_fails_when_no_reply_matches() {
    let upstream = spawn_upstream(|q| {
        vec![
            forged(q, set_qr_clear),
            forged(q, set_other_opcode),
            forged(q, set_other_qname),
            forged(q, set_other_qclass),
            q[..4].to_vec(),
        ]
    })
    .await;
    assert_eq!(forward_through(upstream, "nomatch.test").await, None);
}

/// Spec: RFC 5452 §9.1: a reply without a question cannot be matched to the
/// query's name, class and type.
/// Verifies:
/// - A SERVFAIL without a question, as an attacker who guessed the TXID could
///   forge, does not displace the genuine reply that follows it.
#[tokio::test]
async fn rfc5452_servfail_without_question_does_not_displace_the_real_reply() {
    let upstream = spawn_upstream(|q| vec![servfail_without_question(q), echo(q)]).await;
    assert_eq!(
        forward_through(upstream, "spoofed-fail.test").await,
        Some(expected_echo("spoofed-fail.test"))
    );
}

/// Spec: RFC 5452 §9.1, applied with the leniency real servers need: many
/// omit the question from failure replies.
/// Verifies:
/// - When nothing better arrives, a SERVFAIL without a question is still the
///   upstream's answer rather than a timeout.
#[tokio::test]
async fn rfc5452_servfail_without_question_is_used_when_nothing_better_arrives() {
    let upstream = spawn_upstream(|q| vec![servfail_without_question(q)]).await;
    let reply = forward_through(upstream, "real-fail.test")
        .await
        .expect("the failure reply is returned");
    let msg = DnsMessage::from_bytes(&reply).unwrap();
    assert_eq!(msg.header.response_code, ResponseCode::ServerFailure);
    assert!(msg.questions.is_empty());
}
