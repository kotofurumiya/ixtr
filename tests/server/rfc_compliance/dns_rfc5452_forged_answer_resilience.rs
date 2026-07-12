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

use super::super::helpers;

use std::sync::Arc;

use ixtr::dns::dns_message::{DnsMessage, RecordType, ResponseCode};
use ixtr::dns::resolver::FakeResolver;
use ixtr::server::store::DnsStoreMemory;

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
