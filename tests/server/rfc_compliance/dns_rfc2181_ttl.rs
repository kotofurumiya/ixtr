//! RFC 2181 §5.2 / §8 -- TTL value handling and consistency tests.
//! https://datatracker.ietf.org/doc/html/rfc2181
//!
//! RFC Coverage
//!
//! - §8 (Clarifications about the TTL field): the TTL field is an unsigned
//!   32-bit integer.  Implementations that treat the most significant bit as a
//!   sign bit are non-compliant; very large TTL values (bit 31 set) must not
//!   cause the record to be rejected.  A server must not inflate a TTL beyond
//!   the value originally received from the authoritative source.
//! - §5.2 (TTLs of RRs in an RRSet): "the TTLs of all RRs in an RRSet must be
//!   the same [...] In no case may a server send an RRSet with TTLs not all
//!   equal." This is an unconditional MUST on the sender (any server,
//!   authoritative or caching), not merely a courtesy the receiver may apply.
//!   A receiver that is handed such a malformed RRSet by an authoritative
//!   source should, separately, treat it as if all TTLs had been set to the
//!   RRset's lowest value; the §8 sign-bit clarification is an unrelated rule
//!   about interpreting a single 32-bit field.
//!
//! Expected server behaviour
//!
//! - TTL in the response must not exceed the TTL that was stored.
//! - Records forming an RRset (same owner name and type) must be served with
//!   a single, uniform TTL: the minimum of the TTLs originally stored for
//!   that RRset (RFC 2181 §5.2). Normalization happens in
//!   `RawDnsWire::decrement_ttls`, the single choke point every cache-hit
//!   response passes through (UDP fastpath and the general/TCP path alike),
//!   so it covers records regardless of how they entered the store.

use super::super::helpers;

use std::sync::Arc;

use ixtr::dns::dns_message::{
    DnsHeader, DnsMessage, DnsQuestion, DnsResourceRecord, Domain, RecordClass, RecordType,
    ResponseCode, wire::RawDnsWire,
};
use ixtr::dns::dnssec::ValidationState;
use ixtr::dns::resolver::{FakeResolver, NoopResolver};
use ixtr::server::store::{CacheUpdate, DnsStore, DnsStoreConfig, DnsStoreMemory};
use ixtr::utils::time::{Clock, FakeClock};

fn insert_a_record_with_ttl(store: &impl DnsStore, domain: &str, ip: [u8; 4], ttl: u32) {
    let name = Domain::new(domain);
    let question = DnsQuestion {
        size: name.wire_len() + 4,
        name: name.clone(),
        record_type: RecordType::A,
        record_class: RecordClass::IN,
    };
    let answer = DnsResourceRecord::new(name, RecordType::A, RecordClass::IN, ttl, ip.to_vec());
    let mut header = DnsHeader::new();
    header.query_response = true;
    header.response_code = ResponseCode::NoError;
    header.question_count = 1;
    header.answer_count = 1;
    let wire = Arc::new(RawDnsWire::from(DnsMessage {
        header,
        questions: vec![question],
        answers: vec![answer],
        authority: vec![],
        additional: vec![],
    }));
    store.update(CacheUpdate::Positive {
        qname: domain.to_string(),
        qtype: RecordType::A,
        wire,
        ttl_secs: Some(ttl),
        state: ValidationState::Indeterminate,
    });
}

/// Spec: RFC 2181 §8 -- TTL must not be inflated beyond stored value.
/// Verifies:
/// - Response TTL does not exceed the originally stored TTL.
#[tokio::test]
async fn rfc2181_ttl_not_inflated_beyond_original() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "ttl60.test",
        RecordType::A,
        vec![1, 2, 3, 4],
        60,
        ValidationState::Indeterminate,
    );

    let query = DnsMessage::query(1, "ttl60.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    let ttl = msg.answers.first().expect("answer must be present").ttl;
    assert!(
        ttl <= 60,
        "response TTL ({ttl}) must not exceed the stored TTL (60) (RFC 2181 §8)"
    );
}

/// Spec: RFC 2181 §8 -- TTL is an unsigned 32-bit integer, not signed.
/// Verifies:
/// - A TTL with bit 31 set (0x8000_0001) is accepted, not rejected.
/// - The record is returned with NOERROR.
/// - The TTL is preserved verbatim in the response.
#[tokio::test]
async fn rfc2181_large_ttl_value_accepted() {
    let srv = helpers::spawn_non_recursive().await;
    // TTL = 0x8000_0001 has bit 31 set; must be treated as a large positive value.
    srv.store.insert_record(
        "bigttl.test",
        RecordType::A,
        vec![5, 6, 7, 8],
        0x8000_0001,
        ValidationState::Indeterminate,
    );

    let query = DnsMessage::query(2, "bigttl.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NoError,
        "large TTL (bit 31 set) must not cause the record to be rejected (RFC 2181 §8)"
    );
    assert_eq!(
        msg.answers.len(),
        1,
        "record with large TTL must be returned"
    );
    assert_eq!(
        msg.answers[0].ttl, 0x8000_0001,
        "TTL must be preserved verbatim in the response (RFC 2181 §8)"
    );
}

/// Spec: RFC 2181 §8 -- cached entries must expire once TTL elapses.
/// Verifies:
/// - A record is served from cache while within its TTL.
/// - After the clock advances past the TTL and cleanup runs, the entry is no longer served as a cache hit.
///
/// Known Limitation:
/// - Uses FakeClock to advance time without sleeping.
#[tokio::test]
async fn rfc2181_cached_entry_expires_after_ttl() {
    const TTL_SECS: u32 = 30;

    let clock = FakeClock::new(0);
    let store = Arc::new(DnsStoreMemory::with_config(DnsStoreConfig {
        clock: clock.clone(),
        max_entries: 1000,
    }));
    insert_a_record_with_ttl(&*store, "expiring.test", [9, 9, 9, 9], TTL_SECS);
    let (udp_addr, _tcp_addr) =
        helpers::spawn_with_store_and_resolver(Arc::clone(&store), Arc::new(NoopResolver)).await;

    // First query: record is within TTL, must be served from cache.
    let query = DnsMessage::query(3, "expiring.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();
    assert_eq!(
        msg.header.response_code,
        ResponseCode::NoError,
        "record must be found before TTL expiry"
    );

    // Advance the clock past the TTL; now_unix_millis() advances with it.
    clock.set(clock.now_unix_millis() + (u64::from(TTL_SECS) + 1) * 1_000);
    store.cleanup();

    // Second query: entry has expired; cache miss falls through to NoopResolver which
    // returns an error, so the server responds with SERVFAIL (not the cached NOERROR).
    let raw2 = helpers::udp_query(udp_addr, &query).await;
    let msg2 = DnsMessage::from_bytes(&raw2).unwrap();
    assert_ne!(
        msg2.header.response_code,
        ResponseCode::NoError,
        "expired cache entry must not be served (RFC 2181 §8)"
    );
}

/// Spec: RFC 2181 §5.2 -- RRset members must share a uniform TTL.
/// Verifies:
/// - Two A records for the same name stored with different TTLs (300, 60) are both returned.
/// - Both are served with the minimum TTL (60) of the RRset.
#[tokio::test]
async fn rfc2181_mismatched_rrset_ttls_normalized_to_minimum() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "mismatched-ttl.test",
        RecordType::A,
        vec![1, 1, 1, 1],
        300,
        ValidationState::Indeterminate,
    );
    srv.store.insert_record(
        "mismatched-ttl.test",
        RecordType::A,
        vec![2, 2, 2, 2],
        60,
        ValidationState::Indeterminate,
    );

    let query = DnsMessage::query(4, "mismatched-ttl.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert_eq!(msg.answers.len(), 2, "both RRset members must be present");
    let ttls: Vec<u32> = msg.answers.iter().map(|r| r.ttl).collect();
    assert!(
        ttls.iter().all(|&ttl| ttl == 60),
        "all members of an RRset must share the minimum TTL of the set (60), got {ttls:?} \
         (RFC 2181 §5.2: \"In no case may a server send an RRSet with TTLs not all equal\")"
    );
}

/// Spec: RFC 2181 §5.2 -- uniform TTL normalization applies to forwarded responses too.
/// Verifies:
/// - An upstream response with mismatched RRset TTLs (300, 60) is normalized before being sent to the first client.
/// - Both answers carry the minimum TTL (60).
///
/// Known Limitation:
/// - Complements `rfc2181_mismatched_rrset_ttls_normalized_to_minimum`, which covers the
///   already-cached case; this test covers the first-forward path.
#[tokio::test]
async fn rfc2181_freshly_forwarded_rrset_ttls_normalized_to_minimum() {
    let mut header = DnsHeader::new();
    header.query_response = true;
    header.response_code = ResponseCode::NoError;
    header.question_count = 1;
    header.answer_count = 2;
    let name = Domain::new("upstream-mismatched.test");
    let question = DnsQuestion {
        size: name.wire_len() + 4,
        name: name.clone(),
        record_type: RecordType::A,
        record_class: RecordClass::IN,
    };
    let upstream_response = DnsMessage {
        header,
        questions: vec![question],
        answers: vec![
            DnsResourceRecord::new(
                name.clone(),
                RecordType::A,
                RecordClass::IN,
                300,
                vec![1, 1, 1, 1],
            ),
            DnsResourceRecord::new(name, RecordType::A, RecordClass::IN, 60, vec![2, 2, 2, 2]),
        ],
        authority: vec![],
        additional: vec![],
    }
    .to_bytes();

    let store = Arc::new(DnsStoreMemory::new());
    let resolver = FakeResolver::instant(upstream_response);
    let (udp_addr, _tcp_addr) =
        helpers::spawn_with_store_and_resolver(Arc::clone(&store), resolver).await;

    let query = DnsMessage::query(7, "upstream-mismatched.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert_eq!(msg.answers.len(), 2, "both RRset members must be present");
    let ttls: Vec<u32> = msg.answers.iter().map(|r| r.ttl).collect();
    assert!(
        ttls.iter().all(|&ttl| ttl == 60),
        "a freshly forwarded RRset must be normalized to its minimum TTL (60) \
         before being sent to the first client, got {ttls:?} \
         (RFC 2181 §5.2: \"In no case may a server send an RRSet with TTLs not all equal\")"
    );
}

/// Spec: RFC 2181 §5.2 -- normalization must not cross distinct RRsets.
/// Verifies:
/// - Two different owner names, each with their own single-member RRset and TTL, keep their own TTLs.
/// - alpha.test's TTL (60) and beta.test's TTL (300) do not affect each other.
#[tokio::test]
async fn rfc2181_normalization_does_not_cross_contaminate_distinct_rrsets() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "alpha.test",
        RecordType::A,
        vec![1, 1, 1, 1],
        60,
        ValidationState::Indeterminate,
    );
    srv.store.insert_record(
        "beta.test",
        RecordType::A,
        vec![2, 2, 2, 2],
        300,
        ValidationState::Indeterminate,
    );

    let query_alpha = DnsMessage::query(5, "alpha.test", RecordType::A).to_bytes();
    let raw_alpha = helpers::udp_query(srv.udp_addr, &query_alpha).await;
    let msg_alpha = DnsMessage::from_bytes(&raw_alpha).unwrap();
    assert_eq!(
        msg_alpha
            .answers
            .first()
            .expect("answer must be present")
            .ttl,
        60,
        "a name with only its own single-member RRset must keep its own TTL"
    );

    let query_beta = DnsMessage::query(6, "beta.test", RecordType::A).to_bytes();
    let raw_beta = helpers::udp_query(srv.udp_addr, &query_beta).await;
    let msg_beta = DnsMessage::from_bytes(&raw_beta).unwrap();
    assert_eq!(
        msg_beta
            .answers
            .first()
            .expect("answer must be present")
            .ttl,
        300,
        "an unrelated name's RRset must not be normalized against a different name's TTL"
    );
}
