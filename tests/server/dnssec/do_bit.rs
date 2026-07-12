//! DO bit and OPT record integrity tests.
//!
//! Covers DNSSEC OK signaling, server response behaviour, and the prohibition
//! on duplicate OPT records as specified by:
//!
//! - **RFC 3225**: Indicating Resolver Support for DNSSEC (DO bit)
//! - **RFC 4035** §4.9.1: Resolver behaviour for DO-bearing queries
//! - **RFC 6891** §6.1.1: Only one OPT RR MAY be included in any DNS message

use super::super::helpers;

use std::sync::Arc;

use ixtr::dns::dns_message::{
    DnsHeader, DnsMessage, DnsQuestion, DnsResourceRecord, Domain, RecordClass, RecordType,
    ResponseCode,
};
use ixtr::dns::dnssec::ValidationState;
use ixtr::dns::resolver::FakeResolver;
use ixtr::server::store::DnsStoreMemory;

// Module-private helpers

/// Builds an EDNS(0) query with the DNSSEC OK (DO) bit set in the OPT TTL field.
///
/// RFC 3225 §3: the DO bit lives in bit 15 of the OPT pseudo-RR's 32-bit TTL field.
/// Setting `ttl = 0x00008000` asserts DO=1 while leaving ExtRCODE=0 and Version=0.
fn build_edns_do_query(id: u16, domain: &str, qtype: RecordType) -> Vec<u8> {
    let name = Domain::new(domain);
    let question = DnsQuestion {
        size: name.wire_len() + 4,
        name,
        record_type: qtype,
        record_class: RecordClass::IN,
    };
    let opt = DnsResourceRecord {
        name: Domain::new(""),
        record_type: RecordType::OPT,
        record_class: RecordClass::Unknown(4096),
        ttl: 0x0000_8000, // DO=1
        rdata_length: 0,
        rdata: vec![],
        size: 1 + 2 + 2 + 4 + 2,
    };
    let mut header = DnsHeader::new();
    header.id = id;
    header.question_count = 1;
    header.additional_count = 1;
    DnsMessage {
        header,
        questions: vec![question],
        answers: vec![],
        authority: vec![],
        additional: vec![opt],
    }
    .to_bytes()
}

/// Builds a fake upstream A-record response that also carries an EDNS OPT record.
///
/// Real resolvers always include OPT in their responses. This helper produces such
/// a response so that OPT-stripping behaviour can be tested end-to-end.
fn build_upstream_a_response_with_opt(id: u16, domain: &str, ip: [u8; 4], ttl: u32) -> Vec<u8> {
    let base = DnsMessage::a_response(id, domain, ip, ttl).to_bytes();
    let mut msg = DnsMessage::from_bytes(&base).unwrap();
    msg.additional.push(DnsResourceRecord {
        name: Domain::new(""),
        record_type: RecordType::OPT,
        record_class: RecordClass::Unknown(4096),
        ttl: 0,
        rdata_length: 0,
        rdata: vec![],
        size: 11,
    });
    msg.header.additional_count = msg.additional.len() as u16;
    msg.to_bytes()
}

/// Extracts the OPT record TTL from a response's additional section.
///
/// The OPT TTL encodes extended RCODE, EDNS version, and the DO flag.
/// Returns `None` when no OPT record is present.
fn opt_ttl(msg: &DnsMessage) -> Option<u32> {
    msg.additional
        .iter()
        .find(|rr| rr.record_type == RecordType::OPT)
        .map(|rr| rr.ttl)
}

/// Counts the number of OPT records in the additional section of a parsed message.
fn opt_count(msg: &DnsMessage) -> usize {
    msg.additional
        .iter()
        .filter(|rr| rr.record_type == RecordType::OPT)
        .count()
}

// DO bit (RFC 3225, RFC 4035 §4.9.1)

/// A query carrying DO=1 must not be rejected.
///
/// RFC 3225 §3: DO is a signal from the stub resolver; the server is not required
/// to act on it but must not treat it as a format error or unsupported operation.
#[tokio::test]
async fn dnssec_do_bit_query_accepted_without_rejection() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "do-accept.test",
        RecordType::A,
        vec![7, 7, 7, 7],
        300,
        ValidationState::Indeterminate,
    );

    let query = build_edns_do_query(300, "do-accept.test", RecordType::A);
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_ne!(
        msg.header.response_code,
        ResponseCode::FormatError,
        "DO=1 must not cause FORMERR"
    );
    assert_ne!(
        msg.header.response_code,
        ResponseCode::NotImplemented,
        "DO=1 must not cause NOTIMPL"
    );
}

/// The server must not set DO=1 in its OPT response when it cannot validate.
///
/// RFC 3225 §3: the server echoes DO=1 only if it is security-aware and can
/// return DNSSEC records. A non-validating proxy must not advertise DO support
/// it does not provide.
#[tokio::test]
async fn dnssec_do_bit_not_set_in_response_opt_ttl() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "do-resp.test",
        RecordType::A,
        vec![8, 8, 8, 8],
        300,
        ValidationState::Indeterminate,
    );

    let query = build_edns_do_query(301, "do-resp.test", RecordType::A);
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    if let Some(ttl) = opt_ttl(&msg) {
        assert_eq!(
            ttl & 0x0000_8000,
            0,
            "DO bit must not be set in OPT response of a non-validating server (RFC 3225 §3)"
        );
    }
    // Absence of OPT in response also satisfies the requirement.
}

/// The correct answer is returned even when the query carries DO=1.
#[tokio::test]
async fn dnssec_do_bit_query_returns_correct_answer() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "do-answer.test",
        RecordType::A,
        vec![9, 9, 9, 9],
        300,
        ValidationState::Indeterminate,
    );

    let query = build_edns_do_query(302, "do-answer.test", RecordType::A);
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        !msg.answers.is_empty(),
        "DO=1 query must still receive answers"
    );
    assert_eq!(msg.answers[0].rdata, vec![9, 9, 9, 9]);
}

/// A DO=1 query for a non-existent name receives NXDOMAIN, not an error tied to DNSSEC.
#[tokio::test]
async fn dnssec_do_bit_nxdomain_still_returned() {
    let srv = helpers::spawn_non_recursive().await;

    let query = build_edns_do_query(303, "nxd-do.test", RecordType::A);
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NameError,
        "NXDOMAIN must be returned for a DO=1 query for a non-existent name"
    );
}

/// DO=1 in the query does not cause the server to fabricate AD=1 in its response.
///
/// DO signals that the client can handle DNSSEC records; it is unrelated to
/// whether this server has validated those records (RFC 4033 §3.2.3).
#[tokio::test]
async fn dnssec_do_bit_in_query_does_not_trigger_ad_in_response() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "do-no-ad.test",
        RecordType::A,
        vec![10, 10, 10, 10],
        300,
        ValidationState::Indeterminate,
    );

    let query = build_edns_do_query(304, "do-no-ad.test", RecordType::A);
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert!(
        !msg.header.authentic_data,
        "DO=1 in query must not cause AD=1 in a non-validating server's response (RFC 4033 §3.2.3)"
    );
}

// OPT record integrity (RFC 6891 §6.1.1)

/// A cache-hit response to an EDNS query must contain exactly one OPT record.
///
/// When caching an upstream response, the server strips the upstream OPT record so
/// that `append_edns_opt` can add a single server-side OPT on each cache hit. Without
/// this stripping a second OPT would be appended, violating RFC 6891 §6.1.1 ("Only
/// one OPT RR MAY be included in any DNS message").
#[tokio::test]
async fn dnssec_no_duplicate_opt_on_cache_hit_after_upstream_with_opt() {
    let store = Arc::new(DnsStoreMemory::new());
    // Upstream response that already carries an OPT record (as real resolvers do).
    let upstream = build_upstream_a_response_with_opt(1, "opt-dup.test", [11, 11, 11, 11], 300);
    let srv =
        helpers::spawn_with_resolver(Arc::clone(&store), FakeResolver::instant(upstream)).await;

    // EDNS query: causes edns_payload to be Some, triggering OPT handling on cache hit.
    let edns_q = helpers::build_edns_query(400, "opt-dup.test", RecordType::A, 4096);

    let _ = helpers::udp_query(srv.udp_addr, &edns_q).await; // seed cache
    let raw2 = helpers::udp_query(srv.udp_addr, &edns_q).await; // cache hit
    let msg2 = DnsMessage::from_bytes(&raw2).unwrap();

    assert_eq!(
        opt_count(&msg2),
        1,
        "cache hit must have exactly one OPT record (RFC 6891 §6.1.1)"
    );
}
