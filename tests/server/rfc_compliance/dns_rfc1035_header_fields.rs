//! RFC 1035 §4.1.1 -- DNS message header field compliance tests.
//! https://datatracker.ietf.org/doc/html/rfc1035
//!
//! ## RFC Coverage
//!
//! RFC 1035 §4.1.1 (Message Header) specifies the following rules for response
//! header fields that the server must satisfy:
//!
//! - ID: The response ID must equal the query ID so the client can correlate
//!   request and response.
//! - QR bit: Must be 1 in all responses (distinguishes responses from queries).
//! - RD bit: Must be copied from the query to the response, including on
//!   cache-hit paths where the stored wire carries a different RD value.
//! - Opcode: Must be copied from the query to the response unchanged.
//! - RA bit: Must be 1 when a recursive resolver is configured; 0 otherwise.
//! - AA bit: Set only for data this server is authoritative for, never on an
//!   answer it resolved from another server.
//!
//! ## Test strategy
//!
//! Most tests use `spawn_non_recursive()` (no resolver) to avoid forwarding.
//! `rfc1035_ra_bit_set_with_resolver` seeds the record directly so the server
//! serves a cache-hit response with RA=1 from its own header-building path.
//! `rfc1035_rd_bit_preserved_on_cache_hit` targets `serve_cached_rawwire`, where
//! the stored wire carries RD=0 but the current client query has RD=1.

use super::super::helpers;

use std::sync::Arc;

use ixtr::dns::dns_message::{
    DnsHeader, DnsMessage, DnsResourceRecord, Domain, Opcode, RecordClass, RecordType,
};
use ixtr::dns::dnssec::ValidationState;
use ixtr::dns::resolver::FakeResolver;
use ixtr::server::store::DnsStoreMemory;

/// Spec: RFC 1035 §4.1.1 -- response ID must mirror query ID.
/// Verifies:
/// - Response header ID equals the query ID.
#[tokio::test]
async fn rfc1035_id_preserved_in_response() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "id.test",
        RecordType::A,
        vec![1, 2, 3, 4],
        300,
        ValidationState::Indeterminate,
    );

    let query = DnsMessage::query(0xBEEF, "id.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.id, 0xBEEF, "response ID must mirror query ID");
}

/// Spec: RFC 1035 §4.1.1 -- QR bit must be set in responses.
/// Verifies:
/// - QR=1 is set in the response header.
#[tokio::test]
async fn rfc1035_qr_bit_set_in_response() {
    let srv = helpers::spawn_non_recursive().await;

    let query = DnsMessage::query(1, "qr.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert!(
        msg.header.query_response,
        "QR=1 must be set in every response"
    );
}

/// Spec: RFC 1035 §4.1.1 -- RD bit copied from query to response.
/// Verifies:
/// - RD=1 sent by the client is preserved in the response header.
#[tokio::test]
async fn rfc1035_rd_bit_preserved_in_response() {
    let srv = helpers::spawn_non_recursive().await;

    let query =
        helpers::build_custom_query(2, "rd.test", RecordType::A, |h| h.recursion_desired = true);
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert!(
        msg.header.recursion_desired,
        "RD=1 from query must be preserved in response"
    );
}

/// Spec: RFC 1035 §4.1.1 -- RD bit copied from query to response.
/// Verifies:
/// - RD=0 sent by the client is preserved in the response header.
/// - The server does not force RD=1 regardless of what the client sent.
#[tokio::test]
async fn rfc1035_rd_bit_zero_preserved_in_response() {
    let srv = helpers::spawn_non_recursive().await;

    let query = helpers::build_custom_query(6, "rd-zero.test", RecordType::A, |h| {
        h.recursion_desired = false
    });
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert!(
        !msg.header.recursion_desired,
        "RD=0 from query must be preserved in response"
    );
}

/// Spec: RFC 1035 §4.1.1 -- opcode copied from query to response.
/// Verifies:
/// - Opcode::Query in the query is echoed unchanged in the response.
#[tokio::test]
async fn rfc1035_opcode_preserved_in_response() {
    let srv = helpers::spawn_non_recursive().await;

    // The server only processes Opcode::Query; send one and verify it is echoed back.
    let query = DnsMessage::query(3, "op.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.opcode,
        Opcode::Query,
        "opcode must be copied from query to response"
    );
}

/// Spec: RFC 1035 §4.1.1 -- RA bit set when recursion is available.
/// Verifies:
/// - RA=1 is set when a recursive resolver is configured.
///
/// Known Limitation:
/// - Only the cache-hit path is exercised: the server sets RA on responses
///   it builds itself, while forwarded upstream bytes pass through as-is,
///   so the record is seeded directly in the store rather than resolved
///   via the fake resolver.
#[tokio::test]
async fn rfc1035_ra_bit_set_with_resolver() {
    let fake_resp = DnsMessage::a_response(4, "ra-yes.test", [1, 1, 1, 1], 60).to_bytes();
    let store = Arc::new(DnsStoreMemory::new());
    // Seed the record directly so the server serves it from cache (not upstream).
    store.insert_record(
        "ra-yes.test",
        RecordType::A,
        vec![1, 1, 1, 1],
        300,
        ValidationState::Indeterminate,
    );
    let srv =
        helpers::spawn_with_resolver(Arc::clone(&store), FakeResolver::instant(fake_resp)).await;

    let query = DnsMessage::query(4, "ra-yes.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert!(
        msg.header.recursion_available,
        "RA=1 must be advertised when a recursive resolver is configured"
    );
}

/// Spec: RFC 1035 §4.1.1 -- RA bit unset when recursion is unavailable.
/// Verifies:
/// - RA=0 is set when no recursive resolver is configured.
#[tokio::test]
async fn rfc1035_ra_bit_unset_without_resolver() {
    let srv = helpers::spawn_non_recursive().await;

    let query = DnsMessage::query(5, "ra-no.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert!(
        !msg.header.recursion_available,
        "RA=0 must be set when no recursive resolver is configured"
    );
}

/// Spec: RFC 1035 §4.1.1 -- RD bit copied from query to response.
/// Verifies:
/// - RD=1 from the query is preserved in a cache-hit response, where the
///   stored wire was built independently of the current request's RD bit.
///
/// Known Limitation:
/// - Complements `rfc1035_rd_bit_preserved_in_response`, which only
///   exercises the locally-generated NXDOMAIN path (build_response); this
///   test targets the cache-hit path (serve_cached_rawwire) instead.
#[tokio::test]
async fn rfc1035_rd_bit_preserved_on_cache_hit() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "rd-cache.test",
        RecordType::A,
        vec![1, 2, 3, 4],
        300,
        ValidationState::Indeterminate,
    );

    // RD=1 query that hits the cache.
    // The cached wire was built with DnsHeader::new() (RD=false), so the bug
    // manifests as RD=0 in the response even though the client sent RD=1.
    let query = helpers::build_custom_query(12, "rd-cache.test", RecordType::A, |h| {
        h.recursion_desired = true
    });
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert!(
        msg.header.recursion_desired,
        "RD=1 from query must be preserved in a cache-hit response (RFC 1035 §4.1.1)"
    );
}

/// Builds an upstream A answer for `name` that claims authority (AA=1), as an
/// authoritative server would send it to a resolver.
fn authoritative_upstream_answer(name: &str) -> Vec<u8> {
    let mut msg = DnsMessage::query(0, name, RecordType::A);
    msg.header = DnsHeader {
        query_response: true,
        authoritative_answer: true,
        question_count: 1,
        answer_count: 1,
        ..DnsHeader::new()
    };
    msg.answers.push(DnsResourceRecord::new(
        Domain::new(name),
        RecordType::A,
        RecordClass::IN,
        300,
        vec![192, 0, 2, 1],
    ));
    msg.to_bytes()
}

/// Spec: RFC 1035 §4.1.1: AA marks answers from an authority for the name.
/// Verifies:
/// - A resolved answer has AA=0 even though the upstream authority set AA=1.
/// - AA stays clear on the fresh answer and on later cache hits, including a
///   query without EDNS that the UDP fastpath serves.
#[tokio::test]
async fn rfc1035_aa_bit_clear_on_resolved_answers() {
    let name = "aa-upstream.test";
    let srv = helpers::spawn_listener_with_resolver(
        Arc::new(DnsStoreMemory::new()),
        FakeResolver::instant(authoritative_upstream_answer(name)),
    )
    .await;

    let mut edns_query = DnsMessage::query(1, name, RecordType::A);
    edns_query.request_dnssec_records(1232);
    let queries = [
        (
            "fresh",
            DnsMessage::query(2, name, RecordType::A).to_bytes(),
        ),
        (
            "cached no-EDNS",
            DnsMessage::query(3, name, RecordType::A).to_bytes(),
        ),
        ("cached EDNS", edns_query.to_bytes()),
    ];
    for (label, query) in queries {
        let raw = helpers::udp_query(srv.udp_addr, &query).await;
        let msg = DnsMessage::from_bytes(&raw).unwrap();
        assert_eq!(
            msg.answers.len(),
            1,
            "{label}: expected the upstream answer"
        );
        assert!(
            !msg.header.authoritative_answer,
            "{label}: AA must be 0 on an answer this server resolved (RFC 1035 §4.1.1)"
        );
    }
}

/// Spec: RFC 1035 §4.1.1 (RD) and RFC 4035 §3.2 (CD): both are copied from the query.
/// Verifies:
/// - A query without EDNS served from the cached wire by the UDP fastpath
///   carries this query's RD and CD, not those of the query that filled the cache.
#[tokio::test]
async fn rfc1035_rd_and_cd_bits_mirrored_on_fastpath_hit() {
    let name = "rdcd-fastpath.test";
    let srv = helpers::spawn_listener_with_resolver(
        Arc::new(DnsStoreMemory::new()),
        FakeResolver::instant(authoritative_upstream_answer(name)),
    )
    .await;

    let fill = helpers::build_custom_query(1, name, RecordType::A, |h| {
        h.recursion_desired = true;
        h.checking_disabled = true;
    });
    helpers::udp_query(srv.udp_addr, &fill).await;

    for (rd, cd) in [(false, false), (true, false), (false, true), (true, true)] {
        let query = helpers::build_custom_query(2, name, RecordType::A, |h| {
            h.recursion_desired = rd;
            h.checking_disabled = cd;
        });
        let raw = helpers::udp_query(srv.udp_addr, &query).await;
        let msg = DnsMessage::from_bytes(&raw).unwrap();
        assert_eq!(msg.answers.len(), 1, "expected a cache hit");
        assert_eq!(msg.header.recursion_desired, rd, "RD must mirror the query");
        assert_eq!(msg.header.checking_disabled, cd, "CD must mirror the query");
    }
}
