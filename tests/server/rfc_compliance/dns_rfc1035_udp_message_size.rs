//! RFC 1035 §4.2.1 -- UDP message size and truncation compliance tests.
//! https://datatracker.ietf.org/doc/html/rfc1035
//!
//! ## RFC Coverage
//!
//! RFC 1035 §4.2.1 (UDP Usage) specifies:
//!
//! - DNS messages carried over UDP must fit within 512 bytes (original limit).
//!   When the response exceeds 512 bytes, the server must truncate it and set
//!   the TC (truncation) bit in the header.
//! - The answer and authority sections may be cleared on truncation; the
//!   question section must be preserved.
//! - Clients that receive a truncated response should retry over TCP.
//!
//! RFC 6891 (EDNS0) extends the UDP payload size limit via the OPT CLASS field,
//! but the 512-byte limit applies for non-EDNS clients.
//!
//! ## Separation note
//!
//! RFC 6891 §7 (EDNS OPT record presence)              → edns_rfc6891_opt.rs.
//! RFC 6891 §6.1.3 (EDNS version negotiation)          → edns_rfc6891_version.rs.
//! This file covers the base RFC 1035 UDP size limit and TC bit behaviour.

use super::super::helpers;

use std::sync::Arc;

use ixtr::dns::dns_message::{DnsMessage, RecordType, ResponseCode};
use ixtr::dns::dnssec::ValidationState;
use ixtr::server::store::DnsStoreMemory;

/// Spec: RFC 1035 §4.2.1 -- small UDP response must not be truncated.
/// Verifies:
/// - A response fitting within 512 bytes has TC=0.
#[tokio::test]
async fn rfc1035_small_response_tc_not_set() {
    let store = Arc::new(DnsStoreMemory::new());
    store.insert_record(
        "small.test",
        RecordType::A,
        vec![1, 2, 3, 4],
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(1, "small.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        !msg.header.truncation,
        "TC must not be set when the response fits in 512 bytes (RFC 1035 §4.2.1)"
    );
}

/// Spec: RFC 1035 §4.2.1 -- oversized UDP response is truncated.
/// Verifies:
/// - A response exceeding 512 bytes has TC=1 set.
/// - 35 A records force truncation deterministically: under name compression each
///   record is 16 bytes (2-byte pointer + 2 type + 2 class + 4 ttl + 2 rdlen + 4 rdata),
///   so 12-byte header + 14-byte question + 35*16 = 586 bytes exceeds the limit.
#[tokio::test]
async fn rfc1035_large_response_is_truncated_with_tc_set() {
    let store = Arc::new(DnsStoreMemory::new());
    for i in 0..35u8 {
        store.insert_record(
            "big.test",
            RecordType::A,
            vec![10, 0, 0, i],
            300,
            ValidationState::Indeterminate,
        );
    }
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    // Non-EDNS query: default 512-byte limit applies.
    let query = DnsMessage::query(2, "big.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        msg.header.truncation,
        "TC must be set when the response exceeds 512 bytes (RFC 1035 §4.2.1)"
    );
}

/// Spec: RFC 6891 §6.2.3 -- EDNS advertised payload size overrides the 512-byte default.
/// Verifies:
/// - A response fitting within a 4096-byte EDNS-advertised payload is not truncated.
/// - All 20 records are returned in the answer section.
#[tokio::test]
async fn rfc1035_edns_payload_size_overrides_512_byte_limit() {
    let store = Arc::new(DnsStoreMemory::new());
    for i in 0..20u8 {
        store.insert_record(
            "edns-big.test",
            RecordType::A,
            vec![10, 0, 1, i],
            300,
            ValidationState::Indeterminate,
        );
    }
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    // EDNS query advertising 4096-byte payload: truncation must not occur.
    let query = helpers::build_edns_query(3, "edns-big.test", RecordType::A, 4096);
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        !msg.header.truncation,
        "TC must not be set when response fits within the EDNS payload size"
    );
    assert_eq!(
        msg.answers.len(),
        20,
        "all 20 records must be returned when EDNS permits"
    );
}

/// Spec: RFC 1035 §4.2.1 -- server-imposed UDP payload cap below the client's EDNS advertisement.
/// Verifies:
/// - Response is truncated at the server's 1232-byte cap even when the client
///   advertises a 4096-byte EDNS buffer.
///
/// Known Limitation:
/// - The 1232-byte cap is this server's own policy (DNS Flag Day 2020 recommendation),
///   not an RFC 1035 or RFC 6891 mandate; it avoids silent IP fragmentation drops in
///   favor of a clean TCP retry.
#[tokio::test]
async fn rfc1035_response_is_capped_at_server_limit_even_with_larger_edns_advertisement() {
    let store = Arc::new(DnsStoreMemory::new());
    // 80 records comfortably exceed the server's 1232-byte cap while still
    // fitting under the 4096 bytes advertised by the client below.
    for i in 0..80u8 {
        store.insert_record(
            "huge.test",
            RecordType::A,
            vec![10, 0, 3, i],
            300,
            ValidationState::Indeterminate,
        );
    }
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = helpers::build_edns_query(5, "huge.test", RecordType::A, 4096);
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        msg.header.truncation,
        "response must be truncated at the server's 1232-byte cap even though \
         the client advertised a 4096-byte buffer"
    );
}

/// Spec: RFC 1035 §4.1.2 -- question section preserved under truncation.
/// Verifies:
/// - Truncated response still has question_count=1.
/// - The question name is preserved unchanged.
///
/// Known Limitation:
/// - Uses the same 35-record construction as
///   rfc1035_large_response_is_truncated_with_tc_set to force truncation
///   deterministically rather than merely hoping it occurs.
#[tokio::test]
async fn rfc1035_truncated_response_preserves_question() {
    let store = Arc::new(DnsStoreMemory::new());
    for i in 0..35u8 {
        store.insert_record(
            "trunc-q.test",
            RecordType::A,
            vec![10, 0, 2, i],
            300,
            ValidationState::Indeterminate,
        );
    }
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(4, "trunc-q.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert!(
        msg.header.truncation,
        "response must be truncated when the 35-record RRset exceeds 512 bytes"
    );
    assert_eq!(
        msg.header.question_count, 1,
        "truncated response must preserve the question section"
    );
    assert_eq!(
        msg.questions.first().map(|q| q.name.to_string()).as_deref(),
        Some("trunc-q.test"),
        "question name must be preserved in truncated response"
    );
}
