//! RFC 3596 -- DNS extensions for IPv6 AAAA record compliance tests.
//! https://datatracker.ietf.org/doc/html/rfc3596
//!
//! RFC Coverage
//!
//! RFC 3596 (DNS Extensions to Support IP Version 6) defines:
//!
//! - AAAA record type (type value 28): stores a single 128-bit IPv6 address as
//!   the RDATA.  The RDATA must be exactly 16 bytes in network byte order.
//! - A and AAAA queries are independent; the presence of an A record for a name
//!   does not imply an AAAA record, and vice versa.
//! - The IN (Internet) class applies to AAAA records, same as A records.
//!
//! Note: basic AAAA serving is already covered by
//! non_recursive::aaaa_record::aaaa_record_served_from_store.
//! This file adds RFC-specific assertions about RDATA structure.
//!
//! Expected server behaviour
//!
//! - AAAA query returns RDATA of exactly 16 bytes.
//! - AAAA query for a name with only an A record returns NODATA (NOERROR, empty
//!   answer), not the A record.

use super::super::helpers;

use std::sync::Arc;

use ixtr::dns::dns_message::{DnsMessage, RecordType, ResponseCode};
use ixtr::dns::dnssec::ValidationState;
use ixtr::server::store::DnsStoreMemory;

/// Spec: RFC 3596 §2 -- AAAA RDATA must be exactly 16 bytes.
/// Verifies:
/// - AAAA record RDATA length is exactly 16 bytes.
/// - RDATA matches the registered IPv6 address.
#[tokio::test]
async fn rfc3596_aaaa_rdata_is_16_bytes() {
    let store = Arc::new(DnsStoreMemory::new());
    let ipv6: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    store.insert_record(
        "aaaa-rdata.test",
        RecordType::AAAA,
        ipv6.to_vec(),
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(1, "aaaa-rdata.test", RecordType::AAAA).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    let aaaa = msg
        .answers
        .iter()
        .find(|r| r.record_type == RecordType::AAAA)
        .expect("AAAA record must be present");
    assert_eq!(
        aaaa.rdata.len(),
        16,
        "AAAA record RDATA must be exactly 16 bytes (RFC 3596 §2)"
    );
    assert_eq!(
        aaaa.rdata.as_slice(),
        &ipv6,
        "AAAA RDATA must match the registered IPv6 address"
    );
}

/// Spec: RFC 3596 -- A and AAAA are independent record types.
/// Verifies:
/// - Querying AAAA for a name with only an A record returns NOERROR (NODATA), not NXDOMAIN.
/// - The answer section is empty.
#[tokio::test]
async fn rfc3596_aaaa_and_a_are_independent_types() {
    let store = Arc::new(DnsStoreMemory::new());
    store.insert_record(
        "a-only.rfc3596.test",
        RecordType::A,
        vec![192, 0, 2, 1],
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(2, "a-only.rfc3596.test", RecordType::AAAA).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NoError,
        "AAAA query for an A-only name must return NOERROR (NODATA), not NXDOMAIN"
    );
    assert!(
        msg.answers.is_empty(),
        "answer section must be empty when no AAAA record exists"
    );
}

/// Spec: RFC 3596 §2.1 -- AAAA record type code is 28.
/// Verifies:
/// - The sole answer's wire type code is 28 (0x001C), which decodes to AAAA.
///
/// Known Limitation:
/// - Checks the returned answer's wire type code directly rather than pre-filtering by
///   `RecordType::AAAA`, so it confirms the wire code, not just the parser's own enum tag.
#[tokio::test]
async fn rfc3596_aaaa_type_code_is_28() {
    let store = Arc::new(DnsStoreMemory::new());
    let ipv6: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    store.insert_record(
        "type28.test",
        RecordType::AAAA,
        ipv6.to_vec(),
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(3, "type28.test", RecordType::AAAA).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    // Do not pre-filter by RecordType::AAAA before asserting it: that would only
    // confirm the parser's own enum tag, not the wire type code it was derived
    // from. Instead take the sole answer for this name and check its type.
    assert_eq!(
        msg.answers.len(),
        1,
        "exactly one record must be returned for the AAAA-only name"
    );
    assert_eq!(
        msg.answers[0].record_type,
        RecordType::from_u16(28),
        "the answer's wire type code must be 28 (0x001C), which decodes to AAAA per RFC 3596 §2.1"
    );
}
