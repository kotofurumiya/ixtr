//! RFC 1035 §4.1.1 -- NXDOMAIN response behaviour tests.
//! https://datatracker.ietf.org/doc/html/rfc1035
//!
//! ## RFC Coverage
//!
//! RFC 1035 §4.1.1 (Name errors) specifies:
//!
//! - When a queried name does not exist, the response code must be NameError
//!   (NXDOMAIN, RCODE=3).
//! - The answer section must be empty for an NXDOMAIN response.
//! - NXDOMAIN is authoritative: the response indicates the name definitively
//!   does not exist, not just that it could not be resolved.
//!
//! ## Separation note
//!
//! RFC 2308 (negative caching / NODATA)  → dns_rfc2308_negative_caching.rs.
//! This file covers the fundamental RFC 1035 §4.1.1 NXDOMAIN semantics distinct
//! from negative caching and SOA authority concerns.

use super::super::helpers;

use std::sync::Arc;

use ixtr::dns::dns_message::{DnsMessage, RecordType, ResponseCode};
use ixtr::dns::dnssec::ValidationState;
use ixtr::server::store::DnsStoreMemory;

/// Spec: RFC 1035 §4.1.1 -- unknown name returns NXDOMAIN.
/// Verifies:
/// - A query for an unknown name returns NameError (NXDOMAIN).
/// - The answer section is empty.
#[tokio::test]
async fn rfc1035_unknown_name_returns_nxdomain() {
    let srv = helpers::spawn_non_recursive().await;

    let query = DnsMessage::query(1, "ghost.rfc1035.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NameError,
        "unknown name must return NXDOMAIN (RFC 1035 §4.1.1)"
    );
    assert!(
        msg.answers.is_empty(),
        "NXDOMAIN response must have an empty answer section (RFC 1035 §4.1.1)"
    );
}

/// Spec: RFC 1035 §4.1.1 -- NXDOMAIN response is well-formed.
/// Verifies:
/// - The response echoes the query ID.
/// - QR=1 is set in the response.
/// - The response code is NameError.
#[tokio::test]
async fn rfc1035_nxdomain_response_is_well_formed() {
    let srv = helpers::spawn_non_recursive().await;

    let query = DnsMessage::query(0x5678, "ghost2.rfc1035.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.id, 0x5678, "NXDOMAIN must echo the query ID");
    assert!(
        msg.header.query_response,
        "QR=1 must be set in NXDOMAIN response"
    );
    assert_eq!(msg.header.response_code, ResponseCode::NameError);
}

/// Spec: RFC 1035 §4.1.1 -- NXDOMAIN is independent of QTYPE.
/// Verifies:
/// - A query for a name in no zone the server holds returns NXDOMAIN for
///   AAAA, MX, NS, and TXT QTYPEs alike.
#[tokio::test]
async fn rfc1035_nxdomain_for_any_qtype_on_unknown_name() {
    let srv = helpers::spawn_non_recursive().await;

    for (id, qtype) in [
        (2u16, RecordType::AAAA),
        (3u16, RecordType::MX),
        (4u16, RecordType::NS),
        (5u16, RecordType::TXT),
    ] {
        let query = DnsMessage::query(id, "ghost3.rfc1035.test", qtype).to_bytes();
        let raw = helpers::udp_query(srv.udp_addr, &query).await;
        let msg = DnsMessage::from_bytes(&raw).unwrap();

        assert_eq!(
            msg.header.response_code,
            ResponseCode::NameError,
            "QTYPE={qtype:?} query for unknown name must return NXDOMAIN"
        );
    }
}

/// Spec: RFC 1035 §4.1.1 -- NXDOMAIN reflects current store state.
/// Verifies:
/// - A query for a name with no stored record returns NXDOMAIN.
/// - After a record is inserted for that name, the same query returns NOERROR.
#[tokio::test]
async fn rfc1035_nxdomain_cleared_by_positive_record() {
    let store = Arc::new(DnsStoreMemory::new());
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    // First: name is unknown.
    let q1 = DnsMessage::query(6, "dynamic.rfc1035.test", RecordType::A).to_bytes();
    let raw1 = helpers::udp_query(srv.udp_addr, &q1).await;
    let msg1 = DnsMessage::from_bytes(&raw1).unwrap();
    assert_eq!(msg1.header.response_code, ResponseCode::NameError);

    // Insert a record.
    store.insert_record(
        "dynamic.rfc1035.test",
        RecordType::A,
        vec![127, 0, 0, 1],
        300,
        ValidationState::Indeterminate,
    );

    // Second: name now exists.
    let raw2 = helpers::udp_query(srv.udp_addr, &q1).await;
    let msg2 = DnsMessage::from_bytes(&raw2).unwrap();
    assert_eq!(
        msg2.header.response_code,
        ResponseCode::NoError,
        "inserting a record must clear the NXDOMAIN for that name"
    );
}
