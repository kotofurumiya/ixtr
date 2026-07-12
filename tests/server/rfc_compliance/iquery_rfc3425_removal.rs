//! RFC 3425 -- IQUERY opcode removal compliance tests.
//! https://datatracker.ietf.org/doc/html/rfc3425
//!
//! RFC Coverage
//!
//! RFC 3425 (Obsoleting IQUERY) formally removes the IQUERY opcode (opcode value 1)
//! from the DNS specification.  The document requires that:
//!
//! - Servers receiving a query with opcode 1 (IQUERY) must return a response with
//!   RCODE=4 (Not Implemented / NOTIMP).
//! - Servers must not attempt to process IQUERY semantics, as the operation is
//!   undefined and its only previous implementation was removed.
//!
//! Note: this behaviour is also covered by edge_cases::unsupported_opcode_iquery_returns_notimp.
//! This file provides the explicit RFC-reference version of that test.
//!
//! Expected server behaviour
//!
//! - IQUERY query (opcode 1) returns NOTIMP regardless of the question content.

use super::super::helpers;

use ixtr::dns::dns_message::{DnsMessage, Opcode, RecordType, ResponseCode};

/// Spec: RFC 3425 -- IQUERY opcode is formally removed.
/// Verifies:
/// - A query with opcode IQUERY (1) over UDP returns NOTIMP.
///
/// Known Limitation:
/// - See also edge_cases::unsupported_opcode_iquery_returns_notimp for the
///   non-RFC-labeled version of this test.
#[tokio::test]
async fn rfc3425_iquery_opcode_returns_notimp() {
    let srv = helpers::spawn_non_recursive().await;

    // Build a query with opcode = 1 (IQUERY, Opcode::InverseQuery).
    let query = helpers::build_custom_query(1, "example.test", RecordType::A, |h| {
        h.opcode = Opcode::InverseQuery;
    });
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NotImplemented,
        "IQUERY opcode must return NOTIMP (RFC 3425)"
    );
}

/// Spec: RFC 3425 -- IQUERY opcode is formally removed.
/// Verifies:
/// - A query with opcode IQUERY (1) over TCP returns NOTIMP.
/// - The transport (TCP vs UDP) does not affect the rejection.
#[tokio::test]
async fn rfc3425_iquery_over_tcp_returns_notimp() {
    let srv = helpers::spawn_non_recursive().await;

    let query = helpers::build_custom_query(2, "example.test", RecordType::A, |h| {
        h.opcode = Opcode::InverseQuery;
    });
    let raw = helpers::tcp_query(srv.tcp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NotImplemented,
        "IQUERY opcode must return NOTIMP over TCP (RFC 3425)"
    );
}

/// Spec: RFC 3425 -- IQUERY NOTIMP response is well-formed.
/// Verifies:
/// - QR=1 is set in the NOTIMP response.
/// - The response ID matches the query ID.
#[tokio::test]
async fn rfc3425_iquery_notimp_response_is_well_formed() {
    let srv = helpers::spawn_non_recursive().await;

    let query = helpers::build_custom_query(0xABCD, "example.test", RecordType::A, |h| {
        h.opcode = Opcode::InverseQuery;
    });
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert!(
        msg.header.query_response,
        "QR=1 must be set in NOTIMP response"
    );
    assert_eq!(
        msg.header.id, 0xABCD,
        "response ID must match query ID (RFC 1035 §4.1.1)"
    );
}
