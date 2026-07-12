//! RFC 5936 -- AXFR zone transfer rejection compliance tests.
//! https://datatracker.ietf.org/doc/html/rfc5936
//!
//! RFC Coverage
//!
//! RFC 5936 (DNS Zone Transfer Protocol (AXFR)) defines the AXFR zone transfer
//! mechanism.  This server does not implement AXFR and must reject such requests:
//!
//! - A query with QTYPE=AXFR (type value 252) must return RCODE=4 (Not Implemented
//!   / NOTIMP), as the server does not support zone transfers.
//! - AXFR is only valid over TCP per RFC 5936 §2.2; a UDP AXFR query must be
//!   handled consistently (NOTIMP).
//!
//! Note: AXFR rejection is also covered by edge_cases::axfr_request_returns_notimp.
//! This file provides the explicit RFC-reference version of that test.
//!
//! Expected server behaviour
//!
//! - QTYPE=AXFR query returns NOTIMP over both UDP and TCP.

use super::super::helpers;

use ixtr::dns::dns_message::{DnsMessage, RecordType, ResponseCode};

/// Spec: RFC 5936 -- AXFR is not implemented and must be rejected.
/// Verifies:
/// - A QTYPE=AXFR query over UDP returns NOTIMP.
///
/// Known Limitation:
/// - Complements `edge_cases::axfr_request_returns_notimp`, which covers the same
///   behavior without an RFC label.
#[tokio::test]
async fn rfc5936_axfr_qtype_returns_notimp_over_udp() {
    let srv = helpers::spawn_non_recursive().await;

    let query = DnsMessage::query(1, "example.test", RecordType::AXFR).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NotImplemented,
        "AXFR query must return NOTIMP over UDP (RFC 5936)"
    );
}

/// Spec: RFC 5936 §2.2 -- AXFR is only valid over TCP.
/// Verifies:
/// - A QTYPE=AXFR query over TCP also returns NOTIMP.
///
/// Known Limitation:
/// - The server rejects AXFR outright rather than implementing it, so both transports
///   return the same NOTIMP rather than TCP being handled differently.
#[tokio::test]
async fn rfc5936_axfr_qtype_returns_notimp_over_tcp() {
    let srv = helpers::spawn_non_recursive().await;

    let query = DnsMessage::query(2, "example.test", RecordType::AXFR).to_bytes();
    let raw = helpers::tcp_query(srv.tcp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NotImplemented,
        "AXFR query must return NOTIMP over TCP (RFC 5936)"
    );
}

/// Spec: RFC 5936 -- NOTIMP response to AXFR must be well-formed.
/// Verifies:
/// - QR=1 is set in the response.
/// - The response ID matches the query ID.
/// - The answer section is empty.
/// - The authority section is empty.
#[tokio::test]
async fn rfc5936_axfr_notimp_response_is_well_formed() {
    let srv = helpers::spawn_non_recursive().await;

    let query = DnsMessage::query(0x1234, "example.test", RecordType::AXFR).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert!(
        msg.header.query_response,
        "QR=1 must be set in NOTIMP response"
    );
    assert_eq!(
        msg.header.id, 0x1234,
        "response ID must match query ID (RFC 1035 §4.1.1)"
    );
    assert!(
        msg.answers.is_empty(),
        "a rejected AXFR must not carry any zone records in the answer section"
    );
    assert!(
        msg.authority.is_empty(),
        "a rejected AXFR must not carry any zone records in the authority section"
    );
}
