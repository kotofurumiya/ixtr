//! RFC 1996 -- Zone change NOTIFY opcode rejection compliance tests.
//! https://datatracker.ietf.org/doc/html/rfc1996
//!
//! RFC Coverage
//!
//! RFC 1996 (A Mechanism for Prompt Notification of Zone Changes) defines the
//! NOTIFY opcode (value 4), sent by a primary server to secondaries to announce
//! that a zone has changed.
//!
//! This server has no secondary-server role and does not implement zone transfer
//! (see dns_rfc5936_axfr_rejection), so it must not accept NOTIFY as a valid
//! operation. RFC 1035 §4.1.1 requires an unrecognized or unsupported opcode to
//! be rejected with RCODE=4 (Not Implemented).
//!
//! Expected server behaviour
//!
//! - A query with opcode=4 (NOTIFY) returns NOTIMP regardless of transport or
//!   question content.

use super::super::helpers;

use ixtr::dns::dns_message::{DnsMessage, Opcode, RecordType, ResponseCode};

/// Spec: RFC 1035 §4.1.1 -- unsupported opcode is rejected with NOTIMP.
/// Verifies:
/// - A query with opcode=4 (NOTIFY, RFC 1996) returns NOTIMP over UDP.
///
/// Known Limitation:
/// - This server has no secondary-server role and does not implement NOTIFY
///   handling (see also dns_rfc5936_axfr_rejection for the related
///   zone-transfer rejection).
#[tokio::test]
async fn rfc1996_notify_opcode_returns_notimp() {
    let srv = helpers::spawn_non_recursive().await;

    let query = helpers::build_custom_query(1, "notify.test", RecordType::SOA, |h| {
        h.opcode = Opcode::Unknown(4);
    });
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NotImplemented,
        "NOTIFY opcode must return NOTIMP (RFC 1996)"
    );
}

/// Spec: RFC 1035 §4.1.1 -- unsupported opcode rejection is transport-independent.
/// Verifies:
/// - A query with opcode=4 (NOTIFY) returns NOTIMP over TCP as well as UDP.
#[tokio::test]
async fn rfc1996_notify_over_tcp_returns_notimp() {
    let srv = helpers::spawn_non_recursive().await;

    let query = helpers::build_custom_query(2, "notify.test", RecordType::SOA, |h| {
        h.opcode = Opcode::Unknown(4);
    });
    let raw = helpers::tcp_query(srv.tcp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NotImplemented,
        "NOTIFY opcode must return NOTIMP over TCP (RFC 1996)"
    );
}
