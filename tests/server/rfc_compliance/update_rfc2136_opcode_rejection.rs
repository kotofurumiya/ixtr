//! RFC 2136 -- Dynamic Update opcode rejection compliance tests.
//! https://datatracker.ietf.org/doc/html/rfc2136
//!
//! RFC Coverage
//!
//! RFC 2136 (Dynamic Updates in the Domain Name System) defines the UPDATE
//! opcode (value 5), which lets a client add, remove, or replace records in an
//! authoritative zone at runtime.
//!
//! This server has no dynamic-update capability: zones are read-only at query
//! time. RFC 1035 §4.1.1 requires an unrecognized or unsupported opcode to be
//! rejected with RCODE=4 (Not Implemented), so an UPDATE request must not be
//! allowed to mutate zone data.
//!
//! Expected server behaviour
//!
//! - A query with opcode=5 (UPDATE) returns NOTIMP regardless of transport or
//!   the zone content targeted.

use super::super::helpers;

use ixtr::dns::dns_message::{DnsMessage, Opcode, RecordType, ResponseCode};

/// Spec: RFC 2136 / RFC 1035 §4.1.1 -- UPDATE opcode rejected as unimplemented.
/// Verifies:
/// - A query with opcode=5 (UPDATE) over UDP returns NOTIMP.
#[tokio::test]
async fn rfc2136_update_opcode_returns_notimp() {
    let srv = helpers::spawn_non_recursive().await;

    let query = helpers::build_custom_query(1, "update.test", RecordType::A, |h| {
        h.opcode = Opcode::Unknown(5);
    });
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NotImplemented,
        "UPDATE opcode must return NOTIMP (RFC 2136)"
    );
}

/// Spec: RFC 2136 / RFC 1035 §4.1.1 -- UPDATE opcode rejection is transport-independent.
/// Verifies:
/// - A query with opcode=5 (UPDATE) over TCP also returns NOTIMP.
#[tokio::test]
async fn rfc2136_update_over_tcp_returns_notimp() {
    let srv = helpers::spawn_non_recursive().await;

    let query = helpers::build_custom_query(2, "update.test", RecordType::A, |h| {
        h.opcode = Opcode::Unknown(5);
    });
    let raw = helpers::tcp_query(srv.tcp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NotImplemented,
        "UPDATE opcode must return NOTIMP over TCP (RFC 2136)"
    );
}

/// Spec: RFC 2136 -- rejected UPDATE must not mutate the zone.
/// Verifies:
/// - A record targeted by a rejected UPDATE remains unchanged afterward.
/// - The unchanged record is still servable by a subsequent query.
#[tokio::test]
async fn rfc2136_rejected_update_does_not_mutate_store() {
    use ixtr::dns::dnssec::ValidationState;

    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "stable.test",
        RecordType::A,
        vec![9, 9, 9, 9],
        300,
        ValidationState::Indeterminate,
    );

    let update = helpers::build_custom_query(3, "stable.test", RecordType::A, |h| {
        h.opcode = Opcode::Unknown(5);
    });
    helpers::udp_query(srv.udp_addr, &update).await;

    let query = DnsMessage::query(4, "stable.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert_eq!(
        msg.answers.first().map(|rr| rr.rdata.clone()),
        Some(vec![9, 9, 9, 9]),
        "rejected UPDATE must leave existing records untouched"
    );
}
