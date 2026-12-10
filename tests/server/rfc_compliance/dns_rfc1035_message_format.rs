//! DNS message format compliance tests (RFC 1035 §4.1, RFC 9619).
//! https://datatracker.ietf.org/doc/html/rfc1035
//! https://datatracker.ietf.org/doc/html/rfc9619
//!
//! ## RFC Coverage
//!
//! RFC 1035 §4.1 specifies the DNS message format requirements not covered by
//! the header-fields and TCP-framing test files:
//!
//! - §4.1.1: QDCOUNT (a header field) counts the entries in the question
//!   section. A query without a question has nothing to answer, so the server
//!   rejects QDCOUNT=0 with FORMERR.
//! - RFC 9619 §4 updates RFC 1035: a message with OPCODE=QUERY must not carry
//!   more than one question. The server rejects QDCOUNT>1 with FORMERR over
//!   every transport.
//! - §4.1.1: A response message (QR=1) arriving at the server must be rejected
//!   (prevents reflection/loop attacks).
//! - §4.1.1: Unknown opcodes must return NOTIMP.
//! - §4.1: The response question section must echo the query question.
//!
//! ## Separation note
//!
//! RFC 1035 §4.1.1 (header fields: ID, QR, RD, RA) → dns_rfc1035_header_fields.rs.
//! RFC 1035 §4.2.2 (TCP framing)                    → dns_rfc1035_tcp_framing.rs.
//! This file covers the remaining message-level structural requirements.

use super::super::helpers;

use ixtr::dns::dns_message::{
    DnsHeader, DnsMessage, DnsQuestion, Domain, RecordClass, RecordType, ResponseCode,
};

/// Spec: RFC 1035 §4.1.1 -- QDCOUNT must be exactly one in a query.
/// Verifies:
/// - A query with QDCOUNT=0 (no question section) is rejected with FORMERR.
#[tokio::test]
async fn rfc1035_qdcount_zero_returns_formerr() {
    let srv = helpers::spawn_non_recursive().await;

    // Build a query with no question section.
    let no_question = helpers::build_custom_query(1, "example.test", RecordType::A, |h| {
        h.question_count = 0;
    });
    // The wire is built with QDCOUNT=1 by build_custom_query; manually zero it.
    // Offset 4-5 in the DNS wire is QDCOUNT.
    let mut wire = no_question;
    wire[4] = 0;
    wire[5] = 0;
    // Truncate the question section bytes too (leave only the 12-byte header).
    wire.truncate(12);

    let raw = helpers::udp_query(srv.udp_addr, &wire).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::FormatError,
        "QDCOUNT=0 must return FORMERR (RFC 1035 §4.1.1)"
    );
}

/// Builds a standard query whose question section holds one A question per
/// name in `names`, with QDCOUNT set to match.
fn query_with_questions(id: u16, names: &[&str]) -> Vec<u8> {
    let questions: Vec<DnsQuestion> = names
        .iter()
        .map(|name| {
            let name = Domain::new(*name);
            DnsQuestion {
                size: name.wire_len() + 4,
                name,
                record_type: RecordType::A,
                record_class: RecordClass::IN,
            }
        })
        .collect();
    let mut header = DnsHeader::new();
    header.id = id;
    header.question_count = questions.len() as u16;
    DnsMessage {
        header,
        questions,
        answers: vec![],
        authority: vec![],
        additional: vec![],
    }
    .to_bytes()
}

/// Spec: RFC 9619 §4 -- a QUERY must not carry more than one question.
/// Verifies:
/// - A UDP query with QDCOUNT=2 is rejected with FORMERR.
/// - The response keeps the query ID, so the client can match the rejection.
#[tokio::test]
async fn rfc9619_qdcount_two_over_udp_returns_formerr() {
    let srv = helpers::spawn_non_recursive().await;

    let query = query_with_questions(6, &["q1.example.test", "q2.example.test"]);
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.id, 6, "the rejection must carry the query ID");
    assert_eq!(
        msg.header.response_code,
        ResponseCode::FormatError,
        "QDCOUNT=2 over UDP must return FORMERR (RFC 9619 §4)"
    );
}

/// Spec: RFC 9619 §4 -- a QUERY must not carry more than one question.
/// Verifies:
/// - A TCP query with QDCOUNT=2 is rejected with FORMERR, the same as over UDP.
#[tokio::test]
async fn rfc9619_qdcount_two_over_tcp_returns_formerr() {
    let srv = helpers::spawn_non_recursive().await;

    let query = query_with_questions(7, &["q1.example.test", "q2.example.test"]);
    let raw = helpers::tcp_query(srv.tcp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.id, 7, "the rejection must carry the query ID");
    assert_eq!(
        msg.header.response_code,
        ResponseCode::FormatError,
        "QDCOUNT=2 over TCP must return FORMERR (RFC 9619 §4)"
    );
}

/// Spec: RFC 1035 §4.1.1 -- QR=1 in an incoming query must be rejected.
/// Verifies:
/// - A query with QR=1 set (a response message) is rejected with FORMERR.
///
/// Known Limitation:
/// - Rejecting QR=1 queries prevents reflection attacks where a forged response loops back to the server.
#[tokio::test]
async fn rfc1035_qr_set_in_query_returns_formerr() {
    let srv = helpers::spawn_non_recursive().await;

    let query = helpers::build_custom_query(2, "example.test", RecordType::A, |h| {
        h.query_response = true;
    });
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::FormatError,
        "QR=1 in a query must be rejected with FORMERR"
    );
}

/// Spec: RFC 1035 §4.1.1 -- unknown opcodes return NOTIMP.
/// Verifies:
/// - A query with an unassigned opcode (7) returns NOTIMP.
#[tokio::test]
async fn rfc1035_unknown_opcode_returns_notimp() {
    let srv = helpers::spawn_non_recursive().await;

    // Opcode 7 is unassigned; must return NOTIMP.
    let query = helpers::build_custom_query(3, "example.test", RecordType::A, |h| {
        h.opcode = ixtr::dns::dns_message::Opcode::Unknown(7);
    });
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NotImplemented,
        "unknown opcode must return NOTIMP (RFC 1035 §4.1.1)"
    );
}

/// Spec: RFC 1035 §4.1.1 -- STATUS opcode returns NOTIMP.
/// Verifies:
/// - A query with opcode STATUS (2) returns NOTIMP.
///
/// Known Limitation:
/// - The server does not implement server status requests, so STATUS is rejected rather than processed.
#[tokio::test]
async fn rfc1035_status_opcode_returns_notimp() {
    let srv = helpers::spawn_non_recursive().await;

    let query = helpers::build_custom_query(4, "example.test", RecordType::A, |h| {
        h.opcode = ixtr::dns::dns_message::Opcode::Status;
    });
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NotImplemented,
        "STATUS opcode must return NOTIMP"
    );
}

/// Spec: RFC 1035 §4.1.2 -- response question section echoes the query.
/// Verifies:
/// - The response carries exactly one question.
/// - The echoed question name matches the query name.
/// - The echoed question type matches the query type.
#[tokio::test]
async fn rfc1035_response_echoes_question_section() {
    let srv = helpers::spawn_non_recursive().await;

    let query = DnsMessage::query(5, "echo.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.question_count, 1,
        "response must echo exactly one question"
    );
    let q = msg.questions.first().expect("question must be present");
    assert_eq!(
        q.name.to_string(),
        "echo.test",
        "response question name must match the query"
    );
    assert_eq!(
        q.record_type,
        RecordType::A,
        "response question type must match the query"
    );
}
