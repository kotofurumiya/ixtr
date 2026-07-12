//! Malformed and protocol-invalid input tests.
//!
//! Verifies that the server correctly rejects or silently drops packets that
//! violate DNS protocol invariants (RFC 1035 §4.1.1), without crashing and
//! while remaining responsive for subsequent well-formed queries.
//!
//! Tests cover:
//!   - Zero or multiple questions (RFC 1035 §4.1.2 requires exactly one)
//!   - Unsupported opcodes (NOTIMP per RFC 1035 §4.1.1)
//!   - Truncated and empty UDP payloads (defensive robustness)

use ixtr::dns::dns_message::{DnsHeader, DnsMessage, DnsQuestion, Domain, RecordClass, RecordType};
use ixtr::dns::dns_message::{Opcode, ResponseCode};

use super::helpers;
use ixtr::dns::dnssec::ValidationState;

/// A query with QDCOUNT=0 (zero questions) is rejected with FORMERR (RFC 1035 §4.1.2).
#[tokio::test]
async fn zero_question_count_formerr() {
    let srv = helpers::spawn_non_recursive().await;

    // Build a valid query then set QDCOUNT=0 and strip the question bytes.
    let mut header = DnsHeader::new();
    header.id = 0x0001;
    header.question_count = 0;
    let raw = DnsMessage {
        header,
        questions: vec![],
        answers: vec![],
        authority: vec![],
        additional: vec![],
    }
    .to_bytes();

    let resp = helpers::udp_query(srv.udp_addr, &raw).await;
    let msg = DnsMessage::from_bytes(&resp).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::FormatError,
        "zero-question query must be rejected with FORMERR"
    );
}

/// A query with QDCOUNT=2 (two questions) is rejected with FORMERR.
///
/// RFC 1035 §4.1.2 specifies exactly one question per standard query.
/// Allowing multiple questions creates confused-deputy and amplification risks.
#[tokio::test]
async fn multiple_questions_formerr() {
    let srv = helpers::spawn_non_recursive().await;

    let name1 = Domain::new("a.test");
    let name2 = Domain::new("b.test");
    let q1 = DnsQuestion {
        size: name1.wire_len() + 4,
        name: name1,
        record_type: RecordType::A,
        record_class: RecordClass::IN,
    };
    let q2 = DnsQuestion {
        size: name2.wire_len() + 4,
        name: name2,
        record_type: RecordType::A,
        record_class: RecordClass::IN,
    };
    let mut header = DnsHeader::new();
    header.id = 0x0002;
    header.question_count = 2;
    let raw = DnsMessage {
        header,
        questions: vec![q1, q2],
        answers: vec![],
        authority: vec![],
        additional: vec![],
    }
    .to_bytes();

    let resp = helpers::udp_query(srv.udp_addr, &raw).await;
    let msg = DnsMessage::from_bytes(&resp).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::FormatError,
        "multi-question query must be rejected with FORMERR"
    );
}

/// A query with OPCODE=1 (IQUERY, obsoleted by RFC 3425) is rejected with NOTIMP.
#[tokio::test]
async fn opcode_iquery_notimp() {
    let srv = helpers::spawn_non_recursive().await;

    let raw = helpers::build_custom_query(0x0003, "x.test", RecordType::A, |h| {
        h.opcode = Opcode::InverseQuery;
    });
    let resp = helpers::udp_query(srv.udp_addr, &raw).await;
    let msg = DnsMessage::from_bytes(&resp).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NotImplemented,
        "IQUERY opcode must be rejected with NOTIMP"
    );
}

/// A query with OPCODE=2 (STATUS) is rejected with NOTIMP.
#[tokio::test]
async fn opcode_status_notimp() {
    let srv = helpers::spawn_non_recursive().await;

    let raw = helpers::build_custom_query(0x0004, "x.test", RecordType::A, |h| {
        h.opcode = Opcode::Status;
    });
    let resp = helpers::udp_query(srv.udp_addr, &raw).await;
    let msg = DnsMessage::from_bytes(&resp).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NotImplemented,
        "STATUS opcode must be rejected with NOTIMP"
    );
}

/// A query with an undefined opcode (7) is rejected with NOTIMP.
#[tokio::test]
async fn unknown_opcode_notimp() {
    let srv = helpers::spawn_non_recursive().await;

    let raw = helpers::build_custom_query(0x0005, "x.test", RecordType::A, |h| {
        h.opcode = Opcode::Unknown(7);
    });
    let resp = helpers::udp_query(srv.udp_addr, &raw).await;
    let msg = DnsMessage::from_bytes(&resp).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NotImplemented,
        "unknown opcode must be rejected with NOTIMP"
    );
}

/// A 10-byte truncated UDP payload (incomplete DNS header) must not crash the server.
///
/// The server may return FORMERR or drop the packet silently; either is acceptable.
/// What must NOT happen is a crash or the server becoming unreachable.
#[tokio::test]
async fn truncated_header_no_crash() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "alive.test",
        RecordType::A,
        vec![1, 2, 3, 4],
        300,
        ValidationState::Indeterminate,
    );

    // 10 bytes: valid TXID + partial flag bytes; DNS header requires 12 bytes minimum.
    let truncated = [0xDE, 0xAD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00];
    let _ = helpers::udp_query_timeout(srv.udp_addr, &truncated, 200).await;

    // The server must remain responsive for a well-formed follow-up query.
    let query = DnsMessage::query(0xFFFF, "alive.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NoError,
        "server must remain responsive after receiving a truncated header"
    );
}

/// A 0-byte UDP payload must not crash the server.
///
/// The server may drop the packet silently (no TXID to reply to) or return an error;
/// in either case it must remain reachable for subsequent well-formed queries.
#[tokio::test]
async fn empty_packet_no_crash() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "alive2.test",
        RecordType::A,
        vec![5, 6, 7, 8],
        300,
        ValidationState::Indeterminate,
    );

    let _ = helpers::udp_query_timeout(srv.udp_addr, &[], 200).await;

    let query = DnsMessage::query(0x1234, "alive2.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NoError,
        "server must remain responsive after receiving a 0-byte UDP packet"
    );
}
