//! TCP transport tests for the non-recursive server.
//!
//! Verifies correct DNS over TCP behaviour: RFC 1035 §4.2.2 length-prefixed
//! framing and multi-query persistence on a single connection.

use super::super::helpers;

use ixtr::dns::dns_message::{DnsMessage, RecordType, ResponseCode};
use ixtr::dns::dnssec::ValidationState;

/// A seeded A record is returned over TCP with RFC 1035 §4.2.2 length framing.
#[tokio::test]
async fn tcp_a_record_query() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "tcp.test",
        RecordType::A,
        vec![10, 20, 30, 40],
        300,
        ValidationState::Indeterminate,
    );

    let query = DnsMessage::query(6, "tcp.test", RecordType::A).to_bytes();
    let raw = helpers::tcp_query(srv.tcp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert_eq!(msg.answers.len(), 1);
    assert_eq!(msg.answers[0].rdata, vec![10, 20, 30, 40]);
}

/// Two queries sent on the same TCP connection both receive correct responses,
/// confirming that the server loops correctly on persistent connections.
#[tokio::test]
async fn tcp_multiple_messages_on_same_connection() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "m1.test",
        RecordType::A,
        vec![1, 0, 0, 1],
        300,
        ValidationState::Indeterminate,
    );
    srv.store.insert_record(
        "m2.test",
        RecordType::A,
        vec![2, 0, 0, 2],
        300,
        ValidationState::Indeterminate,
    );

    let mut stream = tokio::net::TcpStream::connect(srv.tcp_addr)
        .await
        .expect("connect failed");

    let q1 = DnsMessage::query(7, "m1.test", RecordType::A).to_bytes();
    let r1 = helpers::tcp_query_on(&mut stream, &q1).await;
    let msg1 = DnsMessage::from_bytes(&r1).unwrap();

    let q2 = DnsMessage::query(8, "m2.test", RecordType::A).to_bytes();
    let r2 = helpers::tcp_query_on(&mut stream, &q2).await;
    let msg2 = DnsMessage::from_bytes(&r2).unwrap();

    assert_eq!(msg1.header.response_code, ResponseCode::NoError);
    assert_eq!(msg1.answers[0].rdata, vec![1, 0, 0, 1]);
    assert_eq!(msg2.header.response_code, ResponseCode::NoError);
    assert_eq!(msg2.answers[0].rdata, vec![2, 0, 0, 2]);
}
