//! RFC 7766 -- DNS transport over TCP implementation requirements tests.
//! https://datatracker.ietf.org/doc/html/rfc7766
//!
//! RFC Coverage
//!
//! RFC 7766 (DNS Transport over TCP: Implementation Requirements) updates the
//! TCP usage rules originally defined in RFC 1035 §4.2.2:
//!
//! - DNS over TCP is mandatory to implement, not optional.
//! - Servers must support query pipelining: multiple queries can be outstanding
//!   on a single TCP connection without waiting for each response before sending
//!   the next query.
//! - Servers should support out-of-order responses: the response to query N may
//!   be sent before the response to query N-1 if it is ready first.
//! - Servers must not close an idle TCP connection before a reasonable minimum
//!   idle timeout (suggested: at least 10 seconds).
//! - The 2-byte length prefix required by RFC 1035 §4.2.2 remains mandatory.
//!
//! Note: basic TCP framing is tested in dns_rfc1035_tcp_framing.rs.
//! This file targets the higher-level TCP session management requirements.
//!
//! Expected server behaviour
//!
//! - Multiple queries sent on one connection all receive correct responses.
//! - The server does not close the connection prematurely between queries.
//! - The server handles a clean connection close from the client without error.

use super::super::helpers;

use tokio::net::TcpStream;

use ixtr::dns::dns_message::{DnsMessage, RecordType, ResponseCode};
use ixtr::dns::dnssec::ValidationState;

/// Spec: RFC 7766 §6.2.1 -- multiple queries per TCP connection.
/// Verifies:
/// - Three queries sent sequentially on one TCP connection each receive a matching response.
/// - The response ID matches the query ID for each query.
/// - Each query returns NOERROR with the correct A record.
#[tokio::test]
async fn rfc7766_multiple_queries_on_single_connection() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "a.multi.test",
        RecordType::A,
        vec![1, 0, 0, 1],
        300,
        ValidationState::Indeterminate,
    );
    srv.store.insert_record(
        "b.multi.test",
        RecordType::A,
        vec![1, 0, 0, 2],
        300,
        ValidationState::Indeterminate,
    );
    srv.store.insert_record(
        "c.multi.test",
        RecordType::A,
        vec![1, 0, 0, 3],
        300,
        ValidationState::Indeterminate,
    );

    let mut stream = TcpStream::connect(srv.tcp_addr)
        .await
        .expect("TCP connect failed");

    for (id, domain, expected_ip) in [
        (1u16, "a.multi.test", [1u8, 0, 0, 1]),
        (2u16, "b.multi.test", [1u8, 0, 0, 2]),
        (3u16, "c.multi.test", [1u8, 0, 0, 3]),
    ] {
        let q = DnsMessage::query(id, domain, RecordType::A).to_bytes();
        let raw = helpers::tcp_query_on(&mut stream, &q).await;
        let msg = DnsMessage::from_bytes(&raw).unwrap();

        assert_eq!(
            msg.header.id, id,
            "response ID must match query ID for query {id}"
        );
        assert_eq!(
            msg.header.response_code,
            ResponseCode::NoError,
            "query {id} for {domain} must return NOERROR"
        );
        assert!(
            msg.answers.iter().any(|r| r.rdata == expected_ip),
            "query {id} must return the correct A record for {domain}"
        );
    }
}

/// Spec: RFC 7766 §6.2.1 -- pipelined queries on one TCP connection.
/// Verifies:
/// - Two queries sent back-to-back without waiting for responses (pipelining) both receive responses.
/// - Responses arrive in the same order the queries were sent.
#[tokio::test]
async fn rfc7766_pipelined_queries_all_receive_responses() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "p1.pipe.test",
        RecordType::A,
        vec![2, 0, 0, 1],
        300,
        ValidationState::Indeterminate,
    );
    srv.store.insert_record(
        "p2.pipe.test",
        RecordType::A,
        vec![2, 0, 0, 2],
        300,
        ValidationState::Indeterminate,
    );

    let mut stream = TcpStream::connect(srv.tcp_addr)
        .await
        .expect("TCP connect failed");

    // Send two queries back-to-back without waiting for responses (pipelining).
    for (id, domain) in [(10u16, "p1.pipe.test"), (11u16, "p2.pipe.test")] {
        let q = DnsMessage::query(id, domain, RecordType::A).to_bytes();
        let len = (q.len() as u16).to_be_bytes();
        stream.write_all(&len).await.unwrap();
        stream.write_all(&q).await.unwrap();
    }

    // Read both responses in order.
    for expected_id in [10u16, 11u16] {
        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).await.expect("read length");
        let resp_len = u16::from_be_bytes(len_buf) as usize;
        let mut body = vec![0u8; resp_len];
        stream.read_exact(&mut body).await.expect("read body");
        let msg = DnsMessage::from_bytes(&body).unwrap();

        assert_eq!(
            msg.header.id, expected_id,
            "pipelined responses must arrive in query order"
        );
        assert_eq!(msg.header.response_code, ResponseCode::NoError);
    }
}

/// Spec: RFC 7766 §6.2.4 -- graceful handling of client-initiated connection close.
/// Verifies:
/// - A query followed by the client closing the connection does not crash the server.
/// - A subsequent query on a new connection still succeeds, confirming the server remained functional.
#[tokio::test]
async fn rfc7766_server_handles_connection_close_gracefully() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "close.test",
        RecordType::A,
        vec![3, 0, 0, 1],
        300,
        ValidationState::Indeterminate,
    );

    let query = DnsMessage::query(20, "close.test", RecordType::A).to_bytes();
    // helpers::tcp_query opens, exchanges one message, then drops the stream.
    let raw = helpers::tcp_query(srv.tcp_addr, &query).await;
    let _first = DnsMessage::from_bytes(&raw).unwrap();

    // If the server panics on client-close, the next query on a new connection
    // will time out or fail. Verify that a subsequent query still works.
    let query2 = DnsMessage::query(21, "close.test", RecordType::A).to_bytes();
    let raw2 = helpers::tcp_query(srv.tcp_addr, &query2).await;
    let msg2 = DnsMessage::from_bytes(&raw2).unwrap();
    assert_eq!(
        msg2.header.response_code,
        ResponseCode::NoError,
        "server must remain functional after client-initiated connection close"
    );
}

/// Spec: RFC 7766 §6.2.1 -- connection persistence across response codes.
/// Verifies:
/// - A TCP NXDOMAIN response echoes the query ID and sets QR=1.
/// - The connection remains open after an NXDOMAIN response.
/// - A second query on the same connection still succeeds.
#[tokio::test]
async fn rfc7766_tcp_nxdomain_response_is_well_formed() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "after-nxdomain.test",
        RecordType::A,
        vec![4, 0, 0, 1],
        300,
        ValidationState::Indeterminate,
    );

    let mut stream = TcpStream::connect(srv.tcp_addr)
        .await
        .expect("TCP connect failed");

    let query = DnsMessage::query(30, "nonexistent.test", RecordType::A).to_bytes();
    let raw = helpers::tcp_query_on(&mut stream, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.id, 30);
    assert_eq!(msg.header.response_code, ResponseCode::NameError);
    assert!(msg.header.query_response, "QR=1 must be set");

    // Reuse the same connection: it must still be open and functional.
    let query2 = DnsMessage::query(31, "after-nxdomain.test", RecordType::A).to_bytes();
    let raw2 = helpers::tcp_query_on(&mut stream, &query2).await;
    let msg2 = DnsMessage::from_bytes(&raw2).unwrap();
    assert_eq!(
        msg2.header.response_code,
        ResponseCode::NoError,
        "the connection must remain open for a second query after an NXDOMAIN response"
    );
}
