//! RFC 1035 §4.2.2 -- DNS over TCP message framing compliance tests.
//! https://datatracker.ietf.org/doc/html/rfc1035
//!
//! ## RFC Coverage
//!
//! RFC 1035 §4.2.2 (TCP Usage) requires that each DNS message sent over a TCP
//! connection be prefixed with a 2-byte big-endian unsigned integer indicating
//! the length of the DNS message body that follows.  The length field does not
//! include itself.
//!
//! ## Expected server behaviour
//!
//! - Every TCP response begins with exactly 2 bytes that encode the body length
//!   in network byte order (big-endian).
//! - The body following those 2 bytes is a well-formed DNS message of exactly
//!   the declared number of bytes.
//!
//! ## Test strategy
//!
//! The test connects a raw `TcpStream`, writes a length-framed query, then reads
//! the 2-byte length prefix and the body separately to verify the framing is
//! correct without relying on `helpers::tcp_query` (which already strips the
//! prefix).

use super::super::helpers;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use ixtr::dns::dns_message::{DnsMessage, RecordType};
use ixtr::dns::dnssec::ValidationState;

/// Spec: RFC 1035 §4.2.2 -- TCP message length prefix.
/// Verifies:
/// - Every TCP response begins with a 2-byte big-endian length field.
/// - The body following the prefix is a well-formed DNS message of exactly the declared length.
/// - The response ID echoes the query ID, the QR bit is set, and the question section is preserved.
#[tokio::test]
async fn rfc1035_tcp_length_prefix_is_correct() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "frame.test",
        RecordType::A,
        vec![4, 4, 4, 4],
        300,
        ValidationState::Indeterminate,
    );

    let query = DnsMessage::query(11, "frame.test", RecordType::A).to_bytes();
    let query_len = (query.len() as u16).to_be_bytes();

    let mut stream = TcpStream::connect(srv.tcp_addr)
        .await
        .expect("connect failed");
    stream.write_all(&query_len).await.unwrap();
    stream.write_all(&query).await.unwrap();

    // Read the 2-byte length prefix and then that many response bytes.
    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).await.expect("read length");
    let declared_len = u16::from_be_bytes(len_buf) as usize;

    let mut body = vec![0u8; declared_len];
    stream.read_exact(&mut body).await.expect("read body");

    let msg = DnsMessage::from_bytes(&body)
        .expect("TCP response body must be a valid DNS message of the declared length");

    // Verify that the response matches the query: same ID, QR=1, same question.
    assert_eq!(msg.header.id, 11, "response ID must echo the query ID");
    assert!(
        msg.header.query_response,
        "QR bit must be set in the response"
    );
    assert_eq!(
        msg.questions.first().map(|q| q.name.to_string()).as_deref(),
        Some("frame.test"),
        "question section must be preserved in the response"
    );
}
