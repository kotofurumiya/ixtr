//! Integration tests for DNS server edge cases and unusual inputs.
//!
//! These tests verify that the server handles malformed, boundary, or atypical
//! DNS messages gracefully - returning appropriate error codes rather than
//! panicking, crashing, or silently dropping valid traffic.

use super::helpers;

use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use ixtr::config::server_config::{IxtrServerConfig, TcpConfig, UdpConfig};
use ixtr::dns::dns_message::{DnsHeader, DnsMessage, Opcode, RecordType, ResponseCode};
use ixtr::dns::dnssec::ValidationState;
use ixtr::server::store::DnsStoreMemory;

/// A message with QR=1 (a response forwarded to the server) is rejected with FORMERR.
/// This prevents reflection/confusion attacks (RFC 1035 §4.1.1).
#[tokio::test]
async fn qr_bit_set_in_request_returns_formerr() {
    let srv = helpers::spawn_non_recursive().await;

    let query = helpers::build_custom_query(1, "example.test", RecordType::A, |h| {
        h.query_response = true;
    });
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::FormatError);
}

/// A raw malformed packet (too short to contain a full header after TXID) triggers
/// FORMERR with the extracted transaction ID preserved.
#[tokio::test]
async fn malformed_packet_returns_formerr_with_txid() {
    let srv = helpers::spawn_non_recursive().await;

    // 3 bytes: TXID (2) + one corrupt byte. The server extracts TXID and sends FORMERR.
    let raw_malformed: &[u8] = &[0xCA, 0xFE, 0xFF];
    let resp = helpers::udp_query(srv.udp_addr, raw_malformed).await;

    // The response must be a minimal 12-byte FORMERR with our TXID.
    let msg = DnsMessage::from_bytes(&resp).unwrap();
    assert_eq!(msg.header.id, 0xCAFE);
    assert_eq!(msg.header.response_code, ResponseCode::FormatError);
}

/// A 1-byte datagram (too short to extract a TXID) is silently dropped.
/// The server sends no response because it cannot form a valid FORMERR.
#[tokio::test]
async fn too_short_to_extract_txid_is_dropped() {
    let srv = helpers::spawn_non_recursive().await;

    let resp = helpers::udp_query_timeout(srv.udp_addr, &[0x01], 200).await;
    assert!(
        resp.is_none(),
        "a 1-byte datagram must be dropped silently (no TXID to echo back)"
    );
}

/// IQUERY (opcode 1, obsolete) returns NotImplemented (RFC 3425).
#[tokio::test]
async fn unsupported_opcode_iquery_returns_notimp() {
    let srv = helpers::spawn_non_recursive().await;

    let query = helpers::build_custom_query(2, "example.test", RecordType::A, |h| {
        h.opcode = Opcode::InverseQuery;
    });
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NotImplemented);
}

/// STATUS (opcode 2) returns NotImplemented.
#[tokio::test]
async fn unsupported_opcode_status_returns_notimp() {
    let srv = helpers::spawn_non_recursive().await;

    let query = helpers::build_custom_query(3, "example.test", RecordType::A, |h| {
        h.opcode = Opcode::Status;
    });
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NotImplemented);
}

/// AXFR (zone transfer) requests are rejected with NotImplemented.
/// The server does not support multi-message TCP zone transfer responses.
#[tokio::test]
async fn axfr_request_returns_notimp() {
    let srv = helpers::spawn_non_recursive().await;

    let query = DnsMessage::query(4, "example.test", RecordType::AXFR).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NotImplemented);
}

/// A query with zero questions is accepted without crashing.
/// The server returns a valid (likely NameError) response.
#[tokio::test]
async fn zero_questions_does_not_crash() {
    let srv = helpers::spawn_non_recursive().await;

    // Build a syntactically valid message with an empty question section.
    let mut header = DnsHeader::new();
    header.id = 5;
    header.question_count = 0;
    let msg = DnsMessage {
        header,
        questions: vec![],
        answers: vec![],
        authority: vec![],
        additional: vec![],
    };
    let raw_query = msg.to_bytes();

    // Must get a well-formed response, not a crash.
    let raw_resp = helpers::udp_query(srv.udp_addr, &raw_query).await;
    assert!(
        DnsMessage::from_bytes(&raw_resp).is_ok(),
        "server must return a parseable response for a zero-question query"
    );
}

/// A domain label at the maximum permitted length (63 bytes, RFC 1035 §2.3.4)
/// is parsed correctly and does not trigger FORMERR.
#[tokio::test]
async fn max_label_length_63_chars() {
    let srv = helpers::spawn_non_recursive().await;

    let label63 = "a".repeat(63);
    let domain = format!("{label63}.test");
    let query = DnsMessage::query(6, &domain, RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    // Expect a valid DNS response (NOERROR or NameError, not FORMERR).
    assert_ne!(
        msg.header.response_code,
        ResponseCode::FormatError,
        "63-char label must not be rejected as malformed"
    );
}

/// A long multi-label domain is parsed and handled without error.
#[tokio::test]
async fn long_domain_handled_correctly() {
    let srv = helpers::spawn_non_recursive().await;

    // Build a domain with total string length approaching the 253-char limit.
    // 50 × "abc" joined with "." = 199 chars; + ".test" = 204 chars total.
    let seg = "abc"; // 3 chars per label
    let labels: Vec<&str> = vec![seg; 50];
    let domain = format!("{}.test", labels.join("."));
    assert!(domain.len() > 200, "domain must be long for this test");

    let query = DnsMessage::query(7, &domain, RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_ne!(
        msg.header.response_code,
        ResponseCode::FormatError,
        "long domain must not be rejected as malformed"
    );
}

/// 50 concurrent UDP queries all receive valid responses.
/// Verifies that the server handles concurrent load without dropping or corrupting packets.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_udp_queries() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "conc.test",
        RecordType::A,
        vec![1, 2, 3, 4],
        300,
        ValidationState::Indeterminate,
    );

    let mut handles = Vec::new();
    for i in 0..50u16 {
        let addr = srv.udp_addr;
        handles.push(tokio::spawn(async move {
            let query = DnsMessage::query(i, "conc.test", RecordType::A).to_bytes();
            helpers::udp_query(addr, &query).await
        }));
    }

    for handle in handles {
        let raw = handle.await.expect("task panicked");
        let msg = DnsMessage::from_bytes(&raw).expect("response parse failed");
        assert_eq!(
            msg.header.response_code,
            ResponseCode::NoError,
            "every concurrent query must receive NoError"
        );
    }
}

/// A TCP message whose declared length exceeds `tcp_message_bytes_max` causes
/// the server to close the connection immediately.
#[tokio::test]
async fn tcp_message_exceeding_max_closes_connection() {
    let config = IxtrServerConfig {
        udp: UdpConfig {
            bind_port: 0,
            rate_limit_per_sec: 0,
            ..UdpConfig::default()
        },
        tcp: TcpConfig {
            bind_port: 0,
            max_message_bytes: 100,
            ..TcpConfig::default()
        },
        ..IxtrServerConfig::default()
    };
    let store = Arc::new(DnsStoreMemory::new());
    let srv = helpers::spawn_with_config(config, store).await;

    let mut stream = TcpStream::connect(srv.tcp_addr)
        .await
        .expect("connect failed");

    // Declare a message length of 200 bytes (> 100-byte limit).
    let oversized_len: [u8; 2] = (200u16).to_be_bytes();
    stream.write_all(&oversized_len).await.unwrap();

    // The server should drop the connection; any subsequent read must yield EOF.
    let mut buf = [0u8; 16];
    let result = stream.read(&mut buf).await;
    let bytes_read = result.unwrap_or(0);
    assert_eq!(
        bytes_read, 0,
        "server must close the connection when the declared message length exceeds the limit"
    );
}
