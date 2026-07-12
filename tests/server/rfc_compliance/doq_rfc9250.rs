//! RFC 9250 -- DNS over Dedicated QUIC Connections (DoQ) compliance tests.
//! https://datatracker.ietf.org/doc/html/rfc9250
//!
//! RFC Coverage
//!
//! RFC 9250 (DNS over Dedicated QUIC Connections) defines DoQ, a protocol for
//! carrying DNS queries and responses over QUIC:
//!
//! - DoQ operates on UDP port 853 (same as DoT, distinguished by protocol).
//! - Each DNS query is carried in a separate QUIC stream.
//! - The DNS wire format is used without the 2-byte length prefix (unlike TCP
//!   framing in RFC 1035 §4.2.2), because QUIC streams are already framed.
//! - DoQ provides multiplexing, 0-RTT connection establishment, and built-in
//!   TLS 1.3 security.
//!
//! Not yet implemented.  This server currently supports DNS over plain UDP and
//! TCP only.  DoQ requires a QUIC transport library and a dedicated UDP listener.

use super::super::helpers;

#[tokio::test]
#[ignore = "DoQ not yet implemented"]
async fn rfc9250_doq_accepts_dns_query_on_quic_stream() {
    // Open a QUIC connection and send a DNS query on a new stream.
    // Expect a valid DNS response on the same stream.
    let _ = helpers::spawn_non_recursive().await;
    todo!()
}

#[tokio::test]
#[ignore = "DoQ not yet implemented"]
async fn rfc9250_doq_response_has_no_length_prefix() {
    // Over a DoQ stream, verify that the response body does not include the
    // RFC 1035 §4.2.2 2-byte length prefix.
    let _ = helpers::spawn_non_recursive().await;
    todo!()
}
