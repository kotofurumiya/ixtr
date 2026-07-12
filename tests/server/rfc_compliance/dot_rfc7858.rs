//! RFC 7858 -- DNS over Transport Layer Security (DoT) compliance tests.
//! https://datatracker.ietf.org/doc/html/rfc7858
//!
//! RFC Coverage
//!
//! RFC 7858 (Specification for DNS over Transport Layer Security (TLS)) defines
//! DNS over TLS (DoT), a transport-layer security wrapper around DNS over TCP:
//!
//! - DoT operates on TCP port 853.
//! - The DNS wire protocol (RFC 1035 §4.2.2 framing) is used inside the TLS
//!   tunnel unchanged.
//! - The server must present a valid TLS certificate; clients should validate it.
//! - Opportunistic privacy (unauthenticated TLS) and authenticated privacy
//!   (certificate validation) are both defined.
//!
//! Not yet implemented.  This server currently supports DNS over plain TCP and
//! UDP only.  DoT requires a TLS listener and certificate management.

use super::super::helpers;

#[tokio::test]
#[ignore = "DoT not yet implemented"]
async fn rfc7858_dot_server_accepts_tls_connection() {
    // Open a TLS connection to the server on port 853.
    // Expect a successful handshake and a valid DNS response to an A query.
    let _ = helpers::spawn_non_recursive().await;
    todo!()
}

#[tokio::test]
#[ignore = "DoT not yet implemented"]
async fn rfc7858_dot_response_uses_tcp_framing() {
    // Over a DoT connection, verify that responses use RFC 1035 §4.2.2 framing.
    let _ = helpers::spawn_non_recursive().await;
    todo!()
}
