//! RFC 8484 -- DNS Queries over HTTPS (DoH) compliance tests.
//! https://datatracker.ietf.org/doc/html/rfc8484
//!
//! RFC Coverage
//!
//! RFC 8484 (DNS Queries over HTTPS) defines DoH, a protocol for carrying DNS
//! queries and responses over HTTPS:
//!
//! - DNS messages are carried as the body of HTTP/2 (or HTTP/1.1) POST or GET
//!   requests/responses.
//! - For POST, the Content-Type is application/dns-message; the body is the raw
//!   DNS wire format.
//! - For GET, the dns query parameter is the base64url-encoded DNS wire format.
//! - The HTTP status code must be 200 for successful responses; 4xx/5xx for
//!   errors.
//! - The well-known URI path is /dns-query.
//!
//! Not yet implemented.  This server currently supports DNS over plain UDP and
//! TCP only.  DoH requires an HTTPS listener, HTTP/2 support, and routing for
//! the /dns-query endpoint.

use super::super::helpers;

#[tokio::test]
#[ignore = "DoH not yet implemented"]
async fn rfc8484_doh_post_returns_dns_message() {
    // POST a DNS wire-format query to /dns-query.
    // Expect HTTP 200 with Content-Type application/dns-message and a valid
    // DNS response body.
    let _ = helpers::spawn_non_recursive().await;
    todo!()
}

#[tokio::test]
#[ignore = "DoH not yet implemented"]
async fn rfc8484_doh_get_returns_dns_message() {
    // GET /dns-query?dns=<base64url-encoded-query>.
    // Expect HTTP 200 with a valid DNS response body.
    let _ = helpers::spawn_non_recursive().await;
    todo!()
}
