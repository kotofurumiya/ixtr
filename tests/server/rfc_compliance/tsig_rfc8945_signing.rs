//! RFC 8945 -- Secret Key Transaction Authentication for DNS (TSIG).
//! https://datatracker.ietf.org/doc/html/rfc8945
//!
//! ## RFC Coverage
//!
//! RFC 8945 (TSIG) defines a shared-secret MAC carried as a pseudo-record
//! (`RecordType::TSIG`, type 250) in the additional section, used to
//! authenticate DNS messages such as zone transfers and dynamic updates:
//!
//! - A signed request carries a TSIG RR with a MAC computed over the message,
//!   the key name, and a timestamp/fudge window.
//! - A server that recognizes the key name must verify the MAC and reject
//!   the request (RCODE=NOTAUTH, TSIG error BADSIG) if verification fails.
//! - The response, if the request was signed, must itself be signed with a
//!   TSIG RR so the client can authenticate it.
//!
//! ## Not yet implemented
//!
//! `RecordType::TSIG` exists in the wire-format enum (`record.rs`) so a TSIG RR
//! parses without error, but there is no key store, MAC computation, or
//! verification anywhere in the server. A query carrying a TSIG RR is
//! processed as if the RR were not there; the response is never signed.

use super::super::helpers;

#[tokio::test]
#[ignore = "TSIG not yet implemented"]
async fn rfc8945_signed_request_with_valid_mac_is_accepted() {
    // Build a query carrying a TSIG RR whose MAC verifies against a known key.
    // Expect the query to be processed and the response to carry a matching
    // TSIG RR signed with the same key.
    let _ = helpers::spawn_non_recursive().await;
    todo!()
}

#[tokio::test]
#[ignore = "TSIG not yet implemented"]
async fn rfc8945_signed_request_with_invalid_mac_is_rejected() {
    // Build a query carrying a TSIG RR with a MAC that does not match the
    // key. Expect RCODE=NOTAUTH and a TSIG error of BADSIG in the response.
    let _ = helpers::spawn_non_recursive().await;
    todo!()
}

#[tokio::test]
#[ignore = "TSIG not yet implemented"]
async fn rfc8945_request_with_unknown_key_name_is_rejected() {
    // A TSIG RR referencing a key name the server does not hold must be
    // rejected with RCODE=NOTAUTH and TSIG error BADKEY.
    let _ = helpers::spawn_non_recursive().await;
    todo!()
}

#[tokio::test]
#[ignore = "TSIG not yet implemented"]
async fn rfc8945_request_outside_fudge_window_is_rejected() {
    // A TSIG RR whose time signed falls outside the fudge window must be
    // rejected with TSIG error BADTIME, even with a correct MAC.
    let _ = helpers::spawn_non_recursive().await;
    todo!()
}
