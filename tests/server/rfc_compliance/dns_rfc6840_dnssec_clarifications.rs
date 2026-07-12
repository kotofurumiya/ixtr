//! RFC 6840 -- DNSSEC clarifications: AD bit and CD bit handling tests.
//! https://datatracker.ietf.org/doc/html/rfc6840
//!
//! ## RFC Coverage
//!
//! RFC 6840 (Clarifications and Implementation Notes for DNS Security (DNSSEC))
//! provides implementation guidance that supplements RFC 4033, 4034, 4035:
//!
//! - §5.7: A resolver must not set the AD bit unless it has validated the response.
//!   A non-validating server must clear the AD bit in responses.
//! - §5.9: When the client sets CD=1 (Checking Disabled), the server must not
//!   return SERVFAIL for DNSSEC-Bogus records; it must serve them as-is.
//! - §4.3: The AD bit in a query has no significance to the server; it should be
//!   ignored.
//!
//! ## Separation note
//!
//! DNSSEC validation behaviour (RFC 4035 AD bit / SERVFAIL for Bogus) →
//! see the dnssec test suite.  This file covers the RFC 6840 clarifications
//! specific to AD bit and CD bit interaction.

use super::super::helpers;

use ixtr::dns::dns_message::{DnsMessage, RecordType, ResponseCode};
use ixtr::dns::dnssec::ValidationState;

/// Spec: RFC 6840 §4.3, §5.7 -- AD bit in a query has no effect on the response.
/// Verifies:
/// - A query with AD=1 does not force AD=1 in the response.
/// - Without a validating resolver, AD is not set.
#[tokio::test]
async fn rfc6840_ad_bit_in_query_does_not_force_ad_in_response() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "ad-query.test",
        RecordType::A,
        vec![1, 2, 3, 4],
        300,
        ValidationState::Indeterminate,
    );

    // Send a query with AD=1.
    let query = helpers::build_custom_query(1, "ad-query.test", RecordType::A, |h| {
        h.authentic_data = true;
    });
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    // Without a validating resolver, AD must not be set (RFC 6840 §5.7).
    assert!(
        !msg.header.authentic_data,
        "non-validating server must not set AD=1 in response (RFC 6840 §5.7)"
    );
}

/// Spec: RFC 6840 §5.7 -- non-validating server must never set AD=1.
/// Verifies:
/// - A plain query (AD not set) returns a response with AD=0.
#[tokio::test]
async fn rfc6840_non_validating_server_never_sets_ad_bit() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "no-ad.test",
        RecordType::A,
        vec![5, 6, 7, 8],
        300,
        ValidationState::Indeterminate,
    );

    let query = DnsMessage::query(2, "no-ad.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        !msg.header.authentic_data,
        "non-validating server must never set AD=1 (RFC 6840 §5.7, RFC 4035 §3.1.6)"
    );
}

/// Spec: RFC 6840 §5.9 -- CD bit is echoed regardless of validation state.
/// Verifies:
/// - CD=1 in the query is preserved as CD=1 in the response.
#[tokio::test]
async fn rfc6840_cd_bit_preserved_in_response() {
    let srv = helpers::spawn_non_recursive().await;

    let query = helpers::build_custom_query(3, "cd-bit.test", RecordType::A, |h| {
        h.checking_disabled = true;
    });
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert!(
        msg.header.checking_disabled,
        "CD=1 from the query must be preserved in the response (RFC 6840 §5.9)"
    );
}

/// Spec: RFC 6840 §5.9 -- CD bit is echoed regardless of validation state.
/// Verifies:
/// - CD=0 in the query results in CD=0 in the response.
#[tokio::test]
async fn rfc6840_cd_bit_cleared_when_not_set_in_query() {
    let srv = helpers::spawn_non_recursive().await;

    let query = DnsMessage::query(4, "no-cd.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert!(
        !msg.header.checking_disabled,
        "CD must be 0 in response when not set in query (RFC 6840 §5.9)"
    );
}
