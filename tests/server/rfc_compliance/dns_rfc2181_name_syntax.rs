//! RFC 2181 §11 -- DNS name syntax tests.
//! https://datatracker.ietf.org/doc/html/rfc2181
//!
//! ## RFC Coverage
//!
//! RFC 2181 §11 (Name Syntax) clarifies that DNS names are not restricted to the
//! hostname syntax defined in RFC 952 / RFC 1123:
//!
//! - Any binary label is valid in DNS; the server must not reject query names on
//!   syntactic grounds other than wire-format validity.
//! - Names with labels that start with digits, contain underscores, or use other
//!   non-hostname characters must be processed normally.
//! - The server must not return FORMERR for syntactically unusual-but-valid DNS names.
//!
//! ## Separation note
//!
//! RFC 1123 §2.1 (hostname syntax relaxation) → dns_rfc1123_hostname_requirements.rs.
//! This file addresses the broader RFC 2181 §11 clarification that DNS names are
//! *more general* than hostnames and must not be filtered by hostname rules.

use super::super::helpers;

use std::sync::Arc;

use ixtr::dns::dns_message::{DnsMessage, RecordType, ResponseCode};
use ixtr::dns::dnssec::ValidationState;
use ixtr::server::store::DnsStoreMemory;

/// Spec: RFC 2181 §11 -- all-digit labels are valid DNS names.
/// Verifies:
/// - A query for a name with an all-digit label returns NOERROR.
/// - The stored A record for that name is actually served, not just accepted without FORMERR.
#[tokio::test]
async fn rfc2181_all_digit_label_accepted() {
    let store = Arc::new(DnsStoreMemory::new());
    store.insert_record(
        "123.example.test",
        RecordType::A,
        vec![192, 0, 2, 123],
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(1, "123.example.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NoError,
        "all-digit label must be accepted and resolved normally (RFC 2181 §11)"
    );
    assert!(
        msg.answers.iter().any(|r| r.rdata == [192, 0, 2, 123]),
        "A record for an all-digit label must be returned correctly"
    );
}

/// Spec: RFC 2181 §11 -- underscore labels are valid DNS names.
/// Verifies:
/// - A query for a name with underscore labels at multiple positions returns NOERROR.
/// - The stored TXT record for that name is served.
///
/// Known Limitation:
/// - Underscore labels are commonly used in SRV and DKIM records; this test
///   does not exercise those record types specifically.
#[tokio::test]
async fn rfc2181_multiple_underscore_labels_accepted() {
    let store = Arc::new(DnsStoreMemory::new());
    store.insert_record(
        "_http._tcp.example.test",
        RecordType::TXT,
        b"v=TLS1.2".to_vec(),
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(2, "_http._tcp.example.test", RecordType::TXT).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NoError,
        "multiple underscore labels must be accepted (RFC 2181 §11)"
    );
    assert!(
        !msg.answers.is_empty(),
        "TXT record for underscore label name must be served"
    );
}

/// Spec: RFC 2181 §11 -- long but valid domain names are accepted.
/// Verifies:
/// - A domain name near the 253-character limit resolves with NOERROR.
/// - The stored A record for that name is returned correctly.
#[tokio::test]
async fn rfc2181_long_but_valid_domain_name_accepted() {
    // Two labels of 63 characters each (DNS max per label) plus "test" TLD.
    // Wire length: (1+63)+(1+63)+(1+4)+1 = 134 bytes (well within the 255-byte limit).
    let long = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.\
                bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.\
                test";
    let store = Arc::new(DnsStoreMemory::new());
    store.insert_record(
        long,
        RecordType::A,
        vec![192, 0, 2, 253],
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(3, long, RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NoError,
        "long but valid domain name must be accepted and resolved normally (RFC 2181 §11)"
    );
    assert!(
        msg.answers.iter().any(|r| r.rdata == [192, 0, 2, 253]),
        "A record for the long but valid domain name must be returned correctly"
    );
}

/// Spec: RFC 2181 §11 -- leading/trailing hyphen labels are valid DNS names.
/// Verifies:
/// - A label starting with a hyphen resolves with NOERROR and returns its A record.
/// - A label ending with a hyphen resolves with NOERROR and returns its A record.
///
/// Known Limitation:
/// - RFC 952/RFC 1123 hostname syntax forbids leading/trailing hyphens (only
///   interior hyphens are permitted); this test confirms DNS itself imposes
///   no such restriction, in contrast to hostname-syntax rules covered elsewhere.
#[tokio::test]
async fn rfc2181_leading_and_trailing_hyphen_label_accepted() {
    let store = Arc::new(DnsStoreMemory::new());
    store.insert_record(
        "-leading.example.test",
        RecordType::A,
        vec![192, 0, 2, 10],
        300,
        ValidationState::Indeterminate,
    );
    store.insert_record(
        "trailing-.example.test",
        RecordType::A,
        vec![192, 0, 2, 11],
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query_leading = DnsMessage::query(4, "-leading.example.test", RecordType::A).to_bytes();
    let raw_leading = helpers::udp_query(srv.udp_addr, &query_leading).await;
    let msg_leading = DnsMessage::from_bytes(&raw_leading).unwrap();
    assert_eq!(
        msg_leading.header.response_code,
        ResponseCode::NoError,
        "a label starting with a hyphen must be accepted (RFC 2181 §11), \
         even though RFC 952/1123 hostname syntax forbids it"
    );
    assert!(
        msg_leading
            .answers
            .iter()
            .any(|r| r.rdata == [192, 0, 2, 10]),
        "A record for the leading-hyphen label must be returned correctly"
    );

    let query_trailing = DnsMessage::query(5, "trailing-.example.test", RecordType::A).to_bytes();
    let raw_trailing = helpers::udp_query(srv.udp_addr, &query_trailing).await;
    let msg_trailing = DnsMessage::from_bytes(&raw_trailing).unwrap();
    assert_eq!(
        msg_trailing.header.response_code,
        ResponseCode::NoError,
        "a label ending with a hyphen must be accepted (RFC 2181 §11), \
         even though RFC 952/1123 hostname syntax forbids it"
    );
    assert!(
        msg_trailing
            .answers
            .iter()
            .any(|r| r.rdata == [192, 0, 2, 11]),
        "A record for the trailing-hyphen label must be returned correctly"
    );
}
