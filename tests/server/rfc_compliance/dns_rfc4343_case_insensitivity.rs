//! RFC 4343 -- DNS case insensitivity compliance tests.
//! https://datatracker.ietf.org/doc/html/rfc4343
//!
//! RFC Coverage
//!
//! RFC 4343 (Domain Name System (DNS) Case Insensitivity Clarification) specifies:
//!
//! - DNS domain name comparisons must be case-insensitive for ASCII letters.
//!   "example.com", "EXAMPLE.COM", and "ExAmPLe.CoM" all refer to the same name.
//! - Case is preserved in labels when transmitted over the wire (case is not
//!   normalised), but comparisons at the server must be case-insensitive.
//! - This applies to both owner names in resource records and query names.
//!
//! Expected server behaviour
//!
//! - A query with an uppercase domain name must match a record stored under the
//!   lowercase form of the same name.
//! - A query with a mixed-case domain name must match records regardless of the
//!   case used when the record was stored.

use super::super::helpers;

use std::sync::Arc;

use ixtr::dns::dns_message::{DnsMessage, RecordType, ResponseCode};
use ixtr::dns::dnssec::ValidationState;
use ixtr::server::store::DnsStoreMemory;

/// Spec: RFC 4343 §2 -- case-insensitive matching for an uppercase query.
/// Verifies:
/// - A query with an all-uppercase domain name matches a record stored in lowercase.
/// - The matching A record is returned.
#[tokio::test]
async fn rfc4343_query_uppercase_domain_matches_lowercase_record() {
    let store = Arc::new(DnsStoreMemory::new());
    store.insert_record(
        "example.test",
        RecordType::A,
        vec![1, 2, 3, 4],
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(1, "EXAMPLE.TEST", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NoError,
        "uppercase query must match lowercase record (RFC 4343 §2)"
    );
    assert!(
        msg.answers.iter().any(|r| r.rdata == [1, 2, 3, 4]),
        "the matching A record must be returned for an uppercase query"
    );
}

/// Spec: RFC 4343 §2 -- case-insensitive matching for a mixed-case query.
/// Verifies:
/// - A query with a mixed-case domain name matches the record regardless of stored case.
/// - The matching A record is returned.
#[tokio::test]
async fn rfc4343_mixed_case_domain_query_returns_record() {
    let store = Arc::new(DnsStoreMemory::new());
    store.insert_record(
        "example.test",
        RecordType::A,
        vec![5, 6, 7, 8],
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(2, "ExAmPlE.TeSt", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NoError,
        "mixed-case query must match the record (RFC 4343 §2)"
    );
    assert!(
        msg.answers.iter().any(|r| r.rdata == [5, 6, 7, 8]),
        "the A record must be returned for a mixed-case query"
    );
}

/// Spec: RFC 4343 §2 -- case-insensitive matching applies to subdomain labels.
/// Verifies:
/// - An uppercase subdomain query matches a record stored in lowercase.
/// - The matching A record is returned.
#[tokio::test]
async fn rfc4343_subdomain_case_insensitive_match() {
    let store = Arc::new(DnsStoreMemory::new());
    store.insert_record(
        "www.example.test",
        RecordType::A,
        vec![10, 0, 0, 1],
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(3, "WWW.EXAMPLE.TEST", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NoError,
        "case-insensitive matching must apply to all labels including subdomains (RFC 4343 §2)"
    );
    assert!(
        msg.answers.iter().any(|r| r.rdata == [10, 0, 0, 1]),
        "the stored A record must be returned for an uppercase subdomain query"
    );
}

/// Spec: RFC 4343 §2 -- case folding does not mask genuine misses.
/// Verifies:
/// - A query with no matching record after case folding still returns NXDOMAIN.
#[tokio::test]
async fn rfc4343_nonexistent_domain_still_returns_nxdomain() {
    let store = Arc::new(DnsStoreMemory::new());
    store.insert_record(
        "example.test",
        RecordType::A,
        vec![1, 1, 1, 1],
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(4, "OTHER.TEST", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NameError,
        "non-existent domain must still return NXDOMAIN after case folding"
    );
}
