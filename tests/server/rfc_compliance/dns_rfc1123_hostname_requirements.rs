//! RFC 1123 §2.1 -- Internet hostname syntax requirements tests.
//! https://datatracker.ietf.org/doc/html/rfc1123
//!
//! RFC Coverage
//!
//! RFC 1123 §2.1 (Host Names and Numbers) relaxes the original RFC 952 hostname
//! syntax rules:
//!
//! - A label may begin with a digit (RFC 952 required labels to begin with a
//!   letter).
//! - The underscore character (_) is not a valid hostname label character per
//!   RFC 1123, but it is widely used in service records (_dmarc, _tcp, etc.) and
//!   must not cause a FORMERR in practice.
//!
//! Expected server behaviour
//!
//! - A query for a domain whose label begins with a digit must be processed
//!   normally (NOERROR or NXDOMAIN) rather than returning FORMERR.
//! - A query for a domain with an underscore label must be processed normally.
//! - The server must not impose hostname syntax restrictions on query names,
//!   as DNS names are more general than hostnames (RFC 2181 §11).

use super::super::helpers;

use std::sync::Arc;

use ixtr::dns::dns_message::{DnsMessage, RecordType, ResponseCode};
use ixtr::dns::dnssec::ValidationState;
use ixtr::server::store::DnsStoreMemory;

/// Spec: RFC 1123 §2.1 -- digit-leading label is accepted, not rejected as malformed.
/// Verifies:
/// - A query for a name whose label begins with a digit does not return FORMERR.
/// - The response is NXDOMAIN or NOERROR (unknown-name handling, not a syntax rejection).
#[tokio::test]
async fn rfc1123_label_starting_with_digit_accepted() {
    let srv = helpers::spawn_non_recursive().await;

    let query = DnsMessage::query(1, "1example.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_ne!(
        msg.header.response_code,
        ResponseCode::FormatError,
        "label starting with a digit must not return FORMERR (RFC 1123 §2.1)"
    );
    // NXDOMAIN is the expected response for an unknown name; NOERROR is also acceptable.
    assert!(
        matches!(
            msg.header.response_code,
            ResponseCode::NameError | ResponseCode::NoError
        ),
        "expected NXDOMAIN or NOERROR for a digit-starting label, got {:?}",
        msg.header.response_code
    );
}

/// Spec: RFC 1123 §2.1 -- digit-leading label resolves normally when a record exists.
/// Verifies:
/// - A query for a stored digit-leading-label name returns NOERROR.
/// - The correct A record is returned in the answer section.
#[tokio::test]
async fn rfc1123_digit_label_record_served_correctly() {
    let store = Arc::new(DnsStoreMemory::new());
    store.insert_record(
        "3com.test",
        RecordType::A,
        vec![10, 0, 0, 3],
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(2, "3com.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NoError,
        "digit-starting label record must be served normally"
    );
    assert!(
        msg.answers.iter().any(|r| r.rdata == [10, 0, 0, 3]),
        "A record for a digit-starting label must be returned correctly"
    );
}

/// Spec: RFC 2181 §11 -- underscore label is accepted, not rejected as malformed.
/// Verifies:
/// - A query for a name with an underscore-prefixed label does not return FORMERR.
///
/// Known Limitation:
/// - Underscore is not a valid RFC 1123 hostname character, but DNS names are
///   more general than hostnames (RFC 2181 §11), and underscore labels are
///   widely used in service records (_dmarc, _tcp, _http).
#[tokio::test]
async fn rfc1123_underscore_label_accepted() {
    let srv = helpers::spawn_non_recursive().await;

    let query = DnsMessage::query(3, "_dmarc.example.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_ne!(
        msg.header.response_code,
        ResponseCode::FormatError,
        "underscore label must not return FORMERR (RFC 2181 §11)"
    );
}

/// Spec: RFC 2181 §11 -- underscore label resolves normally when a record exists.
/// Verifies:
/// - A query for a stored underscore-label name returns NOERROR.
/// - The TXT record appears in the answer section.
#[tokio::test]
async fn rfc1123_underscore_label_txt_record_served() {
    let store = Arc::new(DnsStoreMemory::new());
    store.insert_record(
        "_dmarc.example.test",
        RecordType::TXT,
        b"v=DMARC1; p=none".to_vec(),
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(4, "_dmarc.example.test", RecordType::TXT).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NoError,
        "underscore label TXT record must be served normally"
    );
    assert!(
        msg.answers.iter().any(|r| r.record_type == RecordType::TXT),
        "TXT record for underscore label must appear in the answer section"
    );
}
