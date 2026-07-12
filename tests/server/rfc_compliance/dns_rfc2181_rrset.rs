//! RFC 2181 §5 -- RRset atomicity and semantics tests.
//! https://datatracker.ietf.org/doc/html/rfc2181
//!
//! RFC Coverage
//!
//! RFC 2181 §5 (Resource Record Sets) specifies:
//!
//! - Resource records with the same owner name, class, and type form a Resource
//!   Record Set (RRset).  All members of an RRset must be treated as a unit: a
//!   partial RRset must never be returned in a response.
//! - When a server holds an RRset, all records in the set must be returned
//!   together in a single response, not split across multiple responses or
//!   returned selectively.
//!
//! Expected server behaviour
//!
//! - A query matching an RRset of N records returns all N records in the answer
//!   section in a single response (subject to message-size constraints and
//!   truncation rules).
//! - The server must not return a subset of an RRset unless truncation is required
//!   due to UDP payload size limits.

use super::super::helpers;

use std::sync::Arc;

use ixtr::dns::dns_message::{DnsMessage, RecordType, ResponseCode};
use ixtr::dns::dnssec::ValidationState;
use ixtr::server::store::DnsStoreMemory;

/// Spec: RFC 2181 §5 -- RRset members must be returned as a unit.
/// Verifies:
/// - All three A records in the RRset are returned in a single response.
#[tokio::test]
async fn rfc2181_rrset_served_atomically() {
    let store = Arc::new(DnsStoreMemory::new());
    store.insert_record(
        "rrset.test",
        RecordType::A,
        vec![1, 1, 1, 1],
        300,
        ValidationState::Indeterminate,
    );
    store.insert_record(
        "rrset.test",
        RecordType::A,
        vec![2, 2, 2, 2],
        300,
        ValidationState::Indeterminate,
    );
    store.insert_record(
        "rrset.test",
        RecordType::A,
        vec![3, 3, 3, 3],
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(1, "rrset.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    let a_count = msg
        .answers
        .iter()
        .filter(|r| r.record_type == RecordType::A)
        .count();
    assert_eq!(
        a_count, 3,
        "all three A records must be returned atomically in one response (RFC 2181 §5)"
    );
}

/// Spec: RFC 2181 §5.1 -- a truncated response must not serve a partial RRset.
/// Verifies:
/// - A 35-record RRset exceeding the 512-byte UDP limit sets TC=1.
/// - The answer section is empty rather than carrying a subset of the RRset.
///
/// Known Limitation:
/// - Reuses the byte-size math from `rfc1035_large_response_is_truncated_with_tc_set`.
#[tokio::test]
async fn rfc2181_partial_rrset_not_returned() {
    let store = Arc::new(DnsStoreMemory::new());
    // 35 records over the same non-EDNS 512-byte UDP limit forces truncation;
    // see rfc1035_large_response_is_truncated_with_tc_set for the byte math.
    for i in 0..35u8 {
        store.insert_record(
            "no-partial.test",
            RecordType::A,
            vec![10, 0, 0, i],
            300,
            ValidationState::Indeterminate,
        );
    }
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(2, "no-partial.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        msg.header.truncation,
        "response must be truncated when the 35-record RRset exceeds 512 bytes"
    );
    assert!(
        msg.answers.is_empty(),
        "a truncated response must not serve a partial subset of the RRset (RFC 2181 §5.1)"
    );
}

/// Spec: RFC 2181 §5 -- RRsets are keyed by owner, class, and type.
/// Verifies:
/// - A query for A records on a name that also has an MX record returns only A records.
#[tokio::test]
async fn rfc2181_different_type_rrsets_are_independent() {
    let store = Arc::new(DnsStoreMemory::new());
    store.insert_record(
        "multi-type.test",
        RecordType::A,
        vec![7, 7, 7, 7],
        300,
        ValidationState::Indeterminate,
    );
    // MX rdata: 2-byte preference + domain name wire encoding
    let mut mx_rdata: Vec<u8> = vec![0, 10]; // preference = 10
    ixtr::dns::dns_message::Domain::new("mail.multi-type.test").write_qname_to(&mut mx_rdata);
    store.insert_record(
        "multi-type.test",
        RecordType::MX,
        mx_rdata,
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let a_query = DnsMessage::query(3, "multi-type.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &a_query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        msg.answers.iter().all(|r| r.record_type == RecordType::A),
        "A query must return only A records, not the MX RRset (RFC 2181 §5)"
    );
}
