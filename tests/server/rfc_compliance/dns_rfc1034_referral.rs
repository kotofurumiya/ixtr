//! RFC 1034 §4.3.2 -- NS delegation and referral behaviour tests.
//! https://datatracker.ietf.org/doc/html/rfc1034
//!
//! RFC Coverage
//!
//! RFC 1034 §4.3.2 (Algorithm) specifies the query processing algorithm that
//! governs how a server should respond when the queried name falls within a
//! delegated sub-zone:
//!
//! - If the best match is a delegation point (NS records for a cut below the
//!   current zone), the server must return a referral response: the NS records
//!   in the authority section plus relevant glue A/AAAA records in the additional
//!   section.  The response code is NOERROR with an empty answer section.
//!
//! Expected server behaviour
//!
//! - Query for a name under a delegated sub-zone returns NOERROR with NS records
//!   in the authority section and no records in the answer section.
//! - Glue A records for the NS names are included in the additional section when
//!   available in the store.

use super::super::helpers;

use std::sync::Arc;

use ixtr::dns::dns_message::{DnsMessage, Domain, RecordType, ResponseCode};
use ixtr::dns::dnssec::ValidationState;
use ixtr::server::store::DnsStoreMemory;

/// Spec: RFC 1034 §4.3.2 -- direct NS query is not a referral.
/// Verifies:
/// - QTYPE=NS on the delegation apex returns NS records in the answer section.
///
/// Known Limitation:
/// - Contrast baseline only; the referral case itself is
///   `rfc1034_subname_below_delegation_returns_referral`.
#[tokio::test]
async fn rfc1034_ns_records_returned_for_direct_ns_query() {
    let store = Arc::new(DnsStoreMemory::new());
    let mut ns_rdata = Vec::new();
    Domain::new("ns1.example.test").write_qname_to(&mut ns_rdata);
    store.insert_record(
        "example.test",
        RecordType::NS,
        ns_rdata,
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(1, "example.test", RecordType::NS).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        msg.answers.iter().any(|r| r.record_type == RecordType::NS),
        "NS record must appear in the answer section for a direct QTYPE=NS query"
    );
}

/// Spec: RFC 1034 §4.3.2 -- referral for a name below the delegation cut.
/// Verifies:
/// - A query for a name below example.test's NS delegation returns NOERROR
///   with an empty answer section.
/// - NS records appear in the authority section, glue A records in additional.
#[tokio::test]
async fn rfc1034_subname_below_delegation_returns_referral() {
    let store = Arc::new(DnsStoreMemory::new());
    let mut ns_rdata = Vec::new();
    Domain::new("ns1.example.test").write_qname_to(&mut ns_rdata);
    store.insert_record(
        "example.test",
        RecordType::NS,
        ns_rdata,
        300,
        ValidationState::Indeterminate,
    );
    // Glue: A record for ns1.example.test.
    store.insert_record(
        "ns1.example.test",
        RecordType::A,
        vec![1, 2, 3, 4],
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(2, "www.example.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    // RFC 1034 §4.3.2: referral response, NOERROR, empty answer, NS in authority.
    assert_eq!(
        msg.header.response_code,
        ResponseCode::NoError,
        "sub-zone query must return NOERROR referral, not NXDOMAIN (RFC 1034 §4.3.2)"
    );
    assert!(
        msg.answers.is_empty(),
        "referral must have empty answer section"
    );
    assert!(
        msg.authority
            .iter()
            .any(|r| r.record_type == RecordType::NS),
        "referral must carry NS records in the authority section"
    );
    assert!(
        msg.additional
            .iter()
            .any(|r| r.record_type == RecordType::A),
        "referral must include glue A records in the additional section when available"
    );
}
