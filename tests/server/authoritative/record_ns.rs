//! NS record tests for the non-recursive server.
//!
//! Verifies that NS records are served correctly and that multiple NS records
//! for the same domain are all returned in a single response.

use super::super::helpers;

use std::sync::Arc;

use ixtr::dns::dns_message::{DnsMessage, Domain, RecordType, ResponseCode};
use ixtr::dns::dnssec::ValidationState;
use ixtr::server::store::DnsStoreMemory;

/// NS record seeded in the store is correctly returned with NOERROR over UDP.
#[tokio::test]
async fn ns_record_served_from_store() {
    let store = Arc::new(DnsStoreMemory::new());
    let mut ns_rdata = Vec::new();
    Domain::new("ns1.ns.test").write_qname_to(&mut ns_rdata);
    store.insert_record(
        "ns.test",
        RecordType::NS,
        ns_rdata,
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(11, "ns.test", RecordType::NS).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        msg.answers.iter().any(|r| r.record_type == RecordType::NS),
        "NS record must be present in the answer section"
    );
}

/// Multiple NS records seeded for the same domain are all returned in the answer section.
#[tokio::test]
async fn multiple_ns_records_all_returned() {
    let store = Arc::new(DnsStoreMemory::new());
    let mut ns1_rdata = Vec::new();
    Domain::new("ns1.multi-ns.test").write_qname_to(&mut ns1_rdata);
    store.insert_record(
        "multi-ns.test",
        RecordType::NS,
        ns1_rdata,
        300,
        ValidationState::Indeterminate,
    );
    let mut ns2_rdata = Vec::new();
    Domain::new("ns2.multi-ns.test").write_qname_to(&mut ns2_rdata);
    store.insert_record(
        "multi-ns.test",
        RecordType::NS,
        ns2_rdata,
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(12, "multi-ns.test", RecordType::NS).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    let ns_count = msg
        .answers
        .iter()
        .filter(|r| r.record_type == RecordType::NS)
        .count();
    assert_eq!(ns_count, 2, "both NS records must be returned");
}
