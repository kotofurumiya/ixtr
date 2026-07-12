//! MX record tests for the non-recursive server.
//!
//! Verifies that MX records are served correctly and that the 2-byte priority
//! field in the wire RDATA is preserved exactly as stored.

use super::super::helpers;

use std::sync::Arc;

use ixtr::dns::dns_message::{DnsMessage, Domain, RecordType, ResponseCode};
use ixtr::dns::dnssec::ValidationState;
use ixtr::server::store::DnsStoreMemory;

/// MX record seeded in the store is correctly returned with NOERROR over UDP.
#[tokio::test]
async fn mx_record_served_from_store() {
    let store = Arc::new(DnsStoreMemory::new());
    let mut mx_rdata = 10u16.to_be_bytes().to_vec();
    Domain::new("mail.mx.test").write_qname_to(&mut mx_rdata);
    store.insert_record(
        "mx.test",
        RecordType::MX,
        mx_rdata,
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(7, "mx.test", RecordType::MX).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        msg.answers.iter().any(|r| r.record_type == RecordType::MX),
        "MX record must be present in the answer section"
    );
}

/// MX record's priority field is correctly preserved and serialized in the wire response.
#[tokio::test]
async fn mx_priority_preserved_in_wire_response() {
    let store = Arc::new(DnsStoreMemory::new());
    let mut mx_rdata = 20u16.to_be_bytes().to_vec();
    Domain::new("mail.prio.test").write_qname_to(&mut mx_rdata);
    store.insert_record(
        "prio.test",
        RecordType::MX,
        mx_rdata,
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(8, "prio.test", RecordType::MX).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    let mx = msg
        .answers
        .iter()
        .find(|r| r.record_type == RecordType::MX)
        .expect("MX record must be present");
    let priority = u16::from_be_bytes([mx.rdata[0], mx.rdata[1]]);
    assert_eq!(
        priority, 20,
        "MX priority must be preserved in the response"
    );
}
