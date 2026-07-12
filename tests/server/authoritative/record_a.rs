//! A record query tests for the non-recursive server.
//!
//! Verifies that A records seeded in the store are returned correctly over UDP,
//! including single-record and multi-record (RRset) responses.

use super::super::helpers;

use std::sync::Arc;

use ixtr::dns::dns_message::{DnsMessage, RecordType, ResponseCode};
use ixtr::dns::dnssec::ValidationState;
use ixtr::server::store::DnsStoreMemory;

/// A seeded A record is returned over UDP with NOERROR.
#[tokio::test]
async fn udp_a_record_query() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "example.test",
        RecordType::A,
        vec![1, 2, 3, 4],
        3600,
        ValidationState::Indeterminate,
    );

    let query = DnsMessage::query(0xABCD, "example.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert_eq!(msg.answers.len(), 1);
    assert_eq!(msg.answers[0].rdata, vec![1, 2, 3, 4]);
}

/// All three A records seeded for the same domain are returned in one response.
#[tokio::test]
async fn udp_multiple_records_same_domain() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "multi.test",
        RecordType::A,
        vec![1, 1, 1, 1],
        300,
        ValidationState::Indeterminate,
    );
    srv.store.insert_record(
        "multi.test",
        RecordType::A,
        vec![2, 2, 2, 2],
        300,
        ValidationState::Indeterminate,
    );
    srv.store.insert_record(
        "multi.test",
        RecordType::A,
        vec![3, 3, 3, 3],
        300,
        ValidationState::Indeterminate,
    );

    let query = DnsMessage::query(1, "multi.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert_eq!(msg.answers.len(), 3);
}

/// A record seeded in the store is correctly returned with NOERROR over UDP.
#[tokio::test]
async fn a_record_served_from_store() {
    let store = Arc::new(DnsStoreMemory::new());
    store.insert_record(
        "a.test",
        RecordType::A,
        vec![10, 0, 0, 1],
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(1, "a.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        msg.answers.iter().any(|r| r.rdata == [10, 0, 0, 1]),
        "A record must contain the registered IP"
    );
}
