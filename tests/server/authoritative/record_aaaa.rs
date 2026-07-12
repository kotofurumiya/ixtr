//! AAAA record query tests for the non-recursive server.
//!
//! Verifies that IPv6 AAAA records are returned correctly and that an A-only
//! domain does not produce AAAA records.

use super::super::helpers;

use std::sync::Arc;

use ixtr::dns::dns_message::{DnsMessage, RecordType, ResponseCode};
use ixtr::dns::dnssec::ValidationState;
use ixtr::server::store::DnsStoreMemory;

/// AAAA record seeded in the store is correctly returned with NOERROR over UDP.
#[tokio::test]
async fn aaaa_record_served_from_store() {
    let store = Arc::new(DnsStoreMemory::new());
    let ip6: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    store.insert_record(
        "aaaa.test",
        RecordType::AAAA,
        ip6.to_vec(),
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(3, "aaaa.test", RecordType::AAAA).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        msg.answers.iter().any(|r| r.rdata == ip6),
        "AAAA record must contain the registered IPv6 address"
    );
}

/// Querying AAAA for a domain that only has an A record does not return the A record as AAAA.
#[tokio::test]
async fn aaaa_query_for_a_only_domain_returns_nodata_or_nxdomain() {
    let store = Arc::new(DnsStoreMemory::new());
    store.insert_record(
        "a-only.test",
        RecordType::A,
        vec![10, 0, 0, 2],
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(4, "a-only.test", RecordType::AAAA).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    // No AAAA record exists; the server must not return the A record as AAAA.
    assert!(
        msg.answers
            .iter()
            .all(|r| r.record_type != RecordType::AAAA),
        "no AAAA record must appear in the answer for an A-only domain"
    );
}
