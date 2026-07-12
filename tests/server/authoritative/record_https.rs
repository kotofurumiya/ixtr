//! HTTPS record tests for the non-recursive server.
//!
//! HTTPS records (RFC 9460) encode a service binding for HTTPS connections.
//! Tests verify that the SvcPriority field and the overall record survive the
//! store → wire round trip intact. The simplest form uses SvcPriority=1,
//! TargetName="." (meaning "use the owner name"), and no SvcParams.

use std::sync::Arc;

use ixtr::dns::dns_message::{DnsMessage, Domain, RecordType, ResponseCode};
use ixtr::server::store::DnsStoreMemory;

use super::super::helpers;
use ixtr::dns::dnssec::ValidationState;

/// Builds minimal HTTPS RDATA in wire format.
///
/// RFC 9460 §2.2: SvcPriority(u16) + TargetName(domain) + SvcParams(0 bytes for AliasMode).
fn https_rdata(svc_priority: u16, target: &str) -> Vec<u8> {
    let mut rdata = Vec::new();
    rdata.extend_from_slice(&svc_priority.to_be_bytes());
    Domain::new(target).write_qname_to(&mut rdata);
    // No SvcParams: valid for both AliasMode (priority=0) and ServiceMode.
    rdata
}

/// HTTPS record seeded in the store is returned with NOERROR over UDP.
#[tokio::test]
async fn https_record_served_from_store() {
    let store = Arc::new(DnsStoreMemory::new());
    store.insert_record(
        "https.test",
        RecordType::HTTPS,
        https_rdata(1, "."),
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(1, "https.test", RecordType::HTTPS).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        msg.answers
            .iter()
            .any(|r| r.record_type == RecordType::HTTPS),
        "HTTPS record must be present in the answer section"
    );
}

/// The SvcPriority field in the HTTPS RDATA is preserved exactly as stored.
#[tokio::test]
async fn https_svc_priority_preserved_in_wire_response() {
    let store = Arc::new(DnsStoreMemory::new());
    store.insert_record(
        "prio.https.test",
        RecordType::HTTPS,
        https_rdata(2, "."),
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(2, "prio.https.test", RecordType::HTTPS).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    let rr = msg
        .answers
        .iter()
        .find(|r| r.record_type == RecordType::HTTPS)
        .expect("HTTPS record must be present");

    let priority = u16::from_be_bytes([rr.rdata[0], rr.rdata[1]]);
    assert_eq!(priority, 2, "HTTPS SvcPriority must be preserved");
}

/// An HTTPS AliasMode record (SvcPriority=0) is returned correctly.
///
/// RFC 9460 §2.4.2: SvcPriority=0 indicates AliasMode, pointing at a canonical name.
#[tokio::test]
async fn https_alias_mode_served_from_store() {
    let store = Arc::new(DnsStoreMemory::new());
    store.insert_record(
        "alias.https.test",
        RecordType::HTTPS,
        https_rdata(0, "canonical.https.test"),
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(3, "alias.https.test", RecordType::HTTPS).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    let rr = msg
        .answers
        .iter()
        .find(|r| r.record_type == RecordType::HTTPS)
        .expect("HTTPS AliasMode record must be present");

    let priority = u16::from_be_bytes([rr.rdata[0], rr.rdata[1]]);
    assert_eq!(priority, 0, "AliasMode SvcPriority must be 0");
}
