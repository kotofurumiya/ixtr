//! SRV record tests for the non-recursive server.
//!
//! SRV records (RFC 2782) encode a priority, weight, port, and target name.
//! Tests verify that all fields survive the store → wire round trip intact.

use std::sync::Arc;

use ixtr::dns::dns_message::{DnsMessage, Domain, RecordType, ResponseCode};
use ixtr::server::store::DnsStoreMemory;

use super::super::helpers;
use ixtr::dns::dnssec::ValidationState;

/// Builds SRV RDATA in wire format.
///
/// RFC 2782: Priority(u16) + Weight(u16) + Port(u16) + Target(domain).
fn srv_rdata(priority: u16, weight: u16, port: u16, target: &str) -> Vec<u8> {
    let mut rdata = Vec::new();
    rdata.extend_from_slice(&priority.to_be_bytes());
    rdata.extend_from_slice(&weight.to_be_bytes());
    rdata.extend_from_slice(&port.to_be_bytes());
    Domain::new(target).write_qname_to(&mut rdata);
    rdata
}

/// SRV record seeded in the store is returned with NOERROR over UDP.
#[tokio::test]
async fn srv_record_served_from_store() {
    let store = Arc::new(DnsStoreMemory::new());
    store.insert_record(
        "_http._tcp.srv.test",
        RecordType::SRV,
        srv_rdata(10, 20, 80, "host.srv.test"),
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(1, "_http._tcp.srv.test", RecordType::SRV).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        msg.answers.iter().any(|r| r.record_type == RecordType::SRV),
        "SRV record must be present in the answer section"
    );
}

/// The priority, weight, and port fields in the SRV RDATA are preserved exactly
/// as stored in the wire response (RFC 2782 §3).
#[tokio::test]
async fn srv_fields_preserved_in_wire_response() {
    let store = Arc::new(DnsStoreMemory::new());
    store.insert_record(
        "_xmpp._tcp.fields.test",
        RecordType::SRV,
        srv_rdata(5, 100, 5222, "xmpp.fields.test"),
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(2, "_xmpp._tcp.fields.test", RecordType::SRV).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    let rr = msg
        .answers
        .iter()
        .find(|r| r.record_type == RecordType::SRV)
        .expect("SRV record must be present");

    let priority = u16::from_be_bytes([rr.rdata[0], rr.rdata[1]]);
    let weight = u16::from_be_bytes([rr.rdata[2], rr.rdata[3]]);
    let port = u16::from_be_bytes([rr.rdata[4], rr.rdata[5]]);

    assert_eq!(priority, 5, "SRV priority must be preserved");
    assert_eq!(weight, 100, "SRV weight must be preserved");
    assert_eq!(port, 5222, "SRV port must be preserved");
}
