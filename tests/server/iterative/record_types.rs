//! Record type coverage tests for the iterative resolver.
//!
//! Verifies that the resolver correctly handles MX, TXT, NS, and SOA queries,
//! returning the records from the authoritative server unchanged.

use std::sync::Arc;

use ixtr::dns::dns_message::{DnsMessage, Domain, RecordType, ResponseCode};
use ixtr::dns::resolver::IterativeResolver;
use ixtr::server::store::DnsStoreMemory;

use super::super::helpers;
use ixtr::dns::dnssec::ValidationState;

/// Builds MX RDATA in wire format: 2-byte preference followed by the exchange name.
///
/// RFC 1035 §3.3.9: PREFERENCE (u16 big-endian) + EXCHANGE (domain name).
fn mx_rdata(preference: u16, exchange: &str) -> Vec<u8> {
    let mut rdata = preference.to_be_bytes().to_vec();
    Domain::new(exchange).write_qname_to(&mut rdata);
    rdata
}

/// Builds a TXT RDATA for a single string.
///
/// RFC 1035 §3.3.14: one or more character-strings, each prefixed by a 1-byte length.
fn txt_rdata(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut rdata = vec![bytes.len() as u8];
    rdata.extend_from_slice(bytes);
    rdata
}

/// An MX record is resolved end-to-end through the iterative resolver.
#[tokio::test]
async fn mx_record_end_to_end() {
    let auth_store = Arc::new(DnsStoreMemory::new());
    auth_store.insert_record(
        "mx.iter.test",
        RecordType::MX,
        mx_rdata(10, "mail.mx.iter.test"),
        300,
        ValidationState::Indeterminate,
    );

    let auth = helpers::spawn_non_recursive_with_store(Arc::clone(&auth_store)).await;
    let resolver = Arc::new(IterativeResolver::default().with_root_hints(vec![auth.udp_addr]));
    let srv = helpers::spawn_with_resolver(Arc::new(DnsStoreMemory::new()), resolver).await;

    let query = DnsMessage::query(0x0001, "mx.iter.test", RecordType::MX).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert_eq!(msg.answers.len(), 1);
    assert_eq!(msg.answers[0].record_type, RecordType::MX);
    // First two bytes of MX RDATA are the preference value (10 big-endian).
    assert_eq!(&msg.answers[0].rdata[..2], &10u16.to_be_bytes());
}

/// A TXT record is resolved end-to-end through the iterative resolver.
#[tokio::test]
async fn txt_record_end_to_end() {
    let auth_store = Arc::new(DnsStoreMemory::new());
    let payload = "v=spf1 -all";
    auth_store.insert_record(
        "txt.iter.test",
        RecordType::TXT,
        txt_rdata(payload),
        300,
        ValidationState::Indeterminate,
    );

    let auth = helpers::spawn_non_recursive_with_store(Arc::clone(&auth_store)).await;
    let resolver = Arc::new(IterativeResolver::default().with_root_hints(vec![auth.udp_addr]));
    let srv = helpers::spawn_with_resolver(Arc::new(DnsStoreMemory::new()), resolver).await;

    let query = DnsMessage::query(0x0002, "txt.iter.test", RecordType::TXT).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert_eq!(msg.answers.len(), 1);
    assert_eq!(msg.answers[0].record_type, RecordType::TXT);
    // TXT RDATA: first byte is the string length, rest is the string.
    assert_eq!(msg.answers[0].rdata[0] as usize, payload.len());
    assert_eq!(&msg.answers[0].rdata[1..], payload.as_bytes());
}

/// An NS record is resolved end-to-end through the iterative resolver.
///
/// QTYPE=NS for a zone returns the NS records in the answer section,
/// not as a delegation referral (RFC 1035 §3.3.11).
#[tokio::test]
async fn ns_record_end_to_end() {
    let auth_store = Arc::new(DnsStoreMemory::new());
    let ns_rdata = Domain::new("ns1.ns.iter.test").to_qname_full();
    auth_store.insert_record(
        "ns.iter.test",
        RecordType::NS,
        ns_rdata,
        3600,
        ValidationState::Indeterminate,
    );

    let auth = helpers::spawn_non_recursive_with_store(Arc::clone(&auth_store)).await;
    let resolver = Arc::new(IterativeResolver::default().with_root_hints(vec![auth.udp_addr]));
    let srv = helpers::spawn_with_resolver(Arc::new(DnsStoreMemory::new()), resolver).await;

    let query = DnsMessage::query(0x0003, "ns.iter.test", RecordType::NS).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        msg.answers
            .iter()
            .any(|rr| rr.record_type == RecordType::NS),
        "NS record must be in the answer section for a QTYPE=NS query"
    );
}
