//! TXT record tests for the non-recursive server.
//!
//! Verifies that TXT records are served correctly and that the length-prefixed
//! payload bytes are preserved exactly as stored.

use super::super::helpers;

use std::sync::Arc;

use ixtr::dns::dns_message::{DnsMessage, RecordType, ResponseCode};
use ixtr::dns::dnssec::ValidationState;
use ixtr::server::store::DnsStoreMemory;

/// TXT record seeded in the store is correctly returned with NOERROR over UDP.
#[tokio::test]
async fn txt_record_served_from_store() {
    let store = Arc::new(DnsStoreMemory::new());
    let txt_bytes = b"v=spf1 -all";
    let mut txt_rdata = vec![txt_bytes.len() as u8];
    txt_rdata.extend_from_slice(txt_bytes);
    store.insert_record(
        "txt.test",
        RecordType::TXT,
        txt_rdata,
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(9, "txt.test", RecordType::TXT).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        msg.answers.iter().any(|r| r.record_type == RecordType::TXT),
        "TXT record must be present in the answer section"
    );
}

/// TXT record's content and length prefix are correctly preserved in the wire response.
#[tokio::test]
async fn txt_content_preserved_in_wire_response() {
    let store = Arc::new(DnsStoreMemory::new());
    let text = "hello-ixtr";
    let mut txt_rdata = vec![text.len() as u8];
    txt_rdata.extend_from_slice(text.as_bytes());
    store.insert_record(
        "content.test",
        RecordType::TXT,
        txt_rdata,
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(10, "content.test", RecordType::TXT).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    let txt = msg
        .answers
        .iter()
        .find(|r| r.record_type == RecordType::TXT)
        .expect("TXT record must be present");
    // TXT RDATA: <length byte> <data bytes>.
    let payload = &txt.rdata[1..];
    assert_eq!(
        payload,
        text.as_bytes(),
        "TXT payload must match the registered string"
    );
}
