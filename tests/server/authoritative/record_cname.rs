//! CNAME record tests for the non-recursive server.
//!
//! Covers direct CNAME queries and the case where a client queries for A but
//! only a CNAME exists (RFC 1034 §3.6.2: the CNAME must be returned).

use super::super::helpers;

use std::sync::Arc;

use ixtr::dns::dns_message::{DnsMessage, Domain, RecordType, ResponseCode};
use ixtr::dns::dnssec::ValidationState;
use ixtr::server::store::DnsStoreMemory;

/// CNAME record is returned when the client explicitly queries for CNAME.
#[tokio::test]
async fn cname_served_for_cname_query() {
    let store = Arc::new(DnsStoreMemory::new());
    let mut cname_rdata = Vec::new();
    Domain::new("target.test").write_qname_to(&mut cname_rdata);
    store.insert_record(
        "alias.test",
        RecordType::CNAME,
        cname_rdata,
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(5, "alias.test", RecordType::CNAME).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        msg.answers
            .iter()
            .any(|r| r.record_type == RecordType::CNAME),
        "CNAME record must be returned when the client queries for CNAME"
    );
}

/// CNAME record is returned when the client queries for A but only CNAME exists (RFC 1034 §3.6.2).
#[tokio::test]
async fn cname_returned_when_client_queries_a_type() {
    let store = Arc::new(DnsStoreMemory::new());
    let mut cname_rdata = Vec::new();
    Domain::new("target.test").write_qname_to(&mut cname_rdata);
    store.insert_record(
        "alias.test",
        RecordType::CNAME,
        cname_rdata,
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    // Client asks for A, but only CNAME is stored.
    let query = DnsMessage::query(6, "alias.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NoError,
        "server must return NOERROR with the CNAME, not NXDOMAIN, when A is queried but only CNAME exists"
    );
    assert!(
        msg.answers
            .iter()
            .any(|r| r.record_type == RecordType::CNAME),
        "answer section must contain the CNAME record when no A exists for that name"
    );
}
