//! RFC 2181 §10 -- CNAME and special record type coexistence tests.
//! https://datatracker.ietf.org/doc/html/rfc2181
//!
//! ## RFC Coverage
//!
//! RFC 2181 §10 (CNAME Resource Records) refines the CNAME rules from RFC 1034:
//!
//! - §10.1: A CNAME record cannot coexist with other data at the same owner
//!   name.  If a name has a CNAME, no other record types (A, MX, NS, etc.)
//!   may exist for that name. This is the section that also underlies the
//!   "return the CNAME when a different QTYPE is queried" behaviour below:
//!   since no MX/NS/etc. record can coexist with the CNAME, that is the only
//!   record there is to return.
//! - §10.2 and §10.3 cover PTR and NS/MX-target naming issues respectively,
//!   not CNAME chaining; RFC 1034 §3.6.2 is the correct citation for restart-
//!   at-the-canonical-name and chain-following behaviour (see
//!   dns_rfc1034_cname_chaining.rs).
//!
//! ## What is tested here
//!
//! These tests exercise what the server serves when a name has both a CNAME and
//! another type in its store.  Because the server is non-authoritative and the
//! store allows independent inserts, the coexistence rule (§10.1) must be
//! enforced by the data source; the server serves whatever was stored.  These
//! tests document the observed behaviour rather than validate the §10.1 invariant.
//!
//! ## Separation note
//!
//! RFC 1034 §3.6.2 (basic CNAME chaining)  → dns_rfc1034_cname_chaining.rs.
//! This file specifically covers the §10 special-type aspects.

use super::super::helpers;

use std::sync::Arc;

use ixtr::dns::dns_message::{DnsMessage, Domain, RecordType, ResponseCode};
use ixtr::dns::dnssec::ValidationState;
use ixtr::server::store::DnsStoreMemory;

/// Spec: RFC 2181 §10.1 -- CNAME coexistence rule for MX queries.
/// Verifies:
/// - When only a CNAME is stored, an MX query returns the CNAME.
/// - No MX record appears in the answer, since a non-recursive server cannot resolve the chain to find MX records.
#[tokio::test]
async fn rfc2181_cname_returned_for_mx_query_in_non_recursive_mode() {
    let store = Arc::new(DnsStoreMemory::new());
    let mut rdata = Vec::new();
    Domain::new("mail.target.test").write_qname_to(&mut rdata);
    store.insert_record(
        "alias.mx.test",
        RecordType::CNAME,
        rdata,
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(1, "alias.mx.test", RecordType::MX).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        msg.answers
            .iter()
            .any(|r| r.record_type == RecordType::CNAME),
        "CNAME must be returned when MX is queried but only CNAME exists (RFC 2181 §10.1)"
    );
    assert!(
        msg.answers.iter().all(|r| r.record_type != RecordType::MX),
        "no MX record must appear when only CNAME is stored"
    );
}

/// Spec: RFC 2181 §10.1 -- CNAME coexistence rule for NS queries.
/// Verifies:
/// - When only a CNAME is stored, an NS query returns the CNAME.
/// - No NS record appears in the answer.
#[tokio::test]
async fn rfc2181_cname_returned_for_ns_query_in_non_recursive_mode() {
    let store = Arc::new(DnsStoreMemory::new());
    let mut rdata = Vec::new();
    Domain::new("real-ns.test").write_qname_to(&mut rdata);
    store.insert_record(
        "alias.ns.test",
        RecordType::CNAME,
        rdata,
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(2, "alias.ns.test", RecordType::NS).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        msg.answers
            .iter()
            .any(|r| r.record_type == RecordType::CNAME),
        "CNAME must be returned when NS is queried but only CNAME exists"
    );
    assert!(
        msg.answers.iter().all(|r| r.record_type != RecordType::NS),
        "no NS record must appear when only CNAME is stored"
    );
}

/// Spec: RFC 2181 §10.1 -- CNAME chain resolution in non-recursive mode.
/// Verifies:
/// - Two CNAME records form a chain (alias -> mid -> target).
/// - A query for the first alias returns exactly the first CNAME, not the whole chain.
/// - The first CNAME's rdata points to the second hop, unresolved.
#[tokio::test]
async fn rfc2181_cname_chain_first_hop_returned() {
    let store = Arc::new(DnsStoreMemory::new());
    // chain: alias → mid → target
    let mut rdata1 = Vec::new();
    Domain::new("mid.chain.test").write_qname_to(&mut rdata1);
    store.insert_record(
        "alias.chain.test",
        RecordType::CNAME,
        rdata1,
        300,
        ValidationState::Indeterminate,
    );
    let mut rdata2 = Vec::new();
    Domain::new("target.chain.test").write_qname_to(&mut rdata2);
    store.insert_record(
        "mid.chain.test",
        RecordType::CNAME,
        rdata2,
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(3, "alias.chain.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    // Exactly the first CNAME (alias → mid) must be in the answer; a
    // non-recursive server must not follow the chain to include mid → target.
    let cname_count = msg
        .answers
        .iter()
        .filter(|r| r.record_type == RecordType::CNAME)
        .count();
    assert_eq!(
        cname_count, 1,
        "exactly the first CNAME in the chain must be returned, not the whole chain"
    );
    let mut expected_rdata = Vec::new();
    Domain::new("mid.chain.test").write_qname_to(&mut expected_rdata);
    assert_eq!(
        msg.answers[0].rdata, expected_rdata,
        "the first CNAME's rdata must point to the second hop, unresolved"
    );
}
