//! RFC 6891 -- EDNS(0) OPT record presence and behaviour tests.
//! https://datatracker.ietf.org/doc/html/rfc6891
//!
//! ## RFC Coverage
//!
//! - §6.1.1 (Basic Elements): if the client included an OPT record in the
//!   request, the server MUST include an OPT record in the response.
//! - §7 (Transport Considerations): if the client did NOT include an OPT
//!   record, the server MUST NOT include an OPT record in the response.  This
//!   rule also applies to upstream OPT records: if the upstream returns an
//!   OPT that the non-EDNS client never asked for, the server must strip it
//!   before forwarding.
//!
//! RFC 9210 (DNS Flag Day 2020) additionally recommends that servers advertise
//! a UDP payload size of 1232 bytes in the OPT CLASS field.
//!
//! ## Expected server behaviour
//!
//! - EDNS query → OPT present in additional section of the response.
//! - Non-EDNS query → OPT absent in the response, even if the upstream sent one.
//! - OPT CLASS in response to an EDNS query must be 1232.
//!
//! ## Test strategy
//!
//! `rfc6891_upstream_opt_stripped_for_non_edns_client` injects an upstream
//! response that includes an OPT record via the module-private helper
//! `build_fake_a_response_with_opt`.

use super::super::helpers;

use std::sync::Arc;

use ixtr::dns::dns_message::{
    DnsHeader, DnsMessage, DnsQuestion, DnsResourceRecord, Domain, RecordClass, RecordType,
    ResponseCode,
};
use ixtr::dns::dnssec::ValidationState;
use ixtr::dns::resolver::FakeResolver;
use ixtr::server::store::DnsStoreMemory;

// Builds a fake A-record response that also carries an EDNS OPT record in the
// additional section (simulating an upstream server that always includes EDNS).
fn build_fake_a_response_with_opt(id: u16, domain: &str, ip: [u8; 4], ttl: u32) -> Vec<u8> {
    let name = Domain::new(domain);
    let question = DnsQuestion {
        size: name.wire_len() + 4,
        name: name.clone(),
        record_type: RecordType::A,
        record_class: RecordClass::IN,
    };
    let answer = DnsResourceRecord::new(name, RecordType::A, RecordClass::IN, ttl, ip.to_vec());
    let opt = DnsResourceRecord::new(
        Domain::new(""),
        RecordType::OPT,
        RecordClass::Unknown(4096),
        0,
        vec![],
    );
    let mut header = DnsHeader::new();
    header.id = id;
    header.query_response = true;
    header.response_code = ResponseCode::NoError;
    header.question_count = 1;
    header.answer_count = 1;
    header.additional_count = 1;
    DnsMessage {
        header,
        questions: vec![question],
        answers: vec![answer],
        authority: vec![],
        additional: vec![opt],
    }
    .to_bytes()
}

/// Spec: RFC 6891 §6.1.1 -- OPT record echoed when the client advertises EDNS.
/// Verifies:
/// - An OPT record appears in the additional section when the client sent an OPT record.
#[tokio::test]
async fn rfc6891_opt_in_response_when_client_sends_edns() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "edns-resp.test",
        RecordType::A,
        vec![2, 2, 2, 2],
        300,
        ValidationState::Indeterminate,
    );

    let query = helpers::build_edns_query(6, "edns-resp.test", RecordType::A, 4096);
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    let opt = msg
        .additional
        .iter()
        .find(|rr| rr.record_type == RecordType::OPT);
    assert!(
        opt.is_some(),
        "OPT record must be present in additional section of EDNS response"
    );
}

/// Spec: RFC 6891 §7 -- no OPT record for a non-EDNS client.
/// Verifies:
/// - No OPT record appears in the response when the client did not send one.
#[tokio::test]
async fn rfc6891_no_opt_in_response_for_non_edns_client() {
    let srv = helpers::spawn_non_recursive().await;

    let query = DnsMessage::query(7, "no-edns.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    let has_opt = msg
        .additional
        .iter()
        .any(|rr| rr.record_type == RecordType::OPT);
    assert!(
        !has_opt,
        "OPT must not be included when the client did not send EDNS"
    );
}

/// Spec: RFC 9210 (DNS Flag Day 2020) -- server-advertised UDP payload size.
/// Verifies:
/// - The OPT record CLASS field in an EDNS response carries the server's advertised UDP payload size of 1232 bytes.
#[tokio::test]
async fn rfc6891_server_payload_size_in_opt_class() {
    let srv = helpers::spawn_non_recursive().await;

    let query = helpers::build_edns_query(8, "payload.test", RecordType::A, 4096);
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    let opt = msg
        .additional
        .iter()
        .find(|rr| rr.record_type == RecordType::OPT)
        .expect("OPT record must be present");

    match opt.record_class {
        RecordClass::Unknown(size) => assert_eq!(
            size, 1232,
            "OPT CLASS must carry server UDP payload size of 1232"
        ),
        other => panic!("unexpected OPT CLASS: {other:?}"),
    }
}

/// Spec: RFC 6891 §7 -- upstream OPT record stripped for a non-EDNS client.
/// Verifies:
/// - An OPT record returned by an upstream resolver is stripped before forwarding to a client that did not send EDNS.
#[tokio::test]
async fn rfc6891_upstream_opt_stripped_for_non_edns_client() {
    let store = Arc::new(DnsStoreMemory::new());
    // Upstream returns a response that includes an OPT record.
    let fake_resp = build_fake_a_response_with_opt(13, "opt-strip.test", [7, 7, 7, 7], 300);
    let srv =
        helpers::spawn_with_resolver(Arc::clone(&store), FakeResolver::instant(fake_resp)).await;

    // Non-EDNS client: no OPT in the query.
    let query = DnsMessage::query(13, "opt-strip.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    let has_opt = msg
        .additional
        .iter()
        .any(|rr| rr.record_type == RecordType::OPT);
    assert!(
        !has_opt,
        "upstream OPT must be stripped when the client did not send an EDNS OPT record (RFC 6891 §7)"
    );
}
