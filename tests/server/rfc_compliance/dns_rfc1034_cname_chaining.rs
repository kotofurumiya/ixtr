//! RFC 1034 §3.6.2 -- CNAME record chaining behaviour tests.
//! https://datatracker.ietf.org/doc/html/rfc1034
//!
//! RFC Coverage
//!
//! RFC 1034 §3.6.2 (Aliases and Canonical Names) specifies:
//!
//! - A CNAME RR identifies its owner as an alias for another domain name
//!   (the canonical name).
//! - When a resolver encounters a CNAME while looking up a type other than CNAME,
//!   it must restart the lookup with the canonical name.  This applies to the
//!   recursive (resolving) mode only.
//! - A non-recursive server that holds a CNAME for a name must return the CNAME
//!   when the client queries for any type, since it has no way to follow the chain.
//!
//! Expected server behaviour
//!
//! Non-recursive mode:
//!   - Query for CNAME → return the CNAME record.
//!   - Query for A (or any other type) when only CNAME exists → return the CNAME;
//!     the client is responsible for following the chain.
//!
//! Recursive mode:
//!   - Query for A when CNAME exists → forward to upstream to resolve the chain
//!     and return the terminal A record if available.
//!
//! Both modes:
//!   - A cached CNAME that answers a query of another type still repeats that
//!     query's question (RFC 1035 §4.1.2), not the CNAME question that filled
//!     the cache, over UDP with and without EDNS.

use super::super::helpers;

use std::sync::Arc;

use ixtr::dns::dns_message::wire::RawDnsWire;
use ixtr::dns::dns_message::{
    DnsHeader, DnsMessage, DnsQuestion, DnsResourceRecord, Domain, RecordClass, RecordType,
    ResponseCode,
};
use ixtr::dns::dnssec::ValidationState;
use ixtr::dns::resolver::FakeResolver;
use ixtr::server::store::DnsStoreMemory;

/// Builds a fake upstream response resolving a two-hop CNAME chain in one message:
/// `head` -> `mid` (CNAME) -> `mid` -> `tail` (CNAME) -> `tail` A `ip`, all in the
/// answer section, as a resolving upstream would return it.
fn build_chain_response(id: u16, head: &str, mid: &str, tail: &str, ip: [u8; 4]) -> Vec<u8> {
    let mut cname1_rdata = Vec::new();
    Domain::new(mid).write_qname_to(&mut cname1_rdata);
    let mut cname2_rdata = Vec::new();
    Domain::new(tail).write_qname_to(&mut cname2_rdata);

    let question = DnsQuestion {
        size: Domain::new(head).wire_len() + 4,
        name: Domain::new(head),
        record_type: RecordType::A,
        record_class: RecordClass::IN,
    };
    let mut header = DnsHeader::new();
    header.id = id;
    header.query_response = true;
    header.response_code = ResponseCode::NoError;
    header.question_count = 1;
    header.answer_count = 3;
    DnsMessage {
        header,
        questions: vec![question],
        answers: vec![
            DnsResourceRecord::new(
                Domain::new(head),
                RecordType::CNAME,
                RecordClass::IN,
                300,
                cname1_rdata,
            ),
            DnsResourceRecord::new(
                Domain::new(mid),
                RecordType::CNAME,
                RecordClass::IN,
                300,
                cname2_rdata,
            ),
            DnsResourceRecord::new(
                Domain::new(tail),
                RecordType::A,
                RecordClass::IN,
                300,
                ip.to_vec(),
            ),
        ],
        authority: vec![],
        additional: vec![],
    }
    .to_bytes()
}

/// Spec: RFC 1034 §3.6.2 -- CNAME returned for a direct CNAME query.
/// Verifies:
/// - Querying CNAME type directly returns NOERROR.
/// - The CNAME record appears in the answer section.
#[tokio::test]
async fn rfc1034_cname_returned_for_direct_query() {
    let store = Arc::new(DnsStoreMemory::new());
    let mut rdata = Vec::new();
    Domain::new("target.cname.test").write_qname_to(&mut rdata);
    store.insert_record(
        "alias.cname.test",
        RecordType::CNAME,
        rdata,
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(1, "alias.cname.test", RecordType::CNAME).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        msg.answers
            .iter()
            .any(|r| r.record_type == RecordType::CNAME),
        "CNAME record must be returned when the client queries for CNAME directly (RFC 1034 §3.6.2)"
    );
}

/// Spec: RFC 1034 §3.6.2 -- non-recursive server does not follow CNAME chains.
/// Verifies:
/// - Querying A when only a CNAME exists returns NOERROR, not NXDOMAIN.
/// - The CNAME record appears in the answer section.
/// - No A record appears in the answer section.
#[tokio::test]
async fn rfc1034_cname_not_followed_in_non_recursive_mode() {
    let store = Arc::new(DnsStoreMemory::new());
    let mut rdata = Vec::new();
    Domain::new("target.cname.test").write_qname_to(&mut rdata);
    store.insert_record(
        "alias-a.cname.test",
        RecordType::CNAME,
        rdata,
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(2, "alias-a.cname.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NoError,
        "must return NOERROR (not NXDOMAIN) when CNAME exists for a queried name (RFC 1034 §3.6.2)"
    );
    assert!(
        msg.answers
            .iter()
            .any(|r| r.record_type == RecordType::CNAME),
        "CNAME record must appear in the answer when A is queried but only CNAME exists"
    );
    assert!(
        msg.answers.iter().all(|r| r.record_type != RecordType::A),
        "no A record must appear; non-recursive server cannot follow the CNAME chain"
    );
}

/// Spec: RFC 1034 §3.6.2 -- CNAME rule applies to any QTYPE, not just A.
/// Verifies:
/// - Querying AAAA when only a CNAME exists returns NOERROR, not NODATA.
/// - The CNAME record is returned even though AAAA was queried.
#[tokio::test]
async fn rfc1034_cname_returned_for_any_qtype_when_only_cname_exists() {
    let store = Arc::new(DnsStoreMemory::new());
    let mut rdata = Vec::new();
    Domain::new("target.cname.test").write_qname_to(&mut rdata);
    store.insert_record(
        "alias-aaaa.cname.test",
        RecordType::CNAME,
        rdata,
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(3, "alias-aaaa.cname.test", RecordType::AAAA).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NoError,
        "CNAME aliases return NOERROR for any QTYPE (RFC 1034 §3.6.2)"
    );
    assert!(
        msg.answers
            .iter()
            .any(|r| r.record_type == RecordType::CNAME),
        "CNAME record must be returned even when AAAA is queried"
    );
}

/// Spec: RFC 1034 §3.6.2 -- recursive resolver forwards a full CNAME chain.
/// Verifies:
/// - A multi-hop CNAME chain resolved by the upstream is forwarded to the client intact.
/// - Both CNAME hops appear in the answer section.
/// - The terminal A record at the end of the chain appears in the answer section.
/// - The queried name is absent from the local store, so the query is forwarded to `FakeResolver`, which returns a canned response already containing the full chain.
///
/// Known Limitation:
/// - Exercises the forwarding path only; non-recursive local CNAME storage is covered by the other tests in this file.
#[tokio::test]
async fn rfc1034_multi_hop_cname_chain_forwarded_with_terminal_record() {
    let fake_resp = build_chain_response(
        5,
        "chain-head.test",
        "chain-mid.test",
        "chain-tail.test",
        [9, 9, 9, 9],
    );
    let store = Arc::new(DnsStoreMemory::new());
    let srv =
        helpers::spawn_with_resolver(Arc::clone(&store), FakeResolver::instant(fake_resp)).await;

    let query = DnsMessage::query(5, "chain-head.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    let cname_count = msg
        .answers
        .iter()
        .filter(|r| r.record_type == RecordType::CNAME)
        .count();
    assert_eq!(
        cname_count, 2,
        "both hops of the CNAME chain must be forwarded intact"
    );
    assert!(
        msg.answers
            .iter()
            .any(|r| r.record_type == RecordType::A && r.rdata == [9, 9, 9, 9]),
        "the terminal A record at the end of the chain must be forwarded to the client"
    );
}

/// Spec: RFC 1034 §3.6.2 with RFC 1035 §4.1.2: a cached CNAME answers other
/// types at its owner name, and the reply repeats the question it answers.
/// Verifies:
/// - Once a CNAME reply for an alias is cached, DS and TXT queries for the alias
///   are answered with that CNAME.
/// - Each reply's question section equals the query's byte for byte: the name
///   as the client spelled it, its QTYPE and its QCLASS. dig and stub resolvers
///   reject a reply whose question differs from the one they asked.
/// - Holds for a query with EDNS, which goes through the full query path, and
///   for one without EDNS, which the UDP fastpath serves.
#[tokio::test]
async fn rfc1034_cached_cname_reply_repeats_the_asker_question() {
    let alias = "alias-echo.cname.test";
    let mut rdata = Vec::new();
    Domain::new("target.cname.test").write_qname_to(&mut rdata);
    let mut fake_resp = DnsMessage::query(6, alias, RecordType::CNAME);
    fake_resp.header.query_response = true;
    fake_resp.header.answer_count = 1;
    fake_resp.answers.push(DnsResourceRecord::new(
        Domain::new(alias),
        RecordType::CNAME,
        RecordClass::IN,
        300,
        rdata,
    ));
    // The production listeners, unlike the shared test dispatch loop, serve
    // repeat queries without EDNS from the UDP fastpath.
    let srv = helpers::spawn_listener_with_resolver(
        Arc::new(DnsStoreMemory::new()),
        FakeResolver::instant(fake_resp.to_bytes()),
    )
    .await;
    let fill = DnsMessage::query(6, alias, RecordType::CNAME).to_bytes();
    helpers::udp_query(srv.udp_addr, &fill).await;

    for qtype in [RecordType::DS, RecordType::TXT] {
        let plain = DnsMessage::query(7, "Alias-Echo.CNAME.test", qtype).to_bytes();
        let edns = helpers::build_edns_query(7, "ALIAS-echo.cname.TEST", qtype, 1232);
        for query in [plain, edns] {
            let reply = helpers::udp_query(srv.udp_addr, &query).await;
            assert_eq!(
                RawDnsWire::question(&reply),
                RawDnsWire::question(&query),
                "reply to {qtype:?} must repeat the asker's question"
            );
            let msg = DnsMessage::from_bytes(&reply).expect("failed to parse reply");
            assert!(
                msg.answers
                    .iter()
                    .any(|r| r.record_type == RecordType::CNAME),
                "{qtype:?} query must be answered from the cached CNAME"
            );
        }
    }
}
