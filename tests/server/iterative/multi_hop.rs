//! Multi-hop delegation tests for the iterative resolver.
//!
//! These tests verify that the iterative resolver correctly handles NS referral
//! chains. `with_ns_addrs` pins NS names to specific test server addresses, allowing
//! end-to-end modelling of multi-hop delegation without requiring real DNS infrastructure.

use std::sync::Arc;

use ixtr::dns::dns_message::wire::RawDnsWire;
use ixtr::dns::dns_message::{
    DnsHeader, DnsMessage, DnsQuestion, DnsResourceRecord, Domain, RecordClass, RecordType,
    ResponseCode,
};
use ixtr::dns::dnssec::ValidationState;
use ixtr::dns::resolver::IterativeResolver;
use ixtr::server::store::{CacheUpdate, DnsStore, DnsStoreMemory};

use super::super::helpers;

/// A loop in the NS delegation graph (zone always returns NS referrals pointing back
/// to itself) exhausts the resolver's hop budget and causes a SERVFAIL response.
///
/// `with_ns_addrs` pins ns1.loop.test to the auth server's own address, so every
/// delegation hop circles back to the same server. The resolver never obtains an
/// answer and eventually returns SERVFAIL via MaxHopsExceeded.
#[tokio::test]
async fn referral_loop_servfail() {
    let auth_store = Arc::new(DnsStoreMemory::new());

    let qname = Domain::new("host.loop.test");
    let ns_rdata = Domain::new("ns1.loop.test").to_qname_full();
    let ns_rr = DnsResourceRecord::new(
        Domain::new("loop.test"),
        RecordType::NS,
        RecordClass::IN,
        3600,
        ns_rdata,
    );
    let mut hdr = DnsHeader::new();
    hdr.query_response = true;
    hdr.response_code = ResponseCode::NoError;
    hdr.question_count = 1;
    hdr.authority_count = 1;
    auth_store.update(CacheUpdate::Positive {
        qname: "host.loop.test".to_string(),
        qtype: RecordType::A,
        wire: Arc::new(RawDnsWire::from(DnsMessage {
            header: hdr,
            questions: vec![DnsQuestion {
                size: qname.wire_len() + 4,
                name: qname,
                record_type: RecordType::A,
                record_class: RecordClass::IN,
            }],
            answers: vec![],
            authority: vec![ns_rr],
            additional: vec![],
        })),
        ttl_secs: Some(3600),
        state: ValidationState::Indeterminate,
    });

    let auth = helpers::spawn_non_recursive_with_store(Arc::clone(&auth_store)).await;

    // Pin ns1.loop.test to the auth server's own address, completing the loop.
    let resolver = Arc::new(
        IterativeResolver::default()
            .with_root_hints(vec![auth.udp_addr])
            .with_ns_addrs([("ns1.loop.test", auth.udp_addr)]),
    );
    let srv = helpers::spawn_with_resolver(Arc::new(DnsStoreMemory::new()), resolver).await;

    let query = DnsMessage::query(0x0001, "host.loop.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query_timeout(srv.udp_addr, &query, 5000)
        .await
        .expect("expected SERVFAIL, not silence");
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::ServerFailure,
        "NS referral loop must exhaust hop budget and return SERVFAIL"
    );
}

/// Three-hop iterative resolution: root nameserver → TLD nameserver → authoritative server.
///
/// `with_ns_addrs` pins each NS name to the corresponding test server's ephemeral
/// address. This models true multi-server delegation where each hop contacts a
/// different nameserver, which is impossible to express with a single port override.
#[tokio::test]
async fn three_hop_delegation_end_to_end() {
    // Auth server: authoritative for host.auth.test A.
    let auth_store = Arc::new(DnsStoreMemory::new());
    auth_store.insert_record(
        "host.auth.test",
        RecordType::A,
        vec![1, 2, 3, 4],
        300,
        ValidationState::Indeterminate,
    );
    let auth = helpers::spawn_non_recursive_with_store(auth_store).await;

    // TLD server: returns NS referral for host.auth.test → ns1.auth.test.
    let tld_store = Arc::new(DnsStoreMemory::new());
    {
        let qname = Domain::new("host.auth.test");
        let ns_rdata = Domain::new("ns1.auth.test").to_qname_full();
        let ns_rr = DnsResourceRecord::new(
            Domain::new("auth.test"),
            RecordType::NS,
            RecordClass::IN,
            3600,
            ns_rdata,
        );
        let mut hdr = DnsHeader::new();
        hdr.query_response = true;
        hdr.response_code = ResponseCode::NoError;
        hdr.question_count = 1;
        hdr.authority_count = 1;
        tld_store.update(CacheUpdate::Positive {
            qname: "host.auth.test".to_string(),
            qtype: RecordType::A,
            wire: Arc::new(RawDnsWire::from(DnsMessage {
                header: hdr,
                questions: vec![DnsQuestion {
                    size: qname.wire_len() + 4,
                    name: qname,
                    record_type: RecordType::A,
                    record_class: RecordClass::IN,
                }],
                answers: vec![],
                authority: vec![ns_rr],
                additional: vec![],
            })),
            ttl_secs: Some(3600),
            state: ValidationState::Indeterminate,
        });
    }
    let tld = helpers::spawn_non_recursive_with_store(tld_store).await;

    // Root server: returns NS referral for host.auth.test → ns1.tld.test.
    let root_store = Arc::new(DnsStoreMemory::new());
    {
        let qname = Domain::new("host.auth.test");
        let ns_rdata = Domain::new("ns1.tld.test").to_qname_full();
        let ns_rr = DnsResourceRecord::new(
            Domain::new("tld.test"),
            RecordType::NS,
            RecordClass::IN,
            3600,
            ns_rdata,
        );
        let mut hdr = DnsHeader::new();
        hdr.query_response = true;
        hdr.response_code = ResponseCode::NoError;
        hdr.question_count = 1;
        hdr.authority_count = 1;
        root_store.update(CacheUpdate::Positive {
            qname: "host.auth.test".to_string(),
            qtype: RecordType::A,
            wire: Arc::new(RawDnsWire::from(DnsMessage {
                header: hdr,
                questions: vec![DnsQuestion {
                    size: qname.wire_len() + 4,
                    name: qname,
                    record_type: RecordType::A,
                    record_class: RecordClass::IN,
                }],
                answers: vec![],
                authority: vec![ns_rr],
                additional: vec![],
            })),
            ttl_secs: Some(3600),
            state: ValidationState::Indeterminate,
        });
    }
    let root = helpers::spawn_non_recursive_with_store(root_store).await;

    let resolver = Arc::new(
        IterativeResolver::default()
            .with_root_hints(vec![root.udp_addr])
            .with_ns_addrs([
                ("ns1.tld.test", tld.udp_addr),
                ("ns1.auth.test", auth.udp_addr),
            ]),
    );
    let srv = helpers::spawn_with_resolver(Arc::new(DnsStoreMemory::new()), resolver).await;

    let query = DnsMessage::query(0x0001, "host.auth.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        msg.answers
            .iter()
            .any(|rr| rr.record_type == RecordType::A && rr.rdata == vec![1, 2, 3, 4]),
        "three-hop delegation must resolve to the authoritative A record"
    );
}
