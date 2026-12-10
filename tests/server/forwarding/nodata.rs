//! NODATA forwarding tests for the forwarding resolver.
//!
//! A NODATA response (RCODE=NoError, empty answer section) from the upstream resolver
//! must be forwarded to the client with RCODE=NoError preserved (RFC 2308 §2).
//! The SOA record in the authority section must not be stripped.
//! After the first forward, the result is cached as a type-level negative entry
//! (RFC 2308 §5) visible as `LookupResult::Nodata`.

use std::sync::Arc;

use ixtr::dns::dns_message::{
    DnsHeader, DnsMessage, DnsQuestion, DnsResourceRecord, Domain, RecordClass, RecordType,
    ResponseCode,
};
use ixtr::dns::resolver::FakeResolver;
use ixtr::server::store::{DnsStore, DnsStoreMemory, LookupResult};

use super::super::helpers;

const FIXED_ID: u16 = 0x0001;

/// Builds a minimal SOA RDATA in wire format.
///
/// RFC 1035 §3.3.13: mname + rname (wire-encoded domain names) followed by
/// five 32-bit fields (serial, refresh, retry, expire, minimum).
fn soa_rdata(zone: &str) -> Vec<u8> {
    let mut rdata = Vec::new();
    Domain::new(format!("ns.{zone}")).write_qname_to(&mut rdata);
    Domain::new(format!("admin.{zone}")).write_qname_to(&mut rdata);
    rdata.extend_from_slice(&1u32.to_be_bytes()); // serial
    rdata.extend_from_slice(&3600u32.to_be_bytes()); // refresh
    rdata.extend_from_slice(&900u32.to_be_bytes()); // retry
    rdata.extend_from_slice(&604800u32.to_be_bytes()); // expire
    rdata.extend_from_slice(&300u32.to_be_bytes()); // minimum (neg-cache TTL per RFC 2308 §5)
    rdata
}

/// Builds a NODATA response: RCODE=NoError, empty answer section, SOA in authority.
fn build_fake_nodata_response(id: u16, domain: &str) -> Vec<u8> {
    let zone = domain.split_once('.').map(|x| x.1).unwrap_or(domain);
    let name = Domain::new(domain);
    let question = DnsQuestion {
        size: name.wire_len() + 4,
        name,
        record_type: RecordType::AAAA,
        record_class: RecordClass::IN,
    };
    let soa = DnsResourceRecord::new(
        Domain::new(zone),
        RecordType::SOA,
        RecordClass::IN,
        300,
        soa_rdata(zone),
    );
    let mut header = DnsHeader::new();
    header.id = id;
    header.query_response = true;
    header.response_code = ResponseCode::NoError;
    header.question_count = 1;
    header.authority_count = 1;
    DnsMessage {
        header,
        questions: vec![question],
        answers: vec![],
        authority: vec![soa],
        additional: vec![],
    }
    .to_bytes()
}

/// A NODATA response from upstream is forwarded to the client with RCODE=NoError
/// and an empty answer section (RFC 2308 §2).
#[tokio::test]
async fn nodata_response_forwarded() {
    let fake_resp = build_fake_nodata_response(FIXED_ID, "host.nodata.test");
    let store = Arc::new(DnsStoreMemory::new());
    let srv =
        helpers::spawn_with_resolver(Arc::clone(&store), FakeResolver::instant(fake_resp)).await;

    let query = DnsMessage::query(FIXED_ID, "host.nodata.test", RecordType::AAAA).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        msg.answers.is_empty(),
        "NODATA response must have an empty answer section"
    );
}

/// The SOA record in the authority section of a NODATA response is preserved
/// when the upstream response is forwarded to the client (RFC 2308 §2.2).
#[tokio::test]
async fn nodata_soa_preserved_in_authority() {
    let fake_resp = build_fake_nodata_response(FIXED_ID, "soa.nodata.test");
    let store = Arc::new(DnsStoreMemory::new());
    let srv =
        helpers::spawn_with_resolver(Arc::clone(&store), FakeResolver::instant(fake_resp)).await;

    let query = DnsMessage::query(FIXED_ID, "soa.nodata.test", RecordType::AAAA).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        msg.authority
            .iter()
            .any(|rr| rr.record_type == RecordType::SOA),
        "SOA record must be preserved in the authority section of a NODATA response"
    );
}

/// After forwarding a NODATA response, a type-level negative cache entry is written
/// to the store (RFC 2308 §5).
#[tokio::test]
async fn nodata_negative_cached() {
    let fake_resp = build_fake_nodata_response(FIXED_ID, "cached.nodata.test");
    let store = Arc::new(DnsStoreMemory::new());
    let srv =
        helpers::spawn_with_resolver(Arc::clone(&store), FakeResolver::instant(fake_resp)).await;

    let query = DnsMessage::query(FIXED_ID, "cached.nodata.test", RecordType::AAAA).to_bytes();
    helpers::udp_query(srv.udp_addr, &query).await;

    assert!(
        matches!(
            store.lookup("cached.nodata.test", RecordType::AAAA),
            LookupResult::Nodata { wire: Some(_), .. }
        ),
        "NODATA must be cached as a type-level negative entry after the first forward"
    );
}
