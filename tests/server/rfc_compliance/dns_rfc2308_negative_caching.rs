//! RFC 2308 -- Negative caching of DNS queries (NCACHE) compliance tests.
//! https://datatracker.ietf.org/doc/html/rfc2308
//!
//! ## RFC Coverage
//!
//! RFC 2308 (Negative Caching of DNS Queries) specifies:
//!
//! - Negative responses (NXDOMAIN and NODATA) must be cached for a time derived
//!   from the SOA MINIMUM field of the authority SOA record.  If no SOA is
//!   present in the authority section, a default TTL applies.
//! - The authority section of an NXDOMAIN response should contain the zone SOA
//!   record so the client (or a caching forwarder) can determine the negative TTL.
//! - The actual negative TTL is min(SOA TTL, SOA MINIMUM field).
//!
//! ## Current server behaviour
//!
//! This server does not currently synthesise SOA records in the authority section
//! of locally-generated NXDOMAIN/NODATA responses.  It does, however:
//!
//! - Cache upstream responses that include an SOA (authority section preserved in
//!   the Nxdomain wire entry).
//! - Derive the negative cache TTL from the SOA MINIMUM field when an upstream
//!   NXDOMAIN carries a SOA in the authority section.
//!
//! These tests verify the negative-caching TTL behaviour using a pre-built upstream
//! wire fixture that carries an SOA.

use super::super::helpers;

use std::sync::Arc;

use ixtr::dns::dns_message::{
    DnsHeader, DnsMessage, DnsQuestion, DnsResourceRecord, Domain, RecordClass, RecordType,
    ResponseCode, wire::RawDnsWire,
};
use ixtr::dns::dnssec::ValidationState;
use ixtr::dns::resolver::NoopResolver;
use ixtr::server::store::{CacheUpdate, DnsStore, DnsStoreConfig, DnsStoreMemory};
use ixtr::utils::time::{Clock, FakeClock};

/// Builds a SOA RDATA blob: MNAME RNAME SERIAL REFRESH RETRY EXPIRE MINIMUM (all u32).
fn make_soa_rdata(minimum: u32) -> Vec<u8> {
    let mut rdata = Vec::new();
    Domain::new("ns1.zone.test").write_qname_to(&mut rdata);
    Domain::new("hostmaster.zone.test").write_qname_to(&mut rdata);
    rdata.extend_from_slice(&1u32.to_be_bytes()); // serial
    rdata.extend_from_slice(&3600u32.to_be_bytes()); // refresh
    rdata.extend_from_slice(&900u32.to_be_bytes()); // retry
    rdata.extend_from_slice(&86400u32.to_be_bytes()); // expire
    rdata.extend_from_slice(&minimum.to_be_bytes()); // minimum (negative TTL)
    rdata
}

/// Builds a wire-format NXDOMAIN response containing an SOA in the authority section.
fn build_nxdomain_with_soa(id: u16, qname: &str, soa_ttl: u32, soa_minimum: u32) -> Vec<u8> {
    let name = Domain::new(qname);
    let question = DnsQuestion {
        size: name.wire_len() + 4,
        name,
        record_type: RecordType::A,
        record_class: RecordClass::IN,
    };
    let zone = Domain::new("zone.test");
    let soa = DnsResourceRecord::new(
        zone,
        RecordType::SOA,
        RecordClass::IN,
        soa_ttl,
        make_soa_rdata(soa_minimum),
    );
    let mut header = DnsHeader::new();
    header.id = id;
    header.query_response = true;
    header.response_code = ResponseCode::NameError;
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

/// Spec: RFC 2308 §3 -- authority SOA preserved when caching an upstream NXDOMAIN.
/// Verifies:
/// - A cached NXDOMAIN wire that carries an SOA in authority returns that SOA
///   to subsequent clients.
#[tokio::test]
async fn rfc2308_cached_nxdomain_wire_preserves_authority_soa() {
    let store = Arc::new(DnsStoreMemory::new());
    // Simulate receiving an upstream NXDOMAIN with SOA authority and caching it.
    let nxdomain_wire = build_nxdomain_with_soa(42, "missing.zone.test", 300, 60);
    let raw = Arc::new(RawDnsWire::from_bytes(nxdomain_wire));
    store.update(CacheUpdate::Nxdomain {
        qname: "missing.zone.test".to_string(),
        wire: Some(raw),
        ttl_secs: Some(60),
        state: ValidationState::Indeterminate,
    });
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(43, "missing.zone.test", RecordType::A).to_bytes();
    let raw_resp = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw_resp).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NameError);
    assert!(
        msg.authority
            .iter()
            .any(|r| r.record_type == RecordType::SOA),
        "cached NXDOMAIN wire must preserve the SOA in the authority section (RFC 2308)"
    );
}

/// Spec: RFC 2308 §5 -- negative TTL derived from min(SOA TTL, SOA MINIMUM).
/// Verifies:
/// - A negative cache entry is served before its derived TTL (30 s) expires.
/// - The entry is no longer served as NXDOMAIN once the TTL expires and cleanup runs.
///
/// Known Limitation:
/// - After expiry, NoopResolver returns an error, so the server responds with
///   SERVFAIL rather than re-synthesising NXDOMAIN; the test only checks that the
///   stale NXDOMAIN is not served, not the exact post-expiry code.
#[tokio::test]
async fn rfc2308_negative_cache_ttl_from_soa_minimum() {
    let clock = FakeClock::new(0);
    let store = Arc::new(DnsStoreMemory::with_config(DnsStoreConfig {
        clock: clock.clone(),
        max_entries: 1000,
    }));

    // SOA TTL=300, MINIMUM=30; effective negative TTL = min(300, 30) = 30.
    let nxdomain_wire = Arc::new(RawDnsWire::from_bytes(build_nxdomain_with_soa(
        1,
        "neg-ttl.zone.test",
        300,
        30,
    )));
    // Derive TTL from the wire the same way the upstream cache writer does.
    let neg_ttl = nxdomain_wire.extract_negative_ttl(60);
    store.update(CacheUpdate::Nxdomain {
        qname: "neg-ttl.zone.test".to_string(),
        wire: Some(nxdomain_wire),
        ttl_secs: Some(neg_ttl),
        state: ValidationState::Indeterminate,
    });

    let (udp_addr, _tcp_addr) =
        helpers::spawn_with_store_and_resolver(Arc::clone(&store), Arc::new(NoopResolver)).await;

    // Before expiry: NXDOMAIN must be served from cache.
    let query = DnsMessage::query(2, "neg-ttl.zone.test", RecordType::A).to_bytes();
    let raw1 = helpers::udp_query(udp_addr, &query).await;
    let msg1 = DnsMessage::from_bytes(&raw1).unwrap();
    assert_eq!(
        msg1.header.response_code,
        ResponseCode::NameError,
        "negative entry must be served before TTL expires"
    );

    // Advance clock past the SOA MINIMUM (30 s), evict, and query again.
    clock.set(clock.now_unix_millis() + 31_000);
    store.cleanup();

    let raw2 = helpers::udp_query(udp_addr, &query).await;
    let msg2 = DnsMessage::from_bytes(&raw2).unwrap();
    // After expiry: the negative cache entry is evicted; NoopResolver returns an error,
    // so the server responds with SERVFAIL rather than re-synthesising NXDOMAIN.
    // The key invariant is that the expired cached NXDOMAIN is not served (not NameError).
    assert_ne!(
        msg2.header.response_code,
        ResponseCode::NameError,
        "expired negative cache entry must not be served (RFC 2308)"
    );
}

/// Spec: RFC 2308 §3 -- authority SOA on a locally-synthesised NXDOMAIN.
/// Verifies:
/// - A locally-synthesised NXDOMAIN (name unknown to the store) carries no
///   SOA record in the authority section.
///
/// Known Limitation:
/// - This reflects current server behaviour for non-authoritative non-recursive
///   mode, not full RFC 2308 §3 compliance, which expects an authoritative
///   server to attach the zone SOA.
#[tokio::test]
async fn rfc2308_local_nxdomain_has_no_soa_in_authority() {
    let srv = helpers::spawn_non_recursive().await;

    let query = DnsMessage::query(3, "never-seen.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NameError);
    // Local NXDOMAIN is synthesised without authority SOA.
    assert!(
        msg.authority
            .iter()
            .all(|r| r.record_type != RecordType::SOA),
        "locally-synthesised NXDOMAIN must not include a fabricated SOA"
    );
}
