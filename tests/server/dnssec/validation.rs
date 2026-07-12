//! ValidationState policy and validator integration tests.
//!
//! Covers the AD bit, SERVFAIL, and CD bypass behaviour driven by the cached
//! `ValidationState` as specified by:
//!
//! - **RFC 4035** §3.2.2: CD flag bypasses SERVFAIL for Bogus data
//! - **RFC 4035** §5: Bogus data must not be returned
//! - **RFC 6840** §5.7: AD=1 only when chain of trust is fully validated

use super::super::helpers;

use std::sync::Arc;

use ixtr::dns::dns_message::{DnsMessage, RecordType, ResponseCode};
use ixtr::dns::dnssec::{FakeDnssecValidator, ValidationState};
use ixtr::dns::resolver::FakeResolver;
use ixtr::server::store::DnsStoreMemory;

// ValidationState policy (RFC 4035 §3.2.2, RFC 6840 §5.7)

/// A cached entry with `ValidationState::Bogus` must produce SERVFAIL.
///
/// A broken chain of trust detected during validation means the data cannot be
/// trusted; returning it would undermine DNSSEC security (RFC 4035 §5).
#[tokio::test]
async fn dnssec_bogus_returns_servfail() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "bogus.test",
        RecordType::A,
        vec![10, 0, 0, 1],
        300,
        ValidationState::Bogus,
    );

    let query = DnsMessage::query(600, "bogus.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::ServerFailure,
        "Bogus entry must produce SERVFAIL"
    );
}

/// CD=1 bypasses SERVFAIL for Bogus entries.
///
/// RFC 4035 §3.2.2: clients that set CD are requesting unvalidated data and accept
/// the risk. The server MUST return the data rather than SERVFAIL in that case.
#[tokio::test]
async fn dnssec_bogus_with_cd_passes_through() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "bogus-cd.test",
        RecordType::A,
        vec![10, 0, 0, 2],
        300,
        ValidationState::Bogus,
    );

    let query = helpers::build_custom_query(601, "bogus-cd.test", RecordType::A, |h| {
        h.checking_disabled = true;
    });
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_ne!(
        msg.header.response_code,
        ResponseCode::ServerFailure,
        "CD=1 must bypass SERVFAIL for a Bogus entry (RFC 4035 §3.2.2)"
    );
    assert!(msg.header.checking_disabled, "CD must be mirrored");
}

/// A cached entry with `ValidationState::Secure` must carry AD=1.
///
/// RFC 6840 §5.7: AD=1 signals that the resolver has validated the chain of trust
/// from a trust anchor to the answer. A resolver must be present for the server to
/// assert the chain of trust (RFC 4035 §3.1.6).
#[tokio::test]
async fn dnssec_secure_sets_ad_bit() {
    let srv = helpers::spawn_with_noop_resolver().await;
    srv.store.insert_record(
        "secure.test",
        RecordType::A,
        vec![10, 0, 0, 3],
        300,
        ValidationState::Secure,
    );

    let query = DnsMessage::query(602, "secure.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        msg.header.authentic_data,
        "Secure entry must carry AD=1 (RFC 6840 §5.7)"
    );
}

/// A cached entry with `ValidationState::Insecure` must return NoError with AD=0.
///
/// Insecure means the name is in an unsigned delegation; validation succeeded in
/// proving the zone is intentionally unsigned. The answer is correct but not
/// DNSSEC-signed, so AD=1 would be misleading (RFC 4033 §2).
#[tokio::test]
async fn dnssec_insecure_returns_noerror_without_ad() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "insecure.test",
        RecordType::A,
        vec![10, 0, 0, 4],
        300,
        ValidationState::Insecure,
    );

    let query = DnsMessage::query(603, "insecure.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NoError,
        "Insecure entry must return NoError (not SERVFAIL)"
    );
    assert!(
        !msg.header.authentic_data,
        "Insecure entry must not carry AD=1"
    );
}

/// A cached entry with `ValidationState::Indeterminate` must return AD=0.
///
/// Indeterminate means validation was not attempted or inconclusive; the server
/// cannot assert authenticity (RFC 4033 §2).
#[tokio::test]
async fn dnssec_indeterminate_no_ad_bit() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "indeterminate.test",
        RecordType::A,
        vec![10, 0, 0, 5],
        300,
        ValidationState::Indeterminate,
    );

    let query = DnsMessage::query(604, "indeterminate.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert!(
        !msg.header.authentic_data,
        "Indeterminate entry must not carry AD=1"
    );
}

// Validator integration

/// After an upstream fetch validated as `Secure`, the next cache hit must carry AD=1.
///
/// Full round-trip: FakeDnssecValidator returns Secure → store records Secure →
/// `serve_cached_rawwire` re-applies AD=1 on the cache hit.
#[tokio::test]
async fn dnssec_validator_secure_stored_after_upstream_fetch() {
    let store = Arc::new(DnsStoreMemory::new());
    let response = DnsMessage::a_response(1, "fetch-secure.test", [1, 2, 3, 4], 300).to_bytes();
    let resolver = FakeResolver::instant(response);
    // FIXME: FakeDnssecValidator::always(Secure) bypasses the real validation chain
    // (trust anchors → DNSKEY → RRSIG → leaf). The AD=1 signaling path is covered here,
    // but signature verification, NSEC3 processing, and chain-of-trust logic are not tested.
    // Requires a real or semi-real DNSSEC validator implementation.
    let validator = Arc::new(FakeDnssecValidator::always(ValidationState::Secure));
    let srv = helpers::spawn_with_resolver_and_validator(store, resolver, validator).await;

    let q = DnsMessage::query(700, "fetch-secure.test", RecordType::A).to_bytes();
    helpers::udp_query(srv.udp_addr, &q).await; // upstream fetch

    let raw = helpers::udp_query(srv.udp_addr, &q).await; // cache hit
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        msg.header.authentic_data,
        "cache hit after Secure upstream fetch must carry AD=1"
    );
}

/// After an upstream fetch validated as `Bogus`, the next cache hit must produce SERVFAIL.
///
/// Full round-trip: FakeDnssecValidator returns Bogus → store records Bogus →
/// `serve_cached_rawwire` produces SERVFAIL on the cache hit.
#[tokio::test]
async fn dnssec_validator_bogus_causes_servfail_after_upstream_fetch() {
    let store = Arc::new(DnsStoreMemory::new());
    let response = DnsMessage::a_response(1, "fetch-bogus.test", [5, 6, 7, 8], 300).to_bytes();
    let resolver = FakeResolver::instant(response);
    let validator = Arc::new(FakeDnssecValidator::always(ValidationState::Bogus));
    let srv = helpers::spawn_with_resolver_and_validator(store, resolver, validator).await;

    let q = DnsMessage::query(701, "fetch-bogus.test", RecordType::A).to_bytes();
    helpers::udp_query(srv.udp_addr, &q).await; // upstream fetch

    let raw = helpers::udp_query(srv.udp_addr, &q).await; // cache hit
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::ServerFailure,
        "cache hit after Bogus upstream fetch must produce SERVFAIL"
    );
}

/// With `NoopDnssecValidator` and no upstream AD, cache entries use `Indeterminate`.
///
/// When the upstream response does not set AD and no local validator is active,
/// the entry must be stored as Indeterminate and cache hits must return AD=0.
#[tokio::test]
async fn dnssec_noop_validator_stores_indeterminate() {
    let store = Arc::new(DnsStoreMemory::new());
    let response = DnsMessage::a_response(1, "fetch-noop.test", [9, 10, 11, 12], 300).to_bytes();
    let resolver = FakeResolver::instant(response);
    let srv = helpers::spawn_with_resolver(Arc::clone(&store), resolver).await;

    let q = DnsMessage::query(702, "fetch-noop.test", RecordType::A).to_bytes();
    helpers::udp_query(srv.udp_addr, &q).await; // upstream fetch

    let raw = helpers::udp_query(srv.udp_addr, &q).await; // cache hit
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        !msg.header.authentic_data,
        "NoopDnssecValidator with AD=0 upstream must produce AD=0 on cache hit"
    );
}
