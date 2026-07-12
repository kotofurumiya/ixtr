//! AD bit behaviour tests.
//!
//! Covers this server's own validation as the sole source of AD=1, cache
//! propagation of that result, and the prohibition on fabricating AD=1, as
//! specified by:
//!
//! - **RFC 4033** §3.2.3: AD bit semantics
//! - **RFC 4035** §4.9: AD may only be set by a server that performed its own
//!   verification
//! - **RFC 5625**: DNS proxy implementation guidelines

use super::super::helpers;

use std::sync::Arc;

use ixtr::dns::dns_message::{DnsMessage, RecordType, ResponseCode};
use ixtr::dns::dnssec::{FakeDnssecValidator, NoopDnssecValidator, ValidationState};
use ixtr::dns::resolver::{FakeResolver, NoopResolver};
use ixtr::server::store::DnsStoreMemory;

/// An upstream AD=1 alone must not produce AD=1 in ixtr's response.
///
/// RFC 4035 §4.9 reserves AD=1 for a server that performed its own signature
/// verification, so an upstream's bare assertion must not be enough. The first
/// query only forwards the raw upstream bytes (this
/// server's validation runs asynchronously as part of the cache write, per
/// [`crate::server::query_processor::QueryProcessor::validate_and_cache`]), so
/// the assertion is made against the second, cache-hit response, which is the
/// first one shaped by this server's own (Indeterminate, since
/// [`NoopDnssecValidator`] never validates) result.
#[tokio::test]
async fn dnssec_ad_bit_not_propagated_from_upstream_without_own_validation() {
    let store = Arc::new(DnsStoreMemory::new());
    let mut fake_resp =
        DnsMessage::a_response(100, "ad-upstream.test", [1, 1, 1, 1], 300).to_bytes();
    fake_resp[3] |= 0x20; // upstream sets AD bit (byte 3, bit 5)
    let srv = helpers::spawn_with_resolver_and_validator(
        Arc::clone(&store),
        FakeResolver::instant(fake_resp),
        Arc::new(NoopDnssecValidator),
    )
    .await;

    let query = DnsMessage::query(100, "ad-upstream.test", RecordType::A).to_bytes();
    helpers::udp_query(srv.udp_addr, &query).await; // seed the cache

    let raw = helpers::udp_query(srv.udp_addr, &query).await; // cache hit
    assert_eq!(
        raw[3] & 0x20,
        0,
        "AD must not be fabricated from an upstream assertion alone (RFC 4035 §4.9)"
    );
}

/// AD=1 is set only when this server's own validator reports Secure.
///
/// Complements the test above: the injected validator performed (simulated)
/// verification and found the chain Secure, so the cache-hit response's AD=1
/// is this server's own assertion, independent of anything the upstream sent.
#[tokio::test]
async fn dnssec_ad_bit_set_from_own_secure_validation() {
    let store = Arc::new(DnsStoreMemory::new());
    let fake_resp =
        DnsMessage::a_response(101, "ad-upstream-tcp.test", [1, 1, 1, 1], 300).to_bytes();
    let srv = helpers::spawn_with_resolver_and_validator(
        Arc::clone(&store),
        FakeResolver::instant(fake_resp),
        Arc::new(FakeDnssecValidator::always(ValidationState::Secure)),
    )
    .await;

    let query = DnsMessage::query(101, "ad-upstream-tcp.test", RecordType::A).to_bytes();
    helpers::tcp_query(srv.tcp_addr, &query).await; // seed the cache

    let raw = helpers::tcp_query(srv.tcp_addr, &query).await; // cache hit
    assert_eq!(
        raw[3] & 0x20,
        0x20,
        "AD must be set when this server's own validation reports Secure"
    );
}

/// When upstream clears AD=0, the forwarded response must also have AD=0.
///
/// AD must not be fabricated: if the upstream did not assert validation,
/// the proxy has no basis to claim authenticity.
#[tokio::test]
async fn dnssec_ad_bit_not_set_when_upstream_has_no_ad() {
    let store = Arc::new(DnsStoreMemory::new());
    // build_fake_a_response does not set AD; simulates a non-validating upstream.
    let fake_resp = DnsMessage::a_response(102, "no-ad.test", [2, 2, 2, 2], 300).to_bytes();
    let srv =
        helpers::spawn_with_resolver(Arc::clone(&store), FakeResolver::instant(fake_resp)).await;

    let query = DnsMessage::query(102, "no-ad.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;

    assert_eq!(
        raw[3] & 0x20,
        0,
        "AD must not be fabricated when upstream did not assert validation"
    );
}

/// A locally generated NXDOMAIN must not carry AD=1.
///
/// The server produces this response without any upstream contact; it has
/// performed no DNSSEC validation (RFC 4033 §3.2.3).
#[tokio::test]
async fn dnssec_ad_bit_not_set_in_locally_generated_nxdomain() {
    let srv = helpers::spawn_non_recursive().await;

    let query = DnsMessage::query(103, "nxdomain-ad.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NameError,
        "precondition: must be NXDOMAIN"
    );
    assert!(
        !msg.header.authentic_data,
        "AD must not be set in a locally generated NXDOMAIN (RFC 4033 §3.2.3)"
    );
}

/// A locally generated SERVFAIL must not carry AD=1.
///
/// SERVFAIL is returned when all upstream resolvers fail; no validation has occurred.
#[tokio::test]
async fn dnssec_ad_bit_not_set_in_locally_generated_servfail() {
    let store = Arc::new(DnsStoreMemory::new());
    let srv = helpers::spawn_with_resolver(Arc::clone(&store), Arc::new(NoopResolver)).await;

    let query = DnsMessage::query(104, "servfail-ad.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::ServerFailure,
        "precondition: must be SERVFAIL"
    );
    assert!(
        !msg.header.authentic_data,
        "AD must not be set in a locally generated SERVFAIL"
    );
}

/// A cache-hit response seeded without upstream AD must not carry AD=1.
///
/// Entries inserted directly into the store have `ValidationState::Indeterminate`.
/// The serve-from-cache path must not promote them to AD=1.
#[tokio::test]
async fn dnssec_ad_bit_not_set_on_cache_hit_indeterminate() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "cache-ad.test",
        RecordType::A,
        vec![2, 2, 2, 2],
        300,
        ValidationState::Indeterminate,
    );

    let query = DnsMessage::query(105, "cache-ad.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert!(
        !msg.header.authentic_data,
        "AD must not be set for a cache hit with Indeterminate state"
    );
}

/// A cache hit seeded from a response this server validated as Secure must
/// itself carry AD=1.
///
/// The first fetch records `ValidationState::Secure` because the injected
/// validator asserts it (not because of the upstream's own AD bit). On
/// subsequent cache hits, `serve_cached_rawwire` re-applies AD=1 from that
/// stored state, so all clients consistently see this server's own result.
#[tokio::test]
async fn dnssec_ad_bit_set_on_cache_hit_seeded_from_own_secure_validation() {
    let store = Arc::new(DnsStoreMemory::new());
    let fake_resp = DnsMessage::a_response(106, "ad-cache-seed.test", [3, 3, 3, 3], 300).to_bytes();
    let srv = helpers::spawn_with_resolver_and_validator(
        Arc::clone(&store),
        FakeResolver::instant(fake_resp),
        Arc::new(FakeDnssecValidator::always(ValidationState::Secure)),
    )
    .await;

    // Seed the cache via the first fetch.
    let q1 = DnsMessage::query(106, "ad-cache-seed.test", RecordType::A).to_bytes();
    let _ = helpers::udp_query(srv.udp_addr, &q1).await;

    // Second query is a cache hit; must carry AD=1 from the stored Secure state.
    let q2 = DnsMessage::query(107, "ad-cache-seed.test", RecordType::A).to_bytes();
    let raw2 = helpers::udp_query(srv.udp_addr, &q2).await;

    assert_eq!(
        raw2[3] & 0x20,
        0x20,
        "cache hit seeded from this server's own Secure validation must carry AD=1"
    );
}

/// A cache hit seeded from an upstream with AD=0 must not carry AD=1.
///
/// An upstream that did not set AD produces `ValidationState::Indeterminate` in the
/// cache. Subsequent cache hits must not promote that entry to AD=1.
#[tokio::test]
async fn dnssec_ad_bit_not_set_on_cache_hit_when_upstream_had_no_ad() {
    let store = Arc::new(DnsStoreMemory::new());
    // No AD bit in upstream response.
    let fake_resp = DnsMessage::a_response(108, "no-ad-cache.test", [4, 4, 4, 4], 300).to_bytes();
    let srv =
        helpers::spawn_with_resolver(Arc::clone(&store), FakeResolver::instant(fake_resp)).await;

    let q = DnsMessage::query(108, "no-ad-cache.test", RecordType::A).to_bytes();
    let _ = helpers::udp_query(srv.udp_addr, &q).await; // seed cache

    let raw2 = helpers::udp_query(srv.udp_addr, &q).await; // cache hit
    assert_eq!(
        raw2[3] & 0x20,
        0,
        "cache hit seeded from AD=0 upstream must not carry AD=1"
    );
}

/// AD=1 from this server's own Secure validation is set even when the query
/// carries CD=1.
///
/// CD=1 only instructs the resolver to skip suppressing "Bogus" data on the
/// wire (RFC 4035 §3.2.2); it has no bearing on whether AD is set, which
/// depends solely on this server's own validation result. The first query
/// only seeds the cache (see the comment on
/// `dnssec_ad_bit_not_propagated_from_upstream_without_own_validation` above
/// for why); the assertion targets the cache-hit response.
#[tokio::test]
async fn dnssec_ad_bit_set_from_own_validation_when_query_cd_set() {
    let store = Arc::new(DnsStoreMemory::new());
    let fake_resp = DnsMessage::a_response(109, "ad-cd.test", [5, 5, 5, 5], 300).to_bytes();
    let srv = helpers::spawn_with_resolver_and_validator(
        Arc::clone(&store),
        FakeResolver::instant(fake_resp),
        Arc::new(FakeDnssecValidator::always(ValidationState::Secure)),
    )
    .await;

    let query = helpers::build_custom_query(109, "ad-cd.test", RecordType::A, |h| {
        h.checking_disabled = true;
    });
    helpers::udp_query(srv.udp_addr, &query).await; // seed the cache

    let raw = helpers::udp_query(srv.udp_addr, &query).await; // cache hit
    assert_eq!(
        raw[3] & 0x20,
        0x20,
        "AD bit must reflect this server's own validation regardless of the query's CD flag"
    );
}
