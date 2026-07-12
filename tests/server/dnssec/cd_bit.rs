//! CD bit behaviour tests.
//!
//! Covers Checking Disabled flag mirroring in locally generated and cached
//! responses as specified by:
//!
//! - **RFC 4035** §3.2: The CD bit is copied to the response

use super::super::helpers;

use ixtr::dns::dns_message::{DnsMessage, RecordType};
use ixtr::dns::dnssec::ValidationState;

/// The CD bit from a query must be mirrored in a locally generated response.
///
/// RFC 4035 §3.2: "The CD bit … is copied to the response."
#[tokio::test]
async fn dnssec_cd_bit_mirrored_in_locally_generated_response() {
    let srv = helpers::spawn_non_recursive().await;

    let query = helpers::build_custom_query(200, "cd-local.test", RecordType::A, |h| {
        h.checking_disabled = true;
    });
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert!(
        msg.header.checking_disabled,
        "CD=1 from query must appear in a locally generated response (RFC 4035 §3.2)"
    );
}

/// When the query has CD=0, the response must also have CD=0 (RFC 4035 §3.2).
#[tokio::test]
async fn dnssec_cd_bit_zero_when_query_cd_zero() {
    let srv = helpers::spawn_non_recursive().await;

    let query = DnsMessage::query(201, "cd-zero.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert!(
        !msg.header.checking_disabled,
        "CD=0 in query must result in CD=0 in response (RFC 4035 §3.2)"
    );
}

/// CD=1 must be mirrored in cache-hit responses as well as locally generated ones.
///
/// `serve_cached_rawwire` patches TXID, RA, RD, and CD on each cache hit so that
/// every client sees the flags it requested, regardless of which query originally
/// populated the cache (RFC 4035 §3.2).
#[tokio::test]
async fn dnssec_cd_bit_mirrored_on_cache_hit() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "cd-cache.test",
        RecordType::A,
        vec![6, 6, 6, 6],
        300,
        ValidationState::Indeterminate,
    );

    let query = helpers::build_custom_query(202, "cd-cache.test", RecordType::A, |h| {
        h.checking_disabled = true;
    });
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert!(
        msg.header.checking_disabled,
        "CD=1 from query must be mirrored in a cache-hit response (RFC 4035 §3.2)"
    );
}
