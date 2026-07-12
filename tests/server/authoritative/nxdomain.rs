//! NXDOMAIN and NODATA response tests for the non-recursive server.
//!
//! Covers three cases:
//! - Domain absent entirely → NameError (NXDOMAIN)
//! - Domain present but queried type absent → NODATA (RFC 2308 §2.2)
//! - Positive record registered after a cached NXDOMAIN → NXDOMAIN shadow cleared

use super::super::helpers;

use std::sync::Arc;

use ixtr::dns::dns_message::{DnsMessage, RecordType, ResponseCode};
use ixtr::dns::dnssec::ValidationState;
use ixtr::server::store::DnsStoreMemory;

/// Query for a non-existent domain returns NameError with no answers.
#[tokio::test]
async fn udp_nxdomain_for_nonexistent_domain() {
    let srv = helpers::spawn_non_recursive().await;

    let query = DnsMessage::query(2, "ghost.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NameError);
    assert_eq!(msg.answers.len(), 0);
}

/// Querying a type not seeded for a known name returns NODATA (RFC 2308 §2.2).
///
/// When a name has at least one record of any type, a query for an absent type
/// must return NOERROR with an empty answer section, not NXDOMAIN.  The cache
/// detects this via a name-level existence scan without requiring a resolver.
#[tokio::test]
async fn udp_type_miss_on_known_name_returns_nodata() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "a-only.test",
        RecordType::A,
        vec![5, 5, 5, 5],
        300,
        ValidationState::Indeterminate,
    );

    let query = DnsMessage::query(3, "a-only.test", RecordType::MX).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert_eq!(
        msg.answers.len(),
        0,
        "NODATA response must have zero answers"
    );
}

/// A positive record written to the store overrides any previously cached NXDOMAIN for the same name.
#[tokio::test]
async fn positive_record_overrides_cached_nxdomain() {
    use ixtr::server::store::{DnsStore, LookupResult};

    let store = Arc::new(DnsStoreMemory::new());

    // Force a NXDOMAIN into the cache by storing a negative entry directly.
    store.update(ixtr::server::store::CacheUpdate::Nxdomain {
        qname: "shadow.test".to_string(),
        wire: None,
        ttl_secs: Some(60),
        state: ixtr::dns::dnssec::ValidationState::Indeterminate,
    });

    // The NXDOMAIN must be visible before we write the positive record.
    assert!(
        matches!(
            store.lookup("shadow.test", RecordType::A),
            LookupResult::Nxdomain { .. }
        ),
        "precondition: NXDOMAIN must be cached before the A record is registered"
    );

    // Write a positive A record; this must clear the NXDOMAIN shadow.
    store.insert_record(
        "shadow.test",
        RecordType::A,
        vec![203, 0, 113, 1],
        60,
        ValidationState::Indeterminate,
    );

    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(13, "shadow.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NoError,
        "A record must be served after overriding the cached NXDOMAIN"
    );
    assert!(
        msg.answers.iter().any(|r| r.rdata == [203, 0, 113, 1]),
        "response must contain the registered IP, not a cached NXDOMAIN"
    );
}
