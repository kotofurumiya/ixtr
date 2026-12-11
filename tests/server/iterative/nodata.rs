//! NODATA tests for the iterative resolver.
//!
//! When the authoritative server holds records of one type for a name but none of the
//! queried type, it returns RCODE=NoError with an empty answer section (RFC 2308 §2.2).
//! The iterative resolver must propagate this to the client and cache it as a
//! type-level negative entry (RFC 2308 §5).

use std::sync::Arc;

use ixtr::dns::dns_message::{DnsMessage, RecordType, ResponseCode};
use ixtr::dns::resolver::IterativeResolver;
use ixtr::server::store::{DnsStore, DnsStoreMemory, LookupResult};
use ixtr::server::zone_registry::ZoneRegistry;
use ixtr::utils::logger::NoopLogger;

use super::super::helpers;
use ixtr::dns::dnssec::ValidationState;

/// When the auth server holds an A record for a name but the client queries for AAAA,
/// the iterative resolver returns RCODE=NoError with an empty answer section (RFC 2308 §2.2).
#[tokio::test]
async fn nodata_propagated() {
    let auth_store = Arc::new(DnsStoreMemory::new());
    // Insert an A record so the name is known; querying for AAAA must yield NODATA.
    auth_store.insert_record(
        "known.nodata.test",
        RecordType::A,
        vec![10, 0, 0, 1],
        300,
        ValidationState::Indeterminate,
    );

    let auth = helpers::spawn_non_recursive_with_store(Arc::clone(&auth_store)).await;
    let resolver = Arc::new(IterativeResolver::default().with_root_hints(vec![auth.udp_addr]));
    let srv = helpers::spawn_with_resolver(Arc::new(DnsStoreMemory::new()), resolver).await;

    let query = DnsMessage::query(0x0001, "known.nodata.test", RecordType::AAAA).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        msg.answers.is_empty(),
        "NODATA response must have an empty answer section"
    );
}

/// A NODATA result is stored in the resolver's cache as a type-level negative entry
/// so that the second query for the same (name, AAAA) is served from cache without
/// hitting the authoritative server again.
#[tokio::test]
async fn nodata_cached() {
    let auth_store = Arc::new(DnsStoreMemory::new());
    auth_store.insert_record(
        "cached.nodata.test",
        RecordType::A,
        vec![10, 0, 0, 2],
        300,
        ValidationState::Indeterminate,
    );

    // The zone gives the authoritative NODATA answer a SOA, without which
    // the resolver would not cache it (RFC 2308 §5).
    let zone_registry = Arc::new(ZoneRegistry::new(Arc::new(NoopLogger)));
    zone_registry.ensure_zone(&*auth_store, "nodata.test");
    let auth = helpers::spawn_with_zone_registry(Arc::clone(&auth_store), zone_registry).await;
    let resolver_store = Arc::new(DnsStoreMemory::new());
    let resolver = Arc::new(IterativeResolver::default().with_root_hints(vec![auth.udp_addr]));
    let srv = helpers::spawn_with_resolver(Arc::clone(&resolver_store), resolver).await;

    let query = DnsMessage::query(0x0001, "cached.nodata.test", RecordType::AAAA).to_bytes();
    helpers::udp_query(srv.udp_addr, &query).await;

    assert!(
        matches!(
            srv.store.lookup("cached.nodata.test", RecordType::AAAA),
            LookupResult::Nodata { wire: Some(_), .. }
        ),
        "NODATA must be cached as a type-level negative entry after the first query"
    );
}
