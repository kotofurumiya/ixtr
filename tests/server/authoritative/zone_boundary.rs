//! Zone-boundary tests for the non-recursive server.
//!
//! When a server is authoritative for a zone (registered in its [`ZoneRegistry`]),
//! it owns the entire name tree below the zone apex (RFC 1035 §4.3.2). An unknown
//! name inside that tree must be answered NXDOMAIN locally, carrying the zone's
//! SOA in the Authority section (RFC 2308 §3), never forwarded upstream, since
//! this server has no resolver in these tests.

use super::super::helpers;

use std::sync::Arc;

use ixtr::dns::dns_message::{DnsMessage, RecordType, ResponseCode};
use ixtr::server::store::DnsStoreMemory;
use ixtr::server::zone_registry::ZoneRegistry;
use ixtr::utils::logger::NoopLogger;

/// An unknown subdomain of a zone this server is authoritative for returns
/// NXDOMAIN with the zone's SOA attached to the Authority section, rather than
/// the bare NXDOMAIN a non-authoritative miss would produce.
#[tokio::test]
async fn unknown_subdomain_of_owned_zone_returns_nxdomain_with_soa() {
    let store = Arc::new(DnsStoreMemory::new());
    let zone_registry = Arc::new(ZoneRegistry::new(Arc::new(NoopLogger)));
    zone_registry.ensure_zone(&*store, "owned.test");

    let srv = helpers::spawn_with_zone_registry(store, zone_registry).await;

    let query = DnsMessage::query(1, "nonexistent.owned.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NameError);
    assert_eq!(msg.answers.len(), 0);
    assert!(
        msg.authority
            .iter()
            .any(|rr| rr.record_type == RecordType::SOA && rr.name.to_string() == "owned.test"),
        "NXDOMAIN for a name under an owned zone must carry the zone's apex SOA in Authority"
    );
}

/// A name outside any zone this server is authoritative for still returns bare
/// NXDOMAIN with no Authority SOA, since there is no zone to attribute one to.
#[tokio::test]
async fn unknown_name_outside_any_owned_zone_returns_nxdomain_without_soa() {
    let store = Arc::new(DnsStoreMemory::new());
    let zone_registry = Arc::new(ZoneRegistry::new(Arc::new(NoopLogger)));
    zone_registry.ensure_zone(&*store, "owned.test");

    let srv = helpers::spawn_with_zone_registry(store, zone_registry).await;

    let query = DnsMessage::query(2, "ghost.elsewhere.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NameError);
    assert!(
        msg.authority.is_empty(),
        "a name outside any owned zone must not carry an SOA authority record"
    );
}

/// A NODATA response (known name, absent type) for a name in an owned zone also
/// carries the zone's SOA in the Authority section (RFC 2308 §2.2).
#[tokio::test]
async fn known_name_wrong_type_in_owned_zone_returns_nodata_with_soa() {
    let store = Arc::new(DnsStoreMemory::new());
    let zone_registry = Arc::new(ZoneRegistry::new(Arc::new(NoopLogger)));
    zone_registry.ensure_zone(&*store, "owned.test");
    store.insert_record(
        "host.owned.test",
        RecordType::A,
        vec![192, 0, 2, 5],
        300,
        ixtr::dns::dnssec::ValidationState::Indeterminate,
    );

    let srv = helpers::spawn_with_zone_registry(store, zone_registry).await;

    let query = DnsMessage::query(3, "host.owned.test", RecordType::AAAA).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert_eq!(msg.answers.len(), 0);
    assert!(
        msg.authority
            .iter()
            .any(|rr| rr.record_type == RecordType::SOA),
        "NODATA for a known name in an owned zone must carry the zone's SOA in Authority"
    );
}
