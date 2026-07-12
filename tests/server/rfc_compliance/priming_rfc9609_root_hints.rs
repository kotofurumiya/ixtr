//! RFC 9609 -- Initializing a DNS Resolver with Priming Queries.
//! https://datatracker.ietf.org/doc/html/rfc9609
//!
//! ## RFC Coverage
//!
//! RFC 9609 §2-3 describes the priming query: an iterative resolver queries a
//! known root hint address for NS records of "." and resolves the returned
//! names to addresses, replacing the static hint file with a live view of the
//! root server set before or during normal operation.
//!
//! ## Not yet implemented
//!
//! `RootHintStore::prime` (`src/dns/resolver/root_hints.rs`) exists as the
//! designated entry point for this behaviour but is currently a no-op: it
//! returns `Ok(())` without sending any query. `RootHintStore::load` only
//! reads a static zone file or URL and never refreshes automatically. A
//! resolver run against stale or incomplete hints therefore never
//! self-corrects via priming.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use ixtr::dns::resolver::store_with_addrs;

/// Spec: RFC 9609 §2-3 -- priming replaces static hints with a live root NS/address set.
/// Verifies:
/// - After priming, the hint store reflects addresses resolved from a live NS query for
///   "." rather than the stale static hint.
///
/// Known Limitation:
/// - Ignored: `RootHintStore::prime` is not yet implemented (currently a no-op); the test
///   body is a `todo!()` placeholder.
#[test]
#[ignore = "RootHintStore::prime is not yet implemented (currently a no-op)"]
fn rfc9609_priming_replaces_hints_with_live_root_ns_addresses() {
    let stale_hint = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 53);
    let _store = store_with_addrs(vec![stale_hint]);
    // Prime against a fake root server that answers NS "." with a fresh set of
    // nameservers and A/AAAA glue, then assert `store.addrs()` reflects the
    // fresh set rather than `stale_hint`.
    todo!()
}

/// Spec: RFC 9609 §2-3 -- a failed priming attempt must not clear existing hints.
/// Verifies:
/// - If all hint addresses are unreachable, the existing hint set remains unchanged.
///
/// Known Limitation:
/// - Ignored: `RootHintStore::prime` is not yet implemented (currently a no-op); the test
///   body is a `todo!()` placeholder.
#[test]
#[ignore = "RootHintStore::prime is not yet implemented (currently a no-op)"]
fn rfc9609_priming_failure_preserves_existing_hints() {
    let hint = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 53);
    let _store = store_with_addrs(vec![hint]);
    // Prime against an unreachable address and assert `store.addrs()` still
    // returns `hint` afterward.
    todo!()
}
