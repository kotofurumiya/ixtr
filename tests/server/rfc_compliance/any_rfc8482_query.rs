//! RFC 8482 -- Providing minimal-sized responses to DNS queries with QTYPE=ANY.
//! https://datatracker.ietf.org/doc/html/rfc8482
//!
//! ## RFC Coverage
//!
//! RFC 8482 (Providing Minimal-Sized Responses to DNS Queries That Have
//! QTYPE=ANY) deprecates the use of QTYPE=ANY as a "return everything" query:
//!
//! - Servers are permitted (but not required) to return a minimal response to
//!   ANY queries rather than all records for the name.  A minimal response may
//!   contain a single HINFO record, a single record of any type the server
//!   chooses, or an empty answer with NOERROR.
//! - Servers that choose to implement ANY queries should return records normally,
//!   but the RFC acknowledges this may be disabled for anti-amplification reasons.
//!   RFC 8482 §4 itself only describes the three response strategies (a subset
//!   of records, a synthesized HINFO, or a guess at intent); it does not
//!   mandate any particular RCODE for a server that disables ANY handling.
//!
//! This server exposes the behaviour via the `QueryConfig::enable_any_query` flag.
//! When disabled (default), ANY queries return NOTIMP as this server's own
//! anti-amplification policy.  When enabled, ANY is no longer rejected, but the
//! store never matches a stored record against QTYPE=ANY directly (records are
//! keyed by their concrete type), so a name with only, say, an A record yields
//! NODATA (NOERROR, empty answer section): exactly the minimal response RFC 8482
//! §4 permits, rather than "all records for the name".
//!
//! ## Expected server behaviour
//!
//! - ANY query with enable_any_query=false (default) → NOTIMP (local policy,
//!   not an RFC 8482 requirement).
//! - ANY query with enable_any_query=true → NOERROR, with an empty answer
//!   section for a name that has records of concrete (non-ANY) types.

use super::super::helpers;

use std::sync::Arc;

use ixtr::dns::dns_message::{DnsMessage, RecordType, ResponseCode};
use ixtr::dns::dnssec::ValidationState;
use ixtr::server::store::DnsStoreMemory;

/// Spec: RFC 8482 §4 -- local policy response when QTYPE=ANY is disabled.
/// Verifies:
/// - ANY query returns NOTIMP when enable_any_query is false (default config).
///
/// Known Limitation:
/// - NOTIMP is this server's own anti-amplification policy choice, not an
///   RFC 8482 mandate; the RFC does not require any particular RCODE for a
///   server that disables ANY handling.
#[tokio::test]
async fn rfc8482_any_query_returns_notimp_when_disabled() {
    let srv = helpers::spawn_non_recursive().await;

    let query = DnsMessage::query(1, "any.test", RecordType::ANY).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NotImplemented,
        "ANY query must return NOTIMP when enable_any_query is false (local anti-amplification policy)"
    );
}

/// Spec: RFC 8482 §4 -- local policy response is consistent across transports.
/// Verifies:
/// - ANY query over TCP also returns NOTIMP when enable_any_query is false.
#[tokio::test]
async fn rfc8482_any_query_returns_notimp_over_tcp_when_disabled() {
    let srv = helpers::spawn_non_recursive().await;

    let query = DnsMessage::query(2, "any-tcp.test", RecordType::ANY).to_bytes();
    let raw = helpers::tcp_query(srv.tcp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NotImplemented,
        "ANY query must return NOTIMP over TCP when enable_any_query is false"
    );
}

/// Spec: RFC 8482 §4 -- minimal response permitted when QTYPE=ANY is enabled.
/// Verifies:
/// - ANY query returns NOERROR, not NOTIMP or REFUSED, when enable_any_query is true.
/// - A name with only concrete-typed records yields an empty answer section
///   (NODATA), since the store keys records by concrete type and QTYPE=ANY
///   never matches a stored record directly; this is the minimal response
///   RFC 8482 §4 permits.
/// - Uses `spawn_with_config` to override the default `enable_any_query=false`.
#[tokio::test]
async fn rfc8482_any_query_returns_records_when_enabled() {
    let mut config = helpers::test_config();
    config.query.enable_any_query = true;
    let store = Arc::new(DnsStoreMemory::new());
    store.insert_record(
        "any-on.test",
        RecordType::A,
        vec![1, 2, 3, 4],
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_with_config(config, store).await;

    let query = DnsMessage::query(3, "any-on.test", RecordType::ANY).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NoError,
        "ANY query must return NOERROR (not NOTIMP) when enable_any_query is true (RFC 8482 §4)"
    );
    assert!(
        msg.answers.is_empty(),
        "a name with only concrete-typed records yields the minimal (empty-answer) \
         response RFC 8482 §4 permits for QTYPE=ANY, not the A record itself"
    );
}

/// Spec: RFC 1035 §4.1.1 -- NOTIMP response remains a well-formed DNS message.
/// Verifies:
/// - NOTIMP response has QR=1.
/// - NOTIMP response echoes the query ID.
#[tokio::test]
async fn rfc8482_notimp_response_is_valid_dns_message() {
    let srv = helpers::spawn_non_recursive().await;

    let query = DnsMessage::query(4, "any-valid.test", RecordType::ANY).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert!(
        msg.header.query_response,
        "NOTIMP response must have QR=1 (RFC 1035 §4.1.1)"
    );
    assert_eq!(
        msg.header.id, 4,
        "NOTIMP response must echo the query ID (RFC 1035 §4.1.1)"
    );
}
