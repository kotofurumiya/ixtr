//! RFC 4343 -- DNS case insensitivity compliance tests.
//! https://datatracker.ietf.org/doc/html/rfc4343
//!
//! RFC Coverage
//!
//! RFC 4343 (Domain Name System (DNS) Case Insensitivity Clarification) specifies:
//!
//! - DNS domain name comparisons must be case-insensitive for ASCII letters.
//!   "example.com", "EXAMPLE.COM", and "ExAmPLe.CoM" all refer to the same name.
//! - Case is preserved in labels when transmitted over the wire (case is not
//!   normalised), but comparisons at the server must be case-insensitive.
//! - This applies to both owner names in resource records and query names.
//!
//! - Only ASCII letters fold (§3): every other octet, including those that
//!   differ from a letter by 0x20 such as `[` and `{`, must match exactly.
//! - Case MUST be preserved on output (§4, restating RFC 1035 §2.3.3), so a
//!   response repeats the question as the client spelled it.
//!
//! Expected server behaviour
//!
//! - A query with an uppercase domain name must match a record stored under the
//!   lowercase form of the same name.
//! - A query with a mixed-case domain name must match records regardless of the
//!   case used when the record was stored.
//! - Names that differ in an octet other than an ASCII letter are different
//!   names, both in the store and in the forwarding cache.
//! - Every response, including a cache hit filled by a query spelled
//!   differently, repeats the client's question byte for byte, over UDP with and
//!   without EDNS and over TCP.

use super::super::helpers;

use std::sync::Arc;

use ixtr::dns::dns_message::{DnsMessage, RecordType, ResponseCode};
use ixtr::dns::dnssec::ValidationState;
use ixtr::dns::resolver::FakeResolver;
use ixtr::server::store::DnsStoreMemory;

/// Spec: RFC 4343 §2 -- case-insensitive matching for an uppercase query.
/// Verifies:
/// - A query with an all-uppercase domain name matches a record stored in lowercase.
/// - The matching A record is returned.
#[tokio::test]
async fn rfc4343_query_uppercase_domain_matches_lowercase_record() {
    let store = Arc::new(DnsStoreMemory::new());
    store.insert_record(
        "example.test",
        RecordType::A,
        vec![1, 2, 3, 4],
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(1, "EXAMPLE.TEST", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NoError,
        "uppercase query must match lowercase record (RFC 4343 §2)"
    );
    assert!(
        msg.answers.iter().any(|r| r.rdata == [1, 2, 3, 4]),
        "the matching A record must be returned for an uppercase query"
    );
}

/// Spec: RFC 4343 §2 -- case-insensitive matching for a mixed-case query.
/// Verifies:
/// - A query with a mixed-case domain name matches the record regardless of stored case.
/// - The matching A record is returned.
#[tokio::test]
async fn rfc4343_mixed_case_domain_query_returns_record() {
    let store = Arc::new(DnsStoreMemory::new());
    store.insert_record(
        "example.test",
        RecordType::A,
        vec![5, 6, 7, 8],
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(2, "ExAmPlE.TeSt", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NoError,
        "mixed-case query must match the record (RFC 4343 §2)"
    );
    assert!(
        msg.answers.iter().any(|r| r.rdata == [5, 6, 7, 8]),
        "the A record must be returned for a mixed-case query"
    );
}

/// Spec: RFC 4343 §2 -- case-insensitive matching applies to subdomain labels.
/// Verifies:
/// - An uppercase subdomain query matches a record stored in lowercase.
/// - The matching A record is returned.
#[tokio::test]
async fn rfc4343_subdomain_case_insensitive_match() {
    let store = Arc::new(DnsStoreMemory::new());
    store.insert_record(
        "www.example.test",
        RecordType::A,
        vec![10, 0, 0, 1],
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(3, "WWW.EXAMPLE.TEST", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NoError,
        "case-insensitive matching must apply to all labels including subdomains (RFC 4343 §2)"
    );
    assert!(
        msg.answers.iter().any(|r| r.rdata == [10, 0, 0, 1]),
        "the stored A record must be returned for an uppercase subdomain query"
    );
}

/// Spec: RFC 4343 §2 -- case folding does not mask genuine misses.
/// Verifies:
/// - A query with no matching record after case folding still returns NXDOMAIN.
#[tokio::test]
async fn rfc4343_nonexistent_domain_still_returns_nxdomain() {
    let store = Arc::new(DnsStoreMemory::new());
    store.insert_record(
        "example.test",
        RecordType::A,
        vec![1, 1, 1, 1],
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = DnsMessage::query(4, "OTHER.TEST", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NameError,
        "non-existent domain must still return NXDOMAIN after case folding"
    );
}

/// Returns the response code of an A query for `qname` sent over UDP.
async fn rcode_of(addr: std::net::SocketAddr, qname: &str) -> ResponseCode {
    let query = DnsMessage::query(5, qname, RecordType::A).to_bytes();
    let raw = helpers::udp_query(addr, &query).await;
    DnsMessage::from_bytes(&raw).unwrap().header.response_code
}

/// Spec: RFC 4343 §3: only the octets 0x41..0x5A and 0x61..0x7A fold.
/// Verifies:
/// - `[` (0x5B) and `{` (0x7B) differ by the case bit but are not letters, so a
///   name containing one does not match a name containing the other.
/// - A non-ASCII octet does not fold either: "É" and "é" are different names.
/// - Each stored name still matches its own exact spelling.
#[tokio::test]
async fn rfc4343_only_ascii_letters_fold() {
    let store = Arc::new(DnsStoreMemory::new());
    for name in ["x[.example.test", "é.example.test"] {
        store.insert_record(
            name,
            RecordType::A,
            vec![1, 2, 3, 4],
            300,
            ValidationState::Indeterminate,
        );
    }
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    assert_eq!(
        rcode_of(srv.udp_addr, "X[.EXAMPLE.test").await,
        ResponseCode::NoError
    );
    assert_eq!(
        rcode_of(srv.udp_addr, "x{.example.test").await,
        ResponseCode::NameError
    );
    assert_eq!(
        rcode_of(srv.udp_addr, "é.EXAMPLE.test").await,
        ResponseCode::NoError
    );
    assert_eq!(
        rcode_of(srv.udp_addr, "É.example.test").await,
        ResponseCode::NameError
    );
}

/// Spec: RFC 4343 §3: a cached answer is reused only for the same name.
/// Verifies:
/// - After "é.cache.test" is resolved and cached, a query for "É.cache.test"
///   is sent upstream again instead of being answered from that entry.
#[tokio::test]
async fn rfc4343_forwarding_cache_does_not_fold_non_ascii() {
    let fake_resp = DnsMessage::a_response(6, "é.cache.test", [6, 6, 6, 6], 300).to_bytes();
    let resolver = FakeResolver::instant(fake_resp);
    let store = Arc::new(DnsStoreMemory::new());
    let srv = helpers::spawn_with_resolver(Arc::clone(&store), Arc::clone(&resolver)).await;
    let last_forwarded = || {
        let request = resolver.last_request().expect("a query was forwarded");
        DnsMessage::from_bytes(&request).unwrap().questions[0]
            .name
            .to_string()
    };

    rcode_of(srv.udp_addr, "é.cache.test").await;
    rcode_of(srv.udp_addr, "é.CACHE.test").await;
    assert_eq!(
        last_forwarded(),
        "é.cache.test",
        "a variant differing only in ASCII letter case is a cache hit"
    );

    rcode_of(srv.udp_addr, "É.cache.test").await;
    assert_eq!(
        last_forwarded(),
        "É.cache.test",
        "a variant differing in a non-ASCII octet is a different name"
    );
}

/// Spec: RFC 4343 §4: case is preserved on output.
/// Verifies:
/// - An answer from the local store repeats the question exactly as the client
///   spelled it, over UDP with and without EDNS and over TCP.
#[tokio::test]
async fn rfc4343_response_repeats_the_question_as_spelled() {
    let store = Arc::new(DnsStoreMemory::new());
    store.insert_record(
        "spelled.example.test",
        RecordType::A,
        vec![7, 7, 7, 7],
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let plain = DnsMessage::query(7, "SpElLeD.eXaMpLe.TEST", RecordType::A).to_bytes();
    let edns = helpers::build_edns_query(7, "SPELLED.example.Test", RecordType::A, 1232);
    let replies = [
        (
            "SpElLeD.eXaMpLe.TEST",
            helpers::udp_query(srv.udp_addr, &plain).await,
        ),
        (
            "SPELLED.example.Test",
            helpers::udp_query(srv.udp_addr, &edns).await,
        ),
        (
            "SpElLeD.eXaMpLe.TEST",
            helpers::tcp_query(srv.tcp_addr, &plain).await,
        ),
    ];
    for (asked, reply) in replies {
        let msg = DnsMessage::from_bytes(&reply).unwrap();
        assert_eq!(msg.answers.len(), 1, "query {asked} must be answered");
        assert_eq!(msg.questions[0].name.to_string(), asked);
    }
}

/// Spec: RFC 4343 §4: case is preserved on output, including on cache hits.
/// Verifies:
/// - A cache hit repeats the asker's spelling of the question, not the spelling
///   of the query that filled the cache. Resolvers that randomise QNAME case
///   compare the echoed question exactly.
#[tokio::test]
async fn rfc4343_cache_hit_repeats_the_question_as_spelled() {
    let fake_resp = DnsMessage::a_response(8, "cased.test", [1, 2, 3, 4], 300).to_bytes();
    let store = Arc::new(DnsStoreMemory::new());
    let srv =
        helpers::spawn_with_resolver(Arc::clone(&store), FakeResolver::instant(fake_resp)).await;
    let fill = DnsMessage::query(8, "cased.test", RecordType::A).to_bytes();
    helpers::udp_query(srv.udp_addr, &fill).await;

    let plain = DnsMessage::query(8, "CaSeD.tEsT", RecordType::A).to_bytes();
    let edns = helpers::build_edns_query(8, "CASED.test", RecordType::A, 1232);
    let replies = [
        ("CaSeD.tEsT", helpers::udp_query(srv.udp_addr, &plain).await),
        ("CASED.test", helpers::udp_query(srv.udp_addr, &edns).await),
        ("CaSeD.tEsT", helpers::tcp_query(srv.tcp_addr, &plain).await),
    ];
    for (asked, reply) in replies {
        let msg = DnsMessage::from_bytes(&reply).expect("failed to parse cache hit");
        assert_eq!(msg.answers.len(), 1, "query {asked} must be a cache hit");
        assert_eq!(msg.questions[0].name.to_string(), asked);
    }
}
