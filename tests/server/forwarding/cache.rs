//! Cache population and TTL-expiry tests for the forwarding resolver.
//!
//! After a cache-miss forward, the server must write both positive (A record)
//! and negative (NXDOMAIN) entries to the store.  TTL expiry is verified using
//! a FakeClock so no real time elapses during the test.

use super::super::helpers;

use std::sync::Arc;

use ixtr::dns::dns_message::{DnsMessage, DnsResourceRecord, Domain, RecordClass, RecordType};
use ixtr::dns::resolver::FakeResolver;
use ixtr::server::store::{DnsStore, DnsStoreConfig, DnsStoreMemory, LookupResult};
use ixtr::utils::time::{Clock, FakeClock};

const FIXED_ID: u16 = 0x0001;

/// After a cache-miss query, the A record is written to the store.
///
/// Verification is done via a direct store lookup, which is more reliable than
/// sending a second wire query (the FakeResolver would return the same bytes,
/// not a cache-hit response built by the server).
#[tokio::test]
async fn cache_positive_hit_populates_store() {
    let fake_resp = DnsMessage::a_response(FIXED_ID, "cached.test", [7, 7, 7, 7], 120).to_bytes();
    let store = Arc::new(DnsStoreMemory::new());
    let srv =
        helpers::spawn_with_resolver(Arc::clone(&store), FakeResolver::instant(fake_resp)).await;

    // Trigger a cache miss → upstream call → cache write.
    let query = DnsMessage::query(FIXED_ID, "cached.test", RecordType::A).to_bytes();
    helpers::udp_query(srv.udp_addr, &query).await;

    // The store must now hold the A record written by the server's cache_write path.
    let result = store.lookup("cached.test", RecordType::A);
    let LookupResult::RawWire { wire, .. } = result else {
        panic!("expected RawWire in store after forwarding, got {result:?}");
    };
    let msg = DnsMessage::from_bytes((*wire).as_ref()).expect("failed to parse cached wire");
    assert_eq!(msg.answers.len(), 1);
    assert_eq!(msg.answers[0].rdata, vec![7, 7, 7, 7]);
}

/// After a NXDOMAIN query, a negative cache entry (Nxdomain) is written to the store.
#[tokio::test]
async fn cache_negative_nxdomain_populates_store() {
    let fake_resp = DnsMessage::nxdomain_response(FIXED_ID, "neg.test").to_bytes();
    let store = Arc::new(DnsStoreMemory::new());
    let srv =
        helpers::spawn_with_resolver(Arc::clone(&store), FakeResolver::instant(fake_resp)).await;

    let query = DnsMessage::query(FIXED_ID, "neg.test", RecordType::A).to_bytes();
    helpers::udp_query(srv.udp_addr, &query).await;

    // Negative cache entry must shadow the domain regardless of query type.
    let result = store.lookup("neg.test", RecordType::A);
    assert!(
        matches!(result, LookupResult::Nxdomain { .. }),
        "NXDOMAIN must be negatively cached after first query"
    );
}

/// A cached entry is invisible after the FakeClock is advanced past its TTL.
///
/// Uses `DnsStoreConfig` with a `FakeClock` so TTL expiry can be controlled
/// deterministically without sleeping.
#[tokio::test]
async fn cache_ttl_expiry() {
    let clock = FakeClock::new(0);

    let store = Arc::new(DnsStoreMemory::with_config(DnsStoreConfig {
        clock: clock.clone(),
        max_entries: 10_000,
    }));

    // Build response with a 60-second TTL.
    let fake_resp = DnsMessage::a_response(FIXED_ID, "expire.test", [8, 8, 8, 8], 60).to_bytes();

    // spawn_with_store_and_resolver accepts any DnsStore, enabling FakeClock injection.
    let (udp_addr, _) = helpers::spawn_with_store_and_resolver(
        Arc::clone(&store),
        FakeResolver::instant(fake_resp),
    )
    .await;

    // Trigger cache write via a forward query.
    let query = DnsMessage::query(FIXED_ID, "expire.test", RecordType::A).to_bytes();
    helpers::udp_query(udp_addr, &query).await;

    // Confirm the record is in the cache before expiry.
    assert!(
        matches!(
            store.lookup("expire.test", RecordType::A),
            LookupResult::RawWire { .. }
        ),
        "record must be in cache immediately after caching"
    );

    // Advance clock by 2× the TTL to trigger expiry.
    clock.set(clock.now_unix_millis() + 120_000);

    // After TTL expiry the entry must be invisible.
    assert_eq!(
        store.lookup("expire.test", RecordType::A),
        LookupResult::Miss,
        "record must be expired after clock advance past TTL"
    );
}

/// A client-side truncated response does not poison the shared cache; a
/// later client with a larger buffer still sees every record. Otherwise a
/// single small-buffer client would silently truncate results for everyone.
#[tokio::test]
async fn cache_retains_full_record_set_despite_client_side_truncation() {
    // 60 A records exceed the bare (no-EDNS, 512-byte) limit but stay under the
    // server's 1232-byte cap, so only the first (non-EDNS) client is truncated.
    let mut fake_resp = DnsMessage::a_response(FIXED_ID, "poison.test", [11, 0, 0, 0], 120);
    for i in 1..60u8 {
        fake_resp.answers.push(DnsResourceRecord::new(
            Domain::new("poison.test"),
            RecordType::A,
            RecordClass::IN,
            120,
            vec![11, 0, 0, i],
        ));
    }
    fake_resp.header.answer_count = fake_resp.answers.len() as u16;

    let store = Arc::new(DnsStoreMemory::new());
    let srv = helpers::spawn_with_resolver(
        Arc::clone(&store),
        FakeResolver::instant(fake_resp.to_bytes()),
    )
    .await;

    // First query: no EDNS, so the 512-byte limit applies and the response
    // comes back truncated with an empty answer section.
    let query = DnsMessage::query(FIXED_ID, "poison.test", RecordType::A).to_bytes();
    let first_bytes = helpers::udp_query(srv.udp_addr, &query).await;
    let first = DnsMessage::from_bytes(&first_bytes).expect("failed to parse first response");
    assert!(
        first.header.truncation,
        "first client's response must be truncated (no EDNS, 512-byte limit)"
    );
    assert!(first.answers.is_empty());

    // The cache entry itself must hold the full, untruncated record set.
    let cached = store.lookup("poison.test", RecordType::A);
    let LookupResult::RawWire { wire, .. } = cached else {
        panic!("expected RawWire in store after forwarding, got {cached:?}");
    };
    let cached_msg = DnsMessage::from_bytes((*wire).as_ref()).expect("failed to parse cached wire");
    assert_eq!(
        cached_msg.answers.len(),
        60,
        "cache must retain every upstream record, not the first client's truncated view"
    );

    // A second client with a large EDNS buffer must get every record served
    // from that same cache entry, unaffected by the first client's truncation.
    let edns_query = helpers::build_edns_query(FIXED_ID, "poison.test", RecordType::A, 4096);
    let second_bytes = helpers::udp_query(srv.udp_addr, &edns_query).await;
    let second = DnsMessage::from_bytes(&second_bytes).expect("failed to parse second response");
    assert!(!second.header.truncation);
    assert_eq!(
        second.answers.len(),
        60,
        "cache hit must serve every record to a client with a large enough buffer"
    );
}

/// A repeat query against an already-cached record must return a TTL decremented
/// by the elapsed time, not the original TTL every time (RFC 1035 §3.2.1).
#[tokio::test]
async fn cache_hit_ttl_decrements_with_elapsed_time() {
    let clock = FakeClock::new(0);

    let store = Arc::new(DnsStoreMemory::with_config(DnsStoreConfig {
        clock: clock.clone(),
        max_entries: 10_000,
    }));

    let fake_resp = DnsMessage::a_response(FIXED_ID, "decay.test", [9, 9, 9, 9], 100).to_bytes();
    let (udp_addr, _) = helpers::spawn_with_store_and_resolver(
        Arc::clone(&store),
        FakeResolver::instant(fake_resp),
    )
    .await;

    // First query: cache miss → forwarded → cached with the full 100s TTL.
    let query = DnsMessage::query(FIXED_ID, "decay.test", RecordType::A).to_bytes();
    let first_bytes = helpers::udp_query(udp_addr, &query).await;
    let first = DnsMessage::from_bytes(&first_bytes).expect("failed to parse first response");
    assert_eq!(first.answers[0].ttl, 100);

    // Advance halfway through the TTL, then re-query: must now be a cache hit.
    clock.set(clock.now_unix_millis() + 40_000);
    let second_bytes = helpers::udp_query(udp_addr, &query).await;
    let second = DnsMessage::from_bytes(&second_bytes).expect("failed to parse second response");
    assert_eq!(
        second.answers[0].ttl, 60,
        "cache hit must report the TTL minus elapsed time, not the original TTL"
    );
}

/// A cache hit repeats the asker's question with its case preserved, not the
/// spelling of the query that filled the cache (RFC 1035 §2.3.3, RFC 4343 §4).
/// Resolvers that randomise QNAME case compare the echoed question exactly.
#[tokio::test]
async fn cache_hit_echoes_the_asker_spelling_of_the_question() {
    let fake_resp = DnsMessage::a_response(FIXED_ID, "cased.test", [1, 2, 3, 4], 300).to_bytes();
    let store = Arc::new(DnsStoreMemory::new());
    let srv =
        helpers::spawn_with_resolver(Arc::clone(&store), FakeResolver::instant(fake_resp)).await;
    let fill = DnsMessage::query(FIXED_ID, "cased.test", RecordType::A).to_bytes();
    helpers::udp_query(srv.udp_addr, &fill).await;

    let plain = DnsMessage::query(FIXED_ID, "CaSeD.tEsT", RecordType::A).to_bytes();
    let edns = helpers::build_edns_query(FIXED_ID, "CASED.test", RecordType::A, 1232);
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
