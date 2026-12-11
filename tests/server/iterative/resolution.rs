//! End-to-end integration tests for IterativeResolver using a two-server setup.
//!
//! Architecture:
//!
//!   Client ──UDP──► Resolver Server (IxtrServer + IterativeResolver)
//!                          │ DnsTransport UDP
//!                          ▼
//!                   Auth Server (non-recursive IxtrServer, DnsStoreMemory)
//!
//! The IterativeResolver's root_hints are overridden to point at the auth server's
//! UDP address (known after binding to port 0), so all iterative queries resolve
//! entirely within the local process without any real network access.

use std::sync::Arc;

use ixtr::dns::dns_message::wire::RawDnsWire;
use ixtr::dns::dns_message::{
    DnsHeader, DnsMessage, DnsQuestion, DnsResourceRecord, Domain, RecordClass, RecordType,
    ResponseCode,
};
use ixtr::dns::dnssec::ValidationState;
use ixtr::dns::resolver::IterativeResolver;
use ixtr::server::store::{CacheUpdate, DnsStore, DnsStoreMemory, LookupResult};

use super::super::helpers;

/// A record resolved end-to-end through the iterative resolver.
#[tokio::test]
async fn a_record_end_to_end() {
    let auth_store = Arc::new(DnsStoreMemory::new());
    auth_store.insert_record(
        "host.iter.test",
        RecordType::A,
        vec![1, 2, 3, 4],
        300,
        ValidationState::Indeterminate,
    );

    let auth = helpers::spawn_non_recursive_with_store(Arc::clone(&auth_store)).await;
    let resolver_store = Arc::new(DnsStoreMemory::new());
    let resolver = Arc::new(IterativeResolver::default().with_root_hints(vec![auth.udp_addr]));
    let srv = helpers::spawn_with_resolver(Arc::clone(&resolver_store), resolver).await;

    let query = DnsMessage::query(0x1234, "host.iter.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert_eq!(msg.answers.len(), 1);
    assert_eq!(msg.answers[0].rdata, vec![1, 2, 3, 4]);
}

/// AAAA record resolved through the iterative resolver.
#[tokio::test]
async fn aaaa_record_end_to_end() {
    let addr6: Vec<u8> = (0u8..16).collect();
    let auth_store = Arc::new(DnsStoreMemory::new());
    auth_store.insert_record(
        "v6host.iter.test",
        RecordType::AAAA,
        addr6.clone(),
        300,
        ValidationState::Indeterminate,
    );

    let auth = helpers::spawn_non_recursive_with_store(Arc::clone(&auth_store)).await;
    let resolver_store = Arc::new(DnsStoreMemory::new());
    let resolver = Arc::new(IterativeResolver::default().with_root_hints(vec![auth.udp_addr]));
    let srv = helpers::spawn_with_resolver(Arc::clone(&resolver_store), resolver).await;

    let query = DnsMessage::query(0x2345, "v6host.iter.test", RecordType::AAAA).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert_eq!(msg.answers.len(), 1);
    assert_eq!(msg.answers[0].record_type, RecordType::AAAA);
    assert_eq!(msg.answers[0].rdata, addr6);
}

/// NXDOMAIN from the authoritative server is forwarded to the client.
///
/// Non-recursive servers return NXDOMAIN for any name not present in their store.
#[tokio::test]
async fn nxdomain_propagated() {
    let auth_store = Arc::new(DnsStoreMemory::new());
    let auth = helpers::spawn_non_recursive_with_store(Arc::clone(&auth_store)).await;
    let resolver = Arc::new(IterativeResolver::default().with_root_hints(vec![auth.udp_addr]));
    let srv = helpers::spawn_with_resolver(Arc::new(DnsStoreMemory::new()), resolver).await;

    let query = DnsMessage::query(0x0001, "missing.iter.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NameError);
}

/// CNAME record query (QTYPE=CNAME) returns the CNAME record directly without chain following.
#[tokio::test]
async fn cname_qtype_direct() {
    let auth_store = Arc::new(DnsStoreMemory::new());
    let cname_rdata = Domain::new("target.iter.test").to_qname_full();
    auth_store.insert_record(
        "alias.iter.test",
        RecordType::CNAME,
        cname_rdata,
        300,
        ValidationState::Indeterminate,
    );

    let auth = helpers::spawn_non_recursive_with_store(Arc::clone(&auth_store)).await;
    let resolver = Arc::new(IterativeResolver::default().with_root_hints(vec![auth.udp_addr]));
    let srv = helpers::spawn_with_resolver(Arc::new(DnsStoreMemory::new()), resolver).await;

    let query = DnsMessage::query(0x0001, "alias.iter.test", RecordType::CNAME).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        msg.answers
            .iter()
            .any(|rr| rr.record_type == RecordType::CNAME),
        "CNAME record must be in the answer section"
    );
}

/// A query for a CNAME name returns a synthesized response with the CNAME record
/// and the target's A record in the answer section (RFC 1034 §3.6.2).
///
/// The resolver synthesises a combined wire on CNAME follow so that:
/// - the response question section matches the client's original query
/// - the cache entry for (www.iter.test, A) is written successfully
#[tokio::test]
async fn cname_chain_followed() {
    let auth_store = Arc::new(DnsStoreMemory::new());

    // Store CNAME response under ("www.iter.test", A) so the iterative resolver
    // receives it when querying for A www.iter.test.
    let www = Domain::new("www.iter.test");
    let question = DnsQuestion {
        size: www.wire_len() + 4,
        name: www.clone(),
        record_type: RecordType::A,
        record_class: RecordClass::IN,
    };
    let cname_rdata = Domain::new("target.iter.test").to_qname_full();
    let cname_rr = DnsResourceRecord::new(
        www.clone(),
        RecordType::CNAME,
        RecordClass::IN,
        300,
        cname_rdata,
    );
    let mut hdr = DnsHeader::new();
    hdr.query_response = true;
    hdr.response_code = ResponseCode::NoError;
    hdr.question_count = 1;
    hdr.answer_count = 1;
    auth_store.update(CacheUpdate::Positive {
        qname: "www.iter.test".to_string(),
        qtype: RecordType::A,
        wire: Arc::new(RawDnsWire::from(DnsMessage {
            header: hdr,
            questions: vec![question],
            answers: vec![cname_rr],
            authority: vec![],
            additional: vec![],
        })),
        ttl_secs: Some(300),
        state: ValidationState::Indeterminate,
    });

    auth_store.insert_record(
        "target.iter.test",
        RecordType::A,
        vec![5, 6, 7, 8],
        300,
        ValidationState::Indeterminate,
    );

    let auth = helpers::spawn_non_recursive_with_store(Arc::clone(&auth_store)).await;
    let resolver = Arc::new(IterativeResolver::default().with_root_hints(vec![auth.udp_addr]));
    let resolver_store = Arc::new(DnsStoreMemory::new());
    let srv = helpers::spawn_with_resolver(Arc::clone(&resolver_store), resolver).await;

    let query = DnsMessage::query(0x0001, "www.iter.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        msg.answers
            .iter()
            .any(|rr| rr.record_type == RecordType::A && rr.rdata == vec![5, 6, 7, 8]),
        "A record for CNAME target must be in answers"
    );
    assert!(
        msg.answers
            .iter()
            .any(|rr| rr.record_type == RecordType::CNAME),
        "CNAME record must be included in the synthesized answer section"
    );
    assert_eq!(
        msg.questions.first().map(|q| q.name.to_string()).as_deref(),
        Some("www.iter.test"),
        "question name must be the original qname, not the CNAME target"
    );
    assert!(
        matches!(
            resolver_store.lookup("www.iter.test", RecordType::A),
            LookupResult::RawWire { .. }
        ),
        "synthesized CNAME+A response must be cached under (www.iter.test, A)"
    );
}

/// The TXID in the response matches the TXID the client sent.
#[tokio::test]
async fn txid_patched_to_client_value() {
    let auth_store = Arc::new(DnsStoreMemory::new());
    auth_store.insert_record(
        "txid.iter.test",
        RecordType::A,
        vec![9, 9, 9, 9],
        300,
        ValidationState::Indeterminate,
    );

    let auth = helpers::spawn_non_recursive_with_store(Arc::clone(&auth_store)).await;
    let resolver = Arc::new(IterativeResolver::default().with_root_hints(vec![auth.udp_addr]));
    let srv = helpers::spawn_with_resolver(Arc::new(DnsStoreMemory::new()), resolver).await;

    let query = DnsMessage::query(0xBEEF, "txid.iter.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;

    let response_id = u16::from_be_bytes([raw[0], raw[1]]);
    assert_eq!(
        response_id, 0xBEEF,
        "TXID must be copied from the client query"
    );
}

/// A positive response is written to the resolver server's cache.
#[tokio::test]
async fn result_cached_in_resolver() {
    let auth_store = Arc::new(DnsStoreMemory::new());
    auth_store.insert_record(
        "cached.iter.test",
        RecordType::A,
        vec![7, 7, 7, 7],
        300,
        ValidationState::Indeterminate,
    );

    let auth = helpers::spawn_non_recursive_with_store(Arc::clone(&auth_store)).await;
    let resolver_store = Arc::new(DnsStoreMemory::new());
    let resolver = Arc::new(IterativeResolver::default().with_root_hints(vec![auth.udp_addr]));
    let srv = helpers::spawn_with_resolver(Arc::clone(&resolver_store), resolver).await;

    let query = DnsMessage::query(0x0001, "cached.iter.test", RecordType::A).to_bytes();
    helpers::udp_query(srv.udp_addr, &query).await;

    assert!(
        matches!(
            srv.store.lookup("cached.iter.test", RecordType::A),
            LookupResult::RawWire { .. }
        ),
        "resolver server must cache the positive response after the first upstream query"
    );
}

/// After the first resolution primes the resolver's cache, the second query is
/// served from the resolver's cache even when the authoritative server's entry
/// has changed.
#[tokio::test]
async fn second_query_served_from_cache() {
    let auth_store = Arc::new(DnsStoreMemory::new());
    auth_store.insert_record(
        "cached2.iter.test",
        RecordType::A,
        vec![8, 8, 8, 8],
        300,
        ValidationState::Indeterminate,
    );

    let auth = helpers::spawn_non_recursive_with_store(Arc::clone(&auth_store)).await;
    let resolver_store = Arc::new(DnsStoreMemory::new());
    let resolver = Arc::new(IterativeResolver::default().with_root_hints(vec![auth.udp_addr]));
    let srv = helpers::spawn_with_resolver(Arc::clone(&resolver_store), resolver).await;

    // First query: resolver contacts auth server and caches the result.
    let first = DnsMessage::query(0x0001, "cached2.iter.test", RecordType::A).to_bytes();
    helpers::udp_query(srv.udp_addr, &first).await;

    // Overwrite the auth store entry with a different IP.
    auth_store.insert_record(
        "cached2.iter.test",
        RecordType::A,
        vec![99, 99, 99, 99],
        300,
        ValidationState::Indeterminate,
    );

    // Second query: must be served from the resolver's cache (original IP, not the overwritten one).
    let second = DnsMessage::query(0x0002, "cached2.iter.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &second).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        msg.answers.iter().any(|rr| rr.rdata == vec![8, 8, 8, 8]),
        "second query must return the cached value, not the updated auth store value"
    );
}

/// Iterative resolution follows an NS delegation referral to a zone server.
///
/// The root server returns a referral for host.deleg.test (NS ns1.deleg.test).
/// `with_ns_addrs` pins ns1.deleg.test to the zone server's ephemeral address so the
/// resolver can reach it without glue A records or port 53.
#[tokio::test]
async fn delegation_via_ns_referral() {
    // Zone server: authoritative for deleg.test records.
    let zone_store = Arc::new(DnsStoreMemory::new());
    zone_store.insert_record(
        "host.deleg.test",
        RecordType::A,
        vec![1, 2, 3, 4],
        300,
        ValidationState::Indeterminate,
    );
    let zone = helpers::spawn_non_recursive_with_store(Arc::clone(&zone_store)).await;

    // Root server: returns a delegation response when queried for host.deleg.test A.
    let root_store = Arc::new(DnsStoreMemory::new());
    let ns_rdata = Domain::new("ns1.deleg.test").to_qname_full();
    let authority_ns = DnsResourceRecord::new(
        Domain::new("deleg.test"),
        RecordType::NS,
        RecordClass::IN,
        3600,
        ns_rdata,
    );
    let qname = Domain::new("host.deleg.test");
    let mut deleg_hdr = DnsHeader::new();
    deleg_hdr.query_response = true;
    deleg_hdr.response_code = ResponseCode::NoError;
    deleg_hdr.question_count = 1;
    deleg_hdr.authority_count = 1;
    root_store.update(CacheUpdate::Positive {
        qname: "host.deleg.test".to_string(),
        qtype: RecordType::A,
        wire: Arc::new(RawDnsWire::from(DnsMessage {
            header: deleg_hdr,
            questions: vec![DnsQuestion {
                size: qname.wire_len() + 4,
                name: qname,
                record_type: RecordType::A,
                record_class: RecordClass::IN,
            }],
            answers: vec![],
            authority: vec![authority_ns],
            additional: vec![],
        })),
        ttl_secs: Some(3600),
        state: ValidationState::Indeterminate,
    });
    let root = helpers::spawn_non_recursive_with_store(Arc::clone(&root_store)).await;

    let resolver = Arc::new(
        IterativeResolver::default()
            .with_root_hints(vec![root.udp_addr])
            .with_ns_addrs([("ns1.deleg.test", zone.udp_addr)]),
    );
    let srv = helpers::spawn_with_resolver(Arc::new(DnsStoreMemory::new()), resolver).await;

    let query = DnsMessage::query(0x0001, "host.deleg.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        msg.answers
            .iter()
            .any(|rr| rr.record_type == RecordType::A && rr.rdata == vec![1, 2, 3, 4]),
        "resolver must follow NS delegation via ns_addrs and return the A record"
    );
}

/// All name servers are unreachable: the resolver returns SERVFAIL.
#[tokio::test]
async fn servfail_on_unreachable_auth() {
    // Bind a socket to get an ephemeral address, then drop it so the port is gone.
    let dead_addr = {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        drop(sock);
        addr
    };

    let resolver = Arc::new(IterativeResolver::default().with_root_hints(vec![dead_addr]));
    let srv = helpers::spawn_with_resolver(Arc::new(DnsStoreMemory::new()), resolver).await;

    let query = DnsMessage::query(0x0001, "any.iter.test", RecordType::A).to_bytes();
    // Use a generous timeout in case the transport has a slow retry cycle.
    let raw = helpers::udp_query_timeout(srv.udp_addr, &query, 3000)
        .await
        .expect("expected a response (SERVFAIL), not silence");
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::ServerFailure);
}

/// A circular CNAME chain exhausts the hop budget and returns SERVFAIL.
#[tokio::test]
async fn cname_loop_returns_servfail() {
    let auth_store = Arc::new(DnsStoreMemory::new());

    // loop-a → loop-b → loop-a (cycle)
    for (from, to) in [
        ("loop-a.iter.test", "loop-b.iter.test"),
        ("loop-b.iter.test", "loop-a.iter.test"),
    ] {
        let from_domain = Domain::new(from);
        let question = DnsQuestion {
            size: from_domain.wire_len() + 4,
            name: from_domain.clone(),
            record_type: RecordType::A,
            record_class: RecordClass::IN,
        };
        let rdata = Domain::new(to).to_qname_full();
        let cname_rr =
            DnsResourceRecord::new(from_domain, RecordType::CNAME, RecordClass::IN, 300, rdata);
        let mut hdr = DnsHeader::new();
        hdr.query_response = true;
        hdr.response_code = ResponseCode::NoError;
        hdr.question_count = 1;
        hdr.answer_count = 1;
        auth_store.update(CacheUpdate::Positive {
            qname: from.to_string(),
            qtype: RecordType::A,
            wire: Arc::new(RawDnsWire::from(DnsMessage {
                header: hdr,
                questions: vec![question],
                answers: vec![cname_rr],
                authority: vec![],
                additional: vec![],
            })),
            ttl_secs: Some(300),
            state: ValidationState::Indeterminate,
        });
    }

    let auth = helpers::spawn_non_recursive_with_store(Arc::clone(&auth_store)).await;
    let resolver = Arc::new(IterativeResolver::default().with_root_hints(vec![auth.udp_addr]));
    let srv = helpers::spawn_with_resolver(Arc::new(DnsStoreMemory::new()), resolver).await;

    let query = DnsMessage::query(0x0001, "loop-a.iter.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query_timeout(srv.udp_addr, &query, 5000)
        .await
        .expect("expected SERVFAIL, not silence");
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::ServerFailure,
        "CNAME loop must exhaust hop budget and return SERVFAIL"
    );
}

/// A QR=1 packet (response masquerading as a query) is rejected with FORMERR.
///
/// This applies equally to the recursive (resolver) server as to non-recursive ones.
#[tokio::test]
async fn formerr_on_qr1_to_resolver() {
    let auth_store = Arc::new(DnsStoreMemory::new());
    let auth = helpers::spawn_non_recursive_with_store(Arc::clone(&auth_store)).await;
    let resolver = Arc::new(IterativeResolver::default().with_root_hints(vec![auth.udp_addr]));
    let srv = helpers::spawn_with_resolver(Arc::new(DnsStoreMemory::new()), resolver).await;

    let forged = helpers::build_custom_query(0x0001, "victim.iter.test", RecordType::A, |h| {
        h.query_response = true;
    });
    let raw = helpers::udp_query(srv.udp_addr, &forged).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::FormatError);
}
