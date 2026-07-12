//! Cache-poisoning and forged-response injection tests.
//!
//! These tests verify that the server's defences against well-known DNS
//! cache-poisoning attack vectors are in place and effective.

use std::sync::Arc;

use ixtr::dns::dns_message::{
    DnsHeader, DnsMessage, DnsQuestion, DnsResourceRecord, Domain, RecordClass, RecordType,
    ResponseCode,
};
use ixtr::dns::resolver::FakeResolver;
use ixtr::server::store::{DnsStore, DnsStoreMemory, LookupResult};

use super::helpers;

/// A DNS response (QR=1) sent directly to the server must be rejected with
/// FORMERR. This prevents trivial response-injection / reflection attacks
/// (RFC 1035 §4.1.1).
#[tokio::test]
async fn forged_response_qr1_rejected() {
    let srv = helpers::spawn_non_recursive().await;

    let query = helpers::build_custom_query(1, "victim.test", RecordType::A, |h| {
        h.query_response = true; // forge a response masquerading as a query
    });
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::FormatError,
        "server must reject QR=1 packets with FORMERR"
    );
}

/// A FakeResolver response that carries an extra A record for an unrelated
/// domain in the additional section must NOT cause that record to be cached.
///
/// This covers the "additional section poisoning" vector: an attacker-controlled
/// upstream returns legitimate answers for the queried domain plus bogus glue
/// records for arbitrary domains.
#[tokio::test]
async fn out_of_bailiwick_additional_not_cached() {
    // Craft a response for "legit.test" that also contains an A record for
    // "evil.test" in the additional section.
    let legit_name = Domain::new("legit.test");
    let evil_name = Domain::new("evil.test");

    let question = DnsQuestion {
        size: legit_name.wire_len() + 4,
        name: legit_name.clone(),
        record_type: RecordType::A,
        record_class: RecordClass::IN,
    };
    let answer = DnsResourceRecord {
        size: legit_name.wire_len() + 14,
        name: legit_name,
        record_type: RecordType::A,
        record_class: RecordClass::IN,
        ttl: 300,
        rdata_length: 4,
        rdata: vec![1, 2, 3, 4],
    };
    let evil_additional = DnsResourceRecord {
        size: evil_name.wire_len() + 14,
        name: evil_name,
        record_type: RecordType::A,
        record_class: RecordClass::IN,
        ttl: 300,
        rdata_length: 4,
        rdata: vec![6, 6, 6, 6],
    };

    let mut header = DnsHeader::new();
    header.id = 0x0001;
    header.query_response = true;
    header.response_code = ResponseCode::NoError;
    header.question_count = 1;
    header.answer_count = 1;
    header.additional_count = 1;

    let poisoned_resp = DnsMessage {
        header,
        questions: vec![question],
        answers: vec![answer],
        authority: vec![],
        additional: vec![evil_additional],
    }
    .to_bytes();

    let store = Arc::new(DnsStoreMemory::new());
    let srv =
        helpers::spawn_with_resolver(Arc::clone(&store), FakeResolver::instant(poisoned_resp))
            .await;

    // Trigger the upstream call.
    let query = DnsMessage::query(0x0001, "legit.test", RecordType::A).to_bytes();
    helpers::udp_query(srv.udp_addr, &query).await;

    // The evil.test record must not have been written to the cache.
    assert_eq!(
        store.lookup("evil.test", RecordType::A),
        LookupResult::Miss,
        "out-of-bailiwick additional record must not be cached"
    );
}

/// A response whose answer section names a different domain than the query
/// must not be cached under the queried name (anti-poisoning).
///
/// The upstream response carries `b.test A` in the answer when `a.test A`
/// was queried. `write_upstream_to_cache` must detect the question mismatch
/// and discard the response rather than caching it under `a.test`.
#[tokio::test]
async fn answer_section_wrong_name_not_cached() {
    // Build a response for `a.test` query but answer with `b.test`.
    let queried = Domain::new("a.test");
    let impostor = Domain::new("b.test");

    let question = DnsQuestion {
        size: queried.wire_len() + 4,
        name: queried,
        record_type: RecordType::A,
        record_class: RecordClass::IN,
    };
    // Answer names `b.test` instead of the queried `a.test`: question mismatch.
    let answer = DnsResourceRecord {
        size: impostor.wire_len() + 14,
        name: impostor,
        record_type: RecordType::A,
        record_class: RecordClass::IN,
        ttl: 300,
        rdata_length: 4,
        rdata: vec![6, 6, 6, 6],
    };

    let mut header = DnsHeader::new();
    header.id = 0x0001;
    header.query_response = true;
    header.response_code = ResponseCode::NoError;
    header.question_count = 1;
    header.answer_count = 1;

    // Wire the response with `a.test` in the question but `b.test` in the answer.
    // `write_upstream_to_cache` validates both the question section AND the answer
    // section names: a non-CNAME answer whose name is outside the queried set is
    // rejected entirely, so neither `a.test` nor `b.test` should be cached.
    let mismatch_resp = DnsMessage {
        header,
        questions: vec![question],
        answers: vec![answer],
        authority: vec![],
        additional: vec![],
    }
    .to_bytes();

    let store = Arc::new(DnsStoreMemory::new());
    let srv =
        helpers::spawn_with_resolver(Arc::clone(&store), FakeResolver::instant(mismatch_resp))
            .await;

    let query = DnsMessage::query(0x0001, "a.test", RecordType::A).to_bytes();
    helpers::udp_query(srv.udp_addr, &query).await;

    // The entire response must be discarded: neither the impostor domain nor
    // the queried domain should gain a cache entry.
    assert_eq!(
        store.lookup("b.test", RecordType::A),
        LookupResult::Miss,
        "answer section record for a different domain must never be cached under that domain"
    );
    assert_eq!(
        store.lookup("a.test", RecordType::A),
        LookupResult::Miss,
        "the queried name must also not be cached when the answer section is poisoned"
    );
}

/// An NS record for the root zone injected into the authority section of an upstream
/// response alongside a legitimate answer must not be written to the cache.
///
/// This tests the "authority section NS injection" vector: an attacker-controlled
/// upstream includes NS records for high-value zones in the authority section.
/// The server must only cache the answer-section record.
#[tokio::test]
async fn authority_ns_injection_not_cached() {
    let queried_name = Domain::new("target.test");
    let question = DnsQuestion {
        size: queried_name.wire_len() + 4,
        name: queried_name.clone(),
        record_type: RecordType::A,
        record_class: RecordClass::IN,
    };
    let answer = DnsResourceRecord {
        size: queried_name.wire_len() + 14,
        name: queried_name,
        record_type: RecordType::A,
        record_class: RecordClass::IN,
        ttl: 300,
        rdata_length: 4,
        rdata: vec![1, 2, 3, 4],
    };
    // Inject NS for "." (root zone) claiming ns.evil as the authority.
    let mut ns_rdata = Vec::new();
    Domain::new("ns.evil").write_qname_to(&mut ns_rdata);
    let injected_ns = DnsResourceRecord::new(
        Domain::new("."),
        RecordType::NS,
        RecordClass::IN,
        3600,
        ns_rdata,
    );

    let mut header = DnsHeader::new();
    header.id = 0x0001;
    header.query_response = true;
    header.response_code = ResponseCode::NoError;
    header.question_count = 1;
    header.answer_count = 1;
    header.authority_count = 1;

    let poisoned_resp = DnsMessage {
        header,
        questions: vec![question],
        answers: vec![answer],
        authority: vec![injected_ns],
        additional: vec![],
    }
    .to_bytes();

    let store = Arc::new(DnsStoreMemory::new());
    let srv =
        helpers::spawn_with_resolver(Arc::clone(&store), FakeResolver::instant(poisoned_resp))
            .await;

    helpers::udp_query(
        srv.udp_addr,
        &DnsMessage::query(0x0001, "target.test", RecordType::A).to_bytes(),
    )
    .await;

    assert_eq!(
        store.lookup(".", RecordType::NS),
        LookupResult::Miss,
        "injected NS record for the root zone must not be cached"
    );
}

/// A CNAME record for an unrelated domain planted in the additional section of
/// an upstream response must not be written to the cache.
#[tokio::test]
async fn cname_injection_in_additional_not_cached() {
    let legit_name = Domain::new("safe.test");
    let injected_name = Domain::new("bank.example");

    // Build a CNAME RDATA that points bank.example → attacker.evil.
    let mut cname_rdata = Vec::new();
    Domain::new("attacker.evil").write_qname_to(&mut cname_rdata);

    let question = DnsQuestion {
        size: legit_name.wire_len() + 4,
        name: legit_name.clone(),
        record_type: RecordType::A,
        record_class: RecordClass::IN,
    };
    let answer = DnsResourceRecord {
        size: legit_name.wire_len() + 14,
        name: legit_name,
        record_type: RecordType::A,
        record_class: RecordClass::IN,
        ttl: 300,
        rdata_length: 4,
        rdata: vec![9, 9, 9, 9],
    };
    let injected = DnsResourceRecord {
        size: injected_name.wire_len() + 10 + cname_rdata.len(),
        name: injected_name,
        record_type: RecordType::CNAME,
        record_class: RecordClass::IN,
        ttl: 300,
        rdata_length: cname_rdata.len() as u16,
        rdata: cname_rdata,
    };

    let mut header = DnsHeader::new();
    header.id = 0x0001;
    header.query_response = true;
    header.response_code = ResponseCode::NoError;
    header.question_count = 1;
    header.answer_count = 1;
    header.additional_count = 1;

    let poisoned_resp = DnsMessage {
        header,
        questions: vec![question],
        answers: vec![answer],
        authority: vec![],
        additional: vec![injected],
    }
    .to_bytes();

    let store = Arc::new(DnsStoreMemory::new());
    let srv =
        helpers::spawn_with_resolver(Arc::clone(&store), FakeResolver::instant(poisoned_resp))
            .await;

    let query = DnsMessage::query(0x0001, "safe.test", RecordType::A).to_bytes();
    helpers::udp_query(srv.udp_addr, &query).await;

    // The injected CNAME must not appear in the cache.
    assert_eq!(
        store.lookup("bank.example", RecordType::CNAME),
        LookupResult::Miss,
        "injected CNAME in additional section must not be cached"
    );
}
