//! DNSSEC authenticated denial of existence compliance tests (RFC 4035 §5.4,
//! RFC 5155 §8, RFC 4592).
//! https://datatracker.ietf.org/doc/html/rfc4035#section-5.4
//! https://datatracker.ietf.org/doc/html/rfc5155#section-8
//!
//! ## RFC Coverage
//!
//! A validating resolver may treat a negative answer as authentic only when the
//! zone proves it with signed NSEC or NSEC3 records:
//!
//! - RFC 4035 §5.4: NXDOMAIN needs proof that the name and the wildcard that
//!   could have produced it do not exist. NODATA needs proof that the name
//!   holds no record of the queried type.
//! - RFC 5155 §8.4, §8.5: the same proofs built from NSEC3, where NXDOMAIN is
//!   shown through the closest encloser.
//! - RFC 5155 §8.6, §9.2: a name that falls in an Opt-Out span may sit below
//!   an unsigned delegation, so the answer is insecure rather than secure.
//! - RFC 4035 §5.3.4, RFC 4592: a wildcard answer carries a proof that the
//!   queried name itself does not exist.
//! - RFC 4035 §5.5: an answer whose proof is missing or fails verification is
//!   bogus, and the resolver answers SERVFAIL.
//!
//! ## Test setup
//!
//! Every test signs a `.` → `test` → `example.test` hierarchy with keys made
//! at test time and serves it from an in-process upstream. The server runs the
//! production validator against the root key as its only trust anchor, so the
//! tests observe the verdict only through RCODE and the AD bit, as a client
//! would. The upstream answers the server's DS and DNSKEY queries along the
//! chain as well as the query under test.

use super::super::helpers;

use std::collections::HashMap;
use std::sync::Arc;

use ixtr::dns::dns_message::{
    DnsHeader, DnsMessage, DnsQuestion, DnsResourceRecord, Domain, RecordClass, RecordType,
    ResponseCode,
};
use ixtr::dns::dnssec::StandardDnssecValidator;
use ixtr::dns::resolver::{Resolve, ResolveResult};
use ixtr::server::store::DnsStoreMemory;
use ixtr::test_support::signed_zone::{SignedZone, hashed, response, unsigned};

/// An upstream that answers from a fixed table keyed by query name and type,
/// echoing the request's ID and question into each answer. Names it has no
/// entry for get SERVFAIL.
#[derive(Default)]
struct SignedUpstream {
    answers: HashMap<(String, RecordType), Vec<u8>>,
}

impl SignedUpstream {
    /// Registers `wire` as the answer to every query for `name` and `qtype`.
    fn answer(&mut self, name: &str, qtype: RecordType, wire: Vec<u8>) {
        self.answers.insert((lookup_name(name), qtype), wire);
    }
}

/// Folds a name into the form the answer table is keyed by: lowercase, without
/// a trailing dot, so the root is the empty string.
fn lookup_name(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

impl Resolve for SignedUpstream {
    async fn forward(&self, request: &[u8]) -> ResolveResult {
        let request = DnsMessage::from_bytes(request)?;
        let question = request.questions.first().ok_or("query without question")?;
        let key = (
            lookup_name(&question.name.to_string()),
            question.record_type,
        );
        let stored = self
            .answers
            .get(&key)
            .cloned()
            .unwrap_or_else(|| response(ResponseCode::ServerFailure, vec![], vec![]));
        let mut reply = DnsMessage::from_bytes(&stored)?;
        reply.header.id = request.header.id;
        reply.header.question_count = 1;
        reply.questions = vec![question.clone()];
        Ok(reply.to_bytes())
    }
}

/// A signed `.` → `test` → `example.test` hierarchy, each zone with its own key.
struct Hierarchy {
    root: SignedZone,
    tld: SignedZone,
    zone: SignedZone,
}

impl Hierarchy {
    fn new() -> Self {
        Self {
            root: SignedZone::new("."),
            tld: SignedZone::new("test"),
            zone: SignedZone::new("example.test"),
        }
    }

    /// Returns an upstream that already answers the DS and DNSKEY queries that
    /// carry the chain of trust from the root down to `example.test`.
    fn upstream(&self) -> SignedUpstream {
        let mut upstream = SignedUpstream::default();
        for (name, zone) in [
            (".", &self.root),
            ("test", &self.tld),
            ("example.test", &self.zone),
        ] {
            upstream.answer(
                name,
                RecordType::DNSKEY,
                noerror(zone.signed(vec![zone.dnskey()])),
            );
        }
        upstream.answer(
            "test",
            RecordType::DS,
            noerror(self.root.signed(vec![self.tld.ds()])),
        );
        upstream.answer(
            "example.test",
            RecordType::DS,
            noerror(self.tld.signed(vec![self.zone.ds()])),
        );
        upstream
    }

    /// Starts a validating server that trusts only this hierarchy's root key
    /// and resolves through `upstream`.
    async fn serve(&self, upstream: SignedUpstream) -> helpers::TestServer {
        let anchors = Box::leak(Box::new([self.root.trust_anchor()]));
        helpers::spawn_with_resolver_and_validator(
            Arc::new(DnsStoreMemory::new()),
            Arc::new(upstream),
            Arc::new(StandardDnssecValidator::new(anchors)),
        )
        .await
    }

    /// Returns `example.test`'s NSEC3 records for a zone holding only its apex:
    /// one matching the apex and one whose span covers every other hash.
    fn apex_only_nsec3(&self, opt_out: bool) -> Vec<DnsResourceRecord> {
        let apex = hashed("example.test", 0);
        let mut after_apex = apex.clone();
        *after_apex.last_mut().expect("hash is not empty") += 1;
        let mut records = self.zone.nsec3(
            &apex,
            &after_apex,
            0,
            false,
            &[RecordType::NS, RecordType::SOA, RecordType::DNSKEY],
        );
        records.extend(self.zone.nsec3(&after_apex, &apex, 0, opt_out, &[]));
        records
    }

    /// Returns `example.test`'s NSEC at its wildcard, which also proves that no
    /// name sorts between `*.example.test` and `zzz.example.test`.
    fn wildcard_nsec(&self) -> Vec<DnsResourceRecord> {
        self.zone.nsec(
            "*.example.test",
            "zzz.example.test",
            &[RecordType::A, RecordType::RRSIG, RecordType::NSEC],
        )
    }
}

fn noerror(answers: Vec<DnsResourceRecord>) -> Vec<u8> {
    response(ResponseCode::NoError, answers, vec![])
}

fn nodata(authority: Vec<DnsResourceRecord>) -> Vec<u8> {
    response(ResponseCode::NoError, vec![], authority)
}

fn nxdomain(authority: Vec<DnsResourceRecord>) -> Vec<u8> {
    response(ResponseCode::NameError, vec![], authority)
}

/// Builds a query with DO=1, so the response keeps its DNSSEC records.
fn dnssec_query(id: u16, name: &str, qtype: RecordType) -> Vec<u8> {
    let name = Domain::new(name);
    let question = DnsQuestion {
        size: name.wire_len() + 4,
        name,
        record_type: qtype,
        record_class: RecordClass::IN,
    };
    // RFC 6891 §6.1.3: the DO flag is the top bit of the OPT TTL's flags field.
    let opt = DnsResourceRecord {
        name: Domain::new(""),
        record_type: RecordType::OPT,
        record_class: RecordClass::Unknown(1232),
        ttl: 0x8000,
        rdata_length: 0,
        rdata: vec![],
        size: 11,
    };
    let mut header = DnsHeader::new();
    header.id = id;
    header.recursion_desired = true;
    header.question_count = 1;
    header.additional_count = 1;
    DnsMessage {
        header,
        questions: vec![question],
        answers: vec![],
        authority: vec![],
        additional: vec![opt],
    }
    .to_bytes()
}

/// Sends the query twice, once filling the cache and once served from it, and
/// returns both responses so a test can check that the verdict survives
/// caching.
async fn query_twice(srv: &helpers::TestServer, name: &str, qtype: RecordType) -> [DnsMessage; 2] {
    let query = dnssec_query(0x2904, name, qtype);
    let mut responses = Vec::with_capacity(2);
    for _ in 0..2 {
        let raw = helpers::udp_query(srv.udp_addr, &query).await;
        responses.push(DnsMessage::from_bytes(&raw).unwrap());
    }
    responses.try_into().unwrap()
}

/// Spec: RFC 4035 §5.4 -- NXDOMAIN proven by NSEC.
/// Verifies:
/// - One signed NSEC spanning the apex to `www` covers both the queried name
///   and `*.example.test`, so the NXDOMAIN is secure and carries AD=1.
#[tokio::test]
async fn rfc4035_nxdomain_proven_by_nsec_is_authenticated() {
    let world = Hierarchy::new();
    let answer = nxdomain(world.zone.nsec(
        "example.test",
        "www.example.test",
        &[RecordType::NS, RecordType::SOA, RecordType::DNSKEY],
    ));
    let mut upstream = world.upstream();
    // The parent side of every candidate cut gives the same negative answer.
    upstream.answer("nope.example.test", RecordType::DS, answer.clone());
    upstream.answer("nope.example.test", RecordType::A, answer);
    let srv = world.serve(upstream).await;

    for msg in query_twice(&srv, "nope.example.test", RecordType::A).await {
        assert_eq!(msg.header.response_code, ResponseCode::NameError);
        assert!(
            msg.header.authentic_data,
            "a proven NXDOMAIN must carry AD=1"
        );
    }
}

/// Spec: RFC 5155 §8.4 -- NXDOMAIN proven by an NSEC3 closest encloser proof.
/// Verifies:
/// - An NSEC3 matching the apex plus one covering every other hash proves the
///   closest encloser, the next closer name and the wildcard, so the NXDOMAIN
///   carries AD=1.
#[tokio::test]
async fn rfc5155_nxdomain_proven_by_nsec3_is_authenticated() {
    let world = Hierarchy::new();
    let answer = nxdomain(world.apex_only_nsec3(false));
    let mut upstream = world.upstream();
    upstream.answer("nope.example.test", RecordType::DS, answer.clone());
    upstream.answer("nope.example.test", RecordType::A, answer);
    let srv = world.serve(upstream).await;

    for msg in query_twice(&srv, "nope.example.test", RecordType::A).await {
        assert_eq!(msg.header.response_code, ResponseCode::NameError);
        assert!(
            msg.header.authentic_data,
            "a proven NXDOMAIN must carry AD=1"
        );
    }
}

/// Spec: RFC 4035 §5.4 -- NODATA proven by the NSEC at the queried name.
/// Verifies:
/// - An NSEC at `www` whose type bitmap lacks AAAA makes an empty AAAA answer
///   secure, with AD=1.
#[tokio::test]
async fn rfc4035_nodata_proven_by_nsec_is_authenticated() {
    let world = Hierarchy::new();
    let answer = nodata(world.zone.nsec(
        "www.example.test",
        "zzz.example.test",
        &[RecordType::A, RecordType::RRSIG, RecordType::NSEC],
    ));
    let mut upstream = world.upstream();
    upstream.answer("www.example.test", RecordType::DS, answer.clone());
    upstream.answer("www.example.test", RecordType::AAAA, answer);
    let srv = world.serve(upstream).await;

    for msg in query_twice(&srv, "www.example.test", RecordType::AAAA).await {
        assert_eq!(msg.header.response_code, ResponseCode::NoError);
        assert!(msg.answers.is_empty(), "NODATA has an empty answer section");
        assert!(msg.header.authentic_data, "a proven NODATA must carry AD=1");
    }
}

/// Spec: RFC 5155 §8.5 -- NODATA proven by the NSEC3 matching the queried name.
/// Verifies:
/// - An NSEC3 whose owner hash matches `www` and whose bitmap lacks AAAA makes
///   an empty AAAA answer secure, with AD=1.
#[tokio::test]
async fn rfc5155_nodata_proven_by_nsec3_is_authenticated() {
    let world = Hierarchy::new();
    let owner = hashed("www.example.test", 0);
    let mut next = owner.clone();
    *next.last_mut().expect("hash is not empty") += 1;
    let answer =
        nodata(
            world
                .zone
                .nsec3(&owner, &next, 0, false, &[RecordType::A, RecordType::RRSIG]),
        );
    let mut upstream = world.upstream();
    upstream.answer("www.example.test", RecordType::DS, answer.clone());
    upstream.answer("www.example.test", RecordType::AAAA, answer);
    let srv = world.serve(upstream).await;

    for msg in query_twice(&srv, "www.example.test", RecordType::AAAA).await {
        assert_eq!(msg.header.response_code, ResponseCode::NoError);
        assert!(msg.answers.is_empty(), "NODATA has an empty answer section");
        assert!(msg.header.authentic_data, "a proven NODATA must carry AD=1");
    }
}

/// Spec: RFC 4035 §5.3.4, RFC 4592 -- a wildcard answer with its proof.
/// Verifies:
/// - An answer expanded from `*.example.test`, together with the NSEC proving
///   that `foo.example.test` itself does not exist, is secure with AD=1.
#[tokio::test]
async fn rfc4592_wildcard_answer_with_nsec_proof_is_authenticated() {
    let world = Hierarchy::new();
    let wildcard_a = unsigned("*.example.test", RecordType::A, vec![192, 0, 2, 1]);
    let answers = world.zone.expanded(vec![wildcard_a], "foo.example.test");
    let mut upstream = world.upstream();
    upstream.answer(
        "foo.example.test",
        RecordType::DS,
        nodata(world.wildcard_nsec()),
    );
    upstream.answer(
        "foo.example.test",
        RecordType::A,
        response(ResponseCode::NoError, answers, world.wildcard_nsec()),
    );
    let srv = world.serve(upstream).await;

    for msg in query_twice(&srv, "foo.example.test", RecordType::A).await {
        assert_eq!(msg.header.response_code, ResponseCode::NoError);
        assert!(
            msg.answers.iter().any(|rr| rr.record_type == RecordType::A),
            "the synthesized A record must reach the client"
        );
        assert!(
            msg.header.authentic_data,
            "a proven wildcard answer must carry AD=1"
        );
    }
}

/// Spec: RFC 5155 §8.6, §9.2 -- NXDOMAIN inside an NSEC3 Opt-Out span.
/// Verifies:
/// - When the NSEC3 covering the next closer name has Opt-Out set, an unsigned
///   delegation may hide there, so the NXDOMAIN reaches the client as insecure:
///   the RCODE is kept and AD=0.
#[tokio::test]
async fn rfc5155_nxdomain_in_opt_out_span_is_insecure() {
    let world = Hierarchy::new();
    let answer = nxdomain(world.apex_only_nsec3(true));
    let mut upstream = world.upstream();
    upstream.answer("nope.example.test", RecordType::DS, answer.clone());
    upstream.answer("nope.example.test", RecordType::A, answer);
    let srv = world.serve(upstream).await;

    for msg in query_twice(&srv, "nope.example.test", RecordType::A).await {
        assert_eq!(msg.header.response_code, ResponseCode::NameError);
        assert!(
            !msg.header.authentic_data,
            "an Opt-Out span must not yield AD=1"
        );
    }
}

/// Spec: RFC 4035 §5.4, §5.5 -- NXDOMAIN without the wildcard denial.
/// Verifies:
/// - An NSEC that covers the queried name but leaves `*.example.test`
///   unaccounted for does not prove NXDOMAIN, so the server answers SERVFAIL.
#[tokio::test]
async fn rfc4035_nxdomain_without_wildcard_denial_is_servfail() {
    let world = Hierarchy::new();
    let answer = nxdomain(world.zone.nsec(
        "www.example.test",
        "zzz.example.test",
        &[RecordType::A, RecordType::RRSIG, RecordType::NSEC],
    ));
    let mut upstream = world.upstream();
    upstream.answer("xyz.example.test", RecordType::DS, answer.clone());
    upstream.answer("xyz.example.test", RecordType::A, answer);
    let srv = world.serve(upstream).await;

    for msg in query_twice(&srv, "xyz.example.test", RecordType::A).await {
        assert_eq!(msg.header.response_code, ResponseCode::ServerFailure);
    }
}

/// Spec: RFC 4035 §5.4, §5.5 -- NODATA without any denial proof.
/// Verifies:
/// - An empty NOERROR answer from a signed zone with no NSEC or NSEC3 is
///   bogus, so the server answers SERVFAIL.
#[tokio::test]
async fn rfc4035_nodata_without_proof_is_servfail() {
    let world = Hierarchy::new();
    let mut upstream = world.upstream();
    // The DS answer proves `www` is an ordinary name, so the failure comes from
    // the AAAA answer alone.
    upstream.answer(
        "www.example.test",
        RecordType::DS,
        nodata(world.zone.nsec(
            "www.example.test",
            "zzz.example.test",
            &[RecordType::A, RecordType::RRSIG, RecordType::NSEC],
        )),
    );
    upstream.answer("www.example.test", RecordType::AAAA, nodata(vec![]));
    let srv = world.serve(upstream).await;

    for msg in query_twice(&srv, "www.example.test", RecordType::AAAA).await {
        assert_eq!(msg.header.response_code, ResponseCode::ServerFailure);
    }
}

/// Spec: RFC 4035 §5.5 -- a denial proof whose signature does not verify.
/// Verifies:
/// - An NSEC with the right shape, signed by a key the chain of trust does not
///   vouch for, is rejected and the server answers SERVFAIL.
#[tokio::test]
async fn rfc4035_nxdomain_with_forged_nsec_is_servfail() {
    let world = Hierarchy::new();
    let forger = SignedZone::new("example.test");
    let answer = nxdomain(forger.nsec(
        "example.test",
        "www.example.test",
        &[RecordType::NS, RecordType::SOA, RecordType::DNSKEY],
    ));
    let mut upstream = world.upstream();
    upstream.answer("nope.example.test", RecordType::DS, answer.clone());
    upstream.answer("nope.example.test", RecordType::A, answer);
    let srv = world.serve(upstream).await;

    for msg in query_twice(&srv, "nope.example.test", RecordType::A).await {
        assert_eq!(msg.header.response_code, ResponseCode::ServerFailure);
    }
}
