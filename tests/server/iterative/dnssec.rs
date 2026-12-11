//! DNSSEC validation of answers the iterative resolver assembles itself.
//!
//! When the resolver follows a CNAME, it builds the client's answer from the
//! responses of more than one zone. Each step of that answer stays verifiable
//! only if the resolver keeps the records that sign it.
//!
//! The tests sign a `.` → `test` → {`example.test`, `other.test`} hierarchy
//! with keys made at test time. One non-recursive server holds every zone and
//! serves as the root hint, so the resolver gets each zone's answer without
//! referrals. The server under test runs the production validator with the
//! root key as its only trust anchor.

use std::sync::Arc;

use ixtr::dns::dns_message::wire::RawDnsWire;
use ixtr::dns::dns_message::{
    DnsHeader, DnsMessage, DnsQuestion, DnsResourceRecord, Domain, RecordClass, RecordType,
    ResponseCode,
};
use ixtr::dns::dnssec::{StandardDnssecValidator, ValidationState};
use ixtr::dns::resolver::IterativeResolver;
use ixtr::server::store::{CacheUpdate, DnsStore, DnsStoreMemory};
use ixtr::test_support::signed_zone::{SignedZone, unsigned};

use super::super::helpers;

/// The authoritative side of the test: every zone's data in one store.
struct Authority {
    store: Arc<DnsStoreMemory<ixtr::utils::time::RealClock>>,
}

impl Authority {
    fn new() -> Self {
        Self {
            store: Arc::new(DnsStoreMemory::new()),
        }
    }

    /// Serves a response with `rcode` and these sections to every query for
    /// `name` and `qtype`.
    fn serve(
        &self,
        name: &str,
        qtype: RecordType,
        answers: Vec<DnsResourceRecord>,
        authority: Vec<DnsResourceRecord>,
    ) {
        let owner = Domain::new(name);
        let mut header = DnsHeader::new();
        header.query_response = true;
        header.authoritative_answer = true;
        header.response_code = ResponseCode::NoError;
        header.question_count = 1;
        header.answer_count = answers.len() as u16;
        header.authority_count = authority.len() as u16;
        let message = DnsMessage {
            header,
            questions: vec![DnsQuestion {
                size: owner.wire_len() + 4,
                name: owner,
                record_type: qtype,
                record_class: RecordClass::IN,
            }],
            answers,
            authority,
            additional: vec![],
        };
        self.store.update(CacheUpdate::Positive {
            qname: name.to_string(),
            qtype,
            wire: Arc::new(RawDnsWire::from(message)),
            ttl_secs: Some(3600),
            state: ValidationState::Indeterminate,
        });
    }

    /// Serves `zone`'s signed DNSKEY RRset and the signed DS RRset its
    /// `parent` holds for it.
    fn delegate(&self, parent: &SignedZone, zone_name: &str, zone: &SignedZone) {
        self.serve(
            zone_name,
            RecordType::DS,
            parent.signed(vec![zone.ds()]),
            vec![],
        );
        self.serve(
            zone_name,
            RecordType::DNSKEY,
            zone.signed(vec![zone.dnskey()]),
            vec![],
        );
    }
}

/// Builds a query with DO=1, so the response keeps its DNSSEC records.
fn dnssec_query(id: u16, name: &str, qtype: RecordType) -> Vec<u8> {
    let mut query = DnsMessage::from_bytes(&helpers::build_edns_query(id, name, qtype, 1232))
        .expect("query must parse");
    // RFC 6891 §6.1.3: the DO flag is the top bit of the OPT TTL's flags field.
    query.additional[0].ttl = 0x8000;
    query.header.recursion_desired = true;
    query.to_bytes()
}

/// Spec: RFC 4035 §5.3, RFC 1034 §3.6.2: an answer that follows a CNAME into
/// another signed zone is validated step by step, each with its own zone's keys.
/// Verifies:
/// - The CNAME signed by `example.test` and the A RRset signed by `other.test`
///   validate, so the answer is NOERROR with AD=1.
/// - The CNAME's RRSIG survives into the answer the resolver assembles.
/// - The DS lookup for the CNAME owner, which the resolver also follows into
///   `other.test`, still proves that the owner is no zone cut.
#[tokio::test]
async fn cname_into_another_signed_zone_is_authenticated() {
    let root = SignedZone::new(".");
    let tld = SignedZone::new("test");
    let example = SignedZone::new("example.test");
    let other = SignedZone::new("other.test");

    let auth = Authority::new();
    // The store keys the root by the empty name it reads from a query's wire.
    auth.serve(
        "",
        RecordType::DNSKEY,
        root.signed(vec![root.dnskey()]),
        vec![],
    );
    auth.delegate(&root, "test", &tld);
    auth.delegate(&tld, "example.test", &example);
    auth.delegate(&tld, "other.test", &other);

    let cname = example.signed(vec![unsigned(
        "www.example.test",
        RecordType::CNAME,
        Domain::new("cdn.other.test").to_canonical_wire(),
    )]);
    for qtype in [RecordType::A, RecordType::DS] {
        auth.serve("www.example.test", qtype, cname.clone(), vec![]);
    }
    auth.serve(
        "cdn.other.test",
        RecordType::A,
        other.signed(vec![unsigned(
            "cdn.other.test",
            RecordType::A,
            vec![192, 0, 2, 1],
        )]),
        vec![],
    );
    // `cdn.other.test` is a plain name inside `other.test`, which owns no DS.
    auth.serve(
        "cdn.other.test",
        RecordType::DS,
        vec![],
        other.nsec(
            "cdn.other.test",
            "zzz.other.test",
            &[RecordType::A, RecordType::RRSIG, RecordType::NSEC],
        ),
    );

    let auth_srv = helpers::spawn_non_recursive_with_store(Arc::clone(&auth.store)).await;
    let resolver = Arc::new(IterativeResolver::default().with_root_hints(vec![auth_srv.udp_addr]));
    let anchors = Box::leak(Box::new([root.trust_anchor()]));
    let srv = helpers::spawn_with_resolver_and_validator(
        Arc::new(DnsStoreMemory::new()),
        resolver,
        Arc::new(StandardDnssecValidator::new(anchors)),
    )
    .await;

    let query = dnssec_query(0x2905, "www.example.test", RecordType::A);
    let raw = helpers::udp_query_timeout(srv.udp_addr, &query, 5000)
        .await
        .expect("server must answer");
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        msg.header.authentic_data,
        "a CNAME chain signed in every zone must carry AD=1"
    );
    let covers_cname = |rr: &&DnsResourceRecord| {
        rr.record_type == RecordType::RRSIG && rr.rdata.starts_with(&RecordType::CNAME.to_bytes())
    };
    assert!(
        msg.answers.iter().any(|rr| covers_cname(&rr)),
        "the CNAME's RRSIG must reach the client"
    );
    assert!(
        msg.answers
            .iter()
            .any(|rr| rr.record_type == RecordType::A && rr.rdata == vec![192, 0, 2, 1]),
        "the target's A record must be in the answer"
    );
}
