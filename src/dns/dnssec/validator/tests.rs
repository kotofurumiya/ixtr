use super::test_zone::{NOW, TestZone, hashed, response, unsigned};
use super::*;
use crate::dns::dns_message::ResponseCode;

/// A signed hierarchy `.` → `com` → `example.com`, each with its own key.
struct Hierarchy {
    root: TestZone,
    com: TestZone,
    example: TestZone,
}

impl Hierarchy {
    fn new() -> Self {
        Self {
            root: TestZone::new("."),
            com: TestZone::new("com"),
            example: TestZone::new("example.com"),
        }
    }

    fn validator(&self) -> StandardDnssecValidator {
        StandardDnssecValidator::new(Box::leak(Box::new([self.root.trust_anchor()])))
    }

    /// Returns the chain down to `example.com`, every level signed. Answers for
    /// names below `example.com` still need their own DS response.
    fn chain(&self) -> DnssecChainData {
        let mut chain = DnssecChainData::default();
        for (name, zone) in [
            (".", &self.root),
            ("com", &self.com),
            ("example.com", &self.example),
        ] {
            chain
                .dnskey_wires
                .insert(name.to_string(), noerror(zone.signed(vec![zone.dnskey()])));
        }
        chain.ds_wires.insert(
            "com".to_string(),
            noerror(self.root.signed(vec![self.com.ds()])),
        );
        chain.ds_wires.insert(
            "example.com".to_string(),
            noerror(self.com.signed(vec![self.example.ds()])),
        );
        chain
    }

    /// Returns `chain()` plus `example.com`'s proof that `www.example.com` is a
    /// plain name inside it rather than a delegation.
    fn chain_to_www(&self) -> DnssecChainData {
        let mut chain = self.chain();
        let proof = self.example.nsec(
            "www.example.com",
            "zzz.example.com",
            &[RecordType::A, RecordType::RRSIG, RecordType::NSEC],
        );
        chain
            .ds_wires
            .insert("www.example.com".to_string(), nodata(proof));
        chain
    }
}

fn noerror(answers: Vec<crate::dns::dns_message::DnsResourceRecord>) -> Vec<u8> {
    response(ResponseCode::NoError, answers, vec![])
}

fn nodata(authority: Vec<crate::dns::dns_message::DnsResourceRecord>) -> Vec<u8> {
    response(ResponseCode::NoError, vec![], authority)
}

fn www_a() -> crate::dns::dns_message::DnsResourceRecord {
    unsigned("www.example.com", RecordType::A, vec![192, 0, 2, 1])
}

fn validate(
    world: &Hierarchy,
    qname: &str,
    qtype: RecordType,
    answer: Vec<u8>,
    chain: &DnssecChainData,
    now: u32,
) -> ValidationState {
    let message = DnsMessage::from_bytes(&answer).expect("fixture must parse");
    world
        .validator()
        .validate_at(qname, qtype, &message, chain, now)
}

#[test]
fn validation_state_default_is_indeterminate() {
    assert_eq!(ValidationState::default(), ValidationState::Indeterminate);
}

#[test]
fn noop_validator_is_send_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<NoopDnssecValidator>();
}

#[test]
fn signed_answer_down_an_unbroken_chain_is_secure() {
    let world = Hierarchy::new();
    let answer = noerror(world.example.signed(vec![www_a()]));
    let state = validate(
        &world,
        "www.example.com",
        RecordType::A,
        answer,
        &world.chain_to_www(),
        NOW,
    );
    assert_eq!(state, ValidationState::Secure);
}

#[test]
fn unsigned_answer_from_a_signed_zone_is_bogus() {
    let world = Hierarchy::new();
    let answer = noerror(vec![www_a()]);
    let state = validate(
        &world,
        "www.example.com",
        RecordType::A,
        answer,
        &world.chain_to_www(),
        NOW,
    );
    assert_eq!(state, ValidationState::Bogus);
}

#[test]
fn answer_altered_after_signing_is_bogus() {
    let world = Hierarchy::new();
    let mut records = world.example.signed(vec![www_a()]);
    records[0].rdata = vec![198, 51, 100, 1];
    let state = validate(
        &world,
        "www.example.com",
        RecordType::A,
        noerror(records),
        &world.chain_to_www(),
        NOW,
    );
    assert_eq!(state, ValidationState::Bogus);
}

#[test]
fn answer_signed_by_a_parent_zone_is_bogus() {
    // Only the zone that serves the name may sign its data.
    let world = Hierarchy::new();
    let answer = noerror(world.com.signed(vec![www_a()]));
    let state = validate(
        &world,
        "www.example.com",
        RecordType::A,
        answer,
        &world.chain_to_www(),
        NOW,
    );
    assert_eq!(state, ValidationState::Bogus);
}

#[test]
fn expired_signatures_are_bogus() {
    let world = Hierarchy::new();
    let answer = noerror(world.example.signed(vec![www_a()]));
    let state = validate(
        &world,
        "www.example.com",
        RecordType::A,
        answer,
        &world.chain_to_www(),
        super::test_zone::EXPIRATION + 1,
    );
    assert_eq!(state, ValidationState::Bogus);
}

#[test]
fn root_keys_not_matching_the_trust_anchor_are_bogus() {
    let world = Hierarchy::new();
    let impostor = TestZone::new(".");
    let mut chain = world.chain_to_www();
    chain.dnskey_wires.insert(
        ".".to_string(),
        noerror(impostor.signed(vec![impostor.dnskey()])),
    );
    let answer = noerror(world.example.signed(vec![www_a()]));
    let state = validate(
        &world,
        "www.example.com",
        RecordType::A,
        answer,
        &chain,
        NOW,
    );
    assert_eq!(state, ValidationState::Bogus);
}

#[test]
fn child_keys_not_matching_the_parent_ds_are_bogus() {
    let world = Hierarchy::new();
    let impostor = TestZone::new("example.com");
    let mut chain = world.chain_to_www();
    chain.dnskey_wires.insert(
        "example.com".to_string(),
        noerror(impostor.signed(vec![impostor.dnskey()])),
    );
    let answer = noerror(impostor.signed(vec![www_a()]));
    let state = validate(
        &world,
        "www.example.com",
        RecordType::A,
        answer,
        &chain,
        NOW,
    );
    assert_eq!(state, ValidationState::Bogus);
}

#[test]
fn ds_rrset_without_parent_signature_is_bogus() {
    let world = Hierarchy::new();
    let mut chain = world.chain_to_www();
    chain
        .ds_wires
        .insert("example.com".to_string(), noerror(vec![world.example.ds()]));
    let answer = noerror(world.example.signed(vec![www_a()]));
    let state = validate(
        &world,
        "www.example.com",
        RecordType::A,
        answer,
        &chain,
        NOW,
    );
    assert_eq!(state, ValidationState::Bogus);
}

#[test]
fn nsec_proof_of_unsigned_delegation_is_insecure() {
    let world = Hierarchy::new();
    let mut chain = world.chain();
    chain.dnskey_wires.remove("example.com");
    let proof = world.com.nsec(
        "example.com",
        "zzz.com",
        &[RecordType::NS, RecordType::RRSIG, RecordType::NSEC],
    );
    chain
        .ds_wires
        .insert("example.com".to_string(), nodata(proof));
    let state = validate(
        &world,
        "www.example.com",
        RecordType::A,
        noerror(vec![www_a()]),
        &chain,
        NOW,
    );
    assert_eq!(state, ValidationState::Insecure);
}

#[test]
fn missing_ds_without_denial_proof_is_bogus() {
    let world = Hierarchy::new();
    let mut chain = world.chain();
    chain
        .ds_wires
        .insert("example.com".to_string(), nodata(vec![]));
    let state = validate(
        &world,
        "www.example.com",
        RecordType::A,
        noerror(vec![www_a()]),
        &chain,
        NOW,
    );
    assert_eq!(state, ValidationState::Bogus);
}

#[test]
fn denial_proof_signed_by_the_wrong_zone_is_bogus() {
    // The DS for example.com lives in com, so example.com cannot deny it.
    let world = Hierarchy::new();
    let mut chain = world.chain();
    let proof = world.example.nsec(
        "example.com",
        "zzz.com",
        &[RecordType::NS, RecordType::RRSIG, RecordType::NSEC],
    );
    chain
        .ds_wires
        .insert("example.com".to_string(), nodata(proof));
    let state = validate(
        &world,
        "www.example.com",
        RecordType::A,
        noerror(vec![www_a()]),
        &chain,
        NOW,
    );
    assert_eq!(state, ValidationState::Bogus);
}

#[test]
fn nsec_from_child_apex_cannot_deny_ds() {
    // RFC 6840 §4.1: an NSEC with the SOA bit comes from the child side of the cut.
    let world = Hierarchy::new();
    let mut chain = world.chain();
    let proof = world.com.nsec(
        "example.com",
        "zzz.com",
        &[
            RecordType::NS,
            RecordType::SOA,
            RecordType::RRSIG,
            RecordType::NSEC,
        ],
    );
    chain
        .ds_wires
        .insert("example.com".to_string(), nodata(proof));
    let state = validate(
        &world,
        "www.example.com",
        RecordType::A,
        noerror(vec![www_a()]),
        &chain,
        NOW,
    );
    assert_eq!(state, ValidationState::Bogus);
}

#[test]
fn nsec3_match_without_ds_bit_is_insecure() {
    let world = Hierarchy::new();
    let mut chain = world.chain();
    let proof = world.com.nsec3(
        &hashed("example.com"),
        &[0xff; 20],
        false,
        &[RecordType::NS],
    );
    chain
        .ds_wires
        .insert("example.com".to_string(), nodata(proof));
    let state = validate(
        &world,
        "www.example.com",
        RecordType::A,
        noerror(vec![www_a()]),
        &chain,
        NOW,
    );
    assert_eq!(state, ValidationState::Insecure);
}

/// Returns com's closest encloser proof for `example.com`: an NSEC3 matching
/// the apex and one covering every other hash, with the given Opt-Out flag.
fn nsec3_closest_encloser_proof(world: &Hierarchy, opt_out: bool) -> Vec<u8> {
    let mut authority = world.com.nsec3(
        &hashed("com"),
        &[0xff; 20],
        false,
        &[RecordType::NS, RecordType::SOA, RecordType::DNSKEY],
    );
    authority.extend(world.com.nsec3(&[0x00; 20], &[0xff; 20], opt_out, &[]));
    nodata(authority)
}

#[test]
fn nsec3_opt_out_span_over_delegation_is_insecure() {
    let world = Hierarchy::new();
    let mut chain = world.chain();
    chain.ds_wires.insert(
        "example.com".to_string(),
        nsec3_closest_encloser_proof(&world, true),
    );
    let state = validate(
        &world,
        "www.example.com",
        RecordType::A,
        noerror(vec![www_a()]),
        &chain,
        NOW,
    );
    assert_eq!(state, ValidationState::Insecure);
}

#[test]
fn nsec3_span_without_opt_out_is_bogus() {
    let world = Hierarchy::new();
    let mut chain = world.chain();
    chain.ds_wires.insert(
        "example.com".to_string(),
        nsec3_closest_encloser_proof(&world, false),
    );
    let state = validate(
        &world,
        "www.example.com",
        RecordType::A,
        noerror(vec![www_a()]),
        &chain,
        NOW,
    );
    assert_eq!(state, ValidationState::Bogus);
}

#[test]
fn empty_non_terminal_is_not_a_zone_cut() {
    // sub.example.com owns no records; the NSEC before it points straight to
    // its child, so it lies inside example.com.
    let world = Hierarchy::new();
    let mut chain = world.chain();
    let skip = world.example.nsec(
        "example.com",
        "host.sub.example.com",
        &[
            RecordType::NS,
            RecordType::SOA,
            RecordType::RRSIG,
            RecordType::NSEC,
        ],
    );
    chain
        .ds_wires
        .insert("sub.example.com".to_string(), nodata(skip));
    let host = world.example.nsec(
        "host.sub.example.com",
        "zzz.example.com",
        &[RecordType::A, RecordType::RRSIG, RecordType::NSEC],
    );
    chain
        .ds_wires
        .insert("host.sub.example.com".to_string(), nodata(host));

    let record = unsigned("host.sub.example.com", RecordType::A, vec![192, 0, 2, 7]);
    let answer = noerror(world.example.signed(vec![record]));
    let state = validate(
        &world,
        "host.sub.example.com",
        RecordType::A,
        answer,
        &chain,
        NOW,
    );
    assert_eq!(state, ValidationState::Secure);
}

#[test]
fn signed_cname_at_the_name_is_not_a_zone_cut() {
    let world = Hierarchy::new();
    let mut chain = world.chain();
    let cname = || {
        world.example.signed(vec![unsigned(
            "www.example.com",
            RecordType::CNAME,
            Domain::new("web.example.net").to_canonical_wire(),
        )])
    };
    chain
        .ds_wires
        .insert("www.example.com".to_string(), noerror(cname()));
    let state = validate(
        &world,
        "www.example.com",
        RecordType::CNAME,
        noerror(cname()),
        &chain,
        NOW,
    );
    assert_eq!(state, ValidationState::Secure);
}

#[test]
fn ds_query_is_answered_by_the_parent_zone() {
    let world = Hierarchy::new();
    let answer = noerror(world.com.signed(vec![world.example.ds()]));
    let state = validate(
        &world,
        "example.com",
        RecordType::DS,
        answer,
        &world.chain(),
        NOW,
    );
    assert_eq!(state, ValidationState::Secure);
}

#[test]
fn ds_with_only_unsupported_algorithms_is_insecure() {
    // RFC 4035 §5.2: algorithm 3 (DSA) is not implemented by this validator.
    let world = Hierarchy::new();
    let mut chain = world.chain();
    chain.dnskey_wires.remove("example.com");
    let ds = unsigned("example.com", RecordType::DS, world.example.ds_rdata(3));
    chain.ds_wires.insert(
        "example.com".to_string(),
        noerror(world.com.signed(vec![ds])),
    );
    let state = validate(
        &world,
        "www.example.com",
        RecordType::A,
        noerror(vec![www_a()]),
        &chain,
        NOW,
    );
    assert_eq!(state, ValidationState::Insecure);
}

#[test]
fn missing_chain_data_is_indeterminate() {
    let world = Hierarchy::new();
    let mut chain = world.chain_to_www();
    chain.ds_wires.remove("example.com");
    let answer = noerror(world.example.signed(vec![www_a()]));
    let state = validate(
        &world,
        "www.example.com",
        RecordType::A,
        answer,
        &chain,
        NOW,
    );
    assert_eq!(state, ValidationState::Indeterminate);
}

#[test]
fn failed_ds_lookup_is_indeterminate() {
    let world = Hierarchy::new();
    let mut chain = world.chain_to_www();
    chain.ds_wires.insert(
        "example.com".to_string(),
        response(ResponseCode::ServerFailure, vec![], vec![]),
    );
    let answer = noerror(world.example.signed(vec![www_a()]));
    let state = validate(
        &world,
        "www.example.com",
        RecordType::A,
        answer,
        &chain,
        NOW,
    );
    assert_eq!(state, ValidationState::Indeterminate);
}

#[test]
fn answer_without_the_queried_rrset_is_indeterminate() {
    // Negative answers need denial-of-existence checks this validator does not make.
    let world = Hierarchy::new();
    let state = validate(
        &world,
        "www.example.com",
        RecordType::A,
        nodata(vec![]),
        &world.chain_to_www(),
        NOW,
    );
    assert_eq!(state, ValidationState::Indeterminate);
}
