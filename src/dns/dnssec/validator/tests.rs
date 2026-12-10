use super::*;
use crate::dns::dns_message::{DnsResourceRecord, ResponseCode};
use crate::test_support::signed_zone::{EXPIRATION, NOW, SignedZone, hashed, response, unsigned};

/// A signed hierarchy `.` → `com` → `example.com`, each with its own key.
struct Hierarchy {
    root: SignedZone,
    com: SignedZone,
    example: SignedZone,
}

impl Hierarchy {
    fn new() -> Self {
        Self {
            root: SignedZone::new("."),
            com: SignedZone::new("com"),
            example: SignedZone::new("example.com"),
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

fn noerror(answers: Vec<DnsResourceRecord>) -> Vec<u8> {
    response(ResponseCode::NoError, answers, vec![])
}

fn nodata(authority: Vec<DnsResourceRecord>) -> Vec<u8> {
    response(ResponseCode::NoError, vec![], authority)
}

fn www_a() -> DnsResourceRecord {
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
        EXPIRATION + 1,
    );
    assert_eq!(state, ValidationState::Bogus);
}

#[test]
fn root_keys_not_matching_the_trust_anchor_are_bogus() {
    let world = Hierarchy::new();
    let impostor = SignedZone::new(".");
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
    let impostor = SignedZone::new("example.com");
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
        &hashed("example.com", 0),
        &[0xff; 20],
        0,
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
/// the apex and one covering every other hash, with the given Opt-Out flag
/// and iteration count.
fn nsec3_closest_encloser_proof(world: &Hierarchy, opt_out: bool, iterations: u16) -> Vec<u8> {
    let mut authority = world.com.nsec3(
        &hashed("com", iterations),
        &[0xff; 20],
        iterations,
        false,
        &[RecordType::NS, RecordType::SOA, RecordType::DNSKEY],
    );
    authority.extend(
        world
            .com
            .nsec3(&[0x00; 20], &[0xff; 20], iterations, opt_out, &[]),
    );
    nodata(authority)
}

#[test]
fn nsec3_opt_out_span_over_delegation_is_insecure() {
    let world = Hierarchy::new();
    let mut chain = world.chain();
    chain.ds_wires.insert(
        "example.com".to_string(),
        nsec3_closest_encloser_proof(&world, true, 0),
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
        nsec3_closest_encloser_proof(&world, false, 0),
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

fn nxdomain(authority: Vec<DnsResourceRecord>) -> Vec<u8> {
    response(ResponseCode::NameError, vec![], authority)
}

fn a_record(owner: &str) -> DnsResourceRecord {
    unsigned(owner, RecordType::A, vec![192, 0, 2, 1])
}

fn alias(owner: &str, rtype: RecordType, target: &str) -> DnsResourceRecord {
    unsigned(owner, rtype, Domain::new(target).to_canonical_wire())
}

/// Returns `chain()` with `response` also standing in for the DS answer at
/// `name`, as the parent zone gives the same negative answer to both queries.
fn chain_with_ds(world: &Hierarchy, name: &str, response: &[u8]) -> DnssecChainData {
    let mut chain = world.chain();
    chain.ds_wires.insert(name.to_string(), response.to_vec());
    chain
}

/// Returns `example.com`'s NSEC3 records for a zone holding only its apex:
/// one matching the apex and one whose span covers every other hash.
fn apex_only_nsec3(world: &Hierarchy, opt_out: bool, iterations: u16) -> Vec<DnsResourceRecord> {
    let apex = hashed("example.com", iterations);
    let mut after_apex = apex.clone();
    *after_apex.last_mut().expect("hash is not empty") += 1;
    let mut records = world.example.nsec3(
        &apex,
        &after_apex,
        iterations,
        false,
        &[RecordType::NS, RecordType::SOA, RecordType::DNSKEY],
    );
    records.extend(
        world
            .example
            .nsec3(&after_apex, &apex, iterations, opt_out, &[]),
    );
    records
}

#[test]
fn nodata_without_a_denial_proof_is_bogus() {
    let world = Hierarchy::new();
    let state = validate(
        &world,
        "www.example.com",
        RecordType::A,
        nodata(vec![]),
        &world.chain_to_www(),
        NOW,
    );
    assert_eq!(state, ValidationState::Bogus);
}

#[test]
fn nodata_proven_by_the_names_nsec_is_secure() {
    let world = Hierarchy::new();
    let proof = world.example.nsec(
        "www.example.com",
        "zzz.example.com",
        &[RecordType::A, RecordType::RRSIG, RecordType::NSEC],
    );
    let state = validate(
        &world,
        "www.example.com",
        RecordType::AAAA,
        nodata(proof),
        &world.chain_to_www(),
        NOW,
    );
    assert_eq!(state, ValidationState::Secure);
}

#[test]
fn nodata_whose_nsec_lists_the_queried_type_is_bogus() {
    let world = Hierarchy::new();
    let proof = world.example.nsec(
        "www.example.com",
        "zzz.example.com",
        &[RecordType::A, RecordType::RRSIG, RecordType::NSEC],
    );
    let state = validate(
        &world,
        "www.example.com",
        RecordType::A,
        nodata(proof),
        &world.chain_to_www(),
        NOW,
    );
    assert_eq!(state, ValidationState::Bogus);
}

#[test]
fn nodata_from_another_zone_is_bogus() {
    let world = Hierarchy::new();
    let proof = world.com.nsec(
        "www.example.com",
        "zzz.example.com",
        &[RecordType::A, RecordType::RRSIG, RecordType::NSEC],
    );
    let state = validate(
        &world,
        "www.example.com",
        RecordType::AAAA,
        nodata(proof),
        &world.chain_to_www(),
        NOW,
    );
    assert_eq!(state, ValidationState::Bogus);
}

#[test]
fn nodata_at_an_empty_non_terminal_is_secure() {
    let world = Hierarchy::new();
    // `b.example.com` owns nothing, but `x.b.example.com` exists below it.
    let answer = nodata(world.example.nsec(
        "a.example.com",
        "x.b.example.com",
        &[RecordType::A, RecordType::RRSIG, RecordType::NSEC],
    ));
    let chain = chain_with_ds(&world, "b.example.com", &answer);
    let state = validate(&world, "b.example.com", RecordType::A, answer, &chain, NOW);
    assert_eq!(state, ValidationState::Secure);
}

#[test]
fn nxdomain_with_name_and_wildcard_covered_by_nsec_is_secure() {
    let world = Hierarchy::new();
    // One NSEC from the apex to `www` covers both `nope` and `*.example.com`.
    let answer = nxdomain(world.example.nsec(
        "example.com",
        "www.example.com",
        &[RecordType::NS, RecordType::SOA, RecordType::DNSKEY],
    ));
    let chain = chain_with_ds(&world, "nope.example.com", &answer);
    let state = validate(
        &world,
        "nope.example.com",
        RecordType::A,
        answer,
        &chain,
        NOW,
    );
    assert_eq!(state, ValidationState::Secure);
}

#[test]
fn nxdomain_without_wildcard_denial_is_bogus() {
    let world = Hierarchy::new();
    // Covers `xyz.example.com` but leaves `*.example.com` unaccounted for.
    let answer = nxdomain(world.example.nsec(
        "www.example.com",
        "zzz.example.com",
        &[RecordType::A, RecordType::RRSIG, RecordType::NSEC],
    ));
    let chain = chain_with_ds(&world, "xyz.example.com", &answer);
    let state = validate(
        &world,
        "xyz.example.com",
        RecordType::A,
        answer,
        &chain,
        NOW,
    );
    assert_eq!(state, ValidationState::Bogus);
}

/// Builds a NXDOMAIN for `x.alias.example.com` whose NSEC at
/// `alias.example.com` carries `types` and covers the name, together with the
/// signed DS answers the walk needs on the way.
fn nxdomain_below(world: &Hierarchy, types: &[RecordType]) -> (Vec<u8>, DnssecChainData) {
    let alias_nsec = world
        .example
        .nsec("alias.example.com", "zzz.example.com", types);
    let mut authority = alias_nsec.clone();
    authority.extend(world.example.nsec(
        "example.com",
        "alias.example.com",
        &[RecordType::NS, RecordType::SOA, RecordType::DNSKEY],
    ));
    let answer = nxdomain(authority);
    let mut chain = chain_with_ds(world, "x.alias.example.com", &answer);
    chain
        .ds_wires
        .insert("alias.example.com".to_string(), nodata(alias_nsec));
    (answer, chain)
}

#[test]
fn nxdomain_below_a_plain_name_is_secure() {
    let world = Hierarchy::new();
    let (answer, chain) = nxdomain_below(&world, &[RecordType::A]);
    let state = validate(
        &world,
        "x.alias.example.com",
        RecordType::A,
        answer,
        &chain,
        NOW,
    );
    assert_eq!(state, ValidationState::Secure);
}

#[test]
fn nsec_at_a_dname_cannot_deny_names_below_it() {
    // RFC 6840 §4.1: everything below a DNAME is redirected, so its NSEC says
    // nothing about those names.
    let world = Hierarchy::new();
    let (answer, chain) = nxdomain_below(&world, &[RecordType::DNAME]);
    let state = validate(
        &world,
        "x.alias.example.com",
        RecordType::A,
        answer,
        &chain,
        NOW,
    );
    assert_eq!(state, ValidationState::Bogus);
}

#[test]
fn nxdomain_with_nsec3_closest_encloser_proof_is_secure() {
    let world = Hierarchy::new();
    let answer = nxdomain(apex_only_nsec3(&world, false, 0));
    let chain = chain_with_ds(&world, "nope.example.com", &answer);
    let state = validate(
        &world,
        "nope.example.com",
        RecordType::A,
        answer,
        &chain,
        NOW,
    );
    assert_eq!(state, ValidationState::Secure);
}

#[test]
fn nxdomain_inside_an_nsec3_opt_out_span_is_insecure() {
    let world = Hierarchy::new();
    let answer = nxdomain(apex_only_nsec3(&world, true, 0));
    let chain = chain_with_ds(&world, "nope.example.com", &answer);
    let state = validate(
        &world,
        "nope.example.com",
        RecordType::A,
        answer,
        &chain,
        NOW,
    );
    assert_eq!(state, ValidationState::Insecure);
}

/// Returns `example.com`'s NSEC at its wildcard, which also proves that no
/// name between `*.example.com` and `zzz.example.com` exists.
fn wildcard_nsec(world: &Hierarchy) -> Vec<DnsResourceRecord> {
    world.example.nsec(
        "*.example.com",
        "zzz.example.com",
        &[RecordType::A, RecordType::RRSIG, RecordType::NSEC],
    )
}

#[test]
fn wildcard_expansion_with_nsec_proof_is_secure() {
    let world = Hierarchy::new();
    let answers = world
        .example
        .expanded(vec![a_record("*.example.com")], "foo.example.com");
    let answer = response(ResponseCode::NoError, answers, wildcard_nsec(&world));
    let chain = chain_with_ds(&world, "foo.example.com", &nodata(wildcard_nsec(&world)));
    let state = validate(
        &world,
        "foo.example.com",
        RecordType::A,
        answer,
        &chain,
        NOW,
    );
    assert_eq!(state, ValidationState::Secure);
}

#[test]
fn wildcard_expansion_with_nsec3_proof_is_secure() {
    let world = Hierarchy::new();
    let answers = world
        .example
        .expanded(vec![a_record("*.example.com")], "foo.example.com");
    let answer = response(
        ResponseCode::NoError,
        answers,
        apex_only_nsec3(&world, false, 0),
    );
    let chain = chain_with_ds(&world, "foo.example.com", &nodata(wildcard_nsec(&world)));
    let state = validate(
        &world,
        "foo.example.com",
        RecordType::A,
        answer,
        &chain,
        NOW,
    );
    assert_eq!(state, ValidationState::Secure);
}

#[test]
fn wildcard_expansion_without_proof_is_bogus() {
    // Without the proof, a wildcard answer could be hiding a real name.
    let world = Hierarchy::new();
    let answers = world
        .example
        .expanded(vec![a_record("*.example.com")], "foo.example.com");
    let chain = chain_with_ds(&world, "foo.example.com", &nodata(wildcard_nsec(&world)));
    let state = validate(
        &world,
        "foo.example.com",
        RecordType::A,
        noerror(answers),
        &chain,
        NOW,
    );
    assert_eq!(state, ValidationState::Bogus);
}

#[test]
fn wildcard_nodata_is_secure() {
    let world = Hierarchy::new();
    let answer = nodata(wildcard_nsec(&world));
    let chain = chain_with_ds(&world, "foo.example.com", &answer);
    let state = validate(
        &world,
        "foo.example.com",
        RecordType::AAAA,
        answer,
        &chain,
        NOW,
    );
    assert_eq!(state, ValidationState::Secure);
}

/// Returns `chain_to_www()` plus com's proof that `cdn.com`, an alias target
/// in another zone, is a plain name in `com`, or an unsigned delegation when
/// `delegated` is set.
fn chain_to_cdn(world: &Hierarchy, delegated: bool) -> DnssecChainData {
    let mut chain = world.chain_to_www();
    let types: &[RecordType] = if delegated {
        &[RecordType::NS, RecordType::RRSIG, RecordType::NSEC]
    } else {
        &[RecordType::A, RecordType::RRSIG, RecordType::NSEC]
    };
    let proof = world.com.nsec("cdn.com", "example.com", types);
    chain.ds_wires.insert("cdn.com".to_string(), nodata(proof));
    chain
}

fn www_to_cdn() -> DnsResourceRecord {
    alias("www.example.com", RecordType::CNAME, "cdn.com")
}

#[test]
fn cname_into_another_signed_zone_is_secure() {
    let world = Hierarchy::new();
    let mut answers = world.example.signed(vec![www_to_cdn()]);
    answers.extend(world.com.signed(vec![a_record("cdn.com")]));
    let state = validate(
        &world,
        "www.example.com",
        RecordType::A,
        noerror(answers),
        &chain_to_cdn(&world, false),
        NOW,
    );
    assert_eq!(state, ValidationState::Secure);
}

#[test]
fn unsigned_cname_in_a_signed_zone_is_bogus() {
    let world = Hierarchy::new();
    let mut answers = vec![www_to_cdn()];
    answers.extend(world.com.signed(vec![a_record("cdn.com")]));
    let state = validate(
        &world,
        "www.example.com",
        RecordType::A,
        noerror(answers),
        &chain_to_cdn(&world, false),
        NOW,
    );
    assert_eq!(state, ValidationState::Bogus);
}

#[test]
fn unsigned_cname_target_in_a_signed_zone_is_bogus() {
    let world = Hierarchy::new();
    let mut answers = world.example.signed(vec![www_to_cdn()]);
    answers.push(a_record("cdn.com"));
    let state = validate(
        &world,
        "www.example.com",
        RecordType::A,
        noerror(answers),
        &chain_to_cdn(&world, false),
        NOW,
    );
    assert_eq!(state, ValidationState::Bogus);
}

#[test]
fn cname_into_an_unsigned_zone_is_insecure() {
    let world = Hierarchy::new();
    let mut answers = world.example.signed(vec![www_to_cdn()]);
    answers.push(a_record("cdn.com"));
    let state = validate(
        &world,
        "www.example.com",
        RecordType::A,
        noerror(answers),
        &chain_to_cdn(&world, true),
        NOW,
    );
    assert_eq!(state, ValidationState::Insecure);
}

#[test]
fn cname_to_a_name_proven_absent_is_secure() {
    let world = Hierarchy::new();
    let answers = world.example.signed(vec![alias(
        "www.example.com",
        RecordType::CNAME,
        "nope.example.com",
    )]);
    let denial = world.example.nsec(
        "example.com",
        "www.example.com",
        &[RecordType::NS, RecordType::SOA, RecordType::DNSKEY],
    );
    let mut chain = world.chain_to_www();
    chain
        .ds_wires
        .insert("nope.example.com".to_string(), nxdomain(denial.clone()));
    let state = validate(
        &world,
        "www.example.com",
        RecordType::A,
        response(ResponseCode::NameError, answers, denial),
        &chain,
        NOW,
    );
    assert_eq!(state, ValidationState::Secure);
}

/// Builds the answer to `www.old.example.com` A through a DNAME from
/// `old.example.com` to `example.com`, with the chain it needs. `sign_dname`
/// decides whether the DNAME carries its signature, and `cname_target` is where
/// the accompanying unsigned CNAME points.
fn dname_answer(
    world: &Hierarchy,
    sign_dname: bool,
    cname_target: &str,
) -> (Vec<u8>, DnssecChainData) {
    let dname = alias("old.example.com", RecordType::DNAME, "example.com");
    let mut answers = if sign_dname {
        world.example.signed(vec![dname])
    } else {
        vec![dname]
    };
    answers.push(alias(
        "www.old.example.com",
        RecordType::CNAME,
        cname_target,
    ));
    answers.extend(world.example.signed(vec![www_a()]));

    let mut chain = world.chain_to_www();
    let old = world.example.nsec(
        "old.example.com",
        "www.example.com",
        &[RecordType::DNAME, RecordType::RRSIG, RecordType::NSEC],
    );
    chain
        .ds_wires
        .insert("old.example.com".to_string(), nodata(old));
    chain.ds_wires.insert(
        "www.old.example.com".to_string(),
        noerror(world.example.signed(vec![alias(
            "old.example.com",
            RecordType::DNAME,
            "example.com",
        )])),
    );
    (noerror(answers), chain)
}

#[test]
fn signed_dname_vouches_for_its_synthesized_cname() {
    let world = Hierarchy::new();
    let (answer, chain) = dname_answer(&world, true, "www.example.com");
    let state = validate(
        &world,
        "www.old.example.com",
        RecordType::A,
        answer,
        &chain,
        NOW,
    );
    assert_eq!(state, ValidationState::Secure);
}

#[test]
fn unsigned_dname_is_bogus() {
    let world = Hierarchy::new();
    let (answer, chain) = dname_answer(&world, false, "www.example.com");
    let state = validate(
        &world,
        "www.old.example.com",
        RecordType::A,
        answer,
        &chain,
        NOW,
    );
    assert_eq!(state, ValidationState::Bogus);
}

#[test]
fn cname_that_disagrees_with_its_dname_is_bogus() {
    // The DNAME is signed, but the unsigned CNAME next to it points elsewhere.
    let world = Hierarchy::new();
    let (answer, chain) = dname_answer(&world, true, "evil.example.com");
    let state = validate(
        &world,
        "www.old.example.com",
        RecordType::A,
        answer,
        &chain,
        NOW,
    );
    assert_eq!(state, ValidationState::Bogus);
}

#[test]
fn cname_loop_is_indeterminate() {
    let world = Hierarchy::new();
    let mut answers = world.example.signed(vec![alias(
        "www.example.com",
        RecordType::CNAME,
        "zzz.example.com",
    )]);
    answers.extend(world.example.signed(vec![alias(
        "zzz.example.com",
        RecordType::CNAME,
        "www.example.com",
    )]));
    let state = validate(
        &world,
        "www.example.com",
        RecordType::A,
        noerror(answers),
        &world.chain_to_www(),
        NOW,
    );
    assert_eq!(state, ValidationState::Indeterminate);
}

#[test]
fn any_query_is_indeterminate() {
    // RFC 8482 lets a server return any subset for ANY, so completeness cannot be proven.
    let world = Hierarchy::new();
    let answer = noerror(world.example.signed(vec![www_a()]));
    let state = validate(
        &world,
        "www.example.com",
        RecordType::ANY,
        answer,
        &world.chain_to_www(),
        NOW,
    );
    assert_eq!(state, ValidationState::Indeterminate);
}

/// Validates an NXDOMAIN answer for `nope.example.com` whose proof is
/// `example.com`'s apex-only NSEC3 chain at `iterations`.
fn validate_nsec3_nxdomain(iterations: u16) -> ValidationState {
    let world = Hierarchy::new();
    let answer = nxdomain(apex_only_nsec3(&world, false, iterations));
    let chain = chain_with_ds(&world, "nope.example.com", &answer);
    validate(
        &world,
        "nope.example.com",
        RecordType::A,
        answer,
        &chain,
        NOW,
    )
}

#[test]
fn nsec3_at_the_iteration_limit_is_checked() {
    assert_eq!(validate_nsec3_nxdomain(150), ValidationState::Secure);
}

#[test]
fn nsec3_above_the_iteration_limit_is_insecure() {
    // RFC 9276 §3.2: such a zone is treated as unsigned rather than hashed.
    assert_eq!(validate_nsec3_nxdomain(151), ValidationState::Insecure);
}

#[test]
fn delegation_proven_by_costly_nsec3_is_insecure() {
    let world = Hierarchy::new();
    let mut chain = world.chain();
    chain.ds_wires.insert(
        "example.com".to_string(),
        nsec3_closest_encloser_proof(&world, false, 500),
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
fn nsec_owned_outside_the_zone_is_ignored() {
    // An NSEC at `com` reaching into example.com would prove `nope` and the
    // wildcard absent, but example.com's key cannot speak for its parent's name.
    let world = Hierarchy::new();
    let answer = nxdomain(world.example.nsec("com", "zzz.example.com", &[]));
    let chain = chain_with_ds(&world, "nope.example.com", &answer);
    let state = validate(
        &world,
        "nope.example.com",
        RecordType::A,
        answer,
        &chain,
        NOW,
    );
    assert_eq!(state, ValidationState::Bogus);
}

/// Validates `www.example.com A` signed once, behind `failing` RRSIGs that
/// name the right key but carry broken signatures.
fn validate_behind_failing_signatures(failing: usize) -> ValidationState {
    let world = Hierarchy::new();
    let mut answers = world.example.signed(vec![www_a()]);
    let rrsig = answers.pop().expect("signed RRset ends with its RRSIG");
    let mut broken = rrsig.clone();
    *broken.rdata.last_mut().expect("RRSIG has a signature") ^= 0xff;
    answers.extend(std::iter::repeat_n(broken, failing));
    answers.push(rrsig);
    validate(
        &world,
        "www.example.com",
        RecordType::A,
        noerror(answers),
        &world.chain_to_www(),
        NOW,
    )
}

#[test]
fn signature_within_the_check_budget_verifies() {
    assert_eq!(
        validate_behind_failing_signatures(7),
        ValidationState::Secure
    );
}

#[test]
fn signatures_past_the_check_budget_are_bogus() {
    // CVE-2023-50387: the number of public-key operations per RRset is capped.
    assert_eq!(
        validate_behind_failing_signatures(8),
        ValidationState::Bogus
    );
}
