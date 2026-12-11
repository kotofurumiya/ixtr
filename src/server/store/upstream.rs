//! Upstream response cache write: parses an upstream DNS response and populates
//! the store via [`CacheUpdate`].
//!
//! Extracted from the old `DnsStore::write_from_upstream_validated` default method so that
//! it is testable without a real store implementation, and to keep the trait minimal.

use std::fmt;
use std::sync::Arc;

use crate::dns::dns_message::{
    DnsMessage, DnsQuestion, MAX_TTL, RecordClass, RecordType, ResponseCode, wire::RawDnsWire,
};
use crate::dns::dnssec::ValidationState;

use super::dns_store::{CacheUpdate, DnsStore};

/// Longest time a positive upstream answer stays in the cache. RFC 2181 §8
/// lets an implementation cap received TTLs at a local maximum; one day keeps
/// an answer with an inflated TTL from occupying the cache indefinitely.
const MAX_POSITIVE_RETENTION_SECS: u32 = 86_400;

/// Longest time a negative upstream answer stays in the cache. RFC 2308 §5
/// names one to three hours as a sensible maximum for negative caching.
const MAX_NEGATIVE_RETENTION_SECS: u32 = 10_800;

/// Returns how long, in seconds, to keep a record received with `ttl`.
///
/// A TTL with the most significant bit set counts as zero (RFC 2181 §8: the
/// TTL is an unsigned value of at most 2^31 - 1), and any other TTL is capped
/// at `max_secs`.
fn retention_secs(ttl: u32, max_secs: u32) -> u32 {
    if ttl > MAX_TTL { 0 } else { ttl.min(max_secs) }
}

/// Error returned by [`write_upstream_to_cache`].
#[derive(Debug)]
pub enum StoreWriteError {
    /// Upstream response question section does not match the original query (anti-poisoning).
    QuestionMismatch { expected: String, got: String },
    /// An answer record's owner name falls outside the queried name set (anti-poisoning).
    AnswerNameMismatch { qname: String, answer_name: String },
}

impl fmt::Display for StoreWriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::QuestionMismatch { expected, got } => write!(
                f,
                "upstream response question mismatch, discarding (expected {expected}, got {got})"
            ),
            Self::AnswerNameMismatch { qname, answer_name } => write!(
                f,
                "upstream answer name outside queried name set, discarding (query {qname}, answer {answer_name})"
            ),
        }
    }
}

/// Parses an upstream response and writes cache entries via `store.update()`.
///
/// Positive responses store wire bytes with the given `state`. Negative responses
/// (NXDOMAIN / NODATA) are cached with the supplied state as well, but only when
/// their Authority section carries a SOA record (RFC 2308 §5). A NOERROR
/// response whose Answer section has no data for the question counts as NODATA,
/// whatever other records it carries.
///
/// Returns `Err(StoreWriteError::QuestionMismatch)` when the upstream response's question
/// section does not match `orig_questions`, or `Err(StoreWriteError::AnswerNameMismatch)`
/// when an answer's owner name falls outside the queried names; the caller is responsible
/// for logging. Unparseable responses are silently ignored (returns `Ok`).
pub fn write_upstream_to_cache<S: DnsStore>(
    store: &S,
    upstream_bytes: &[u8],
    orig_questions: &[DnsQuestion],
    state: ValidationState,
    cache_positive_ttl_override: Option<u32>,
    cache_negative_ttl_override: Option<u32>,
) -> Result<(), StoreWriteError> {
    let Ok(mut msg) = DnsMessage::from_bytes(upstream_bytes) else {
        return Ok(());
    };

    // Reject mismatched question sections before any write (anti-poisoning).
    if msg.questions.len() != orig_questions.len()
        || msg
            .questions
            .iter()
            .zip(orig_questions.iter())
            .any(|(up_q, orig_q)| {
                up_q.name != orig_q.name
                    || up_q.record_type != orig_q.record_type
                    || up_q.record_class != orig_q.record_class
            })
    {
        return Err(StoreWriteError::QuestionMismatch {
            expected: orig_questions
                .iter()
                .map(|q| format!("{}/{:?}", q.name, q.record_type))
                .collect::<Vec<_>>()
                .join(","),
            got: msg
                .questions
                .iter()
                .map(|q| format!("{}/{:?}", q.name, q.record_type))
                .collect::<Vec<_>>()
                .join(","),
        });
    }

    // The store is keyed by name and type alone and serves class IN queries
    // only, so an answer in any other class is passed to the client but never
    // written where an IN query would find it.
    if msg
        .questions
        .iter()
        .any(|q| q.record_class != RecordClass::IN)
    {
        return Ok(());
    }

    // Reject responses where answer records have names outside the queried name
    // set (answer section poisoning). We only apply this when the answer section
    // contains no CNAME records; CNAME chains introduce targets that are not
    // in the original question set, which would require target decoding to
    // validate correctly. Responses with CNAMEs are already guarded by the
    // question-section check above.
    let has_cname = msg
        .answers
        .iter()
        .any(|rr| rr.record_type == RecordType::CNAME);
    if !has_cname {
        let valid: std::collections::HashSet<String> = msg
            .questions
            .iter()
            .map(|q| q.name.to_string().to_ascii_lowercase())
            .collect();
        for rr in &msg.answers {
            if !valid.contains(&rr.name.to_string().to_ascii_lowercase()) {
                return Err(StoreWriteError::AnswerNameMismatch {
                    qname: msg
                        .questions
                        .iter()
                        .map(|q| q.name.to_string())
                        .collect::<Vec<_>>()
                        .join(","),
                    answer_name: rr.name.to_string(),
                });
            }
        }
    }

    // Strip OPT before caching: OPT is transport metadata added per-response on cache hits.
    // Strip AD before caching: it is re-applied from ValidationState on cache hits,
    // ensuring the AD decision is driven by the authoritative state rather than raw bytes.
    msg.strip_opt();
    let mut raw = RawDnsWire::from_bytes(msg.to_bytes());
    raw.clear_authentic_data();
    let wire = Arc::new(raw);
    // RFC 2308 §5: a negative answer without a SOA in the Authority section
    // gives no bound on how long it holds, so it is passed to the client but
    // not cached. The operator override sets the retention of cacheable
    // negative answers and does not make other ones cacheable.
    let neg_ttl = wire.negative_ttl().map(|soa_ttl| {
        cache_negative_ttl_override
            .unwrap_or_else(|| retention_secs(soa_ttl, MAX_NEGATIVE_RETENTION_SECS))
    });
    let answers_all = msg.questions.iter().all(|q| msg.answers_question(q));

    match msg.header.response_code {
        // NXDOMAIN: cache a name-level negative entry for each questioned domain.
        // Pass the upstream wire so Authority (NSEC/NSEC3 + SOA) is preserved for cache hits.
        ResponseCode::NameError => {
            let Some(neg_ttl) = neg_ttl else {
                return Ok(());
            };
            for q in &msg.questions {
                store.update(CacheUpdate::Nxdomain {
                    qname: q.name.to_string(),
                    wire: Some(Arc::clone(&wire)),
                    ttl_secs: Some(neg_ttl),
                    state,
                });
            }
        }
        // Positive response: store raw wire bytes keyed by (qname, qtype) with state.
        ResponseCode::NoError if answers_all => {
            let min_ttl = cache_positive_ttl_override.unwrap_or_else(|| {
                msg.answers
                    .iter()
                    .map(|r| retention_secs(r.ttl, MAX_POSITIVE_RETENTION_SECS))
                    .min()
                    .unwrap_or(0)
            });
            for q in &msg.questions {
                store.update(CacheUpdate::Positive {
                    qname: q.name.to_string(),
                    qtype: q.record_type,
                    wire: Arc::clone(&wire),
                    ttl_secs: Some(min_ttl),
                    state,
                });
            }
        }
        // NODATA: NOERROR with no data for the question. Cache a type-level
        // negative entry, keeping the upstream wire for its NSEC/NSEC3 proof as
        // NXDOMAIN does.
        ResponseCode::NoError => {
            let Some(neg_ttl) = neg_ttl else {
                return Ok(());
            };
            for q in &msg.questions {
                store.update(CacheUpdate::Nodata {
                    qname: q.name.to_string(),
                    qtype: q.record_type,
                    wire: Some(Arc::clone(&wire)),
                    ttl_secs: Some(neg_ttl),
                    state,
                });
            }
        }
        _ => {}
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::dns_message::{
        DnsHeader, DnsMessage, DnsQuestion, DnsResourceRecord, Domain, RecordClass, RecordType,
    };
    use crate::server::store::dns_store::{DnsStoreConfig, DnsStoreMemory, LookupResult};
    use crate::utils::time::FakeClock;

    fn make_query_questions(name: &str, qtype: RecordType) -> Vec<DnsQuestion> {
        let domain = Domain::new(name);
        vec![DnsQuestion {
            size: domain.wire_len() + 4,
            name: domain,
            record_type: qtype,
            record_class: RecordClass::IN,
        }]
    }

    fn build_positive_response(name: &str, qtype: RecordType, rdata: &[u8]) -> Vec<u8> {
        let domain = Domain::new(name);
        let question = DnsQuestion {
            size: domain.wire_len() + 4,
            name: domain.clone(),
            record_type: qtype,
            record_class: RecordClass::IN,
        };
        let answer = DnsResourceRecord::new(domain, qtype, RecordClass::IN, 300, rdata.to_vec());
        let mut header = DnsHeader::new();
        header.query_response = true;
        header.question_count = 1;
        header.answer_count = 1;
        DnsMessage {
            header,
            questions: vec![question],
            answers: vec![answer],
            authority: vec![],
            additional: vec![],
        }
        .to_bytes()
    }

    /// SOA record for example.com whose own TTL and MINIMUM field are both
    /// `ttl`, so a negative answer carrying it may be cached for `ttl` seconds.
    fn soa_record(ttl: u32) -> DnsResourceRecord {
        let mut rdata = vec![0x00u8, 0x00];
        for field in [1, 3_600, 600, 86_400, ttl] {
            rdata.extend_from_slice(&u32::to_be_bytes(field));
        }
        DnsResourceRecord::new(
            Domain::new("example.com"),
            RecordType::SOA,
            RecordClass::IN,
            ttl,
            rdata,
        )
    }

    fn build_nxdomain_response(name: &str, qtype: RecordType) -> Vec<u8> {
        let domain = Domain::new(name);
        let question = DnsQuestion {
            size: domain.wire_len() + 4,
            name: domain,
            record_type: qtype,
            record_class: RecordClass::IN,
        };
        let mut header = DnsHeader::new();
        header.query_response = true;
        header.question_count = 1;
        header.response_code = crate::dns::dns_message::ResponseCode::NameError;
        header.authority_count = 1;
        DnsMessage {
            header,
            questions: vec![question],
            answers: vec![],
            authority: vec![soa_record(60)],
            additional: vec![],
        }
        .to_bytes()
    }

    #[test]
    fn write_upstream_to_cache_stores_positive_response() {
        let store = DnsStoreMemory::new();
        let questions = make_query_questions("example.com", RecordType::A);
        let upstream = build_positive_response("example.com", RecordType::A, &[1, 2, 3, 4]);

        write_upstream_to_cache(
            &store,
            &upstream,
            &questions,
            ValidationState::Secure,
            None,
            None,
        )
        .unwrap();

        let LookupResult::RawWire { state, .. } = store.lookup("example.com", RecordType::A) else {
            panic!("expected RawWire after write");
        };
        assert_eq!(state, ValidationState::Secure);
    }

    #[test]
    fn write_upstream_to_cache_stores_nxdomain() {
        let store = DnsStoreMemory::new();
        let questions = make_query_questions("gone.example.com", RecordType::A);
        let upstream = build_nxdomain_response("gone.example.com", RecordType::A);

        write_upstream_to_cache(
            &store,
            &upstream,
            &questions,
            ValidationState::Indeterminate,
            None,
            None,
        )
        .unwrap();

        assert!(matches!(
            store.lookup("gone.example.com", RecordType::A),
            LookupResult::Nxdomain { .. }
        ));
    }

    #[test]
    fn write_upstream_to_cache_rejects_question_mismatch() {
        let store = DnsStoreMemory::new();
        let orig_questions = make_query_questions("expected.com", RecordType::A);
        // Build a response for a different name.
        let upstream = build_positive_response("attacker.com", RecordType::A, &[1, 2, 3, 4]);

        let result = write_upstream_to_cache(
            &store,
            &upstream,
            &orig_questions,
            ValidationState::Indeterminate,
            None,
            None,
        );
        assert!(
            matches!(result, Err(StoreWriteError::QuestionMismatch { .. })),
            "mismatched question must be rejected"
        );
        assert!(matches!(
            store.lookup("expected.com", RecordType::A),
            LookupResult::Miss
        ));
    }

    #[test]
    fn write_upstream_ad_zero_with_local_indeterminate_does_not_promote() {
        // upstream AD=0, local Indeterminate → must remain Indeterminate in the cache.
        let store = DnsStoreMemory::new();
        let questions = make_query_questions("example.com", RecordType::A);
        let upstream = build_positive_response("example.com", RecordType::A, &[1, 2, 3, 4]);

        write_upstream_to_cache(
            &store,
            &upstream,
            &questions,
            ValidationState::Indeterminate,
            None,
            None,
        )
        .unwrap();

        let LookupResult::RawWire { state, .. } = store.lookup("example.com", RecordType::A) else {
            panic!("expected RawWire");
        };
        assert_eq!(state, ValidationState::Indeterminate);
    }

    fn build_nodata_response(name: &str, qtype: RecordType) -> Vec<u8> {
        let domain = Domain::new(name);
        let question = DnsQuestion {
            size: domain.wire_len() + 4,
            name: domain,
            record_type: qtype,
            record_class: RecordClass::IN,
        };
        let mut header = DnsHeader::new();
        header.query_response = true;
        header.question_count = 1;
        header.authority_count = 1;
        DnsMessage {
            header,
            questions: vec![question],
            answers: vec![],
            authority: vec![soa_record(60)],
            additional: vec![],
        }
        .to_bytes()
    }

    #[test]
    fn positive_ttl_override_controls_cache_retention() {
        let clock = FakeClock::new(0);
        let store = DnsStoreMemory::with_config(DnsStoreConfig {
            clock: clock.clone(),
            max_bytes: 1024 * 1024,
        });
        let questions = make_query_questions("example.com", RecordType::A);
        // Record has TTL=300 in the wire, but we override cache retention to 10s.
        let upstream = build_positive_response("example.com", RecordType::A, &[1, 2, 3, 4]);

        write_upstream_to_cache(
            &store,
            &upstream,
            &questions,
            ValidationState::Indeterminate,
            Some(10),
            None,
        )
        .unwrap();

        // Still live just before expiry.
        clock.set(9_999);
        assert!(
            matches!(
                store.lookup("example.com", RecordType::A),
                LookupResult::RawWire { .. }
            ),
            "entry must be live before override TTL elapses"
        );

        // Expired at exactly the override boundary.
        clock.set(10_000);
        assert!(
            matches!(
                store.lookup("example.com", RecordType::A),
                LookupResult::Miss
            ),
            "entry must expire at override TTL, not at the record TTL"
        );
    }

    #[test]
    fn negative_ttl_override_controls_nxdomain_retention() {
        let clock = FakeClock::new(0);
        let store = DnsStoreMemory::with_config(DnsStoreConfig {
            clock: clock.clone(),
            max_bytes: 1024 * 1024,
        });
        let questions = make_query_questions("gone.example.com", RecordType::A);
        // The SOA allows 60s without an override. We override to 5s.
        let upstream = build_nxdomain_response("gone.example.com", RecordType::A);

        write_upstream_to_cache(
            &store,
            &upstream,
            &questions,
            ValidationState::Indeterminate,
            None,
            Some(5),
        )
        .unwrap();

        // Still live just before expiry.
        clock.set(4_999);
        assert!(
            matches!(
                store.lookup("gone.example.com", RecordType::A),
                LookupResult::Nxdomain { .. }
            ),
            "NXDOMAIN must be live before override TTL elapses"
        );

        // Expired at the override boundary, not at the SOA-derived 60s.
        clock.set(5_000);
        assert!(
            matches!(
                store.lookup("gone.example.com", RecordType::A),
                LookupResult::Miss
            ),
            "NXDOMAIN must expire at override TTL, not at the SOA-derived TTL"
        );
    }

    #[test]
    fn negative_ttl_override_controls_nodata_retention() {
        let clock = FakeClock::new(0);
        let store = DnsStoreMemory::with_config(DnsStoreConfig {
            clock: clock.clone(),
            max_bytes: 1024 * 1024,
        });
        let questions = make_query_questions("example.com", RecordType::AAAA);
        // NODATA response (NOERROR, no answers). Override cache retention to 7s.
        let upstream = build_nodata_response("example.com", RecordType::AAAA);

        write_upstream_to_cache(
            &store,
            &upstream,
            &questions,
            ValidationState::Indeterminate,
            None,
            Some(7),
        )
        .unwrap();

        clock.set(6_999);
        assert!(
            matches!(
                store.lookup("example.com", RecordType::AAAA),
                LookupResult::Nodata { .. }
            ),
            "NODATA must be live before override TTL elapses"
        );

        clock.set(7_000);
        assert!(
            matches!(
                store.lookup("example.com", RecordType::AAAA),
                LookupResult::Miss
            ),
            "NODATA must expire at override TTL"
        );
    }

    // positive_ttl_override is set to 5s; negative responses must still use
    // the SOA-derived TTL (60s) because the overrides are independent.
    #[test]
    fn positive_ttl_override_does_not_affect_negative_retention() {
        let clock = FakeClock::new(0);
        let store = DnsStoreMemory::with_config(DnsStoreConfig {
            clock: clock.clone(),
            max_bytes: 1024 * 1024,
        });
        let questions = make_query_questions("gone.example.com", RecordType::A);
        let upstream = build_nxdomain_response("gone.example.com", RecordType::A);

        write_upstream_to_cache(
            &store,
            &upstream,
            &questions,
            ValidationState::Indeterminate,
            Some(5),
            None,
        )
        .unwrap();

        // Well past the positive override (5s) but before the SOA-derived TTL (60s).
        clock.set(5_000);
        assert!(
            matches!(
                store.lookup("gone.example.com", RecordType::A),
                LookupResult::Nxdomain { .. }
            ),
            "NXDOMAIN must not be affected by the positive TTL override"
        );
    }

    // negative_ttl_override is set to 5s; positive responses must still use
    // the record TTL (300s) because the overrides are independent.
    #[test]
    fn negative_ttl_override_does_not_affect_positive_retention() {
        let clock = FakeClock::new(0);
        let store = DnsStoreMemory::with_config(DnsStoreConfig {
            clock: clock.clone(),
            max_bytes: 1024 * 1024,
        });
        let questions = make_query_questions("example.com", RecordType::A);
        // Record TTL in the wire is 300s.
        let upstream = build_positive_response("example.com", RecordType::A, &[1, 2, 3, 4]);

        write_upstream_to_cache(
            &store,
            &upstream,
            &questions,
            ValidationState::Indeterminate,
            None,
            Some(5),
        )
        .unwrap();

        // Well past the negative override (5s) but before the record TTL (300s).
        clock.set(5_000);
        assert!(
            matches!(
                store.lookup("example.com", RecordType::A),
                LookupResult::RawWire { .. }
            ),
            "positive entry must not be affected by the negative TTL override"
        );
    }

    /// Writes `upstream` for `name`/A with no overrides, on a store whose clock
    /// starts at zero.
    fn cache_without_overrides(
        name: &str,
        upstream: DnsMessage,
    ) -> (DnsStoreMemory<FakeClock>, FakeClock) {
        let clock = FakeClock::new(0);
        let store = DnsStoreMemory::with_config(DnsStoreConfig {
            clock: clock.clone(),
            max_bytes: 1024 * 1024,
        });
        write_upstream_to_cache(
            &store,
            &upstream.to_bytes(),
            &make_query_questions(name, RecordType::A),
            ValidationState::Indeterminate,
            None,
            None,
        )
        .unwrap();
        (store, clock)
    }

    fn positive_response_with_ttl(name: &str, ttl: u32) -> DnsMessage {
        let bytes = build_positive_response(name, RecordType::A, &[1, 2, 3, 4]);
        let mut msg = DnsMessage::from_bytes(&bytes).unwrap();
        msg.answers[0].ttl = ttl;
        msg
    }

    #[test]
    fn positive_retention_is_capped_at_one_day() {
        let (store, clock) = cache_without_overrides(
            "long.example.com",
            positive_response_with_ttl("long.example.com", 0x7FFF_FFFF),
        );

        clock.set(u64::from(MAX_POSITIVE_RETENTION_SECS) * 1_000 - 1);
        assert!(matches!(
            store.lookup("long.example.com", RecordType::A),
            LookupResult::RawWire { .. }
        ));
        clock.set(u64::from(MAX_POSITIVE_RETENTION_SECS) * 1_000);
        assert!(matches!(
            store.lookup("long.example.com", RecordType::A),
            LookupResult::Miss
        ));
    }

    #[test]
    fn positive_ttl_with_top_bit_set_is_not_retained() {
        let (store, _clock) = cache_without_overrides(
            "signbit.example.com",
            positive_response_with_ttl("signbit.example.com", 0xFFFF_FFFF),
        );

        assert!(matches!(
            store.lookup("signbit.example.com", RecordType::A),
            LookupResult::Miss
        ));
    }

    #[test]
    fn negative_retention_is_capped_at_three_hours() {
        let name = "gone-long.example.com";
        let bytes = build_nxdomain_response(name, RecordType::A);
        let mut msg = DnsMessage::from_bytes(&bytes).unwrap();
        // One week in both the SOA TTL and MINIMUM (RFC 2308 §5 takes the
        // smaller of the two).
        msg.authority = vec![soa_record(604_800)];
        let (store, clock) = cache_without_overrides(name, msg);

        clock.set(u64::from(MAX_NEGATIVE_RETENTION_SECS) * 1_000 - 1);
        assert!(!matches!(
            store.lookup(name, RecordType::A),
            LookupResult::Miss
        ));
        clock.set(u64::from(MAX_NEGATIVE_RETENTION_SECS) * 1_000);
        assert!(matches!(
            store.lookup(name, RecordType::A),
            LookupResult::Miss
        ));
    }

    #[test]
    fn answer_in_another_class_is_not_cached() {
        let store = DnsStoreMemory::new();
        let mut upstream = DnsMessage::from_bytes(&build_positive_response(
            "chaos.example.com",
            RecordType::A,
            &[1, 2, 3, 4],
        ))
        .unwrap();
        upstream.questions[0].record_class = RecordClass::CH;
        upstream.answers[0].record_class = RecordClass::CH;
        let mut questions = make_query_questions("chaos.example.com", RecordType::A);
        questions[0].record_class = RecordClass::CH;

        write_upstream_to_cache(
            &store,
            &upstream.to_bytes(),
            &questions,
            ValidationState::Indeterminate,
            None,
            None,
        )
        .unwrap();

        assert!(matches!(
            store.lookup("chaos.example.com", RecordType::A),
            LookupResult::Miss
        ));
    }

    /// Writes `upstream` for `name`/A on a fresh store and returns what a
    /// lookup of `name`/A then finds.
    fn lookup_after_write(name: &str, upstream: &DnsMessage) -> LookupResult {
        let store = DnsStoreMemory::new();
        write_upstream_to_cache(
            &store,
            &upstream.to_bytes(),
            &make_query_questions(name, RecordType::A),
            ValidationState::Indeterminate,
            None,
            Some(30),
        )
        .unwrap();
        // The store keys entries by the name's presentation form, which is
        // empty for the root.
        store.lookup(&Domain::new(name).to_string(), RecordType::A)
    }

    // RFC 2308 §5: a negative answer without a SOA is not cached, even when
    // the operator sets a negative TTL override.
    #[test]
    fn negative_answer_without_soa_is_not_cached() {
        let name = "nosoa.example.com";
        for bytes in [
            build_nxdomain_response(name, RecordType::A),
            build_nodata_response(name, RecordType::A),
        ] {
            let mut msg = DnsMessage::from_bytes(&bytes).unwrap();
            msg.authority.clear();
            msg.header.authority_count = 0;
            assert!(matches!(lookup_after_write(name, &msg), LookupResult::Miss));
        }
    }

    /// NOERROR answer to `.`/A whose Answer section holds only an RRSIG over
    /// an A RRset it does not contain.
    fn orphan_rrsig_response() -> DnsMessage {
        let mut msg = DnsMessage::from_bytes(&build_nodata_response(".", RecordType::A)).unwrap();
        let mut rrsig = vec![0x00, 0x01, 8, 0];
        rrsig.extend_from_slice(&[0; 14]);
        rrsig.push(0x00);
        rrsig.extend_from_slice(&[0xAB; 64]);
        msg.answers = vec![DnsResourceRecord::new(
            Domain::new("."),
            RecordType::RRSIG,
            RecordClass::IN,
            300,
            rrsig,
        )];
        msg.header.answer_count = 1;
        msg
    }

    // RFC 2308 §2.2: records in the Answer section that carry no data for the
    // question leave the response a NODATA answer.
    #[test]
    fn answer_without_queried_type_is_cached_as_nodata() {
        assert!(matches!(
            lookup_after_write(".", &orphan_rrsig_response()),
            LookupResult::Nodata { .. }
        ));
    }

    #[test]
    fn answer_without_queried_type_and_soa_is_not_cached() {
        let mut msg = orphan_rrsig_response();
        msg.authority.clear();
        msg.header.authority_count = 0;
        assert!(matches!(lookup_after_write(".", &msg), LookupResult::Miss));
    }

    #[test]
    fn cname_answer_is_cached_as_positive() {
        let name = "alias.example.com";
        let mut msg =
            DnsMessage::from_bytes(&build_positive_response(name, RecordType::A, &[1, 2, 3, 4]))
                .unwrap();
        msg.answers = vec![DnsResourceRecord::new(
            Domain::new(name),
            RecordType::CNAME,
            RecordClass::IN,
            300,
            Domain::new("target.example.com").to_qname_full(),
        )];
        assert!(matches!(
            lookup_after_write(name, &msg),
            LookupResult::RawWire { .. }
        ));
    }
}
