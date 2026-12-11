use std::collections::HashMap;
use std::sync::Arc;

use crate::dns::dns_message::wire::RawDnsWire;
use crate::dns::dns_message::{DnsMessage, Domain, RecordType};
use crate::dns::resolver::Resolve;
use crate::server::store::{CacheUpdate, DnsStore, LookupResult};

use super::ValidationState;
use super::alias::AliasChain;

/// Pre-fetched DNSKEY and DS records needed for DNSSEC chain verification.
///
/// Built by [`DnssecTraverser`] before passing to [`super::validator::DnssecValidator`].
/// Keys are zone names without trailing dot (e.g. `"example.com"`, `"."` for root).
#[derive(Default)]
pub struct DnssecChainData {
    /// zone → raw wire bytes of the upstream DNSKEY response
    pub dnskey_wires: HashMap<String, Vec<u8>>,
    /// zone → raw wire bytes of the upstream DS response
    pub ds_wires: HashMap<String, Vec<u8>>,
}

/// Fetches the DNSKEY/DS records required for DNSSEC chain verification.
///
/// Responsible for all DNS I/O in the DNSSEC validation path.
/// The cryptographic verification itself is handled by [`super::validator::DnssecValidator`].
pub struct DnssecTraverser<R: Resolve, S: DnsStore> {
    resolver: Arc<R>,
    store: Arc<S>,
}

impl<R: Resolve, S: DnsStore> Clone for DnssecTraverser<R, S> {
    fn clone(&self) -> Self {
        Self {
            resolver: Arc::clone(&self.resolver),
            store: Arc::clone(&self.store),
        }
    }
}

impl<R: Resolve, S: DnsStore> DnssecTraverser<R, S> {
    pub fn new(resolver: Arc<R>, store: Arc<S>) -> Self {
        Self { resolver, store }
    }

    /// Fetches what a validator needs to judge `response_wire`, the answer to a
    /// `qname`/`qtype` query.
    ///
    /// That is the root DNSKEY, the DS response for every name returned by
    /// [`answer_cut_candidates`], and the DNSKEY of every one of those names
    /// that turns out to have DS records. The answer alone cannot say which zone
    /// it came from, because an unsigned answer names no signer, so every
    /// ancestor is asked. Each round of fetches runs concurrently, which bounds
    /// the added latency by two round trips on a cold cache.
    pub async fn fetch_chain(
        &self,
        qname: &str,
        qtype: RecordType,
        response_wire: &[u8],
    ) -> DnssecChainData {
        let mut names = answer_cut_candidates(qname, qtype, response_wire);
        // Every candidate costs an upstream DS query, and a client picks how
        // many labels its query name has. Names past the limit get no chain
        // data, which leaves their answers Indeterminate.
        names.truncate(MAX_CUT_CANDIDATES);

        let ds_futs = names.iter().map(|name| async move {
            let wire = self.fetch(name, RecordType::DS).await?;
            Some((name.clone(), wire))
        });
        let (root_dnskey, ds_wires) = futures::future::join(
            self.fetch(".", RecordType::DNSKEY),
            futures::future::join_all(ds_futs),
        )
        .await;
        let ds_wires: HashMap<String, Vec<u8>> = ds_wires.into_iter().flatten().collect();

        // Only a name with DS records starts a signed child zone, so only those
        // zones have keys worth fetching.
        let dnskey_futs = names
            .iter()
            .filter(|name| {
                ds_wires
                    .get(name.as_str())
                    .is_some_and(|wire| has_answer_of_type(wire, RecordType::DS))
            })
            .map(|name| async move {
                let wire = self.fetch(name, RecordType::DNSKEY).await?;
                Some((name.clone(), wire))
            });
        let mut dnskey_wires: HashMap<String, Vec<u8>> = futures::future::join_all(dnskey_futs)
            .await
            .into_iter()
            .flatten()
            .collect();
        if let Some(wire) = root_dnskey {
            dnskey_wires.insert(".".to_string(), wire);
        }

        DnssecChainData {
            dnskey_wires,
            ds_wires,
        }
    }

    /// Returns the raw response wire for `name`/`qtype` from the store or upstream.
    ///
    /// Negative answers are kept too: a DS NODATA response carries the proof that
    /// a delegation is unsigned, which the validator needs as much as a positive one.
    async fn fetch(&self, name: &str, qtype: RecordType) -> Option<Vec<u8>> {
        if let LookupResult::RawWire { wire, .. } = self.store.lookup(name, qtype) {
            return Some(wire.as_ref().as_ref().to_vec());
        }
        let query = build_query(name, qtype)?;
        let bytes = self.resolver.forward(&query).await.ok()?;
        self.store.update(CacheUpdate::Positive {
            qname: name.to_string(),
            qtype,
            ttl_secs: Some(cache_ttl(&bytes, qtype).unwrap_or(FALLBACK_TTL_SECS)),
            wire: Arc::new(RawDnsWire::from_bytes(bytes.clone())),
            state: ValidationState::Indeterminate,
        });
        Some(bytes)
    }
}

/// The most DS lookups one answer may trigger. It fits a reverse lookup in
/// `ip6.arpa`, the deepest name in common use at 34 labels below the root.
const MAX_CUT_CANDIDATES: usize = 40;

/// TTL used when the upstream response's own TTL cannot be parsed.
const FALLBACK_TTL_SECS: u32 = 3600;

/// Returns how long `wire`, an answer to a `qtype` query, may be cached.
///
/// A positive answer lives as long as its shortest `qtype` record (RFC 2181
/// §5.2). A negative answer lives as long as the SOA in its authority section
/// allows (RFC 2308 §5), which is the lesser of the SOA's own TTL and its
/// MINIMUM field.
fn cache_ttl(wire: &[u8], qtype: RecordType) -> Option<u32> {
    let msg = DnsMessage::from_bytes(wire).ok()?;
    let positive = msg
        .answers
        .iter()
        .filter(|rr| rr.record_type == qtype)
        .map(|rr| rr.ttl)
        .min();
    positive.or_else(|| {
        let soa = msg
            .authority
            .iter()
            .find(|rr| rr.record_type == RecordType::SOA)?;
        // MINIMUM is the last fixed-size field of SOA rdata (RFC 1035 §3.3.13).
        let minimum = soa
            .rdata
            .last_chunk::<4>()
            .map(|b| u32::from_be_bytes(*b))?;
        Some(soa.ttl.min(minimum))
    })
}

fn has_answer_of_type(wire: &[u8], qtype: RecordType) -> bool {
    DnsMessage::from_bytes(wire)
        .is_ok_and(|msg| msg.answers.iter().any(|rr| rr.record_type == qtype))
}

/// Lists the cut candidates of every name the answer in `response_wire` visits
/// on its CNAME and DNAME chain from `qname`, each name once.
///
/// Every redirection can lead into another zone, and the validator checks each
/// step with the keys of its own zone. An unparseable response yields the
/// candidates of `qname` alone.
fn answer_cut_candidates(qname: &str, qtype: RecordType, response_wire: &[u8]) -> Vec<String> {
    let Ok(response) = DnsMessage::from_bytes(response_wire) else {
        return cut_candidates(qname, qtype);
    };
    let chain = AliasChain::follow(qname, qtype, &response.answers);
    let mut names: Vec<String> = Vec::new();
    for name in chain.names().filter_map(Domain::from_uncompressed_wire) {
        for candidate in cut_candidates(&name, qtype) {
            if !names.contains(&candidate) {
                names.push(candidate);
            }
        }
    }
    names
}

/// Lists, from the top down, the names at which a zone cut could separate the
/// root from the zone that answers `qname`/`qtype`, in lowercase without a
/// trailing dot.
///
/// These are every ancestor of `qname` below the root, plus `qname` itself.
/// A DS RRset lives on the parent side of its cut, so for a DS query `qname`
/// itself is left out: the parent zone is the one that answers.
///
/// `"www.example.com"`, A → `["com", "example.com", "www.example.com"]`
pub(super) fn cut_candidates(qname: &str, qtype: RecordType) -> Vec<String> {
    let qname = qname.trim_end_matches('.').to_ascii_lowercase();
    if qname.is_empty() {
        return Vec::new();
    }
    let mut names: Vec<String> = std::iter::successors(Some(qname.as_str()), |name| {
        name.split_once('.').map(|(_, parent)| parent)
    })
    .map(str::to_string)
    .collect();
    names.reverse();
    if qtype == RecordType::DS {
        names.pop();
    }
    names
}

/// Builds a minimal DNS query wire for `zone` and `qtype` with EDNS DO=1.
///
/// Includes an OPT RR with DO=1 (RFC 6891 §6.1.3, RFC 4035 §3.2.1) so that
/// the upstream returns RRSIG records needed for local DNSSEC chain validation.
pub(super) fn build_query(zone: &str, qtype: RecordType) -> Option<Vec<u8>> {
    let name_wire = Domain::new(zone).to_canonical_wire();
    let mut pkt = Vec::with_capacity(12 + name_wire.len() + 4 + 11);

    // Header: TXID=1, RD=1, QDCOUNT=1, ARCOUNT=1 (for the OPT RR).
    pkt.extend_from_slice(&[
        0x00, 0x01, // TXID
        0x01, 0x00, // flags: RD=1
        0x00, 0x01, // QDCOUNT=1
        0x00, 0x00, // ANCOUNT=0
        0x00, 0x00, // NSCOUNT=0
        0x00, 0x01, // ARCOUNT=1
    ]);
    pkt.extend_from_slice(&name_wire);
    pkt.extend_from_slice(&qtype.to_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN

    // EDNS OPT RR (RFC 6891 §6.1):
    //   NAME     = 0x00        (root label, empty owner)
    //   TYPE     = 0x0029      (OPT = 41)
    //   CLASS    = 0x1000      (UDP payload size = 4096)
    //   TTL      = 0x00008000  (extended RCODE=0, version=0, DO=1)
    //     The 32-bit TTL encodes [ext-rcode(8)][version(8)][flags(16)].
    //     DO is bit 15 of flags → flags = 0x8000.
    //   RDLENGTH = 0x0000
    pkt.extend_from_slice(&[
        0x00, // root label
        0x00, 0x29, // TYPE OPT
        0x10, 0x00, // CLASS = 4096
        0x00, 0x00, 0x80, 0x00, // TTL: DO=1
        0x00, 0x00, // RDLENGTH=0
    ]);

    Some(pkt)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::dns::dns_message::wire::RawDnsWire;
    use crate::dns::dns_message::{
        DnsHeader, DnsMessage, DnsResourceRecord, Domain, RecordClass, RecordType,
    };
    use crate::dns::dnssec::ValidationState;
    use crate::dns::resolver::FakeResolver;
    use crate::server::store::{CacheUpdate, DnsStoreMemory};
    use crate::utils::time::RealClock;

    // Minimal store seeded with an entry for `name`/`qtype`.
    fn store_with(name: &str, qtype: RecordType, wire: &[u8]) -> Arc<DnsStoreMemory<RealClock>> {
        let store = Arc::new(DnsStoreMemory::new());
        store.update(CacheUpdate::Positive {
            qname: name.to_string(),
            qtype,
            wire: Arc::new(RawDnsWire::from_bytes(wire.to_vec())),
            ttl_secs: Some(3600),
            state: ValidationState::Indeterminate,
        });
        store
    }

    fn arcount(pkt: &[u8]) -> u16 {
        u16::from_be_bytes([pkt[10], pkt[11]])
    }

    fn rd_flag(pkt: &[u8]) -> bool {
        pkt[2] & 0x01 != 0
    }

    fn skip_name(pkt: &[u8], mut pos: usize) -> usize {
        while pos < pkt.len() {
            if pkt[pos] & 0xC0 == 0xC0 {
                return pos + 2;
            }
            let len = pkt[pos] as usize;
            pos += 1;
            if len == 0 {
                break;
            }
            pos += len;
        }
        pos
    }

    fn find_opt_ttl(pkt: &[u8]) -> Option<[u8; 4]> {
        if pkt.len() < 12 {
            return None;
        }
        let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
        let mut pos = 12;
        for _ in 0..qdcount {
            pos = skip_name(pkt, pos);
            pos += 4;
        }
        while pos < pkt.len() {
            pos = skip_name(pkt, pos);
            if pos + 10 > pkt.len() {
                break;
            }
            let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
            if rtype == 41 {
                return Some([pkt[pos + 4], pkt[pos + 5], pkt[pos + 6], pkt[pos + 7]]);
            }
            let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
            pos += 10 + rdlen;
        }
        None
    }

    #[test]
    fn build_query_sets_rd_flag() {
        let pkt = build_query("example.com", RecordType::DNSKEY).unwrap();
        assert!(
            rd_flag(&pkt),
            "RD must be set so the upstream performs recursion"
        );
    }

    #[test]
    fn build_query_includes_opt_rr() {
        let pkt = build_query("example.com", RecordType::DNSKEY).unwrap();
        assert_eq!(arcount(&pkt), 1, "ARCOUNT must be 1 for the OPT RR");
        assert!(find_opt_ttl(&pkt).is_some(), "an OPT RR must be present");
    }

    #[test]
    fn build_query_sets_do_bit() {
        let pkt = build_query("example.com", RecordType::DNSKEY).unwrap();
        let ttl = find_opt_ttl(&pkt).expect("OPT RR must be present");
        assert_ne!(ttl[2] & 0x80, 0, "DO bit must be set");
    }

    #[test]
    fn build_query_dnskey_includes_opt() {
        let pkt = build_query("example.com", RecordType::DNSKEY).unwrap();
        assert!(find_opt_ttl(&pkt).is_some());
    }

    #[test]
    fn build_query_ds_includes_opt() {
        let pkt = build_query("example.com", RecordType::DS).unwrap();
        assert!(find_opt_ttl(&pkt).is_some());
    }

    #[test]
    fn cut_candidates_lists_every_ancestor_below_root_top_down() {
        assert_eq!(
            cut_candidates("www.example.com", RecordType::A),
            vec!["com", "example.com", "www.example.com"]
        );
    }

    #[test]
    fn cut_candidates_leaves_out_qname_for_ds() {
        assert_eq!(cut_candidates("example.com", RecordType::DS), vec!["com"]);
    }

    #[test]
    fn cut_candidates_normalizes_case_and_trailing_dot() {
        assert_eq!(
            cut_candidates("Example.COM.", RecordType::A),
            vec!["com", "example.com"]
        );
    }

    #[test]
    fn cut_candidates_is_empty_for_root() {
        assert!(cut_candidates(".", RecordType::DNSKEY).is_empty());
    }

    #[test]
    fn answer_cut_candidates_include_every_alias_target() {
        let cname = DnsResourceRecord::new(
            Domain::new("www.example.com"),
            RecordType::CNAME,
            RecordClass::IN,
            300,
            Domain::new("cdn.example.net").to_canonical_wire(),
        );
        let mut hdr = DnsHeader::new();
        hdr.query_response = true;
        hdr.answer_count = 1;
        let response = DnsMessage {
            header: hdr,
            questions: vec![],
            answers: vec![cname],
            authority: vec![],
            additional: vec![],
        }
        .to_bytes();
        assert_eq!(
            answer_cut_candidates("www.example.com", RecordType::A, &response),
            vec![
                "com",
                "example.com",
                "www.example.com",
                "net",
                "example.net",
                "cdn.example.net"
            ]
        );
    }

    #[test]
    fn answer_cut_candidates_fall_back_to_the_query_name() {
        assert_eq!(
            answer_cut_candidates("example.com", RecordType::A, b"garbage"),
            vec!["com", "example.com"]
        );
    }

    // Returns a response wire with one answer record of `qtype` at `name` carrying `ttl`.
    fn response_with_answer(name: &str, qtype: RecordType, ttl: u32) -> Vec<u8> {
        let rr =
            DnsResourceRecord::new(Domain::new(name), qtype, RecordClass::IN, ttl, vec![0u8; 4]);
        let mut hdr = DnsHeader::new();
        hdr.query_response = true;
        hdr.answer_count = 1;
        DnsMessage {
            header: hdr,
            questions: vec![],
            answers: vec![rr],
            authority: vec![],
            additional: vec![],
        }
        .to_bytes()
    }

    // Returns a NODATA response wire whose authority SOA has the given TTL and MINIMUM.
    fn nodata_with_soa(soa_ttl: u32, minimum: u32) -> Vec<u8> {
        let mut rdata = Domain::new("a.root-servers.net").to_canonical_wire();
        rdata.extend_from_slice(&Domain::new("nstld.verisign-grs.com").to_canonical_wire());
        for field in [1u32, 1800, 900, 604800, minimum] {
            rdata.extend_from_slice(&field.to_be_bytes());
        }
        let soa = DnsResourceRecord::new(
            Domain::new("."),
            RecordType::SOA,
            RecordClass::IN,
            soa_ttl,
            rdata,
        );
        let mut hdr = DnsHeader::new();
        hdr.query_response = true;
        hdr.authority_count = 1;
        DnsMessage {
            header: hdr,
            questions: vec![],
            answers: vec![],
            authority: vec![soa],
            additional: vec![],
        }
        .to_bytes()
    }

    fn fake_clock_store() -> (
        crate::utils::time::FakeClock,
        Arc<DnsStoreMemory<crate::utils::time::FakeClock>>,
    ) {
        let clock = crate::utils::time::FakeClock::new(0);
        let store = Arc::new(DnsStoreMemory::with_config(
            crate::server::store::DnsStoreConfig {
                clock: clock.clone(),
                max_bytes: 1024 * 1024,
            },
        ));
        (clock, store)
    }

    #[tokio::test]
    async fn fetch_chain_uses_store_on_cache_hit() {
        // A distinct resolver response proves the stored DS for "com" wins and
        // the resolver is not asked for it.
        let store_bytes = b"store-ds-data".to_vec();
        let store = store_with("com", RecordType::DS, &store_bytes);
        let resolver = FakeResolver::instant(b"resolver-data".to_vec());
        let traverser = DnssecTraverser::new(Arc::clone(&resolver) as Arc<_>, Arc::clone(&store));

        let chain = traverser
            .fetch_chain("example.com", RecordType::A, &[])
            .await;

        assert_eq!(chain.ds_wires.get("com"), Some(&store_bytes));
    }

    #[tokio::test]
    async fn fetch_chain_asks_ds_for_every_ancestor() {
        let store = Arc::new(DnsStoreMemory::<RealClock>::new());
        let resolver = FakeResolver::instant(b"unparseable".to_vec());
        let traverser = DnssecTraverser::new(Arc::clone(&resolver) as Arc<_>, Arc::clone(&store));

        let chain = traverser
            .fetch_chain("www.example.com", RecordType::A, &[])
            .await;

        let mut ds_names: Vec<_> = chain.ds_wires.keys().cloned().collect();
        ds_names.sort();
        assert_eq!(ds_names, vec!["com", "example.com", "www.example.com"]);
        assert!(
            chain.dnskey_wires.contains_key("."),
            "root DNSKEY must be fetched"
        );
    }

    #[tokio::test]
    async fn fetch_chain_limits_ds_lookups_for_deep_names() {
        let store = Arc::new(DnsStoreMemory::<RealClock>::new());
        let resolver = FakeResolver::instant(b"unparseable".to_vec());
        let traverser = DnssecTraverser::new(Arc::clone(&resolver) as Arc<_>, Arc::clone(&store));
        let qname = format!("{}example.com", "a.".repeat(60));

        let chain = traverser.fetch_chain(&qname, RecordType::A, &[]).await;

        assert_eq!(chain.ds_wires.len(), MAX_CUT_CANDIDATES);
        assert!(chain.ds_wires.contains_key("com"));
    }

    #[tokio::test]
    async fn fetch_chain_skips_child_dnskey_without_ds() {
        // With no DS record in any answer, no child zone is signed, so only the
        // root DNSKEY is worth fetching.
        let store = Arc::new(DnsStoreMemory::<RealClock>::new());
        let resolver = FakeResolver::instant(nodata_with_soa(3600, 3600));
        let traverser = DnssecTraverser::new(Arc::clone(&resolver) as Arc<_>, Arc::clone(&store));

        let chain = traverser
            .fetch_chain("example.com", RecordType::A, &[])
            .await;

        assert_eq!(chain.dnskey_wires.keys().collect::<Vec<_>>(), vec!["."]);
    }

    #[tokio::test]
    async fn fetch_chain_fetches_child_dnskey_when_ds_present() {
        let store = Arc::new(DnsStoreMemory::<RealClock>::new());
        let resolver = FakeResolver::instant(response_with_answer("com", RecordType::DS, 300));
        let traverser = DnssecTraverser::new(Arc::clone(&resolver) as Arc<_>, Arc::clone(&store));

        let chain = traverser
            .fetch_chain("example.com", RecordType::A, &[])
            .await;

        assert!(chain.dnskey_wires.contains_key("."));
        assert!(chain.dnskey_wires.contains_key("com"));
        assert!(chain.dnskey_wires.contains_key("example.com"));
    }

    #[tokio::test]
    async fn fetch_chain_writes_upstream_responses_to_store() {
        let store = Arc::new(DnsStoreMemory::<RealClock>::new());
        let resolver = FakeResolver::instant(b"upstream".to_vec());
        let traverser = DnssecTraverser::new(Arc::clone(&resolver) as Arc<_>, Arc::clone(&store));

        traverser.fetch_chain("com", RecordType::A, &[]).await;

        assert!(matches!(
            store.lookup("com", RecordType::DS),
            LookupResult::RawWire { .. }
        ));
        assert!(matches!(
            store.lookup(".", RecordType::DNSKEY),
            LookupResult::RawWire { .. }
        ));
    }

    #[tokio::test]
    async fn fetch_chain_caches_positive_answer_with_its_own_ttl() {
        use crate::utils::time::Clock;

        let (clock, store) = fake_clock_store();
        let resolver = FakeResolver::instant(response_with_answer("com", RecordType::DS, 60));
        let traverser = DnssecTraverser::new(Arc::clone(&resolver) as Arc<_>, Arc::clone(&store));

        traverser.fetch_chain("com", RecordType::A, &[]).await;
        assert!(matches!(
            store.lookup("com", RecordType::DS),
            LookupResult::RawWire { .. }
        ));

        // Past the answer's 60s TTL but short of the 3600s fallback.
        clock.set(clock.now_unix_millis() + 120_000);
        assert!(matches!(
            store.lookup("com", RecordType::DS),
            LookupResult::Miss
        ));
    }

    #[tokio::test]
    async fn fetch_chain_caches_negative_answer_with_soa_minimum() {
        use crate::utils::time::Clock;

        let (clock, store) = fake_clock_store();
        let resolver = FakeResolver::instant(nodata_with_soa(600, 30));
        let traverser = DnssecTraverser::new(Arc::clone(&resolver) as Arc<_>, Arc::clone(&store));

        traverser.fetch_chain("com", RecordType::A, &[]).await;
        assert!(matches!(
            store.lookup("com", RecordType::DS),
            LookupResult::RawWire { .. }
        ));

        // RFC 2308 §5: the lesser of the SOA TTL (600s) and MINIMUM (30s) applies.
        clock.set(clock.now_unix_millis() + 60_000);
        assert!(matches!(
            store.lookup("com", RecordType::DS),
            LookupResult::Miss
        ));
    }

    #[tokio::test]
    async fn fetch_chain_for_root_fetches_only_root_dnskey() {
        let store = Arc::new(DnsStoreMemory::<RealClock>::new());
        let resolver = FakeResolver::instant(b"any-bytes".to_vec());
        let traverser = DnssecTraverser::new(Arc::clone(&resolver) as Arc<_>, Arc::clone(&store));

        let chain = traverser.fetch_chain(".", RecordType::NS, &[]).await;

        assert!(chain.ds_wires.is_empty(), "root has no parent to hold a DS");
        assert!(chain.dnskey_wires.contains_key("."));
    }
}
