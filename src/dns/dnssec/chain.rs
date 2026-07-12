use std::collections::HashMap;
use std::sync::Arc;

use crate::dns::dns_message::wire::RawDnsWire;
use crate::dns::dns_message::{Domain, RecordType};
use crate::dns::resolver::Resolve;
use crate::server::store::{CacheUpdate, DnsStore, LookupResult};

use super::ValidationState;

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

    /// Fetches all DNSKEY and DS records for the zone chain rooted at `signer_zone`.
    ///
    /// Walks the chain (e.g. `"example.com"` → `"com"` → `"."`) and eagerly fetches
    /// DNSKEY and DS records at every level from the cache or upstream resolver.
    /// Every fetch targets a distinct zone/qtype pair, so none depends on another's
    /// result; they run concurrently to bound the added latency by the slowest
    /// single round trip rather than their sum.
    pub async fn fetch_chain(&self, signer_zone: &str) -> DnssecChainData {
        let zones = zone_chain(signer_zone);

        let dnskey_futs = zones.iter().map(|zone| async move {
            let wire = self.fetch_dnskey(zone).await?;
            Some((zone.clone(), wire))
        });
        // Root zone has no parent DS; skip DS fetch for ".".
        let ds_futs = zones
            .iter()
            .filter(|zone| zone.as_str() != ".")
            .map(|zone| async move {
                let wire = self.fetch_ds(zone).await?;
                Some((zone.clone(), wire))
            });

        let (dnskey_results, ds_results) = futures::future::join(
            futures::future::join_all(dnskey_futs),
            futures::future::join_all(ds_futs),
        )
        .await;

        let mut data = DnssecChainData::default();
        data.dnskey_wires
            .extend(dnskey_results.into_iter().flatten());
        data.ds_wires.extend(ds_results.into_iter().flatten());
        data
    }

    /// Returns the raw DNSKEY response wire for `zone` from store or upstream.
    async fn fetch_dnskey(&self, zone: &str) -> Option<Vec<u8>> {
        if let LookupResult::RawWire { wire, .. } = self.store.lookup(zone, RecordType::DNSKEY) {
            return Some(wire.as_ref().as_ref().to_vec());
        }
        let query = build_query(zone, RecordType::DNSKEY)?;
        let bytes = self.resolver.forward(&query).await.ok()?;
        self.store.update(CacheUpdate::Positive {
            qname: zone.to_string(),
            qtype: RecordType::DNSKEY,
            ttl_secs: Some(min_answer_ttl(&bytes, RecordType::DNSKEY).unwrap_or(FALLBACK_TTL_SECS)),
            wire: Arc::new(RawDnsWire::from_bytes(bytes.clone())),
            state: ValidationState::Indeterminate,
        });
        Some(bytes)
    }

    /// Returns the raw DS response wire for `zone` from store or upstream.
    async fn fetch_ds(&self, zone: &str) -> Option<Vec<u8>> {
        if let LookupResult::RawWire { wire, .. } = self.store.lookup(zone, RecordType::DS) {
            return Some(wire.as_ref().as_ref().to_vec());
        }
        let query = build_query(zone, RecordType::DS)?;
        let bytes = self.resolver.forward(&query).await.ok()?;
        self.store.update(CacheUpdate::Positive {
            qname: zone.to_string(),
            qtype: RecordType::DS,
            ttl_secs: Some(min_answer_ttl(&bytes, RecordType::DS).unwrap_or(FALLBACK_TTL_SECS)),
            wire: Arc::new(RawDnsWire::from_bytes(bytes.clone())),
            state: ValidationState::Indeterminate,
        });
        Some(bytes)
    }
}

/// TTL used when the upstream response's own TTL cannot be parsed.
const FALLBACK_TTL_SECS: u32 = 3600;

/// Returns the minimum TTL (RFC 2181 §5.2) among answer records of `qtype` in `wire`.
///
/// Caching by the shortest TTL in the set keeps the entry no longer valid than any
/// record it authoritatively covers, matching how DNS caches size an RRset's lifetime.
fn min_answer_ttl(wire: &[u8], qtype: RecordType) -> Option<u32> {
    let msg = crate::dns::dns_message::DnsMessage::from_bytes(wire).ok()?;
    msg.answers
        .iter()
        .filter(|rr| rr.record_type == qtype)
        .map(|rr| rr.ttl)
        .min()
}

/// Extracts the signer zone name from the first RRSIG record in the response.
///
/// Returns `None` when no RRSIG is found or the signer name cannot be parsed.
pub fn extract_signer_zone(response_wire: &[u8]) -> Option<String> {
    let msg = crate::dns::dns_message::DnsMessage::from_bytes(response_wire).ok()?;
    let rrsig_rr = msg
        .answers
        .iter()
        .find(|rr| rr.record_type == RecordType::RRSIG)?;
    let rrsig = super::rrsig::RrsigData::from_bytes(&rrsig_rr.rdata).ok()?;
    Domain::from_uncompressed_wire(rrsig.signer_name)
}

/// Builds the zone hierarchy from `zone` up to and including the root.
///
/// `"example.com"` → `["example.com", "com", "."]`
fn zone_chain(zone: &str) -> Vec<String> {
    let mut chain = Vec::new();
    let mut current = zone.trim_end_matches('.').to_string();
    if current.is_empty() {
        current = ".".to_string();
    }
    chain.push(current.clone());
    while current != "." {
        match Domain::new(&current).parent_zone() {
            None => break,
            Some(parent) => {
                chain.push(parent.clone());
                current = parent;
            }
        }
    }
    chain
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

    // Builds RRSIG rdata whose signer_name wire encodes `signer_zone`.
    fn rrsig_rdata(signer_zone: &str) -> Vec<u8> {
        let mut rdata = vec![0u8; 18];
        rdata[0] = 0x00;
        rdata[1] = 0x01; // type_covered = A
        rdata[2] = 8; // algorithm = RSASHA256
        rdata[3] = 2; // labels
        rdata[4..8].copy_from_slice(&300u32.to_be_bytes());
        rdata[8..12].copy_from_slice(&u32::MAX.to_be_bytes()); // sig_expiration = never
        rdata[12..16].copy_from_slice(&0u32.to_be_bytes()); // sig_inception = epoch
        rdata[16] = 0;
        rdata[17] = 1; // key_tag
        rdata.extend_from_slice(&Domain::new(signer_zone).to_canonical_wire());
        rdata
    }

    // Returns a response wire containing one RRSIG with the given signer zone.
    fn response_with_rrsig(signer_zone: &str) -> Vec<u8> {
        let name = Domain::new("test.example.com");
        let rrsig = DnsResourceRecord::new(
            name,
            RecordType::RRSIG,
            RecordClass::IN,
            300,
            rrsig_rdata(signer_zone),
        );
        let mut hdr = DnsHeader::new();
        hdr.query_response = true;
        hdr.answer_count = 1;
        DnsMessage {
            header: hdr,
            questions: vec![],
            answers: vec![rrsig],
            authority: vec![],
            additional: vec![],
        }
        .to_bytes()
    }

    // Minimal store seeded with a DNSKEY entry for `zone`.
    fn store_with_dnskey(zone: &str, wire: &[u8]) -> Arc<DnsStoreMemory<RealClock>> {
        let store = Arc::new(DnsStoreMemory::new());
        store.update(CacheUpdate::Positive {
            qname: zone.to_string(),
            qtype: RecordType::DNSKEY,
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
    fn zone_chain_single_label() {
        assert_eq!(zone_chain("com"), vec!["com", "."]);
    }

    #[test]
    fn zone_chain_two_labels() {
        assert_eq!(zone_chain("example.com"), vec!["example.com", "com", "."]);
    }

    #[test]
    fn zone_chain_root() {
        assert_eq!(zone_chain("."), vec!["."]);
    }

    #[test]
    fn zone_chain_strips_trailing_dot() {
        assert_eq!(zone_chain("example.com."), vec!["example.com", "com", "."]);
    }

    #[test]
    fn extract_signer_zone_returns_zone_from_rrsig() {
        let wire = response_with_rrsig("example.com");
        let zone = extract_signer_zone(&wire).expect("should extract signer zone");
        assert_eq!(zone, "example.com");
    }

    #[test]
    fn extract_signer_zone_no_rrsig_returns_none() {
        // A response with only an A record has no RRSIG.
        let name = Domain::new("example.com");
        let answer =
            DnsResourceRecord::new(name, RecordType::A, RecordClass::IN, 300, vec![1, 2, 3, 4]);
        let mut hdr = DnsHeader::new();
        hdr.query_response = true;
        hdr.answer_count = 1;
        let wire = DnsMessage {
            header: hdr,
            questions: vec![],
            answers: vec![answer],
            authority: vec![],
            additional: vec![],
        }
        .to_bytes();
        assert!(extract_signer_zone(&wire).is_none());
    }

    #[test]
    fn extract_signer_zone_empty_bytes_returns_none() {
        assert!(extract_signer_zone(&[]).is_none());
    }

    #[test]
    fn extract_signer_zone_truncated_rrsig_rdata_returns_none() {
        // RRSIG rdata shorter than the 18-byte fixed header cannot be parsed.
        let name = Domain::new("example.com");
        let rrsig = DnsResourceRecord::new(
            name,
            RecordType::RRSIG,
            RecordClass::IN,
            300,
            vec![0u8; 10], // too short to parse
        );
        let mut hdr = DnsHeader::new();
        hdr.query_response = true;
        hdr.answer_count = 1;
        let wire = DnsMessage {
            header: hdr,
            questions: vec![],
            answers: vec![rrsig],
            authority: vec![],
            additional: vec![],
        }
        .to_bytes();
        assert!(extract_signer_zone(&wire).is_none());
    }

    #[tokio::test]
    async fn fetch_chain_uses_store_for_dnskey_cache_hit() {
        // Store has a DNSKEY for "com"; a distinct resolver response proves the
        // store is used and the resolver is NOT called for that zone.
        let store_bytes = b"store-dnskey-data".to_vec();
        let resolver_bytes = b"resolver-dnskey-data".to_vec();

        let store = store_with_dnskey("com", &store_bytes);
        let resolver = FakeResolver::instant(resolver_bytes);
        let traverser = DnssecTraverser::new(Arc::clone(&resolver) as Arc<_>, Arc::clone(&store));

        let chain = traverser.fetch_chain("com").await;

        // Store data wins for "com".
        assert_eq!(
            chain
                .dnskey_wires
                .get("com")
                .expect("com DNSKEY must be present"),
            &store_bytes
        );
    }

    #[tokio::test]
    async fn fetch_chain_fetches_dnskey_from_upstream_on_miss() {
        let upstream_bytes = b"upstream-dnskey".to_vec();
        let store = Arc::new(DnsStoreMemory::<RealClock>::new());
        let resolver = FakeResolver::instant(upstream_bytes.clone());
        let traverser = DnssecTraverser::new(Arc::clone(&resolver) as Arc<_>, Arc::clone(&store));

        let chain = traverser.fetch_chain("com").await;

        // Both "com" and "." must be fetched from upstream.
        assert!(
            chain.dnskey_wires.contains_key("com"),
            "com DNSKEY must be in chain"
        );
        assert!(
            chain.dnskey_wires.contains_key("."),
            "root DNSKEY must be in chain"
        );
    }

    #[tokio::test]
    async fn fetch_chain_writes_upstream_dnskey_to_store() {
        let upstream_bytes = b"upstream-dnskey".to_vec();
        let store = Arc::new(DnsStoreMemory::<RealClock>::new());
        let resolver = FakeResolver::instant(upstream_bytes.clone());
        let traverser = DnssecTraverser::new(Arc::clone(&resolver) as Arc<_>, Arc::clone(&store));

        traverser.fetch_chain("com").await;

        // Fetched DNSKEY must be written to the store for future hits.
        assert!(
            matches!(
                store.lookup("com", RecordType::DNSKEY),
                LookupResult::RawWire { .. }
            ),
            "upstream DNSKEY must be cached in store"
        );
    }

    // Returns a response wire with one answer record of `qtype` carrying `ttl`.
    fn response_with_ttl(qtype: RecordType, ttl: u32) -> Vec<u8> {
        let name = Domain::new("com");
        let rr = DnsResourceRecord::new(name, qtype, RecordClass::IN, ttl, vec![0u8; 4]);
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

    #[tokio::test]
    async fn fetch_chain_caches_dnskey_with_upstream_ttl_not_fallback() {
        use crate::utils::time::{Clock, FakeClock};

        let upstream_bytes = response_with_ttl(RecordType::DNSKEY, 60);
        let clock = FakeClock::new(0);
        let store = Arc::new(DnsStoreMemory::with_config(
            crate::server::store::DnsStoreConfig {
                clock: clock.clone(),
                max_entries: 1024,
            },
        ));
        let resolver = FakeResolver::instant(upstream_bytes);
        let traverser = DnssecTraverser::new(Arc::clone(&resolver) as Arc<_>, Arc::clone(&store));

        traverser.fetch_chain("com").await;
        assert!(
            matches!(
                store.lookup("com", RecordType::DNSKEY),
                LookupResult::RawWire { .. }
            ),
            "entry must be present before its TTL elapses"
        );

        // Advance well past the upstream's 60s TTL but short of the 3600s fallback;
        // the entry must be gone, proving the real TTL (not the fallback) was used.
        clock.set(clock.now_unix_millis() + 120_000);
        assert!(
            matches!(store.lookup("com", RecordType::DNSKEY), LookupResult::Miss),
            "entry must have expired at the upstream's own TTL, not the 3600s fallback"
        );
    }

    #[tokio::test]
    async fn fetch_chain_root_zone_has_no_ds() {
        let store = Arc::new(DnsStoreMemory::<RealClock>::new());
        let resolver = FakeResolver::instant(b"any-bytes".to_vec());
        let traverser = DnssecTraverser::new(Arc::clone(&resolver) as Arc<_>, Arc::clone(&store));

        let chain = traverser.fetch_chain(".").await;

        // Root has no parent, so DS must never be fetched for ".".
        assert!(chain.ds_wires.is_empty(), "root zone must have no DS");
    }

    #[tokio::test]
    async fn fetch_chain_traverses_full_zone_chain() {
        let store = Arc::new(DnsStoreMemory::<RealClock>::new());
        let resolver = FakeResolver::instant(b"key-bytes".to_vec());
        let traverser = DnssecTraverser::new(Arc::clone(&resolver) as Arc<_>, Arc::clone(&store));

        let chain = traverser.fetch_chain("example.com").await;

        // DNSKEY must be fetched at every zone level.
        assert!(chain.dnskey_wires.contains_key("example.com"));
        assert!(chain.dnskey_wires.contains_key("com"));
        assert!(chain.dnskey_wires.contains_key("."));

        // DS must be fetched at every non-root level.
        assert!(chain.ds_wires.contains_key("example.com"));
        assert!(chain.ds_wires.contains_key("com"));
        assert!(!chain.ds_wires.contains_key("."), "root must have no DS");
    }
}
