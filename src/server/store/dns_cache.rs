//! Wire-format DNS cache: stores upstream responses as raw [`RawDnsWire`] bytes,
//! avoiding any serialization/deserialization cost on cache hits.
//!
//! Reading a cached entry returns the raw bytes unchanged. Transaction-ID patching
//! and other per-response mutations are the responsibility of the caller - this
//! module is concerned only with storage, lookup, and TTL expiry.
//!
//! # Concurrency and capacity
//!
//! Entries live in a [`ClockCache`] keyed by lowercased name, so reads take
//! a shared lock on one shard and writes block only that shard. The cache is
//! bounded by the bytes of the answers it holds and evicts the names read
//! least recently once over budget. Entries without an expiry are this
//! server's own records and are never evicted.
//!
//! Lookups lowercase the name into a stack buffer: a hit allocates nothing.
//!
//! An NXDOMAIN entry shadows any type-level entries for the same name (RFC 2308 §2.1).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::dns::dns_message::{DnsResourceRecord, RecordType, wire::RawDnsWire};
use crate::dns::dnssec::ValidationState;
use crate::utils::container::{ClockCache, Weighted};
use crate::utils::time::{Clock, RealClock};

/// What a cache entry answers with.
#[derive(Debug)]
enum CachedAnswer {
    /// Successful positive response stored verbatim as raw wire bytes.
    Positive {
        wire: Arc<RawDnsWire>,
        /// `wire` without DNSSEC proof records; see [`LookupResult::RawWire::without_proof`].
        without_proof: Option<Arc<RawDnsWire>>,
        state: ValidationState,
    },
    /// NXDOMAIN: the queried name does not exist (RFC 2308 §2.1).
    ///
    /// The upstream wire (including Authority NSEC/NSEC3 + SOA) is preserved so that
    /// cache hits can return RFC 4035 §3.2.1 compliant denial-of-existence proof.
    Nxdomain {
        wire: Option<Arc<RawDnsWire>>,
        state: ValidationState,
    },
    /// NODATA: the name exists but has no records of the queried type (RFC 2308 §2.2).
    ///
    /// Like [`CachedAnswer::Nxdomain`], the upstream wire is preserved so that cache
    /// hits keep their denial-of-existence proof and validation state.
    Nodata {
        wire: Option<Arc<RawDnsWire>>,
        state: ValidationState,
    },
}

/// A single cache entry: an answer and how long it stays valid.
///
/// The map-level distinction (nxdomain map vs. typed map) is enforced by the
/// insertion path, not by the type itself.
#[derive(Debug)]
struct CacheEntry {
    answer: CachedAnswer,
    /// Absolute expiry as milliseconds since Unix epoch. `None` pins the entry permanently.
    expires_at: Option<u64>,
    /// When this entry was inserted, milliseconds since Unix epoch. Used to compute
    /// how much of the original TTL has already elapsed on a cache hit (RFC 1035 §3.2.1).
    stored_at: u64,
    /// Set by the first lookup told to prefetch this entry, so that one entry
    /// triggers at most one refresh however often it is read.
    prefetch_claimed: AtomicBool,
}

/// Shortest TTL, in milliseconds, worth refreshing ahead of expiry. A popular
/// answer that lives only a few seconds would be fetched again almost without
/// pause, so such answers are left to expire. BIND draws the same line at 9
/// seconds.
const MIN_PREFETCH_TTL_MILLIS: u64 = 10_000;

/// An entry is due for prefetch once less than one Nth of its TTL is left.
/// Unbound prefetches in the last 10% of the TTL as well.
const PREFETCH_TTL_FRACTION: u64 = 10;

/// Bytes charged for one entry on top of its wire messages: the name key,
/// map slots and the entry itself.
const ENTRY_OVERHEAD_BYTES: usize = 160;

impl CacheEntry {
    fn new(answer: CachedAnswer, expires_at: Option<u64>, stored_at: u64) -> Self {
        Self {
            answer,
            expires_at,
            stored_at,
            prefetch_claimed: AtomicBool::new(false),
        }
    }

    fn is_expired(&self, now_millis: u64) -> bool {
        self.expires_at.is_some_and(|t| now_millis >= t)
    }

    /// `true` for an entry that never expires, which eviction leaves alone.
    fn is_pinned(&self) -> bool {
        self.expires_at.is_none()
    }

    /// Bytes this entry counts against the budget; zero for a pinned entry.
    fn weight(&self) -> usize {
        if self.is_pinned() {
            return 0;
        }
        let wires = match &self.answer {
            CachedAnswer::Positive {
                wire,
                without_proof,
                ..
            } => wire.len() + without_proof.as_ref().map_or(0, |w| w.len()),
            CachedAnswer::Nxdomain { wire, .. } | CachedAnswer::Nodata { wire, .. } => {
                wire.as_ref().map_or(0, |w| w.len())
            }
        };
        wires + ENTRY_OVERHEAD_BYTES
    }

    /// Seconds elapsed since insertion, for entries with a real (non-permanent) TTL.
    ///
    /// Permanent entries (`expires_at: None`) are this server's own authoritative
    /// records, not cached upstream answers, so they always answer with their
    /// configured TTL rather than decaying (an authoritative server is the source
    /// of truth, not a cache tracking a client's remaining lifetime).
    fn elapsed_secs(&self, now_millis: u64) -> u32 {
        if self.expires_at.is_none() {
            return 0;
        }
        (now_millis.saturating_sub(self.stored_at) / 1_000).min(u64::from(u32::MAX)) as u32
    }

    /// Returns `true` once per entry, on the first call made after the entry
    /// enters the last part of its TTL. Pinned entries and short TTLs never
    /// qualify.
    fn claim_prefetch(&self, now_millis: u64) -> bool {
        let Some(expires_at) = self.expires_at else {
            return false;
        };
        let ttl = expires_at.saturating_sub(self.stored_at);
        let remaining = expires_at.saturating_sub(now_millis);
        ttl >= MIN_PREFETCH_TTL_MILLIS
            && remaining * PREFETCH_TTL_FRACTION <= ttl
            && !self.prefetch_claimed.swap(true, Ordering::Relaxed)
    }

    fn to_lookup_result(&self, now_millis: u64) -> LookupResult {
        let elapsed_secs = self.elapsed_secs(now_millis);
        let prefetch = self.claim_prefetch(now_millis);
        match &self.answer {
            CachedAnswer::Positive {
                wire,
                without_proof,
                state,
            } => LookupResult::RawWire {
                wire: Arc::clone(wire),
                without_proof: without_proof.clone(),
                state: *state,
                elapsed_secs,
                prefetch,
            },
            // The cache layer has no notion of zone ownership, so `soa` is always `None`
            // here; the query processor fills it in from the zone registry when the
            // queried name falls under a locally-served zone.
            CachedAnswer::Nxdomain { wire, state } => LookupResult::Nxdomain {
                wire: wire.clone(),
                validation_state: *state,
                soa: None,
                elapsed_secs,
                prefetch,
            },
            CachedAnswer::Nodata { wire, state } => LookupResult::Nodata {
                wire: wire.clone(),
                validation_state: *state,
                soa: None,
                elapsed_secs,
                prefetch,
            },
        }
    }
}

/// The result of a cache lookup for a `(domain, qtype)` pair.
///
/// Used as the unified return type for both the cache layer and the store trait.
#[derive(Debug, PartialEq)]
pub enum LookupResult {
    /// Positive cache hit: raw wire-format DNS response from upstream, with its DNSSEC state.
    /// `ValidationState::Indeterminate` when the validator is disabled or not yet run.
    ///
    /// `elapsed_secs` is the number of seconds elapsed since this response was cached;
    /// callers must subtract it from every RR TTL (via [`RawDnsWire::decrement_ttls`])
    /// before returning the wire to a client, so repeated cache hits count down rather
    /// than always showing the original TTL (RFC 1035 §3.2.1).
    ///
    /// `prefetch` is `true` for the one lookup that first finds the entry in the
    /// last tenth of its TTL. That caller should resolve the question again in the
    /// background, so a fresh answer replaces the entry before it expires and later
    /// clients do not wait for upstream.
    RawWire {
        wire: Arc<RawDnsWire>,
        /// The same answer with DNSSEC proof records removed, for requesters that did
        /// not set DO (RFC 4035 §3.2.1). Present only when `wire` carries such records
        /// and they could be removed, so a hit can skip decoding and re-encoding.
        without_proof: Option<Arc<RawDnsWire>>,
        state: ValidationState,
        elapsed_secs: u32,
        prefetch: bool,
    },
    /// Negatively cached NXDOMAIN: the name does not exist (RFC 2308 §2.1).
    ///
    /// `wire` carries the original upstream response so the handler can include Authority
    /// NSEC/NSEC3 proof per RFC 4035 §3.2.1. `None` when no upstream wire was recorded
    /// (e.g. injected via the management API).
    Nxdomain {
        wire: Option<Arc<RawDnsWire>>,
        validation_state: ValidationState,
        /// Zone-apex SOA to attach to the Authority section (RFC 2308 §3), when the
        /// queried name falls under a zone this server is authoritative for. Filled in
        /// by the query processor from the zone registry; never set by the cache itself.
        soa: Option<DnsResourceRecord>,
        /// See [`LookupResult::RawWire::elapsed_secs`]; seconds elapsed since caching.
        elapsed_secs: u32,
        /// See [`LookupResult::RawWire`].
        prefetch: bool,
    },
    /// Negatively cached NODATA: the name exists but has no records of this type (RFC 2308 §2.2).
    ///
    /// The fields mean the same as in [`LookupResult::Nxdomain`].
    Nodata {
        wire: Option<Arc<RawDnsWire>>,
        validation_state: ValidationState,
        soa: Option<DnsResourceRecord>,
        elapsed_secs: u32,
        prefetch: bool,
    },
    /// No cache entry; the caller must query upstream.
    Miss,
}

impl LookupResult {
    /// `true` when the caller should refresh this entry in the background;
    /// see [`LookupResult::RawWire`].
    pub fn prefetch_due(&self) -> bool {
        match self {
            Self::RawWire { prefetch, .. }
            | Self::Nxdomain { prefetch, .. }
            | Self::Nodata { prefetch, .. } => *prefetch,
            Self::Miss => false,
        }
    }
}

/// Configuration for [`DnsCacheMemory`].
pub struct DnsCacheConfig<C: Clock> {
    pub clock: C,
    /// Approximate bytes of cached answers held at once. Once over it, the
    /// least recently read names are evicted. Entries without an expiry are
    /// this server's own records: they neither count nor get evicted.
    pub max_bytes: usize,
}

/// RFC 1035 §2.3.4: maximum domain name length is 253 octets (excluding root label).
const MAX_NAME_BYTES: usize = 253;

/// Everything cached for one name.
///
/// An NXDOMAIN shadows the typed entries of the same name while it is live
/// (RFC 2308 §2.1).
#[derive(Default)]
struct NameEntry {
    nxdomain: Option<CacheEntry>,
    /// Positive and NODATA entries keyed by record type. A name rarely has
    /// more than a few types cached, so a list beats a map here.
    typed: Vec<(u16, CacheEntry)>,
}

impl NameEntry {
    fn lookup(&self, qtype: u16, now: u64) -> Option<LookupResult> {
        if let Some(e) = self.nxdomain.as_ref().filter(|e| !e.is_expired(now)) {
            return Some(e.to_lookup_result(now));
        }
        self.typed
            .iter()
            .find(|(t, e)| *t == qtype && !e.is_expired(now))
            .map(|(_, e)| e.to_lookup_result(now))
    }

    fn has_live_typed(&self, now: u64) -> bool {
        self.typed.iter().any(|(_, e)| !e.is_expired(now))
    }

    fn set_typed(&mut self, qtype: u16, entry: CacheEntry) {
        match self.typed.iter_mut().find(|(t, _)| *t == qtype) {
            Some((_, e)) => *e = entry,
            None => self.typed.push((qtype, entry)),
        }
    }

    fn remove_typed(&mut self, qtype: u16) {
        self.typed.retain(|(t, _)| *t != qtype);
    }

    fn drop_expired(&mut self, now: u64) {
        self.nxdomain = self.nxdomain.take().filter(|e| !e.is_expired(now));
        self.typed.retain(|(_, e)| !e.is_expired(now));
    }

    fn is_empty(&self) -> bool {
        self.nxdomain.is_none() && self.typed.is_empty()
    }
}

impl Weighted for NameEntry {
    fn weight(&self) -> usize {
        let nxdomain = self.nxdomain.as_ref().map_or(0, CacheEntry::weight);
        nxdomain + self.typed.iter().map(|(_, e)| e.weight()).sum::<usize>()
    }

    fn shed(&mut self) -> bool {
        self.nxdomain = self.nxdomain.take().filter(CacheEntry::is_pinned);
        self.typed.retain(|(_, e)| e.is_pinned());
        self.is_empty()
    }
}

/// In-memory DNS cache keyed by lowercased name, bounded by the bytes of the
/// answers it holds.
///
/// Reads take a shared lock on one shard of the [`ClockCache`], so lookups
/// of different names proceed in parallel and a write blocks only the names
/// in its own shard.
pub struct DnsCacheMemory<C: Clock> {
    names: ClockCache<Box<[u8]>, NameEntry>,
    clock: C,
}

impl DnsCacheMemory<RealClock> {
    /// Creates a cache with the real system clock.
    pub fn new(max_bytes: usize) -> Self {
        Self::with_config(DnsCacheConfig {
            clock: RealClock,
            max_bytes,
        })
    }
}

impl<C: Clock> DnsCacheMemory<C> {
    /// Creates a cache from an explicit configuration.
    pub fn with_config(config: DnsCacheConfig<C>) -> Self {
        Self {
            names: ClockCache::new(config.max_bytes),
            clock: config.clock,
        }
    }

    /// Number of names with at least one entry.
    pub fn len(&self) -> usize {
        self.names.len()
    }

    /// `true` when the cache holds no entries at all.
    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// Cumulative count of names evicted to stay within the byte budget.
    pub fn evictions(&self) -> u64 {
        self.names.evictions()
    }

    /// Lowercases `name` into a stack buffer and returns the valid slice.
    ///
    /// Zero heap allocation: the buffer is caller-owned and lives on the stack.
    fn lower_name<'a>(name: &str, buf: &'a mut [u8; MAX_NAME_BYTES]) -> &'a [u8] {
        let mut len = 0;
        for b in name.bytes().take(MAX_NAME_BYTES) {
            buf[len] = b.to_ascii_lowercase();
            len += 1;
        }
        &buf[..len]
    }

    /// Builds a heap-allocated name key for use as a map insertion key.
    fn make_name_key(name: &str) -> Box<[u8]> {
        name.bytes()
            .take(MAX_NAME_BYTES)
            .map(|b| b.to_ascii_lowercase())
            .collect::<Vec<_>>()
            .into_boxed_slice()
    }

    fn expiry_for(&self, ttl_secs: Option<u32>) -> Option<u64> {
        ttl_secs.map(|t| {
            self.clock
                .now_unix_millis()
                .saturating_add(t as u64 * 1_000)
        })
    }

    fn lookup_lower(&self, name: &[u8], qtype: u16) -> LookupResult {
        let now = self.clock.now_unix_millis();
        self.names
            .get(name, |e| e.lookup(qtype, now))
            .unwrap_or(LookupResult::Miss)
    }

    fn name_exists_lower(&self, name: &[u8]) -> bool {
        let now = self.clock.now_unix_millis();
        self.names
            .get(name, |e| e.has_live_typed(now).then_some(()))
            .is_some()
    }

    /// Returns the live entry for `(qname, qtype)`. A live NXDOMAIN for the
    /// name answers every qtype (RFC 2308 §5).
    pub fn lookup(&self, qname: &str, qtype: RecordType) -> LookupResult {
        let mut name_buf = [0u8; MAX_NAME_BYTES];
        let name = Self::lower_name(qname, &mut name_buf);
        self.lookup_lower(name, qtype.to_u16())
    }

    /// Looks up a cache entry directly from a raw DNS wire query, without allocating a String.
    ///
    /// Returns `Miss` when the qname is malformed or uses compression pointers.
    pub fn lookup_wire(&self, wire: &[u8]) -> LookupResult {
        let mut name_buf = [0u8; MAX_NAME_BYTES];
        let Some((name, qname_wire_size)) = RawDnsWire::decode_qname_lower(wire, &mut name_buf)
        else {
            return LookupResult::Miss;
        };
        let off = 12 + qname_wire_size;
        let Some(qt_bytes) = wire.get(off..off + 2) else {
            return LookupResult::Miss;
        };
        self.lookup_lower(name, u16::from_be_bytes([qt_bytes[0], qt_bytes[1]]))
    }

    /// Returns `true` when the cache holds at least one live typed entry for `qname`.
    ///
    /// Used to distinguish a type-level miss (NODATA) from a name-level miss (NXDOMAIN).
    pub fn name_exists(&self, qname: &str) -> bool {
        let mut name_buf = [0u8; MAX_NAME_BYTES];
        self.name_exists_lower(Self::lower_name(qname, &mut name_buf))
    }

    /// Returns `true` when the store holds at least one live typed entry for the
    /// domain name encoded in the wire-format query, without allocating a String.
    pub fn name_exists_wire(&self, wire: &[u8]) -> bool {
        let mut name_buf = [0u8; MAX_NAME_BYTES];
        let Some((name, _)) = RawDnsWire::decode_qname_lower(wire, &mut name_buf) else {
            return false;
        };
        self.name_exists_lower(name)
    }

    pub fn store_positive(
        &self,
        qname: &str,
        qtype: RecordType,
        wire: Arc<RawDnsWire>,
        ttl_secs: Option<u32>,
    ) {
        self.store_positive_with_state(
            qname,
            qtype,
            wire,
            ttl_secs,
            ValidationState::Indeterminate,
        );
    }

    /// Stores a positive response with an explicit validation state, and
    /// drops any NXDOMAIN for the name so the new record is visible at once.
    pub fn store_positive_with_state(
        &self,
        qname: &str,
        qtype: RecordType,
        wire: Arc<RawDnsWire>,
        ttl_secs: Option<u32>,
        state: ValidationState,
    ) {
        // Most clients do not set DO, so prepare their view of a signed answer once
        // here instead of on every hit. A message that still carries proof after
        // stripping could not be decoded; leave it to the serving path.
        let without_proof = wire
            .carries_dnssec_proof()
            .then(|| {
                let mut w = RawDnsWire::clone(&wire);
                w.strip_dnssec_records(qtype);
                w
            })
            .filter(|w| !w.carries_dnssec_proof())
            .map(Arc::new);
        let entry = CacheEntry::new(
            CachedAnswer::Positive {
                wire,
                without_proof,
                state,
            },
            self.expiry_for(ttl_secs),
            self.clock.now_unix_millis(),
        );
        self.names.update(Self::make_name_key(qname), |slot| {
            let name = slot.get_or_insert_default();
            name.nxdomain = None;
            name.set_typed(qtype.to_u16(), entry);
        });
    }

    pub fn store_nxdomain(
        &self,
        qname: &str,
        ttl_secs: Option<u32>,
        wire: Option<Arc<RawDnsWire>>,
        state: ValidationState,
    ) {
        let entry = CacheEntry::new(
            CachedAnswer::Nxdomain { wire, state },
            self.expiry_for(ttl_secs),
            self.clock.now_unix_millis(),
        );
        self.names.update(Self::make_name_key(qname), |slot| {
            slot.get_or_insert_default().nxdomain = Some(entry);
        });
    }

    pub fn store_nodata(
        &self,
        qname: &str,
        qtype: RecordType,
        ttl_secs: Option<u32>,
        wire: Option<Arc<RawDnsWire>>,
        state: ValidationState,
    ) {
        let entry = CacheEntry::new(
            CachedAnswer::Nodata { wire, state },
            self.expiry_for(ttl_secs),
            self.clock.now_unix_millis(),
        );
        self.names.update(Self::make_name_key(qname), |slot| {
            slot.get_or_insert_default()
                .set_typed(qtype.to_u16(), entry);
        });
    }

    /// Removes a single typed entry outright, independent of TTL.
    ///
    /// Used when the record's absence is a fact known now (e.g. a service
    /// deregistering) rather than something to be discovered by expiry.
    pub fn remove(&self, qname: &str, qtype: RecordType) {
        self.names.update(Self::make_name_key(qname), |slot| {
            if let Some(name) = slot {
                name.remove_typed(qtype.to_u16());
                if name.is_empty() {
                    *slot = None;
                }
            }
        });
    }

    /// Removes every expired entry.
    pub fn cleanup(&self) {
        let now = self.clock.now_unix_millis();
        self.names.retain(|_, name| {
            name.drop_expired(now);
            !name.is_empty()
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::dns_message::{DnsHeader, DnsMessage, RecordType};
    use crate::utils::time::FakeClock;

    /// Budget large enough that no test entry is ever evicted.
    const ROOMY: usize = 1024 * 1024;

    /// Budget that fits one small test answer but not two.
    const ONE_ENTRY: usize = 250;

    fn make_cache() -> DnsCacheMemory<RealClock> {
        DnsCacheMemory::new(ROOMY)
    }

    fn make_cache_with_clock(clock: FakeClock) -> DnsCacheMemory<FakeClock> {
        make_cache_with_budget(ROOMY, clock)
    }

    fn make_cache_with_budget(max_bytes: usize, clock: FakeClock) -> DnsCacheMemory<FakeClock> {
        DnsCacheMemory::with_config(DnsCacheConfig { clock, max_bytes })
    }

    fn make_wire(id: u16) -> Arc<RawDnsWire> {
        let mut header = DnsHeader::new();
        header.id = id;
        header.query_response = true;
        let msg = DnsMessage {
            header,
            questions: vec![],
            answers: vec![],
            authority: vec![],
            additional: vec![],
        };
        Arc::new(RawDnsWire::from(msg))
    }

    #[test]
    fn positive_store_and_hit() {
        let cache = make_cache();
        cache.store_positive("example.com", RecordType::A, make_wire(1), Some(300));
        assert!(matches!(
            cache.lookup("example.com", RecordType::A),
            LookupResult::RawWire { .. }
        ));
    }

    fn prefetch_flag(cache: &DnsCacheMemory<FakeClock>, qname: &str) -> bool {
        cache.lookup(qname, RecordType::A).prefetch_due()
    }

    #[test]
    fn one_lookup_in_the_last_tenth_of_the_ttl_is_told_to_prefetch() {
        let clock = FakeClock::new(0);
        let cache = make_cache_with_clock(clock.clone());
        cache.store_positive("example.com", RecordType::A, make_wire(1), Some(100));

        clock.set(89_000);
        assert!(!prefetch_flag(&cache, "example.com"));
        clock.set(90_000);
        assert!(prefetch_flag(&cache, "example.com"));
        assert!(!prefetch_flag(&cache, "example.com"));

        // A fresh answer stored in its place can be prefetched again.
        cache.store_positive("example.com", RecordType::A, make_wire(2), Some(100));
        clock.set(180_000);
        assert!(prefetch_flag(&cache, "example.com"));
    }

    #[test]
    fn short_ttls_and_pinned_entries_are_never_prefetched() {
        let clock = FakeClock::new(0);
        let cache = make_cache_with_clock(clock.clone());
        cache.store_positive("short.example", RecordType::A, make_wire(1), Some(9));
        cache.store_positive("pinned.example", RecordType::A, make_wire(2), None);
        cache.store_nxdomain(
            "gone.example",
            Some(100),
            None,
            ValidationState::Indeterminate,
        );

        clock.set(8_500);
        assert!(!prefetch_flag(&cache, "short.example"));
        clock.set(99_000);
        assert!(!prefetch_flag(&cache, "pinned.example"));
        // Negative answers are refreshed like positive ones.
        assert!(prefetch_flag(&cache, "gone.example"));
    }

    #[test]
    fn lookup_miss_for_unknown_domain() {
        let cache = make_cache();
        assert!(matches!(
            cache.lookup("missing.example.com", RecordType::A),
            LookupResult::Miss
        ));
    }

    #[test]
    fn lookup_miss_for_wrong_type() {
        let cache = make_cache();
        cache.store_positive("example.com", RecordType::A, make_wire(1), Some(300));
        assert!(matches!(
            cache.lookup("example.com", RecordType::AAAA),
            LookupResult::Miss
        ));
    }

    #[test]
    fn lookup_is_case_insensitive() {
        // RFC 1035 §2.3.3: domain names are case-insensitive.
        let cache = make_cache();
        cache.store_positive("Example.COM", RecordType::A, make_wire(1), Some(300));
        assert!(matches!(
            cache.lookup("example.com", RecordType::A),
            LookupResult::RawWire { .. }
        ));
        assert!(matches!(
            cache.lookup("EXAMPLE.COM", RecordType::A),
            LookupResult::RawWire { .. }
        ));
    }

    #[test]
    fn nxdomain_hit_for_any_qtype() {
        let cache = make_cache();
        cache.store_nxdomain(
            "gone.example.com",
            Some(60),
            None,
            ValidationState::Indeterminate,
        );
        assert!(matches!(
            cache.lookup("gone.example.com", RecordType::A),
            LookupResult::Nxdomain { .. }
        ));
        assert!(matches!(
            cache.lookup("gone.example.com", RecordType::AAAA),
            LookupResult::Nxdomain { .. }
        ));
    }

    #[test]
    fn nxdomain_shadows_type_level_entry() {
        // An NXDOMAIN entry must shadow a previously stored positive entry for the
        // same name (RFC 2308 §2.1: name does not exist at all).
        let cache = make_cache();
        cache.store_positive("example.com", RecordType::A, make_wire(1), Some(300));
        cache.store_nxdomain(
            "example.com",
            Some(60),
            None,
            ValidationState::Indeterminate,
        );
        assert!(matches!(
            cache.lookup("example.com", RecordType::A),
            LookupResult::Nxdomain { .. }
        ));
    }

    #[test]
    fn nodata_hit_for_specific_type() {
        let cache = make_cache();
        cache.store_nodata(
            "example.com",
            RecordType::AAAA,
            Some(60),
            None,
            ValidationState::Indeterminate,
        );
        assert!(matches!(
            cache.lookup("example.com", RecordType::AAAA),
            LookupResult::Nodata { .. }
        ));
    }

    #[test]
    fn nodata_does_not_affect_other_types() {
        let cache = make_cache();
        cache.store_nodata(
            "example.com",
            RecordType::AAAA,
            Some(60),
            None,
            ValidationState::Indeterminate,
        );
        // A records are not covered by the AAAA NODATA entry.
        assert!(matches!(
            cache.lookup("example.com", RecordType::A),
            LookupResult::Miss
        ));
    }

    #[test]
    fn positive_entry_expires_after_ttl() {
        let clock = FakeClock::new(0);
        let cache = make_cache_with_clock(clock.clone());

        cache.store_positive("example.com", RecordType::A, make_wire(1), Some(60));

        // Still live just before expiry.
        clock.set(clock.now_unix_millis() + 59_000);
        assert!(matches!(
            cache.lookup("example.com", RecordType::A),
            LookupResult::RawWire { .. }
        ));

        // Expired at exactly the boundary.
        clock.set(clock.now_unix_millis() + 1_000);
        assert!(matches!(
            cache.lookup("example.com", RecordType::A),
            LookupResult::Miss
        ));
    }

    fn answer_with(types: &[RecordType]) -> Arc<RawDnsWire> {
        use crate::dns::dns_message::{DnsResourceRecord, Domain, RecordClass};
        let mut msg = DnsMessage::from_bytes(make_wire(1).as_ref().as_ref()).unwrap();
        for &t in types {
            msg.answers.push(DnsResourceRecord::new(
                Domain::new("example.com"),
                t,
                RecordClass::IN,
                300,
                vec![0; 4],
            ));
        }
        msg.header.answer_count = msg.answers.len() as u16;
        Arc::new(RawDnsWire::from(msg))
    }

    #[test]
    fn signed_positive_entry_keeps_a_proof_free_copy() {
        let cache = make_cache();
        cache.store_positive(
            "example.com",
            RecordType::A,
            answer_with(&[RecordType::A, RecordType::RRSIG]),
            Some(300),
        );

        let LookupResult::RawWire {
            wire,
            without_proof: Some(stripped),
            ..
        } = cache.lookup("example.com", RecordType::A)
        else {
            panic!("expected a proof-free copy");
        };
        assert!(wire.carries_dnssec_proof());
        assert!(!stripped.carries_dnssec_proof());
        let stripped = DnsMessage::from_bytes(stripped.as_ref().as_ref()).unwrap();
        assert_eq!(stripped.answers.len(), 1);
    }

    #[test]
    fn unsigned_positive_entry_has_no_proof_free_copy() {
        let cache = make_cache();
        cache.store_positive(
            "example.com",
            RecordType::A,
            answer_with(&[RecordType::A]),
            Some(300),
        );

        assert!(matches!(
            cache.lookup("example.com", RecordType::A),
            LookupResult::RawWire {
                without_proof: None,
                ..
            }
        ));
    }

    #[test]
    fn lookup_reports_elapsed_seconds_since_caching() {
        let clock = FakeClock::new(0);
        let cache = make_cache_with_clock(clock.clone());

        cache.store_positive("example.com", RecordType::A, make_wire(1), Some(300));
        clock.set(clock.now_unix_millis() + 45_000);

        let LookupResult::RawWire { elapsed_secs, .. } = cache.lookup("example.com", RecordType::A)
        else {
            panic!("expected RawWire");
        };
        assert_eq!(elapsed_secs, 45);
    }

    #[test]
    fn permanent_entry_reports_zero_elapsed_seconds() {
        // ttl_secs = None entries are this server's own authoritative records; they
        // must always report zero elapsed time so callers never decrement their TTL.
        let clock = FakeClock::new(0);
        let cache = make_cache_with_clock(clock.clone());

        cache.store_positive("example.com", RecordType::A, make_wire(1), None);
        clock.set(clock.now_unix_millis() + 1_000_000);

        let LookupResult::RawWire { elapsed_secs, .. } = cache.lookup("example.com", RecordType::A)
        else {
            panic!("expected RawWire");
        };
        assert_eq!(elapsed_secs, 0);
    }

    #[test]
    fn nxdomain_expires_after_ttl() {
        let clock = FakeClock::new(0);
        let cache = make_cache_with_clock(clock.clone());

        cache.store_nxdomain(
            "gone.example.com",
            Some(30),
            None,
            ValidationState::Indeterminate,
        );

        clock.set(clock.now_unix_millis() + 30_000);
        assert!(matches!(
            cache.lookup("gone.example.com", RecordType::A),
            LookupResult::Miss
        ));
    }

    #[test]
    fn permanent_entry_never_expires() {
        // ttl_secs = None pins the entry indefinitely; no clock advance should evict it.
        // Use a large duration (10 billion seconds ≈ 317 years) to confirm no expiry.
        let clock = FakeClock::new(0);
        let cache = make_cache_with_clock(clock.clone());

        cache.store_positive("example.com", RecordType::A, make_wire(1), None);

        clock.set(clock.now_unix_millis() + 10_000_000_000_000);
        assert!(matches!(
            cache.lookup("example.com", RecordType::A),
            LookupResult::RawWire { .. }
        ));
    }

    #[test]
    fn cleanup_removes_expired_entries() {
        let clock = FakeClock::new(0);
        let cache = make_cache_with_clock(clock.clone());

        cache.store_positive("a.example.com", RecordType::A, make_wire(1), Some(10));
        cache.store_positive("b.example.com", RecordType::A, make_wire(2), Some(300));

        // Advance past the first entry's TTL.
        clock.set(clock.now_unix_millis() + 20_000);
        cache.cleanup();

        assert!(matches!(
            cache.lookup("a.example.com", RecordType::A),
            LookupResult::Miss
        ));
        assert!(matches!(
            cache.lookup("b.example.com", RecordType::A),
            LookupResult::RawWire { .. }
        ));
    }

    #[test]
    fn cleanup_retains_permanent_entries() {
        // Entries with ttl_secs = None must survive cleanup regardless of elapsed time.
        let clock = FakeClock::new(0);
        let cache = make_cache_with_clock(clock.clone());

        cache.store_positive("pinned.example.com", RecordType::A, make_wire(1), None);

        clock.set(clock.now_unix_millis() + 1_000_000_000_000);
        cache.cleanup();

        assert!(matches!(
            cache.lookup("pinned.example.com", RecordType::A),
            LookupResult::RawWire { .. }
        ));
    }

    #[test]
    fn oldest_name_is_evicted_when_over_budget() {
        let cache = make_cache_with_budget(ONE_ENTRY, FakeClock::new(0));
        cache.store_positive("first.example.com", RecordType::A, make_wire(1), Some(300));
        cache.store_positive("second.example.com", RecordType::A, make_wire(2), Some(300));

        assert!(matches!(
            cache.lookup("first.example.com", RecordType::A),
            LookupResult::Miss
        ));
        assert!(matches!(
            cache.lookup("second.example.com", RecordType::A),
            LookupResult::RawWire { .. }
        ));
        assert_eq!(cache.evictions(), 1);
    }

    #[test]
    fn name_read_since_stored_outlives_one_that_was_not() {
        let cache = make_cache_with_budget(2 * ONE_ENTRY - 50, FakeClock::new(0));
        cache.store_positive("read.example.com", RecordType::A, make_wire(1), Some(300));
        cache.store_positive("unread.example.com", RecordType::A, make_wire(2), Some(300));
        cache.lookup("read.example.com", RecordType::A);
        cache.store_positive("new.example.com", RecordType::A, make_wire(3), Some(300));

        assert!(matches!(
            cache.lookup("read.example.com", RecordType::A),
            LookupResult::RawWire { .. }
        ));
        assert!(matches!(
            cache.lookup("unread.example.com", RecordType::A),
            LookupResult::Miss
        ));
    }

    #[test]
    fn permanent_entries_are_never_evicted() {
        let cache = make_cache_with_budget(ONE_ENTRY, FakeClock::new(0));
        cache.store_positive("zone.example.com", RecordType::SOA, make_wire(1), None);
        cache.store_positive("a.example.net", RecordType::A, make_wire(2), Some(300));
        cache.store_positive("b.example.net", RecordType::A, make_wire(3), Some(300));

        assert!(matches!(
            cache.lookup("zone.example.com", RecordType::SOA),
            LookupResult::RawWire { .. }
        ));
    }

    #[test]
    fn eviction_keeps_the_permanent_entries_of_a_name() {
        let cache = make_cache_with_budget(ONE_ENTRY, FakeClock::new(0));
        cache.store_positive("mixed.example.com", RecordType::SOA, make_wire(1), None);
        cache.store_positive("mixed.example.com", RecordType::A, make_wire(2), Some(300));
        cache.store_positive("other.example.com", RecordType::A, make_wire(3), Some(300));

        assert!(matches!(
            cache.lookup("mixed.example.com", RecordType::SOA),
            LookupResult::RawWire { .. }
        ));
        assert!(matches!(
            cache.lookup("mixed.example.com", RecordType::A),
            LookupResult::Miss
        ));
    }

    #[test]
    fn existing_key_is_replaced_at_capacity() {
        let clock = FakeClock::new(0);
        let cache = make_cache_with_budget(ONE_ENTRY, clock.clone());

        cache.store_positive("example.com", RecordType::A, make_wire(1), Some(10));

        // Advance past the TTL, then re-store the same key with a fresh TTL.
        clock.set(clock.now_unix_millis() + 20_000);
        cache.store_positive("example.com", RecordType::A, make_wire(2), Some(300));

        assert!(matches!(
            cache.lookup("example.com", RecordType::A),
            LookupResult::RawWire { .. }
        ));
        assert_eq!(cache.evictions(), 0);
    }

    #[test]
    fn lookup_returns_miss_for_expired_entry() {
        let clock = FakeClock::new(0);
        let cache = make_cache_with_clock(clock.clone());

        cache.store_positive("example.com", RecordType::A, make_wire(1), Some(10));

        clock.set(clock.now_unix_millis() + 10_000);
        assert!(
            matches!(
                cache.lookup("example.com", RecordType::A),
                LookupResult::Miss
            ),
            "expired entry must return Miss"
        );
    }

    #[test]
    fn positive_entry_returns_correct_validation_state() {
        // to_lookup_result() must propagate all ValidationState variants correctly.
        let cache = make_cache();

        for state in [
            ValidationState::Secure,
            ValidationState::Insecure,
            ValidationState::Bogus,
            ValidationState::Indeterminate,
        ] {
            cache.store_positive_with_state(
                "example.com",
                RecordType::A,
                make_wire(1),
                Some(300),
                state,
            );
            let LookupResult::RawWire {
                state: returned_state,
                ..
            } = cache.lookup("example.com", RecordType::A)
            else {
                panic!("expected RawWire");
            };
            assert_eq!(returned_state, state, "state mismatch for {state:?}");
        }
    }

    #[test]
    fn name_exists_true_when_positive_entry_present() {
        let cache = make_cache();
        cache.store_positive("example.com", RecordType::A, make_wire(1), Some(300));
        assert!(cache.name_exists("example.com"), "name must exist");
    }

    #[test]
    fn name_exists_false_for_unknown_name() {
        let cache = make_cache();
        assert!(!cache.name_exists("nothere.example.com"));
    }

    #[test]
    fn name_exists_case_insensitive() {
        let cache = make_cache();
        cache.store_positive("Example.COM", RecordType::A, make_wire(1), Some(300));
        assert!(cache.name_exists("example.com"));
        assert!(cache.name_exists("EXAMPLE.COM"));
    }

    #[test]
    fn name_exists_false_after_ttl_expiry() {
        let clock = FakeClock::new(0);
        let cache = make_cache_with_clock(clock.clone());
        cache.store_positive("example.com", RecordType::A, make_wire(1), Some(10));

        clock.set(clock.now_unix_millis() + 10_000);
        assert!(
            !cache.name_exists("example.com"),
            "expired entry must not count"
        );
    }

    #[test]
    fn name_exists_false_when_only_nxdomain_stored() {
        // NXDOMAIN lives in the nxdomain map, not the typed map; name_exists
        // checks only the typed map, so it must return false for NXDOMAIN-only names.
        let cache = make_cache();
        cache.store_nxdomain(
            "gone.example.com",
            Some(60),
            None,
            ValidationState::Indeterminate,
        );
        assert!(
            !cache.name_exists("gone.example.com"),
            "NXDOMAIN-only must return false from name_exists"
        );
    }

    #[test]
    fn name_exists_true_when_nodata_entry_present() {
        let cache = make_cache();
        cache.store_nodata(
            "example.com",
            RecordType::AAAA,
            Some(300),
            None,
            ValidationState::Indeterminate,
        );
        assert!(
            cache.name_exists("example.com"),
            "NODATA entry counts as name existing"
        );
    }

    #[test]
    fn remove_deletes_a_typed_entry_immediately() {
        let cache = make_cache();
        cache.store_positive("example.com", RecordType::A, make_wire(1), Some(300));

        cache.remove("example.com", RecordType::A);

        assert!(matches!(
            cache.lookup("example.com", RecordType::A),
            LookupResult::Miss
        ));
    }

    #[test]
    fn remove_leaves_other_types_for_the_same_name_untouched() {
        let cache = make_cache();
        cache.store_positive("example.com", RecordType::A, make_wire(1), Some(300));
        cache.store_positive("example.com", RecordType::AAAA, make_wire(2), Some(300));

        cache.remove("example.com", RecordType::A);

        assert!(matches!(
            cache.lookup("example.com", RecordType::A),
            LookupResult::Miss
        ));
        assert!(matches!(
            cache.lookup("example.com", RecordType::AAAA),
            LookupResult::RawWire { .. }
        ));
    }

    #[test]
    fn remove_of_absent_entry_is_a_no_op() {
        let cache = make_cache();
        cache.remove("nothere.example.com", RecordType::A);
        assert!(matches!(
            cache.lookup("nothere.example.com", RecordType::A),
            LookupResult::Miss
        ));
    }

    #[test]
    fn len_counts_names_with_entries() {
        let cache = make_cache();
        assert!(cache.is_empty());

        cache.store_positive("a.example.com", RecordType::A, make_wire(1), Some(300));
        cache.store_nxdomain(
            "b.example.com",
            Some(60),
            None,
            ValidationState::Indeterminate,
        );
        cache.store_nodata(
            "c.example.com",
            RecordType::AAAA,
            Some(60),
            None,
            ValidationState::Indeterminate,
        );

        assert_eq!(cache.len(), 3);
        assert!(!cache.is_empty());
    }

    #[test]
    fn each_write_is_visible_to_the_next_read() {
        let cache = make_cache();
        cache.store_positive("a.example.com", RecordType::A, make_wire(1), Some(300));
        assert!(matches!(
            cache.lookup("a.example.com", RecordType::A),
            LookupResult::RawWire { .. }
        ));

        cache.store_positive("b.example.com", RecordType::A, make_wire(2), Some(300));
        assert!(matches!(
            cache.lookup("a.example.com", RecordType::A),
            LookupResult::RawWire { .. }
        ));
        assert!(matches!(
            cache.lookup("b.example.com", RecordType::A),
            LookupResult::RawWire { .. }
        ));

        cache.remove("a.example.com", RecordType::A);
        assert!(matches!(
            cache.lookup("a.example.com", RecordType::A),
            LookupResult::Miss
        ));
        assert_eq!(cache.len(), 1);

        cache.store_nxdomain(
            "c.example.com",
            Some(300),
            None,
            ValidationState::Indeterminate,
        );
        assert!(matches!(
            cache.lookup("a.example.com", RecordType::A),
            LookupResult::Miss
        ));
        assert!(matches!(
            cache.lookup("c.example.com", RecordType::A),
            LookupResult::Nxdomain { .. }
        ));
        assert_eq!(cache.len(), 2);
    }
}
