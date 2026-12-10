//! Wire-format DNS cache: stores upstream responses as raw [`RawDnsWire`] bytes,
//! avoiding any serialization/deserialization cost on cache hits.
//!
//! Reading a cached entry returns the raw bytes unchanged. Transaction-ID patching
//! and other per-response mutations are the responsibility of the caller - this
//! module is concerned only with storage, lookup, and TTL expiry.
//!
//! # Read performance
//!
//! The backing store uses [`DoubleBuffer`] so that reads acquire only a **shared**
//! read lock on the active buffer - a buffer that no writer ever touches during a
//! read.  From the reader's perspective, write locks do not exist.
//!
//! All read-path operations (`lookup`, `name_exists`) use a stack-allocated name
//! buffer and only perform HashMap lookups: zero heap allocation per query.
//!
//! # Map structure
//!
//! Two separate maps eliminate sentinel bytes and enable O(1) name-level checks:
//!
//! | Map        | Outer key             | Inner key    | Value                    |
//! |------------|-----------------------|--------------|--------------------------|
//! | `typed`    | lowercased name bytes | qtype as u16 | `CacheEntry` (Positive or Nodata) |
//! | `nxdomain` | lowercased name bytes | n/a          | `CacheEntry::Nxdomain`   |
//!
//! `name_exists(name)` is a single O(1) outer-map lookup, with an O(k) expiry scan
//! over the inner map where k is the number of record types for that name (typically 1-5).
//!
//! NXDOMAIN entries shadow any type-level entries for the same name (RFC 2308 §2.1).

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::dns::dns_message::{DnsResourceRecord, RecordType, wire::RawDnsWire};
use crate::dns::dnssec::ValidationState;
use crate::utils::container::{Apply, DoubleBuffer};
use crate::utils::time::{Clock, RealClock};

/// A single cache entry: each variant is fully self-contained with its own expiry.
///
/// The map-level distinction (nxdomain map vs. typed map) is enforced by the
/// insertion path, not by the type itself.
#[derive(Debug, Clone)]
enum CacheEntry {
    /// Successful positive response stored verbatim as raw wire bytes.
    Positive {
        wire: Arc<RawDnsWire>,
        /// `wire` without DNSSEC proof records; see [`LookupResult::RawWire::without_proof`].
        without_proof: Option<Arc<RawDnsWire>>,
        state: ValidationState,
        /// Absolute expiry as milliseconds since Unix epoch. `None` pins the entry permanently.
        expires_at: Option<u64>,
        /// When this entry was inserted, milliseconds since Unix epoch. Used to compute
        /// how much of the original TTL has elapsed on a cache hit (RFC 1035 §3.2.1).
        stored_at: u64,
    },
    /// NXDOMAIN: the queried name does not exist (RFC 2308 §2.1).
    ///
    /// The upstream wire (including Authority NSEC/NSEC3 + SOA) is preserved so that
    /// cache hits can return RFC 4035 §3.2.1 compliant denial-of-existence proof.
    Nxdomain {
        wire: Option<Arc<RawDnsWire>>,
        state: ValidationState,
        expires_at: Option<u64>,
        stored_at: u64,
    },
    /// NODATA: the name exists but has no records of the queried type (RFC 2308 §2.2).
    ///
    /// Like [`CacheEntry::Nxdomain`], the upstream wire is preserved so that cache
    /// hits keep their denial-of-existence proof and validation state.
    Nodata {
        wire: Option<Arc<RawDnsWire>>,
        state: ValidationState,
        expires_at: Option<u64>,
        stored_at: u64,
    },
}

impl CacheEntry {
    fn is_expired(&self, now_millis: u64) -> bool {
        let expires_at = match self {
            Self::Positive { expires_at, .. }
            | Self::Nxdomain { expires_at, .. }
            | Self::Nodata { expires_at, .. } => expires_at,
        };
        expires_at.is_some_and(|t| now_millis >= t)
    }

    /// Seconds elapsed since insertion, for entries with a real (non-permanent) TTL.
    ///
    /// Permanent entries (`expires_at: None`) are this server's own authoritative
    /// records, not cached upstream answers, so they always answer with their
    /// configured TTL rather than decaying (an authoritative server is the source
    /// of truth, not a cache tracking a client's remaining lifetime).
    fn elapsed_secs(expires_at: Option<u64>, stored_at: u64, now_millis: u64) -> u32 {
        if expires_at.is_none() {
            return 0;
        }
        (now_millis.saturating_sub(stored_at) / 1_000).min(u64::from(u32::MAX)) as u32
    }

    fn to_lookup_result(&self, now_millis: u64) -> LookupResult {
        match self {
            Self::Positive {
                wire,
                without_proof,
                state,
                expires_at,
                stored_at,
            } => LookupResult::RawWire {
                wire: Arc::clone(wire),
                without_proof: without_proof.clone(),
                state: *state,
                elapsed_secs: Self::elapsed_secs(*expires_at, *stored_at, now_millis),
            },
            // The cache layer has no notion of zone ownership, so `soa` is always `None`
            // here; the query processor fills it in from the zone registry when the
            // queried name falls under a locally-served zone.
            Self::Nxdomain {
                wire,
                state,
                expires_at,
                stored_at,
            } => LookupResult::Nxdomain {
                wire: wire.clone(),
                validation_state: *state,
                soa: None,
                elapsed_secs: Self::elapsed_secs(*expires_at, *stored_at, now_millis),
            },
            Self::Nodata {
                wire,
                state,
                expires_at,
                stored_at,
            } => LookupResult::Nodata {
                wire: wire.clone(),
                validation_state: *state,
                soa: None,
                elapsed_secs: Self::elapsed_secs(*expires_at, *stored_at, now_millis),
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
    RawWire {
        wire: Arc<RawDnsWire>,
        /// The same answer with DNSSEC proof records removed, for requesters that did
        /// not set DO (RFC 4035 §3.2.1). Present only when `wire` carries such records
        /// and they could be removed, so a hit can skip decoding and re-encoding.
        without_proof: Option<Arc<RawDnsWire>>,
        state: ValidationState,
        elapsed_secs: u32,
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
    },
    /// Negatively cached NODATA: the name exists but has no records of this type (RFC 2308 §2.2).
    ///
    /// The fields mean the same as in [`LookupResult::Nxdomain`].
    Nodata {
        wire: Option<Arc<RawDnsWire>>,
        validation_state: ValidationState,
        soa: Option<DnsResourceRecord>,
        elapsed_secs: u32,
    },
    /// No cache entry; the caller must query upstream.
    Miss,
}

/// Configuration for [`DnsCacheMemory`].
pub struct DnsCacheConfig<C: Clock> {
    pub clock: C,
    /// Upper bound on the total number of entries held simultaneously.
    /// New keys are silently dropped when the cache is at capacity.
    /// Updates to existing keys are always accepted.
    pub max_entries: usize,
}

/// RFC 1035 §2.3.4: maximum domain name length is 253 octets (excluding root label).
const MAX_NAME_BYTES: usize = 253;

/// Owns all cached entries, split by kind to enable O(1) name-existence checks.
///
/// Must implement `Clone` because [`DoubleBuffer`] initialises both backing buffers
/// with independent copies of the initial value.
#[derive(Clone)]
struct CacheMap {
    /// Typed entries (Positive and Nodata): outer key = lowercased name bytes,
    /// inner key = record type as wire u16.
    typed: HashMap<Box<[u8]>, HashMap<u16, CacheEntry>>,
    /// NXDOMAIN entries: key = lowercased name bytes.
    nxdomain: HashMap<Box<[u8]>, CacheEntry>,
    /// Sum of all inner typed-map sizes; maintained incrementally for O(1) capacity checks.
    typed_count: usize,
}

impl CacheMap {
    fn new() -> Self {
        Self {
            typed: HashMap::new(),
            nxdomain: HashMap::new(),
            typed_count: 0,
        }
    }

    fn total_count(&self) -> usize {
        self.typed_count + self.nxdomain.len()
    }
}

/// Whether a store operation took its entry. Operations that store nothing
/// report `Accepted`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Admission {
    Accepted,
    /// The key was new and the cache was at `max_entries`.
    Rejected,
}

/// A change to a [`CacheMap`]. [`DoubleBuffer`] applies each one to both of
/// its buffers, so every input, the current time included, is carried in the
/// operation itself.
enum CacheOp {
    /// Stores a positive entry and removes any NXDOMAIN for the name, so the
    /// new record is visible at once.
    StorePositive {
        name: Box<[u8]>,
        qtype: u16,
        entry: CacheEntry,
        max_entries: usize,
    },
    StoreNodata {
        name: Box<[u8]>,
        qtype: u16,
        entry: CacheEntry,
        max_entries: usize,
    },
    StoreNxdomain {
        name: Box<[u8]>,
        entry: CacheEntry,
        max_entries: usize,
    },
    Remove {
        name: Box<[u8]>,
        qtype: u16,
    },
    /// Removes every entry expired at `now` (Unix milliseconds).
    Cleanup {
        now: u64,
    },
}

impl CacheMap {
    /// Stores a typed entry. An update to an existing key is always taken; a
    /// new key only while the cache is below `max_entries`.
    fn store_typed(
        &mut self,
        name: &[u8],
        qtype: u16,
        entry: &CacheEntry,
        max_entries: usize,
    ) -> Admission {
        let exists = self.typed.get(name).is_some_and(|m| m.contains_key(&qtype));
        if !exists && self.total_count() >= max_entries {
            return Admission::Rejected;
        }
        if !exists {
            self.typed_count += 1;
        }
        self.typed
            .entry(name.into())
            .or_default()
            .insert(qtype, entry.clone());
        Admission::Accepted
    }
}

impl Apply<CacheMap> for CacheOp {
    type Output = Admission;

    fn apply(&self, map: &mut CacheMap) -> Admission {
        match self {
            CacheOp::StorePositive {
                name,
                qtype,
                entry,
                max_entries,
            } => {
                // Removing the NXDOMAIN also frees a slot before the capacity check.
                map.nxdomain.remove(name.as_ref());
                map.store_typed(name, *qtype, entry, *max_entries)
            }
            CacheOp::StoreNodata {
                name,
                qtype,
                entry,
                max_entries,
            } => map.store_typed(name, *qtype, entry, *max_entries),
            CacheOp::StoreNxdomain {
                name,
                entry,
                max_entries,
            } => {
                let exists = map.nxdomain.contains_key(name.as_ref());
                if !exists && map.total_count() >= *max_entries {
                    return Admission::Rejected;
                }
                map.nxdomain.insert(name.clone(), entry.clone());
                Admission::Accepted
            }
            CacheOp::Remove { name, qtype } => {
                if let Some(inner) = map.typed.get_mut(name.as_ref()) {
                    if inner.remove(qtype).is_some() {
                        map.typed_count -= 1;
                    }
                    if inner.is_empty() {
                        map.typed.remove(name.as_ref());
                    }
                }
                Admission::Accepted
            }
            CacheOp::Cleanup { now } => {
                map.nxdomain.retain(|_, e| !e.is_expired(*now));
                for inner in map.typed.values_mut() {
                    inner.retain(|_, e| !e.is_expired(*now));
                }
                map.typed.retain(|_, inner| !inner.is_empty());
                // Recount after batch removes rather than tracking each decrement.
                map.typed_count = map.typed.values().map(|m| m.len()).sum();
                Admission::Accepted
            }
        }
    }
}

/// In-memory DNS cache backed by a [`DoubleBuffer<CacheMap>`].
///
/// Reads hold only the shared read lock on the active buffer - no writer ever
/// modifies the active buffer, so reads make zero contention with writes.
/// See [`DoubleBuffer`] for the two-phase write protocol.
pub struct DnsCacheMemory<C: Clock> {
    dbuf: DoubleBuffer<CacheMap>,
    clock: C,
    max_entries: usize,
    /// Count of new-key inserts silently dropped because the cache was at
    /// `max_entries`. There is no LRU eviction of existing entries here;
    /// this tracks admission-control rejections, not forced removals.
    insert_rejected: AtomicU64,
}

impl DnsCacheMemory<RealClock> {
    /// Creates a cache with the real system clock.
    pub fn new(max_entries: usize) -> Self {
        Self::with_config(DnsCacheConfig {
            clock: RealClock,
            max_entries,
        })
    }
}

impl<C: Clock> DnsCacheMemory<C> {
    /// Creates a cache from an explicit configuration.
    pub fn with_config(config: DnsCacheConfig<C>) -> Self {
        Self {
            dbuf: DoubleBuffer::new(CacheMap::new()),
            clock: config.clock,
            max_entries: config.max_entries,
            insert_rejected: AtomicU64::new(0),
        }
    }

    /// Number of entries currently held (positive, NXDOMAIN, and NODATA combined).
    pub fn len(&self) -> usize {
        self.dbuf.read().total_count()
    }

    /// `true` when the cache holds no entries at all.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Cumulative count of new-key inserts rejected because the cache was
    /// at `max_entries`. There is no LRU eviction of existing entries in
    /// this cache, only admission control on new keys; see the
    /// `insert_rejected` field for detail.
    pub fn insert_rejected(&self) -> u64 {
        self.insert_rejected.load(Ordering::Relaxed)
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

    /// Builds a heap-allocated name key for use as a HashMap insertion key.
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

    pub fn lookup(&self, qname: &str, qtype: RecordType) -> LookupResult {
        // Lowercase name bytes once into a stack buffer - zero heap allocation.
        let mut name_buf = [0u8; MAX_NAME_BYTES];
        let name = Self::lower_name(qname, &mut name_buf);
        let now = self.clock.now_unix_millis();
        let guard = self.dbuf.read();

        // NXDOMAIN means the name itself does not exist, regardless of qtype.
        // A single nxdomain entry answers all qtype queries for the same name (RFC 2308 §5).
        if let Some(e @ CacheEntry::Nxdomain { .. }) =
            guard.nxdomain.get(name).filter(|e| !e.is_expired(now))
        {
            return e.to_lookup_result(now);
        }

        let qt = qtype.to_u16();

        if let Some(inner) = guard.typed.get(name) {
            // Return immediately on any definitive answer for the requested type.
            if let Some(e) = inner.get(&qt).filter(|e| !e.is_expired(now)) {
                return e.to_lookup_result(now);
            }

            // RFC 1034 §3.6.2: when no record of the requested type exists, serve a
            // CNAME stored at this name so the client can follow the alias chain.
            // Not applicable when the client explicitly requested CNAME: that already missed.
            if qtype != RecordType::CNAME {
                let cname_qt = RecordType::CNAME.to_u16();
                if let Some(e) = inner.get(&cname_qt).filter(|e| !e.is_expired(now))
                    && matches!(e, CacheEntry::Positive { .. })
                {
                    return e.to_lookup_result(now);
                }
            }
        }

        LookupResult::Miss
    }

    /// Looks up a cache entry directly from a raw DNS wire query, without allocating a String.
    ///
    /// Decodes the question-section domain name from wire format into a stack buffer,
    /// reads the qtype from the wire, and performs the same lookup as [`lookup`].
    /// Returns `Miss` when the qname is malformed or uses compression pointers.
    /// ANY queries always return `Miss` so the slow path builds the synthetic response.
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
        let qt = u16::from_be_bytes([qt_bytes[0], qt_bytes[1]]);
        let now = self.clock.now_unix_millis();
        let guard = self.dbuf.read();
        if let Some(e @ CacheEntry::Nxdomain { .. }) =
            guard.nxdomain.get(name).filter(|e| !e.is_expired(now))
        {
            return e.to_lookup_result(now);
        }
        if let Some(inner) = guard.typed.get(name) {
            if let Some(e) = inner.get(&qt).filter(|e| !e.is_expired(now)) {
                return e.to_lookup_result(now);
            }
            if qt != RecordType::CNAME.to_u16() {
                let cname_qt = RecordType::CNAME.to_u16();
                if let Some(e) = inner.get(&cname_qt).filter(|e| !e.is_expired(now))
                    && matches!(e, CacheEntry::Positive { .. })
                {
                    return e.to_lookup_result(now);
                }
            }
        }
        LookupResult::Miss
    }

    /// Returns `true` when the cache holds at least one live typed entry for `qname`.
    ///
    /// O(1) outer-map lookup plus O(k) expiry scan over the inner map, where k is
    /// the number of distinct record types stored for this name (typically 1-5).
    /// Used to distinguish a type-level miss (NODATA) from a name-level miss (NXDOMAIN).
    pub fn name_exists(&self, qname: &str) -> bool {
        let mut name_buf = [0u8; MAX_NAME_BYTES];
        let name = Self::lower_name(qname, &mut name_buf);
        let now = self.clock.now_unix_millis();
        let guard = self.dbuf.read();
        guard
            .typed
            .get(name)
            .is_some_and(|inner| inner.values().any(|e| !e.is_expired(now)))
    }

    /// Returns `true` when the store holds at least one live typed entry for the
    /// domain name encoded in the wire-format query, without allocating a String.
    pub fn name_exists_wire(&self, wire: &[u8]) -> bool {
        let mut name_buf = [0u8; MAX_NAME_BYTES];
        let Some((name, _)) = RawDnsWire::decode_qname_lower(wire, &mut name_buf) else {
            return false;
        };
        let now = self.clock.now_unix_millis();
        let guard = self.dbuf.read();
        guard
            .typed
            .get(name)
            .is_some_and(|inner| inner.values().any(|e| !e.is_expired(now)))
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

    /// Stores a positive response with an explicit validation state.
    pub fn store_positive_with_state(
        &self,
        qname: &str,
        qtype: RecordType,
        wire: Arc<RawDnsWire>,
        ttl_secs: Option<u32>,
        state: ValidationState,
    ) {
        let name_key = Self::make_name_key(qname);
        let qt = qtype.to_u16();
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
        let entry = CacheEntry::Positive {
            wire,
            without_proof,
            state,
            expires_at: self.expiry_for(ttl_secs),
            stored_at: self.clock.now_unix_millis(),
        };
        self.store(CacheOp::StorePositive {
            name: name_key,
            qtype: qt,
            entry,
            max_entries: self.max_entries,
        });
    }

    pub fn store_nxdomain(
        &self,
        qname: &str,
        ttl_secs: Option<u32>,
        wire: Option<Arc<RawDnsWire>>,
        state: ValidationState,
    ) {
        let name_key = Self::make_name_key(qname);
        let entry = CacheEntry::Nxdomain {
            wire,
            state,
            expires_at: self.expiry_for(ttl_secs),
            stored_at: self.clock.now_unix_millis(),
        };
        self.store(CacheOp::StoreNxdomain {
            name: name_key,
            entry,
            max_entries: self.max_entries,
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
        let name_key = Self::make_name_key(qname);
        let qt = qtype.to_u16();
        let entry = CacheEntry::Nodata {
            wire,
            state,
            expires_at: self.expiry_for(ttl_secs),
            stored_at: self.clock.now_unix_millis(),
        };
        self.store(CacheOp::StoreNodata {
            name: name_key,
            qtype: qt,
            entry,
            max_entries: self.max_entries,
        });
    }

    /// Applies a store operation and counts it if the cache was too full to
    /// take a new key.
    fn store(&self, op: CacheOp) {
        if self.dbuf.write(op) == Admission::Rejected {
            self.insert_rejected.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Removes a single typed entry outright, independent of TTL.
    ///
    /// Used when the record's absence is a fact known now (e.g. a service
    /// deregistering) rather than something to be discovered by expiry.
    pub fn remove(&self, qname: &str, qtype: RecordType) {
        let name_key = Self::make_name_key(qname);
        let qt = qtype.to_u16();
        self.dbuf.write(CacheOp::Remove {
            name: name_key,
            qtype: qt,
        });
    }

    pub fn cleanup(&self) {
        let now = self.clock.now_unix_millis();
        self.dbuf.write(CacheOp::Cleanup { now });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::dns_message::{DnsHeader, DnsMessage, RecordType};
    use crate::utils::time::FakeClock;

    fn make_cache(max: usize) -> DnsCacheMemory<RealClock> {
        DnsCacheMemory::new(max)
    }

    fn make_cache_with_clock(max: usize, clock: FakeClock) -> DnsCacheMemory<FakeClock> {
        DnsCacheMemory::with_config(DnsCacheConfig {
            clock,
            max_entries: max,
        })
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
        let cache = make_cache(100);
        cache.store_positive("example.com", RecordType::A, make_wire(1), Some(300));
        assert!(matches!(
            cache.lookup("example.com", RecordType::A),
            LookupResult::RawWire { .. }
        ));
    }

    #[test]
    fn lookup_miss_for_unknown_domain() {
        let cache = make_cache(100);
        assert!(matches!(
            cache.lookup("missing.example.com", RecordType::A),
            LookupResult::Miss
        ));
    }

    #[test]
    fn lookup_miss_for_wrong_type() {
        let cache = make_cache(100);
        cache.store_positive("example.com", RecordType::A, make_wire(1), Some(300));
        assert!(matches!(
            cache.lookup("example.com", RecordType::AAAA),
            LookupResult::Miss
        ));
    }

    #[test]
    fn lookup_is_case_insensitive() {
        // RFC 1035 §2.3.3: domain names are case-insensitive.
        let cache = make_cache(100);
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
        let cache = make_cache(100);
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
        let cache = make_cache(100);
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
        let cache = make_cache(100);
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
        let cache = make_cache(100);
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
        let cache = make_cache_with_clock(100, clock.clone());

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
        let cache = make_cache(100);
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
        let cache = make_cache(100);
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
        let cache = make_cache_with_clock(100, clock.clone());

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
        let cache = make_cache_with_clock(100, clock.clone());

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
        let cache = make_cache_with_clock(100, clock.clone());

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
        let cache = make_cache_with_clock(100, clock.clone());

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
        let cache = make_cache_with_clock(100, clock.clone());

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
        let cache = make_cache_with_clock(100, clock.clone());

        cache.store_positive("pinned.example.com", RecordType::A, make_wire(1), None);

        clock.set(clock.now_unix_millis() + 1_000_000_000_000);
        cache.cleanup();

        assert!(matches!(
            cache.lookup("pinned.example.com", RecordType::A),
            LookupResult::RawWire { .. }
        ));
    }

    #[test]
    fn new_keys_dropped_when_cache_full() {
        // Cap at 1: the second new key must be silently dropped.
        let cache = make_cache(1);
        cache.store_positive("first.example.com", RecordType::A, make_wire(1), Some(300));
        cache.store_positive("second.example.com", RecordType::A, make_wire(2), Some(300));

        assert!(matches!(
            cache.lookup("first.example.com", RecordType::A),
            LookupResult::RawWire { .. }
        ));
        assert!(matches!(
            cache.lookup("second.example.com", RecordType::A),
            LookupResult::Miss
        ));
    }

    #[test]
    fn existing_key_updated_even_when_cache_full() {
        // An update to an already-present key must succeed even at capacity.
        let clock = FakeClock::new(0);
        let cache = make_cache_with_clock(1, clock.clone());

        cache.store_positive("example.com", RecordType::A, make_wire(1), Some(10));

        // Advance past the TTL, then re-store the same key with a fresh TTL.
        clock.set(clock.now_unix_millis() + 20_000);
        cache.store_positive("example.com", RecordType::A, make_wire(2), Some(300));

        assert!(matches!(
            cache.lookup("example.com", RecordType::A),
            LookupResult::RawWire { .. }
        ));
    }

    #[test]
    fn lookup_returns_miss_for_expired_entry() {
        let clock = FakeClock::new(0);
        let cache = make_cache_with_clock(100, clock.clone());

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
        let cache = make_cache(100);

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
        let cache = make_cache(100);
        cache.store_positive("example.com", RecordType::A, make_wire(1), Some(300));
        assert!(cache.name_exists("example.com"), "name must exist");
    }

    #[test]
    fn name_exists_false_for_unknown_name() {
        let cache = make_cache(100);
        assert!(!cache.name_exists("nothere.example.com"));
    }

    #[test]
    fn name_exists_case_insensitive() {
        let cache = make_cache(100);
        cache.store_positive("Example.COM", RecordType::A, make_wire(1), Some(300));
        assert!(cache.name_exists("example.com"));
        assert!(cache.name_exists("EXAMPLE.COM"));
    }

    #[test]
    fn name_exists_false_after_ttl_expiry() {
        let clock = FakeClock::new(0);
        let cache = make_cache_with_clock(100, clock.clone());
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
        let cache = make_cache(100);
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
        let cache = make_cache(100);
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
        let cache = make_cache(100);
        cache.store_positive("example.com", RecordType::A, make_wire(1), Some(300));

        cache.remove("example.com", RecordType::A);

        assert!(matches!(
            cache.lookup("example.com", RecordType::A),
            LookupResult::Miss
        ));
    }

    #[test]
    fn remove_leaves_other_types_for_the_same_name_untouched() {
        let cache = make_cache(100);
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
        let cache = make_cache(100);
        cache.remove("nothere.example.com", RecordType::A);
        assert!(matches!(
            cache.lookup("nothere.example.com", RecordType::A),
            LookupResult::Miss
        ));
    }

    #[test]
    fn len_counts_positive_nxdomain_and_nodata_entries() {
        let cache = make_cache(100);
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
    fn every_write_reaches_both_buffers() {
        // Each write flips the buffer readers see, so reading after every
        // write checks both buffers in turn.
        let cache = make_cache(10);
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

    #[test]
    fn insert_rejected_counts_dropped_new_keys_but_not_updates() {
        let cache = make_cache(1);
        assert_eq!(cache.insert_rejected(), 0);

        cache.store_positive("first.example.com", RecordType::A, make_wire(1), Some(300));
        assert_eq!(cache.insert_rejected(), 0);

        // A new key at capacity is dropped and counted.
        cache.store_positive("second.example.com", RecordType::A, make_wire(2), Some(300));
        assert_eq!(cache.insert_rejected(), 1);

        // An update to the existing key must not count as a rejection.
        cache.store_positive("first.example.com", RecordType::A, make_wire(3), Some(300));
        assert_eq!(cache.insert_rejected(), 1);
    }
}
