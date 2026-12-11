use std::sync::Arc;
use std::time::Duration;

use super::dns_cache::{DnsCacheConfig, DnsCacheMemory};
use crate::dns::dns_message::{
    DnsHeader, DnsMessage, DnsQuestion, DnsResourceRecord, Domain, RecordClass, RecordType,
    ResponseCode, wire::RawDnsWire,
};
use crate::dns::dnssec::ValidationState;
use crate::utils::time::{Clock, RealClock};

// Re-export the unified lookup result from dns_cache.
pub use super::dns_cache::LookupResult;

/// Default entry limit when none is specified.
const DEFAULT_MAX_ENTRIES: usize = 10_000;

/// A cache write operation. Named fields prevent the argument-order errors that
/// plagued the old `store_*` API.
pub enum CacheUpdate {
    Positive {
        qname: String,
        qtype: RecordType,
        wire: Arc<RawDnsWire>,
        ttl_secs: Option<u32>,
        state: ValidationState,
    },
    Nxdomain {
        qname: String,
        wire: Option<Arc<RawDnsWire>>,
        ttl_secs: Option<u32>,
        state: ValidationState,
    },
    Nodata {
        qname: String,
        qtype: RecordType,
        wire: Option<Arc<RawDnsWire>>,
        ttl_secs: Option<u32>,
        state: ValidationState,
    },
    /// Removes a typed entry outright, independent of any TTL. Use this when a
    /// record's absence is a known fact (e.g. a service deregistering), as opposed
    /// to `Nodata`, which caches a negative answer with an expiry of its own.
    Remove { qname: String, qtype: RecordType },
}

/// Synchronous DNS cache store (wire-format).
///
/// Positive responses are stored verbatim as raw wire bytes, eliminating any
/// serialisation cost on cache hits. Negative entries (NXDOMAIN and NODATA)
/// keep the upstream wire, when there is one, so cache hits still carry their
/// denial-of-existence proof and validation state.
///
/// Implementors must be `Send + Sync` for sharing via `Arc` across server threads.
pub trait DnsStore: Send + Sync + 'static {
    /// Unified cache lookup for a `(qname, qtype)` pair.
    ///
    /// Answers only from entries stored under `qtype` itself. A CNAME at `qname`
    /// is not returned for other types: whether it answers them depends on
    /// whether the caller is authoritative for the name.
    fn lookup(&self, qname: &str, qtype: RecordType) -> LookupResult;

    /// Returns `true` when the store holds at least one live entry for `qname`
    /// under any record type.
    ///
    /// Used to distinguish a type-level miss (name exists, this qtype absent →
    /// NODATA) from a name-level miss (no records at all → NXDOMAIN).
    fn name_exists(&self, qname: &str) -> bool;

    /// Looks up a cache entry directly from a raw DNS wire query without allocating a String.
    ///
    /// The default falls back to `lookup` via `RawDnsWire::qname_str` / `qtype`.
    /// Override for zero-allocation implementations.
    fn lookup_wire(&self, wire: &[u8]) -> LookupResult {
        match (RawDnsWire::qname_str(wire), RawDnsWire::qtype(wire)) {
            (Some(q), Some(t)) => self.lookup(&q, RecordType::from_u16(t)),
            _ => LookupResult::Miss,
        }
    }

    /// Returns `true` when the store holds at least one live entry for the domain
    /// encoded in the wire-format query, without allocating a String.
    ///
    /// The default falls back to `name_exists` via `RawDnsWire::qname_str`.
    fn name_exists_wire(&self, wire: &[u8]) -> bool {
        match RawDnsWire::qname_str(wire) {
            Some(q) => self.name_exists(&q),
            None => false,
        }
    }

    /// Applies a cache write operation.
    fn update(&self, op: CacheUpdate);

    /// Removes all expired entries from the backing store.
    fn cleanup(&self);
}

/// Configuration for [`DnsStoreMemory`].
pub struct DnsStoreConfig<C: Clock> {
    pub clock: C,
    /// Upper bound on the number of cache entries held simultaneously.
    pub max_entries: usize,
}

/// In-memory [`DnsStore`] backed by [`DnsCacheMemory`].
///
/// Reads acquire only a shared read lock on the active buffer; writers never
/// touch that buffer during a read window, so concurrent reads see zero write
/// contention. See [`DnsCacheMemory`] for the two-phase write protocol.
pub struct DnsStoreMemory<C: Clock + Send + Sync + 'static> {
    inner: DnsCacheMemory<C>,
}

impl DnsStoreMemory<RealClock> {
    /// Creates a store with the real system clock and the default entry limit.
    pub fn new() -> Self {
        Self::with_config(DnsStoreConfig {
            clock: RealClock,
            max_entries: DEFAULT_MAX_ENTRIES,
        })
    }
}

impl<C: Clock + Send + Sync + 'static> DnsStoreMemory<C> {
    /// Creates a store from an explicit configuration.
    ///
    /// Inject a [`FakeClock`] in tests to advance time without sleeping.
    pub fn with_config(config: DnsStoreConfig<C>) -> Self {
        Self {
            inner: DnsCacheMemory::with_config(DnsCacheConfig {
                clock: config.clock,
                max_entries: config.max_entries,
            }),
        }
    }

    /// Inserts a resource record into the cache for `(domain, qtype)`.
    ///
    /// Existing records for the same pair are preserved; the new record is appended
    /// so that repeated calls accumulate into a multi-record round-robin response.
    ///
    /// `state` controls the DNSSEC validation marking. Use
    /// [`ValidationState::Indeterminate`] when DNSSEC is irrelevant to the test.
    pub fn insert_record(
        &self,
        domain: &str,
        qtype: RecordType,
        rdata: Vec<u8>,
        ttl: u32,
        state: ValidationState,
    ) {
        // Preserve any existing answers so that multiple insert_record calls on the
        // same (domain, qtype) accumulate into a single multi-RR response.
        let mut answers = match self.lookup(domain, qtype) {
            LookupResult::RawWire { wire, .. } => {
                let raw: &[u8] = wire.as_ref().as_ref();
                DnsMessage::from_bytes(raw)
                    .map(|m| m.answers)
                    .unwrap_or_default()
            }
            _ => vec![],
        };
        answers.push(DnsResourceRecord::new(
            Domain::new(domain),
            qtype,
            RecordClass::IN,
            ttl,
            rdata,
        ));
        let name = Domain::new(domain);
        let count = answers.len() as u16;
        let question = DnsQuestion {
            size: name.wire_len() + 4,
            name: name.clone(),
            record_type: qtype,
            record_class: RecordClass::IN,
        };
        let mut header = DnsHeader::new();
        header.query_response = true;
        header.response_code = ResponseCode::NoError;
        header.question_count = 1;
        header.answer_count = count;
        let wire = Arc::new(RawDnsWire::from(DnsMessage {
            header,
            questions: vec![question],
            answers,
            authority: vec![],
            additional: vec![],
        }));
        self.update(CacheUpdate::Positive {
            qname: domain.to_string(),
            qtype,
            wire,
            ttl_secs: Some(ttl),
            state,
        });
    }

    /// Number of entries currently held (positive, NXDOMAIN, and NODATA combined).
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// `true` when the store holds no entries at all.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Cumulative count of new-key inserts rejected because the cache was
    /// at its configured entry limit. See [`DnsCacheMemory::insert_rejected`].
    pub fn insert_rejected(&self) -> u64 {
        self.inner.insert_rejected()
    }

    /// Runs a cleanup loop that removes expired entries on the given interval.
    ///
    /// The loop exits when `shutdown` receives `true`, so the caller can coordinate
    /// teardown with other components.
    pub async fn cleanup_loop(
        &self,
        interval: Duration,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) {
        loop {
            tokio::select! {
                _ = tokio::time::sleep(interval) => self.cleanup(),
                _ = shutdown.changed() => break,
            }
        }
    }
}

impl Default for DnsStoreMemory<RealClock> {
    fn default() -> Self {
        Self::new()
    }
}

impl<C: Clock + Send + Sync + 'static> DnsStore for DnsStoreMemory<C> {
    fn lookup(&self, qname: &str, qtype: RecordType) -> LookupResult {
        self.inner.lookup(qname, qtype)
    }

    fn name_exists(&self, qname: &str) -> bool {
        self.inner.name_exists(qname)
    }

    fn lookup_wire(&self, wire: &[u8]) -> LookupResult {
        self.inner.lookup_wire(wire)
    }

    fn name_exists_wire(&self, wire: &[u8]) -> bool {
        self.inner.name_exists_wire(wire)
    }

    fn update(&self, op: CacheUpdate) {
        match op {
            CacheUpdate::Positive {
                qname,
                qtype,
                wire,
                ttl_secs,
                state,
            } => {
                self.inner
                    .store_positive_with_state(&qname, qtype, wire, ttl_secs, state);
            }
            CacheUpdate::Nxdomain {
                qname,
                wire,
                ttl_secs,
                state,
            } => {
                self.inner.store_nxdomain(&qname, ttl_secs, wire, state);
            }
            CacheUpdate::Nodata {
                qname,
                qtype,
                wire,
                ttl_secs,
                state,
            } => {
                self.inner
                    .store_nodata(&qname, qtype, ttl_secs, wire, state);
            }
            CacheUpdate::Remove { qname, qtype } => {
                self.inner.remove(&qname, qtype);
            }
        }
    }

    fn cleanup(&self) {
        self.inner.cleanup();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::dns_message::{DnsHeader, DnsMessage, RecordType, wire::RawDnsWire};
    use crate::utils::time::FakeClock;
    use std::sync::Arc;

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

    fn make_store() -> DnsStoreMemory<RealClock> {
        DnsStoreMemory::new()
    }

    fn make_store_with_clock(clock: FakeClock) -> DnsStoreMemory<FakeClock> {
        DnsStoreMemory::with_config(DnsStoreConfig {
            clock,
            max_entries: 100,
        })
    }

    fn store_positive(
        store: &impl DnsStore,
        qname: &str,
        qtype: RecordType,
        wire: Arc<RawDnsWire>,
        ttl_secs: Option<u32>,
    ) {
        store.update(CacheUpdate::Positive {
            qname: qname.to_string(),
            qtype,
            wire,
            ttl_secs,
            state: ValidationState::Indeterminate,
        });
    }

    fn store_nxdomain(store: &impl DnsStore, qname: &str, ttl_secs: Option<u32>) {
        store.update(CacheUpdate::Nxdomain {
            qname: qname.to_string(),
            wire: None,
            ttl_secs,
            state: ValidationState::Indeterminate,
        });
    }

    #[test]
    fn store_positive_and_lookup() {
        let store = make_store();
        store_positive(
            &store,
            "example.com",
            RecordType::A,
            make_wire(1),
            Some(300),
        );
        assert!(matches!(
            store.lookup("example.com", RecordType::A),
            LookupResult::RawWire { .. }
        ));
    }

    #[test]
    fn lookup_miss_for_unknown_domain() {
        let store = make_store();
        assert!(matches!(
            store.lookup("missing.example.com", RecordType::A),
            LookupResult::Miss
        ));
    }

    #[test]
    fn lookup_miss_for_wrong_type() {
        let store = make_store();
        store_positive(
            &store,
            "example.com",
            RecordType::A,
            make_wire(1),
            Some(300),
        );
        assert!(matches!(
            store.lookup("example.com", RecordType::AAAA),
            LookupResult::Miss
        ));
    }

    #[test]
    fn lookup_is_case_insensitive() {
        let store = make_store();
        store_positive(
            &store,
            "Example.COM",
            RecordType::A,
            make_wire(1),
            Some(300),
        );
        assert!(matches!(
            store.lookup("example.com", RecordType::A),
            LookupResult::RawWire { .. }
        ));
        assert!(matches!(
            store.lookup("EXAMPLE.COM", RecordType::A),
            LookupResult::RawWire { .. }
        ));
    }

    #[test]
    fn nxdomain_hit_for_any_type() {
        let store = make_store();
        store_nxdomain(&store, "gone.example.com", Some(60));
        assert!(matches!(
            store.lookup("gone.example.com", RecordType::A),
            LookupResult::Nxdomain { .. }
        ));
        assert!(matches!(
            store.lookup("gone.example.com", RecordType::AAAA),
            LookupResult::Nxdomain { .. }
        ));
    }

    #[test]
    fn nodata_keeps_its_wire_and_validation_state() {
        // A validated NODATA must still carry its proof and AD verdict when served
        // from the cache.
        let store = make_store();
        let wire = Arc::new(RawDnsWire::from(DnsMessage {
            header: DnsHeader::new(),
            questions: vec![],
            answers: vec![],
            authority: vec![],
            additional: vec![],
        }));
        store.update(CacheUpdate::Nodata {
            qname: "example.com".to_string(),
            qtype: RecordType::AAAA,
            wire: Some(Arc::clone(&wire)),
            ttl_secs: Some(60),
            state: ValidationState::Secure,
        });
        let LookupResult::Nodata {
            wire: Some(cached),
            validation_state,
            ..
        } = store.lookup("example.com", RecordType::AAAA)
        else {
            panic!("expected a NODATA hit with its wire");
        };
        assert!(Arc::ptr_eq(&cached, &wire));
        assert_eq!(validation_state, ValidationState::Secure);
    }

    #[test]
    fn nodata_hit_for_specific_type() {
        let store = make_store();
        store.update(CacheUpdate::Nodata {
            qname: "example.com".to_string(),
            qtype: RecordType::AAAA,
            wire: None,
            ttl_secs: Some(60),
            state: ValidationState::Indeterminate,
        });
        assert!(matches!(
            store.lookup("example.com", RecordType::AAAA),
            LookupResult::Nodata { .. }
        ));
        assert!(matches!(
            store.lookup("example.com", RecordType::A),
            LookupResult::Miss
        ));
    }

    #[test]
    fn nxdomain_shadows_type_level_entry() {
        let store = make_store();
        store_positive(
            &store,
            "example.com",
            RecordType::A,
            make_wire(1),
            Some(300),
        );
        store_nxdomain(&store, "example.com", Some(60));
        assert!(matches!(
            store.lookup("example.com", RecordType::A),
            LookupResult::Nxdomain { .. }
        ));
    }

    #[test]
    fn positive_entry_expires_after_ttl() {
        let clock = FakeClock::new(0);
        let store = make_store_with_clock(clock.clone());

        store_positive(&store, "example.com", RecordType::A, make_wire(1), Some(60));

        clock.set(clock.now_unix_millis() + 59_000);
        assert!(matches!(
            store.lookup("example.com", RecordType::A),
            LookupResult::RawWire { .. }
        ));

        clock.set(clock.now_unix_millis() + 1_000);
        assert!(matches!(
            store.lookup("example.com", RecordType::A),
            LookupResult::Miss
        ));
    }

    #[test]
    fn nxdomain_expires_after_ttl() {
        let clock = FakeClock::new(0);
        let store = make_store_with_clock(clock.clone());

        store_nxdomain(&store, "gone.example.com", Some(30));

        assert!(matches!(
            store.lookup("gone.example.com", RecordType::A),
            LookupResult::Nxdomain { .. }
        ));

        clock.set(clock.now_unix_millis() + 30_000);
        assert!(matches!(
            store.lookup("gone.example.com", RecordType::A),
            LookupResult::Miss
        ));
    }

    #[test]
    fn with_config_injects_clock() {
        let clock = FakeClock::new(0);
        let store = make_store_with_clock(clock);

        store_positive(
            &store,
            "example.com",
            RecordType::A,
            make_wire(42),
            Some(300),
        );
        assert!(matches!(
            store.lookup("example.com", RecordType::A),
            LookupResult::RawWire { .. }
        ));
    }

    #[test]
    fn len_and_insert_rejected_forward_to_the_inner_cache() {
        let store = DnsStoreMemory::with_config(DnsStoreConfig {
            clock: RealClock,
            max_entries: 1,
        });
        assert!(store.is_empty());

        store_positive(
            &store,
            "first.example.com",
            RecordType::A,
            make_wire(1),
            Some(300),
        );
        assert_eq!(store.len(), 1);
        assert_eq!(store.insert_rejected(), 0);

        store_positive(
            &store,
            "second.example.com",
            RecordType::A,
            make_wire(2),
            Some(300),
        );
        assert_eq!(store.len(), 1);
        assert_eq!(store.insert_rejected(), 1);
    }

    #[test]
    fn update_with_secure_state_persists_validation_state() {
        let store = make_store();
        store.update(CacheUpdate::Positive {
            qname: "example.com".to_string(),
            qtype: RecordType::A,
            wire: make_wire(1),
            ttl_secs: Some(300),
            state: ValidationState::Secure,
        });
        let LookupResult::RawWire { state, .. } = store.lookup("example.com", RecordType::A) else {
            panic!("expected RawWire");
        };
        assert_eq!(state, ValidationState::Secure);
    }
}
