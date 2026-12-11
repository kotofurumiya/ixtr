//! Authoritative source of truth for DNS zones this server serves.
//!
//! [`ZoneRegistry`] is the single write path for zone data. Every mutation renders
//! the affected RRset to wire format and writes it into the [`DnsStore`] resolution
//! cache as part of the same call, so the management view (used for enumeration via
//! the REST API) and the resolution view (used to answer DNS queries) can never
//! drift apart. Callers never write to the `DnsStore` directly for zone data.
//!
//! The registry is also consulted directly by the DNS query-processing engine (see
//! [`crate::server::query_processor`]) on cache miss, to determine whether a queried
//! name falls under a zone this server is authoritative for and, if so, to attach
//! the zone's SOA to the Authority section of a negative response (RFC 2308 §3).

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};

use crate::dns::dns_message::{DnsResourceRecord, Domain, RecordClass, RecordType, SoaFields};
use crate::dns::dnssec::ValidationState;
use crate::server::store::{CacheUpdate, DnsStore};
use crate::utils::logger::{LogLevel, LogRecord, Logger};

/// Server-side TTL applied when marking a deleted RRset as NODATA in the DnsStore.
const DELETE_NODATA_TTL: u32 = 86_400;

/// Refresh/retry/expire/minimum defaults for an auto-synthesized zone SOA.
/// These are conventional BIND-style defaults; operators can overwrite them by
/// upserting their own SOA RRset at the zone apex.
const DEFAULT_SOA_REFRESH: u32 = 3600;
const DEFAULT_SOA_RETRY: u32 = 900;
const DEFAULT_SOA_EXPIRE: u32 = 604_800;
const DEFAULT_SOA_MINIMUM: u32 = 60;

/// The human-readable RDATA representation of a single record (e.g. "192.0.2.1" for A).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecordContent {
    pub content: String,
}

/// A single RRset entry in the zone registry.
#[derive(Debug, Clone)]
pub struct RRsetEntry {
    pub ttl_client_secs: u32,
    pub records: Vec<RecordContent>,
}

/// All records belonging to one DNS zone.
pub struct Zone {
    pub name: String,
    /// Monotonic change counter, owned entirely by the registry (see
    /// [`Zone::bump_soa`]). Never read or written directly by callers; only
    /// ever incremented via `wrapping_add`, since RFC 1982 treats the 32-bit serial
    /// space as circular and a saturating counter would compare as permanently stale
    /// to a correct RFC 1982 comparator once it wrapped.
    serial: u32,
    records: HashMap<String, HashMap<RecordType, RRsetEntry>>,
}

impl Zone {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            serial: 0,
            records: HashMap::new(),
        }
    }

    /// Inserts or replaces an RRset for the given relative name and record type.
    pub fn upsert(&mut self, name: &str, rtype: RecordType, entry: RRsetEntry) {
        self.records
            .entry(name.to_string())
            .or_default()
            .insert(rtype, entry);
    }

    pub fn get(&self, name: &str, rtype: RecordType) -> Option<&RRsetEntry> {
        self.records.get(name)?.get(&rtype)
    }

    pub fn delete_rrset(&mut self, name: &str, rtype: RecordType) {
        if let Some(inner) = self.records.get_mut(name) {
            inner.remove(&rtype);
            if inner.is_empty() {
                self.records.remove(name);
            }
        }
    }

    pub fn list_records(&self) -> Vec<(String, RecordType, RRsetEntry)> {
        self.records
            .iter()
            .flat_map(|(name, inner)| {
                inner
                    .iter()
                    .map(|(rtype, entry)| (name.clone(), *rtype, entry.clone()))
            })
            .collect()
    }

    pub fn contains(&self, name: &str, rtype: RecordType) -> bool {
        self.records
            .get(name)
            .is_some_and(|inner| inner.contains_key(&rtype))
    }

    /// Returns the FQDN for every name stored in this zone.
    /// Used when deleting a zone to mark all records as NXDOMAIN in the DnsStore.
    pub fn all_fqdns(&self) -> Vec<String> {
        self.records.keys().map(|name| self.fqdn(name)).collect()
    }

    /// Builds the FQDN from a zone-relative name ("@" denotes the zone apex).
    pub fn fqdn(&self, name: &str) -> String {
        if name == "@" {
            self.name.clone()
        } else {
            format!("{name}.{}", self.name)
        }
    }

    /// Bumps this zone's serial and rebuilds its apex SOA RRset from it, returning
    /// the rendered SOA answers ready to publish via [`ZoneRegistry::publish_soa`].
    /// Called exactly once per zone mutation, so the serial is a monotonic count of
    /// changes.
    ///
    /// `override_content`, when set, is the operator's own SOA content submitted
    /// through an explicit `@`/SOA upsert: its mname/rname/refresh/retry/expire/
    /// minimum fields are kept, but its serial is discarded and replaced by this
    /// zone's own counter, which alone is authoritative for its change count; no
    /// upsert path can ever set it directly.
    fn bump_soa(&mut self, override_content: Option<&str>) -> Vec<DnsResourceRecord> {
        self.serial = self.serial.wrapping_add(1);
        let base_content = override_content
            .map(str::to_string)
            .or_else(|| {
                self.get("@", RecordType::SOA)
                    .map(|e| e.records[0].content.clone())
            })
            .unwrap_or_else(|| soa_content(&self.name, self.serial));

        let soa_entry = RRsetEntry {
            ttl_client_secs: DEFAULT_SOA_MINIMUM,
            records: vec![RecordContent {
                content: soa_content_with_serial(&base_content, self.serial),
            }],
        };
        let answers = encode_entry(&self.name, RecordType::SOA, &soa_entry);
        self.upsert("@", RecordType::SOA, soa_entry);
        answers
    }
}

/// Normalizes a zone name to the registry's internal key form: lowercase, no
/// trailing root dot. Applied at every public `ZoneRegistry` entry point that takes
/// a zone name, so zone identity is case-insensitive and dot-tolerant regardless of
/// caller. The HTTP API layer normalizes independently before it ever reaches the
/// registry, but the registry must not rely on that as its only safeguard: any
/// other caller (CLI, tests, future call sites) gets the same guarantee for free.
fn normalize_zone_name(zone: &str) -> String {
    zone.trim_end_matches('.').to_ascii_lowercase()
}

/// Builds the default SOA content synthesized for a newly created zone, following
/// RFC 1035 §3.3.13: "<mname> <rname> <serial> <refresh> <retry> <expire> <minimum>".
fn soa_content(zone: &str, serial: u32) -> String {
    format!(
        "ns1.{zone} hostmaster.{zone} {serial} {DEFAULT_SOA_REFRESH} {DEFAULT_SOA_RETRY} {DEFAULT_SOA_EXPIRE} {DEFAULT_SOA_MINIMUM}"
    )
}

/// Rebuilds an SOA content string with `serial` substituted for its own serial field,
/// keeping mname/rname/refresh/retry/expire/minimum untouched.
///
/// `existing` is always known-good: it is either previously registry-generated
/// content or an operator's content that has already been validated by encoding it
/// (see [`RecordType::encode_content`]) before ever reaching the registry.
fn soa_content_with_serial(existing: &str, serial: u32) -> String {
    let f = SoaFields::parse(existing)
        .expect("existing SOA content is always known-good (see doc comment above)");
    format!(
        "{} {} {serial} {} {} {} {}",
        f.mname, f.rname, f.refresh, f.retry, f.expire, f.minimum
    )
}

/// Renders an RRset entry to a positive DNS response wire, ready for `CacheUpdate::Positive`.
fn render_positive_wire(
    fqdn: &str,
    rtype: RecordType,
    answers: Vec<DnsResourceRecord>,
) -> crate::dns::dns_message::wire::RawDnsWire {
    use crate::dns::dns_message::{DnsHeader, DnsMessage, DnsQuestion};

    let fqdn_domain = Domain::new(fqdn);
    let mut header = DnsHeader::new();
    header.query_response = true;
    header.authoritative_answer = true;
    header.question_count = 1;
    header.answer_count = answers.len() as u16;

    crate::dns::dns_message::wire::RawDnsWire::from(DnsMessage {
        header,
        questions: vec![DnsQuestion {
            name: fqdn_domain.clone(),
            record_type: rtype,
            record_class: RecordClass::IN,
            size: fqdn_domain.wire_len() + 4,
        }],
        answers,
        authority: vec![],
        additional: vec![],
    })
}

/// Encodes an `RRsetEntry`'s human-readable contents into wire-format answer records.
/// Only used for content this server itself generates (e.g. auto-synthesized SOA),
/// where the input is known-good by construction and cannot fail to encode.
fn encode_entry(fqdn: &str, rtype: RecordType, entry: &RRsetEntry) -> Vec<DnsResourceRecord> {
    let fqdn_domain = Domain::new(fqdn);
    entry
        .records
        .iter()
        .map(|r| {
            let rdata = rtype
                .encode_content(&r.content)
                .expect("internally generated record content must always encode");
            DnsResourceRecord::new(
                fqdn_domain.clone(),
                rtype,
                RecordClass::IN,
                entry.ttl_client_secs,
                rdata,
            )
        })
        .collect()
}

/// Authoritative registry of zones this server serves, and the sole write path
/// for zone data. See the module-level documentation for the tandem-store rationale.
pub struct ZoneRegistry {
    zones: RwLock<HashMap<String, Zone>>,
    logger: Arc<dyn Logger>,
}

impl ZoneRegistry {
    pub fn new(logger: Arc<dyn Logger>) -> Self {
        Self {
            zones: RwLock::new(HashMap::new()),
            logger,
        }
    }

    fn with_write_lock<T>(&self, f: impl FnOnce(&mut HashMap<String, Zone>) -> T) -> T {
        let mut guard = self.zones.write().unwrap_or_else(|e| {
            self.logger.log(LogRecord::new(
                LogLevel::Error,
                "ZoneRegistry write lock poisoned; recovering",
            ));
            e.into_inner()
        });
        f(&mut guard)
    }

    fn with_read_lock<T>(&self, f: impl FnOnce(&HashMap<String, Zone>) -> T) -> T {
        let guard = self.zones.read().unwrap_or_else(|e| {
            self.logger.log(LogRecord::new(
                LogLevel::Error,
                "ZoneRegistry read lock poisoned; recovering",
            ));
            e.into_inner()
        });
        f(&guard)
    }

    /// Creates `zone` in `zones` if it does not already exist. Returns whether a
    /// zone was actually created, so the caller can decide whether to seed it.
    ///
    /// Must run inside the same [`Self::with_write_lock`] call as any mutation
    /// that follows for the same zone: creating and seeding a zone across two
    /// separate lock acquisitions would leave a window for a concurrent delete to
    /// remove the zone in between, turning a later lookup that assumes the zone
    /// still exists into a panic that poisons the lock. A zone inserted here but
    /// not yet seeded with an apex SOA never escapes the write lock: every caller
    /// seeds it (via [`Zone::bump_soa`]) before the critical section ends.
    fn ensure_zone_locked(zones: &mut HashMap<String, Zone>, zone: &str) -> bool {
        if zones.contains_key(zone) {
            return false;
        }
        zones.insert(zone.to_string(), Zone::new(zone));
        true
    }

    /// Publishes a zone apex's rendered SOA answers into `store`. Called after every
    /// [`Zone::bump_soa`], once the write lock has been released.
    fn publish_soa(store: &dyn DnsStore, zone: &str, answers: Vec<DnsResourceRecord>) {
        store.update(CacheUpdate::Positive {
            qname: zone.to_string(),
            qtype: RecordType::SOA,
            wire: Arc::new(render_positive_wire(zone, RecordType::SOA, answers)),
            ttl_secs: None,
            state: ValidationState::Indeterminate,
        });
    }

    /// Creates a zone if one does not already exist. Idempotent.
    ///
    /// A newly created zone is seeded with a default SOA record at its apex, written
    /// to both the registry and `store`, so every zone this server manages always has
    /// one, matching the RFC 1035 §4.3.2 requirement that a zone apex carry an SOA.
    pub fn ensure_zone(&self, store: &dyn DnsStore, zone: &str) {
        let zone = normalize_zone_name(zone);
        let soa_answers = self.with_write_lock(|zones| {
            if !Self::ensure_zone_locked(zones, &zone) {
                return None;
            }
            let z = zones
                .get_mut(&zone)
                .expect("ensure_zone_locked guarantees presence, same critical section");
            Some(z.bump_soa(None))
        });
        if let Some(answers) = soa_answers {
            Self::publish_soa(store, &zone, answers);
            self.logger
                .log(LogRecord::new(LogLevel::Info, "zone created").field("zone", zone));
        }
    }

    /// Inserts or replaces an RRset, rendering it into `store` as the same call.
    /// Creates the zone (with its default SOA) implicitly if it does not exist.
    /// Every call bumps the zone's serial exactly once, whether it targets the apex
    /// SOA itself or any other RRset (see [`Zone::bump_soa`]).
    ///
    /// `answers` must be the wire-format rendering of `entry.records` for `rtype`;
    /// callers validate and encode record content at the API boundary (records with
    /// invalid content are rejected there before ever reaching the registry). When
    /// `rtype` is SOA at the zone apex, `answers` is discarded in favor of the
    /// registry's own re-rendering with the bumped serial.
    pub fn upsert(
        &self,
        store: &dyn DnsStore,
        zone: &str,
        name: &str,
        rtype: RecordType,
        entry: RRsetEntry,
        answers: Vec<DnsResourceRecord>,
    ) {
        let zone = normalize_zone_name(zone);
        let is_soa_apex = name == "@" && rtype == RecordType::SOA;

        // Zone creation/seeding and the RRset upsert happen in one lock acquisition:
        // splitting them (as a separate `ensure_zone` call followed by a second
        // `get_mut`) would reopen the same panic-on-concurrent-delete window that
        // `ensure_zone_locked`'s doc comment describes.
        let (soa_answers, fqdn) = self.with_write_lock(|zones| {
            Self::ensure_zone_locked(zones, &zone);
            let z = zones
                .get_mut(&zone)
                .expect("ensure_zone_locked guarantees presence, same critical section");
            let fqdn = z.fqdn(name);

            let override_content = is_soa_apex
                .then(|| entry.records.first().map(|r| r.content.as_str()))
                .flatten();
            let soa_answers = z.bump_soa(override_content);

            if !is_soa_apex {
                z.upsert(name, rtype, entry);
            }
            (soa_answers, fqdn)
        });

        Self::publish_soa(store, &zone, soa_answers);

        if !is_soa_apex {
            // Zone records have no server-side TTL: they persist until explicitly deleted.
            store.update(CacheUpdate::Positive {
                qname: fqdn.clone(),
                qtype: rtype,
                wire: Arc::new(render_positive_wire(&fqdn, rtype, answers)),
                ttl_secs: None,
                state: ValidationState::Indeterminate,
            });
        }

        self.logger.log(
            LogRecord::new(LogLevel::Info, "record upserted")
                .field("zone", zone)
                .field("name", name.to_string())
                .field("rtype", rtype.to_string()),
        );
    }

    pub fn get(&self, zone: &str, name: &str, rtype: RecordType) -> Option<RRsetEntry> {
        let zone = normalize_zone_name(zone);
        self.with_read_lock(|zones| zones.get(&zone)?.get(name, rtype).cloned())
    }

    /// Removes an RRset from the registry, bumps the zone's serial, and marks the
    /// RRset NODATA in `store`.
    ///
    /// The apex SOA itself cannot be removed this way and the call is a no-op for
    /// it: a zone must always carry one (RFC 1035 §4.3.2), and the only way to get
    /// rid of it is to delete the whole zone via [`Self::delete_zone`].
    pub fn delete_rrset(&self, store: &dyn DnsStore, zone: &str, name: &str, rtype: RecordType) {
        let zone = normalize_zone_name(zone);
        if name == "@" && rtype == RecordType::SOA {
            return;
        }
        let result = self.with_write_lock(|zones| {
            let z = zones.get_mut(&zone)?;
            let fqdn = z.fqdn(name);
            z.delete_rrset(name, rtype);
            let soa_answers = z.bump_soa(None);
            Some((fqdn, soa_answers))
        });
        let Some((fqdn, soa_answers)) = result else {
            return;
        };
        Self::publish_soa(store, &zone, soa_answers);
        store.update(CacheUpdate::Nodata {
            qname: fqdn,
            qtype: rtype,
            wire: None,
            ttl_secs: Some(DELETE_NODATA_TTL),
            state: ValidationState::Indeterminate,
        });
        self.logger.log(
            LogRecord::new(LogLevel::Info, "record deleted")
                .field("zone", zone)
                .field("name", name.to_string())
                .field("rtype", rtype.to_string()),
        );
    }

    /// Removes the zone and marks every one of its FQDNs as NXDOMAIN in `store`.
    pub fn delete_zone(&self, store: &dyn DnsStore, zone: &str) {
        let zone = normalize_zone_name(zone);
        let removed = self.with_write_lock(|zones| zones.remove(&zone).map(|z| z.all_fqdns()));
        let record_count = removed.as_ref().map_or(0, Vec::len);
        let fqdns = removed.unwrap_or_default();
        let targets = if fqdns.is_empty() {
            vec![zone.clone()]
        } else {
            fqdns
        };
        for fqdn in targets {
            store.update(CacheUpdate::Nxdomain {
                qname: fqdn,
                wire: None,
                ttl_secs: None,
                state: ValidationState::Indeterminate,
            });
        }
        self.logger.log(
            LogRecord::new(LogLevel::Info, "zone deleted")
                .field("zone", zone)
                .field("record_count", record_count as i64),
        );
    }

    pub fn list_zones(&self) -> Vec<String> {
        self.with_read_lock(|zones| zones.keys().cloned().collect())
    }

    pub fn list_records(&self, zone: &str) -> Vec<(String, RecordType, RRsetEntry)> {
        let zone = normalize_zone_name(zone);
        self.with_read_lock(|zones| {
            zones
                .get(&zone)
                .map(|z| z.list_records())
                .unwrap_or_default()
        })
    }

    pub fn zone_exists(&self, zone: &str) -> bool {
        let zone = normalize_zone_name(zone);
        self.with_read_lock(|zones| zones.contains_key(&zone))
    }

    /// Returns true when a zone record already occupies the given (zone, name, rtype) slot.
    /// Used to enforce zone-record priority over service registrations.
    pub fn contains(&self, zone: &str, name: &str, rtype: RecordType) -> bool {
        let zone = normalize_zone_name(zone);
        self.with_read_lock(|zones| zones.get(&zone).is_some_and(|z| z.contains(name, rtype)))
    }

    /// Finds the zone owning `qname` by walking from the full name up to its parent
    /// labels, returning the longest (most specific) matching zone apex.
    ///
    /// This is only ever invoked from the cache-miss path in the query processor, so
    /// the O(depth) walk over an O(1) HashMap lookup per label costs nothing on the
    /// hot (cache-hit) path.
    pub fn find_zone_for_name(&self, qname: &str) -> Option<String> {
        let qname = normalize_zone_name(qname);
        self.with_read_lock(|zones| {
            let labels: Vec<&str> = qname.split('.').collect();
            for start in 0..labels.len() {
                let candidate = labels[start..].join(".");
                if zones.contains_key(&candidate) {
                    return Some(candidate);
                }
            }
            None
        })
    }

    /// Builds the Authority-section SOA resource record for `zone`, if it has one.
    pub fn soa_rr(&self, zone: &str) -> Option<DnsResourceRecord> {
        let zone = normalize_zone_name(zone);
        let entry =
            self.with_read_lock(|zones| zones.get(&zone)?.get("@", RecordType::SOA).cloned())?;
        encode_entry(&zone, RecordType::SOA, &entry)
            .into_iter()
            .next()
    }

    /// Number of zones currently loaded. Read by the `dns.zone.count` observable gauge.
    pub fn zone_count(&self) -> usize {
        self.with_read_lock(|zones| zones.len())
    }

    /// Number of records loaded across all zones. Read by the
    /// `dns.record.count` observable gauge.
    pub fn record_count(&self) -> usize {
        self.with_read_lock(|zones| {
            zones
                .values()
                .map(|z| z.records.values().map(HashMap::len).sum::<usize>())
                .sum()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::store::{DnsStoreMemory, LookupResult};
    use crate::utils::logger::NoopLogger;
    use crate::utils::time::RealClock;

    fn registry() -> ZoneRegistry {
        ZoneRegistry::new(Arc::new(NoopLogger))
    }

    fn store() -> Arc<DnsStoreMemory<RealClock>> {
        Arc::new(DnsStoreMemory::new())
    }

    #[test]
    fn ensure_zone_synthesizes_default_soa_in_registry_and_store() {
        let reg = registry();
        let store = store();
        reg.ensure_zone(&*store, "example.com");

        assert!(reg.get("example.com", "@", RecordType::SOA).is_some());
        assert!(matches!(
            store.lookup("example.com", RecordType::SOA),
            LookupResult::RawWire { .. }
        ));
    }

    #[test]
    fn ensure_zone_is_idempotent() {
        let reg = registry();
        let store = store();
        reg.ensure_zone(&*store, "example.com");
        let first = reg.soa_rr("example.com");
        reg.ensure_zone(&*store, "example.com");
        let second = reg.soa_rr("example.com");
        assert_eq!(
            first, second,
            "second ensure_zone must not resynthesize the SOA"
        );
    }

    #[test]
    fn upsert_writes_to_both_registry_and_store() {
        let reg = registry();
        let store = store();
        let fqdn = "www.example.com";
        let answers = vec![DnsResourceRecord::new(
            Domain::new(fqdn),
            RecordType::A,
            RecordClass::IN,
            300,
            vec![192, 0, 2, 1],
        )];
        reg.upsert(
            &*store,
            "example.com",
            "www",
            RecordType::A,
            RRsetEntry {
                ttl_client_secs: 300,
                records: vec![RecordContent {
                    content: "192.0.2.1".to_string(),
                }],
            },
            answers,
        );

        assert!(reg.get("example.com", "www", RecordType::A).is_some());
        assert!(matches!(
            store.lookup(fqdn, RecordType::A),
            LookupResult::RawWire { .. }
        ));
    }

    #[test]
    fn delete_rrset_marks_nodata_in_store() {
        let reg = registry();
        let store = store();
        let fqdn = "www.example.com";
        reg.upsert(
            &*store,
            "example.com",
            "www",
            RecordType::A,
            RRsetEntry {
                ttl_client_secs: 300,
                records: vec![RecordContent {
                    content: "192.0.2.1".to_string(),
                }],
            },
            vec![DnsResourceRecord::new(
                Domain::new(fqdn),
                RecordType::A,
                RecordClass::IN,
                300,
                vec![192, 0, 2, 1],
            )],
        );

        reg.delete_rrset(&*store, "example.com", "www", RecordType::A);

        assert!(reg.get("example.com", "www", RecordType::A).is_none());
        assert!(matches!(
            store.lookup(fqdn, RecordType::A),
            LookupResult::Nodata { .. }
        ));
    }

    #[test]
    fn delete_zone_marks_all_fqdns_nxdomain() {
        let reg = registry();
        let store = store();
        reg.upsert(
            &*store,
            "example.com",
            "www",
            RecordType::A,
            RRsetEntry {
                ttl_client_secs: 300,
                records: vec![RecordContent {
                    content: "192.0.2.1".to_string(),
                }],
            },
            vec![DnsResourceRecord::new(
                Domain::new("www.example.com"),
                RecordType::A,
                RecordClass::IN,
                300,
                vec![192, 0, 2, 1],
            )],
        );

        reg.delete_zone(&*store, "example.com");

        assert!(!reg.zone_exists("example.com"));
        assert!(matches!(
            store.lookup("www.example.com", RecordType::A),
            LookupResult::Nxdomain { .. }
        ));
        assert!(matches!(
            store.lookup("example.com", RecordType::SOA),
            LookupResult::Nxdomain { .. }
        ));
    }

    #[test]
    fn find_zone_for_name_matches_apex_and_subdomains() {
        let reg = registry();
        let store = store();
        reg.ensure_zone(&*store, "example.com");

        assert_eq!(
            reg.find_zone_for_name("example.com"),
            Some("example.com".to_string())
        );
        assert_eq!(
            reg.find_zone_for_name("www.example.com"),
            Some("example.com".to_string())
        );
        assert_eq!(
            reg.find_zone_for_name("deep.sub.example.com"),
            Some("example.com".to_string())
        );
        assert_eq!(reg.find_zone_for_name("other.test"), None);
    }

    #[test]
    fn find_zone_for_name_prefers_most_specific_zone() {
        let reg = registry();
        let store = store();
        reg.ensure_zone(&*store, "example.com");
        reg.ensure_zone(&*store, "sub.example.com");

        assert_eq!(
            reg.find_zone_for_name("host.sub.example.com"),
            Some("sub.example.com".to_string()),
            "the more specific delegated zone must win over its parent"
        );
    }

    #[test]
    fn find_zone_for_name_is_case_insensitive_and_ignores_trailing_dot() {
        let reg = registry();
        let store = store();
        reg.ensure_zone(&*store, "example.com");

        assert_eq!(
            reg.find_zone_for_name("WWW.EXAMPLE.COM."),
            Some("example.com".to_string())
        );
    }

    #[test]
    fn soa_rr_encodes_apex_domain_and_soa_type() {
        let reg = registry();
        let store = store();
        reg.ensure_zone(&*store, "example.com");

        let rr = reg.soa_rr("example.com").expect("zone must have an SOA");
        assert_eq!(rr.record_type, RecordType::SOA);
        assert_eq!(rr.name, Domain::new("example.com"));
    }

    #[test]
    fn soa_rr_returns_none_for_unknown_zone() {
        let reg = registry();
        assert!(reg.soa_rr("unknown.test").is_none());
    }

    /// Extracts the serial field out of an SOA RRset's content string.
    fn serial_of(entry: &RRsetEntry) -> u32 {
        entry.records[0]
            .content
            .split_whitespace()
            .nth(2)
            .expect("SOA content always has a serial field")
            .parse()
            .expect("SOA serial field is always numeric")
    }

    fn a_record_upsert(reg: &ZoneRegistry, store: &DnsStoreMemory<RealClock>, zone: &str) {
        reg.upsert(
            store,
            zone,
            "www",
            RecordType::A,
            RRsetEntry {
                ttl_client_secs: 300,
                records: vec![RecordContent {
                    content: "192.0.2.1".to_string(),
                }],
            },
            vec![DnsResourceRecord::new(
                Domain::new(format!("www.{zone}")),
                RecordType::A,
                RecordClass::IN,
                300,
                vec![192, 0, 2, 1],
            )],
        );
    }

    #[test]
    fn upsert_of_non_soa_rrset_bumps_serial_exactly_once() {
        let reg = registry();
        let store = store();
        reg.ensure_zone(&*store, "example.com");
        let before = serial_of(&reg.get("example.com", "@", RecordType::SOA).unwrap());

        a_record_upsert(&reg, &store, "example.com");

        let after = serial_of(&reg.get("example.com", "@", RecordType::SOA).unwrap());
        assert_eq!(after, before + 1);
    }

    #[test]
    fn upsert_into_brand_new_zone_bumps_serial_only_once() {
        let reg = registry();
        let store = store();

        // No prior `ensure_zone` call: the zone is created implicitly by this upsert.
        a_record_upsert(&reg, &store, "example.com");

        let serial = serial_of(&reg.get("example.com", "@", RecordType::SOA).unwrap());
        assert_eq!(
            serial, 1,
            "zone creation and its first record share one bump"
        );
    }

    #[test]
    fn delete_rrset_bumps_serial() {
        let reg = registry();
        let store = store();
        reg.ensure_zone(&*store, "example.com");
        a_record_upsert(&reg, &store, "example.com");
        let before = serial_of(&reg.get("example.com", "@", RecordType::SOA).unwrap());

        reg.delete_rrset(&*store, "example.com", "www", RecordType::A);

        let after = serial_of(&reg.get("example.com", "@", RecordType::SOA).unwrap());
        assert_eq!(after, before + 1);
    }

    #[test]
    fn deleting_apex_soa_is_a_no_op() {
        let reg = registry();
        let store = store();
        reg.ensure_zone(&*store, "example.com");

        reg.delete_rrset(&*store, "example.com", "@", RecordType::SOA);

        assert!(
            reg.get("example.com", "@", RecordType::SOA).is_some(),
            "a zone must always carry an apex SOA (RFC 1035 §4.3.2)"
        );
    }

    #[test]
    fn operator_upsert_of_soa_keeps_their_fields_but_ignores_their_serial() {
        let reg = registry();
        let store = store();
        reg.ensure_zone(&*store, "example.com");
        let before = serial_of(&reg.get("example.com", "@", RecordType::SOA).unwrap());

        // The operator sets their own mname/rname/timers and an arbitrary serial.
        let submitted = "ns1.example.com hostmaster.example.com 999999 7200 1800 1209600 300";
        reg.upsert(
            &*store,
            "example.com",
            "@",
            RecordType::SOA,
            RRsetEntry {
                ttl_client_secs: 60,
                records: vec![RecordContent {
                    content: submitted.to_string(),
                }],
            },
            vec![],
        );

        let entry = reg.get("example.com", "@", RecordType::SOA).unwrap();
        let fields: Vec<&str> = entry.records[0].content.split_whitespace().collect();
        assert_eq!(fields[0], "ns1.example.com");
        assert_eq!(fields[1], "hostmaster.example.com");
        assert_eq!(
            fields[2],
            (before + 1).to_string(),
            "the registry's own serial must win over whatever the operator submitted"
        );
        assert_eq!(fields[3], "7200");
        assert_eq!(fields[4], "1800");
        assert_eq!(fields[5], "1209600");
        assert_eq!(fields[6], "300");
    }

    #[test]
    fn serial_wraps_around_instead_of_saturating() {
        let reg = registry();
        let store = store();
        reg.ensure_zone(&*store, "example.com");
        reg.with_write_lock(|zones| {
            zones.get_mut("example.com").unwrap().serial = u32::MAX;
        });

        a_record_upsert(&reg, &store, "example.com");

        let serial = serial_of(&reg.get("example.com", "@", RecordType::SOA).unwrap());
        assert_eq!(
            serial, 0,
            "RFC 1982 serial space is circular: MAX + 1 wraps to 0"
        );
    }

    /// Every zone-name-keyed method normalizes its input, so a zone created with
    /// mixed case and a trailing root dot is reachable (and mutable) through any
    /// other casing/dot variant.
    #[test]
    fn zone_name_is_normalized_across_all_entry_points() {
        let reg = registry();
        let store = store();
        reg.ensure_zone(&*store, "Example.COM.");

        assert!(reg.zone_exists("example.com"));
        assert!(reg.get("EXAMPLE.COM", "@", RecordType::SOA).is_some());
        assert!(reg.soa_rr("example.com.").is_some());
        assert_eq!(reg.list_records("Example.Com").len(), 1);

        reg.upsert(
            &*store,
            "EXAMPLE.COM.",
            "www",
            RecordType::A,
            RRsetEntry {
                ttl_client_secs: 300,
                records: vec![RecordContent {
                    content: "192.0.2.1".to_string(),
                }],
            },
            vec![DnsResourceRecord::new(
                Domain::new("www.example.com"),
                RecordType::A,
                RecordClass::IN,
                300,
                vec![192, 0, 2, 1],
            )],
        );
        assert!(reg.contains("example.com", "www", RecordType::A));

        reg.delete_rrset(&*store, "Example.com", "www", RecordType::A);
        assert!(reg.get("example.com", "www", RecordType::A).is_none());

        reg.delete_zone(&*store, "EXAMPLE.COM");
        assert!(!reg.zone_exists("example.com"));
    }

    /// Regression test for a TOCTOU race that used to exist when zone creation and
    /// seeding released and reacquired the write lock between the two steps: a
    /// concurrent delete in that window could remove the zone in between and turn
    /// a later lookup into a live panic, poisoning the lock for every other
    /// caller. Zone creation and the subsequent mutation now run inside one lock
    /// acquisition (see [`Self::ensure_zone_locked`]), so this loop must complete
    /// without any thread panicking.
    #[test]
    fn concurrent_upsert_and_delete_zone_does_not_panic() {
        let reg = Arc::new(registry());
        let store = store();

        std::thread::scope(|scope| {
            let upserter = {
                let reg = Arc::clone(&reg);
                let store = Arc::clone(&store);
                scope.spawn(move || {
                    for _ in 0..500 {
                        reg.upsert(
                            &*store,
                            "race.test",
                            "www",
                            RecordType::A,
                            RRsetEntry {
                                ttl_client_secs: 300,
                                records: vec![RecordContent {
                                    content: "192.0.2.1".to_string(),
                                }],
                            },
                            vec![DnsResourceRecord::new(
                                Domain::new("www.race.test"),
                                RecordType::A,
                                RecordClass::IN,
                                300,
                                vec![192, 0, 2, 1],
                            )],
                        );
                    }
                })
            };
            let deleter = {
                let reg = Arc::clone(&reg);
                let store = Arc::clone(&store);
                scope.spawn(move || {
                    for _ in 0..500 {
                        reg.delete_zone(&*store, "race.test");
                    }
                })
            };
            assert!(upserter.join().is_ok(), "upsert thread must not panic");
            assert!(deleter.join().is_ok(), "delete_zone thread must not panic");
        });
    }

    #[test]
    fn zone_count_and_record_count_reflect_loaded_state() {
        let reg = registry();
        let store = store();
        assert_eq!(reg.zone_count(), 0);
        assert_eq!(reg.record_count(), 0);

        reg.ensure_zone(&*store, "example.com");
        // ensure_zone seeds the apex SOA, which counts as one record.
        assert_eq!(reg.zone_count(), 1);
        assert_eq!(reg.record_count(), 1);

        a_record_upsert(&reg, &store, "example.com");
        assert_eq!(reg.zone_count(), 1);
        assert_eq!(reg.record_count(), 2);

        reg.ensure_zone(&*store, "other.test");
        assert_eq!(reg.zone_count(), 2);
        assert_eq!(reg.record_count(), 3);

        reg.delete_zone(&*store, "other.test");
        assert_eq!(reg.zone_count(), 1);
        assert_eq!(reg.record_count(), 2);
    }

    /// A panic while holding the write lock (e.g. an unrelated bug in a future
    /// change) poisons the `RwLock`; `with_write_lock`'s recovery must still let
    /// subsequent, unrelated calls proceed rather than panicking forever.
    #[test]
    fn write_lock_recovers_after_poisoning() {
        let reg = registry();

        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            reg.with_write_lock(|_zones| panic!("simulated poisoning"));
        }));
        assert!(poisoned.is_err());

        // The registry must still be usable: the poison-recovery path in
        // `with_write_lock` logs and continues rather than propagating the poison.
        let store = store();
        reg.ensure_zone(&*store, "example.com");
        assert!(reg.zone_exists("example.com"));
    }
}
