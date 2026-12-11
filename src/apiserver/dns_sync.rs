// Synchronizes the DNS answer set for a service group with its current
// instance membership.
//
// A service group's DNS record is not simply "whatever the last register call
// wrote" -- it is a live aggregate over every instance currently registered
// under that domain, gated by readiness (see Instance::readiness). This
// module is the single place that recomputes and writes that aggregate, so
// registration, deregistration, TTL expiry, and probe results all route
// through the same logic instead of duplicating it.

use std::net::IpAddr;
use std::sync::Arc;

use crate::apiserver::models::ProbeKind;
use crate::apiserver::models::ProbeStatus;
use crate::apiserver::service_registry::ServiceRegistry;
use crate::dns::dns_message::{
    DnsHeader, DnsMessage, DnsQuestion, DnsResourceRecord, Domain, RecordClass, RecordType,
    wire::RawDnsWire,
};
use crate::server::store::{CacheUpdate, DnsStore};

/// Ties a domain's registered instances to the DNS records that serve them.
pub struct ServiceDnsSync<S: DnsStore> {
    pub registry: Arc<ServiceRegistry>,
    store: Arc<S>,
}

impl<S: DnsStore> ServiceDnsSync<S> {
    /// Ties a registry to the store it keeps synchronized.
    pub fn new(registry: Arc<ServiceRegistry>, store: Arc<S>) -> Self {
        Self { registry, store }
    }

    /// Recomputes and writes the DNS answer set for `domain` from the registry's
    /// current instance membership, applying the readiness gate (see
    /// [`Instance::readiness`]). A/AAAA are aggregated independently, since they
    /// occupy separate (qname, qtype) cache slots; a record type with no
    /// eligible instances left is removed outright rather than left stale.
    pub fn resync(&self, domain: &str) {
        let group = self.registry.get_group(domain);

        let mut v4: Vec<(IpAddr, u32, u32)> = Vec::new(); // (ip, ttl_client_secs, ttl_server_secs)
        let mut v6: Vec<(IpAddr, u32, u32)> = Vec::new();

        if let Some(group) = &group {
            for instance in group.instances.values() {
                let readiness_gated = instance.health_check_readiness.is_some();
                if readiness_gated && instance.readiness != ProbeStatus::Success {
                    continue;
                }
                let bucket = match instance.ip {
                    IpAddr::V4(_) => &mut v4,
                    IpAddr::V6(_) => &mut v6,
                };
                bucket.push((
                    instance.ip,
                    instance.ttl_client_secs,
                    instance.ttl_server_secs,
                ));
            }
        }

        self.sync_rtype(domain, RecordType::A, &v4);
        self.sync_rtype(domain, RecordType::AAAA, &v6);
    }

    fn sync_rtype(&self, domain: &str, rtype: RecordType, records: &[(IpAddr, u32, u32)]) {
        if records.is_empty() {
            self.store.update(CacheUpdate::Remove {
                qname: domain.to_string(),
                qtype: rtype,
            });
            return;
        }

        // An aggregated RRset carries one TTL; use the most conservative (smallest)
        // value contributed by any of its member instances.
        let client_ttl = records.iter().map(|(_, ttl, _)| *ttl).min().unwrap();
        let server_ttl = records.iter().map(|(_, _, ttl)| *ttl).min().unwrap();

        let wire = build_rrset_wire(
            domain,
            rtype,
            client_ttl,
            records.iter().map(|(ip, _, _)| *ip),
        );

        self.store.update(CacheUpdate::Positive {
            qname: domain.to_string(),
            qtype: rtype,
            wire,
            ttl_secs: Some(server_ttl),
            state: crate::dns::dnssec::ValidationState::Indeterminate,
        });
    }

    /// Updates one instance's probe status and resynchronizes DNS if the change
    /// affects which instances are eligible to be served (see
    /// [`ServiceRegistry::update_probe_status`]).
    pub fn update_probe_status_and_resync(
        &self,
        domain: &str,
        instance_id: &str,
        kind: ProbeKind,
        status: ProbeStatus,
    ) {
        let needs_resync = self
            .registry
            .update_probe_status(domain, instance_id, kind, status);
        if needs_resync {
            self.resync(domain);
        }
    }
}

/// Builds a single wire-format DNS message holding one answer per record.
///
/// Used both for the initial multi-instance answer set and for every
/// subsequent resync; the wire always reflects the full current membership
/// rather than being appended to incrementally.
fn build_rrset_wire(
    domain: &str,
    rtype: RecordType,
    ttl_client_secs: u32,
    ips: impl Iterator<Item = IpAddr>,
) -> Arc<RawDnsWire> {
    let name = Domain::new(domain);
    let answers: Vec<DnsResourceRecord> = ips
        .map(|ip| {
            let rdata: Vec<u8> = match ip {
                IpAddr::V4(v4) => v4.octets().to_vec(),
                IpAddr::V6(v6) => v6.octets().to_vec(),
            };
            DnsResourceRecord::new(name.clone(), rtype, RecordClass::IN, ttl_client_secs, rdata)
        })
        .collect();

    let mut header = DnsHeader::new();
    header.query_response = true;
    header.authoritative_answer = true;
    header.question_count = 1;
    header.answer_count = answers.len() as u16;

    Arc::new(RawDnsWire::from(DnsMessage {
        header,
        questions: vec![DnsQuestion {
            size: name.wire_len() + 4,
            name: name.clone(),
            record_type: rtype,
            record_class: RecordClass::IN,
        }],
        answers,
        authority: vec![],
        additional: vec![],
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::apiserver::models::{ProbeKind, ProbeStatus};
    use crate::apiserver::service_registry::Instance;
    use crate::server::store::{DnsStoreConfig, DnsStoreMemory, LookupResult};
    use crate::utils::logger::NoopLogger;
    use crate::utils::time::FakeClock;

    fn sync_fixture() -> ServiceDnsSync<DnsStoreMemory<FakeClock>> {
        let registry = Arc::new(ServiceRegistry::new(Arc::new(NoopLogger)));
        let store = Arc::new(DnsStoreMemory::with_config(DnsStoreConfig {
            clock: FakeClock::new(0),
            max_bytes: 1024 * 1024,
        }));
        ServiceDnsSync::new(registry, store)
    }

    fn instance(ip: &str) -> Instance {
        Instance {
            ip: ip.parse().unwrap(),
            ttl_server_secs: 60,
            ttl_client_secs: 30,
            last_renewed_at: 0,
            health_check_liveness: None,
            health_check_readiness: None,
            liveness: ProbeStatus::NotConfigured,
            readiness: ProbeStatus::NotConfigured,
        }
    }

    fn readiness_checked_instance(ip: &str, status: ProbeStatus) -> Instance {
        Instance {
            health_check_readiness: Some(crate::apiserver::models::HealthCheckConfig {
                probe: crate::apiserver::models::HealthCheckProbe::Tcp {
                    host: "localhost".to_string(),
                    port: 8080,
                },
                interval_ms: 1000,
                timeout_ms: 500,
            }),
            readiness: status,
            ..instance(ip)
        }
    }

    fn decode_answer_ips(wire: &RawDnsWire) -> Vec<IpAddr> {
        let raw: &[u8] = wire.as_ref();
        let msg = DnsMessage::from_bytes(raw).unwrap();
        msg.answers
            .iter()
            .map(|rr| match rr.rdata.len() {
                4 => IpAddr::from(<[u8; 4]>::try_from(rr.rdata.as_slice()).unwrap()),
                16 => IpAddr::from(<[u8; 16]>::try_from(rr.rdata.as_slice()).unwrap()),
                _ => panic!("unexpected rdata length"),
            })
            .collect()
    }

    #[test]
    fn resync_aggregates_multiple_instances_into_one_rrset() {
        let sync = sync_fixture();
        sync.registry.upsert_instance(
            "web.example.test",
            "example.test",
            "web",
            "i1",
            instance("10.0.0.1"),
        );
        sync.registry.upsert_instance(
            "web.example.test",
            "example.test",
            "web",
            "i2",
            instance("10.0.0.2"),
        );

        sync.resync("web.example.test");

        match sync.store.lookup("web.example.test", RecordType::A) {
            LookupResult::RawWire { wire, .. } => {
                let mut ips = decode_answer_ips(&wire);
                ips.sort();
                assert_eq!(
                    ips,
                    vec![
                        "10.0.0.1".parse::<IpAddr>().unwrap(),
                        "10.0.0.2".parse().unwrap()
                    ]
                );
            }
            other => panic!("expected RawWire, got {other:?}"),
        }
    }

    #[test]
    fn resync_excludes_instances_not_yet_ready() {
        let sync = sync_fixture();
        sync.registry.upsert_instance(
            "web.example.test",
            "example.test",
            "web",
            "i1",
            instance("10.0.0.1"),
        );
        let failing = readiness_checked_instance("10.0.0.2", ProbeStatus::Failed);
        sync.registry
            .upsert_instance("web.example.test", "example.test", "web", "i2", failing);

        sync.resync("web.example.test");

        match sync.store.lookup("web.example.test", RecordType::A) {
            LookupResult::RawWire { wire, .. } => {
                let ips = decode_answer_ips(&wire);
                assert_eq!(ips, vec!["10.0.0.1".parse::<IpAddr>().unwrap()]);
            }
            other => panic!("expected RawWire, got {other:?}"),
        }
    }

    #[test]
    fn resync_excludes_instance_with_readiness_configured_but_unconfirmed() {
        let sync = sync_fixture();
        let unconfirmed = readiness_checked_instance("10.0.0.1", ProbeStatus::Unknown);
        sync.registry
            .upsert_instance("web.example.test", "example.test", "web", "i1", unconfirmed);

        sync.resync("web.example.test");

        assert!(matches!(
            sync.store.lookup("web.example.test", RecordType::A),
            LookupResult::Miss
        ));
    }

    #[test]
    fn resync_removes_record_when_all_instances_fail_readiness() {
        let sync = sync_fixture();
        let failing = readiness_checked_instance("10.0.0.1", ProbeStatus::Failed);
        sync.registry
            .upsert_instance("web.example.test", "example.test", "web", "i1", failing);

        sync.resync("web.example.test");

        assert!(matches!(
            sync.store.lookup("web.example.test", RecordType::A),
            LookupResult::Miss
        ));
    }

    #[test]
    fn resync_removes_record_when_group_is_gone() {
        let sync = sync_fixture();
        sync.registry.upsert_instance(
            "web.example.test",
            "example.test",
            "web",
            "i1",
            instance("10.0.0.1"),
        );
        sync.resync("web.example.test");

        sync.registry.remove_instance("web.example.test", "i1");
        sync.resync("web.example.test");

        assert!(matches!(
            sync.store.lookup("web.example.test", RecordType::A),
            LookupResult::Miss
        ));
    }

    #[test]
    fn update_probe_status_and_resync_updates_dns_on_success_transition() {
        let sync = sync_fixture();
        let pending = readiness_checked_instance("10.0.0.1", ProbeStatus::Unknown);
        sync.registry
            .upsert_instance("web.example.test", "example.test", "web", "i1", pending);
        sync.registry.upsert_instance(
            "web.example.test",
            "example.test",
            "web",
            "i2",
            instance("10.0.0.2"),
        );
        sync.resync("web.example.test");

        sync.update_probe_status_and_resync(
            "web.example.test",
            "i1",
            ProbeKind::Readiness,
            ProbeStatus::Success,
        );

        match sync.store.lookup("web.example.test", RecordType::A) {
            LookupResult::RawWire { wire, .. } => {
                let mut ips = decode_answer_ips(&wire);
                ips.sort();
                assert_eq!(
                    ips,
                    vec![
                        "10.0.0.1".parse::<IpAddr>().unwrap(),
                        "10.0.0.2".parse().unwrap()
                    ]
                );
            }
            other => panic!("expected RawWire, got {other:?}"),
        }
    }

    #[test]
    fn update_probe_status_and_resync_leaves_dns_untouched_for_liveness() {
        let sync = sync_fixture();
        sync.registry.upsert_instance(
            "web.example.test",
            "example.test",
            "web",
            "i1",
            instance("10.0.0.1"),
        );
        sync.resync("web.example.test");

        sync.update_probe_status_and_resync(
            "web.example.test",
            "i1",
            ProbeKind::Liveness,
            ProbeStatus::Failed,
        );

        match sync.store.lookup("web.example.test", RecordType::A) {
            LookupResult::RawWire { wire, .. } => {
                let ips = decode_answer_ips(&wire);
                assert_eq!(ips, vec!["10.0.0.1".parse::<IpAddr>().unwrap()]);
            }
            other => panic!("expected RawWire, got {other:?}"),
        }
    }
}
