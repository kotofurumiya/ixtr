// Registry for ephemeral service registrations.
//
// A service group is identified by its fully qualified domain -- the same
// identity DNS itself uses -- and holds every instance (independent
// registrant) currently serving that domain. This lets multiple clients
// register the same domain concurrently (redundancy, round-robin DNS)
// without colliding: each instance keeps its own IP, TTL, and health check
// state, and only disappears from the group when it deregisters or its own
// renewal window lapses.
//
// Unlike the DnsStore, this registry does not evict entries on TTL expiry on
// its own -- cleanup is explicit via ServiceRegistry::cleanup.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use crate::apiserver::models::{HealthCheckConfig, ProbeKind, ProbeStatus};
use crate::dns::dns_message::RecordType;
use crate::utils::logger::{LogLevel, LogRecord, Logger};

/// A single registrant within a service group.
#[derive(Debug, Clone)]
pub struct Instance {
    pub ip: IpAddr,
    pub ttl_server_secs: u32,
    pub ttl_client_secs: u32,
    /// Unix milliseconds of the most recent renewal. Used for display and stale
    /// detection in cleanup; the registry itself never evicts on TTL.
    pub last_renewed_at: u64,
    pub health_check_liveness: Option<HealthCheckConfig>,
    pub health_check_readiness: Option<HealthCheckConfig>,
    pub liveness: ProbeStatus,
    /// Gates DNS eligibility like a Kubernetes Pod's `Ready` condition: when
    /// `health_check_readiness` is set, the instance is served only while this is
    /// `Success`, so a newly registered instance is held out until its first
    /// successful probe rather than served by default. With no readiness check
    /// configured, the instance is always eligible.
    pub readiness: ProbeStatus,
}

/// All instances currently registered for one domain.
#[derive(Debug, Clone)]
pub struct ServiceGroup {
    /// Fully qualified, lowercased, no trailing dot. This is the group's identity.
    pub domain: String,
    pub zone: String,
    /// Zone-relative name, kept only for display ("@" for the zone apex).
    pub name: String,
    pub instances: HashMap<String, Instance>,
}

/// Management registry for ephemeral service registrations, keyed by domain.
pub struct ServiceRegistry {
    groups: RwLock<HashMap<String, ServiceGroup>>,
    logger: Arc<dyn Logger>,
}

impl ServiceRegistry {
    /// Creates an empty registry.
    pub fn new(logger: Arc<dyn Logger>) -> Self {
        Self {
            groups: RwLock::new(HashMap::new()),
            logger,
        }
    }

    fn lock_write(&self) -> std::sync::RwLockWriteGuard<'_, HashMap<String, ServiceGroup>> {
        self.groups.write().unwrap_or_else(|e| {
            self.logger.log(LogRecord::new(
                LogLevel::Error,
                "ServiceRegistry write lock poisoned; recovering",
            ));
            e.into_inner()
        })
    }

    fn lock_read(&self) -> std::sync::RwLockReadGuard<'_, HashMap<String, ServiceGroup>> {
        self.groups.read().unwrap_or_else(|e| {
            self.logger.log(LogRecord::new(
                LogLevel::Error,
                "ServiceRegistry read lock poisoned; recovering",
            ));
            e.into_inner()
        })
    }

    /// Inserts or replaces one instance within the domain's group. Idempotent:
    /// repeated calls with the same `instance_id` renew it in place. Creates the
    /// group on first use.
    pub fn upsert_instance(
        &self,
        domain: &str,
        zone: &str,
        name: &str,
        instance_id: &str,
        instance: Instance,
    ) {
        let mut groups = self.lock_write();
        let group = groups
            .entry(domain.to_string())
            .or_insert_with(|| ServiceGroup {
                domain: domain.to_string(),
                zone: zone.to_string(),
                name: name.to_string(),
                instances: HashMap::new(),
            });
        group.instances.insert(instance_id.to_string(), instance);
    }

    /// Returns the group registered for `domain`, if any.
    pub fn get_group(&self, domain: &str) -> Option<ServiceGroup> {
        self.lock_read().get(domain).cloned()
    }

    /// Returns one instance within `domain`'s group, if both exist.
    pub fn get_instance(&self, domain: &str, instance_id: &str) -> Option<Instance> {
        self.lock_read()
            .get(domain)
            .and_then(|g| g.instances.get(instance_id))
            .cloned()
    }

    /// Reports whether any instance registered for `domain` would answer
    /// queries of `rtype` (A or AAAA, matched by IP family). Used to reject a
    /// zone record write that would silently clobber a service-synthesized
    /// answer for the same (domain, type) slot.
    pub fn contains_rtype(&self, domain: &str, rtype: RecordType) -> bool {
        self.lock_read().get(domain).is_some_and(|g| {
            g.instances
                .values()
                .any(|i| RecordType::from(i.ip) == rtype)
        })
    }

    /// Returns every group currently registered, across all domains.
    pub fn list_groups(&self) -> Vec<ServiceGroup> {
        self.lock_read().values().cloned().collect()
    }

    /// Returns every group registered under `zone`, for embedding a zone's
    /// services alongside its records in the zone resource.
    pub fn list_groups_for_zone(&self, zone: &str) -> Vec<ServiceGroup> {
        self.lock_read()
            .values()
            .filter(|g| g.zone == zone)
            .cloned()
            .collect()
    }

    /// Removes one instance from its domain's group. Returns the removed instance,
    /// if any. When the group becomes empty it is removed entirely so the map does
    /// not accumulate stale entries for domains with no instances left.
    pub fn remove_instance(&self, domain: &str, instance_id: &str) -> Option<Instance> {
        let mut groups = self.lock_write();
        let group = groups.get_mut(domain)?;
        let removed = group.instances.remove(instance_id);
        if group.instances.is_empty() {
            groups.remove(domain);
        }
        removed
    }

    /// Updates the liveness or readiness probe status for one instance.
    ///
    /// Returns `true` when the transition crosses the `Success` boundary of
    /// [`Instance::readiness`], meaning the caller must resynchronize the DNS
    /// answer set for this domain. Liveness transitions never require a resync.
    ///
    /// If the instance has been deregistered since the probe was dispatched, the
    /// call is silently ignored -- the probe result is no longer relevant.
    pub fn update_probe_status(
        &self,
        domain: &str,
        instance_id: &str,
        kind: ProbeKind,
        status: ProbeStatus,
    ) -> bool {
        let mut groups = self.lock_write();
        let Some(group) = groups.get_mut(domain) else {
            return false;
        };
        let Some(instance) = group.instances.get_mut(instance_id) else {
            return false;
        };

        match kind {
            ProbeKind::Liveness => {
                instance.liveness = status;
                false
            }
            ProbeKind::Readiness => {
                let was_eligible = instance.readiness == ProbeStatus::Success;
                let is_eligible = status == ProbeStatus::Success;
                instance.readiness = status;
                was_eligible != is_eligible
            }
        }
    }

    /// Removes every group belonging to `zone`, regardless of renewal window,
    /// for when a deleted zone leaves its instances with no zone to belong to.
    /// Returns the removed instances, tagged with their domain and instance_id,
    /// so the caller can release probe tasks and DNS records, matching
    /// [`ServiceRegistry::cleanup`]'s contract.
    pub fn remove_zone(&self, zone: &str) -> Vec<(String, String, Instance)> {
        let mut groups = self.lock_write();

        let mut removed = Vec::new();
        groups.retain(|domain, group| {
            if group.zone != zone {
                return true;
            }
            for (instance_id, instance) in group.instances.drain() {
                removed.push((domain.clone(), instance_id, instance));
            }
            false
        });
        removed
    }

    /// Removes instances whose renewal window has elapsed:
    /// `last_renewed_at + ttl_server_secs * 1000 < now_millis`.
    /// Returns the removed instances, tagged with their domain and instance_id, so
    /// the caller can release resources this registry does not own (probe tasks,
    /// DNS records). Groups left empty by this sweep are removed entirely.
    ///
    /// Call from a periodic timer or on demand; the registry never evicts automatically.
    pub fn cleanup(&self, now_millis: u64) -> Vec<(String, String, Instance)> {
        let mut groups = self.lock_write();

        let mut expired = Vec::new();
        groups.retain(|domain, group| {
            group.instances.retain(|instance_id, instance| {
                let expires_at = instance
                    .last_renewed_at
                    .saturating_add(instance.ttl_server_secs as u64 * 1_000);
                let alive = now_millis < expires_at;
                if !alive {
                    expired.push((domain.clone(), instance_id.clone(), instance.clone()));
                }
                alive
            });
            !group.instances.is_empty()
        });
        expired
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    use crate::utils::logger::NoopLogger;

    fn instance(last_renewed_at: u64, ttl_server_secs: u32) -> Instance {
        Instance {
            ip: "127.0.0.1".parse::<IpAddr>().unwrap(),
            ttl_server_secs,
            ttl_client_secs: 30,
            last_renewed_at,
            health_check_liveness: None,
            health_check_readiness: None,
            liveness: ProbeStatus::NotConfigured,
            readiness: ProbeStatus::NotConfigured,
        }
    }

    #[test]
    fn upsert_instance_creates_group_and_is_idempotent() {
        let registry = ServiceRegistry::new(Arc::new(NoopLogger));
        registry.upsert_instance(
            "web.example.test",
            "example.test",
            "web",
            "i1",
            instance(0, 60),
        );
        registry.upsert_instance(
            "web.example.test",
            "example.test",
            "web",
            "i1",
            instance(10, 60),
        );

        let group = registry.get_group("web.example.test").unwrap();
        assert_eq!(group.instances.len(), 1);
        assert_eq!(group.instances["i1"].last_renewed_at, 10);
    }

    #[test]
    fn multiple_instances_coexist_in_the_same_group() {
        let registry = ServiceRegistry::new(Arc::new(NoopLogger));
        registry.upsert_instance(
            "web.example.test",
            "example.test",
            "web",
            "i1",
            instance(0, 60),
        );
        registry.upsert_instance(
            "web.example.test",
            "example.test",
            "web",
            "i2",
            instance(0, 60),
        );

        let group = registry.get_group("web.example.test").unwrap();
        assert_eq!(group.instances.len(), 2);
    }

    #[test]
    fn remove_instance_keeps_group_while_others_remain() {
        let registry = ServiceRegistry::new(Arc::new(NoopLogger));
        registry.upsert_instance(
            "web.example.test",
            "example.test",
            "web",
            "i1",
            instance(0, 60),
        );
        registry.upsert_instance(
            "web.example.test",
            "example.test",
            "web",
            "i2",
            instance(0, 60),
        );

        let removed = registry.remove_instance("web.example.test", "i1");
        assert!(removed.is_some());

        let group = registry.get_group("web.example.test").unwrap();
        assert_eq!(group.instances.len(), 1);
        assert!(group.instances.contains_key("i2"));
    }

    #[test]
    fn remove_instance_removes_group_when_last_instance_leaves() {
        let registry = ServiceRegistry::new(Arc::new(NoopLogger));
        registry.upsert_instance(
            "web.example.test",
            "example.test",
            "web",
            "i1",
            instance(0, 60),
        );

        registry.remove_instance("web.example.test", "i1");

        assert!(registry.get_group("web.example.test").is_none());
    }

    #[test]
    fn update_probe_status_readiness_success_transition_signals_resync() {
        let registry = ServiceRegistry::new(Arc::new(NoopLogger));
        registry.upsert_instance(
            "web.example.test",
            "example.test",
            "web",
            "i1",
            instance(0, 60),
        );

        // NotConfigured -> Failed does not cross the Success boundary: the
        // instance was already ineligible and stays ineligible.
        let resync = registry.update_probe_status(
            "web.example.test",
            "i1",
            ProbeKind::Readiness,
            ProbeStatus::Failed,
        );
        assert!(!resync);

        // Failed -> Success crosses the boundary: the instance becomes eligible
        // for the first time.
        let resync = registry.update_probe_status(
            "web.example.test",
            "i1",
            ProbeKind::Readiness,
            ProbeStatus::Success,
        );
        assert!(resync);

        // Success -> Success does not cross the boundary again.
        let resync = registry.update_probe_status(
            "web.example.test",
            "i1",
            ProbeKind::Readiness,
            ProbeStatus::Success,
        );
        assert!(!resync);

        // Success -> Failed crosses back: the instance loses eligibility.
        let resync = registry.update_probe_status(
            "web.example.test",
            "i1",
            ProbeKind::Readiness,
            ProbeStatus::Failed,
        );
        assert!(resync);
    }

    #[test]
    fn update_probe_status_liveness_never_signals_resync() {
        let registry = ServiceRegistry::new(Arc::new(NoopLogger));
        registry.upsert_instance(
            "web.example.test",
            "example.test",
            "web",
            "i1",
            instance(0, 60),
        );

        let resync = registry.update_probe_status(
            "web.example.test",
            "i1",
            ProbeKind::Liveness,
            ProbeStatus::Failed,
        );
        assert!(!resync);
    }

    #[test]
    fn update_probe_status_on_missing_instance_is_a_no_op() {
        let registry = ServiceRegistry::new(Arc::new(NoopLogger));
        let resync = registry.update_probe_status(
            "web.example.test",
            "missing",
            ProbeKind::Readiness,
            ProbeStatus::Failed,
        );
        assert!(!resync);
    }

    #[test]
    fn cleanup_removes_and_returns_expired_instances() {
        let registry = ServiceRegistry::new(Arc::new(NoopLogger));
        registry.upsert_instance(
            "web.example.test",
            "example.test",
            "web",
            "i1",
            instance(0, 60),
        );

        let expired = registry.cleanup(61_000);

        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].0, "web.example.test");
        assert_eq!(expired[0].1, "i1");
        assert!(registry.get_group("web.example.test").is_none());
    }

    #[test]
    fn cleanup_keeps_instances_within_their_renewal_window() {
        let registry = ServiceRegistry::new(Arc::new(NoopLogger));
        registry.upsert_instance(
            "web.example.test",
            "example.test",
            "web",
            "i1",
            instance(0, 60),
        );

        let expired = registry.cleanup(59_000);

        assert!(expired.is_empty());
        assert!(registry.get_group("web.example.test").is_some());
    }

    #[test]
    fn cleanup_expires_only_the_stale_instance_in_a_multi_instance_group() {
        let registry = ServiceRegistry::new(Arc::new(NoopLogger));
        registry.upsert_instance(
            "web.example.test",
            "example.test",
            "web",
            "stale",
            instance(0, 60),
        );
        registry.upsert_instance(
            "web.example.test",
            "example.test",
            "web",
            "fresh",
            instance(60_000, 60),
        );

        let expired = registry.cleanup(61_000);

        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].1, "stale");

        let group = registry.get_group("web.example.test").unwrap();
        assert_eq!(group.instances.len(), 1);
        assert!(group.instances.contains_key("fresh"));
    }
}
