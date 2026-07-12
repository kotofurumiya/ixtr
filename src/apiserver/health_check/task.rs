// Per-probe background task.
//
// Each health check probe runs as an independent tokio task. The task loops
// indefinitely: sleep, execute probe, update status, repeat. It exits cleanly
// when the shutdown signal fires -- including during an in-flight probe -- or
// when its JoinHandle is aborted (on service removal or config change).

use std::sync::Arc;
use std::time::Duration;

use rand::RngExt;
use tokio::sync::watch;

use crate::apiserver::dns_sync::ServiceDnsSync;
use crate::apiserver::models::{HealthCheckConfig, ProbeKind, ProbeStatus};
use crate::server::store::DnsStore;
use crate::utils::logger::{LogLevel, LogRecord, Logger};

use super::probe::ProbeExecutor;

/// Identifies which instance's which probe slot a `run_probe` task is monitoring.
pub struct ProbeTarget {
    pub domain: String,
    pub instance_id: String,
    pub kind: ProbeKind,
}

/// Runs a single health check probe in a loop until shutdown or abort.
///
/// On entry, a random jitter delay is applied to spread the first probe across
/// time when many services start simultaneously (thundering herd mitigation).
/// After that, the loop fires every `config.interval_ms` milliseconds.
///
/// Shutdown is monitored both during the inter-probe sleep and during probe
/// execution itself, so the task exits promptly regardless of where in the
/// cycle the signal arrives.
pub async fn run_probe<S: DnsStore>(
    target: ProbeTarget,
    config: HealthCheckConfig,
    sync: Arc<ServiceDnsSync<S>>,
    executor: Arc<dyn ProbeExecutor>,
    logger: Arc<dyn Logger>,
    mut shutdown: watch::Receiver<bool>,
) {
    let ProbeTarget {
        domain,
        instance_id,
        kind,
    } = target;

    // Thundering herd mitigation: stagger the first probe by a random offset
    // within [0, interval_ms). This avoids a spike of simultaneous probes when
    // many services register at the same time (e.g. on a rolling restart).
    let interval = config.interval_ms as u64;
    let jitter_ms = if interval > 0 {
        rand::rng().random_range(0..interval)
    } else {
        0
    };

    tokio::select! {
        _ = tokio::time::sleep(Duration::from_millis(jitter_ms)) => {}
        _ = shutdown.changed() => return,
    }

    loop {
        // Monitor shutdown during the probe itself so that a long TCP timeout
        // does not hold up graceful shutdown for the full timeout duration.
        let probe_ok = tokio::select! {
            result = executor.execute(&config.probe, Duration::from_millis(config.timeout_ms as u64)) => result,
            _ = shutdown.changed() => return,
        };

        let new_status = if probe_ok {
            ProbeStatus::Success
        } else {
            // Log every failure so operators can see flapping or unreachable services.
            let kind_label = match kind {
                ProbeKind::Liveness => "liveness",
                ProbeKind::Readiness => "readiness",
            };
            logger.log(
                LogRecord::new(LogLevel::Warn, "health check probe failed")
                    .field("domain", domain.as_str())
                    .field("instance_id", instance_id.as_str())
                    .field("kind", kind_label),
            );
            ProbeStatus::Failed
        };

        // If the instance was deregistered while the probe was in flight, this
        // call is a no-op -- ServiceRegistry::update_probe_status silently
        // ignores unknown domains/instance_ids.
        sync.update_probe_status_and_resync(&domain, &instance_id, kind, new_status);

        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(interval)) => {}
            _ = shutdown.changed() => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Arc;

    use tokio::sync::watch;

    use crate::apiserver::dns_sync::ServiceDnsSync;
    use crate::apiserver::health_check::probe::FakeProbeExecutor;
    use crate::apiserver::models::{HealthCheckConfig, HealthCheckProbe, ProbeKind, ProbeStatus};
    use crate::apiserver::service_registry::{Instance, ServiceRegistry};
    use crate::server::store::{DnsStore, DnsStoreMemory, LookupResult};
    use crate::utils::logger::NoopLogger;
    use crate::utils::time::RealClock;

    // The yield_now + advance + yield_now pattern used in every test below
    // follows tokio's paused-time semantics:
    //
    //   1. yield_now  -- lets the spawned task start and register its first sleep timer.
    //                    Without this, advance() fires before any timer exists and
    //                    has no effect.
    //   2. advance(N) -- moves the mock clock forward, waking all timers within [0, N].
    //   3. yield_now  -- lets the newly woken task run its probe and call
    //                    update_probe_status_and_resync before the assertion.

    fn instance() -> Instance {
        Instance {
            ip: "127.0.0.1".parse().unwrap(),
            ttl_server_secs: 60,
            ttl_client_secs: 30,
            last_renewed_at: 0,
            health_check_liveness: None,
            health_check_readiness: None,
            liveness: ProbeStatus::Unknown,
            readiness: ProbeStatus::Unknown,
        }
    }

    fn sync_fixture() -> (
        Arc<ServiceDnsSync<DnsStoreMemory<RealClock>>>,
        Arc<DnsStoreMemory<RealClock>>,
    ) {
        let registry = Arc::new(ServiceRegistry::new(Arc::new(NoopLogger)));
        let store = Arc::new(DnsStoreMemory::new());
        (
            Arc::new(ServiceDnsSync::new(registry, Arc::clone(&store))),
            store,
        )
    }

    #[tokio::test(start_paused = true)]
    async fn probe_updates_status_to_success() {
        let (sync, _store) = sync_fixture();
        sync.registry
            .upsert_instance("svc.example.com", "example.com", "svc", "i1", instance());

        let config = HealthCheckConfig {
            probe: HealthCheckProbe::Tcp {
                host: "127.0.0.1".into(),
                port: 9,
            },
            interval_ms: 1_000,
            timeout_ms: 500,
        };

        let executor: Arc<dyn ProbeExecutor> = Arc::new(FakeProbeExecutor::new([true]));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let handle = tokio::spawn(run_probe(
            ProbeTarget {
                domain: "svc.example.com".into(),
                instance_id: "i1".into(),
                kind: ProbeKind::Liveness,
            },
            config,
            Arc::clone(&sync),
            executor,
            Arc::new(NoopLogger),
            shutdown_rx,
        ));

        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(2_000)).await;
        tokio::task::yield_now().await;

        let _ = shutdown_tx.send(true);
        let _ = handle.await;

        let inst = sync.registry.get_instance("svc.example.com", "i1").unwrap();
        assert_eq!(inst.liveness, ProbeStatus::Success);
    }

    #[tokio::test(start_paused = true)]
    async fn probe_updates_status_to_failed() {
        let (sync, _store) = sync_fixture();
        sync.registry
            .upsert_instance("svc.example.com", "example.com", "svc", "i1", instance());

        let config = HealthCheckConfig {
            probe: HealthCheckProbe::Tcp {
                host: "127.0.0.1".into(),
                port: 9,
            },
            interval_ms: 1_000,
            timeout_ms: 500,
        };

        let executor: Arc<dyn ProbeExecutor> = Arc::new(FakeProbeExecutor::new([false]));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let handle = tokio::spawn(run_probe(
            ProbeTarget {
                domain: "svc.example.com".into(),
                instance_id: "i1".into(),
                kind: ProbeKind::Liveness,
            },
            config,
            Arc::clone(&sync),
            executor,
            Arc::new(NoopLogger),
            shutdown_rx,
        ));

        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(2_000)).await;
        tokio::task::yield_now().await;

        let _ = shutdown_tx.send(true);
        let _ = handle.await;

        let inst = sync.registry.get_instance("svc.example.com", "i1").unwrap();
        assert_eq!(inst.liveness, ProbeStatus::Failed);
    }

    #[tokio::test(start_paused = true)]
    async fn probe_loop_runs_more_than_once() {
        // This test proves the probe task iterates its loop, not just fires once.
        //
        // The key insight about tokio's paused-time model: `advance(N)` fires only
        // timers that were registered BEFORE the call. Timers registered by tasks
        // WOKEN by that advance do not fire until the next advance call. A single
        // large advance therefore fires at most one probe cycle regardless of its
        // duration, so a two-advance pattern is required to guarantee two cycles.
        //
        // Strategy: supply [true] as the single preset result, then let subsequent
        // probes default to false (FakeProbeExecutor exhausts its queue). If only
        // one probe fires the final status is Success; Failed proves the loop ran
        // at least twice and the second probe overwrote the first result.

        let (sync, _store) = sync_fixture();
        sync.registry
            .upsert_instance("svc.example.com", "example.com", "svc", "i1", instance());

        let config = HealthCheckConfig {
            probe: HealthCheckProbe::Tcp {
                host: "127.0.0.1".into(),
                port: 9,
            },
            interval_ms: 2_000,
            timeout_ms: 100,
        };

        // One explicit result; FakeProbeExecutor returns false once the queue is empty.
        let executor: Arc<dyn ProbeExecutor> = Arc::new(FakeProbeExecutor::new([true]));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let handle = tokio::spawn(run_probe(
            ProbeTarget {
                domain: "svc.example.com".into(),
                instance_id: "i1".into(),
                kind: ProbeKind::Liveness,
            },
            config,
            Arc::clone(&sync),
            executor,
            Arc::new(NoopLogger),
            shutdown_rx,
        ));

        // Cycle 1: let task start, then advance to fire the jitter sleep and probe 1.
        // (When jitter=0 the jitter sleep fires during yield_now itself, and the
        // interval sleep is registered before the advance call fires it too.)
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(2_000)).await;
        tokio::task::yield_now().await;

        // Cycle 2: advance to fire the interval sleep registered during cycle 1.
        tokio::time::advance(Duration::from_millis(2_000)).await;
        tokio::task::yield_now().await;

        let _ = shutdown_tx.send(true);
        let _ = handle.await;

        // Status must be Failed: probe 1 returned true (Success) but probe 2
        // returned false (empty queue default), proving the loop ran twice.
        let inst = sync.registry.get_instance("svc.example.com", "i1").unwrap();
        assert_eq!(inst.liveness, ProbeStatus::Failed);
    }

    #[tokio::test(start_paused = true)]
    async fn probe_stops_on_shutdown() {
        let (sync, _store) = sync_fixture();
        sync.registry
            .upsert_instance("svc.example.com", "example.com", "svc", "i1", instance());

        let config = HealthCheckConfig {
            probe: HealthCheckProbe::Tcp {
                host: "127.0.0.1".into(),
                port: 9,
            },
            interval_ms: 60_000,
            timeout_ms: 1_000,
        };

        // Only one result; the second cycle should never fire because we shut down first.
        let executor: Arc<dyn ProbeExecutor> = Arc::new(FakeProbeExecutor::new([true]));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let handle = tokio::spawn(run_probe(
            ProbeTarget {
                domain: "svc.example.com".into(),
                instance_id: "i1".into(),
                kind: ProbeKind::Liveness,
            },
            config,
            Arc::clone(&sync),
            executor,
            Arc::new(NoopLogger),
            shutdown_rx,
        ));

        // Start the task, advance past jitter + first probe, then signal shutdown mid-interval.
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(65_000)).await;
        tokio::task::yield_now().await;
        let _ = shutdown_tx.send(true);

        // The shutdown select arm fires on the next interval sleep; advance to cover it.
        tokio::time::advance(Duration::from_millis(65_000)).await;
        let _ = handle.await;
    }

    #[tokio::test(start_paused = true)]
    async fn readiness_failed_transition_triggers_dns_resync() {
        let (sync, store) = sync_fixture();

        let config = HealthCheckConfig {
            probe: HealthCheckProbe::Tcp {
                host: "127.0.0.1".into(),
                port: 9,
            },
            interval_ms: 1_000,
            timeout_ms: 500,
        };

        let mut ready = instance();
        ready.health_check_readiness = Some(config.clone());
        ready.readiness = ProbeStatus::Success;
        sync.registry
            .upsert_instance("svc.example.com", "example.com", "svc", "i1", ready);
        sync.resync("svc.example.com");

        let executor: Arc<dyn ProbeExecutor> = Arc::new(FakeProbeExecutor::new([false]));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let handle = tokio::spawn(run_probe(
            ProbeTarget {
                domain: "svc.example.com".into(),
                instance_id: "i1".into(),
                kind: ProbeKind::Readiness,
            },
            config,
            Arc::clone(&sync),
            executor,
            Arc::new(NoopLogger),
            shutdown_rx,
        ));

        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(2_000)).await;
        tokio::task::yield_now().await;

        let _ = shutdown_tx.send(true);
        let _ = handle.await;

        use crate::dns::dns_message::RecordType;
        assert!(matches!(
            store.lookup("svc.example.com", RecordType::A),
            LookupResult::Miss
        ));
    }
}
