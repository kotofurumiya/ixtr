// Registry for active per-service probe task handles.
//
// Holds JoinHandles for the liveness and readiness probe tasks of each
// registered service. When a service's probe configuration changes or the
// service is deregistered, existing handles are aborted before new ones are
// inserted.

use std::collections::HashMap;
use std::sync::Mutex;

use tokio::task::JoinHandle;

use crate::apiserver::models::ProbeKind;

/// Running probe task handles for one service.
struct ServiceProbeHandles {
    liveness: Option<JoinHandle<()>>,
    readiness: Option<JoinHandle<()>>,
}

/// Maps service names to their running probe task handles.
pub struct ProbeTaskRegistry {
    handles: Mutex<HashMap<String, ServiceProbeHandles>>,
}

/// Builds the key `ProbeTaskRegistry` uses to identify one instance's probe
/// tasks. A domain never contains `#`, so it is a safe separator for pairing
/// it with an instance_id.
pub fn probe_task_key(domain: &str, instance_id: &str) -> String {
    format!("{domain}#{instance_id}")
}

impl ProbeTaskRegistry {
    /// Creates an empty registry.
    pub fn new() -> Self {
        Self {
            handles: Mutex::new(HashMap::new()),
        }
    }

    /// Replaces the probe task of the given kind for `name`.
    ///
    /// The existing task (if any) is aborted before the new handle is stored.
    /// Passing `None` aborts any existing task and leaves the slot empty.
    /// The entry is removed entirely when both liveness and readiness are empty,
    /// so the map does not accumulate stale entries for services with no probes.
    pub fn update(&self, name: &str, kind: ProbeKind, new_handle: Option<JoinHandle<()>>) {
        let mut map = self.handles.lock().unwrap();

        // Use a block so the mutable reference to the entry expires before
        // the potential map.remove() call below.
        let both_empty = {
            let entry = map.entry(name.to_string()).or_insert(ServiceProbeHandles {
                liveness: None,
                readiness: None,
            });

            let slot = match kind {
                ProbeKind::Liveness => &mut entry.liveness,
                ProbeKind::Readiness => &mut entry.readiness,
            };

            // abort() signals the runtime to cancel the task at its next yield point.
            if let Some(old) = slot.take() {
                old.abort();
            }
            *slot = new_handle;

            entry.liveness.is_none() && entry.readiness.is_none()
        };

        if both_empty {
            map.remove(name);
        }
    }

    /// Aborts both probe tasks for `name` and removes the entry.
    pub fn remove(&self, name: &str) {
        let mut map = self.handles.lock().unwrap();

        if let Some(handles) = map.remove(name) {
            if let Some(h) = handles.liveness {
                h.abort();
            }
            if let Some(h) = handles.readiness {
                h.abort();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use crate::apiserver::models::ProbeKind;

    #[tokio::test]
    async fn update_aborts_old_task() {
        let registry = ProbeTaskRegistry::new();

        // Retain an AbortHandle before moving the JoinHandle into the registry
        // so we can verify the task was cancelled after replacement.
        let old_handle =
            tokio::spawn(async { tokio::time::sleep(Duration::from_secs(9999)).await });
        let abort_handle = old_handle.abort_handle();

        registry.update("svc", ProbeKind::Liveness, Some(old_handle));

        // Replace; the registry should abort the old task.
        registry.update(
            "svc",
            ProbeKind::Liveness,
            Some(tokio::spawn(std::future::pending::<()>())),
        );

        // Give the runtime a chance to process the abort.
        tokio::task::yield_now().await;
        assert!(
            abort_handle.is_finished(),
            "old task should have been aborted"
        );
    }

    #[tokio::test]
    async fn remove_aborts_both_tasks() {
        let registry = ProbeTaskRegistry::new();

        let liveness_handle =
            tokio::spawn(async { tokio::time::sleep(Duration::from_secs(9999)).await });
        let readiness_handle =
            tokio::spawn(async { tokio::time::sleep(Duration::from_secs(9999)).await });

        let liveness_abort = liveness_handle.abort_handle();
        let readiness_abort = readiness_handle.abort_handle();

        registry.update("svc", ProbeKind::Liveness, Some(liveness_handle));
        registry.update("svc", ProbeKind::Readiness, Some(readiness_handle));
        registry.remove("svc");

        tokio::task::yield_now().await;
        assert!(
            liveness_abort.is_finished(),
            "liveness task should have been aborted"
        );
        assert!(
            readiness_abort.is_finished(),
            "readiness task should have been aborted"
        );

        let map = registry.handles.lock().unwrap();
        assert!(!map.contains_key("svc"), "entry should be removed");
    }

    #[tokio::test]
    async fn update_with_none_removes_entry_when_both_empty() {
        let registry = ProbeTaskRegistry::new();

        // Add a liveness task, then clear it. The entry should be removed entirely
        // because no probes remain, keeping the map free of stale entries.
        let handle = tokio::spawn(async { tokio::time::sleep(Duration::from_secs(9999)).await });
        registry.update("svc", ProbeKind::Liveness, Some(handle));
        registry.update("svc", ProbeKind::Liveness, None);

        let map = registry.handles.lock().unwrap();
        assert!(
            !map.contains_key("svc"),
            "empty entry should be pruned from the map"
        );
    }

    #[tokio::test]
    async fn update_with_none_keeps_entry_when_other_probe_active() {
        let registry = ProbeTaskRegistry::new();

        // Liveness active, readiness cleared → entry must stay because liveness is still running.
        registry.update(
            "svc",
            ProbeKind::Liveness,
            Some(tokio::spawn(std::future::pending::<()>())),
        );
        registry.update("svc", ProbeKind::Readiness, None);

        let map = registry.handles.lock().unwrap();
        assert!(
            map.contains_key("svc"),
            "entry should remain while liveness is active"
        );
    }
}
