use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::{Arc, Mutex};

use tokio::sync::broadcast;

/// Key for deduplicating in-flight upstream queries: (lowercase domain, qtype wire code).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CoalesceKey {
    pub name: String,
    pub qtype: u16,
}

impl CoalesceKey {
    /// Extracts a `CoalesceKey` from the first question in raw DNS wire bytes.
    ///
    /// Returns `None` if the wire is malformed or contains no questions.
    pub fn from_wire(raw: &[u8]) -> Option<Self> {
        let raw_wire = crate::dns::dns_message::wire::RawDnsWire::from_bytes(raw.to_vec());
        // Use get_qname_str() to decode the wire-format QNAME into a human-readable
        // domain string. get_qname() returns raw wire bytes (length-prefixed labels),
        // which when treated as a string produce garbage keys like "\x04host\x04..." .
        let name = raw_wire.get_qname_str()?.to_lowercase();
        let qtype = raw_wire.get_qtype()?;
        Some(Self { name, qtype })
    }
}

// Capacity of 1 is enough; each leader sends exactly one result.
type Tx = broadcast::Sender<Option<Arc<Vec<u8>>>>;

/// Tracks in-flight upstream queries so that identical concurrent queries
/// share a single upstream round-trip (thundering-herd protection).
///
/// The first caller for a given `(name, qtype)` key is the **leader**: it
/// performs the upstream query and broadcasts the result.  Subsequent callers
/// that arrive while the leader is in-flight become **followers**: they
/// subscribe to the broadcast channel and receive the result without issuing
/// their own upstream query.
///
/// When the leader finishes, `complete()` sends the result and removes the
/// key.  Any caller that arrives after removal simply becomes a new leader,
/// so there is no liveness concern.
pub struct InflightTracker {
    map: Mutex<HashMap<CoalesceKey, Tx>>,
}

pub enum CoalesceRole {
    /// This caller must perform the upstream query and call `complete()`.
    Leader,
    /// Wait on this receiver; the leader will broadcast the result.
    Follower(broadcast::Receiver<Option<Arc<Vec<u8>>>>),
}

impl InflightTracker {
    pub fn new() -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
        }
    }

    /// Registers interest in `key`.
    ///
    /// Returns `Leader` if no identical query is currently in-flight, or
    /// `Follower` with a receiver to await the in-flight result.
    /// The subscribe-before-insert ordering guarantees followers always
    /// receive the result even if the leader completes immediately.
    pub fn register(&self, key: CoalesceKey) -> CoalesceRole {
        let mut map = self.map.lock().unwrap();
        match map.entry(key) {
            Entry::Occupied(e) => CoalesceRole::Follower(e.get().subscribe()),
            Entry::Vacant(e) => {
                let (tx, _) = broadcast::channel(1);
                e.insert(tx);
                CoalesceRole::Leader
            }
        }
    }

    /// Broadcasts `result` to all followers and removes the entry.
    ///
    /// `result` is `Some(response)` on success or `None` on failure;
    /// followers treat `None` as a signal to return SERVFAIL.
    pub fn complete(&self, key: &CoalesceKey, result: Option<Arc<Vec<u8>>>) {
        let tx = self.map.lock().unwrap().remove(key);
        // Ignore SendError: zero active followers is not an error.
        if let Some(tx) = tx {
            let _ = tx.send(result);
        }
    }
}

impl Default for InflightTracker {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn leader_broadcasts_result_to_follower() {
        let tracker = Arc::new(InflightTracker::new());
        let key = CoalesceKey {
            name: "example.com".to_string(),
            qtype: 1u16,
        };

        let CoalesceRole::Leader = tracker.register(key.clone()) else {
            panic!("first caller must be leader");
        };

        // Second caller becomes follower.
        let CoalesceRole::Follower(mut rx) = tracker.register(key.clone()) else {
            panic!("second caller must be follower");
        };

        let result = Arc::new(vec![1u8, 2, 3]);
        tracker.complete(&key, Some(Arc::clone(&result)));

        let received = rx.recv().await.expect("must receive");
        let recv_bytes = received.expect("must be Some").as_ref().clone();
        assert_eq!(recv_bytes, *result);
    }

    #[tokio::test]
    async fn follower_receives_none_on_leader_failure() {
        let tracker = Arc::new(InflightTracker::new());
        let key = CoalesceKey {
            name: "fail.example".to_string(),
            qtype: 28u16,
        };

        let CoalesceRole::Leader = tracker.register(key.clone()) else {
            panic!("first caller must be leader");
        };
        let CoalesceRole::Follower(mut rx) = tracker.register(key.clone()) else {
            panic!("second caller must be follower");
        };

        tracker.complete(&key, None);

        let received = rx
            .recv()
            .await
            .expect("channel must not close without value");
        assert!(received.is_none(), "None signals leader failure");
    }

    #[tokio::test]
    async fn new_leader_after_completion() {
        let tracker = InflightTracker::new();
        let key = CoalesceKey {
            name: "example.com".to_string(),
            qtype: 1u16,
        };

        let CoalesceRole::Leader = tracker.register(key.clone()) else {
            panic!();
        };
        tracker.complete(&key, None);

        // Entry was removed; next caller is a new leader, not a follower.
        let CoalesceRole::Leader = tracker.register(key.clone()) else {
            panic!("post-completion caller must be a new leader");
        };
        tracker.complete(&key, None);
    }
}
