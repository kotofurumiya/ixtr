use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::broadcast;
use tokio::time::Instant;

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

/// How long a failed upstream query is remembered when no other duration is
/// configured. RFC 9520 §3.2 requires at least 1 s and at most 5 minutes, and
/// uses 5 s as its example starting value.
pub const DEFAULT_FAILURE_TTL: Duration = Duration::from_secs(5);

/// Most entries, failed or in flight, before new failures go unrecorded.
/// RFC 9520 §3.2 asks resolvers to bound the memory spent on the failure cache.
const MAX_RECENT_FAILURES: usize = 10_000;

enum Slot {
    /// A leader is querying upstream; followers subscribe here.
    InFlight(Tx),
    /// The last upstream query for this key failed; it is not retried before
    /// `until`.
    Failed { until: Instant },
}

/// Tracks upstream queries per `(name, qtype)` key: identical concurrent
/// queries share a single upstream round-trip (thundering-herd protection),
/// and a query that just failed is not sent upstream again until its failure
/// expires (RFC 9520 §3.2).
///
/// The first caller for a key is the **leader**: it performs the upstream
/// query and broadcasts the result. Callers that arrive while the leader is
/// in flight become **followers**: they subscribe to the broadcast channel and
/// receive the result without issuing their own upstream query.
///
/// When the leader finishes, `complete()` sends the result. A success removes
/// the key, so the next caller becomes a new leader. A failure keeps the key as
/// failed for the failure TTL, during which callers are told the query
/// recently failed and send nothing upstream.
pub struct InflightTracker {
    map: Mutex<HashMap<CoalesceKey, Slot>>,
    failure_ttl: Duration,
}

pub enum CoalesceRole {
    /// This caller must perform the upstream query and call `complete()`.
    Leader,
    /// Wait on this receiver; the leader will broadcast the result.
    Follower(broadcast::Receiver<Option<Arc<Vec<u8>>>>),
    /// The query failed within the failure TTL; answer without going upstream.
    RecentlyFailed,
}

impl InflightTracker {
    /// Creates a tracker that remembers each failed query for `failure_ttl`.
    pub fn new(failure_ttl: Duration) -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
            failure_ttl,
        }
    }

    /// Registers interest in `key`.
    ///
    /// Returns `Leader` if no identical query is in flight and none failed
    /// within the failure TTL, `Follower` with a receiver to await the
    /// in-flight result, or `RecentlyFailed`.
    /// The subscribe-before-insert ordering guarantees followers always
    /// receive the result even if the leader completes immediately.
    pub fn register(&self, key: CoalesceKey) -> CoalesceRole {
        let mut map = self.map.lock().unwrap();
        let now = Instant::now();
        match map.entry(key) {
            Entry::Occupied(mut e) => match e.get() {
                Slot::InFlight(tx) => CoalesceRole::Follower(tx.subscribe()),
                Slot::Failed { until } if now < *until => CoalesceRole::RecentlyFailed,
                Slot::Failed { .. } => {
                    let (tx, _) = broadcast::channel(1);
                    e.insert(Slot::InFlight(tx));
                    CoalesceRole::Leader
                }
            },
            Entry::Vacant(e) => {
                let (tx, _) = broadcast::channel(1);
                e.insert(Slot::InFlight(tx));
                CoalesceRole::Leader
            }
        }
    }

    /// Broadcasts `result` to all followers and settles the entry.
    ///
    /// `result` is `Some(response)` on success or `None` on failure;
    /// followers treat `None` as a signal to return SERVFAIL. A failure is
    /// remembered for the failure TTL.
    pub fn complete(&self, key: &CoalesceKey, result: Option<Arc<Vec<u8>>>) {
        let tx = {
            let mut map = self.map.lock().unwrap();
            let tx = match map.remove(key) {
                Some(Slot::InFlight(tx)) => Some(tx),
                _ => None,
            };
            if result.is_none() {
                Self::record_failure(&mut map, key, Instant::now() + self.failure_ttl);
            }
            tx
        };
        // Ignore SendError: zero active followers is not an error.
        if let Some(tx) = tx {
            let _ = tx.send(result);
        }
    }

    /// Marks `key` as failed until `until`. Expired failures are swept only
    /// once the map reaches `MAX_RECENT_FAILURES` entries, and a failure that
    /// still finds the map full goes unrecorded.
    fn record_failure(map: &mut HashMap<CoalesceKey, Slot>, key: &CoalesceKey, until: Instant) {
        if map.len() >= MAX_RECENT_FAILURES {
            let now = Instant::now();
            map.retain(|_, slot| !matches!(slot, Slot::Failed { until } if *until <= now));
            if map.len() >= MAX_RECENT_FAILURES {
                return;
            }
        }
        map.insert(key.clone(), Slot::Failed { until });
    }
}

impl Default for InflightTracker {
    fn default() -> Self {
        Self::new(DEFAULT_FAILURE_TTL)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn leader_broadcasts_result_to_follower() {
        let tracker = Arc::new(InflightTracker::default());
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
        let tracker = Arc::new(InflightTracker::default());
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
    async fn new_leader_after_success() {
        let tracker = InflightTracker::default();
        let key = CoalesceKey {
            name: "example.com".to_string(),
            qtype: 1u16,
        };

        let CoalesceRole::Leader = tracker.register(key.clone()) else {
            panic!();
        };
        tracker.complete(&key, Some(Arc::new(vec![1])));

        // Entry was removed; next caller is a new leader, not a follower.
        let CoalesceRole::Leader = tracker.register(key.clone()) else {
            panic!("post-completion caller must be a new leader");
        };
        tracker.complete(&key, None);
    }

    #[tokio::test(start_paused = true)]
    async fn failure_is_remembered_until_failure_ttl_elapses() {
        let ttl = Duration::from_secs(2);
        let tracker = InflightTracker::new(ttl);
        let key = CoalesceKey {
            name: "down.example".to_string(),
            qtype: 1u16,
        };

        let CoalesceRole::Leader = tracker.register(key.clone()) else {
            panic!();
        };
        tracker.complete(&key, None);

        tokio::time::advance(ttl - Duration::from_millis(1)).await;
        assert!(matches!(
            tracker.register(key.clone()),
            CoalesceRole::RecentlyFailed
        ));

        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(matches!(
            tracker.register(key.clone()),
            CoalesceRole::Leader
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn failure_of_one_key_does_not_affect_another() {
        let tracker = InflightTracker::default();
        let failed = CoalesceKey {
            name: "down.example".to_string(),
            qtype: 1u16,
        };
        let other = CoalesceKey {
            qtype: 28u16,
            ..failed.clone()
        };

        let CoalesceRole::Leader = tracker.register(failed.clone()) else {
            panic!();
        };
        tracker.complete(&failed, None);

        assert!(matches!(tracker.register(other), CoalesceRole::Leader));
    }

    #[tokio::test(start_paused = true)]
    async fn failures_beyond_the_bound_are_not_recorded() {
        let tracker = InflightTracker::default();
        let key = |i: usize| CoalesceKey {
            name: format!("n{i}.example"),
            qtype: 1u16,
        };
        for i in 0..=MAX_RECENT_FAILURES {
            let CoalesceRole::Leader = tracker.register(key(i)) else {
                panic!();
            };
            tracker.complete(&key(i), None);
        }

        assert!(matches!(
            tracker.register(key(MAX_RECENT_FAILURES - 1)),
            CoalesceRole::RecentlyFailed
        ));
        assert!(matches!(
            tracker.register(key(MAX_RECENT_FAILURES)),
            CoalesceRole::Leader
        ));
    }
}
