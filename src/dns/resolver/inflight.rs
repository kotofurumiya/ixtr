use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::broadcast;

use crate::dns::dns_message::wire::RawDnsWire;
use crate::utils::backoff::ExponentialBackoff;
use crate::utils::time::{Clock, RealClock};

/// Key for deduplicating in-flight upstream queries and remembering their
/// failures: (lowercase domain, qtype and qclass wire codes). Queries that
/// differ in any of these get different answers, so they never share one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CoalesceKey {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

impl CoalesceKey {
    /// Extracts a `CoalesceKey` from the first question in raw DNS wire bytes.
    ///
    /// Returns `None` if the wire is malformed or contains no questions.
    pub fn from_wire(raw: &[u8]) -> Option<Self> {
        let raw_wire = RawDnsWire::from_bytes(raw.to_vec());
        // Use get_qname_str() to decode the wire-format QNAME into a human-readable
        // domain string. get_qname() returns raw wire bytes (length-prefixed labels),
        // which when treated as a string produce garbage keys like "\x04host\x04..." .
        let name = raw_wire.get_qname_str()?.to_ascii_lowercase();
        let qtype = raw_wire.get_qtype()?;
        let qclass = RawDnsWire::qclass(raw)?;
        Some(Self {
            name,
            qtype,
            qclass,
        })
    }
}

// Capacity of 1 is enough; each leader sends exactly one result.
type Tx = broadcast::Sender<Option<Arc<Vec<u8>>>>;

/// How long a failed upstream query is remembered when no other schedule is
/// configured: 5 s after the first failure, doubling for each consecutive
/// failure up to 5 minutes. RFC 9520 §3.2 bounds the duration to 1 s .. 5
/// minutes, asks for backoff on persistent failures, and uses 5 s as its
/// example starting value.
pub const DEFAULT_FAILURE_BACKOFF: ExponentialBackoff =
    ExponentialBackoff::new(Duration::from_secs(5), Duration::from_secs(300));

/// Most entries, failed or in flight, before new failures go unrecorded.
/// RFC 9520 §3.2 asks resolvers to bound the memory spent on the failure cache.
const MAX_RECENT_FAILURES: usize = 10_000;

enum Slot {
    /// A leader is querying upstream; followers subscribe here.
    /// `prior_failures` counts the failures in a row that preceded this query.
    InFlight { tx: Tx, prior_failures: u32 },
    /// The last `failures` upstream queries for this key failed in a row; it
    /// is not retried before `until`.
    Failed { until: Instant, failures: u32 },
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
/// failed for a delay taken from the failure backoff, during which callers are
/// told the query recently failed and send nothing upstream. The delay grows
/// with each consecutive failure of the same key. A retry counts as
/// consecutive when it starts within the backoff's maximum delay of the
/// previous failure expiring; a key that rests longer starts over.
///
/// Failure expiry is measured on the injected clock's monotonic timeline.
pub struct InflightTracker<C: Clock = RealClock> {
    map: Mutex<HashMap<CoalesceKey, Slot>>,
    failure_backoff: ExponentialBackoff,
    clock: Arc<C>,
}

pub enum CoalesceRole {
    /// This caller must perform the upstream query and call `complete()`.
    Leader,
    /// Wait on this receiver; the leader will broadcast the result.
    Follower(broadcast::Receiver<Option<Arc<Vec<u8>>>>),
    /// The query failed and its failure has not expired; answer without going
    /// upstream.
    RecentlyFailed,
}

impl InflightTracker<RealClock> {
    /// Creates a tracker that remembers failed queries for delays taken from
    /// `failure_backoff`.
    pub fn new(failure_backoff: ExponentialBackoff) -> Self {
        Self::with_clock(failure_backoff, Arc::new(RealClock))
    }
}

impl<C: Clock> InflightTracker<C> {
    /// Creates a tracker like [`InflightTracker::new`] that reads the time
    /// from `clock`.
    pub fn with_clock(failure_backoff: ExponentialBackoff, clock: Arc<C>) -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
            failure_backoff,
            clock,
        }
    }

    /// Returns the schedule failed queries are remembered for.
    pub fn failure_backoff(&self) -> ExponentialBackoff {
        self.failure_backoff
    }

    /// Returns the clock failures are timed with.
    pub fn clock(&self) -> Arc<C> {
        Arc::clone(&self.clock)
    }

    /// Registers interest in `key`.
    ///
    /// Returns `Leader` if no identical query is in flight and no failure of
    /// it is still remembered, `Follower` with a receiver to await the
    /// in-flight result, or `RecentlyFailed`.
    /// The subscribe-before-insert ordering guarantees followers always
    /// receive the result even if the leader completes immediately.
    pub fn register(&self, key: CoalesceKey) -> CoalesceRole {
        let mut map = self.map.lock().unwrap();
        let now = self.clock.now_monotonic();
        match map.entry(key) {
            Entry::Occupied(mut e) => match *e.get() {
                Slot::InFlight { ref tx, .. } => CoalesceRole::Follower(tx.subscribe()),
                Slot::Failed { until, .. } if now < until => CoalesceRole::RecentlyFailed,
                Slot::Failed { until, failures } => {
                    let consecutive = now - until < self.failure_backoff.max();
                    let (tx, _) = broadcast::channel(1);
                    e.insert(Slot::InFlight {
                        tx,
                        prior_failures: if consecutive { failures } else { 0 },
                    });
                    CoalesceRole::Leader
                }
            },
            Entry::Vacant(e) => {
                let (tx, _) = broadcast::channel(1);
                e.insert(Slot::InFlight {
                    tx,
                    prior_failures: 0,
                });
                CoalesceRole::Leader
            }
        }
    }

    /// Broadcasts `result` to all followers and settles the entry.
    ///
    /// `result` is `Some(response)` on success or `None` on failure;
    /// followers treat `None` as a signal to return SERVFAIL. A failure is
    /// remembered for the backoff delay of its run of consecutive failures.
    pub fn complete(&self, key: &CoalesceKey, result: Option<Arc<Vec<u8>>>) {
        let tx = {
            let mut map = self.map.lock().unwrap();
            let (tx, prior_failures) = match map.remove(key) {
                Some(Slot::InFlight { tx, prior_failures }) => (Some(tx), prior_failures),
                _ => (None, 0),
            };
            if result.is_none() {
                let failures = prior_failures.saturating_add(1);
                let now = self.clock.now_monotonic();
                let until = now + self.failure_backoff.delay(failures);
                Self::record_failure(&mut map, key, Slot::Failed { until, failures }, now);
            }
            tx
        };
        // Ignore SendError: zero active followers is not an error.
        if let Some(tx) = tx {
            let _ = tx.send(result);
        }
    }

    /// Stores the `failed` slot for `key`. Failures expired at `now` are
    /// swept only once the map reaches `MAX_RECENT_FAILURES` entries, and a
    /// failure that still finds the map full goes unrecorded.
    fn record_failure(
        map: &mut HashMap<CoalesceKey, Slot>,
        key: &CoalesceKey,
        failed: Slot,
        now: Instant,
    ) {
        if map.len() >= MAX_RECENT_FAILURES {
            map.retain(|_, slot| !matches!(slot, Slot::Failed { until, .. } if *until <= now));
            if map.len() >= MAX_RECENT_FAILURES {
                return;
            }
        }
        map.insert(key.clone(), failed);
    }
}

impl Default for InflightTracker {
    fn default() -> Self {
        Self::new(DEFAULT_FAILURE_BACKOFF)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::time::FakeClock;

    /// Returns a tracker on a fake clock, and that clock for moving time.
    fn tracker_on_fake_clock(
        backoff: ExponentialBackoff,
    ) -> (InflightTracker<FakeClock>, FakeClock) {
        let clock = FakeClock::new(0);
        let tracker = InflightTracker::with_clock(backoff, Arc::new(clock.clone()));
        (tracker, clock)
    }

    #[tokio::test]
    async fn leader_broadcasts_result_to_follower() {
        let tracker = Arc::new(InflightTracker::default());
        let key = CoalesceKey {
            name: "example.com".to_string(),
            qtype: 1u16,
            qclass: 1,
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
            qclass: 1,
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
            qclass: 1,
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

    fn down_key() -> CoalesceKey {
        CoalesceKey {
            name: "down.example".to_string(),
            qtype: 1u16,
            qclass: 1,
        }
    }

    /// Runs one upstream attempt for `key` as leader and reports it failed.
    fn fail_once(tracker: &InflightTracker<FakeClock>, key: &CoalesceKey) {
        let CoalesceRole::Leader = tracker.register(key.clone()) else {
            panic!("caller must be leader");
        };
        tracker.complete(key, None);
    }

    /// Asserts the failure of `key` is remembered for exactly `delay` from
    /// now, leaving `clock` at the moment it expires.
    fn assert_remembered_for(
        tracker: &InflightTracker<FakeClock>,
        clock: &FakeClock,
        key: &CoalesceKey,
        delay: Duration,
    ) {
        clock.advance(delay - Duration::from_millis(1));
        assert!(matches!(
            tracker.register(key.clone()),
            CoalesceRole::RecentlyFailed
        ));
        clock.advance(Duration::from_millis(1));
    }

    #[test]
    fn consecutive_failures_back_off() {
        let backoff = ExponentialBackoff::new(Duration::from_secs(2), Duration::from_secs(8));
        let (tracker, clock) = tracker_on_fake_clock(backoff);
        let key = down_key();

        for failures in 1..=4 {
            fail_once(&tracker, &key);
            assert_remembered_for(&tracker, &clock, &key, backoff.delay(failures));
        }
    }

    #[test]
    fn success_resets_the_backoff() {
        let backoff = ExponentialBackoff::new(Duration::from_secs(2), Duration::from_secs(8));
        let (tracker, clock) = tracker_on_fake_clock(backoff);
        let key = down_key();

        fail_once(&tracker, &key);
        assert_remembered_for(&tracker, &clock, &key, backoff.delay(1));
        fail_once(&tracker, &key);
        assert_remembered_for(&tracker, &clock, &key, backoff.delay(2));

        let CoalesceRole::Leader = tracker.register(key.clone()) else {
            panic!();
        };
        tracker.complete(&key, Some(Arc::new(vec![1])));

        fail_once(&tracker, &key);
        assert_remembered_for(&tracker, &clock, &key, backoff.delay(1));
    }

    #[test]
    fn rested_key_starts_the_backoff_over() {
        let backoff = ExponentialBackoff::new(Duration::from_secs(2), Duration::from_secs(8));
        let (tracker, clock) = tracker_on_fake_clock(backoff);
        let key = down_key();

        fail_once(&tracker, &key);
        assert_remembered_for(&tracker, &clock, &key, backoff.delay(1));
        // Unqueried for the backoff's maximum after the failure expired.
        clock.advance(backoff.max());

        fail_once(&tracker, &key);
        assert_remembered_for(&tracker, &clock, &key, backoff.delay(1));
    }

    #[test]
    fn failure_of_one_key_does_not_affect_another() {
        let tracker = tracker_on_fake_clock(DEFAULT_FAILURE_BACKOFF).0;
        let failed = down_key();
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

    #[test]
    fn failures_beyond_the_bound_are_not_recorded() {
        let tracker = tracker_on_fake_clock(DEFAULT_FAILURE_BACKOFF).0;
        let key = |i: usize| CoalesceKey {
            name: format!("n{i}.example"),
            qtype: 1u16,
            qclass: 1,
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

    #[test]
    fn key_distinguishes_query_classes() {
        let mut query = crate::dns::dns_message::DnsMessage::query(
            1,
            "Coal.Test",
            crate::dns::dns_message::RecordType::A,
        )
        .to_bytes();
        let internet = CoalesceKey::from_wire(&query).unwrap();
        let qclass_low = query.len() - 1;
        query[qclass_low] = 3; // CH
        let chaos = CoalesceKey::from_wire(&query).unwrap();

        assert_eq!(
            (internet.name.as_str(), internet.qtype, internet.qclass),
            ("coal.test", 1, 1)
        );
        assert_eq!(chaos.qclass, 3);
        assert_ne!(internet, chaos);
    }

    // RFC 4343 §3: names that differ outside ASCII letters are different names and
    // must not share one upstream resolution.
    #[test]
    fn key_folds_only_ascii_letters() {
        use crate::dns::dns_message::{DnsMessage, RecordType};
        let key =
            |name| CoalesceKey::from_wire(&DnsMessage::query(1, name, RecordType::A).to_bytes());

        assert_eq!(key("Coal.TEST"), key("coal.test"));
        assert_ne!(key("É.test"), key("é.test"));
    }
}
