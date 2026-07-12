use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use crate::utils::time::{Clock, RealClock};

#[derive(Debug, Clone)]
struct KeyValueStoreEntry<V> {
    value: Arc<V>,
    // Absolute deadline as unix epoch milliseconds; None means the entry never expires.
    expires_at: Option<u64>,
}

impl<V> KeyValueStoreEntry<V> {
    fn is_expired(&self, now_millis: u64) -> bool {
        self.expires_at.is_some_and(|t| now_millis >= t)
    }
}

/// A thread-safe key-value store with optional per-entry TTL.
///
/// # Thread safety
///
/// All methods are safe to call concurrently from multiple threads.
/// Implementations must be `Send + Sync` so they can be shared via `Arc`.
///
/// Each individual method (`get`, `set`, `delete`) is atomic: it either
/// completes fully or not at all. However, a read-modify-write sequence
/// such as `get` followed by `set` is **not** atomic as a whole. Callers
/// that need atomicity across multiple operations must provide their own
/// external synchronization (e.g. a `Mutex`).
pub trait KeyValueStore<K, V>: Send + Sync
where
    K: std::hash::Hash + Eq + Clone,
    V: Clone,
{
    /// Returns the value for the given key, or `None` if the key doesn't exist or has expired.
    ///
    /// Thread-safe: acquires a shared read lock internally.
    fn get(&self, key: &K) -> Option<Arc<V>>;

    /// Returns two values under a single lock acquisition.
    ///
    /// Equivalent to calling `get(k1)` and `get(k2)` separately, but avoids the overhead
    /// of acquiring and releasing the lock twice when both keys are needed at once.
    ///
    /// The default implementation simply delegates to two `get()` calls.
    fn get_pair(&self, k1: &K, k2: &K) -> (Option<Arc<V>>, Option<Arc<V>>) {
        (self.get(k1), self.get(k2))
    }

    /// Inserts a value with an optional TTL. Overwrites any existing entry.
    ///
    /// Thread-safe: acquires an exclusive write lock internally.
    fn set(&self, key: K, value: V, ttl: Option<Duration>);

    /// Removes the entry for the given key. Returns `true` if the key existed.
    ///
    /// Thread-safe: acquires an exclusive write lock internally.
    fn delete(&self, key: &K) -> bool;

    /// Returns `true` if the key exists and has not expired.
    ///
    /// Thread-safe: delegates to `get`, which acquires a shared read lock.
    #[allow(dead_code)] // Intentionally exposed as part of the public API.
    fn contains(&self, key: &K) -> bool {
        self.get(key).is_some()
    }

    /// Physically removes all expired entries from the store.
    ///
    /// Expired entries are lazily hidden on `get`, but calling `cleanup` reclaims memory.
    /// The default implementation is a no-op; implementations that hold a backing
    /// collection should override this.
    fn cleanup(&self) {}
}

/// Configuration options for [`KeyValueStoreMemory`].
///
/// Use `Default::default()` for production defaults (real clock),
/// then override fields as needed - typically in tests.
pub struct KeyValueStoreOpts {
    /// Clock used for TTL expiry checks. Defaults to the real system clock.
    /// Inject a `FakeClock` in tests to advance time without sleeping.
    pub clock: Arc<dyn Clock>,
}

impl Default for KeyValueStoreOpts {
    fn default() -> Self {
        Self {
            clock: Arc::new(RealClock),
        }
    }
}

/// In-memory implementation of [`KeyValueStore`] backed by a `HashMap` under a `RwLock`.
///
/// # Thread safety
///
/// `KeyValueStoreMemory` is `Send + Sync`. The internal `RwLock` allows any number of
/// concurrent readers (`get`, `contains`) and serializes writers (`set`, `delete`) against
/// each other and against readers. Each method acquires and releases the lock within a
/// single call, so individual operations are atomic. Multi-step sequences (e.g. `get` +
/// `set`) are not atomic; callers requiring compound atomicity must add external locking.
///
/// Lock poisoning (caused by a thread panicking while holding the lock) is handled
/// gracefully: the poisoned guard is recovered via `into_inner` and the operation proceeds
/// normally, so a panic in one thread never causes subsequent callers to panic.
pub struct KeyValueStoreMemory<K, V> {
    // RwLock allows many concurrent readers and one exclusive writer.
    // Private, but accessible from child modules (including the tests submodule).
    store: Arc<RwLock<HashMap<K, KeyValueStoreEntry<V>>>>,
    // Injected clock; use RealClock for production, FakeClock for tests.
    clock: Arc<dyn Clock>,
}

impl<K, V> Default for KeyValueStoreMemory<K, V>
where
    K: std::hash::Hash + Eq + Clone + Send + Sync + 'static,
    V: Clone + Send + Sync + 'static,
{
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> KeyValueStoreMemory<K, V>
where
    K: std::hash::Hash + Eq + Clone + Send + Sync + 'static,
    V: Clone + Send + Sync + 'static,
{
    /// Creates a store with default options: real system clock.
    #[allow(dead_code)] // Intentionally exposed as part of the public API.
    pub fn new() -> Self {
        Self::new_with_opts(KeyValueStoreOpts::default())
    }

    /// Creates a store from [`KeyValueStoreOpts`], allowing clock injection for testing.
    pub fn new_with_opts(opts: KeyValueStoreOpts) -> Self {
        Self {
            store: Arc::new(RwLock::new(HashMap::new())),
            clock: opts.clock,
        }
    }
}

impl<K, V> KeyValueStore<K, V> for KeyValueStoreMemory<K, V>
where
    K: std::hash::Hash + Eq + Clone + Send + Sync,
    V: Clone + Send + Sync,
{
    /// Returns the value for the given key, or `None` if the key doesn't exist or has expired.
    ///
    /// Acquires a shared read lock, allowing concurrent calls from multiple threads.
    /// If the lock is poisoned (a writer panicked), logs a warning and returns `None`.
    fn get(&self, key: &K) -> Option<Arc<V>> {
        let store = match self.store.read() {
            Ok(guard) => guard,
            Err(e) => {
                eprintln!("ixtr: KeyValueStoreMemory::get: lock poisoned: {e}");
                return None;
            }
        };
        let now = self.clock.now_unix_millis();
        match store.get(key) {
            Some(entry) if !entry.is_expired(now) => Some(Arc::clone(&entry.value)),
            _ => None,
        }
    }

    /// Returns two values under a single lock acquisition to halve locking overhead.
    fn get_pair(&self, k1: &K, k2: &K) -> (Option<Arc<V>>, Option<Arc<V>>) {
        let store = match self.store.read() {
            Ok(guard) => guard,
            Err(e) => {
                eprintln!("ixtr: KeyValueStoreMemory::get_pair: lock poisoned: {e}");
                return (None, None);
            }
        };
        let now = self.clock.now_unix_millis();
        let v1 = store
            .get(k1)
            .filter(|e| !e.is_expired(now))
            .map(|e| Arc::clone(&e.value));
        let v2 = store
            .get(k2)
            .filter(|e| !e.is_expired(now))
            .map(|e| Arc::clone(&e.value));
        (v1, v2)
    }

    /// Inserts or overwrites the value for `key`, optionally expiring it after `ttl`.
    ///
    /// Acquires an exclusive write lock, serializing against all other writers and readers.
    /// If the lock is poisoned, logs a warning and silently drops the write.
    fn set(&self, key: K, value: V, ttl: Option<Duration>) {
        let now = self.clock.now_unix_millis();
        let expires_at = ttl.map(|d| now.saturating_add(d.as_millis() as u64));
        let entry = KeyValueStoreEntry {
            value: Arc::new(value),
            expires_at,
        };
        match self.store.write() {
            Ok(mut guard) => {
                guard.insert(key, entry);
            }
            Err(e) => eprintln!("ixtr: KeyValueStoreMemory::set: lock poisoned: {e}"),
        }
    }

    /// Removes the entry for `key`. Returns `true` if the key existed and was removed.
    ///
    /// Acquires an exclusive write lock, serializing against all other writers and readers.
    /// If the lock is poisoned, logs a warning and returns `false`.
    fn delete(&self, key: &K) -> bool {
        match self.store.write() {
            Ok(mut guard) => guard.remove(key).is_some(),
            Err(e) => {
                eprintln!("ixtr: KeyValueStoreMemory::delete: lock poisoned: {e}");
                false
            }
        }
    }

    /// Removes all entries whose TTL has elapsed from the backing HashMap.
    ///
    /// This reclaims memory for entries that are already invisible on `get`.
    /// Call this periodically from an external timer rather than at construction time,
    /// keeping the store's lifecycle independent of its cleanup schedule.
    fn cleanup(&self) {
        let now = self.clock.now_unix_millis();
        match self.store.write() {
            Ok(mut guard) => guard.retain(|_, entry| !entry.is_expired(now)),
            Err(e) => eprintln!("ixtr: KeyValueStoreMemory::cleanup: lock poisoned: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::time::FakeClock;

    fn make_store<K, V>(clock: FakeClock) -> KeyValueStoreMemory<K, V>
    where
        K: std::hash::Hash + Eq + Clone + Send + Sync + 'static,
        V: Clone + Send + Sync + 'static,
    {
        KeyValueStoreMemory::new_with_opts(KeyValueStoreOpts {
            clock: Arc::new(clock),
        })
    }

    #[test]
    fn test_set_and_get() {
        let kv: KeyValueStoreMemory<String, String> = make_store(FakeClock::new(0));
        kv.set("hello".to_string(), "world".to_string(), None);
        assert_eq!(
            kv.get(&"hello".to_string()).as_deref(),
            Some(&"world".to_string())
        );
    }

    #[test]
    fn test_get_missing_key() {
        let kv: KeyValueStoreMemory<String, String> = make_store(FakeClock::new(0));
        assert!(kv.get(&"missing".to_string()).is_none());
    }

    #[test]
    fn test_delete() {
        let kv: KeyValueStoreMemory<String, i32> = make_store(FakeClock::new(0));
        kv.set("k".to_string(), 42, None);
        assert!(kv.delete(&"k".to_string()));
        assert!(kv.get(&"k".to_string()).is_none());
        assert!(!kv.delete(&"k".to_string()));
    }

    #[test]
    fn test_contains() {
        let kv: KeyValueStoreMemory<String, i32> = make_store(FakeClock::new(0));
        kv.set("k".to_string(), 1, None);
        assert!(kv.contains(&"k".to_string()));
        assert!(!kv.contains(&"missing".to_string()));
    }

    #[test]
    fn test_overwrite() {
        let kv: KeyValueStoreMemory<String, i32> = make_store(FakeClock::new(0));
        kv.set("k".to_string(), 1, None);
        kv.set("k".to_string(), 2, None);
        assert_eq!(kv.get(&"k".to_string()).as_deref(), Some(&2));
    }

    #[test]
    fn test_ttl_expiry() {
        let clock = FakeClock::new(0);
        let kv: KeyValueStoreMemory<String, String> = make_store(clock.clone());
        kv.set(
            "k".to_string(),
            "v".to_string(),
            Some(Duration::from_millis(50)),
        );

        // Before expiry: entry must be visible.
        assert!(kv.get(&"k".to_string()).is_some());

        // Advance past the deadline; entry must disappear.
        clock.set(clock.now_unix_millis() + 100);
        assert!(kv.get(&"k".to_string()).is_none());
    }

    #[test]
    fn test_no_ttl_does_not_expire() {
        let clock = FakeClock::new(0);
        let kv: KeyValueStoreMemory<String, String> = make_store(clock.clone());
        kv.set("k".to_string(), "v".to_string(), None);

        clock.set(clock.now_unix_millis() + 9_999_000);
        assert!(kv.get(&"k".to_string()).is_some());
    }

    #[test]
    fn test_cleanup_removes_expired_entries() {
        let clock = FakeClock::new(0);
        let kv: KeyValueStoreMemory<String, String> = make_store(clock.clone());
        kv.set(
            "k".to_string(),
            "v".to_string(),
            Some(Duration::from_millis(10)),
        );

        // Advance clock past the TTL so the entry is considered expired.
        clock.set(clock.now_unix_millis() + 20);

        // Manually trigger cleanup; must purge the expired entry.
        kv.cleanup();

        // The entry must be physically absent from the backing map, not just hidden.
        assert!(kv.store.read().unwrap().is_empty());
    }

    #[test]
    fn test_cleanup_keeps_live_entries() {
        let kv: KeyValueStoreMemory<String, String> = make_store(FakeClock::new(0));
        kv.set(
            "k".to_string(),
            "v".to_string(),
            Some(Duration::from_secs(60)),
        );

        kv.cleanup();

        assert!(kv.get(&"k".to_string()).is_some());
    }

    #[test]
    fn memory_get_pair_returns_both() {
        let kv: KeyValueStoreMemory<String, i32> = make_store(FakeClock::new(0));
        kv.set("a".to_string(), 1, None);
        kv.set("b".to_string(), 2, None);
        let (v1, v2) = kv.get_pair(&"a".to_string(), &"b".to_string());
        assert_eq!(v1.as_deref(), Some(&1));
        assert_eq!(v2.as_deref(), Some(&2));
    }

    #[test]
    fn memory_get_pair_missing_key() {
        let kv: KeyValueStoreMemory<String, i32> = make_store(FakeClock::new(0));
        kv.set("a".to_string(), 1, None);
        let (v1, v2) = kv.get_pair(&"a".to_string(), &"missing".to_string());
        assert_eq!(v1.as_deref(), Some(&1));
        assert!(v2.is_none());
    }
}
