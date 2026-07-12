use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

struct PoolInner<T> {
    /// Slots held in the pool; None means uninitialized or invalidated.
    items: Mutex<VecDeque<Option<T>>>,
    /// One permit per slot; acquire() blocks asynchronously when all are out.
    semaphore: Arc<Semaphore>,
}

/// Thread-safe, async, fixed-capacity object pool.
///
/// Each slot starts as `None` (uninitialized). Callers can lazily populate a
/// slot via [`PoolGuard::put`] after acquiring it, and invalidate broken
/// resources via [`PoolGuard::invalidate`] so the slot returns as `None`.
///
/// `Pool<T>` is `Clone` (cheap `Arc` increment) and `Send + Sync` when
/// `T: Send`.
pub struct Pool<T> {
    inner: Arc<PoolInner<T>>,
}

impl<T> Clone for Pool<T> {
    fn clone(&self) -> Self {
        Pool {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<T: Send + 'static> Pool<T> {
    /// Creates a pool with the given number of slots, all initially empty.
    ///
    /// # Panics
    ///
    /// Panics if `capacity` is zero.
    pub fn new(capacity: usize) -> Self {
        assert!(capacity > 0, "pool capacity must be non-zero");
        Pool {
            inner: Arc::new(PoolInner {
                // Collect into VecDeque without requiring T: Clone.
                items: Mutex::new((0..capacity).map(|_| None).collect()),
                semaphore: Arc::new(Semaphore::new(capacity)),
            }),
        }
    }

    /// Acquires a slot from the pool, waiting asynchronously if all slots are
    /// currently checked out.
    ///
    /// The returned [`PoolGuard`] releases the slot back to the pool when
    /// dropped.
    pub async fn acquire(&self) -> PoolGuard<T> {
        // Block until a permit is available (one permit = one free slot).
        let permit = Arc::clone(&self.inner.semaphore)
            .acquire_owned()
            .await
            .expect("pool semaphore is never closed");

        // Pop a slot - guaranteed non-empty because we hold the permit.
        let item = self
            .inner
            .items
            .lock()
            .expect("pool mutex poisoned")
            .pop_front()
            .flatten(); // Option<Option<T>> -> Option<T>

        PoolGuard {
            item,
            inner: Arc::clone(&self.inner),
            _permit: permit,
        }
    }
}

/// A checked-out pool slot. The slot is returned to the pool on drop.
///
/// If the resource is found to be broken, call [`invalidate`](PoolGuard::invalidate)
/// so a `None` slot is returned, signalling that the next acquire should
/// re-initialize the resource.
pub struct PoolGuard<T> {
    /// The checked-out resource; None means uninitialized or invalidated.
    item: Option<T>,
    inner: Arc<PoolInner<T>>,
    /// Held for the lifetime of the guard; released on drop.
    _permit: OwnedSemaphorePermit,
}

impl<T> PoolGuard<T> {
    /// Returns a shared reference to the item, or `None` if the slot is empty.
    pub fn get(&self) -> Option<&T> {
        self.item.as_ref()
    }

    /// Returns an exclusive reference to the item, or `None` if the slot is empty.
    pub fn get_mut(&mut self) -> Option<&mut T> {
        self.item.as_mut()
    }

    /// Stores a newly created item in this slot.
    ///
    /// Typically called after [`acquire`](Pool::acquire) returns `None` to
    /// perform lazy initialization.
    pub fn put(&mut self, item: T) {
        self.item = Some(item);
    }

    /// Marks this slot as invalid.
    ///
    /// A `None` is returned to the pool on drop, so the next acquirer will see
    /// an empty slot and can re-initialize the resource.
    pub fn invalidate(&mut self) {
        self.item = None;
    }
}

impl<T> Drop for PoolGuard<T> {
    fn drop(&mut self) {
        // Return the slot (Some if healthy, None if invalidated) to the deque.
        if let Ok(mut items) = self.inner.items.lock() {
            items.push_back(self.item.take());
        }
        // _permit is dropped here, releasing one semaphore permit.
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn acquire_returns_none_slot_initially() {
        let pool: Pool<u32> = Pool::new(2);
        let guard = pool.acquire().await;
        assert!(guard.get().is_none());
    }

    #[tokio::test]
    async fn put_and_get_round_trips() {
        let pool: Pool<u32> = Pool::new(1);
        let mut guard = pool.acquire().await;
        guard.put(42);
        assert_eq!(guard.get(), Some(&42));
    }

    #[tokio::test]
    async fn guard_drop_returns_slot_to_pool() {
        let pool: Pool<u32> = Pool::new(1);

        // Acquire, store a value, then drop.
        {
            let mut g = pool.acquire().await;
            g.put(7);
        }

        // Re-acquire: slot should be returned with the stored value.
        let g2 = pool.acquire().await;
        assert_eq!(g2.get(), Some(&7));
    }

    #[tokio::test]
    async fn invalidate_returns_none_to_pool() {
        let pool: Pool<u32> = Pool::new(1);

        {
            let mut g = pool.acquire().await;
            g.put(99);
            g.invalidate();
        }

        // After invalidation the returned slot should be empty.
        let g2 = pool.acquire().await;
        assert!(g2.get().is_none());
    }

    #[tokio::test]
    async fn capacity_one_blocks_second_acquire_until_drop() {
        let pool: Pool<u32> = Pool::new(1);
        let guard = pool.acquire().await;

        // Schedule a second acquire; it must wait until the first guard drops.
        let pool2 = pool.clone();
        let handle = tokio::spawn(async move { pool2.acquire().await });

        // Yield briefly to let the spawned task reach its await.
        tokio::task::yield_now().await;

        // Drop the first guard, freeing the single slot.
        drop(guard);

        // The second acquire should now complete.
        handle.await.expect("second acquire should succeed");
    }

    #[test]
    #[should_panic(expected = "pool capacity must be non-zero")]
    fn new_with_zero_capacity_panics() {
        let _pool: Pool<u32> = Pool::new(0);
    }
}
