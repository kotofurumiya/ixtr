use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard};

/// A change to a value held in a [`DoubleBuffer`], described as data.
///
/// [`DoubleBuffer::write`] applies the same operation once to each buffer, so
/// `apply` must leave both in the same state given the same starting state:
/// it must not read clocks, counters or anything else outside `target`, and
/// must not have side effects. Work that should happen once, such as counting
/// a rejection, belongs to the caller, driven by the returned `Output`.
pub trait Apply<T> {
    /// What the operation reports about its effect, such as whether an
    /// insert was accepted.
    type Output: PartialEq + std::fmt::Debug;

    fn apply(&self, target: &mut T) -> Self::Output;
}

/// Replaces the whole value with a copy of the one held.
pub struct Replace<T>(pub T);

impl<T: Clone> Apply<T> for Replace<T> {
    type Output = ();

    fn apply(&self, target: &mut T) {
        *target = self.0.clone();
    }
}

/// A double-buffer that eliminates write-lock contention for readers.
///
/// Readers always take a read lock on the *active* buffer, which a writer
/// never touches directly. A write applies an [`Apply`] operation to the
/// *inactive* buffer, flips which buffer is active (new readers now land on
/// the updated one), then applies the same operation to the old active buffer
/// to bring it back in sync, briefly waiting out any reader that got in before
/// the flip. A write costs two applications of the operation, not a copy of
/// the whole value.
pub struct DoubleBuffer<T> {
    buffers: [Arc<RwLock<T>>; 2],
    active: AtomicUsize,
    /// Serializes writers so the two-phase update stays atomic between them.
    write_mu: Mutex<()>,
}

impl<T: Clone> DoubleBuffer<T> {
    /// Creates a double-buffer with two independent copies of `initial`.
    pub fn new(initial: T) -> Self {
        Self {
            buffers: [
                Arc::new(RwLock::new(initial.clone())),
                Arc::new(RwLock::new(initial)),
            ],
            active: AtomicUsize::new(0),
            write_mu: Mutex::new(()),
        }
    }
}

impl<T> DoubleBuffer<T> {
    /// Applies `op` to the inactive buffer, flips, then applies it to the old
    /// active buffer. Returns what the operation reported.
    pub fn write<O: Apply<T>>(&self, op: O) -> O::Output {
        let _write_guard = self.write_mu.lock().unwrap_or_else(|e| e.into_inner());

        let active = self.active.load(Ordering::Acquire);
        let inactive = 1 - active;

        // Mutate the inactive buffer; readers on the active one are untouched.
        let output = op.apply(
            &mut self.buffers[inactive]
                .write()
                .unwrap_or_else(|e| e.into_inner()),
        );

        // Flip: the buffer just mutated becomes active, so new readers see it.
        self.active.store(inactive, Ordering::Release);

        // Bring the old active buffer (now inactive) back in sync. Acquiring
        // this write lock waits out any reader still on it from before the flip.
        let synced = op.apply(
            &mut self.buffers[active]
                .write()
                .unwrap_or_else(|e| e.into_inner()),
        );
        debug_assert_eq!(
            output, synced,
            "an operation reported different effects on the two buffers"
        );

        output
    }

    /// Acquires a shared read lock on the active buffer.
    pub fn read(&self) -> RwLockReadGuard<'_, T> {
        let idx = self.active.load(Ordering::Acquire);
        self.buffers[idx].read().unwrap_or_else(|e| e.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Add(i32);

    impl Apply<i32> for Add {
        type Output = i32;

        fn apply(&self, target: &mut i32) -> i32 {
            *target += self.0;
            *target
        }
    }

    struct Push(i32);

    impl Apply<Vec<i32>> for Push {
        type Output = ();

        fn apply(&self, target: &mut Vec<i32>) {
            target.push(self.0);
        }
    }

    #[test]
    fn read_returns_initial_value() {
        let db: DoubleBuffer<i32> = DoubleBuffer::new(42);
        assert_eq!(*db.read(), 42);
    }

    #[test]
    fn write_updates_visible_on_read() {
        let db: DoubleBuffer<i32> = DoubleBuffer::new(0);
        assert_eq!(db.write(Add(1)), 1);
        assert_eq!(*db.read(), 1);
    }

    #[test]
    fn both_buffers_consistent_after_write() {
        let db: DoubleBuffer<i32> = DoubleBuffer::new(0);
        db.write(Replace(99));
        assert_eq!(*db.read(), 99);

        // A second write flips onto the other buffer, exposing it.
        db.write(Add(0));
        assert_eq!(*db.read(), 99);
    }

    #[test]
    fn multiple_writes_accumulate() {
        let db: DoubleBuffer<Vec<i32>> = DoubleBuffer::new(vec![]);
        // Each write flips the active buffer, so checking after every write
        // reads both buffers in turn.
        db.write(Push(1));
        assert_eq!(*db.read(), vec![1]);
        db.write(Push(2));
        assert_eq!(*db.read(), vec![1, 2]);
        db.write(Push(3));
        assert_eq!(*db.read(), vec![1, 2, 3]);
    }

    struct AddU64(u64);

    impl Apply<u64> for AddU64 {
        type Output = ();

        fn apply(&self, target: &mut u64) {
            *target += self.0;
        }
    }

    #[test]
    fn concurrent_reads_and_write() {
        use std::thread;

        let db = Arc::new(DoubleBuffer::new(0u64));

        let readers: Vec<_> = (0..4)
            .map(|_| {
                let db = Arc::clone(&db);
                thread::spawn(move || {
                    for _ in 0..1_000 {
                        let _ = *db.read();
                    }
                })
            })
            .collect();

        let db_w = Arc::clone(&db);
        let writer = thread::spawn(move || {
            for _ in 0..100 {
                db_w.write(AddU64(1));
            }
        });

        for r in readers {
            r.join().unwrap();
        }
        writer.join().unwrap();

        assert_eq!(*db.read(), 100);
    }
}
