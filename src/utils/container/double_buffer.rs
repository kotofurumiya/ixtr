use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard};

/// A double-buffer that eliminates write-lock contention for readers.
///
/// Readers always take a read lock on the *active* buffer, which a writer
/// never touches directly. A write mutates the *inactive* buffer, flips
/// which buffer is active (new readers now land on the updated one), then
/// applies the same mutation to the old active buffer to bring it back in
/// sync, briefly waiting out any reader that got in before the flip.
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

    /// Applies `f` to the inactive buffer, flips, then applies the same
    /// resulting state to the old active buffer to bring it back in sync.
    ///
    /// `f` runs exactly once (its result is cloned into the second buffer),
    /// so it may be `FnOnce` and move owned values freely.
    pub fn write_fn<F: FnOnce(&mut T)>(&self, f: F) {
        let _write_guard = self.write_mu.lock().unwrap_or_else(|e| e.into_inner());

        let active = self.active.load(Ordering::Acquire);
        let inactive = 1 - active;

        // Mutate the inactive buffer; readers on the active one are untouched.
        let new_value = {
            let mut g = self.buffers[inactive]
                .write()
                .unwrap_or_else(|e| e.into_inner());
            f(&mut *g);
            g.clone()
        };

        // Flip: the buffer just mutated becomes active, so new readers see it.
        self.active.store(inactive, Ordering::Release);

        // Bring the old active buffer (now inactive) back in sync. Acquiring
        // this write lock waits out any reader still on it from before the flip.
        {
            let mut g = self.buffers[active]
                .write()
                .unwrap_or_else(|e| e.into_inner());
            *g = new_value;
        }
    }
}

impl<T> DoubleBuffer<T> {
    /// Acquires a shared read lock on the active buffer.
    pub fn read(&self) -> RwLockReadGuard<'_, T> {
        let idx = self.active.load(Ordering::Acquire);
        self.buffers[idx].read().unwrap_or_else(|e| e.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_returns_initial_value() {
        let db: DoubleBuffer<i32> = DoubleBuffer::new(42);
        assert_eq!(*db.read(), 42);
    }

    #[test]
    fn write_updates_visible_on_read() {
        let db: DoubleBuffer<i32> = DoubleBuffer::new(0);
        db.write_fn(|v| *v += 1);
        assert_eq!(*db.read(), 1);
    }

    #[test]
    fn both_buffers_consistent_after_write() {
        let db: DoubleBuffer<i32> = DoubleBuffer::new(0);
        db.write_fn(|v| *v = 99);
        assert_eq!(*db.read(), 99);

        // A second write flips onto the buffer touched above, exposing it.
        db.write_fn(|_| {});
        assert_eq!(*db.read(), 99);
    }

    #[test]
    fn multiple_writes_accumulate() {
        let db: DoubleBuffer<Vec<i32>> = DoubleBuffer::new(vec![]);
        db.write_fn(|v| v.push(1));
        db.write_fn(|v| v.push(2));
        db.write_fn(|v| v.push(3));
        assert_eq!(*db.read(), vec![1, 2, 3]);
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
                db_w.write_fn(|v| *v += 1);
            }
        });

        for r in readers {
            r.join().unwrap();
        }
        writer.join().unwrap();

        assert_eq!(*db.read(), 100);
    }
}
