use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};

pub trait Clock: Send + Sync + 'static {
    // Returns milliseconds since Unix epoch.
    fn now_unix_millis(&self) -> u64;

    /// Returns the current point on a monotonic timeline.
    ///
    /// Use this to measure how long something lasts. Unlike
    /// `now_unix_millis`, it never moves backwards when the system time is
    /// changed.
    fn now_monotonic(&self) -> Instant;
}

/// A clock that delegates to the system's `SystemTime::now()`.
pub struct RealClock;

impl Clock for RealClock {
    fn now_unix_millis(&self) -> u64 {
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64
    }

    fn now_monotonic(&self) -> Instant {
        Instant::now()
    }
}

/// A manually-controlled clock for use in tests.
///
/// Holds a single unix-epoch millisecond value that moves only through `set`
/// and `advance`. `now_unix_millis()` returns it unchanged, and
/// `now_monotonic()` moves in step with it.
///
/// All clones share the same underlying state via `Arc`.
#[derive(Clone)]
pub struct FakeClock {
    millis: Arc<RwLock<u64>>,
    // Anchors `now_monotonic()`: the instant that a millisecond value of zero
    // maps to.
    origin: Instant,
}

impl FakeClock {
    pub fn new(millis: u64) -> Self {
        Self {
            millis: Arc::new(RwLock::new(millis)),
            origin: Instant::now(),
        }
    }

    pub fn set(&self, millis: u64) {
        *self.millis.write().unwrap() = millis;
    }

    /// Moves the clock forward by `by`.
    pub fn advance(&self, by: Duration) {
        *self.millis.write().unwrap() += by.as_millis() as u64;
    }
}

impl Clock for FakeClock {
    fn now_unix_millis(&self) -> u64 {
        *self.millis.read().unwrap()
    }

    fn now_monotonic(&self) -> Instant {
        self.origin + Duration::from_millis(self.now_unix_millis())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_clock_returns_nonzero_millis() {
        assert!(RealClock.now_unix_millis() > 0);
    }

    #[test]
    fn fake_clock_returns_initial_value() {
        let clock = FakeClock::new(1_000);
        assert_eq!(clock.now_unix_millis(), 1_000);
    }

    #[test]
    fn fake_clock_set_overwrites_value() {
        let clock = FakeClock::new(0);
        clock.set(10_000);
        assert_eq!(clock.now_unix_millis(), 10_000);
    }

    #[test]
    fn fake_clock_advance_moves_both_timelines() {
        let clock = FakeClock::new(1_000);
        let before = clock.now_monotonic();
        clock.advance(Duration::from_millis(250));
        assert_eq!(clock.now_unix_millis(), 1_250);
        assert_eq!(clock.now_monotonic() - before, Duration::from_millis(250));
    }

    #[test]
    fn fake_clock_clones_share_state() {
        let clock = FakeClock::new(0);
        let clock2 = clock.clone();
        clock2.set(5_000);
        assert_eq!(clock.now_unix_millis(), 5_000);
    }
}
