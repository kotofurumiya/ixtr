use std::sync::{Arc, RwLock};
use std::time::SystemTime;

pub trait Clock: Send + Sync + 'static {
    // Returns milliseconds since Unix epoch.
    fn now_unix_millis(&self) -> u64;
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
}

/// A manually-controlled clock for use in tests.
///
/// Holds a single unix-epoch millisecond value. Call `set(millis)` to overwrite it;
/// `now_unix_millis()` returns the stored value unchanged.
///
/// All clones share the same underlying state via `Arc`.
#[derive(Clone)]
pub struct FakeClock {
    millis: Arc<RwLock<u64>>,
}

impl FakeClock {
    pub fn new(millis: u64) -> Self {
        Self {
            millis: Arc::new(RwLock::new(millis)),
        }
    }

    pub fn set(&self, millis: u64) {
        *self.millis.write().unwrap() = millis;
    }
}

impl Clock for FakeClock {
    fn now_unix_millis(&self) -> u64 {
        *self.millis.read().unwrap()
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
    fn fake_clock_clones_share_state() {
        let clock = FakeClock::new(0);
        let clock2 = clock.clone();
        clock2.set(5_000);
        assert_eq!(clock.now_unix_millis(), 5_000);
    }
}
