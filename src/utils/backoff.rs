//! Exponential backoff: how long to wait after a run of consecutive failures.
//!
//! The type holds only the schedule. Callers keep their own failure count,
//! so one schedule can serve many independent counters (one per cache key,
//! one per connection) without shared state.

use std::time::Duration;

/// A delay that starts at `initial` after the first failure, doubles with each
/// further consecutive failure, and stops growing at `max`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExponentialBackoff {
    initial: Duration,
    max: Duration,
}

impl ExponentialBackoff {
    /// Creates a schedule from `initial` to `max`. An `initial` above `max` is
    /// lowered to `max`, so every delay stays within the cap.
    pub const fn new(initial: Duration, max: Duration) -> Self {
        let initial = if initial.as_nanos() > max.as_nanos() {
            max
        } else {
            initial
        };
        Self { initial, max }
    }

    /// The delay after the first failure.
    pub fn initial(&self) -> Duration {
        self.initial
    }

    /// The longest delay the schedule returns.
    pub fn max(&self) -> Duration {
        self.max
    }

    /// Returns the delay after `consecutive_failures` failures in a row:
    /// zero for none, `initial` for one, and twice the previous delay for each
    /// further failure, capped at `max`.
    pub fn delay(&self, consecutive_failures: u32) -> Duration {
        let Some(doublings) = consecutive_failures.checked_sub(1) else {
            return Duration::ZERO;
        };
        // 2^31 already exceeds any useful cap; stopping there keeps the shift
        // in range for arbitrarily long failure runs.
        let multiplier = 1u32 << doublings.min(31);
        self.initial.saturating_mul(multiplier).min(self.max)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn no_failure_means_no_delay() {
        assert_eq!(
            ExponentialBackoff::new(secs(5), secs(300)).delay(0),
            Duration::ZERO
        );
    }

    #[test]
    fn delay_doubles_per_failure_until_the_cap() {
        let backoff = ExponentialBackoff::new(secs(5), secs(300));
        let delays: Vec<_> = (1..=8).map(|n| backoff.delay(n)).collect();
        assert_eq!(
            delays,
            [5, 10, 20, 40, 80, 160, 300, 300].map(secs).to_vec()
        );
    }

    #[test]
    fn long_failure_runs_stay_at_the_cap() {
        let backoff = ExponentialBackoff::new(secs(5), secs(300));
        assert_eq!(backoff.delay(32), secs(300));
        assert_eq!(backoff.delay(u32::MAX), secs(300));
    }

    #[test]
    fn huge_initial_does_not_overflow() {
        let backoff = ExponentialBackoff::new(Duration::MAX, Duration::MAX);
        assert_eq!(backoff.delay(40), Duration::MAX);
    }

    #[test]
    fn initial_above_max_is_lowered_to_max() {
        let backoff = ExponentialBackoff::new(secs(600), secs(300));
        assert_eq!(backoff.initial(), secs(300));
        assert_eq!(backoff.delay(1), secs(300));
    }

    #[test]
    fn equal_initial_and_max_gives_a_fixed_delay() {
        let backoff = ExponentialBackoff::new(secs(5), secs(5));
        assert!((1..10).all(|n| backoff.delay(n) == secs(5)));
    }
}
