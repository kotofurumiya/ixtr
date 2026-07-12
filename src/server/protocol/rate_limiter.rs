//! Per-source-IP rate limiter for DNS query ingress.
//!
//! Uses a fixed-window algorithm: each source IP is allowed at most `limit`
//! queries per second.  State is stored in a `Mutex<HashMap>` with lazy GC
//! to bound memory growth without requiring a background task.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use crate::utils::time::{Clock, RealClock};

/// Number of `check()` calls between GC sweeps.
const GC_INTERVAL: u32 = 1000;

/// Internal mutable state protected by a single `Mutex`.
struct RateLimiterState {
    /// Per-IP query counters: `(count_in_current_window, window_epoch_sec)`.
    counters: HashMap<IpAddr, (u32, u64)>,
    /// Incremented on each insert; triggers a GC sweep every [`GC_INTERVAL`] calls.
    insert_count: u32,
}

/// Per-IP query rate limiter.
///
/// Limits each source IP to `limit` queries per second using a fixed-window
/// counter.  When `limit` is zero the limiter is disabled and every call
/// returns `false` (i.e., nothing is rate-limited).
///
/// Memory is kept bounded by a lazy GC sweep that runs every [`GC_INTERVAL`]
/// inserts and removes entries whose window is more than 2 seconds old.
pub struct RateLimiter<C: Clock = RealClock> {
    state: Mutex<RateLimiterState>,
    limit: u32,
    clock: Arc<C>,
}

impl RateLimiter<RealClock> {
    /// Creates a limiter that allows `limit` queries per IP per second.
    pub fn new(limit: u32) -> Self {
        Self::with_clock(limit, Arc::new(RealClock))
    }
}

impl<C: Clock> RateLimiter<C> {
    /// Creates a limiter with an explicit clock, enabling deterministic testing.
    pub fn with_clock(limit: u32, clock: Arc<C>) -> Self {
        Self {
            state: Mutex::new(RateLimiterState {
                counters: HashMap::new(),
                insert_count: 0,
            }),
            limit,
            clock,
        }
    }

    /// Returns `true` if the query from `ip` should be **dropped** (over limit).
    ///
    /// Returns `false` when disabled (`limit == 0`) or when the IP is within its
    /// per-second quota.
    pub fn is_limited(&self, ip: IpAddr) -> bool {
        if self.limit == 0 {
            return false;
        }

        let now_sec = self.clock.now_unix_millis() / 1000;

        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let s = &mut *guard;

        let entry = s.counters.entry(ip).or_insert((0, now_sec));

        // Reset window when the stored second is stale.
        if entry.1 != now_sec {
            *entry = (1, now_sec);
            return false;
        }

        entry.0 = entry.0.saturating_add(1);
        let over_limit = entry.0 > self.limit;

        // Periodic GC: remove entries older than 2 seconds to bound map growth.
        s.insert_count += 1;
        if s.insert_count >= GC_INTERVAL {
            s.insert_count = 0;
            s.counters
                .retain(|_, (_, sec)| now_sec.saturating_sub(*sec) <= 2);
        }

        over_limit
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::time::FakeClock;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn fake_clock() -> Arc<FakeClock> {
        Arc::new(FakeClock::new(0))
    }

    #[test]
    fn allows_under_limit() {
        let rl = RateLimiter::new(10);
        let addr = ip("1.2.3.4");
        for _ in 0..10 {
            assert!(!rl.is_limited(addr));
        }
    }

    #[test]
    fn denies_over_limit() {
        let rl = RateLimiter::new(5);
        let addr = ip("1.2.3.4");
        for _ in 0..5 {
            rl.is_limited(addr);
        }
        assert!(rl.is_limited(addr));
    }

    #[test]
    fn disabled_never_limits() {
        let rl = RateLimiter::new(0);
        let addr = ip("1.2.3.4");
        for _ in 0..10_000 {
            assert!(!rl.is_limited(addr));
        }
    }

    #[test]
    fn different_ips_are_independent() {
        let rl = RateLimiter::new(3);
        let a = ip("1.2.3.4");
        let b = ip("5.6.7.8");
        // Exhaust IP A.
        for _ in 0..4 {
            rl.is_limited(a);
        }
        // IP B must still be under limit.
        assert!(!rl.is_limited(b));
    }

    #[test]
    fn gc_does_not_panic_on_large_input() {
        let rl = RateLimiter::new(10);
        // Insert more than GC_INTERVAL unique IPs to trigger a GC sweep.
        for i in 0u32..1200 {
            let addr = IpAddr::from([1, (i >> 16) as u8, (i >> 8) as u8, i as u8]);
            rl.is_limited(addr);
        }
    }

    #[test]
    fn limit_resets_on_second_boundary() {
        let clock = fake_clock();
        let rl = RateLimiter::with_clock(5, clock.clone());
        let addr = ip("1.2.3.4");

        // Exhaust the limit within the first second.
        for _ in 0..6 {
            rl.is_limited(addr);
        }
        assert!(rl.is_limited(addr), "should be limited in the same window");

        // Advance by one full second - counter resets.
        clock.set(clock.now_unix_millis() + 1_000);
        assert!(!rl.is_limited(addr), "should reset after second boundary");
    }
}
