//! Per-source rate limiter for DNS query ingress.
//!
//! Uses a fixed-window algorithm: each source is allowed at most `limit`
//! queries per second. A source is one IPv4 address or one IPv6 /64, since a
//! single IPv6 host commonly controls a whole /64 and could otherwise rotate
//! addresses to escape the limit.
//!
//! Over-limit UDP queries are mostly dropped, but every `slip`-th one may be
//! answered with an empty truncated reply instead. A client whose address is
//! being spoofed by the flood then still learns to retry over TCP, where the
//! source address cannot be forged; the reply is no larger than the query, so
//! it gives an attacker no amplification.
//!
//! State is a `Mutex<HashMap>` bounded at [`MAX_TRACKED_SOURCES`] entries.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex};

use crate::utils::time::{Clock, RealClock};

/// Most sources tracked at once. When the table is full, entries from earlier
/// windows are swept; if it is still full, untracked sources are refused
/// until the window turns over.
pub const MAX_TRACKED_SOURCES: usize = 100_000;

/// What to do with one query, as decided by [`RateLimiter::check`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateVerdict {
    /// Within the limit: process the query.
    Allow,
    /// Over the limit: drop the query.
    OverLimit,
    /// Over the limit, and this query is the one in `slip` that is answered
    /// with an empty truncated reply (UDP only; TCP treats it as `OverLimit`).
    Slip,
    /// The source table is full of sources active in this window, so this
    /// untracked source is refused.
    TableFull,
}

/// Per-source query rate limiter.
///
/// Limits each source to `limit` queries per second using a fixed-window
/// counter. When `limit` is zero the limiter is disabled and every query is
/// allowed.
pub struct RateLimiter<C: Clock = RealClock> {
    /// Per-source counters: `(count_in_current_window, window_epoch_sec)`.
    counters: Mutex<HashMap<IpAddr, (u32, u64)>>,
    limit: u32,
    /// Every `slip`-th over-limit query gets a truncated reply; 0 drops all.
    slip: u32,
    clock: Arc<C>,
}

impl RateLimiter<RealClock> {
    /// Creates a limiter that allows `limit` queries per source per second.
    pub fn new(limit: u32) -> Self {
        Self::with_clock(limit, Arc::new(RealClock))
    }
}

impl<C: Clock> RateLimiter<C> {
    /// Creates a limiter with an explicit clock, enabling deterministic testing.
    /// Over-limit queries are all dropped until [`with_slip`](Self::with_slip)
    /// says otherwise.
    pub fn with_clock(limit: u32, clock: Arc<C>) -> Self {
        Self {
            counters: Mutex::new(HashMap::new()),
            limit,
            slip: 0,
            clock,
        }
    }

    /// Answers every `slip`-th over-limit query with a truncated reply instead
    /// of dropping it. `0` drops every over-limit query.
    pub fn with_slip(self, slip: u32) -> Self {
        Self { slip, ..self }
    }

    /// Counts one query from `ip` and decides what to do with it.
    pub fn check(&self, ip: IpAddr) -> RateVerdict {
        if self.limit == 0 {
            return RateVerdict::Allow;
        }

        let now_sec = self.clock.now_unix_millis() / 1000;
        let source = source_of(ip);
        let mut counters = self.counters.lock().unwrap_or_else(|e| e.into_inner());

        if !counters.contains_key(&source) && counters.len() >= MAX_TRACKED_SOURCES {
            counters.retain(|_, (_, sec)| *sec == now_sec);
            if counters.len() >= MAX_TRACKED_SOURCES {
                return RateVerdict::TableFull;
            }
        }

        let (count, sec) = counters.entry(source).or_insert((0, now_sec));
        if *sec != now_sec {
            *count = 0;
            *sec = now_sec;
        }
        *count = count.saturating_add(1);

        match count.checked_sub(self.limit) {
            None | Some(0) => RateVerdict::Allow,
            Some(over) if self.slip != 0 && over % self.slip == 0 => RateVerdict::Slip,
            Some(_) => RateVerdict::OverLimit,
        }
    }
}

/// Returns the address that identifies `ip`'s source for rate limiting: the
/// IPv4 address itself, or the /64 prefix of an IPv6 address. An IPv4-mapped
/// IPv6 address counts as the IPv4 address it carries.
fn source_of(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(Ipv6Addr::from(v6.to_bits() & !u128::from(u64::MAX))),
        },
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

    fn limiter(limit: u32) -> RateLimiter<FakeClock> {
        RateLimiter::with_clock(limit, fake_clock())
    }

    #[test]
    fn allows_under_limit() {
        let rl = limiter(10);
        let addr = ip("1.2.3.4");
        for _ in 0..10 {
            assert_eq!(rl.check(addr), RateVerdict::Allow);
        }
    }

    #[test]
    fn denies_over_limit() {
        let rl = limiter(5);
        let addr = ip("1.2.3.4");
        for _ in 0..5 {
            rl.check(addr);
        }
        assert_eq!(rl.check(addr), RateVerdict::OverLimit);
    }

    #[test]
    fn disabled_never_limits() {
        let rl = limiter(0);
        let addr = ip("1.2.3.4");
        for _ in 0..10_000 {
            assert_eq!(rl.check(addr), RateVerdict::Allow);
        }
    }

    #[test]
    fn different_ips_are_independent() {
        let rl = limiter(3);
        let a = ip("1.2.3.4");
        let b = ip("5.6.7.8");
        for _ in 0..4 {
            rl.check(a);
        }
        assert_eq!(rl.check(b), RateVerdict::Allow);
    }

    #[test]
    fn limit_resets_on_second_boundary() {
        let clock = fake_clock();
        let rl = RateLimiter::with_clock(5, clock.clone());
        let addr = ip("1.2.3.4");

        for _ in 0..6 {
            rl.check(addr);
        }
        assert_eq!(rl.check(addr), RateVerdict::OverLimit);

        clock.set(clock.now_unix_millis() + 1_000);
        assert_eq!(rl.check(addr), RateVerdict::Allow);
    }

    #[test]
    fn every_slip_th_over_limit_query_slips() {
        let rl = limiter(2).with_slip(3);
        let addr = ip("1.2.3.4");
        let verdicts: Vec<_> = (0..9).map(|_| rl.check(addr)).collect();

        use RateVerdict::{Allow, OverLimit, Slip};
        assert_eq!(
            verdicts,
            [
                Allow, Allow, OverLimit, OverLimit, Slip, OverLimit, OverLimit, Slip, OverLimit
            ]
        );
    }

    #[test]
    fn slip_of_zero_drops_every_over_limit_query() {
        let rl = limiter(1);
        let addr = ip("1.2.3.4");
        rl.check(addr);
        assert!((0..100).all(|_| rl.check(addr) == RateVerdict::OverLimit));
    }

    #[test]
    fn ipv6_addresses_in_one_slash_64_share_a_budget() {
        let rl = limiter(2);
        assert_eq!(rl.check(ip("2001:db8:1:2::1")), RateVerdict::Allow);
        assert_eq!(rl.check(ip("2001:db8:1:2:ffff::9")), RateVerdict::Allow);
        assert_eq!(rl.check(ip("2001:db8:1:2:abcd::")), RateVerdict::OverLimit);
        // The neighbouring /64 has its own budget.
        assert_eq!(rl.check(ip("2001:db8:1:3::1")), RateVerdict::Allow);
    }

    #[test]
    fn ipv4_mapped_ipv6_counts_as_the_ipv4_address() {
        let rl = limiter(1);
        assert_eq!(rl.check(ip("192.0.2.1")), RateVerdict::Allow);
        assert_eq!(rl.check(ip("::ffff:192.0.2.1")), RateVerdict::OverLimit);
        // Other IPv4 addresses inside the mapped range stay separate.
        assert_eq!(rl.check(ip("::ffff:192.0.2.2")), RateVerdict::Allow);
    }

    #[test]
    fn full_table_sweeps_earlier_windows() {
        let clock = fake_clock();
        let rl = RateLimiter::with_clock(10, clock.clone());
        for i in 0..MAX_TRACKED_SOURCES as u32 {
            rl.check(IpAddr::from(i.to_be_bytes()));
        }
        assert_eq!(rl.check(ip("255.255.255.255")), RateVerdict::TableFull);

        clock.set(1_000);
        assert_eq!(rl.check(ip("255.255.255.255")), RateVerdict::Allow);
        assert_eq!(rl.counters.lock().unwrap().len(), 1);
    }

    #[test]
    fn full_table_still_counts_tracked_sources() {
        let rl = limiter(10);
        for i in 0..MAX_TRACKED_SOURCES as u32 {
            rl.check(IpAddr::from(i.to_be_bytes()));
        }
        assert_eq!(
            rl.check(IpAddr::from(0u32.to_be_bytes())),
            RateVerdict::Allow
        );
    }
}
