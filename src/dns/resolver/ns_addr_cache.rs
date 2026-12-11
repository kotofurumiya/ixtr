//! Remembers where name servers live, so that one NS name is not resolved
//! from the root again for every referral that names it without glue.
//!
//! The cache holds only addresses the resolver found by resolving an NS name
//! itself. Glue from referrals is never stored here: it stays scoped to the
//! referral that carried it, so a zone cannot use its additional section to
//! plant addresses for later lookups.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::utils::backoff::ExponentialBackoff;
use crate::utils::container::{ClockCache, Weighted};
use crate::utils::time::{Clock, RealClock};

/// Longest time a resolved NS address is reused, whatever TTL its records
/// carry. Keeping this short limits how long a renumbered name server stays
/// stale. Matches the default of Unbound's `infra-host-ttl`.
const MAX_ADDR_TTL: Duration = Duration::from_secs(900);

/// Approximate bytes of NS names and addresses held at once. Bounds the
/// memory a stream of distinct glue-less NS names can make the cache hold;
/// the names read least recently are evicted beyond it.
const MAX_BYTES: usize = 16 * 1024 * 1024;

/// Bytes charged per entry on top of its addresses: the map slot, the key
/// and the entry itself.
const ENTRY_OVERHEAD_BYTES: usize = 128;

/// What the cache knows about one NS name.
pub(crate) enum NsAddrLookup {
    /// The name was resolved recently; use these addresses.
    Addrs(Vec<SocketAddr>),
    /// Resolving the name failed recently; skip it without going upstream.
    RecentlyFailed,
    /// Nothing usable is remembered; resolve the name.
    Unknown,
}

enum Entry {
    Resolved {
        addrs: Vec<SocketAddr>,
        until: Instant,
    },
    /// The last `failures` resolutions of this name failed in a row.
    Failed { until: Instant, failures: u32 },
}

impl Weighted for Entry {
    fn weight(&self) -> usize {
        let addrs = match self {
            Entry::Resolved { addrs, .. } => addrs.len() * size_of::<SocketAddr>(),
            Entry::Failed { .. } => 0,
        };
        addrs + ENTRY_OVERHEAD_BYTES
    }
}

/// Addresses of NS names resolved during iteration, and the NS names whose
/// resolution failed.
///
/// A failure is remembered for a delay from the failure backoff that grows
/// with each consecutive failure of the same name, following the resolution
/// failure caching of RFC 9520 §3.2.
pub(crate) struct NsAddrCache<C: Clock = RealClock> {
    entries: ClockCache<String, Entry>,
    failure_backoff: ExponentialBackoff,
    clock: Arc<C>,
}

impl NsAddrCache<RealClock> {
    /// Creates a cache that remembers failures for delays from `failure_backoff`.
    pub(crate) fn new(failure_backoff: ExponentialBackoff) -> Self {
        Self::with_clock(failure_backoff, Arc::new(RealClock))
    }
}

impl<C: Clock> NsAddrCache<C> {
    /// Creates a cache like [`NsAddrCache::new`] that reads the time from `clock`.
    pub(crate) fn with_clock(failure_backoff: ExponentialBackoff, clock: Arc<C>) -> Self {
        Self {
            entries: ClockCache::new(MAX_BYTES),
            failure_backoff,
            clock,
        }
    }

    /// Returns what is remembered about `ns_name`. Names compare case-insensitively.
    pub(crate) fn lookup(&self, ns_name: &str) -> NsAddrLookup {
        let now = self.clock.now_monotonic();
        self.entries
            .get(ns_name.to_ascii_lowercase().as_str(), |entry| match entry {
                Entry::Resolved { addrs, until } if now < *until => {
                    Some(NsAddrLookup::Addrs(addrs.clone()))
                }
                Entry::Failed { until, .. } if now < *until => Some(NsAddrLookup::RecentlyFailed),
                _ => None,
            })
            .unwrap_or(NsAddrLookup::Unknown)
    }

    /// Remembers that `ns_name` resolved to `addrs`, for `ttl` capped at
    /// [`MAX_ADDR_TTL`]. An empty `addrs` is not stored.
    pub(crate) fn store_resolved(&self, ns_name: &str, addrs: Vec<SocketAddr>, ttl: Duration) {
        if addrs.is_empty() {
            return;
        }
        let now = self.clock.now_monotonic();
        let until = now + ttl.min(MAX_ADDR_TTL);
        self.entries.update(ns_name.to_ascii_lowercase(), |slot| {
            *slot = Some(Entry::Resolved { addrs, until });
        });
    }

    /// Remembers that resolving `ns_name` failed.
    ///
    /// A failure counts as consecutive when it follows an earlier failure of
    /// the same name within the backoff's maximum delay of that failure
    /// expiring; otherwise the backoff starts over.
    pub(crate) fn store_failure(&self, ns_name: &str) {
        let now = self.clock.now_monotonic();
        self.entries.update(ns_name.to_ascii_lowercase(), |slot| {
            let prior_failures = match slot {
                Some(Entry::Failed { until, failures })
                    if now.saturating_duration_since(*until) < self.failure_backoff.max() =>
                {
                    *failures
                }
                _ => 0,
            };
            let failures = prior_failures.saturating_add(1);
            let until = now + self.failure_backoff.delay(failures);
            *slot = Some(Entry::Failed { until, failures });
        });
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;
    use crate::utils::time::FakeClock;

    const BACKOFF: ExponentialBackoff =
        ExponentialBackoff::new(Duration::from_secs(5), Duration::from_secs(300));

    fn cache_on_fake_clock() -> (NsAddrCache<FakeClock>, FakeClock) {
        let clock = FakeClock::new(0);
        (
            NsAddrCache::with_clock(BACKOFF, Arc::new(clock.clone())),
            clock,
        )
    }

    fn addr(last: u8) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, last)), 53)
    }

    #[test]
    fn resolved_addrs_are_served_until_ttl_expires() {
        let (cache, clock) = cache_on_fake_clock();
        cache.store_resolved("ns1.example", vec![addr(1)], Duration::from_secs(60));

        clock.advance(Duration::from_secs(59));
        assert!(
            matches!(cache.lookup("ns1.example"), NsAddrLookup::Addrs(a) if a == vec![addr(1)])
        );

        clock.advance(Duration::from_secs(1));
        assert!(matches!(cache.lookup("ns1.example"), NsAddrLookup::Unknown));
    }

    #[test]
    fn long_ttl_is_capped() {
        let (cache, clock) = cache_on_fake_clock();
        cache.store_resolved("ns1.example", vec![addr(1)], Duration::from_secs(86_400));

        clock.advance(MAX_ADDR_TTL);
        assert!(matches!(cache.lookup("ns1.example"), NsAddrLookup::Unknown));
    }

    #[test]
    fn names_compare_case_insensitively() {
        let (cache, _) = cache_on_fake_clock();
        cache.store_resolved("NS1.Example", vec![addr(1)], Duration::from_secs(60));

        assert!(matches!(
            cache.lookup("ns1.example"),
            NsAddrLookup::Addrs(_)
        ));
    }

    #[test]
    fn empty_addrs_are_not_stored() {
        let (cache, _) = cache_on_fake_clock();
        cache.store_resolved("ns1.example", vec![], Duration::from_secs(60));

        assert!(matches!(cache.lookup("ns1.example"), NsAddrLookup::Unknown));
    }

    #[test]
    fn failure_is_remembered_for_the_initial_backoff() {
        let (cache, clock) = cache_on_fake_clock();
        cache.store_failure("ns1.example");

        clock.advance(Duration::from_secs(4));
        assert!(matches!(
            cache.lookup("ns1.example"),
            NsAddrLookup::RecentlyFailed
        ));

        clock.advance(Duration::from_secs(1));
        assert!(matches!(cache.lookup("ns1.example"), NsAddrLookup::Unknown));
    }

    #[test]
    fn consecutive_failures_back_off() {
        let (cache, clock) = cache_on_fake_clock();
        cache.store_failure("ns1.example");
        clock.advance(Duration::from_secs(5));
        cache.store_failure("ns1.example");

        clock.advance(Duration::from_secs(9));
        assert!(matches!(
            cache.lookup("ns1.example"),
            NsAddrLookup::RecentlyFailed
        ));
        clock.advance(Duration::from_secs(1));
        assert!(matches!(cache.lookup("ns1.example"), NsAddrLookup::Unknown));
    }

    #[test]
    fn failure_after_a_long_rest_starts_the_backoff_over() {
        let (cache, clock) = cache_on_fake_clock();
        cache.store_failure("ns1.example");
        clock.advance(Duration::from_secs(5) + BACKOFF.max());
        cache.store_failure("ns1.example");

        clock.advance(Duration::from_secs(5));
        assert!(matches!(cache.lookup("ns1.example"), NsAddrLookup::Unknown));
    }

    #[test]
    fn success_clears_a_failure() {
        let (cache, _) = cache_on_fake_clock();
        cache.store_failure("ns1.example");
        cache.store_resolved("ns1.example", vec![addr(1)], Duration::from_secs(60));

        assert!(matches!(
            cache.lookup("ns1.example"),
            NsAddrLookup::Addrs(_)
        ));
    }
}
