//! Remembers zone cuts learned from referrals, so that a resolution can start
//! at the closest known delegation instead of walking down from the root
//! every time.
//!
//! An entry holds the name servers a referral named for one zone: the
//! addresses the resolver trusted for that referral, and the NS names it had
//! no address for. Glue therefore stays scoped to the zone whose referral
//! carried it, as it is during a single walk.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::utils::container::{ClockCache, Weighted};
use crate::utils::time::{Clock, RealClock};

/// Longest time a delegation is reused, whatever TTL its NS records carry.
/// Matches the default of Unbound's `cache-max-ttl`.
const MAX_DELEGATION_TTL: Duration = Duration::from_secs(86_400);

/// Approximate bytes of delegations held at once. Bounds the memory a
/// stream of distinct delegations can make the cache hold; the zones read
/// least recently are evicted beyond it.
const MAX_BYTES: usize = 128 * 1024 * 1024;

/// Bytes charged per entry on top of its names and addresses: the map slot,
/// the key and the vectors' headers.
const ENTRY_OVERHEAD_BYTES: usize = 160;

/// The name servers of one zone cut, as a referral listed them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CachedDelegation {
    /// The zone below the cut, lowercase, without a trailing dot.
    pub(crate) zone: String,
    /// Addresses trusted for this zone when the referral was received.
    pub(crate) addrs: Vec<SocketAddr>,
    /// NS names that had no trusted address; resolved when needed.
    pub(crate) unresolved: Vec<String>,
}

struct Entry {
    delegation: CachedDelegation,
    until: Instant,
}

impl Weighted for Entry {
    fn weight(&self) -> usize {
        let d = &self.delegation;
        let names: usize = d.unresolved.iter().map(String::len).sum();
        2 * d.zone.len() + d.addrs.len() * size_of::<SocketAddr>() + names + ENTRY_OVERHEAD_BYTES
    }
}

/// Zone cuts learned from referrals during iteration, keyed by zone name.
pub(crate) struct DelegationCache<C: Clock = RealClock> {
    entries: ClockCache<String, Entry>,
    clock: Arc<C>,
}

impl Default for DelegationCache<RealClock> {
    fn default() -> Self {
        Self::with_clock(Arc::new(RealClock))
    }
}

impl<C: Clock> DelegationCache<C> {
    /// Creates an empty cache that reads the time from `clock`.
    pub(crate) fn with_clock(clock: Arc<C>) -> Self {
        Self {
            entries: ClockCache::new(MAX_BYTES),
            clock,
        }
    }

    /// Returns the live delegation for the deepest zone that contains
    /// `qname`, or `None` when only the root is known. Names compare
    /// case-insensitively.
    pub(crate) fn closest(&self, qname: &str) -> Option<CachedDelegation> {
        let name = normalize(qname);
        let now = self.clock.now_monotonic();
        let mut candidate = name.as_str();
        while !candidate.is_empty() {
            let live = self.entries.get(candidate, |entry| {
                (now < entry.until).then(|| entry.delegation.clone())
            });
            if live.is_some() {
                return live;
            }
            candidate = candidate.split_once('.').map_or("", |(_, parent)| parent);
        }
        None
    }

    /// Returns the live delegation for the deepest zone strictly above
    /// `qname`, or `None` when only the root is known.
    ///
    /// That zone holds the DS records of a zone cut at `qname`, which the
    /// servers of `qname`'s own zone cannot answer for.
    pub(crate) fn closest_above(&self, qname: &str) -> Option<CachedDelegation> {
        let name = normalize(qname);
        match name.split_once('.') {
            Some((_, parent)) => self.closest(parent),
            None => None,
        }
    }

    /// Remembers the name servers of `zone` for `ttl`, capped at
    /// [`MAX_DELEGATION_TTL`]. A delegation with no server is not stored.
    pub(crate) fn store(
        &self,
        zone: &str,
        addrs: Vec<SocketAddr>,
        unresolved: Vec<String>,
        ttl: Duration,
    ) {
        let zone = normalize(zone);
        if zone.is_empty() || (addrs.is_empty() && unresolved.is_empty()) {
            return;
        }
        let now = self.clock.now_monotonic();
        let until = now + ttl.min(MAX_DELEGATION_TTL);
        let delegation = CachedDelegation {
            zone: zone.clone(),
            addrs,
            unresolved,
        };
        self.entries
            .update(zone, |slot| *slot = Some(Entry { delegation, until }));
    }

    /// Forgets the delegation of `zone`, for when none of its servers answers.
    pub(crate) fn evict(&self, zone: &str) {
        self.entries.update(normalize(zone), |slot| *slot = None);
    }
}

fn normalize(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;
    use crate::utils::time::FakeClock;

    fn cache_on_fake_clock() -> (DelegationCache<FakeClock>, FakeClock) {
        let clock = FakeClock::new(0);
        (DelegationCache::with_clock(Arc::new(clock.clone())), clock)
    }

    fn addr(last: u8) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, last)), 53)
    }

    const TTL: Duration = Duration::from_secs(60);

    #[test]
    fn closest_returns_the_deepest_enclosing_zone() {
        let (cache, _) = cache_on_fake_clock();
        cache.store("com.", vec![addr(1)], vec![], TTL);
        cache.store("example.com.", vec![addr(2)], vec![], TTL);

        let found = cache.closest("www.example.com.").unwrap();
        assert_eq!(found.zone, "example.com");
        assert_eq!(found.addrs, vec![addr(2)]);

        let found = cache.closest("www.other.com").unwrap();
        assert_eq!(found.zone, "com");
    }

    #[test]
    fn closest_matches_the_zone_apex_itself() {
        let (cache, _) = cache_on_fake_clock();
        cache.store("example.com", vec![addr(1)], vec![], TTL);

        assert_eq!(cache.closest("example.com.").unwrap().zone, "example.com");
    }

    #[test]
    fn closest_does_not_match_a_sibling_sharing_a_suffix() {
        let (cache, _) = cache_on_fake_clock();
        cache.store("example.com", vec![addr(1)], vec![], TTL);

        assert!(cache.closest("badexample.com").is_none());
    }

    #[test]
    fn closest_above_skips_the_zone_at_the_name_itself() {
        let (cache, _) = cache_on_fake_clock();
        cache.store("com", vec![addr(1)], vec![], TTL);
        cache.store("example.com", vec![addr(2)], vec![], TTL);

        assert_eq!(cache.closest_above("example.com.").unwrap().zone, "com");
        assert_eq!(
            cache.closest_above("www.example.com").unwrap().zone,
            "example.com"
        );
        assert!(cache.closest_above("com").is_none());
    }

    #[test]
    fn names_compare_case_insensitively() {
        let (cache, _) = cache_on_fake_clock();
        cache.store("Example.COM.", vec![addr(1)], vec![], TTL);

        assert!(cache.closest("WWW.example.com").is_some());
    }

    #[test]
    fn delegation_expires_after_its_ttl() {
        let (cache, clock) = cache_on_fake_clock();
        cache.store("example.com", vec![addr(1)], vec![], TTL);

        clock.advance(TTL - Duration::from_secs(1));
        assert!(cache.closest("www.example.com").is_some());
        clock.advance(Duration::from_secs(1));
        assert!(cache.closest("www.example.com").is_none());
    }

    #[test]
    fn expired_child_falls_back_to_live_parent() {
        let (cache, clock) = cache_on_fake_clock();
        cache.store("com", vec![addr(1)], vec![], TTL * 2);
        cache.store("example.com", vec![addr(2)], vec![], TTL);

        clock.advance(TTL);
        assert_eq!(cache.closest("www.example.com").unwrap().zone, "com");
    }

    #[test]
    fn long_ttl_is_capped() {
        let (cache, clock) = cache_on_fake_clock();
        cache.store("example.com", vec![addr(1)], vec![], MAX_DELEGATION_TTL * 2);

        clock.advance(MAX_DELEGATION_TTL);
        assert!(cache.closest("www.example.com").is_none());
    }

    #[test]
    fn root_and_empty_delegations_are_not_stored() {
        let (cache, _) = cache_on_fake_clock();
        cache.store(".", vec![addr(1)], vec![], TTL);
        cache.store("example.com", vec![], vec![], TTL);

        assert!(cache.closest("www.example.com").is_none());
    }

    #[test]
    fn evict_forgets_the_zone() {
        let (cache, _) = cache_on_fake_clock();
        cache.store(
            "example.com",
            vec![addr(1)],
            vec!["ns2.example.net".into()],
            TTL,
        );
        cache.evict("EXAMPLE.com.");

        assert!(cache.closest("www.example.com").is_none());
    }
}
