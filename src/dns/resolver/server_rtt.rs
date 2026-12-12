//! Remembers how quickly each name server address answers, so the resolver
//! asks the fastest server of a zone first and stops waiting for a silent one
//! after a time sized to that server rather than a fixed timeout.
//!
//! Each address keeps a smoothed round trip time and a retransmission timeout
//! computed as in RFC 6298 §2. A timeout doubles the address's retransmission
//! timeout (RFC 6298 §5.5), which also moves it behind the zone's other
//! servers. Timeouts follow Unbound's infrastructure cache.
//!
//! Addresses never measured rank ahead of measured ones, as in BIND, so each
//! server of a zone is tried once before the resolver settles on the fastest.
//! Ranking unknown servers last would keep the resolver on whichever server
//! answered first, even one on another continent.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::utils::container::{ClockCache, Weighted};
use crate::utils::time::{Clock, RealClock};

/// Retransmission timeout of an address with no sample yet. Matches Unbound's
/// `UNKNOWN_SERVER_NICENESS`, which reaches servers on most continents.
const INITIAL_RTO: Duration = Duration::from_millis(376);

/// Shortest wait for any server, so a burst of fast samples does not make the
/// resolver give up on a reply that is merely a little late.
const MIN_RTO: Duration = Duration::from_millis(50);

/// Clock granularity term of RFC 6298 §2.3, the least margin above the
/// smoothed round trip time.
const GRANULARITY: Duration = Duration::from_millis(10);

/// How long what is known about an address stays usable after it was last
/// updated. Matches the default of Unbound's `infra-host-ttl`; a server that
/// recovers from an outage is tried normally again after this.
const ENTRY_TTL: Duration = Duration::from_secs(900);

/// Approximate bytes of entries held at once; the addresses read least
/// recently are evicted beyond it.
const MAX_BYTES: usize = 4 * 1024 * 1024;

/// Bytes charged per entry: the map slot, the key and the entry itself.
const ENTRY_BYTES: usize = 96;

struct Entry {
    /// Smoothed round trip time; `None` until the first reply.
    srtt: Option<Duration>,
    rttvar: Duration,
    rto: Duration,
    until: Instant,
}

impl Weighted for Entry {
    fn weight(&self) -> usize {
        ENTRY_BYTES
    }
}

/// Round trip times and retransmission timeouts of name server addresses.
pub(crate) struct ServerRtt<C: Clock = RealClock> {
    entries: ClockCache<SocketAddr, Entry>,
    clock: Arc<C>,
}

impl Default for ServerRtt<RealClock> {
    fn default() -> Self {
        Self::with_clock(Arc::new(RealClock))
    }
}

impl<C: Clock> ServerRtt<C> {
    /// Creates an empty table that reads the time from `clock`.
    pub(crate) fn with_clock(clock: Arc<C>) -> Self {
        Self {
            entries: ClockCache::new(MAX_BYTES),
            clock,
        }
    }

    /// Returns where `addr` stands among the servers of a zone: the lower the
    /// value, the sooner it should be asked. Unmeasured addresses rank first.
    pub(crate) fn rank(&self, addr: SocketAddr) -> Duration {
        let now = self.clock.now_monotonic();
        self.entries
            .get(&addr, |e| (now < e.until).then_some(e.rto))
            .unwrap_or(Duration::ZERO)
    }

    /// Returns how long to wait for a reply from `addr`, at most `cap`.
    pub(crate) fn timeout(&self, addr: SocketAddr, cap: Duration) -> Duration {
        let now = self.clock.now_monotonic();
        self.entries
            .get(&addr, |e| (now < e.until).then_some(e.rto))
            .unwrap_or(INITIAL_RTO)
            .clamp(MIN_RTO.min(cap), cap)
    }

    /// Records that `addr` answered after `rtt`.
    pub(crate) fn record_reply(&self, addr: SocketAddr, rtt: Duration) {
        let now = self.clock.now_monotonic();
        let until = now + ENTRY_TTL;
        self.entries.update(addr, |slot| {
            let previous = slot
                .as_ref()
                .filter(|e| now < e.until)
                .and_then(|e| Some((e.srtt?, e.rttvar)));
            let (srtt, rttvar) = match previous {
                Some((srtt, rttvar)) => (
                    srtt * 7 / 8 + rtt / 8,
                    rttvar * 3 / 4 + srtt.abs_diff(rtt) / 4,
                ),
                None => (rtt, rtt / 2),
            };
            // Stored without the `MIN_RTO` floor, which `timeout` applies, so
            // servers faster than the floor still rank by their round trips.
            let rto = srtt + (rttvar * 4).max(GRANULARITY);
            *slot = Some(Entry {
                srtt: Some(srtt),
                rttvar,
                rto,
                until,
            });
        });
    }

    /// Records that `addr` did not answer within the timeout it was given, or
    /// could not be reached at all. Doubles its timeout, up to `cap`.
    pub(crate) fn record_failure(&self, addr: SocketAddr, cap: Duration) {
        let now = self.clock.now_monotonic();
        let until = now + ENTRY_TTL;
        self.entries.update(addr, |slot| match slot {
            Some(e) if now < e.until => {
                e.rto = (e.rto * 2).min(cap);
                e.until = until;
            }
            _ => {
                *slot = Some(Entry {
                    srtt: None,
                    rttvar: Duration::ZERO,
                    rto: (INITIAL_RTO * 2).min(cap),
                    until,
                });
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;
    use crate::utils::time::FakeClock;

    const CAP: Duration = Duration::from_secs(5);

    fn ip(last: u8) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, last)), 53)
    }

    fn table() -> (ServerRtt<FakeClock>, Arc<FakeClock>) {
        let clock = Arc::new(FakeClock::new(0));
        (ServerRtt::with_clock(Arc::clone(&clock)), clock)
    }

    #[test]
    fn unknown_server_gets_the_initial_timeout() {
        let (rtt, _) = table();
        assert_eq!(rtt.timeout(ip(1), CAP), INITIAL_RTO);
    }

    #[test]
    fn timeout_follows_the_measured_round_trip() {
        let (rtt, _) = table();
        rtt.record_reply(ip(1), Duration::from_millis(20));
        // First sample: srtt 20 ms, rttvar 10 ms, so 20 + 4 * 10.
        assert_eq!(rtt.timeout(ip(1), CAP), Duration::from_millis(60));

        for _ in 0..50 {
            rtt.record_reply(ip(1), Duration::from_millis(20));
        }
        // A steady server converges to the floor.
        assert_eq!(rtt.timeout(ip(1), CAP), MIN_RTO);
    }

    #[test]
    fn failures_double_the_timeout_up_to_the_cap() {
        let (rtt, _) = table();
        rtt.record_failure(ip(1), CAP);
        assert_eq!(rtt.timeout(ip(1), CAP), INITIAL_RTO * 2);
        rtt.record_failure(ip(1), CAP);
        assert_eq!(rtt.timeout(ip(1), CAP), INITIAL_RTO * 4);
        for _ in 0..10 {
            rtt.record_failure(ip(1), CAP);
        }
        assert_eq!(rtt.timeout(ip(1), CAP), CAP);
    }

    #[test]
    fn a_reply_after_failures_restores_a_short_timeout() {
        let (rtt, _) = table();
        rtt.record_reply(ip(1), Duration::from_millis(30));
        for _ in 0..5 {
            rtt.record_failure(ip(1), CAP);
        }
        rtt.record_reply(ip(1), Duration::from_millis(30));
        assert!(rtt.timeout(ip(1), CAP) < INITIAL_RTO);
    }

    #[test]
    fn timeout_never_exceeds_the_cap() {
        let (rtt, _) = table();
        let cap = Duration::from_millis(200);
        assert_eq!(rtt.timeout(ip(1), cap), cap);
        rtt.record_reply(ip(1), Duration::from_secs(1));
        assert_eq!(rtt.timeout(ip(1), cap), cap);
    }

    #[test]
    fn unmeasured_servers_rank_before_measured_ones() {
        let (rtt, _) = table();
        rtt.record_reply(ip(1), Duration::from_millis(120));
        assert!(rtt.rank(ip(2)) < rtt.rank(ip(1)));
    }

    #[test]
    fn servers_faster_than_the_timeout_floor_rank_by_round_trip() {
        let (rtt, _) = table();
        rtt.record_reply(ip(1), Duration::from_millis(4));
        rtt.record_reply(ip(2), Duration::from_millis(8));
        assert_eq!(rtt.timeout(ip(1), CAP), rtt.timeout(ip(2), CAP));
        assert!(rtt.rank(ip(1)) < rtt.rank(ip(2)));
    }

    #[test]
    fn a_failed_server_ranks_after_unmeasured_and_answering_ones() {
        let (rtt, _) = table();
        rtt.record_reply(ip(1), Duration::from_millis(120));
        rtt.record_failure(ip(2), CAP);
        assert!(rtt.rank(ip(3)) < rtt.rank(ip(1)));
        assert!(rtt.rank(ip(1)) < rtt.rank(ip(2)));
    }

    #[test]
    fn entries_expire() {
        let (rtt, clock) = table();
        rtt.record_failure(ip(1), CAP);
        clock.advance(ENTRY_TTL);
        assert_eq!(rtt.timeout(ip(1), CAP), INITIAL_RTO);
    }
}
