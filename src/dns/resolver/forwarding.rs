use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use futures::stream::FuturesUnordered;
use thiserror::Error;

use super::Resolve;
use super::inflight::{CoalesceKey, CoalesceRole, InflightTracker};
use super::transport::DnsTransport;
use crate::dns::dns_message::ResponseCode;
use crate::dns::dns_message::wire::RawDnsWire;
use crate::utils::backoff::ExponentialBackoff;
use crate::utils::time::{Clock, RealClock};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// RCODEs that report a problem at the upstream itself (policy refusal,
/// internal failure, unsupported or unparseable query) rather than an answer
/// about the queried name. Another upstream may still answer the same query.
const UPSTREAM_FAILURE_RCODES: [ResponseCode; 4] = [
    ResponseCode::FormatError,
    ResponseCode::ServerFailure,
    ResponseCode::NotImplemented,
    ResponseCode::Refused,
];

/// Errors returned by ForwardingResolver operations.
#[derive(Debug, Error)]
pub enum ForwardingResolverError {
    #[error("all upstreams failed: {source}")]
    AllUpstreamsFailed {
        #[source]
        source: BoxError,
    },
    #[error("coalesced upstream failed")]
    Coalesced,
    #[error("upstream query failed recently and is not retried yet")]
    RecentlyFailed,
}

/// Forwards DNS queries to a prioritized list of upstream resolvers.
///
/// All configured upstreams are raced concurrently so the fastest usable
/// answer wins; an upstream that refuses or fails the query does not end the race.
/// Identical in-flight queries are coalesced: when multiple clients simultaneously
/// request the same uncached domain, only one upstream query is sent and all
/// callers receive the same result (thundering-herd protection).
///
/// Remembered failures expire on the timeline of clock `C`, while the
/// upstream timeout always runs on tokio's timer.
pub struct ForwardingResolver<C: Clock = RealClock> {
    upstreams: Vec<SocketAddr>,
    transport: DnsTransport,
    /// Shared across all threads; deduplicates concurrent identical queries.
    inflight: Arc<InflightTracker<C>>,
}

impl ForwardingResolver<RealClock> {
    /// Creates a resolver that will race all `upstreams` simultaneously.
    ///
    /// `pool_size_per_thread` is capped so that `per_thread × total_threads`
    /// never exceeds `pool_size_max`.
    pub fn new(
        upstreams: Vec<SocketAddr>,
        pool_size_per_thread: usize,
        pool_size_max: usize,
        total_threads: usize,
    ) -> Self {
        // Cap per-thread size to respect the hard limit.
        let effective = if pool_size_max < usize::MAX {
            pool_size_per_thread
                .min(pool_size_max / total_threads.max(1))
                .max(1)
        } else {
            pool_size_per_thread
        };
        Self {
            upstreams,
            transport: DnsTransport::new(effective),
            inflight: Arc::new(InflightTracker::default()),
        }
    }
}

impl<C: Clock> ForwardingResolver<C> {
    /// Sets how long each upstream exchange waits for a reply.
    pub fn with_upstream_timeout(mut self, timeout: Duration) -> Self {
        self.transport.timeout = timeout;
        self
    }

    /// Sets the schedule for how long a query that failed at every upstream is answered with
    /// SERVFAIL without being sent upstream again (RFC 9520 §3.2). The delay
    /// grows with each consecutive failure of the same query.
    pub fn with_failure_backoff(self, failure_backoff: ExponentialBackoff) -> Self {
        let clock = self.inflight.clock();
        Self {
            inflight: Arc::new(InflightTracker::with_clock(failure_backoff, clock)),
            ..self
        }
    }

    /// Replaces the clock that times remembered failures. The upstream
    /// timeout keeps running on tokio's timer.
    pub fn with_clock<D: Clock>(self, clock: Arc<D>) -> ForwardingResolver<D> {
        let failure_backoff = self.inflight.failure_backoff();
        ForwardingResolver {
            upstreams: self.upstreams,
            transport: self.transport,
            inflight: Arc::new(InflightTracker::with_clock(failure_backoff, clock)),
        }
    }

    /// Races all upstreams concurrently and returns the first usable answer.
    ///
    /// See [`first_usable_reply`] for how replies are ranked.
    async fn do_upstream(&self, request: &[u8]) -> Result<Vec<u8>, ForwardingResolverError> {
        let req: Arc<[u8]> = Arc::from(request);
        let transport = self.transport;
        first_usable_reply(self.upstreams.iter().map(|&addr| {
            let r = Arc::clone(&req);
            async move { transport.exchange(&r, addr).await }
        }))
        .await
    }

    /// Forwards `request` with query coalescing.
    ///
    /// The first caller for a given `(name, qtype)` key is the leader and
    /// performs the upstream query.  Concurrent callers for the same key
    /// subscribe as followers and receive the result without issuing their own
    /// upstream round-trip.  When the key cannot be parsed (malformed wire),
    /// the request is forwarded directly without coalescing.
    async fn forward_inner(&self, request: &[u8]) -> Result<Vec<u8>, ForwardingResolverError> {
        let Some(key) = CoalesceKey::from_wire(request) else {
            return self.do_upstream(request).await;
        };

        match self.inflight.register(key.clone()) {
            CoalesceRole::Leader => {
                let result = self.do_upstream(request).await;
                let shared = result.as_ref().ok().map(|v| Arc::new(v.clone()));
                self.inflight.complete(&key, shared);
                result
            }
            CoalesceRole::Follower(mut rx) => match rx.recv().await {
                Ok(Some(resp)) => Ok((*resp).clone()),
                _ => Err(ForwardingResolverError::Coalesced),
            },
            CoalesceRole::RecentlyFailed => Err(ForwardingResolverError::RecentlyFailed),
        }
    }
}

impl<C: Clock> Resolve for ForwardingResolver<C> {
    async fn forward(&self, request: &[u8]) -> super::ResolveResult {
        self.forward_inner(request)
            .await
            .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)
    }
}

/// Awaits the upstream replies concurrently and returns the first usable answer.
///
/// A reply whose RCODE is in [`UPSTREAM_FAILURE_RCODES`] does not win: the
/// remaining replies are still awaited, so one upstream refusing or failing a
/// query cannot mask an answer from another. If no reply is usable, the first
/// such failure reply is returned as-is so the client still sees the
/// upstream's RCODE. Fails only if every upstream fails at the transport level.
///
/// Replies still pending when a usable answer arrives are dropped.
async fn first_usable_reply<F>(
    replies: impl IntoIterator<Item = F>,
) -> Result<Vec<u8>, ForwardingResolverError>
where
    F: Future<Output = io::Result<Vec<u8>>>,
{
    let mut pending: FuturesUnordered<F> = replies.into_iter().collect();

    let mut failure_reply = None;
    let mut last_err = None;
    while let Some(result) = pending.next().await {
        match result {
            Ok(resp) => {
                let rcode = RawDnsWire::response_code(&resp);
                if rcode.is_some_and(|c| UPSTREAM_FAILURE_RCODES.contains(&c)) {
                    failure_reply.get_or_insert(resp);
                } else {
                    return Ok(resp);
                }
            }
            Err(e) => last_err = Some(e),
        }
    }

    if let Some(resp) = failure_reply {
        return Ok(resp);
    }
    let source = last_err.unwrap_or_else(|| io::Error::other("no upstreams configured"));
    Err(ForwardingResolverError::AllUpstreamsFailed {
        source: Box::new(source),
    })
}

/// Parses an upstream address string, defaulting to port 53 when no port is specified.
///
/// Accepts both `"8.8.8.8"` (bare IP) and `"8.8.8.8:53"` (with port).
/// IPv6 addresses must follow the bracketed form: `"[::1]"` or `"[::1]:53"`.
pub(crate) fn parse_upstream_addr(s: &str) -> Option<SocketAddr> {
    if let Ok(addr) = s.parse() {
        return Some(addr);
    }
    format!("{s}:53").parse().ok()
}

#[cfg(test)]
mod tests {
    use tokio::sync::oneshot;
    use tokio_test::task::spawn;
    use tokio_test::{assert_pending, assert_ready};

    use super::*;

    type Reply = io::Result<Vec<u8>>;

    /// Creates `n` stand-in upstream replies, each completed only when the
    /// test sends a result through the matching sender. This lets a test fix
    /// the exact order in which replies arrive without any real I/O or timers.
    fn controlled_replies(
        n: usize,
    ) -> (
        Vec<oneshot::Sender<Reply>>,
        Vec<impl Future<Output = Reply>>,
    ) {
        (0..n)
            .map(|_| {
                let (tx, rx) = oneshot::channel();
                (
                    tx,
                    async move { rx.await.expect("reply sender kept alive") },
                )
            })
            .unzip()
    }

    /// Builds a reply header carrying `rcode`.
    fn reply(rcode: ResponseCode) -> Reply {
        let mut header = [0u8; 12];
        // QR=1 with RD set, as an upstream echoes it.
        header[2] = 0x81;
        header[3] = u8::from(rcode);
        Ok(header.to_vec())
    }

    fn rcode_of(result: Result<Vec<u8>, ForwardingResolverError>) -> ResponseCode {
        RawDnsWire::response_code(&result.unwrap()).unwrap()
    }

    #[test]
    fn refused_reply_does_not_end_race() {
        let (txs, replies) = controlled_replies(2);
        let [first, second] = <[_; 2]>::try_from(txs).unwrap();
        let mut race = spawn(first_usable_reply(replies));
        assert_pending!(race.poll());

        first.send(reply(ResponseCode::Refused)).unwrap();
        assert_pending!(race.poll(), "REFUSED must not win");

        second.send(reply(ResponseCode::NoError)).unwrap();
        assert_eq!(rcode_of(assert_ready!(race.poll())), ResponseCode::NoError);
    }

    #[test]
    fn servfail_reply_does_not_end_race() {
        let (txs, replies) = controlled_replies(2);
        let [first, second] = <[_; 2]>::try_from(txs).unwrap();
        let mut race = spawn(first_usable_reply(replies));

        first.send(reply(ResponseCode::ServerFailure)).unwrap();
        assert_pending!(race.poll(), "SERVFAIL must not win");

        second.send(reply(ResponseCode::NameError)).unwrap();
        assert_eq!(
            rcode_of(assert_ready!(race.poll())),
            ResponseCode::NameError
        );
    }

    #[test]
    fn first_failure_reply_is_returned_when_no_upstream_answers() {
        let (txs, replies) = controlled_replies(2);
        let [first, second] = <[_; 2]>::try_from(txs).unwrap();
        let mut race = spawn(first_usable_reply(replies));

        first.send(reply(ResponseCode::Refused)).unwrap();
        assert_pending!(race.poll());

        second.send(reply(ResponseCode::ServerFailure)).unwrap();
        assert_eq!(rcode_of(assert_ready!(race.poll())), ResponseCode::Refused);
    }

    // The silent upstream's sender stays alive and unused, so its reply never
    // completes. The race must finish on the other upstream's answer and drop
    // the silent one, which cancels that upstream's exchange.
    #[test]
    fn usable_answer_ends_race_without_waiting_for_others() {
        let (txs, replies) = controlled_replies(2);
        let [silent, answering] = <[_; 2]>::try_from(txs).unwrap();
        let mut race = spawn(first_usable_reply(replies));

        answering.send(reply(ResponseCode::NameError)).unwrap();
        assert_eq!(
            rcode_of(assert_ready!(race.poll())),
            ResponseCode::NameError
        );
        assert!(
            silent.is_closed(),
            "pending reply is dropped once the race ends"
        );
    }

    #[test]
    fn race_fails_only_when_every_upstream_fails() {
        let (txs, replies) = controlled_replies(2);
        let [first, second] = <[_; 2]>::try_from(txs).unwrap();
        let mut race = spawn(first_usable_reply(replies));

        first.send(Err(io::Error::other("timeout"))).unwrap();
        assert_pending!(race.poll());

        second.send(Err(io::Error::other("timeout"))).unwrap();
        let err = assert_ready!(race.poll()).unwrap_err();
        assert!(matches!(
            err,
            ForwardingResolverError::AllUpstreamsFailed { .. }
        ));
    }

    #[test]
    fn new_stores_upstreams_in_order() {
        let a: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let b: SocketAddr = "1.1.1.1:53".parse().unwrap();
        let r = ForwardingResolver::new(vec![a, b], 8, usize::MAX, 4);
        assert_eq!(r.upstreams, vec![a, b]);
    }

    #[test]
    fn new_caps_pool_size_to_hard_limit() {
        let r = ForwardingResolver::new(vec!["8.8.8.8:53".parse().unwrap()], 8, 16, 4);
        assert_eq!(r.transport.pool_size_per_thread, 4);
    }

    #[test]
    fn new_pool_size_not_capped_when_within_limit() {
        let r = ForwardingResolver::new(vec!["8.8.8.8:53".parse().unwrap()], 8, usize::MAX, 4);
        assert_eq!(r.transport.pool_size_per_thread, 8);
    }

    #[test]
    fn new_pool_size_minimum_one() {
        let r = ForwardingResolver::new(vec!["8.8.8.8:53".parse().unwrap()], 8, 1, 100);
        assert_eq!(r.transport.pool_size_per_thread, 1);
    }

    #[test]
    fn parse_upstream_addr_with_explicit_port() {
        let addr = parse_upstream_addr("8.8.8.8:53").unwrap();
        assert_eq!(addr, "8.8.8.8:53".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn parse_upstream_addr_defaults_to_port_53() {
        let addr = parse_upstream_addr("8.8.8.8").unwrap();
        assert_eq!(addr, "8.8.8.8:53".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn parse_upstream_addr_ipv6_with_port() {
        let addr = parse_upstream_addr("[::1]:53").unwrap();
        assert_eq!(addr, "[::1]:53".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn parse_upstream_addr_ipv6_defaults_to_port_53() {
        let addr = parse_upstream_addr("[::1]").unwrap();
        assert_eq!(addr, "[::1]:53".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn parse_upstream_addr_invalid_returns_none() {
        assert!(parse_upstream_addr("not-an-address").is_none());
    }
}
