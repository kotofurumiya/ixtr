use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use futures::StreamExt;
use futures::stream::FuturesUnordered;
use thiserror::Error;

use super::Resolve;
use super::inflight::{CoalesceKey, CoalesceRole, InflightTracker};
use super::transport::DnsTransport;
use crate::dns::dns_message::ResponseCode;
use crate::dns::dns_message::wire::RawDnsWire;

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
}

/// Forwards DNS queries to a prioritized list of upstream resolvers.
///
/// All configured upstreams are raced concurrently so the fastest usable
/// answer wins; an upstream that refuses or fails the query does not end the race.
/// Identical in-flight queries are coalesced: when multiple clients simultaneously
/// request the same uncached domain, only one upstream query is sent and all
/// callers receive the same result (thundering-herd protection).
pub struct ForwardingResolver {
    upstreams: Vec<SocketAddr>,
    transport: DnsTransport,
    /// Shared across all threads; deduplicates concurrent identical queries.
    inflight: Arc<InflightTracker>,
}

impl ForwardingResolver {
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
            inflight: Arc::new(InflightTracker::new()),
        }
    }

    /// Races all upstreams concurrently and returns the first usable answer.
    ///
    /// A reply whose RCODE is in [`UPSTREAM_FAILURE_RCODES`] does not win the
    /// race: the remaining upstreams keep running so that one upstream refusing
    /// or failing a query cannot mask an answer from another. If no upstream
    /// gives a usable answer, the first such reply is returned as-is so the
    /// client still sees the upstream's RCODE. Returns an error only if every
    /// upstream fails at the transport level or times out.
    ///
    /// Remaining in-flight upstream futures are dropped as soon as a usable
    /// answer arrives.
    async fn do_upstream(&self, request: &[u8]) -> Result<Vec<u8>, ForwardingResolverError> {
        let req: Arc<[u8]> = Arc::from(request);
        let transport = self.transport;

        let mut pending: FuturesUnordered<_> = self
            .upstreams
            .iter()
            .map(|&addr| {
                let r = Arc::clone(&req);
                async move { transport.exchange(&r, addr).await }
            })
            .collect();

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
        }
    }
}

impl Resolve for ForwardingResolver {
    async fn forward(&self, request: &[u8]) -> super::ResolveResult {
        self.forward_inner(request)
            .await
            .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)
    }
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
    use std::time::Duration;

    use tokio::net::UdpSocket;

    use super::*;

    /// Minimal query header: TXID 0xABCD, RD=1, one question counted. The
    /// body is irrelevant to the race.
    const QUERY: [u8; 12] = [0xAB, 0xCD, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];

    /// Starts a fake upstream on loopback that answers one query with `rcode`
    /// after `delay`, or never answers when `rcode` is `None`.
    async fn fake_upstream(rcode: Option<ResponseCode>, delay: Duration) -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, peer) = sock.recv_from(&mut buf).await.unwrap();
            let Some(rcode) = rcode else {
                // Hold the socket open so the query neither errors nor gets a reply.
                std::future::pending::<()>().await;
                return;
            };
            tokio::time::sleep(delay).await;
            let mut reply = buf[..n].to_vec();
            // QR=1 with RD echoed; TC stays clear so the transport stays on UDP.
            reply[2] = 0x81;
            reply[3] = u8::from(rcode);
            sock.send_to(&reply, peer).await.unwrap();
        });
        addr
    }

    fn rcode_of(resp: &[u8]) -> ResponseCode {
        RawDnsWire::response_code(resp).unwrap()
    }

    #[tokio::test]
    async fn refused_reply_does_not_beat_slower_answer() {
        let refusing = fake_upstream(Some(ResponseCode::Refused), Duration::ZERO).await;
        let answering = fake_upstream(Some(ResponseCode::NoError), Duration::from_millis(50)).await;
        let r = ForwardingResolver::new(vec![refusing, answering], 1, usize::MAX, 1);

        let resp = r.do_upstream(&QUERY).await.unwrap();

        assert_eq!(rcode_of(&resp), ResponseCode::NoError);
    }

    #[tokio::test]
    async fn servfail_reply_does_not_beat_slower_nxdomain() {
        let failing = fake_upstream(Some(ResponseCode::ServerFailure), Duration::ZERO).await;
        let answering =
            fake_upstream(Some(ResponseCode::NameError), Duration::from_millis(50)).await;
        let r = ForwardingResolver::new(vec![failing, answering], 1, usize::MAX, 1);

        let resp = r.do_upstream(&QUERY).await.unwrap();

        assert_eq!(rcode_of(&resp), ResponseCode::NameError);
    }

    #[tokio::test]
    async fn failure_reply_is_returned_when_no_upstream_answers() {
        let first = fake_upstream(Some(ResponseCode::Refused), Duration::ZERO).await;
        let second =
            fake_upstream(Some(ResponseCode::ServerFailure), Duration::from_millis(50)).await;
        let r = ForwardingResolver::new(vec![first, second], 1, usize::MAX, 1);

        let resp = r.do_upstream(&QUERY).await.unwrap();

        assert_eq!(
            rcode_of(&resp),
            ResponseCode::Refused,
            "first failure reply wins"
        );
        assert_eq!(&resp[0..2], &QUERY[0..2], "caller TXID is restored");
    }

    // A usable answer must end the race at once instead of waiting for a
    // silent upstream to time out.
    #[tokio::test]
    async fn usable_answer_ends_race_without_waiting_for_silent_upstream() {
        let answering = fake_upstream(Some(ResponseCode::NameError), Duration::ZERO).await;
        let silent = fake_upstream(None, Duration::ZERO).await;
        let r = ForwardingResolver::new(vec![silent, answering], 1, usize::MAX, 1);

        let resp = tokio::time::timeout(Duration::from_secs(1), r.do_upstream(&QUERY))
            .await
            .expect("race ends before the upstream timeout")
            .unwrap();

        assert_eq!(rcode_of(&resp), ResponseCode::NameError);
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
