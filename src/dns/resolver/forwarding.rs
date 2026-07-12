use std::net::SocketAddr;
use std::sync::Arc;

use futures::future::select_ok;
use thiserror::Error;

use super::Resolve;
use super::inflight::{CoalesceKey, CoalesceRole, InflightTracker};
use super::transport::DnsTransport;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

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
/// All configured upstreams are raced concurrently so the fastest response wins.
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

    /// Races all upstreams concurrently; returns the first successful response.
    ///
    /// Remaining in-flight upstream futures are dropped as soon as the first
    /// success arrives.  Returns an error only if every upstream fails or times out.
    async fn do_upstream(&self, request: &[u8]) -> Result<Vec<u8>, ForwardingResolverError> {
        let req: Arc<[u8]> = Arc::from(request);
        let transport = self.transport;

        let futs: Vec<_> = self
            .upstreams
            .iter()
            .map(|&addr| {
                let r = Arc::clone(&req);
                Box::pin(async move { transport.exchange(&r, addr).await })
            })
            .collect();

        select_ok(futs)
            .await
            .map(|(resp, _rest)| resp)
            .map_err(|e| ForwardingResolverError::AllUpstreamsFailed {
                source: Box::new(e),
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
    use super::*;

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
