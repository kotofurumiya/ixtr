use std::future::Future;

pub(crate) mod delegation_cache;
pub mod fake;
pub mod forwarding;
pub mod inflight;
pub mod iterative;
pub(crate) mod ns_addr_cache;
pub mod root_hints;
pub(crate) mod server_rtt;
pub(crate) mod transport;

pub use fake::FakeResolver;
pub(crate) use forwarding::parse_upstream_addr;
pub use forwarding::{ForwardingResolver, ForwardingResolverError};
pub use iterative::IterativeResolver;
pub use root_hints::{RootHintError, RootHintStore, store_with_addrs};
pub use transport::{
    DnsTransport, FreshSockets, RetiringPool, RetiringPoolConfig, SocketPool, UpstreamSocket,
};

/// Owned result type returned by resolver implementations.
pub type ResolveResult = Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>>;

/// Abstraction over upstream DNS resolution, enabling test doubles and alternate backends.
///
/// Implementations must be `Send + Sync` so they can be shared across async tasks.
/// The return type uses return-position `impl Future` so each implementation can
/// use its own concrete future type without heap allocation.
pub trait Resolve: Send + Sync + 'static {
    fn forward<'a>(&'a self, request: &'a [u8]) -> impl Future<Output = ResolveResult> + Send + 'a;
}

/// A resolver that always returns an error immediately.
///
/// Used as the default type parameter when no upstream resolver is configured,
/// so that `QueryHandler` and `IxtrServer` can be monomorphized at compile time.
pub struct NoopResolver;

impl Resolve for NoopResolver {
    fn forward<'a>(
        &'a self,
        _request: &'a [u8],
    ) -> impl Future<Output = ResolveResult> + Send + 'a {
        std::future::ready(Err("NoopResolver: no upstream configured".into()))
    }
}

/// Config-driven resolver that dispatches to either `ForwardingResolver` or `IterativeResolver`.
///
/// This enum lets `IxtrServerOpts::new` return a single concrete resolver type without
/// requiring the caller to know which variant is active at compile time.
pub enum Resolver {
    Forwarding(ForwardingResolver),
    Iterative(Box<IterativeResolver>),
}

impl Resolve for Resolver {
    async fn forward(&self, request: &[u8]) -> ResolveResult {
        match self {
            Resolver::Forwarding(r) => r.forward(request).await,
            Resolver::Iterative(r) => r.forward(request).await,
        }
    }
}
