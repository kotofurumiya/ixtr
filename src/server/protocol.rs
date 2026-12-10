pub mod handler;
pub mod rate_limiter;

/// Transport protocol for a DNS query.
///
/// Determines whether TCP Keepalive and UDP truncation apply.
/// Adding `Quic` here ensures that every exhaustive match on `Transport`, in particular
/// [`crate::server::response::ResponseContext::tcp_keepalive`], must explicitly handle
/// QUIC, making it impossible to silently send TCP-only options over a QUIC connection.
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
    /// DNS over QUIC (RFC 9250).
    ///
    /// QUIC carries DNS over independent streams; TCP Keepalive (RFC 7828) is a
    /// TCP-specific option and MUST NOT appear in QUIC responses.
    Quic,
}

impl Transport {
    pub fn as_str(self) -> &'static str {
        match self {
            Transport::Udp => "udp",
            Transport::Tcp => "tcp",
            Transport::Quic => "quic",
        }
    }
}

/// Opaque QUIC connection identifier (e.g. the 64-bit connection ID from the QUIC header).
///
/// UDP and TCP set this to `None` in [`RequestContext`]; QUIC listeners fill it in so that
/// log records and traces can be correlated across multiple streams on the same connection.
pub type ConnectionId = u64;

/// Per-query request context: identifies the origin and, for QUIC, the logical stream.
///
/// UDP and TCP construct a context with only `peer` set; QUIC listeners additionally supply
/// `connection_id` and `stream_id` so that concurrent streams on the same connection can be
/// traced independently.
///
/// All fields are cheap to clone (String + two Option<u64>).
#[derive(Clone)]
pub struct RequestContext {
    /// Textual representation of the client address (e.g. `"192.0.2.1:5353"`).
    pub peer: String,
    /// QUIC connection identifier; `None` for UDP and TCP.
    pub connection_id: Option<ConnectionId>,
    /// QUIC stream identifier; `None` for UDP and TCP.
    pub stream_id: Option<u64>,
}

impl RequestContext {
    /// Creates a context for a UDP or TCP query where only the peer address is known.
    pub fn from_peer(peer: impl Into<String>) -> Self {
        Self {
            peer: peer.into(),
            connection_id: None,
            stream_id: None,
        }
    }
}

pub use handler::{HandleOutcome, QueryHandler};
pub use rate_limiter::{RateLimiter, RateVerdict};
