//! RFC 9520: Negative Caching of DNS Resolution Failures.
//! https://datatracker.ietf.org/doc/html/rfc9520
//!
//! ## RFC Coverage
//!
//! RFC 9520 §3.2 requires a resolver to cache resolution failures, for at
//! least 1 second and at most 5 minutes, and to send no query for a cached
//! failure until the entry expires. Persistent failures should be cached for
//! longer each time, up to the maximum. §2 counts timeouts and unreachable
//! servers among resolution failures.
//!
//! ## What is tested here
//!
//! `ForwardingResolver` keys failures by `(qname, qtype)`. These tests drive it
//! against an upstream that never answers:
//!
//! - After the first query times out, the same query fails at once and sends
//!   nothing upstream while the failure is cached.
//! - Once the failure expires, the query goes upstream again.
//! - A second consecutive failure is cached for twice as long as the first.
//!
//! ## Known limitations
//!
//! - Only transport-level failures (timeouts, unusable replies) are cached. A
//!   SERVFAIL or REFUSED reply from every upstream is passed to the client and
//!   not cached.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ixtr::dns::dns_message::{DnsMessage, RecordType};
use ixtr::dns::resolver::{ForwardingResolver, Resolve};
use ixtr::utils::backoff::ExponentialBackoff;
use tokio::net::UdpSocket;

const UPSTREAM_TIMEOUT: Duration = Duration::from_millis(100);
const FIRST_FAILURE_TTL: Duration = Duration::from_millis(300);
const FAILURE_BACKOFF: ExponentialBackoff =
    ExponentialBackoff::new(FIRST_FAILURE_TTL, Duration::from_secs(5));

/// Spawns a UDP upstream that counts the queries it receives and answers none.
async fn spawn_silent_upstream() -> (SocketAddr, Arc<AtomicUsize>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let received = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&received);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 512];
        while sock.recv_from(&mut buf).await.is_ok() {
            counter.fetch_add(1, Ordering::SeqCst);
        }
    });
    (addr, received)
}

fn resolver_for(upstream: SocketAddr) -> ForwardingResolver {
    ForwardingResolver::new(vec![upstream], 1, usize::MAX, 1)
        .with_upstream_timeout(UPSTREAM_TIMEOUT)
        .with_failure_backoff(FAILURE_BACKOFF)
}

/// Spec: RFC 9520 §3.2: no outgoing query for a cached failure.
/// Verifies:
/// - The first query fails after the upstream timeout.
/// - A repeat of the same query fails without reaching the upstream.
#[tokio::test]
async fn rfc9520_cached_failure_sends_no_query() {
    let (upstream, received) = spawn_silent_upstream().await;
    let resolver = resolver_for(upstream);
    let query = DnsMessage::query(1, "down.test", RecordType::A).to_bytes();

    assert!(resolver.forward(&query).await.is_err());
    assert_eq!(received.load(Ordering::SeqCst), 1);

    let started = tokio::time::Instant::now();
    assert!(resolver.forward(&query).await.is_err());
    assert!(
        started.elapsed() < UPSTREAM_TIMEOUT,
        "a cached failure must not wait for the upstream"
    );
    assert_eq!(
        received.load(Ordering::SeqCst),
        1,
        "a cached failure must not be sent upstream (RFC 9520 §3.2)"
    );
}

/// Spec: RFC 9520 §3.2: the failure is cached for a bounded time.
/// Verifies:
/// - After the failure TTL, the same query is sent upstream again.
#[tokio::test]
async fn rfc9520_failure_expires_and_query_is_retried() {
    let (upstream, received) = spawn_silent_upstream().await;
    let resolver = resolver_for(upstream);
    let query = DnsMessage::query(1, "retry.test", RecordType::A).to_bytes();

    assert!(resolver.forward(&query).await.is_err());
    tokio::time::sleep(FIRST_FAILURE_TTL).await;
    assert!(resolver.forward(&query).await.is_err());

    assert_eq!(received.load(Ordering::SeqCst), 2);
}

/// Spec: RFC 9520 §3.2: backoff for persistent failures.
/// Verifies:
/// - After a second consecutive failure, the query is still held back once
///   the first failure's duration has passed.
/// - It goes upstream again once the doubled duration has passed.
#[tokio::test]
async fn rfc9520_persistent_failure_backs_off() {
    let (upstream, received) = spawn_silent_upstream().await;
    let resolver = resolver_for(upstream);
    let query = DnsMessage::query(1, "persistent.test", RecordType::A).to_bytes();

    assert!(resolver.forward(&query).await.is_err());
    tokio::time::sleep(FIRST_FAILURE_TTL).await;
    assert!(resolver.forward(&query).await.is_err());
    assert_eq!(received.load(Ordering::SeqCst), 2);

    tokio::time::sleep(FIRST_FAILURE_TTL).await;
    assert!(resolver.forward(&query).await.is_err());
    assert_eq!(
        received.load(Ordering::SeqCst),
        2,
        "the second failure must be cached for longer than the first"
    );

    tokio::time::sleep(FIRST_FAILURE_TTL).await;
    assert!(resolver.forward(&query).await.is_err());
    assert_eq!(received.load(Ordering::SeqCst), 3);
}
