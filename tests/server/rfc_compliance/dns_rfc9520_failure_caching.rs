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
//! against a real UDP upstream whose every reply is unusable (QR clear), so
//! each exchange fails as soon as the reply arrives. The failure cache runs on
//! an injected fake clock that moves only when a test advances it, so no test
//! waits for a failure to expire. The upstream exchange keeps its real
//! timeout, which the immediate reply never reaches:
//!
//! - After the first query fails, the same query fails without being sent
//!   upstream while the failure is cached.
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
use ixtr::utils::time::FakeClock;
use tokio::net::UdpSocket;

const FIRST_FAILURE_TTL: Duration = Duration::from_secs(5);
const FAILURE_BACKOFF: ExponentialBackoff =
    ExponentialBackoff::new(FIRST_FAILURE_TTL, Duration::from_secs(300));
const JUST_UNDER: Duration = Duration::from_millis(1);

/// Spawns a UDP upstream that counts the queries it receives and answers each
/// with an echo that has QR clear, which the resolver rejects at once.
async fn spawn_unusable_upstream() -> (SocketAddr, Arc<AtomicUsize>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let received = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&received);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 512];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            counter.fetch_add(1, Ordering::SeqCst);
            buf[2] &= 0x7F;
            let _ = sock.send_to(&buf[..n], peer).await;
        }
    });
    (addr, received)
}

/// Returns a resolver for `upstream` whose failure cache runs on the returned
/// clock.
fn resolver_for(upstream: SocketAddr) -> (ForwardingResolver<FakeClock>, FakeClock) {
    let clock = FakeClock::new(0);
    let resolver = ForwardingResolver::new(vec![upstream], 1, usize::MAX, 1)
        .with_failure_backoff(FAILURE_BACKOFF)
        .with_clock(Arc::new(clock.clone()));
    (resolver, clock)
}

/// Sends `query` through `resolver`, which must fail, and returns how many
/// queries the upstream has received so far.
async fn fail_and_count(
    resolver: &ForwardingResolver<FakeClock>,
    query: &[u8],
    received: &AtomicUsize,
) -> usize {
    assert!(resolver.forward(query).await.is_err());
    received.load(Ordering::SeqCst)
}

/// Spec: RFC 9520 §3.2: no outgoing query for a cached failure.
/// Verifies:
/// - The first query reaches the upstream and fails.
/// - Repeats of the same query within the failure TTL fail without reaching
///   the upstream.
#[tokio::test]
async fn rfc9520_cached_failure_sends_no_query() {
    let (upstream, received) = spawn_unusable_upstream().await;
    let (resolver, clock) = resolver_for(upstream);
    let query = DnsMessage::query(1, "down.test", RecordType::A).to_bytes();

    assert_eq!(fail_and_count(&resolver, &query, &received).await, 1);
    assert_eq!(
        fail_and_count(&resolver, &query, &received).await,
        1,
        "a cached failure must not be sent upstream (RFC 9520 §3.2)"
    );
    clock.advance(FIRST_FAILURE_TTL - JUST_UNDER);
    assert_eq!(fail_and_count(&resolver, &query, &received).await, 1);
}

/// Spec: RFC 9520 §3.2: the failure is cached for a bounded time.
/// Verifies:
/// - Once the failure TTL has passed, the same query is sent upstream again.
#[tokio::test]
async fn rfc9520_failure_expires_and_query_is_retried() {
    let (upstream, received) = spawn_unusable_upstream().await;
    let (resolver, clock) = resolver_for(upstream);
    let query = DnsMessage::query(1, "retry.test", RecordType::A).to_bytes();

    assert_eq!(fail_and_count(&resolver, &query, &received).await, 1);
    clock.advance(FIRST_FAILURE_TTL);
    assert_eq!(fail_and_count(&resolver, &query, &received).await, 2);
}

/// Spec: RFC 9520 §3.2: backoff for persistent failures.
/// Verifies:
/// - A second consecutive failure is cached for twice the first duration:
///   held back just before it ends, sent upstream once it has passed.
#[tokio::test]
async fn rfc9520_persistent_failure_backs_off() {
    let (upstream, received) = spawn_unusable_upstream().await;
    let (resolver, clock) = resolver_for(upstream);
    let query = DnsMessage::query(1, "persistent.test", RecordType::A).to_bytes();

    assert_eq!(fail_and_count(&resolver, &query, &received).await, 1);
    clock.advance(FIRST_FAILURE_TTL);
    assert_eq!(fail_and_count(&resolver, &query, &received).await, 2);

    let second = FAILURE_BACKOFF.delay(2);
    clock.advance(second - JUST_UNDER);
    assert_eq!(
        fail_and_count(&resolver, &query, &received).await,
        2,
        "the second failure must be cached for longer than the first"
    );
    clock.advance(JUST_UNDER);
    assert_eq!(fail_and_count(&resolver, &query, &received).await, 3);
}
