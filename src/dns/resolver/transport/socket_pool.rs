//! Pool of bound UDP sockets for upstream queries.
//!
//! Opening, registering and closing a socket for every upstream query costs a
//! noticeable share of a cache miss. The pool keeps sockets open between
//! queries instead, while keeping the source port hard to predict
//! (RFC 5452 §9.2):
//!
//! - A query borrows one socket for itself and returns it when done, so a
//!   socket never carries two queries at once and can stay connected to the
//!   one server it is talking to.
//! - Each query draws its socket at random from at least `min_idle` idle
//!   ones. An attacker that learns the ports in use still has to guess among
//!   that many.
//! - A returned socket is closed with probability `retire_probability`, and
//!   always once it is older than `max_age`, so a port an attacker learned
//!   does not stay usable for long.

use std::io;
use std::mem::MaybeUninit;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Duration;

use rand::RngExt;
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::net::UdpSocket;
use tokio::time::Instant;

/// Tuning for [`SocketPool`].
#[derive(Debug, Clone, Copy)]
pub struct SocketPoolConfig {
    /// Fewest idle sockets a query draws from; below this a query opens a
    /// new socket instead. Zero opens a fresh socket for every query.
    pub min_idle: usize,
    /// Chance that a socket is closed rather than kept when a query returns it.
    pub retire_probability: f64,
    /// Age after which a returned socket is always closed.
    pub max_age: Duration,
}

impl Default for SocketPoolConfig {
    fn default() -> Self {
        Self {
            min_idle: 1024,
            retire_probability: 0.1,
            max_age: Duration::from_secs(10),
        }
    }
}

impl SocketPoolConfig {
    /// Most idle sockets the pool keeps open. Queries in flight return their
    /// sockets on top of the `min_idle` kept idle, so the pool holds up to
    /// twice that.
    pub fn max_idle(&self) -> usize {
        self.min_idle * 2
    }
}

struct IdleSocket {
    sock: UdpSocket,
    opened: Instant,
}

/// Open UDP sockets shared by the upstream queries of one transport.
pub(crate) struct SocketPool {
    config: SocketPoolConfig,
    v4: Mutex<Vec<IdleSocket>>,
    v6: Mutex<Vec<IdleSocket>>,
}

/// A socket borrowed from a [`SocketPool`] for one query.
///
/// Dropping it closes the socket. Hand it back with [`SocketPool::give_back`]
/// once the query completed normally.
pub(crate) struct PooledSocket {
    pub(crate) sock: UdpSocket,
    opened: Instant,
}

impl SocketPool {
    pub(crate) fn new(config: SocketPoolConfig) -> Self {
        Self {
            config,
            v4: Mutex::new(Vec::new()),
            v6: Mutex::new(Vec::new()),
        }
    }

    fn idle(&self, target: SocketAddr) -> &Mutex<Vec<IdleSocket>> {
        if target.is_ipv4() { &self.v4 } else { &self.v6 }
    }

    /// Borrows a socket for a query to `target`, connected to it.
    ///
    /// Any datagram left from the socket's previous query is discarded first.
    pub(crate) async fn take(&self, target: SocketAddr) -> io::Result<PooledSocket> {
        let reused = {
            let mut idle = self.idle(target).lock().unwrap();
            let count = idle.len();
            if count > 0 && count >= self.config.min_idle {
                Some(idle.swap_remove(rand::rng().random_range(0..count)))
            } else {
                None
            }
        };
        let pooled = match reused {
            Some(s) => {
                discard_pending(&s.sock)?;
                PooledSocket {
                    sock: s.sock,
                    opened: s.opened,
                }
            }
            None => PooledSocket {
                sock: UdpSocket::from_std(bind_socket(target)?)?,
                opened: Instant::now(),
            },
        };
        // connect() makes the kernel drop datagrams from any other address.
        pooled.sock.connect(target).await?;
        Ok(pooled)
    }

    /// Returns a socket whose query completed, keeping it open for later
    /// queries unless it is due to be closed.
    pub(crate) fn give_back(&self, pooled: PooledSocket, target: SocketAddr) {
        let config = &self.config;
        if pooled.opened.elapsed() >= config.max_age
            || rand::rng().random_bool(config.retire_probability.clamp(0.0, 1.0))
        {
            return;
        }
        let mut idle = self.idle(target).lock().unwrap();
        if idle.len() < config.max_idle() {
            idle.push(IdleSocket {
                sock: pooled.sock,
                opened: pooled.opened,
            });
        }
    }
}

/// Reads and drops every datagram queued on `sock`, such as a late reply to
/// the query that used it before.
///
/// Reads the socket directly: tokio only learns of these datagrams when its
/// reactor next polls, which may not have happened yet.
fn discard_pending(sock: &UdpSocket) -> io::Result<()> {
    let sock = SockRef::from(sock);
    let mut buf = [MaybeUninit::<u8>::uninit(); 1];
    loop {
        match sock.recv(&mut buf) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            // A queued ICMP error from the previous server surfaces here;
            // it does not concern the next query.
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {}
            Err(e) => return Err(e),
        }
    }
}

/// Binds a non-blocking UDP socket to an ephemeral port that no other socket
/// holds.
///
/// The socket deliberately goes without `SO_REUSEPORT`: on Linux an
/// ephemeral bind with it may share a port with another such socket, which
/// splits replies between them and narrows source port randomization
/// (RFC 5452 §9.2).
fn bind_socket(target: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let domain = if target.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    let bind_addr: SocketAddr = if target.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    sock.bind(&bind_addr.into())?;
    Ok(sock.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool(min_idle: usize, retire_probability: f64) -> SocketPool {
        SocketPool::new(SocketPoolConfig {
            min_idle,
            retire_probability,
            max_age: Duration::from_secs(10),
        })
    }

    async fn upstream() -> (UdpSocket, SocketAddr) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        (sock, addr)
    }

    fn port(pooled: &PooledSocket) -> u16 {
        pooled.sock.local_addr().unwrap().port()
    }

    fn idle_count(pool: &SocketPool) -> usize {
        pool.v4.lock().unwrap().len()
    }

    #[tokio::test]
    async fn returned_socket_is_reused_once_enough_are_idle() {
        let (_up, addr) = upstream().await;
        let pool = pool(1, 0.0);
        let first = pool.take(addr).await.unwrap();
        let first_port = port(&first);
        pool.give_back(first, addr);
        let second = pool.take(addr).await.unwrap();
        assert_eq!(port(&second), first_port);
    }

    #[tokio::test]
    async fn queries_open_new_sockets_while_too_few_are_idle() {
        let (_up, addr) = upstream().await;
        let pool = pool(2, 0.0);
        let first = pool.take(addr).await.unwrap();
        pool.give_back(first, addr);
        // One idle socket is fewer than two, so this one is new.
        let second = pool.take(addr).await.unwrap();
        assert_eq!(idle_count(&pool), 1);
        pool.give_back(second, addr);
        assert_eq!(idle_count(&pool), 2);
    }

    #[tokio::test]
    async fn zero_min_idle_keeps_no_socket() {
        let (_up, addr) = upstream().await;
        let pool = pool(0, 0.0);
        let pooled = pool.take(addr).await.unwrap();
        pool.give_back(pooled, addr);
        assert_eq!(idle_count(&pool), 0);
    }

    #[tokio::test]
    async fn certain_retirement_closes_every_returned_socket() {
        let (_up, addr) = upstream().await;
        let pool = pool(1, 1.0);
        let pooled = pool.take(addr).await.unwrap();
        pool.give_back(pooled, addr);
        assert_eq!(idle_count(&pool), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn socket_past_max_age_is_closed_on_return() {
        let (_up, addr) = upstream().await;
        let pool = pool(1, 0.0);
        let pooled = pool.take(addr).await.unwrap();
        tokio::time::advance(Duration::from_secs(11)).await;
        pool.give_back(pooled, addr);
        assert_eq!(idle_count(&pool), 0);
    }

    // A reply that arrives after its query gave up must not be read by the
    // next query that borrows the same socket.
    #[tokio::test]
    async fn late_datagram_is_discarded_before_reuse() {
        let (up, addr) = upstream().await;
        let pool = pool(1, 0.0);
        let first = pool.take(addr).await.unwrap();
        let local = first.sock.local_addr().unwrap();
        pool.give_back(first, addr);
        up.send_to(b"late", local).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        let second = pool.take(addr).await.unwrap();
        assert_eq!(second.sock.local_addr().unwrap(), local);
        // Read the socket directly: tokio's readiness flag may not report
        // a datagram that is queued.
        let mut buf = [MaybeUninit::<u8>::uninit(); 16];
        let err = SockRef::from(&second.sock).recv(&mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    }
}
