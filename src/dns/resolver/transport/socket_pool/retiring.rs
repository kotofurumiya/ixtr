//! A pool that keeps sockets open between queries and closes them at random.
//!
//! Opening, registering and closing a socket for every upstream query costs a
//! noticeable share of a cache miss. This pool keeps sockets open between
//! queries instead, while keeping the source port hard to predict:
//!
//! - Each query draws its socket at random from at least `min_idle` idle
//!   ones. An attacker that learns the ports in use still has to guess among
//!   that many.
//! - A returned socket is closed with probability `retire_probability`, and
//!   always once it is older than `max_age`, so a port an attacker learned
//!   does not stay usable for long.

use std::io;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Duration;

use rand::RngExt;

use super::{SocketPool, UpstreamSocket};

/// Tuning for [`RetiringPool`].
#[derive(Debug, Clone, Copy)]
pub struct RetiringPoolConfig {
    /// Fewest idle sockets a query draws from; below this a query opens a
    /// new socket instead.
    pub min_idle: usize,
    /// Chance that a socket is closed rather than kept when a query returns it.
    pub retire_probability: f64,
    /// Age after which a returned socket is always closed.
    pub max_age: Duration,
}

impl Default for RetiringPoolConfig {
    fn default() -> Self {
        Self {
            min_idle: 1024,
            retire_probability: 0.1,
            max_age: Duration::from_secs(10),
        }
    }
}

impl RetiringPoolConfig {
    /// Most idle sockets the pool keeps open. Queries in flight return their
    /// sockets on top of the `min_idle` kept idle, so the pool holds up to
    /// twice that.
    pub fn max_idle(&self) -> usize {
        self.min_idle * 2
    }
}

/// Keeps sockets open between queries and closes each at random, separately
/// for IPv4 and IPv6 targets.
pub struct RetiringPool {
    config: RetiringPoolConfig,
    v4: Mutex<Vec<UpstreamSocket>>,
    v6: Mutex<Vec<UpstreamSocket>>,
}

impl RetiringPool {
    pub fn new(config: RetiringPoolConfig) -> Self {
        Self {
            config,
            v4: Mutex::new(Vec::new()),
            v6: Mutex::new(Vec::new()),
        }
    }

    fn idle(&self, target: SocketAddr) -> &Mutex<Vec<UpstreamSocket>> {
        if target.is_ipv4() { &self.v4 } else { &self.v6 }
    }
}

impl SocketPool for RetiringPool {
    fn take(&self, target: SocketAddr) -> io::Result<UpstreamSocket> {
        let reused = {
            let mut idle = self.idle(target).lock().unwrap();
            let count = idle.len();
            if count > 0 && count >= self.config.min_idle {
                Some(idle.swap_remove(rand::rng().random_range(0..count)))
            } else {
                None
            }
        };
        match reused {
            Some(socket) => {
                socket.reconnect(target)?;
                Ok(socket)
            }
            None => UpstreamSocket::open(target),
        }
    }

    fn give_back(&self, socket: UpstreamSocket, target: SocketAddr) {
        let config = &self.config;
        if socket.opened().elapsed() >= config.max_age
            || rand::rng().random_bool(config.retire_probability.clamp(0.0, 1.0))
        {
            return;
        }
        let mut idle = self.idle(target).lock().unwrap();
        if idle.len() < config.max_idle() {
            idle.push(socket);
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::UdpSocket;

    use super::*;

    fn pool(min_idle: usize, retire_probability: f64) -> RetiringPool {
        RetiringPool::new(RetiringPoolConfig {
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

    fn port(socket: &UpstreamSocket) -> u16 {
        socket.sock.local_addr().unwrap().port()
    }

    fn idle_count(pool: &RetiringPool) -> usize {
        pool.v4.lock().unwrap().len()
    }

    #[tokio::test]
    async fn returned_socket_is_reused_once_enough_are_idle() {
        let (_up, addr) = upstream().await;
        let pool = pool(1, 0.0);
        let first = pool.take(addr).unwrap();
        let first_port = port(&first);
        pool.give_back(first, addr);
        let second = pool.take(addr).unwrap();
        assert_eq!(port(&second), first_port);
    }

    #[tokio::test]
    async fn queries_open_new_sockets_while_too_few_are_idle() {
        let (_up, addr) = upstream().await;
        let pool = pool(2, 0.0);
        let first = pool.take(addr).unwrap();
        pool.give_back(first, addr);
        // One idle socket is fewer than two, so this one is new.
        let second = pool.take(addr).unwrap();
        assert_eq!(idle_count(&pool), 1);
        pool.give_back(second, addr);
        assert_eq!(idle_count(&pool), 2);
    }

    #[tokio::test]
    async fn certain_retirement_closes_every_returned_socket() {
        let (_up, addr) = upstream().await;
        let pool = pool(1, 1.0);
        let socket = pool.take(addr).unwrap();
        pool.give_back(socket, addr);
        assert_eq!(idle_count(&pool), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn socket_past_max_age_is_closed_on_return() {
        let (_up, addr) = upstream().await;
        let pool = pool(1, 0.0);
        let socket = pool.take(addr).unwrap();
        tokio::time::advance(Duration::from_secs(11)).await;
        pool.give_back(socket, addr);
        assert_eq!(idle_count(&pool), 0);
    }
}
