//! A pool that keeps sockets open between queries and closes them at random.
//!
//! Opening, registering and closing a socket for every upstream query costs a
//! noticeable share of a cache miss. This pool keeps sockets open between
//! queries instead, while keeping the source port hard to predict:
//!
//! - Each query draws its socket at random from at least
//!   [`RetiringPoolConfig::min_idle_per_thread`] idle ones. An attacker that
//!   learns the ports in use still has to guess among that many.
//! - A returned socket is closed with probability `retire_probability`, and
//!   always once it is older than `max_age`, so a port an attacker learned
//!   does not stay usable for long.
//!
//! Each thread keeps its own idle sockets. A socket stays registered with the
//! runtime of the thread that opened it, so lending it to a query on another
//! runtime would route every reply through that runtime's thread, or through
//! none once that runtime is gone. It also keeps threads from contending on
//! one shared list.

use std::cell::{RefCell, RefMut};
use std::io;
use std::net::SocketAddr;
use std::thread::{self, ThreadId};
use std::time::Duration;

use rand::RngExt;
use thread_local::ThreadLocal;

use super::{SocketPool, UpstreamSocket};

/// Tuning for [`RetiringPool`].
#[derive(Debug, Clone, Copy)]
pub struct RetiringPoolConfig {
    /// Idle sockets kept open across all threads that send queries, for each
    /// address family. Each thread keeps its share of these; see
    /// [`RetiringPoolConfig::min_idle_per_thread`].
    pub min_idle: usize,
    /// Threads expected to send most queries, among which `min_idle` is
    /// shared.
    pub threads: usize,
    /// Chance that a socket is closed rather than kept when a query returns it.
    pub retire_probability: f64,
    /// Age after which a returned socket is always closed.
    pub max_age: Duration,
}

impl Default for RetiringPoolConfig {
    fn default() -> Self {
        Self {
            min_idle: 8192,
            threads: 1,
            retire_probability: 0.1,
            max_age: Duration::from_secs(10),
        }
    }
}

impl RetiringPoolConfig {
    /// Fewest idle sockets a query draws from on its thread, for one address
    /// family; below this a query opens a new socket instead.
    pub fn min_idle_per_thread(&self) -> usize {
        (self.min_idle / self.threads.max(1)).max(1)
    }

    /// Most idle sockets one thread keeps open for one address family.
    /// Queries in flight return their sockets on top of the ones kept idle,
    /// so a thread holds up to twice [`Self::min_idle_per_thread`].
    pub fn max_idle_per_thread(&self) -> usize {
        self.min_idle_per_thread() * 2
    }

    /// Most idle sockets open at once when `threads` threads send queries
    /// through the pool, counting both address families.
    pub fn max_idle_total(&self, threads: usize) -> usize {
        self.max_idle_per_thread() * 2 * threads
    }
}

/// Keeps sockets open between queries and closes each at random, separately
/// for each thread and for IPv4 and IPv6 targets.
pub struct RetiringPool {
    config: RetiringPoolConfig,
    idle: ThreadLocal<RefCell<IdleSockets>>,
}

/// Idle sockets of one thread.
struct IdleSockets {
    owner: ThreadId,
    v4: Vec<UpstreamSocket>,
    v6: Vec<UpstreamSocket>,
}

impl IdleSockets {
    fn new() -> Self {
        Self {
            owner: thread::current().id(),
            v4: Vec::new(),
            v6: Vec::new(),
        }
    }

    fn family(&mut self, target: SocketAddr) -> &mut Vec<UpstreamSocket> {
        if target.is_ipv4() {
            &mut self.v4
        } else {
            &mut self.v6
        }
    }
}

impl RetiringPool {
    pub fn new(config: RetiringPoolConfig) -> Self {
        Self {
            config,
            idle: ThreadLocal::new(),
        }
    }

    /// The calling thread's idle sockets.
    fn idle(&self) -> RefMut<'_, IdleSockets> {
        let mut sockets = self
            .idle
            .get_or(|| RefCell::new(IdleSockets::new()))
            .borrow_mut();
        // `ThreadLocal` hands the slot of a thread that has exited, contents
        // included, to the next new thread. Those sockets belong to the old
        // thread's runtime, so they are closed rather than lent out.
        if sockets.owner != thread::current().id() {
            *sockets = IdleSockets::new();
        }
        sockets
    }
}

impl SocketPool for RetiringPool {
    fn take(&self, target: SocketAddr) -> io::Result<UpstreamSocket> {
        let reused = {
            let mut sockets = self.idle();
            let idle = sockets.family(target);
            let count = idle.len();
            if count > 0 && count >= self.config.min_idle_per_thread() {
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
        let mut sockets = self.idle();
        let idle = sockets.family(target);
        if idle.len() < config.max_idle_per_thread() {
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
            threads: 1,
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
        pool.idle().v4.len()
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

    #[test]
    fn min_idle_is_shared_among_threads() {
        let config = |min_idle, threads| RetiringPoolConfig {
            min_idle,
            threads,
            ..RetiringPoolConfig::default()
        };
        assert_eq!(config(8192, 4).min_idle_per_thread(), 2048);
        assert_eq!(config(8192, 4).max_idle_per_thread(), 4096);
        assert_eq!(config(8192, 4).max_idle_total(8), 65536);
        assert_eq!(config(8192, 0).min_idle_per_thread(), 8192);
        assert_eq!(config(2, 8).min_idle_per_thread(), 1);
    }

    #[test]
    fn min_idle_applies_per_thread() {
        let pool = RetiringPool::new(RetiringPoolConfig {
            min_idle: 2,
            threads: 2,
            retire_probability: 0.0,
            max_age: Duration::from_secs(10),
        });
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (_up, addr) = upstream().await;
            let first = pool.take(addr).unwrap();
            let first_port = port(&first);
            pool.give_back(first, addr);
            // One idle socket meets this thread's share of two.
            let second = pool.take(addr).unwrap();
            assert_eq!(port(&second), first_port);
        });
    }

    #[test]
    fn each_thread_keeps_its_own_idle_sockets() {
        let pool = pool(1, 0.0);
        let on_new_thread = |expected_idle_before: usize| {
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap();
                    rt.block_on(async {
                        assert_eq!(idle_count(&pool), expected_idle_before);
                        let (_up, addr) = upstream().await;
                        let socket = pool.take(addr).unwrap();
                        pool.give_back(socket, addr);
                        assert_eq!(idle_count(&pool), 1);
                    });
                });
            });
        };
        on_new_thread(0);
        // A thread started after the first has exited may be handed its
        // slot, but not the sockets in it.
        on_new_thread(0);
        assert_eq!(idle_count(&pool), 0);
    }
}
