//! Sources of the UDP sockets that upstream queries are sent from.
//!
//! How sockets are opened, reused and closed decides both the cost of a cache
//! miss and how hard the source port is to predict (RFC 5452 §9.2). The
//! [`SocketPool`] trait keeps that policy apart from the transport, so the
//! policy can change without touching the exchange logic.

mod fresh;
mod retiring;

use std::io;
use std::mem::MaybeUninit;
use std::net::SocketAddr;

use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::net::UdpSocket;
use tokio::time::Instant;

pub use fresh::FreshSockets;
pub use retiring::{RetiringPool, RetiringPoolConfig};

/// Lends UDP sockets to upstream queries.
///
/// A query takes one socket, uses it alone, and hands it back once it got a
/// reply. A socket that is not handed back, such as after a timeout, is
/// dropped and closed instead.
pub trait SocketPool: Send + Sync {
    /// Lends a socket for one query to `target`, connected to it and with no
    /// datagram queued.
    fn take(&self, target: SocketAddr) -> io::Result<UpstreamSocket>;

    /// Takes back a socket whose query completed, either keeping it for a
    /// later query or closing it.
    fn give_back(&self, socket: UpstreamSocket, target: SocketAddr);
}

/// A UDP socket bound to its own ephemeral port, for upstream queries.
pub struct UpstreamSocket {
    pub(crate) sock: UdpSocket,
    opened: Instant,
}

impl UpstreamSocket {
    /// Opens a socket on a new ephemeral port, connected to `target`.
    ///
    /// Must be called within a tokio runtime.
    pub fn open(target: SocketAddr) -> io::Result<Self> {
        let socket = Self {
            sock: UdpSocket::from_std(bind_socket(target)?)?,
            opened: Instant::now(),
        };
        socket.connect(target)?;
        Ok(socket)
    }

    /// Prepares a socket that served an earlier query for a query to
    /// `target`: drops anything queued for the earlier query, such as a late
    /// reply, and connects to `target`.
    pub fn reconnect(&self, target: SocketAddr) -> io::Result<()> {
        self.discard_pending()?;
        self.connect(target)
    }

    /// When the socket was opened.
    pub fn opened(&self) -> Instant {
        self.opened
    }

    // connect() makes the kernel drop datagrams from any other address. A
    // UDP connect only sets the peer, so it completes at once.
    fn connect(&self, target: SocketAddr) -> io::Result<()> {
        SockRef::from(&self.sock).connect(&target.into())
    }

    // Reads the socket directly: tokio only learns of queued datagrams when
    // its reactor next polls, which may not have happened yet.
    fn discard_pending(&self) -> io::Result<()> {
        let sock = SockRef::from(&self.sock);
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
    use std::time::Duration;

    use super::*;

    // A reply that arrives after its query gave up must not be read by the
    // next query on the same socket.
    #[tokio::test]
    async fn reconnect_discards_late_datagram() {
        let up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = up.local_addr().unwrap();
        let socket = UpstreamSocket::open(addr).unwrap();
        up.send_to(b"late", socket.sock.local_addr().unwrap())
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        socket.reconnect(addr).unwrap();
        // Read the socket directly: tokio's readiness flag may not report
        // a datagram that is queued.
        let mut buf = [MaybeUninit::<u8>::uninit(); 16];
        let err = SockRef::from(&socket.sock).recv(&mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    }
}
