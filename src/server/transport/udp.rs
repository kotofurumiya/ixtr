//! UDP transport: socket binding and datagram I/O.
//!
//! [`bind_udp`] hides the `#[cfg(unix)]` SO_REUSEPORT / plain-bind split.
//! Callers receive a `Vec<UdpTransport>` and treat all entries uniformly.
//!
//! The transport layer performs no logging.  [`UdpDatagram::truncated`] lets
//! callers detect possible OS truncation and produce their own log records.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::UdpSocket;

use crate::server::errors::IxtrError;
use crate::server::transport::delegate::{self, UdpDatagram};

// DNS queries are usually < 512 bytes (RFC 1035). With EDNS(0) (RFC 6891),
// they can reach ~1232 bytes. 2048 bytes safely covers most cases.
pub const UDP_BUF_SIZE: usize = 2048;

/// Receive-side UDP handle.
///
/// Holds the read buffer on the heap to keep async stack frames small.
/// Not `Clone` - each worker owns one `UdpTransport`; use [`UdpSendHandle`]
/// (obtained via [`UdpTransport::sender`]) for the send side.
pub struct UdpTransport {
    sock: Arc<UdpSocket>,
    buf: Box<[u8; UDP_BUF_SIZE]>,
}

impl UdpTransport {
    /// Returns the local address the socket is bound to.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.sock.local_addr()
    }

    /// Moves the socket from the runtime it was bound on to the runtime of the
    /// calling task, so that runtime's thread alone drives its I/O.
    ///
    /// Fails if a [`UdpSendHandle`] for this socket still exists.
    pub fn into_current_runtime(self) -> io::Result<Self> {
        let sock = Arc::try_unwrap(self.sock)
            .map_err(|_| io::Error::other("UDP socket still has send handles"))?;
        Ok(Self {
            sock: Arc::new(UdpSocket::from_std(sock.into_std()?)?),
            buf: self.buf,
        })
    }

    /// Returns a cloneable send handle backed by the same socket.
    pub fn sender(&self) -> UdpSendHandle {
        UdpSendHandle {
            sock: Arc::clone(&self.sock),
        }
    }
}

impl delegate::UdpReceiver for UdpTransport {
    async fn recv(&mut self) -> Result<UdpDatagram, io::Error> {
        let (len, peer) = self.sock.recv_from(self.buf.as_mut()).await?;
        let truncated = len == UDP_BUF_SIZE;
        Ok(UdpDatagram {
            data: self.buf[..len].to_vec(),
            peer,
            truncated,
        })
    }
}

/// Send-side UDP handle.
///
/// `Clone` and `Sync` so it can be cheaply shared across worker tasks.
/// Multiple `UdpSendHandle` instances may share the same underlying socket via `Arc`.
#[derive(Clone)]
pub struct UdpSendHandle {
    pub(crate) sock: Arc<UdpSocket>,
}

impl delegate::UdpSender for UdpSendHandle {
    async fn send_to(&self, data: &[u8], addr: SocketAddr) -> Result<(), io::Error> {
        self.sock.send_to(data, addr).await.map(|_| ())
    }
}

/// Binds `n` UDP sockets to `addr` and returns receive handles with the resolved address.
///
/// On Unix, when `n` is above 1, all sockets share the same port via
/// `SO_REUSEPORT`; the OS distributes datagrams across them by source-address
/// hash. A single socket is bound without it, so binding port 0 always yields a
/// port no other socket holds. On other platforms, `n` is ignored and a single
/// socket is returned.
///
/// The transport layer performs no logging; callers should log after a successful bind.
pub async fn bind_udp(addr: &str, n: usize) -> Result<(Vec<UdpTransport>, SocketAddr), IxtrError> {
    #[cfg(unix)]
    {
        bind_udp_reuseport(addr, n)
    }
    #[cfg(not(unix))]
    {
        bind_udp_single(addr).await
    }
}

#[cfg(unix)]
fn bind_udp_reuseport(addr: &str, n: usize) -> Result<(Vec<UdpTransport>, SocketAddr), IxtrError> {
    use socket2::{Domain, Protocol, Socket, Type};

    let bind_err = |e: Box<dyn std::error::Error + Send + Sync>| IxtrError::BindFailed {
        address: addr.to_string(),
        source: e,
    };

    let make_sock = |bind_addr: &str| -> Result<UdpSocket, IxtrError> {
        let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
            .map_err(|e| bind_err(Box::new(e)))?;
        // Linux may hand an ephemeral port already held by another
        // SO_REUSEPORT socket of the same user, and then splits that port's
        // datagrams between the two. Opt in only when the port is meant to be
        // shared.
        if n > 1 {
            s.set_reuse_port(true).map_err(|e| bind_err(Box::new(e)))?;
        }
        s.set_nonblocking(true).map_err(|e| bind_err(Box::new(e)))?;
        let sa: SocketAddr = bind_addr.parse().map_err(|e| bind_err(Box::new(e)))?;
        s.bind(&sa.into()).map_err(|e| bind_err(Box::new(e)))?;
        UdpSocket::from_std(s.into()).map_err(|e| bind_err(Box::new(e)))
    };

    // Bind the first socket to get the OS-assigned port, then reuse it for the rest.
    let first = make_sock(addr)?;
    let resolved = first.local_addr().map_err(|e| IxtrError::BindFailed {
        address: addr.to_string(),
        source: Box::new(e),
    })?;
    let resolved_str = resolved.to_string();

    let mut transports = Vec::with_capacity(n.max(1));
    transports.push(UdpTransport {
        sock: Arc::new(first),
        buf: Box::new([0u8; UDP_BUF_SIZE]),
    });
    for _ in 1..n {
        let sock = make_sock(&resolved_str)?;
        transports.push(UdpTransport {
            sock: Arc::new(sock),
            buf: Box::new([0u8; UDP_BUF_SIZE]),
        });
    }

    Ok((transports, resolved))
}

#[cfg(not(unix))]
async fn bind_udp_single(addr: &str) -> Result<(Vec<UdpTransport>, SocketAddr), IxtrError> {
    let sock = UdpSocket::bind(addr)
        .await
        .map_err(|e| IxtrError::BindFailed {
            address: addr.to_string(),
            source: Box::new(e),
        })?;
    let resolved = sock.local_addr().map_err(|e| IxtrError::BindFailed {
        address: addr.to_string(),
        source: Box::new(e),
    })?;
    let transport = UdpTransport {
        sock: Arc::new(sock),
        buf: Box::new([0u8; UDP_BUF_SIZE]),
    };
    Ok((vec![transport], resolved))
}
