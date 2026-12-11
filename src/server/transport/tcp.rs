//! TCP transport: listener binding and per-connection framed I/O.
//!
//! [`bind_tcp`] hides the `#[cfg(unix)]` SO_REUSEPORT / plain-bind split.
//! [`TcpConnection`] holds both halves and can be consumed by [`TcpConnection::into_split`]
//! to give each task its own independently owned half.

use std::io;
use std::net::SocketAddr;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};

use crate::server::errors::IxtrError;
use crate::server::transport::delegate::{TcpReadError, TcpReader, TcpWriter};

/// Owned read half of a TCP connection with framed DNS message reading.
pub struct TcpConnReader {
    inner: OwnedReadHalf,
    peer: Option<SocketAddr>,
}

impl TcpConnReader {
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer
    }
}

impl TcpReader for TcpConnReader {
    async fn read_message(&mut self, max_bytes: usize) -> Result<Vec<u8>, TcpReadError> {
        let mut len_buf = [0u8; 2];
        self.inner.read_exact(&mut len_buf).await?;
        let msg_len = u16::from_be_bytes(len_buf) as usize;

        // Reject oversized messages before allocating, to prevent memory exhaustion.
        if msg_len > max_bytes {
            return Err(TcpReadError::MessageTooLarge {
                declared: msg_len,
                limit: max_bytes,
            });
        }

        let mut buf = vec![0u8; msg_len];
        self.inner.read_exact(&mut buf).await?;
        Ok(buf)
    }
}

/// Owned write half of a TCP connection with framed DNS message writing.
pub struct TcpConnWriter {
    inner: OwnedWriteHalf,
}

impl TcpWriter for TcpConnWriter {
    async fn write_message(&mut self, data: &[u8]) -> Result<(), io::Error> {
        let len_prefix = (data.len() as u16).to_be_bytes();
        self.inner.write_all(&len_prefix).await?;
        self.inner.write_all(data).await
    }
}

/// Unsplit per-connection handle.
///
/// Call [`into_split`] to consume this and obtain independently owned halves
/// that can be moved into separate tasks.
///
/// [`into_split`]: TcpConnection::into_split
pub struct TcpConnection {
    reader: TcpConnReader,
    writer: TcpConnWriter,
}

impl TcpConnection {
    pub fn from_stream(stream: TcpStream) -> Self {
        let peer = stream.peer_addr().ok();
        let (read_half, write_half) = stream.into_split();
        TcpConnection {
            reader: TcpConnReader {
                inner: read_half,
                peer,
            },
            writer: TcpConnWriter { inner: write_half },
        }
    }

    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.reader.peer_addr()
    }

    /// Splits into independently owned halves.
    ///
    /// Useful when the write half must be moved into a dedicated write task
    /// while the read half stays in the processing loop.
    pub fn into_split(self) -> (TcpConnReader, TcpConnWriter) {
        (self.reader, self.writer)
    }
}

/// TCP listener handle.
pub struct TcpAcceptor {
    listener: TcpListener,
}

impl TcpAcceptor {
    /// Returns the local address the listener is bound to.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Accepts the next incoming connection.
    pub async fn accept(&mut self) -> Result<TcpConnection, io::Error> {
        let (stream, _) = self.listener.accept().await?;
        Ok(TcpConnection::from_stream(stream))
    }
}

/// Binds `n` TCP listeners to `addr` and returns listener handles.
///
/// On Unix, when `n` is above 1, all listeners share the same port via
/// `SO_REUSEPORT`; the OS distributes incoming connections across them without a
/// shared accept lock. A single listener is bound without it, so binding port 0
/// always yields a port no other listener holds. On other platforms, `n` is
/// ignored and a single listener is returned.
pub async fn bind_tcp(addr: &str, n: usize) -> Result<Vec<TcpAcceptor>, IxtrError> {
    #[cfg(unix)]
    {
        bind_tcp_reuseport(addr, n)
    }
    #[cfg(not(unix))]
    {
        bind_tcp_single(addr).await
    }
}

#[cfg(unix)]
fn bind_tcp_reuseport(addr: &str, n: usize) -> Result<Vec<TcpAcceptor>, IxtrError> {
    use socket2::{Domain, Protocol, Socket, Type};

    let bind_err = |e: Box<dyn std::error::Error + Send + Sync>| IxtrError::BindFailed {
        address: addr.to_string(),
        source: e,
    };

    let make_listener = |bind_addr: &str| -> Result<TcpListener, IxtrError> {
        let s = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))
            .map_err(|e| bind_err(Box::new(e)))?;
        // Linux may hand an ephemeral port already held by another
        // SO_REUSEPORT listener of the same user, and then splits that port's
        // connections between the two. Opt in only when the port is meant to
        // be shared.
        if n > 1 {
            s.set_reuse_port(true).map_err(|e| bind_err(Box::new(e)))?;
        }
        s.set_nonblocking(true).map_err(|e| bind_err(Box::new(e)))?;
        let sa: SocketAddr = bind_addr.parse().map_err(|e| bind_err(Box::new(e)))?;
        s.bind(&sa.into()).map_err(|e| bind_err(Box::new(e)))?;
        s.listen(128).map_err(|e| bind_err(Box::new(e)))?;
        TcpListener::from_std(s.into()).map_err(|e| bind_err(Box::new(e)))
    };

    // Bind the first listener to get the OS-assigned port, then reuse it for the rest.
    let first = make_listener(addr)?;
    let resolved = first.local_addr().map_err(|e| IxtrError::BindFailed {
        address: addr.to_string(),
        source: Box::new(e),
    })?;
    let resolved_str = resolved.to_string();

    let mut acceptors = Vec::with_capacity(n.max(1));
    acceptors.push(TcpAcceptor { listener: first });
    for _ in 1..n {
        acceptors.push(TcpAcceptor {
            listener: make_listener(&resolved_str)?,
        });
    }

    Ok(acceptors)
}

#[cfg(not(unix))]
async fn bind_tcp_single(addr: &str) -> Result<Vec<TcpAcceptor>, IxtrError> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| IxtrError::BindFailed {
            address: addr.to_string(),
            source: Box::new(e),
        })?;
    Ok(vec![TcpAcceptor { listener }])
}
