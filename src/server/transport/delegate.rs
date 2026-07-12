//! Transport interface traits for UDP and TCP.
//!
//! Concrete implementations live in [`super::udp`] and [`super::tcp`].
//! Defining the interfaces here keeps the trait boundary visible without
//! coupling callers to any particular OS socket type.
//!
//! The transport layer has no logging dependency.  Return types carry enough
//! information for callers to produce their own log records.

use std::future::Future;
use std::io;
use std::net::SocketAddr;

/// A received UDP datagram.
pub struct UdpDatagram {
    /// Raw DNS payload bytes.
    pub data: Vec<u8>,
    /// Source address of the datagram.
    pub peer: SocketAddr,
    /// True when the read buffer was filled to capacity, indicating possible OS truncation.
    pub truncated: bool,
}

/// Receives a single UDP datagram.
pub trait UdpReceiver: Send {
    fn recv(&mut self) -> impl Future<Output = Result<UdpDatagram, io::Error>> + Send;
}

/// Sends a UDP datagram to an explicit destination address.
///
/// `Clone + Sync` so a single sender can be shared across worker tasks via `Arc`
/// or cloned cheaply into each spawned task.
pub trait UdpSender: Send + Sync + Clone {
    fn send_to(
        &self,
        data: &[u8],
        addr: SocketAddr,
    ) -> impl Future<Output = Result<(), io::Error>> + Send;
}

/// Error returned by [`TcpReader::read_message`].
#[derive(Debug)]
pub enum TcpReadError {
    /// The two-byte length prefix declared a payload larger than the configured limit.
    /// Carries the declared size so the caller can include it in a log record.
    MessageTooLarge { declared: usize, limit: usize },
    /// An underlying I/O error (includes normal connection-close as `UnexpectedEof`).
    Io(io::Error),
}

impl From<io::Error> for TcpReadError {
    fn from(e: io::Error) -> Self {
        TcpReadError::Io(e)
    }
}

impl std::fmt::Display for TcpReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TcpReadError::MessageTooLarge { declared, limit } => {
                write!(f, "TCP message too large: {declared} > {limit}")
            }
            TcpReadError::Io(e) => write!(f, "{e}"),
        }
    }
}

/// Reads one DNS-over-TCP message from a stream.
///
/// Reads the RFC 1035 §4.2.2 two-byte big-endian length prefix, verifies it
/// does not exceed `max_bytes`, then reads that many bytes and returns the
/// payload.  Passing `usize::MAX` disables the size check.
pub trait TcpReader: Send {
    fn read_message(
        &mut self,
        max_bytes: usize,
    ) -> impl Future<Output = Result<Vec<u8>, TcpReadError>> + Send;
}

/// Writes one DNS-over-TCP message to a stream.
///
/// Prepends the RFC 1035 §4.2.2 two-byte big-endian length prefix before the
/// payload and writes both in a single call, so callers pass raw DNS bytes only.
pub trait TcpWriter: Send {
    fn write_message(&mut self, data: &[u8]) -> impl Future<Output = Result<(), io::Error>> + Send;
}
