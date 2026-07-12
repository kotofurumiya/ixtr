use std::cell::RefCell;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

use crate::dns::dns_message::wire::RawDnsWire;
use crate::utils::container::Pool;

const FORWARD_TIMEOUT: Duration = Duration::from_secs(5);
/// Initial receive buffer covering the vast majority of DNS responses.
const INITIAL_BUF_SIZE: usize = 4096;
/// Maximum DNS message size per RFC 1035 §2.3.4; used as fallback buffer.
const MAX_BUF_SIZE: usize = 65535;

thread_local! {
    // One Pool<UdpSocket> per upstream address, per OS thread.
    // Pools are created lazily on first use and never shared across threads,
    // eliminating cross-thread lock contention on socket acquire/release.
    static UPSTREAM_POOLS: RefCell<HashMap<SocketAddr, Pool<UdpSocket>>>
        = RefCell::new(HashMap::new());
}

/// Low-level DNS wire transport: UDP with TCP fallback.
///
/// Manages a thread-local pool of UDP sockets, one pool per upstream address
/// per OS thread, so that socket acquisition never contends across threads.
/// TCP connections are short-lived (one per query) and bypass the pool.
#[derive(Clone, Copy)]
pub(crate) struct DnsTransport {
    pub(crate) pool_size_per_thread: usize,
}

impl DnsTransport {
    pub fn new(pool_size_per_thread: usize) -> Self {
        Self {
            pool_size_per_thread,
        }
    }

    /// Sends `request` to `target` and returns the DNS response wire bytes.
    ///
    /// Uses UDP first with a two-stage receive strategy:
    /// - Initial 4096-byte buffer covers most responses.
    /// - If the buffer fills, resends and receives into a 65535-byte buffer.
    /// - If the upstream sets TC=1, retries the full query over TCP (RFC 1035 §4.2.1).
    ///
    /// A random TXID is used for the upstream query; the caller's original TXID
    /// is restored in the returned response.
    pub async fn exchange(&self, request: &[u8], target: SocketAddr) -> io::Result<Vec<u8>> {
        if request.len() < 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "request too short",
            ));
        }

        let orig_txid = [request[0], request[1]];
        // Use a random TXID upstream to prevent TXID prediction attacks.
        // Kept constant across any retries for this exchange.
        let fwd_txid: [u8; 2] = rand::random();
        let mut fwd_req = request.to_vec();
        fwd_req[0..2].copy_from_slice(&fwd_txid);

        let pool = self.pool_for(target);
        let mut guard = pool.acquire().await;

        // Lazily bind and connect on first use; connect() restricts packets to `target`.
        if guard.get().is_none() {
            let std_sock = Self::bind_socket(target)?;
            let s = UdpSocket::from_std(std_sock)?;
            s.connect(target).await?;
            guard.put(s);
        }
        let sock = guard.get_mut().unwrap();

        if let Err(e) = sock.send(&fwd_req).await {
            guard.invalidate();
            return Err(e);
        }

        let mut buf = vec![0u8; INITIAL_BUF_SIZE];
        let n = match timeout(FORWARD_TIMEOUT, sock.recv(&mut buf)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => {
                guard.invalidate();
                return Err(e);
            }
            Err(_) => {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "upstream timeout"));
            }
        };

        // Buffer completely filled: possible OS truncation; resend for full response.
        if n == INITIAL_BUF_SIZE {
            if let Err(e) = sock.send(&fwd_req).await {
                guard.invalidate();
                return Err(e);
            }
            let mut large_buf = vec![0u8; MAX_BUF_SIZE];
            let n2 = match timeout(FORWARD_TIMEOUT, sock.recv(&mut large_buf)).await {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => {
                    guard.invalidate();
                    return Err(e);
                }
                Err(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "upstream timeout on retry",
                    ));
                }
            };
            large_buf.truncate(n2);
            let mut wire = RawDnsWire::from(large_buf);
            wire.verify_and_restore_transaction_id(&fwd_txid, &orig_txid)?;
            return Ok(wire.into_bytes());
        }

        buf.truncate(n);

        // TC=1: upstream UDP response is truncated; retry over TCP to get full response.
        if n >= 3 && buf[2] & 0b0000_0010 != 0 {
            return Self::exchange_tcp(request, target, &orig_txid).await;
        }

        let mut wire = RawDnsWire::from(buf);
        wire.verify_and_restore_transaction_id(&fwd_txid, &orig_txid)?;
        Ok(wire.into_bytes())
    }

    /// Sends `request` to `target` over TCP and returns the response.
    ///
    /// DNS over TCP prefixes each message with a 2-byte big-endian length (RFC 1035 §4.2.2).
    /// Generates a fresh TXID independent of any prior UDP attempt.
    async fn exchange_tcp(
        request: &[u8],
        target: SocketAddr,
        orig_txid: &[u8; 2],
    ) -> io::Result<Vec<u8>> {
        // Fresh TXID for TCP to avoid collision with the earlier UDP exchange.
        let fwd_txid: [u8; 2] = rand::random();
        let mut fwd_req = request.to_vec();
        fwd_req[0..2].copy_from_slice(&fwd_txid);

        let mut stream = match timeout(FORWARD_TIMEOUT, TcpStream::connect(target)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "upstream TCP connect timeout",
                ));
            }
        };

        let len_prefix = (fwd_req.len() as u16).to_be_bytes();
        stream.write_all(&len_prefix).await?;
        stream.write_all(&fwd_req).await?;

        let mut len_buf = [0u8; 2];
        match timeout(FORWARD_TIMEOUT, stream.read_exact(&mut len_buf)).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "upstream TCP read timeout",
                ));
            }
        }
        let resp_len = u16::from_be_bytes(len_buf) as usize;
        if resp_len < 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "upstream TCP response length too small",
            ));
        }

        let mut buf = vec![0u8; resp_len];
        match timeout(FORWARD_TIMEOUT, stream.read_exact(&mut buf)).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "upstream TCP read timeout",
                ));
            }
        }

        let mut wire = RawDnsWire::from(buf);
        wire.verify_and_restore_transaction_id(&fwd_txid, orig_txid)?;
        Ok(wire.into_bytes())
    }

    /// Returns the thread-local pool for `target`, creating it lazily on first access.
    fn pool_for(&self, target: SocketAddr) -> Pool<UdpSocket> {
        let size = self.pool_size_per_thread;
        UPSTREAM_POOLS.with(|pools| {
            pools
                .borrow_mut()
                .entry(target)
                .or_insert_with(|| Pool::new(size))
                .clone()
        })
    }

    /// Binds a non-blocking UDP socket to an ephemeral port.
    ///
    /// On Unix, `SO_REUSEPORT` allows multiple per-thread sockets to share the
    /// same local port for kernel-level receive distribution.
    fn bind_socket(target: SocketAddr) -> io::Result<std::net::UdpSocket> {
        let domain = if target.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;

        #[cfg(unix)]
        sock.set_reuse_port(true)?;

        sock.set_nonblocking(true)?;
        let bind_addr: SocketAddr = if target.is_ipv4() {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        };
        sock.bind(&bind_addr.into())?;
        Ok(sock.into())
    }
}
