use std::cell::RefCell;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{Instant, timeout, timeout_at};

use crate::dns::dns_message::wire::{RawDnsWire, ReplyMatch};
use crate::utils::container::Pool;

/// Time to wait for an upstream reply when no other timeout is configured.
pub(crate) const DEFAULT_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(5);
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
pub struct DnsTransport {
    pub(crate) pool_size_per_thread: usize,
    /// How long one exchange waits for each upstream reply, and for each step
    /// of a TCP exchange.
    pub(crate) timeout: Duration,
}

impl DnsTransport {
    pub fn new(pool_size_per_thread: usize) -> Self {
        Self {
            pool_size_per_thread,
            timeout: DEFAULT_UPSTREAM_TIMEOUT,
        }
    }

    /// Sets how long one exchange waits for each upstream reply.
    pub fn with_timeout(self, timeout: Duration) -> Self {
        Self { timeout, ..self }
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

        let buf = match Self::recv_reply(sock, INITIAL_BUF_SIZE, &fwd_req, self.timeout).await {
            Ok(buf) => buf,
            Err(e) => {
                if e.kind() != io::ErrorKind::TimedOut {
                    guard.invalidate();
                }
                return Err(e);
            }
        };

        // Buffer completely filled: possible OS truncation; resend for full response.
        let buf = if buf.len() == INITIAL_BUF_SIZE {
            if let Err(e) = sock.send(&fwd_req).await {
                guard.invalidate();
                return Err(e);
            }
            match Self::recv_reply(sock, MAX_BUF_SIZE, &fwd_req, self.timeout).await {
                Ok(buf) => buf,
                Err(e) => {
                    if e.kind() != io::ErrorKind::TimedOut {
                        guard.invalidate();
                    }
                    return Err(e);
                }
            }
        } else {
            buf
        };

        let mut wire = RawDnsWire::from(buf);
        wire.verify_reply_and_restore_transaction_id(&fwd_req, &orig_txid)?;

        // TC=1: upstream UDP response is truncated; retry over TCP to get full response.
        if wire.as_ref()[2] & 0b0000_0010 != 0 {
            return Self::exchange_tcp(request, target, &orig_txid, self.timeout).await;
        }

        Ok(wire.into_bytes())
    }

    /// Receives the reply to `fwd_req` on `sock`, into a buffer of `buf_size` bytes.
    ///
    /// Datagrams that are not a reply to `fwd_req` are discarded and the wait
    /// continues. A late reply to an earlier query on the same pooled socket
    /// therefore never fails the current query, and neither does a forged one.
    /// A failure reply without a question cannot be tied to the query (RFC 5452
    /// §9.1): it is kept, but only returned if no reply echoing the question
    /// arrives before `wait` elapses. A datagram that fills the buffer is
    /// returned as received, since it may have been cut short.
    ///
    /// Fails with `ErrorKind::TimedOut` once `wait` elapses with nothing to
    /// return; any other error comes from the socket itself.
    async fn recv_reply(
        sock: &UdpSocket,
        buf_size: usize,
        fwd_req: &[u8],
        wait: Duration,
    ) -> io::Result<Vec<u8>> {
        // Fixed when the wait starts so a stream of stray datagrams cannot
        // extend it.
        let deadline = Instant::now() + wait;
        let mut buf = vec![0u8; buf_size];
        let mut unconfirmed_failure = None;
        loop {
            let n = match timeout_at(deadline, sock.recv(&mut buf)).await {
                Ok(result) => result?,
                Err(_) => {
                    return unconfirmed_failure.ok_or_else(|| {
                        io::Error::new(io::ErrorKind::TimedOut, "upstream timeout")
                    });
                }
            };
            let datagram = &buf[..n];
            if n == buf_size && datagram.starts_with(&fwd_req[..2]) {
                return Ok(datagram.to_vec());
            }
            match RawDnsWire::match_reply(datagram, fwd_req) {
                ReplyMatch::Echoed | ReplyMatch::TruncatedWithoutQuestion => {
                    return Ok(datagram.to_vec());
                }
                ReplyMatch::FailureWithoutQuestion => {
                    unconfirmed_failure.get_or_insert_with(|| datagram.to_vec());
                }
                ReplyMatch::Invalid(_) => {}
            }
        }
    }

    /// Sends `request` to `target` over TCP and returns the response.
    ///
    /// DNS over TCP prefixes each message with a 2-byte big-endian length (RFC 1035 §4.2.2).
    /// Generates a fresh TXID independent of any prior UDP attempt.
    async fn exchange_tcp(
        request: &[u8],
        target: SocketAddr,
        orig_txid: &[u8; 2],
        wait: Duration,
    ) -> io::Result<Vec<u8>> {
        // Fresh TXID for TCP to avoid collision with the earlier UDP exchange.
        let fwd_txid: [u8; 2] = rand::random();
        let mut fwd_req = request.to_vec();
        fwd_req[0..2].copy_from_slice(&fwd_txid);

        let mut stream = match timeout(wait, TcpStream::connect(target)).await {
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
        match timeout(wait, stream.read_exact(&mut len_buf)).await {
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
        match timeout(wait, stream.read_exact(&mut buf)).await {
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
        wire.verify_reply_and_restore_transaction_id(&fwd_req, orig_txid)?;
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

    /// Binds a non-blocking UDP socket to an ephemeral port that no other
    /// socket holds.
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
}

#[cfg(test)]
mod tests {
    use tokio::sync::oneshot;

    use super::*;

    /// Minimal query: TXID 0xABCD, RD=1, one question for `a.` A IN.
    const QUERY: [u8; 19] = [
        0xAB, 0xCD, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1,
    ];

    /// Builds a reply to `query` that carries `txid` and a trailing `marker`
    /// byte, so a test can tell which datagram the transport accepted.
    fn reply(query: &[u8], txid: [u8; 2], marker: u8) -> Vec<u8> {
        let mut r = query.to_vec();
        r[0..2].copy_from_slice(&txid);
        // QR=1 with RD echoed; TC stays clear so the transport stays on UDP.
        r[2] = 0x81;
        r.push(marker);
        r
    }

    async fn fake_upstream() -> (UdpSocket, SocketAddr) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        (sock, addr)
    }

    // The matching reply is sent only after peek shows the stray queued, so
    // the arrival order is fixed by the socket's FIFO receive queue rather
    // than by timing or UDP delivery order.
    #[tokio::test]
    async fn recv_reply_skips_stray_datagram_and_accepts_matching_reply() {
        let (upstream, upstream_addr) = fake_upstream().await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(upstream_addr).await.unwrap();
        let client_addr = client.local_addr().unwrap();
        let txid = [0x12, 0x34];
        let stray_txid = [0x56, 0x78];

        upstream
            .send_to(&reply(&QUERY, stray_txid, 1), client_addr)
            .await
            .unwrap();
        let mut head = [0u8; 2];
        client.peek(&mut head).await.unwrap();
        assert_eq!(head, stray_txid, "the stray is first in the queue");
        upstream
            .send_to(&reply(&QUERY, txid, 2), client_addr)
            .await
            .unwrap();

        let mut fwd_req = QUERY;
        fwd_req[0..2].copy_from_slice(&txid);
        let resp = DnsTransport::recv_reply(
            &client,
            INITIAL_BUF_SIZE,
            &fwd_req,
            DEFAULT_UPSTREAM_TIMEOUT,
        )
        .await
        .unwrap();

        assert_eq!(&resp[0..2], &txid);
        assert_eq!(resp.last(), Some(&2), "the matching reply is accepted");
    }

    // A losing exchange in an upstream race is dropped while it waits, which
    // returns its socket to the pool with the reply still in flight. The next
    // exchange on that socket must not mistake that reply for its own.
    //
    // The late reply must reach the socket before the second exchange's reply.
    // Both leave the same upstream socket for the same client socket in that
    // order, and loopback delivers them in order on the platforms this runs on.
    #[tokio::test]
    async fn exchange_ignores_late_reply_to_cancelled_exchange() {
        let (upstream, addr) = fake_upstream().await;
        let transport = DnsTransport::new(1);

        let (first_received_tx, first_received_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let mut first = [0u8; 512];
            let (n1, _) = upstream.recv_from(&mut first).await.unwrap();
            first_received_tx.send(()).unwrap();
            // The second query only arrives after the first exchange is gone,
            // so answering both now makes the first answer a late one.
            let mut second = [0u8; 512];
            let (n2, peer) = upstream.recv_from(&mut second).await.unwrap();
            let (first, second) = (&first[..n1], &second[..n2]);
            upstream
                .send_to(&reply(first, [first[0], first[1]], 1), peer)
                .await
                .unwrap();
            upstream
                .send_to(&reply(second, [second[0], second[1]], 2), peer)
                .await
                .unwrap();
            first[0..2] == second[0..2]
        });

        // Cancel the first exchange once the upstream has its query, as the
        // forwarding race does to a losing upstream.
        tokio::select! {
            _ = transport.exchange(&QUERY, addr) => panic!("first exchange got no reply to finish on"),
            _ = first_received_rx => {}
        }

        let resp = transport.exchange(&QUERY, addr).await.unwrap();
        let txids_collided = server.await.unwrap();

        assert_eq!(&resp[0..2], &QUERY[0..2], "caller TXID is restored");
        // The upstream TXID is random. If the second exchange draws the same
        // one as the first, the late reply is indistinguishable from its own
        // reply and accepting it is correct.
        let expected_marker = if txids_collided { 1 } else { 2 };
        assert_eq!(
            resp.last(),
            Some(&expected_marker),
            "the late reply is discarded"
        );
    }

    /// Answers the first query it receives with each of `replies(query)` in
    /// order. Loopback delivers them in that order on the platforms this runs on.
    fn answer_with(
        upstream: UdpSocket,
        replies: impl FnOnce(&[u8]) -> Vec<Vec<u8>> + Send + 'static,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut query = [0u8; 512];
            let (n, peer) = upstream.recv_from(&mut query).await.unwrap();
            for r in replies(&query[..n]) {
                upstream.send_to(&r, peer).await.unwrap();
            }
        })
    }

    /// A reply to `query` with QR and `rcode` set and no question section.
    fn failure_without_question(query: &[u8], rcode: u8) -> Vec<u8> {
        let mut r = query[..12].to_vec();
        r[2] |= 0x80;
        r[3] = rcode;
        r[5] = 0;
        r
    }

    fn short_wait_transport() -> DnsTransport {
        DnsTransport::new(1).with_timeout(Duration::from_millis(200))
    }

    // Datagrams that carry the pending TXID but are not a reply to the query
    // (QR clear, too short for a header) are discarded like strays, so a forged
    // one cannot fail the exchange before the real reply arrives.
    #[tokio::test]
    async fn exchange_discards_invalid_replies_and_accepts_the_real_one() {
        let (upstream, addr) = fake_upstream().await;
        let server = answer_with(upstream, |q| {
            let mut qr_clear = reply(q, [q[0], q[1]], 1);
            qr_clear[2] &= 0x7F;
            vec![qr_clear, q[..4].to_vec(), reply(q, [q[0], q[1]], 2)]
        });

        let resp = short_wait_transport().exchange(&QUERY, addr).await.unwrap();
        server.await.unwrap();

        assert_eq!(resp.last(), Some(&2), "the real reply is accepted");
    }

    #[tokio::test]
    async fn exchange_times_out_when_only_invalid_replies_arrive() {
        let (upstream, addr) = fake_upstream().await;
        let server = answer_with(upstream, |q| vec![q[..4].to_vec()]);

        let err = short_wait_transport()
            .exchange(&QUERY, addr)
            .await
            .unwrap_err();
        server.await.unwrap();

        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    // A failure reply without a question cannot be tied to the query (RFC 5452
    // §9.1), so a reply that echoes the question wins over it.
    #[tokio::test]
    async fn exchange_prefers_an_echoed_reply_to_a_failure_without_question() {
        let (upstream, addr) = fake_upstream().await;
        let server = answer_with(upstream, |q| {
            vec![failure_without_question(q, 2), reply(q, [q[0], q[1]], 7)]
        });

        let resp = short_wait_transport().exchange(&QUERY, addr).await.unwrap();
        server.await.unwrap();

        assert_eq!(resp.last(), Some(&7), "the echoed reply is accepted");
    }

    // Servers commonly omit the question from failure replies, so when nothing
    // better arrives such a reply is still the upstream's answer.
    #[tokio::test]
    async fn exchange_falls_back_to_a_failure_without_question_at_the_deadline() {
        let (upstream, addr) = fake_upstream().await;
        let server = answer_with(upstream, |q| vec![failure_without_question(q, 2)]);

        let resp = short_wait_transport().exchange(&QUERY, addr).await.unwrap();
        server.await.unwrap();

        assert_eq!(&resp[0..2], &QUERY[0..2], "caller TXID is restored");
        assert_eq!(resp[3] & 0x0F, 2, "the SERVFAIL is returned");
    }

    #[tokio::test(start_paused = true)]
    async fn exchange_times_out_after_configured_wait() {
        let (_upstream, addr) = fake_upstream().await;
        let transport = DnsTransport {
            timeout: Duration::from_millis(300),
            ..DnsTransport::new(1)
        };

        let started = Instant::now();
        let err = transport.exchange(&QUERY, addr).await.unwrap_err();

        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(started.elapsed(), Duration::from_millis(300));
    }
}
