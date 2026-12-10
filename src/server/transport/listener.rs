//! DNS transport listeners: [`UdpServer`] and [`TcpServer`].
//!
//! [`DnsListener`] is the contract for transport implementations.
//! Implementors handle all transport-level concerns (socket I/O, rate limiting,
//! framing, connection lifecycle) and delegate query processing to
//! [`AnyQueryProcessor`].
//!
//! # Adding a new transport
//!
//! To add DNS over QUIC (DoQ, RFC 9250), DNS over TLS (DoT, RFC 7858), or
//! DNS over HTTPS (DoH, RFC 8484): implement [`DnsListener`] for a new struct.
//! [`QueryProcessor`] requires **no changes**.
//!
//! ## QuicServer sketch
//!
//! ```text
//! pub struct QuicServer {
//!     endpoint: quinn::Endpoint,
//!     rate_limiter: Arc<RateLimiter>,
//!     /// Upper bound on concurrent QUIC streams across all connections.
//!     max_concurrent_streams: usize,
//! }
//!
//! impl DnsListener for QuicServer {
//!     async fn serve(self, mut shutdown: watch::Receiver<bool>) {
//!         while let Some(incoming) = self.endpoint.accept().await {
//!             let processor = Arc::clone(&self.processor);
//!             let rl = Arc::clone(&self.rate_limiter);
//!             tokio::spawn(async move {
//!                 let conn = incoming.await?;
//!                 let cid: ConnectionId = /* extract from QUIC header */;
//!                 while let Ok((send, recv)) = conn.accept_bi().await {
//!                     let p = Arc::clone(&processor);
//!                     let stream_id: u64 = /* quic stream id */;
//!                     tokio::spawn(async move {
//!                         let buf = read_quic_message(recv).await?;
//!                         // Build RequestContext with QUIC-specific fields for correlated logging.
//!                         let req_ctx = RequestContext {
//!                             peer: conn.remote_address().to_string(),
//!                             connection_id: Some(cid),
//!                             stream_id: Some(stream_id),
//!                         };
//!                         match p.process_query_dyn(&buf, Transport::Quic, &req_ctx).await {
//!                             QueryResult::Response(r) => write_quic_message(send, r).await,
//!                             QueryResult::FormerrResponse(r) => write_quic_message(send, r).await,
//!                             QueryResult::Drop => {}
//!                         }
//!                     });
//!                 }
//!             });
//!         }
//!     }
//! }
//! ```
//!
//! Key QUIC-specific considerations:
//! - Each QUIC stream maps to one independent `process_query_dyn` call; streams on the
//!   same connection run in parallel with no ordering guarantees between them.
//! - Set `connection_id` and `stream_id` in [`RequestContext`] to enable per-stream log
//!   correlation across concurrent queries on the same connection.
//! - [`crate::server::response::ResponseContext::tcp_keepalive`] returns `None` for
//!   `Transport::Quic`, so the EDNS TCP Keepalive option (RFC 7828) is never emitted.
//! - `try_wire_fastpath` is transport-agnostic and works for QUIC 0-RTT paths: call it
//!   before dispatching to a task to serve cached hits without allocation overhead.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::{MissedTickBehavior, interval, timeout};

use crate::dns::dns_message::wire::RawDnsWire;
use crate::server::context::AppContext;
use crate::server::dns_metrics::{DNS_QUERY_DROPPED, DroppedReason, dns_query_dropped_attrs};
use crate::server::protocol::{RateLimiter, RateVerdict, RequestContext, Transport};
use crate::server::query_processor::{AnyQueryProcessor, QueryResult};
use crate::server::transport::delegate::{
    TcpReadError, TcpReader, TcpWriter, UdpReceiver, UdpSender,
};
use crate::server::transport::tcp::{TcpAcceptor, TcpConnection};
use crate::server::transport::udp::{UdpSendHandle, UdpTransport};
use crate::utils::logger::{LogLevel, LogRecord};
use crate::utils::time::Clock;

type UdpSendItem = (Vec<u8>, SocketAddr);

const SHUTDOWN_POLL_MS: u64 = 100;

/// Contract for a DNS transport listener.
///
/// Each implementation handles transport-specific concerns (socket I/O, framing,
/// rate limiting, connection lifecycle) and delivers raw query bytes to
/// [`AnyQueryProcessor`]. The processor is transport-agnostic.
///
/// Implementors **must**:
/// 1. Apply rate limiting before dispatching queries (see [`RateLimiter`]).
/// 2. Build a [`RequestContext`] for each query, at minimum setting `peer`; QUIC
///    implementations additionally set `connection_id` and `stream_id`.
/// 3. Map the transport variant to the correct [`Transport`] constant so that
///    response finalisation (EDNS truncation, TCP Keepalive) behaves correctly.
/// 4. Respect the `shutdown` signal: exit [`serve`](DnsListener::serve) when
///    `*shutdown.borrow() == true`.
///
/// Implementors **must not**:
/// - Call `process_query_dyn` from the hot loop without first attempting
///   `try_wire_fastpath`, which serves cached answers without allocation.
/// - Handle DNSSEC validation, caching, or upstream resolution: those belong
///   exclusively in [`QueryProcessor`].
///
/// To add QUIC support: implement this trait for `QuicServer`.
/// No changes to [`QueryProcessor`] are required.
// Internal trait used only in this crate; Send is guaranteed by all concrete impls.
#[allow(async_fn_in_trait)]
pub trait DnsListener {
    /// Runs the listener loop until `shutdown` signals `true`.
    async fn serve(self, shutdown: watch::Receiver<bool>);
}

/// UDP transport listener.
///
/// Receives datagrams, applies rate limiting, and delegates query processing
/// to the embedded processor. Responses are forwarded to a shared send worker
/// via `send_txs` to avoid blocking the receive loop.
///
/// Fastpath hits are answered inline: they never wait, and spawning a task
/// for each costs more than it saves. Every other query may wait on an
/// upstream, so it runs in its own task; otherwise one slow or unresponsive
/// upstream would hold up every query behind it on this socket, cache hits
/// included. `in_flight` bounds those tasks, and a query that finds no
/// permit is dropped.
pub struct UdpServer<C: Clock = crate::utils::time::RealClock> {
    pub(crate) processor: Arc<dyn AnyQueryProcessor>,
    pub(crate) transport: UdpTransport,
    pub(crate) rate_limiter: Arc<RateLimiter<C>>,
    pub(crate) read_timeout: Duration,
    pub(crate) send_txs: Arc<Vec<mpsc::UnboundedSender<UdpSendItem>>>,
    pub(crate) in_flight: Arc<Semaphore>,
    pub(crate) ctx: Arc<AppContext>,
}

impl<C: Clock> DnsListener for UdpServer<C> {
    async fn serve(self, mut shutdown: watch::Receiver<bool>) {
        let UdpServer {
            processor,
            mut transport,
            rate_limiter,
            read_timeout,
            send_txs,
            in_flight,
            ctx,
        } = self;
        let n_senders = send_txs.len();
        let mut send_idx = 0usize;

        loop {
            tokio::select! {
                biased;
                _ = shutdown.changed() => {
                    if *shutdown.borrow() { break; }
                }
                result = timeout(read_timeout, transport.recv()) => {
                    let datagram = match result {
                        Ok(Ok(d)) => d,
                        Ok(Err(e)) => {
                            ctx.logger.log(
                                LogRecord::new(LogLevel::Warn, "UDP recv error")
                                    .field("error", e.to_string()),
                            );
                            continue;
                        }
                        // Timeout: loop back to check shutdown.
                        Err(_) => continue,
                    };
                    if datagram.truncated {
                        ctx.logger.log(
                            LogRecord::new(LogLevel::Warn, "UDP datagram may be truncated")
                                .field("peer", datagram.peer.to_string()),
                        );
                    }
                    let peer = datagram.peer;
                    // Sources over their per-second query limit are dropped,
                    // except that a slipped query gets an empty truncated
                    // reply so a client whose address is spoofed can retry
                    // over TCP.
                    let verdict = rate_limiter.check(peer.ip());
                    if let Some(reason) = DroppedReason::for_rate_verdict(verdict) {
                        if let Some(metrics) = &ctx.metrics {
                            metrics.increment_counter(
                                &DNS_QUERY_DROPPED,
                                dns_query_dropped_attrs(reason),
                                1,
                            );
                        }
                        if verdict == RateVerdict::Slip
                            && let Some(reply) = RawDnsWire::build_truncated_reply(&datagram.data)
                        {
                            let idx = send_idx % n_senders;
                            send_idx = send_idx.wrapping_add(1);
                            let _ = send_txs[idx].send((reply.into_bytes(), peer));
                        }
                        continue;
                    }

                    // Fastpath: positive cache hit with ≤ 512 bytes and no EDNS.
                    // Patches and sends without any async overhead.
                    if let Some(response) = processor.try_wire_fastpath(&datagram.data) {
                        let idx = send_idx % n_senders;
                        send_idx = send_idx.wrapping_add(1);
                        let _ = send_txs[idx].send((response, peer));
                        continue;
                    }

                    let Ok(permit) = Arc::clone(&in_flight).try_acquire_owned() else {
                        if let Some(metrics) = &ctx.metrics {
                            metrics.increment_counter(
                                &DNS_QUERY_DROPPED,
                                dns_query_dropped_attrs(DroppedReason::Overloaded),
                                1,
                            );
                        }
                        continue;
                    };
                    let processor = Arc::clone(&processor);
                    let tx = send_txs[send_idx % n_senders].clone();
                    send_idx = send_idx.wrapping_add(1);
                    tokio::spawn(async move {
                        let _permit = permit;
                        let req_ctx = RequestContext::from_peer(peer.to_string());
                        let response = match processor
                            .process_query_dyn(&datagram.data, Transport::Udp, &req_ctx)
                            .await
                        {
                            QueryResult::Response(r) | QueryResult::FormerrResponse(r) => r,
                            QueryResult::Drop => return,
                        };
                        let _ = tx.send((response, peer));
                    });
                }
            }
        }
    }
}

/// Receives UDP response items and delivers each via `send_to`.
pub async fn udp_send_worker(mut rx: mpsc::UnboundedReceiver<UdpSendItem>, sender: UdpSendHandle) {
    while let Some((response, peer)) = rx.recv().await {
        let _ = sender.send_to(&response, peer).await;
    }
}

/// TCP transport listener.
///
/// Accepts connections, applies rate limiting, and processes each connection
/// in a spawned task bounded by `budget`. All framing and message processing
/// is delegated to [`TcpServer::handle_connection`].
pub struct TcpServer<C: Clock = crate::utils::time::RealClock> {
    pub(crate) processor: Arc<dyn AnyQueryProcessor>,
    pub(crate) acceptor: TcpAcceptor,
    pub(crate) rate_limiter: Arc<RateLimiter<C>>,
    pub(crate) tcp_read_timeout: Duration,
    pub(crate) tcp_max_message_bytes: usize,
    pub(crate) budget: usize,
    pub(crate) ctx: Arc<AppContext>,
}

impl<C: Clock> TcpServer<C> {
    /// Handles one TCP connection until the client closes it or an error occurs.
    ///
    /// Applies rate limiting, runs a framed read loop, and dispatches each message
    /// to the processor. A dedicated write task handles ordered framed writes.
    pub async fn handle_connection(
        conn: TcpConnection,
        processor: Arc<dyn AnyQueryProcessor>,
        rate_limiter: Arc<RateLimiter<C>>,
        tcp_read_timeout: Duration,
        tcp_max_message_bytes: usize,
        ctx: Arc<AppContext>,
    ) {
        let peer_addr = conn.peer_addr();
        let peer = peer_addr
            .map(|a| a.to_string())
            .unwrap_or_else(|| "unknown".to_string());

        let (mut reader, mut writer) = conn.into_split();
        let (write_tx, mut write_rx) = mpsc::channel::<Vec<u8>>(16);

        // Dedicated write task: ordered framed writes without blocking the read loop.
        let logger_w = Arc::clone(&ctx.logger);
        let peer_w = peer.clone();
        tokio::spawn(async move {
            while let Some(data) = write_rx.recv().await {
                if writer.write_message(&data).await.is_err() {
                    logger_w.log(
                        LogRecord::new(LogLevel::Warn, "TCP write error")
                            .field("peer", peer_w.clone()),
                    );
                    break;
                }
            }
        });

        loop {
            // Enforce a read deadline on each incoming message.
            let buf =
                match timeout(tcp_read_timeout, reader.read_message(tcp_max_message_bytes)).await {
                    Ok(Ok(b)) => b,
                    Ok(Err(TcpReadError::MessageTooLarge { declared, limit })) => {
                        ctx.logger.log(
                            LogRecord::new(LogLevel::Warn, "TCP message too large")
                                .field("peer", peer.clone())
                                .field("declared", declared as i64)
                                .field("limit", limit as i64),
                        );
                        break;
                    }
                    Ok(Err(TcpReadError::Io(_))) => break, // Connection closed or I/O error.
                    Err(_) => {
                        ctx.logger.log(
                            LogRecord::new(LogLevel::Warn, "TCP read timeout")
                                .field("peer", peer.clone()),
                        );
                        break;
                    }
                };

            // Every message counts against the source's query limit, so
            // pipelining many queries over one connection is limited like
            // sending them as separate datagrams. Over the limit, the
            // connection is closed: a truncated reply means nothing on TCP.
            let verdict = match peer_addr.map(|addr| rate_limiter.check(addr.ip())) {
                Some(RateVerdict::Slip) => RateVerdict::OverLimit,
                Some(verdict) => verdict,
                None => RateVerdict::Allow,
            };
            if let Some(reason) = DroppedReason::for_rate_verdict(verdict) {
                if let Some(metrics) = &ctx.metrics {
                    metrics.increment_counter(
                        &DNS_QUERY_DROPPED,
                        dns_query_dropped_attrs(reason),
                        1,
                    );
                }
                break;
            }

            let req_ctx = RequestContext::from_peer(peer.clone());
            match processor
                .process_query_dyn(&buf, Transport::Tcp, &req_ctx)
                .await
            {
                QueryResult::Response(r) => {
                    // Queue response for the write task; break if write task already exited.
                    if write_tx.send(r).await.is_err() {
                        ctx.logger.log(
                            LogRecord::new(LogLevel::Warn, "TCP write error")
                                .field("peer", peer.clone()),
                        );
                        break;
                    }
                }
                // Send FORMERR and close the connection.
                QueryResult::FormerrResponse(r) => {
                    let _ = write_tx.send(r).await;
                    break;
                }
                QueryResult::Drop => break,
            }
        }
        // Dropping write_tx signals the write task to flush and exit.
    }
}

impl<C: Clock> DnsListener for TcpServer<C> {
    async fn serve(self, shutdown: watch::Receiver<bool>) {
        let TcpServer {
            processor,
            mut acceptor,
            rate_limiter,
            tcp_read_timeout,
            tcp_max_message_bytes,
            budget,
            ctx,
        } = self;
        let sem = Arc::new(Semaphore::new(budget));
        let mut ticker = interval(Duration::from_millis(SHUTDOWN_POLL_MS));
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);

        let mut conns: JoinSet<()> = JoinSet::new();

        loop {
            tokio::select! {
                biased;
                _ = ticker.tick() => {
                    if *shutdown.borrow() { break; }
                }
                result = acceptor.accept() => {
                    let conn = match result {
                        Ok(c) => c,
                        Err(e) => {
                            ctx.logger.log(
                                LogRecord::new(LogLevel::Warn, "TCP accept error")
                                    .field("error", e.to_string()),
                            );
                            continue;
                        }
                    };
                    // Over budget: drop conn, OS sends RST.
                    let Ok(permit) = sem.clone().try_acquire_owned() else { continue };
                    let p = Arc::clone(&processor);
                    let rl = Arc::clone(&rate_limiter);
                    let ctx2 = Arc::clone(&ctx);
                    conns.spawn(async move {
                        TcpServer::handle_connection(
                            conn,
                            p,
                            rl,
                            tcp_read_timeout,
                            tcp_max_message_bytes,
                            ctx2,
                        )
                        .await;
                        drop(permit);
                    });
                }
            }
        }

        // Drain in-flight connections so responses are delivered before the
        // listener exits. Each connection ends on its own read timeout or when
        // the client closes; the accept loop above stops new arrivals.
        while conns.join_next().await.is_some() {}
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::net::UdpSocket;

    use super::*;
    use crate::dns::dns_message::{DnsMessage, RecordType};
    use crate::server::transport::bind_udp;
    use crate::utils::logger::NoopLogger;

    /// Answers names starting with `hit` from the fastpath, never answers
    /// names starting with `stall` (an upstream that does not reply), and
    /// echoes everything else back as a response.
    #[derive(Default)]
    struct StubProcessor {
        processed: AtomicUsize,
    }

    fn first_label(raw: &[u8]) -> &[u8] {
        &raw[13..13 + raw[12] as usize]
    }

    fn as_response(raw: &[u8]) -> Vec<u8> {
        let mut reply = raw.to_vec();
        reply[2] |= 0x80;
        reply
    }

    impl AnyQueryProcessor for StubProcessor {
        fn process_query_dyn<'a>(
            &'a self,
            raw: &'a [u8],
            _transport: Transport,
            _req_ctx: &'a RequestContext,
        ) -> Pin<Box<dyn Future<Output = QueryResult> + Send + 'a>> {
            self.processed.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                if first_label(raw).starts_with(b"stall") {
                    std::future::pending::<()>().await;
                }
                QueryResult::Response(as_response(raw))
            })
        }

        fn try_wire_fastpath(&self, raw: &[u8]) -> Option<Vec<u8>> {
            first_label(raw)
                .starts_with(b"hit")
                .then(|| as_response(raw))
        }
    }

    /// Starts one UDP listener on a single socket and returns its address.
    async fn spawn_listener(processor: Arc<StubProcessor>, in_flight: usize) -> SocketAddr {
        let (mut transports, addr) = bind_udp("127.0.0.1:0", 1).await.unwrap();
        let transport = transports.remove(0);
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(udp_send_worker(rx, transport.sender()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        // Keep the listener running until the test's runtime ends.
        std::mem::forget(shutdown_tx);
        let server: UdpServer = UdpServer {
            processor,
            transport,
            rate_limiter: Arc::new(RateLimiter::new(0)),
            read_timeout: Duration::from_millis(500),
            send_txs: Arc::new(vec![tx]),
            in_flight: Arc::new(Semaphore::new(in_flight)),
            ctx: Arc::new(AppContext::new(Arc::new(NoopLogger))),
        };
        tokio::spawn(server.serve(shutdown_rx));
        addr
    }

    async fn send(client: &UdpSocket, server: SocketAddr, id: u16, name: &str) {
        let query = DnsMessage::query(id, name, RecordType::A).to_bytes();
        client.send_to(&query, server).await.unwrap();
    }

    /// Receives one reply and returns its transaction ID. The timeout only
    /// stops a broken listener from hanging the test.
    async fn recv_id(client: &UdpSocket) -> u16 {
        let mut buf = [0u8; 512];
        let (len, _) = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut buf))
            .await
            .expect("no reply")
            .unwrap();
        assert!(len >= 2);
        u16::from_be_bytes([buf[0], buf[1]])
    }

    #[tokio::test]
    async fn queries_are_answered_while_another_waits_on_upstream() {
        let processor = Arc::new(StubProcessor::default());
        let server = spawn_listener(Arc::clone(&processor), 16).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        send(&client, server, 1, "stall.test").await;
        send(&client, server, 2, "hit.test").await;
        assert_eq!(recv_id(&client).await, 2);
        send(&client, server, 3, "miss.test").await;
        assert_eq!(recv_id(&client).await, 3);
    }

    #[tokio::test]
    async fn query_beyond_in_flight_limit_is_dropped_but_fastpath_still_answers() {
        let processor = Arc::new(StubProcessor::default());
        let server = spawn_listener(Arc::clone(&processor), 1).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        send(&client, server, 1, "stall.test").await;
        send(&client, server, 2, "miss.test").await;
        send(&client, server, 3, "hit.test").await;
        // The socket is read in order, so the fastpath reply proves the
        // listener has already seen the second query.
        assert_eq!(recv_id(&client).await, 3);
        assert_eq!(processor.processed.load(Ordering::SeqCst), 1);
    }
}
