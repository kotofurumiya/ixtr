//! Shared helpers for integration tests and benchmarks.

pub mod signed_zone;

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Semaphore, watch};

use crate::apiserver::api_server::{ApiServer, ProbeExecutor};
use crate::apiserver::models::HealthCheckProbe;
use crate::server::dns_server::IxtrServer;
use crate::server::store::DnsStore;
use crate::server::transport::delegate::{UdpReceiver, UdpSender};
use crate::utils::time::Clock;

/// Binds UDP and TCP sockets, spawns dispatch loops, and returns the bound addresses.
///
/// Each received UDP datagram and accepted TCP connection is processed in a spawned task.
/// `udp_budget` and `tcp_budget` cap the number of tasks running concurrently.
pub async fn spawn_dispatch_loops<C: Clock>(
    server: IxtrServer<C>,
    udp_budget: usize,
    tcp_budget: usize,
) -> (SocketAddr, SocketAddr) {
    let mut udp_recv = server.bind_udp().await.expect("bind_udp failed");
    let udp_addr = udp_recv.local_addr().expect("udp local_addr failed");
    let udp_sender = udp_recv.sender();

    let mut tcp_recv = server.bind_tcp().await.expect("bind_tcp failed");
    let tcp_addr = tcp_recv.local_addr().expect("tcp local_addr failed");

    let server_udp = server.clone();
    let udp_sem = Arc::new(Semaphore::new(udp_budget));
    tokio::spawn(async move {
        loop {
            let datagram = match udp_recv.recv().await {
                Ok(d) => d,
                Err(_) => continue,
            };
            let Ok(permit) = udp_sem.clone().try_acquire_owned() else {
                continue;
            };
            let s = server_udp.clone();
            let sender = udp_sender.clone();
            let peer = datagram.peer;
            tokio::spawn(async move {
                if let Some(resp) = s.process_udp(datagram.data, peer).await {
                    let _ = sender.send_to(&resp, peer).await;
                }
                drop(permit);
            });
        }
    });

    let tcp_sem = Arc::new(Semaphore::new(tcp_budget));
    tokio::spawn(async move {
        loop {
            let conn = match tcp_recv.accept().await {
                Ok(c) => c,
                Err(_) => continue,
            };
            let Ok(permit) = tcp_sem.clone().try_acquire_owned() else {
                continue;
            };
            let s = server.clone();
            tokio::spawn(async move {
                s.process_tcp(conn).await;
                drop(permit);
            });
        }
    });

    (udp_addr, tcp_addr)
}

/// Binds an `ApiServer` to an ephemeral port, spawns it as a background task, and returns
/// the bound address together with a sender that triggers graceful shutdown.
pub async fn spawn_api_server<S: DnsStore + 'static, C: Clock + 'static>(
    server: ApiServer<S, C>,
) -> (SocketAddr, watch::Sender<bool>) {
    let (listener, addr) = server.bind().await.expect("ApiServer bind failed");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        server.listen_on(listener, shutdown_rx).await.ok();
    });
    (addr, shutdown_tx)
}

/// Sends a DNS query over TCP with RFC 1035 §4.2.2 length framing and reads the response.
pub async fn tcp_send_recv(stream: &mut TcpStream, query: &[u8]) -> Vec<u8> {
    let len = (query.len() as u16).to_be_bytes();
    stream
        .write_all(&len)
        .await
        .expect("TCP write length failed");
    stream
        .write_all(query)
        .await
        .expect("TCP write query failed");

    let mut len_buf = [0u8; 2];
    stream
        .read_exact(&mut len_buf)
        .await
        .expect("TCP read length failed");
    let resp_len = u16::from_be_bytes(len_buf) as usize;

    let mut resp_buf = vec![0u8; resp_len];
    stream
        .read_exact(&mut resp_buf)
        .await
        .expect("TCP read body failed");
    resp_buf
}

/// Sends a UDP query and returns `None` if no response arrives within `timeout_ms`.
pub async fn udp_send_recv(
    server_addr: SocketAddr,
    query: &[u8],
    timeout_ms: u64,
) -> Option<Vec<u8>> {
    let sock = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("client UDP bind failed");
    sock.send_to(query, server_addr)
        .await
        .expect("UDP send failed");

    let mut buf = vec![0u8; 4096];
    match tokio::time::timeout(
        std::time::Duration::from_millis(timeout_ms),
        sock.recv_from(&mut buf),
    )
    .await
    {
        Ok(Ok((len, _))) => Some(buf[..len].to_vec()),
        _ => None,
    }
}

/// A [`ProbeExecutor`] whose result is flipped at runtime via the returned
/// `Arc<AtomicBool>`, so a full-stack test can drive a registered instance through
/// the readiness probe lifecycle without opening a real socket for the probe target.
pub struct ControllableProbeExecutor {
    healthy: Arc<AtomicBool>,
}

impl ControllableProbeExecutor {
    pub fn new(initially_healthy: bool) -> (Arc<Self>, Arc<AtomicBool>) {
        let healthy = Arc::new(AtomicBool::new(initially_healthy));
        (
            Arc::new(Self {
                healthy: Arc::clone(&healthy),
            }),
            healthy,
        )
    }
}

impl ProbeExecutor for ControllableProbeExecutor {
    fn execute<'a>(
        &'a self,
        _probe: &'a HealthCheckProbe,
        _timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        let healthy = self.healthy.load(Ordering::SeqCst);
        Box::pin(std::future::ready(healthy))
    }
}
