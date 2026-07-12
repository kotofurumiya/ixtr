//! Rate-limiting, resource-exhaustion, and amplification tests.
//!
//! These tests verify that the server enforces its configured limits and does
//! not expose common DoS attack surfaces.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

use ixtr::config::server_config::{IxtrServerConfig, TcpConfig, UdpConfig};
use ixtr::dns::dns_message::wire::RawDnsWire;
use ixtr::dns::dns_message::{
    DnsHeader, DnsMessage, DnsQuestion, DnsResourceRecord, Domain, RecordClass, RecordType,
    ResponseCode,
};
use ixtr::dns::dnssec::ValidationState;
use ixtr::server::dns_server::{IxtrServer, IxtrServerOpts};
use ixtr::server::protocol::RateLimiter;
use ixtr::server::store::{CacheUpdate, DnsStore, DnsStoreMemory};
use ixtr::server::zone_registry::ZoneRegistry;
use ixtr::test_support;
use ixtr::utils::logger::NoopLogger;
use ixtr::utils::time::FakeClock;

use super::helpers;

/// With a limit of 5 RPS and a frozen clock, exactly 5 queries pass in the first
/// window and all subsequent queries in the same window are dropped.
///
/// The clock is held constant so the window never advances during the burst,
/// making the assertion exact and free of timing dependencies.
#[tokio::test]
async fn rate_limiter_drops_excess() {
    let clock = Arc::new(FakeClock::new(1_000));
    let rate_limiter = RateLimiter::with_clock(5, Arc::clone(&clock));

    let config = IxtrServerConfig {
        udp: UdpConfig {
            bind_port: 0,
            rate_limit_per_sec: 5,
            ..UdpConfig::default()
        },
        tcp: TcpConfig {
            bind_port: 0,
            ..TcpConfig::default()
        },
        ..IxtrServerConfig::default()
    };
    let store = Arc::new(DnsStoreMemory::new());
    store.insert_record(
        "rl.test",
        RecordType::A,
        vec![1, 2, 3, 4],
        300,
        ValidationState::Indeterminate,
    );

    let opts = IxtrServerOpts::new(&config, Arc::new(ZoneRegistry::new(Arc::new(NoopLogger))))
        .with_store(Arc::clone(&store))
        .with_logger(Arc::new(NoopLogger))
        .with_rate_limiter(rate_limiter);
    let server = IxtrServer::new_with_opts(opts);
    let (udp_addr, _) = test_support::spawn_dispatch_loops(
        server,
        config.udp.concurrent_max,
        config.tcp.max_connections,
    )
    .await;

    // Clock frozen at T=1s: all 8 queries land in the same window; exactly 5 pass.
    let mut received = 0usize;
    for i in 0..8u16 {
        let query = DnsMessage::query(i + 100, "rl.test", RecordType::A).to_bytes();
        if helpers::udp_query_timeout(udp_addr, &query, 100)
            .await
            .is_some()
        {
            received += 1;
        }
    }
    assert_eq!(
        received, 5,
        "exactly 5 queries must pass with limit=5 in one fixed window; got {received}"
    );

    // Advance clock to T=2s: new window, counter resets, all 3 queries pass.
    clock.set(2_000);
    let mut second = 0usize;
    for i in 0..3u16 {
        let query = DnsMessage::query(i + 200, "rl.test", RecordType::A).to_bytes();
        if helpers::udp_query_timeout(udp_addr, &query, 100)
            .await
            .is_some()
        {
            second += 1;
        }
    }
    assert_eq!(
        second, 3,
        "all 3 queries must pass after window reset; got {second}"
    );
}

/// A TCP client that connects but sends nothing must have its connection closed
/// by the server after the read timeout elapses.
///
/// Uses a short `read_timeout_ms` so the test completes quickly.
#[tokio::test]
async fn tcp_slow_read_timeout() {
    let config = IxtrServerConfig {
        udp: UdpConfig {
            bind_port: 0,
            rate_limit_per_sec: 0,
            ..UdpConfig::default()
        },
        tcp: TcpConfig {
            bind_port: 0,
            read_timeout_ms: 200, // very short for test speed
            ..TcpConfig::default()
        },
        ..IxtrServerConfig::default()
    };
    let store = std::sync::Arc::new(DnsStoreMemory::new());
    let srv = helpers::spawn_with_config(config, store).await;

    let mut stream = TcpStream::connect(srv.tcp_addr)
        .await
        .expect("connect failed");

    // Don't send anything; the server closes the connection after read_timeout_ms.
    // Use a generous timeout (5× the read timeout) to avoid timing sensitivity in CI.
    let mut buf = [0u8; 16];
    let result = tokio::time::timeout(Duration::from_millis(1_000), stream.read(&mut buf)).await;
    match result {
        Err(_elapsed) => panic!("server did not close idle connection within 1000 ms"),
        Ok(Ok(0)) | Ok(Err(_)) => {} // connection closed as expected
        Ok(Ok(n)) => panic!("expected connection close, but read {n} bytes"),
    }
}

/// Sending a 2048-byte UDP datagram that is syntactically junk (only the TXID
/// bytes are meaningful) must not crash the server. The server should return
/// FORMERR or drop the packet silently - in either case it must remain
/// reachable for subsequent well-formed queries.
#[tokio::test]
async fn oversized_udp_packet_no_crash() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "alive.test",
        RecordType::A,
        vec![5, 5, 5, 5],
        300,
        ValidationState::Indeterminate,
    );

    // 2048-byte datagram: TXID=0xDEAD followed by 2046 zero bytes.
    let mut junk = vec![0u8; 2048];
    junk[0] = 0xDE;
    junk[1] = 0xAD;
    // send and ignore the result - may get FORMERR or be dropped
    let _ = helpers::udp_query_timeout(srv.udp_addr, &junk, 300).await;

    // Verify the server is still reachable with a valid query.
    let query = DnsMessage::query(0xFFFF, "alive.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NoError,
        "server must remain responsive after receiving an oversized junk UDP packet"
    );
}

/// A large ANY response is truncated to 512 bytes for a non-EDNS UDP client.
///
/// With `enable_any_query=true`, a pre-cached oversized ANY response (30 A records,
/// well over 512 bytes) must be truncated (TC=1) before delivery over UDP without EDNS.
/// This demonstrates that the amplification guard (RFC 1035 §2.3.4 UDP limit) works
/// for real ANY responses, not just the trivial NOTIMP short-circuit.
#[tokio::test]
async fn any_query_response_size_not_amplified() {
    let mut config = helpers::test_config();
    config.query.enable_any_query = true;
    let store = Arc::new(DnsStoreMemory::new());

    // Build an oversized ANY response (35 A records; wire size > 512 bytes).
    let large_wire = {
        let domain = Domain::new("amp.test");
        let answers: Vec<DnsResourceRecord> = (0u8..35)
            .map(|i| {
                DnsResourceRecord::new(
                    Domain::new("amp.test"),
                    RecordType::A,
                    RecordClass::IN,
                    300,
                    vec![i, i, i, i],
                )
            })
            .collect();
        let mut hdr = DnsHeader::new();
        hdr.query_response = true;
        hdr.response_code = ResponseCode::NoError;
        hdr.question_count = 1;
        hdr.answer_count = answers.len() as u16;
        Arc::new(RawDnsWire::from(DnsMessage {
            header: hdr,
            questions: vec![DnsQuestion {
                size: domain.wire_len() + 4,
                name: domain,
                record_type: RecordType::ANY,
                record_class: RecordClass::IN,
            }],
            answers,
            authority: vec![],
            additional: vec![],
        }))
    };
    store.update(CacheUpdate::Positive {
        qname: "amp.test".to_string(),
        qtype: RecordType::ANY,
        wire: large_wire,
        ttl_secs: Some(300),
        state: ValidationState::Indeterminate,
    });
    let srv = helpers::spawn_with_config(config, store).await;

    // Plain (non-EDNS) ANY query: no buffer-size extension, 512 byte UDP limit applies.
    let query = DnsMessage::query(42, "amp.test", RecordType::ANY).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(
        msg.header.truncation,
        "large ANY response must be truncated (TC=1) for non-EDNS UDP client"
    );
    assert!(
        raw.len() <= 512,
        "UDP response must not exceed 512 bytes (RFC 1035 §2.3.4); got {} bytes",
        raw.len()
    );
}
