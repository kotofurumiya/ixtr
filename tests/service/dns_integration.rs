//! Full-stack e2e test: service registration via API + DNS resolution.
//!
//! Shares one `DnsStoreMemory` between the API server and the DNS server so
//! that a successful POST /api/v1/services/{name} immediately makes the
//! service domain resolvable via the DNS protocol.

use std::sync::Arc;

use ixtr::apiserver::api_server::{ApiServer, ApiServerOpts};
use ixtr::config::server_config::{ApiConfig, IxtrServerConfig, TcpConfig, UdpConfig};
use ixtr::dns::dns_message::{
    DnsHeader, DnsMessage, DnsQuestion, Domain, RecordClass, RecordType, ResponseCode,
};
use ixtr::server::dns_server::{IxtrServer, IxtrServerOpts};
use ixtr::server::store::DnsStoreMemory;
use ixtr::server::zone_registry::ZoneRegistry;
use ixtr::test_support;
use ixtr::utils::logger::NoopLogger;
use ixtr::utils::time::RealClock;

use super::helpers::{self};

fn test_config() -> IxtrServerConfig {
    IxtrServerConfig {
        udp: UdpConfig {
            bind_port: 0,
            rate_limit_per_sec: 0,
            ..UdpConfig::default()
        },
        tcp: TcpConfig {
            bind_port: 0,
            ..TcpConfig::default()
        },
        api: ApiConfig {
            bind_port: 0,
            ..ApiConfig::default()
        },
        ..IxtrServerConfig::default()
    }
}

/// A registered service resolves via DNS.
#[tokio::test(flavor = "multi_thread")]
async fn register_service_resolves_via_dns() {
    // Shared store and zone registry: writes from the API server (service
    // registration goes through the store directly, but a shared registry is what
    // production wiring uses; see `cli::serve::run`) are visible to the DNS server.
    let store = Arc::new(DnsStoreMemory::<RealClock>::new());
    let zone_registry = Arc::new(ZoneRegistry::new(Arc::new(NoopLogger)));
    let config = test_config();

    // Spin up the API server with the shared store and a test API key.
    let api_opts = ApiServerOpts::new(&config, Arc::clone(&zone_registry))
        .with_store(Arc::clone(&store))
        .with_api_key(Some(helpers::TEST_API_KEY.to_string()));
    let api_server = ApiServer::new_with_opts(api_opts);
    let (api_addr, _api_shutdown) = test_support::spawn_api_server(api_server).await;

    // Spin up the DNS server with the same shared store and zone registry.
    let dns_opts = IxtrServerOpts::new(&config, zone_registry)
        .with_store(Arc::clone(&store))
        .with_logger(Arc::new(NoopLogger));
    let dns_server = IxtrServer::new_with_opts(dns_opts);
    let (udp_addr, _tcp_addr) = test_support::spawn_dispatch_loops(
        dns_server,
        config.udp.concurrent_max,
        config.tcp.max_connections,
    )
    .await;

    // Register the service via the real client code.
    let svc_config = helpers::authed_service_config(api_addr, "svc", "example.test");
    tokio::task::block_in_place(|| {
        ixtr::cli::service::register::run_with_config(svc_config, true)
            .expect("registration should succeed");
    });

    // Query the DNS server for the registered domain.
    let query = build_a_query(1, "svc.example.test");
    let raw = test_support::udp_send_recv(udp_addr, &query, 500)
        .await
        .expect("DNS query timed out");
    let msg = DnsMessage::from_bytes(&raw).expect("invalid DNS response");

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NoError,
        "expected NOERROR for registered service"
    );
    assert_eq!(
        msg.answers.len(),
        1,
        "expected exactly one A record in the answer section"
    );
    assert_eq!(
        msg.answers[0].record_type,
        RecordType::A,
        "expected A record type"
    );
    // The register handler uses the connecting peer's IP as the A record value;
    // in tests the client is on loopback.
    assert_eq!(
        msg.answers[0].rdata,
        vec![127, 0, 0, 1],
        "A record must contain the loopback address (test client IP)"
    );
}

/// Two instances registered under the same domain both appear in the answer set.
#[tokio::test(flavor = "multi_thread")]
async fn multiple_instances_of_the_same_domain_all_resolve() {
    let store = Arc::new(DnsStoreMemory::<RealClock>::new());
    let zone_registry = Arc::new(ZoneRegistry::new(Arc::new(NoopLogger)));
    let config = test_config();

    let api_opts = ApiServerOpts::new(&config, Arc::clone(&zone_registry))
        .with_store(Arc::clone(&store))
        .with_api_key(Some(helpers::TEST_API_KEY.to_string()));
    let api_server = ApiServer::new_with_opts(api_opts);
    let (api_addr, _api_shutdown) = test_support::spawn_api_server(api_server).await;

    let dns_opts = IxtrServerOpts::new(&config, zone_registry)
        .with_store(Arc::clone(&store))
        .with_logger(Arc::new(NoopLogger));
    let dns_server = IxtrServer::new_with_opts(dns_opts);
    let (udp_addr, _tcp_addr) = test_support::spawn_dispatch_loops(
        dns_server,
        config.udp.concurrent_max,
        config.tcp.max_connections,
    )
    .await;

    // Register two instances of "web.example.test" with distinct IPs, using an
    // explicit `ip` in the body since both requests originate from the same
    // loopback test client and would otherwise collide on the peer-derived IP.
    let client = reqwest::Client::new();
    let base = format!("http://{api_addr}");
    for (instance_id, ip) in [("i1", "10.0.0.1"), ("i2", "10.0.0.2")] {
        let resp = client
            .post(format!(
                "{base}/api/v1/zones/example.test/services/web/instances/{instance_id}"
            ))
            .bearer_auth(helpers::TEST_API_KEY)
            .json(&serde_json::json!({
                "ttl_server_secs": 60,
                "ttl_client_secs": 30,
                "ip": ip
            }))
            .send()
            .await
            .expect("register request failed");
        assert!(resp.status().is_success(), "registration must succeed");
    }

    let query = build_a_query(1, "web.example.test");
    let raw = test_support::udp_send_recv(udp_addr, &query, 500)
        .await
        .expect("DNS query timed out");
    let msg = DnsMessage::from_bytes(&raw).expect("invalid DNS response");

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert_eq!(
        msg.answers.len(),
        2,
        "expected one A record per registered instance"
    );
    let mut ips: Vec<Vec<u8>> = msg.answers.iter().map(|rr| rr.rdata.clone()).collect();
    ips.sort();
    assert_eq!(ips, vec![vec![10, 0, 0, 1], vec![10, 0, 0, 2]]);
}

/// An instance with a readiness check is gated out of DNS answers until its
/// probe succeeds. Uses `ControllableProbeExecutor` to flip the probe result
/// without a real listener.
#[tokio::test(flavor = "multi_thread")]
async fn instance_with_readiness_check_is_gated_until_probe_succeeds() {
    let store = Arc::new(DnsStoreMemory::<RealClock>::new());
    let zone_registry = Arc::new(ZoneRegistry::new(Arc::new(NoopLogger)));
    let config = test_config();

    let (executor, healthy) = test_support::ControllableProbeExecutor::new(false);

    let api_opts = ApiServerOpts::new(&config, Arc::clone(&zone_registry))
        .with_store(Arc::clone(&store))
        .with_api_key(Some(helpers::TEST_API_KEY.to_string()))
        .with_probe_executor(executor);
    let api_server = ApiServer::new_with_opts(api_opts);
    let (api_addr, _api_shutdown) = test_support::spawn_api_server(api_server).await;

    let dns_opts = IxtrServerOpts::new(&config, zone_registry)
        .with_store(Arc::clone(&store))
        .with_logger(Arc::new(NoopLogger));
    let dns_server = IxtrServer::new_with_opts(dns_opts);
    let (udp_addr, _tcp_addr) = test_support::spawn_dispatch_loops(
        dns_server,
        config.udp.concurrent_max,
        config.tcp.max_connections,
    )
    .await;

    // Register an instance with a readiness probe. The probe target itself is
    // never contacted: `ControllableProbeExecutor` reports the preset result
    // regardless of what it points at.
    let client = reqwest::Client::new();
    let base = format!("http://{api_addr}");
    let resp = client
        .post(format!(
            "{base}/api/v1/zones/example.test/services/gated/instances/i1"
        ))
        .bearer_auth(helpers::TEST_API_KEY)
        .json(&serde_json::json!({
            "ttl_server_secs": 60,
            "ttl_client_secs": 30,
            "ip": "10.0.9.1",
            "health_check_readiness": {
                "probe": {"type": "tcp", "host": "127.0.0.1", "port": 1},
                "interval_ms": 100,
                "timeout_ms": 200
            }
        }))
        .send()
        .await
        .expect("register request failed");
    assert!(resp.status().is_success(), "registration must succeed");

    let query = build_a_query(1, "gated.example.test");

    // While the probe keeps failing, the instance must never appear in answers,
    // even after giving the probe task time to run.
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let raw = test_support::udp_send_recv(udp_addr, &query, 500)
        .await
        .expect("DNS query timed out");
    let msg = DnsMessage::from_bytes(&raw).expect("invalid DNS response");
    assert!(
        msg.answers.is_empty(),
        "instance with an unconfirmed readiness probe must not resolve"
    );

    // Flip the probe to healthy. The start jitter has already elapsed, so the
    // next probe runs within one interval (100ms) and must resync the
    // DNS-visible record set.
    healthy.store(true, std::sync::atomic::Ordering::SeqCst);

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        let raw = test_support::udp_send_recv(udp_addr, &query, 500)
            .await
            .expect("DNS query timed out");
        let msg = DnsMessage::from_bytes(&raw).expect("invalid DNS response");
        if !msg.answers.is_empty() {
            assert_eq!(msg.answers.len(), 1);
            assert_eq!(msg.answers[0].rdata, vec![10, 0, 9, 1]);
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("instance never became resolvable after its readiness probe succeeded");
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

/// A DNS query is reflected in the API server's `/metrics` endpoint. Attribute
/// mapping is covered by unit tests in `server::dns_metrics`; this only checks
/// the cross-server wiring.
#[tokio::test(flavor = "multi_thread")]
async fn dns_query_is_reflected_in_metrics_endpoint() {
    let store = Arc::new(DnsStoreMemory::<RealClock>::new());
    let zone_registry = Arc::new(ZoneRegistry::new(Arc::new(NoopLogger)));
    let config = test_config();

    let metrics_registry = ixtr::utils::metrics::MetricsRegistry::spawn();

    let api_opts = ApiServerOpts::new(&config, Arc::clone(&zone_registry))
        .with_store(Arc::clone(&store))
        .with_api_key(Some(helpers::TEST_API_KEY.to_string()))
        .with_metrics(metrics_registry.handle());
    let api_server = ApiServer::new_with_opts(api_opts);
    let (api_addr, _api_shutdown) = test_support::spawn_api_server(api_server).await;

    let dns_opts = IxtrServerOpts::new(&config, zone_registry)
        .with_store(Arc::clone(&store))
        .with_logger(Arc::new(NoopLogger))
        .with_metrics(metrics_registry.handle());
    let dns_server = IxtrServer::new_with_opts(dns_opts);
    let (udp_addr, _tcp_addr) = test_support::spawn_dispatch_loops(
        dns_server,
        config.udp.concurrent_max,
        config.tcp.max_connections,
    )
    .await;

    // Any query increments dns.query.count{transport=udp}, regardless of
    // whether the domain resolves.
    let query = build_a_query(1, "no-such-domain.example.test");
    test_support::udp_send_recv(udp_addr, &query, 500)
        .await
        .expect("DNS query timed out");

    // The metrics collector publishes on a 1-second timer, so poll the HTTP
    // endpoint rather than asserting immediately.
    let client = reqwest::Client::new();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let body: serde_json::Value = client
            .get(format!("http://{api_addr}/metrics"))
            .bearer_auth(helpers::TEST_API_KEY)
            .send()
            .await
            .expect("metrics request failed")
            .json()
            .await
            .expect("metrics response was not valid JSON");
        let query_count = body["counters"]
            .as_array()
            .expect("counters must be an array")
            .iter()
            .find(|c| {
                c["name"] == "dns.query.count"
                    && c["attributes"] == serde_json::json!([["transport", "udp"]])
            });
        if let Some(counter) = query_count
            && counter["value"].as_u64().unwrap_or(0) >= 1
        {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!(
                "dns.query.count{{transport=udp}} was never published with a nonzero value; \
                 last snapshot: {body}"
            );
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

fn build_a_query(id: u16, domain: &str) -> Vec<u8> {
    let name = Domain::new(domain);
    let question = DnsQuestion {
        size: name.wire_len() + 4,
        name,
        record_type: RecordType::A,
        record_class: RecordClass::IN,
    };
    let mut header = DnsHeader::new();
    header.id = id;
    header.question_count = 1;
    DnsMessage {
        header,
        questions: vec![question],
        answers: vec![],
        authority: vec![],
        additional: vec![],
    }
    .to_bytes()
}

/// Both metrics endpoints sit behind the same Bearer key as `/api/v1`, while
/// `/healthcheck` stays open for liveness probes.
#[tokio::test]
async fn metrics_endpoints_require_the_api_key() {
    let srv = helpers::spawn().await;
    let client = reqwest::Client::new();

    for path in ["/metrics", "/metrics/prometheus"] {
        let url = format!("http://{}{path}", srv.addr);

        let anonymous = client.get(&url).send().await.unwrap();
        assert_eq!(anonymous.status(), 401, "{path} without a key");

        let wrong = client.get(&url).bearer_auth("wrong").send().await.unwrap();
        assert_eq!(wrong.status(), 401, "{path} with a wrong key");

        // The test server has no metrics registry, so an authorized request
        // gets past auth and reports collection as disabled.
        let authed = client
            .get(&url)
            .bearer_auth(helpers::TEST_API_KEY)
            .send()
            .await
            .unwrap();
        assert_eq!(authed.status(), 404, "{path} with the key");
    }

    let health = client
        .get(format!("http://{}/healthcheck", srv.addr))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), 200);
}
