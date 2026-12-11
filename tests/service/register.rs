//! e2e tests for `ixtr service register` client behaviour.
//!
//! Each test starts a real ApiServer on an ephemeral port, then drives the
//! actual `run_with_config` client code (the same path `ixtr service register
//! --once` takes) against it. No mocks.
//!
//! All tests use `flavor = "multi_thread"` because `run_with_config` creates
//! its own blocking tokio runtime via `block_in_place`. A multi-thread runtime
//! is required so that API server tasks can be driven on other worker threads
//! while this thread is running the client's internal runtime.

use ixtr::cli::service::register::run_with_config;
use ixtr::config::service_config::IxtrServiceConfig;

use super::helpers::{self, TEST_INSTANCE_ID, domain_for};

/// Run `run_with_config(config, true)` without blocking the tokio executor.
///
/// Uses `block_in_place` which temporarily removes the current worker thread
/// from the scheduler, allowing the client's internal `block_on` call to
/// succeed without creating a nested runtime conflict.
async fn run_once(config: IxtrServiceConfig) -> Result<(), String> {
    tokio::task::block_in_place(|| run_with_config(config, true).map_err(|e| e.to_string()))
}

#[tokio::test(flavor = "multi_thread")]
async fn register_once_succeeds() {
    let srv = helpers::spawn().await;
    let config = helpers::authed_service_config(srv.addr, "svc", "example.test");
    run_once(config)
        .await
        .unwrap_or_else(|e| panic!("registration should succeed: {e}"));
}

#[tokio::test(flavor = "multi_thread")]
async fn register_once_with_valid_token() {
    let srv = helpers::spawn_with_key("custom-key").await;
    let config = helpers::service_config(srv.addr, "svc", "example.test")
        .with_api_key(Some("custom-key".to_string()));
    run_once(config)
        .await
        .unwrap_or_else(|e| panic!("valid token should be accepted: {e}"));
}

#[tokio::test(flavor = "multi_thread")]
async fn register_once_with_wrong_token() {
    let srv = helpers::spawn().await;
    let config = helpers::service_config(srv.addr, "svc", "example.test")
        .with_api_key(Some("wrong-key".to_string()));
    // 4xx -> ClientError -> Err
    assert!(
        run_once(config).await.is_err(),
        "wrong token should be rejected"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn register_once_without_token() {
    let srv = helpers::spawn().await;
    // api_key: None means no Authorization header is sent.
    let config = helpers::service_config(srv.addr, "svc", "example.test");
    assert!(
        run_once(config).await.is_err(),
        "missing token should be rejected"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn register_once_network_error() {
    // Bind a TCP listener to get an ephemeral port, then drop it so nothing is
    // listening there. This is more portable than port 1 (which is privileged
    // and may be blocked by the OS on some environments).
    let unreachable = {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap()
        // l is dropped here, so the port is no longer bound
    };
    let config = helpers::authed_service_config(unreachable, "svc", "example.test");
    assert!(
        run_once(config).await.is_err(),
        "unreachable server should return error"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn register_populates_service_registry() {
    let srv = helpers::spawn().await;
    let config = helpers::authed_service_config(srv.addr, "myapi", "example.test");

    run_once(config)
        .await
        .unwrap_or_else(|e| panic!("registration should succeed: {e}"));

    let domain = domain_for("example.test", "myapi");
    let group = srv
        .service_registry
        .get_group(&domain)
        .expect("service should be in registry");
    assert_eq!(group.name, "myapi");
    assert_eq!(group.domain, domain);
    assert!(group.instances.contains_key(TEST_INSTANCE_ID));
}

#[tokio::test(flavor = "multi_thread")]
async fn register_is_idempotent() {
    let srv = helpers::spawn().await;
    let config = helpers::authed_service_config(srv.addr, "svc", "example.test");

    run_once(config.clone())
        .await
        .unwrap_or_else(|e| panic!("first registration should succeed: {e}"));
    run_once(config)
        .await
        .unwrap_or_else(|e| panic!("second registration should succeed: {e}"));

    // Exactly one group, with exactly one instance (the same instance_id renewed twice).
    assert_eq!(srv.service_registry.list_groups().len(), 1);
    let domain = domain_for("example.test", "svc");
    assert_eq!(
        srv.service_registry
            .get_group(&domain)
            .unwrap()
            .instances
            .len(),
        1
    );
}

/// Verify that `last_renewed_at` reflects the clock's value at registration time.
///
/// With `FakeClock` we can pin the server to a known timestamp and assert the
/// exact value returned by the API, something impossible with a real-time clock.
#[tokio::test(flavor = "multi_thread")]
async fn register_records_renewal_timestamp() {
    const START_MS: u64 = 1_700_000_000_000; // arbitrary fixed epoch-ms

    let srv = helpers::spawn_with_fake_clock(START_MS).await;
    let config = helpers::authed_service_config(srv.addr, "svc", "example.test");

    run_once(config)
        .await
        .unwrap_or_else(|e| panic!("registration should succeed: {e}"));

    let domain = domain_for("example.test", "svc");
    let instance = srv
        .service_registry
        .get_instance(&domain, TEST_INSTANCE_ID)
        .expect("instance should be in registry");
    assert_eq!(
        instance.last_renewed_at, START_MS,
        "last_renewed_at should equal the clock's value at registration time"
    );
}

/// Verify that `ServiceRegistry::cleanup` removes entries whose server-side TTL
/// has elapsed, using a `FakeClock` to advance time without sleeping.
#[tokio::test(flavor = "multi_thread")]
async fn cleanup_removes_expired_entries() {
    const START_MS: u64 = 0;
    const TTL_SERVER_SECS: u32 = 60;

    let srv = helpers::spawn_with_fake_clock(START_MS).await;
    let config = helpers::authed_service_config(srv.addr, "svc", "example.test")
        .with_ttl_server_secs(TTL_SERVER_SECS);

    run_once(config)
        .await
        .unwrap_or_else(|e| panic!("registration should succeed: {e}"));

    let domain = domain_for("example.test", "svc");
    assert!(
        srv.service_registry.get_group(&domain).is_some(),
        "entry should exist before expiry"
    );

    // Advance clock past the server-side TTL and trigger cleanup.
    let after_expiry = START_MS + (TTL_SERVER_SECS as u64 + 1) * 1_000;
    srv.service_registry.cleanup(after_expiry);

    assert!(
        srv.service_registry.get_group(&domain).is_none(),
        "entry should be removed after cleanup past TTL"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn register_populates_dns_store() {
    use ixtr::dns::dns_message::{DnsMessage, RecordType};
    use ixtr::server::store::{DnsStore, LookupResult};

    let srv = helpers::spawn().await;
    let config = helpers::authed_service_config(srv.addr, "svc", "example.test");
    run_once(config)
        .await
        .unwrap_or_else(|e| panic!("registration should succeed: {e}"));

    // The handler inserts an A record into the shared DNS store for "svc.example.test".
    let wire = match srv.store.lookup("svc.example.test", RecordType::A) {
        LookupResult::RawWire { wire: w, .. } => w,
        r => panic!("expected RawWire in DNS store, got {r:?}"),
    };
    let msg = DnsMessage::from_bytes(wire.as_ref().as_ref()).expect("invalid wire in store");
    assert_eq!(msg.answers.len(), 1, "expected one A record");
    assert_eq!(
        msg.answers[0].record_type,
        RecordType::A,
        "expected A record type"
    );
    // The register handler uses the peer's IP as the record value; in tests this
    // is the loopback address 127.0.0.1.
    assert_eq!(
        msg.answers[0].rdata,
        vec![127, 0, 0, 1],
        "A record rdata must be the loopback address (test client IP)"
    );
}

// FIXME: daemon mode (once=false) -- renewal interval, backoff, and
// signal-driven exit are not covered. Testing requires a mechanism to
// inject a stop signal into the event_loop without SIGINT, which in turn
// requires refactoring run_with_config to accept a shutdown channel.

/// Registering a service whose domain conflicts with a zone record must fail with 409.
///
/// The flow sets up a zone record via the HTTP zones API, then attempts to register
/// a service for the same (zone, name, type) triple.
#[tokio::test(flavor = "multi_thread")]
async fn register_zone_conflict_returns_409() {
    let srv = helpers::spawn().await;
    let client = reqwest::Client::new();
    let base = format!("http://{}", srv.addr);
    let auth = helpers::TEST_API_KEY;

    // Create zone "example.test".
    client
        .post(format!("{base}/api/v1/zones"))
        .bearer_auth(auth)
        .json(&serde_json::json!({ "name": "example.test" }))
        .send()
        .await
        .expect("zone create request failed");

    // Insert A record for "svc.example.test" via the zones API.
    client
        .post(format!("{base}/api/v1/zones/example.test/records/svc/A"))
        .bearer_auth(auth)
        .json(&serde_json::json!({
            "ttl_client_secs": 60,
            "records": [{ "content": "10.0.0.1" }]
        }))
        .send()
        .await
        .expect("record upsert request failed");

    // Now try to register a service for "svc.example.test": must conflict with the zone record.
    let config = helpers::authed_service_config(srv.addr, "svc", "example.test");
    let err = run_once(config).await;
    assert!(
        err.is_err(),
        "registration must fail when a zone record already exists for the same domain"
    );
}

/// A probe interval below the floor is refused at registration, so no probe
/// task is ever started for it.
#[tokio::test(flavor = "multi_thread")]
async fn register_rejects_probe_interval_below_the_minimum() {
    let srv = helpers::spawn().await;
    let resp = reqwest::Client::new()
        .post(format!(
            "http://{}/api/v1/zones/example.test/services/fast/instances/i1",
            srv.addr
        ))
        .bearer_auth(helpers::TEST_API_KEY)
        .json(&serde_json::json!({
            "ttl_server_secs": 60,
            "ttl_client_secs": 30,
            "ip": "10.0.0.1",
            "health_check_liveness": {
                "probe": {"type": "tcp", "host": "127.0.0.1", "port": 1},
                "interval_ms": 0,
                "timeout_ms": 50
            }
        }))
        .send()
        .await
        .expect("register request failed");

    assert_eq!(resp.status(), 422);
    assert!(
        srv.service_registry
            .get_instance("fast.example.test", "i1")
            .is_none(),
        "a rejected registration must not create an instance"
    );
}
