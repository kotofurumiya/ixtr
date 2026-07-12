//! e2e tests for the DELETE .../instances/{instance_id} endpoint.
//!
//! Each test registers a service first (via the real client code), then issues a
//! DELETE and verifies that the instance is removed from both the registry and the
//! DNS store.

use ixtr::cli::service::register::run_with_config;
use ixtr::config::service_config::IxtrServiceConfig;
use ixtr::dns::dns_message::RecordType;
use ixtr::server::store::{DnsStore, LookupResult};

use super::helpers::{self, TEST_INSTANCE_ID, domain_for};

async fn run_once(config: IxtrServiceConfig) -> Result<(), String> {
    tokio::task::block_in_place(|| run_with_config(config, true).map_err(|e| e.to_string()))
}

/// DELETE an existing instance and verify it is gone from the registry.
#[tokio::test(flavor = "multi_thread")]
async fn deregister_removes_service() {
    let srv = helpers::spawn().await;
    run_once(helpers::authed_service_config(
        srv.addr,
        "svc",
        "example.test",
    ))
    .await
    .unwrap_or_else(|e| panic!("setup registration failed: {e}"));

    let client = reqwest::Client::new();
    let resp = client
        .delete(format!(
            "http://{}/api/v1/zones/example.test/services/svc/instances/{}",
            srv.addr, TEST_INSTANCE_ID
        ))
        .bearer_auth(helpers::TEST_API_KEY)
        .send()
        .await
        .expect("DELETE request failed");

    assert!(
        resp.status().is_success(),
        "DELETE must return 2xx, got {}",
        resp.status()
    );

    let domain = domain_for("example.test", "svc");
    assert!(
        srv.service_registry.get_group(&domain).is_none(),
        "service must be absent from the registry after DELETE"
    );
}

/// DELETE an existing instance and verify the DNS store entry is cleared.
#[tokio::test(flavor = "multi_thread")]
async fn deregister_clears_dns_store() {
    let srv = helpers::spawn().await;
    run_once(helpers::authed_service_config(
        srv.addr,
        "svc",
        "example.test",
    ))
    .await
    .unwrap_or_else(|e| panic!("setup registration failed: {e}"));

    // Confirm record is in the store before deregistration.
    assert!(
        matches!(
            srv.store.lookup("svc.example.test", RecordType::A),
            LookupResult::RawWire { .. }
        ),
        "A record must be present before deregistration"
    );

    let client = reqwest::Client::new();
    client
        .delete(format!(
            "http://{}/api/v1/zones/example.test/services/svc/instances/{}",
            srv.addr, TEST_INSTANCE_ID
        ))
        .bearer_auth(helpers::TEST_API_KEY)
        .send()
        .await
        .expect("DELETE request failed");

    // The handler removes the DNS entry outright once the last instance is gone.
    assert!(
        matches!(
            srv.store.lookup("svc.example.test", RecordType::A),
            LookupResult::Miss
        ),
        "A record must be gone after deregistration"
    );
}

/// Attempting to DELETE an instance that was never registered must return 404.
#[tokio::test(flavor = "multi_thread")]
async fn deregister_nonexistent_returns_404() {
    let srv = helpers::spawn().await;

    let client = reqwest::Client::new();
    let resp = client
        .delete(format!(
            "http://{}/api/v1/zones/example.test/services/ghost/instances/{}",
            srv.addr, TEST_INSTANCE_ID
        ))
        .bearer_auth(helpers::TEST_API_KEY)
        .send()
        .await
        .expect("DELETE request failed");

    assert_eq!(
        resp.status(),
        reqwest::StatusCode::NOT_FOUND,
        "DELETE on nonexistent instance must return 404"
    );
}
