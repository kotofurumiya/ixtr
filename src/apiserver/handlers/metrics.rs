use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Json, http::header};

use crate::apiserver::api_server::AppState;
use crate::apiserver::models::ErrorBody;
use crate::server::store::DnsStore;
use crate::utils::time::Clock;

/// Both endpoints below are read-only and already unauthenticated, so
/// allowing cross-origin reads adds no exposure beyond what `curl` already
/// has; it only lets browser-based tooling (dashboards, Grafana panels)
/// fetch them without a same-origin proxy.
const ALLOW_ANY_ORIGIN: (header::HeaderName, &str) = (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*");

/// `GET /metrics` - the latest published metrics snapshot as JSON.
///
/// Unauthenticated, like `/healthcheck`: this is operational data meant to
/// be scraped by monitoring tooling running alongside the server, not a
/// managed resource under `/api/v1`.
pub async fn json<S: DnsStore, C: Clock>(State(state): State<AppState<S, C>>) -> Response {
    match &state.metrics {
        Some(metrics) => ([ALLOW_ANY_ORIGIN], Json(metrics.snapshot())).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            [ALLOW_ANY_ORIGIN],
            Json(ErrorBody::new("metrics collection is disabled")),
        )
            .into_response(),
    }
}

/// `GET /metrics/prometheus` - the latest published metrics snapshot in
/// Prometheus text exposition format.
pub async fn prometheus<S: DnsStore, C: Clock>(State(state): State<AppState<S, C>>) -> Response {
    match &state.metrics {
        Some(metrics) => (
            [
                (header::CONTENT_TYPE, "text/plain; version=0.0.4"),
                ALLOW_ANY_ORIGIN,
            ],
            metrics.snapshot().to_prometheus_text(),
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, [ALLOW_ANY_ORIGIN]).into_response(),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::body::to_bytes;
    use axum::extract::State;
    use tokio::sync::watch;

    use super::*;
    use crate::apiserver::api_server::ProbeState;
    use crate::apiserver::dns_sync::ServiceDnsSync;
    use crate::apiserver::health_check::{ProbeTaskRegistry, RealProbeExecutor};
    use crate::apiserver::service_registry::ServiceRegistry;
    use crate::server::store::DnsStoreMemory;
    use crate::server::zone_registry::ZoneRegistry;
    use crate::utils::logger::{Logger, NoopLogger};
    use crate::utils::metrics::{MetricDescriptor, MetricsRegistry};
    use crate::utils::time::RealClock;

    static TEST_COUNTER: MetricDescriptor = MetricDescriptor {
        name: "test.queries",
        unit: "1",
        description: "test counter",
    };

    fn test_state(
        metrics: Option<crate::utils::metrics::MetricsHandle>,
    ) -> AppState<DnsStoreMemory<RealClock>, RealClock> {
        let logger: Arc<dyn Logger> = Arc::new(NoopLogger);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let store = Arc::new(DnsStoreMemory::new());
        AppState {
            store: Arc::clone(&store),
            clock: Arc::new(RealClock),
            zone_registry: Arc::new(ZoneRegistry::new(Arc::clone(&logger))),
            dns_sync: Arc::new(ServiceDnsSync::new(
                Arc::new(ServiceRegistry::new(Arc::clone(&logger))),
                store,
            )),
            probe: ProbeState {
                task_registry: Arc::new(ProbeTaskRegistry::new()),
                executor: Arc::new(RealProbeExecutor::new()),
            },
            logger,
            metrics,
            shutdown: shutdown_rx,
            api_key: None,
        }
    }

    #[tokio::test]
    async fn json_returns_not_found_when_metrics_are_disabled() {
        let response = json(State(test_state(None))).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn prometheus_returns_not_found_when_metrics_are_disabled() {
        let response = prometheus(State(test_state(None))).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn json_returns_the_published_snapshot() {
        let registry = MetricsRegistry::spawn();
        let handle = registry.handle();
        handle.increment_counter(&TEST_COUNTER, &[], 3);
        registry.join().await;

        let response = json(State(test_state(Some(handle)))).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let counters = body["counters"].as_array().unwrap();
        let test_counter = counters
            .iter()
            .find(|c| c["name"] == "test.queries")
            .expect("test.queries must be present in the published snapshot");
        assert_eq!(test_counter["value"], 3);
    }

    #[tokio::test]
    async fn prometheus_returns_text_exposition_format() {
        let registry = MetricsRegistry::spawn();
        let handle = registry.handle();
        handle.increment_counter(&TEST_COUNTER, &[], 3);
        registry.join().await;

        let response = prometheus(State(test_state(Some(handle)))).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert!(body.contains("test_queries_total 3"));
    }
}
