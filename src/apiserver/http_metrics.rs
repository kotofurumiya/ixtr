//! Aggregate request metrics and access logging for the management API,
//! recorded together as one axum middleware layer around the whole router
//! rather than per-handler.
//!
//! Metrics deliberately carry no path or method attributes: breaking the
//! count down by both would multiply cardinality by the number of routes
//! for little benefit, since the API's overall availability and latency are
//! what matters for an admin surface that is not user-facing traffic. The
//! access log line, by contrast, does carry `method`/`path`/`status`: it is
//! read by a human debugging one request, not aggregated.

use std::time::Instant;

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::Response;

use super::api_server::AppState;
use crate::server::store::DnsStore;
use crate::utils::logger::{LogLevel, LogRecord};
use crate::utils::metrics::{HistogramDescriptor, MetricDescriptor, MetricsHandle};
use crate::utils::time::Clock;

/// Requests received by the management API. Borrowed directly from the OTel
/// semantic conventions name for the equivalent HTTP server instrument.
pub static HTTP_SERVER_REQUEST_COUNT: MetricDescriptor = MetricDescriptor {
    name: "http.server.request.count",
    unit: "1",
    description: "Requests received by the management API.",
};

/// Time to handle a management API request, from the first middleware layer
/// to the response being ready.
pub static HTTP_SERVER_REQUEST_DURATION: HistogramDescriptor = HistogramDescriptor {
    name: "http.server.request.duration",
    unit: "s",
    description: "Time to handle a management API request.",
    buckets: &[0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 2.0, 5.0],
};

/// Seeds `http.server.request.count`/`http.server.request.duration` at
/// zero so they appear in `/metrics` from startup rather than only once the
/// first request is handled; see `dns_metrics::register_all` for the same
/// reasoning applied to the DNS-side metrics.
pub(crate) async fn register_all(handle: &MetricsHandle) {
    handle
        .pre_register_counter(&HTTP_SERVER_REQUEST_COUNT, &[])
        .await;
    handle
        .pre_register_histogram(&HTTP_SERVER_REQUEST_DURATION, &[])
        .await;
}

/// Records `http.server.request.count`/`http.server.request.duration` and
/// logs an access log line (`WARN` on 5xx, `DEBUG` otherwise) for every
/// request the management API handles.
pub(crate) async fn record_request<S: DnsStore, C: Clock>(
    State(state): State<AppState<S, C>>,
    req: Request,
    next: Next,
) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();

    let start = Instant::now();
    let response = next.run(req).await;
    let elapsed_secs = start.elapsed().as_secs_f64();

    if let Some(metrics) = &state.metrics {
        metrics.increment_counter(&HTTP_SERVER_REQUEST_COUNT, &[], 1);
        metrics.observe_histogram(&HTTP_SERVER_REQUEST_DURATION, &[], elapsed_secs);
    }

    let status = response.status();
    let level = if status.as_u16() >= 500 {
        LogLevel::Warn
    } else {
        LogLevel::Debug
    };
    state.logger.log(
        LogRecord::new(level, "http request handled")
            .field("method", method.to_string())
            .field("path", path)
            .field("status", status.as_u16() as i64)
            .field("duration_ms", elapsed_secs * 1000.0),
    );

    response
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::Request as HttpRequest;
    use axum::routing::get;
    use axum::{Router, middleware};
    use tokio::sync::watch;
    use tower::ServiceExt;

    use super::*;
    use crate::apiserver::api_server::ProbeState;
    use crate::apiserver::dns_sync::ServiceDnsSync;
    use crate::apiserver::health_check::{ProbeTaskRegistry, RealProbeExecutor};
    use crate::apiserver::service_registry::ServiceRegistry;
    use crate::server::store::DnsStoreMemory;
    use crate::server::zone_registry::ZoneRegistry;
    use crate::utils::logger::{Logger, NoopLogger};
    use crate::utils::metrics::{MetricsHandle, MetricsRegistry};
    use crate::utils::time::RealClock;

    fn test_state(
        metrics: Option<MetricsHandle>,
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

    async fn ok_handler() -> &'static str {
        "ok"
    }

    #[tokio::test]
    async fn records_count_and_duration_for_a_handled_request() {
        let registry = MetricsRegistry::spawn();
        let handle = registry.handle();
        let state: AppState<DnsStoreMemory<RealClock>, RealClock> =
            test_state(Some(handle.clone()));

        let app = Router::new()
            .route("/ping", get(ok_handler))
            .route_layer(middleware::from_fn_with_state(
                state.clone(),
                record_request::<DnsStoreMemory<RealClock>, RealClock>,
            ))
            .with_state(state);

        let response = app
            .oneshot(
                HttpRequest::builder()
                    .uri("/ping")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);

        registry.join().await;
        let snapshot = handle.snapshot();

        let count = snapshot
            .counters
            .iter()
            .find(|c| c.name == HTTP_SERVER_REQUEST_COUNT.name)
            .expect("http.server.request.count must be recorded");
        assert_eq!(count.value, 1);

        let duration = snapshot
            .histograms
            .iter()
            .find(|h| h.name == HTTP_SERVER_REQUEST_DURATION.name)
            .expect("http.server.request.duration must be recorded");
        assert_eq!(duration.count, 1);
    }
}
