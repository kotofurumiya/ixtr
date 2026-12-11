// Health check probe execution.
//
// ProbeExecutor abstracts the actual network operation so tests can inject a
// fake that returns preset results without opening real connections.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use crate::apiserver::models::{HealthCheckProbe, HttpMethod};

/// Executes a single health check probe and reports whether the target is healthy.
pub trait ProbeExecutor: Send + Sync + 'static {
    fn execute<'a>(
        &'a self,
        probe: &'a HealthCheckProbe,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>>;
}

/// Upper bound on same-host redirects an HTTP probe follows before giving up.
const MAX_PROBE_REDIRECTS: usize = 10;

/// Production implementation: TCP connect or HTTP request with a shared client.
pub struct RealProbeExecutor {
    // A single reqwest client is shared across all probe executions so that the
    // underlying connection pool is reused rather than recreated per probe.
    http_client: reqwest::Client,
}

impl RealProbeExecutor {
    pub fn new() -> Self {
        // No global timeout on the client itself; each probe call passes its own
        // per-request timeout via the RequestBuilder.
        //
        // Only redirects that stay on the probed host are followed. Probe
        // targets come from API callers and ixtr may sit on a network the
        // caller cannot reach, so a redirect to another host could bounce the
        // probe to an internal address. A same-host redirect reaches nothing
        // the caller could not name directly, and covers common cases such as
        // a trailing-slash fix or an upgrade to https. A redirect that is not
        // followed leaves a 3xx status, which fails the probe.
        let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
            let original_host = attempt.previous()[0].host_str();
            if attempt.previous().len() > MAX_PROBE_REDIRECTS
                || attempt.url().host_str() != original_host
            {
                attempt.stop()
            } else {
                attempt.follow()
            }
        });
        let http_client = reqwest::Client::builder()
            .redirect(redirect_policy)
            .build()
            .expect("failed to build reqwest client for health check probes");
        Self { http_client }
    }
}

impl Default for RealProbeExecutor {
    fn default() -> Self {
        Self::new()
    }
}

impl ProbeExecutor for RealProbeExecutor {
    fn execute<'a>(
        &'a self,
        probe: &'a HealthCheckProbe,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        Box::pin(async move {
            match probe {
                HealthCheckProbe::Tcp { host, port } => {
                    // A successful TCP handshake is sufficient to declare the target alive.
                    let connect = tokio::net::TcpStream::connect((host.as_str(), *port));
                    tokio::time::timeout(timeout, connect)
                        .await
                        .map(|result| result.is_ok())
                        .unwrap_or(false)
                }

                HealthCheckProbe::Http { url, method } => {
                    // Any 2xx response counts as healthy; non-2xx (including 3xx) and
                    // errors count as failed.
                    let effective_method = method.as_ref().unwrap_or(&HttpMethod::Get);
                    let request = match effective_method {
                        HttpMethod::Get => self.http_client.get(url),
                        HttpMethod::Head => self.http_client.head(url),
                        HttpMethod::Post => self.http_client.post(url),
                    };
                    // reqwest's per-request timeout covers connection + response headers.
                    match request.timeout(timeout).send().await {
                        Ok(response) => response.status().is_success(),
                        Err(_) => false,
                    }
                }
            }
        })
    }
}

/// Test-only executor that returns a preset sequence of results.
///
/// Each call to `execute` pops the front of the queue. When the queue is
/// exhausted, further calls return `false`.
#[cfg(test)]
pub struct FakeProbeExecutor {
    results: std::sync::Mutex<std::collections::VecDeque<bool>>,
}

#[cfg(test)]
impl FakeProbeExecutor {
    pub fn new(results: impl IntoIterator<Item = bool>) -> Self {
        Self {
            results: std::sync::Mutex::new(results.into_iter().collect()),
        }
    }
}

#[cfg(test)]
impl ProbeExecutor for FakeProbeExecutor {
    fn execute<'a>(
        &'a self,
        _probe: &'a HealthCheckProbe,
        _timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        let result = self.results.lock().unwrap().pop_front().unwrap_or(false);
        Box::pin(std::future::ready(result))
    }
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::http::StatusCode;
    use axum::response::Redirect;
    use axum::routing::get;

    use super::*;

    /// Serves `/ok` (200), `/redirect` (302 to `/ok` on the same host),
    /// `/loop` (302 to itself) and `/elsewhere` (302 to `/ok` on another
    /// host name for the same server) on an ephemeral port.
    async fn spawn_http_target() -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let elsewhere = format!("http://localhost:{}/ok", addr.port());
        let app = Router::new()
            .route("/ok", get(|| async { StatusCode::OK }))
            .route("/redirect", get(|| async { Redirect::to("/ok") }))
            .route("/loop", get(|| async { Redirect::to("/loop") }))
            .route(
                "/elsewhere",
                get(move || async move { Redirect::to(&elsewhere) }),
            );
        tokio::spawn(async move { axum::serve(listener, app).await.ok() });
        addr
    }

    async fn probe_path(addr: std::net::SocketAddr, path: &str) -> bool {
        let probe = HealthCheckProbe::Http {
            url: format!("http://{addr}{path}"),
            method: None,
        };
        RealProbeExecutor::new()
            .execute(&probe, Duration::from_secs(2))
            .await
    }

    #[tokio::test]
    async fn http_probe_succeeds_on_2xx() {
        let addr = spawn_http_target().await;
        assert!(probe_path(addr, "/ok").await);
    }

    #[tokio::test]
    async fn http_probe_follows_redirect_on_the_same_host() {
        let addr = spawn_http_target().await;
        assert!(probe_path(addr, "/redirect").await);
    }

    #[tokio::test]
    async fn http_probe_fails_on_redirect_to_another_host() {
        let addr = spawn_http_target().await;
        // Precondition: a client that follows every redirect reaches a healthy
        // target, so the probe failing below comes from the redirect policy.
        let followed = reqwest::get(format!("http://{addr}/elsewhere"))
            .await
            .unwrap();
        assert_eq!(followed.status(), reqwest::StatusCode::OK);

        assert!(
            !probe_path(addr, "/elsewhere").await,
            "a redirect to another host must not be followed, even to a healthy target"
        );
    }

    #[tokio::test]
    async fn http_probe_fails_on_redirect_loop() {
        let addr = spawn_http_target().await;
        assert!(!probe_path(addr, "/loop").await);
    }
}
