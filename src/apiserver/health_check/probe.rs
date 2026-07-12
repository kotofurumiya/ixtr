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
        let http_client = reqwest::Client::builder()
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
                    // Any 2xx response counts as healthy; non-2xx and errors count as failed.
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
