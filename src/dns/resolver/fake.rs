use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::Resolve;
use crate::dns::resolver::ResolveResult;

/// A fake resolver that returns a pre-built response after an optional delay.
///
/// - `delay = None`: suitable for benchmarking the cache-miss forwarding path.
/// - `delay = Some(d)`: simulates realistic upstream network latency.
///
/// The most recent forwarded query is kept so tests can inspect what was sent
/// upstream. Only one is kept so long benchmark runs do not accumulate memory.
pub struct FakeResolver {
    pub response: Vec<u8>,
    pub delay: Option<Duration>,
    last_request: Mutex<Option<Vec<u8>>>,
}

impl FakeResolver {
    pub fn instant(response: Vec<u8>) -> Arc<Self> {
        Arc::new(Self {
            response,
            delay: None,
            last_request: Mutex::default(),
        })
    }

    pub fn with_latency(response: Vec<u8>, delay: Duration) -> Arc<Self> {
        Arc::new(Self {
            response,
            delay: Some(delay),
            last_request: Mutex::default(),
        })
    }

    /// Returns the most recent forwarded query, if any.
    pub fn last_request(&self) -> Option<Vec<u8>> {
        self.last_request.lock().unwrap().clone()
    }
}

impl Resolve for FakeResolver {
    async fn forward(&self, request: &[u8]) -> ResolveResult {
        *self.last_request.lock().unwrap() = Some(request.to_vec());
        if let Some(d) = self.delay {
            tokio::time::sleep(d).await;
        }
        Ok(self.response.clone())
    }
}
