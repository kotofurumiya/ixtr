use std::sync::Arc;
use std::time::Duration;

use super::Resolve;
use crate::dns::resolver::ResolveResult;

/// A fake resolver that returns a pre-built response after an optional delay.
///
/// - `delay = None`: zero overhead, suitable for benchmarking the cache-miss forwarding path.
/// - `delay = Some(d)`: simulates realistic upstream network latency.
pub struct FakeResolver {
    pub response: Vec<u8>,
    pub delay: Option<Duration>,
}

impl FakeResolver {
    pub fn instant(response: Vec<u8>) -> Arc<Self> {
        Arc::new(Self {
            response,
            delay: None,
        })
    }

    pub fn with_latency(response: Vec<u8>, delay: Duration) -> Arc<Self> {
        Arc::new(Self {
            response,
            delay: Some(delay),
        })
    }
}

impl Resolve for FakeResolver {
    async fn forward(&self, _request: &[u8]) -> ResolveResult {
        if let Some(d) = self.delay {
            tokio::time::sleep(d).await;
        }
        Ok(self.response.clone())
    }
}
