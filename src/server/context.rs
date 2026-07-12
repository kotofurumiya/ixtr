use std::sync::Arc;

use crate::utils::logger::Logger;
use crate::utils::metrics::MetricsHandle;

/// Application-level cross-cutting context shared across all components.
///
/// Cheap to clone: all fields are Arc-wrapped or cheap-clone.
#[derive(Clone)]
pub struct AppContext {
    pub logger: Arc<dyn Logger>,
    /// Absent when metrics collection is disabled; every read site must check
    /// for `None` rather than assume collection is always on.
    pub metrics: Option<MetricsHandle>,
}

impl AppContext {
    pub fn new(logger: Arc<dyn Logger>) -> Self {
        Self {
            logger,
            metrics: None,
        }
    }

    /// Attaches a metrics handle.
    ///
    /// Not part of `new`: constructing a [`MetricsRegistry`](crate::utils::metrics::MetricsRegistry)
    /// requires an active tokio runtime, which callers of `new` cannot always
    /// guarantee, so the handle is injected explicitly once one exists.
    pub fn with_metrics(mut self, metrics: MetricsHandle) -> Self {
        self.metrics = Some(metrics);
        self
    }
}
