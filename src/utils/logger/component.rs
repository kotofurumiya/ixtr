use std::sync::Arc;

use super::{LogLevel, LogRecord, Logger};

/// Wraps a [`Logger`] and stamps every record with a fixed `component` field,
/// so log output from different subsystems sharing one sink (e.g. the DNS
/// engine and the HTTP management API) can be told apart without threading
/// the field through every call site.
pub struct ComponentLogger {
    inner: Arc<dyn Logger>,
    component: &'static str,
}

impl ComponentLogger {
    pub fn new(inner: Arc<dyn Logger>, component: &'static str) -> Self {
        Self { inner, component }
    }
}

impl Logger for ComponentLogger {
    fn log(&self, record: LogRecord) {
        self.inner.log(record.field("component", self.component));
    }

    fn min_level(&self) -> LogLevel {
        self.inner.min_level()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::utils::logger::FieldValue;

    struct RecordingLogger {
        received: Arc<Mutex<Vec<LogRecord>>>,
        min_level: LogLevel,
    }

    impl Logger for RecordingLogger {
        fn log(&self, record: LogRecord) {
            self.received.lock().unwrap().push(record);
        }

        fn min_level(&self) -> LogLevel {
            self.min_level
        }
    }

    #[test]
    fn stamps_component_field_on_every_record() {
        let received = Arc::new(Mutex::new(Vec::new()));
        let inner: Arc<dyn Logger> = Arc::new(RecordingLogger {
            received: Arc::clone(&received),
            min_level: LogLevel::Debug,
        });
        let logger = ComponentLogger::new(inner, "dns");

        logger.info("hello");

        let received = received.lock().unwrap();
        assert_eq!(received.len(), 1);
        assert!(
            received[0]
                .fields
                .iter()
                .any(|(k, v)| *k == "component" && matches!(v, FieldValue::Str(s) if s == "dns"))
        );
    }

    #[test]
    fn min_level_forwards_to_inner() {
        let inner: Arc<dyn Logger> = Arc::new(RecordingLogger {
            received: Arc::new(Mutex::new(Vec::new())),
            min_level: LogLevel::Warn,
        });
        let logger = ComponentLogger::new(inner, "http");

        assert_eq!(logger.min_level(), LogLevel::Warn);
    }
}
