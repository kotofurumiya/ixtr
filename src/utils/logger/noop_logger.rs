use super::{LogLevel, LogRecord, Logger};

/// A logger that discards all records without performing any I/O.
///
/// Use this in benchmarks, tests, or any context where log output is not needed
/// and adding I/O overhead to measurements would be misleading.
pub struct NoopLogger;

impl Logger for NoopLogger {
    fn log(&self, _record: LogRecord) {}

    fn min_level(&self) -> LogLevel {
        // Error is the highest standard level; log_lazy skips Debug/Info/Warn closures.
        LogLevel::Error
    }
}
