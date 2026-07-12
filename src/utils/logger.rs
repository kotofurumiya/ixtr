mod async_logger;
mod component;
mod json;
mod noop_logger;
pub mod record;

pub use async_logger::AsyncLogger;
pub use component::ComponentLogger;
pub use json::JsonLogger;
pub use noop_logger::NoopLogger;
pub use record::{FieldValue, LogLevel, LogRecord};

/// A structured, object-safe logger.
///
/// Implementors provide `log` and `min_level`; the convenience methods
/// (`debug`, `info`, `warn`, `error`) are provided as default impls.
/// Use `log_lazy` (a free function in this module) for hot-path calls that
/// should skip record construction when the level is filtered.
pub trait Logger: Send + Sync + 'static {
    fn log(&self, record: LogRecord);

    /// Returns the minimum log level this logger will emit.
    ///
    /// Used by `log_lazy` to skip closure construction when the level is
    /// suppressed, avoiding expensive string formatting on hot paths.
    fn min_level(&self) -> LogLevel;

    fn debug(&self, message: &'static str) {
        self.log(LogRecord::new(LogLevel::Debug, message));
    }

    fn info(&self, message: &'static str) {
        self.log(LogRecord::new(LogLevel::Info, message));
    }

    fn warn(&self, message: &'static str) {
        self.log(LogRecord::new(LogLevel::Warn, message));
    }

    fn error(&self, message: &'static str) {
        self.log(LogRecord::new(LogLevel::Error, message));
    }
}

/// Logs a record lazily: the closure `f` is only called when `level >= logger.min_level()`.
///
/// Prefer this over `Logger::log` on hot paths where building the record is expensive.
/// A free function is required here because a trait method with `impl FnOnce` would break
/// dyn compatibility (the codebase uses `Arc<dyn Logger>` throughout).
pub fn log_lazy(logger: &dyn Logger, level: LogLevel, f: impl FnOnce() -> LogRecord) {
    if level >= logger.min_level() {
        logger.log(f());
    }
}
