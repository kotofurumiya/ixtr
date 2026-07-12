use std::io::Write;
use std::sync::{Arc, Mutex};

use chrono::DateTime;
use serde_json::{Map, Value, json};

use crate::utils::time::{Clock, RealClock};

use super::Logger;
use super::record::{LogLevel, LogRecord};

pub struct JsonLogger<W: Write + Send + 'static, C: Clock = RealClock> {
    writer: Mutex<W>,
    clock: Arc<C>,
    min_level: LogLevel,
}

impl<W: Write + Send + 'static> JsonLogger<W, RealClock> {
    pub fn new(writer: W, clock: Arc<RealClock>, min_level: LogLevel) -> Self {
        Self {
            writer: Mutex::new(writer),
            clock,
            min_level,
        }
    }
}

impl<W: Write + Send + 'static, C: Clock> JsonLogger<W, C> {
    pub fn with_clock(writer: W, clock: Arc<C>, min_level: LogLevel) -> Self {
        Self {
            writer: Mutex::new(writer),
            clock,
            min_level,
        }
    }

    /// Consumes the logger and returns the underlying writer.
    ///
    /// Useful in tests to inspect the output after logging.
    pub fn into_writer(self) -> W {
        self.writer.into_inner().unwrap()
    }
}

impl<W: Write + Send + 'static, C: Clock> Logger for JsonLogger<W, C> {
    fn log(&self, mut record: LogRecord) {
        // Skip records below the configured minimum level.
        if record.level < self.min_level {
            return;
        }

        // Stamp with this logger's clock only if an earlier logger in the
        // chain (e.g. an AsyncLogger in front of this one) hasn't already.
        let ts = unix_millis_to_iso(record.stamp_timestamp(&*self.clock));

        // Build a JSON object with fixed keys first, followed by caller fields.
        let mut map = Map::new();
        map.insert("timestamp".into(), json!(ts));
        map.insert("level".into(), json!(record.level.as_str()));
        map.insert("msg".into(), json!(record.message.as_ref()));
        for (k, v) in record.fields {
            // Field keys are &'static str; Map requires String keys.
            map.insert(k.to_string(), Value::from(v));
        }

        let line = serde_json::to_string(&Value::Object(map)).unwrap_or_default();

        // Recover from a poisoned lock rather than panicking inside a log call.
        let mut w = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        let _ = writeln!(w, "{line}");
    }

    fn min_level(&self) -> super::LogLevel {
        self.min_level
    }
}

/// Converts Unix epoch milliseconds to an ISO 8601 string with millisecond precision.
///
/// Returns a fallback string on overflow (ms > i64::MAX), which cannot occur in practice.
fn unix_millis_to_iso(ms: u64) -> String {
    match DateTime::from_timestamp_millis(ms as i64) {
        Some(dt) => dt.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
        None => "1970-01-01T00:00:00.000Z".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::time::FakeClock;
    use std::sync::Arc;

    fn make_logger(clock: Arc<FakeClock>, min_level: LogLevel) -> JsonLogger<Vec<u8>, FakeClock> {
        JsonLogger::with_clock(Vec::new(), clock, min_level)
    }

    fn default_clock() -> Arc<FakeClock> {
        Arc::new(FakeClock::new(0))
    }

    fn output(logger: JsonLogger<Vec<u8>, FakeClock>) -> String {
        String::from_utf8(logger.into_writer()).unwrap()
    }

    #[test]
    fn json_output_contains_level_and_message() {
        let logger = make_logger(default_clock(), LogLevel::Debug);
        logger.log(LogRecord::new(LogLevel::Info, "hello world"));
        let out = output(logger);
        assert!(out.contains(r#""level":"info""#), "got: {out}");
        assert!(out.contains(r#""msg":"hello world""#), "got: {out}");
    }

    #[test]
    fn records_below_min_level_are_suppressed() {
        let logger = make_logger(default_clock(), LogLevel::Warn);
        logger.info("suppressed");
        assert!(output(logger).is_empty());
    }

    #[test]
    fn str_field_appears_in_output() {
        let logger = make_logger(default_clock(), LogLevel::Debug);
        logger.log(LogRecord::new(LogLevel::Info, "q").field("peer", "127.0.0.1"));
        let out = output(logger);
        assert!(out.contains(r#""peer":"127.0.0.1""#), "got: {out}");
    }

    #[test]
    fn int_field_appears_in_output() {
        let logger = make_logger(default_clock(), LogLevel::Debug);
        logger.log(LogRecord::new(LogLevel::Info, "q").field("port", 1553));
        let out = output(logger);
        assert!(out.contains(r#""port":1553"#), "got: {out}");
    }

    #[test]
    fn bool_field_appears_in_output() {
        let logger = make_logger(default_clock(), LogLevel::Debug);
        logger.log(LogRecord::new(LogLevel::Info, "q").field("cached", false));
        let out = output(logger);
        assert!(out.contains(r#""cached":false"#), "got: {out}");
    }

    #[test]
    fn float_nan_serializes_as_null() {
        let logger = make_logger(default_clock(), LogLevel::Debug);
        logger.log(LogRecord::new(LogLevel::Info, "q").field("ratio", f64::NAN));
        let out = output(logger);
        assert!(out.contains(r#""ratio":null"#), "got: {out}");
    }

    #[test]
    fn message_with_quotes_is_json_escaped() {
        let logger = make_logger(default_clock(), LogLevel::Debug);
        logger.info(r#"say "hello""#);
        let out = output(logger);
        assert!(out.contains(r#"say \"hello\""#), "got: {out}");
    }

    #[test]
    fn each_record_is_newline_terminated() {
        let logger = make_logger(default_clock(), LogLevel::Debug);
        logger.info("first");
        logger.info("second");
        assert_eq!(output(logger).lines().count(), 2);
    }

    #[test]
    fn timestamp_is_written_as_iso8601() {
        let clock = default_clock();
        // Capture expected millis before creating the logger; FakeClock is frozen so they match.
        let expected = unix_millis_to_iso(clock.now_unix_millis());
        let logger = make_logger(clock, LogLevel::Debug);
        logger.log(LogRecord::new(LogLevel::Info, "ts test"));
        let out = output(logger);
        assert!(
            out.contains(&format!(r#""timestamp":"{expected}""#)),
            "timestamp must be ISO 8601; got: {out}"
        );
    }
}
