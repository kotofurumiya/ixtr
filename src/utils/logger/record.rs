use std::borrow::Cow;

use serde_json::{Value, json};

use crate::utils::time::Clock;

pub enum FieldValue {
    Str(String),
    Int(i64),
    Float(f64),
    Bool(bool),
}

impl From<&str> for FieldValue {
    fn from(s: &str) -> Self {
        FieldValue::Str(s.to_owned())
    }
}

impl From<String> for FieldValue {
    fn from(s: String) -> Self {
        FieldValue::Str(s)
    }
}

impl From<i64> for FieldValue {
    fn from(i: i64) -> Self {
        FieldValue::Int(i)
    }
}

impl From<f64> for FieldValue {
    fn from(f: f64) -> Self {
        FieldValue::Float(f)
    }
}

impl From<bool> for FieldValue {
    fn from(b: bool) -> Self {
        FieldValue::Bool(b)
    }
}

impl From<FieldValue> for Value {
    fn from(v: FieldValue) -> Self {
        match v {
            FieldValue::Str(s) => json!(s),
            FieldValue::Int(i) => json!(i),
            // NaN and infinity are not valid JSON; emit null to keep output parseable.
            FieldValue::Float(f) => {
                if f.is_finite() {
                    json!(f)
                } else {
                    Value::Null
                }
            }
            FieldValue::Bool(b) => json!(b),
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
}

impl LogLevel {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            LogLevel::Debug => "debug",
            LogLevel::Info => "info",
            LogLevel::Warn => "warn",
            LogLevel::Error => "error",
        }
    }
}

/// A single log entry built via a fluent API.
///
/// `timestamp` starts unset. Each `Logger` a record passes through stamps it
/// with its own clock only if it is still unset, so the first `log` call in
/// a chain (e.g. an `AsyncLogger` in front of a `JsonLogger`) is the one
/// whose clock reading wins, rather than whichever logger happens to
/// perform the write.
pub struct LogRecord {
    pub level: LogLevel,
    /// Static string avoids allocation for literal messages; owned string for dynamic ones.
    pub message: Cow<'static, str>,
    /// All field keys are static string literals; values may be dynamic.
    pub fields: Vec<(&'static str, FieldValue)>,
    pub timestamp: Option<u64>,
}

impl LogRecord {
    pub fn new(level: LogLevel, message: impl Into<Cow<'static, str>>) -> Self {
        Self {
            level,
            message: message.into(),
            fields: Vec::new(),
            timestamp: None,
        }
    }

    pub fn field(mut self, key: &'static str, val: impl Into<FieldValue>) -> Self {
        self.fields.push((key, val.into()));
        self
    }

    /// Stamps this record with `clock`'s current time unless a Logger
    /// earlier in the chain already did, and returns the resulting value.
    pub fn stamp_timestamp(&mut self, clock: &dyn Clock) -> u64 {
        *self
            .timestamp
            .get_or_insert_with(|| clock.now_unix_millis())
    }
}
