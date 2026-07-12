use axum::{
    Json,
    extract::FromRequestParts,
    http::{StatusCode, header, request::Parts},
};

use super::models::ErrorBody;
use crate::utils::logger::{LogLevel, LogRecord, Logger};

/// Implemented by Axum state types that carry an optional API key.
///
/// `AuthToken` is generic over any state that implements this trait so the
/// auth logic stays decoupled from the concrete store type.
pub trait ApiKeyProvider {
    /// Returns the configured bearer key, or `None` when auth is disabled.
    fn api_key(&self) -> Option<&str>;

    /// Returns the logger used to report rejected authentication attempts.
    fn logger(&self) -> &dyn Logger;
}

/// Zero-size marker type proving that the incoming request is authorized.
///
/// Declare this as a handler parameter to enforce authentication. Axum calls
/// `from_request_parts` before the handler body runs.
///
/// Behaviour:
/// - State has no key configured (`None`) → rejects all requests with `401`.
///   No token can match an absent key; omitting the key is not the same as
///   disabling auth.
/// - State has a key configured → requires `Authorization: Bearer <key>`.
///   Missing or wrong values are rejected with `401 Unauthorized`.
#[derive(Debug)]
pub struct AuthToken;

impl<S: ApiKeyProvider + Send + Sync> FromRequestParts<S> for AuthToken {
    type Rejection = (StatusCode, Json<ErrorBody>);

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        // Reject all requests when no key is configured - no token can match None.
        let Some(expected) = state.api_key() else {
            log_rejection(state.logger(), "auth_disabled");
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(ErrorBody::new("API key is not configured")),
            ));
        };

        let raw = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| {
                log_rejection(state.logger(), "missing_header");
                (
                    StatusCode::UNAUTHORIZED,
                    Json(ErrorBody::new("missing Authorization header")),
                )
            })?;

        // Accept only the "Bearer <token>" scheme.
        let token = raw.strip_prefix("Bearer ").ok_or_else(|| {
            log_rejection(state.logger(), "bad_scheme");
            (
                StatusCode::UNAUTHORIZED,
                Json(ErrorBody::new(
                    "Authorization header must use Bearer scheme",
                )),
            )
        })?;

        // Constant-time comparison to prevent timing-based token enumeration.
        if !constant_time_eq(token.as_bytes(), expected.as_bytes()) {
            log_rejection(state.logger(), "invalid_key");
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(ErrorBody::new("invalid API key")),
            ));
        }

        Ok(AuthToken)
    }
}

/// Reports a rejected authentication attempt. Never logs the submitted or
/// expected key/token value itself, only the reason for rejection.
fn log_rejection(logger: &dyn Logger, reason: &'static str) {
    logger.log(LogRecord::new(LogLevel::Warn, "authentication rejected").field("reason", reason));
}

/// Compares two byte slices in constant time (no early exit on mismatch).
///
/// Both slices are fully iterated even when lengths differ, so the wall-clock
/// time does not reveal how many bytes matched.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::http::Request;

    use super::*;
    use crate::utils::logger::{FieldValue, NoopLogger};

    // Minimal state stubs for AuthToken extraction tests.
    struct WithKey(&'static str);
    struct WithoutKey;

    impl ApiKeyProvider for WithKey {
        fn api_key(&self) -> Option<&str> {
            Some(self.0)
        }

        fn logger(&self) -> &dyn Logger {
            &NoopLogger
        }
    }

    impl ApiKeyProvider for WithoutKey {
        fn api_key(&self) -> Option<&str> {
            None
        }

        fn logger(&self) -> &dyn Logger {
            &NoopLogger
        }
    }

    /// Records every field of every logged record, so tests can assert on
    /// exactly what a rejection logged, including that no field ever carries
    /// the submitted or expected key/token value.
    #[derive(Default)]
    struct RecordingLogger {
        records: Mutex<Vec<LogRecord>>,
    }

    impl Logger for RecordingLogger {
        fn log(&self, record: LogRecord) {
            self.records.lock().unwrap().push(record);
        }

        fn min_level(&self) -> LogLevel {
            LogLevel::Debug
        }
    }

    struct WithKeyAndRecordingLogger {
        key: &'static str,
        logger: Arc<RecordingLogger>,
    }

    impl ApiKeyProvider for WithKeyAndRecordingLogger {
        fn api_key(&self) -> Option<&str> {
            Some(self.key)
        }

        fn logger(&self) -> &dyn Logger {
            self.logger.as_ref()
        }
    }

    struct WithoutKeyAndRecordingLogger {
        logger: Arc<RecordingLogger>,
    }

    impl ApiKeyProvider for WithoutKeyAndRecordingLogger {
        fn api_key(&self) -> Option<&str> {
            None
        }

        fn logger(&self) -> &dyn Logger {
            self.logger.as_ref()
        }
    }

    /// Returns the `reason` field of the sole record `logger` received, or
    /// `None` if it carries no such field.
    fn logged_reason(logger: &RecordingLogger) -> Option<String> {
        let records = logger.records.lock().unwrap();
        assert_eq!(records.len(), 1, "expected exactly one logged record");
        records[0].fields.iter().find_map(|(k, v)| {
            (*k == "reason").then(|| match v {
                FieldValue::Str(s) => s.clone(),
                _ => panic!("reason field must be a string"),
            })
        })
    }

    /// A record containing the literal token bytes anywhere (message or any
    /// field value) would defeat the whole point of `log_rejection`: an
    /// operator reading the log could recover a valid or attempted key.
    fn assert_token_never_logged(logger: &RecordingLogger, token: &str) {
        let records = logger.records.lock().unwrap();
        for record in records.iter() {
            assert!(
                !record.message.contains(token),
                "log message must never contain the token value"
            );
            for (_, v) in &record.fields {
                if let FieldValue::Str(s) = v {
                    assert!(
                        !s.contains(token),
                        "no logged field may contain the token value"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn rejection_logs_reason_but_never_the_submitted_token() {
        let logger = Arc::new(RecordingLogger::default());
        let state = WithKeyAndRecordingLogger {
            key: "correct-horse-battery-staple",
            logger: Arc::clone(&logger),
        };
        let req = Request::builder()
            .header(header::AUTHORIZATION, "Bearer wrong-guess-token")
            .body(())
            .unwrap();

        let result = extract(req, &state).await;

        assert_eq!(result.unwrap_err().0, StatusCode::UNAUTHORIZED);
        assert_eq!(logged_reason(&logger).as_deref(), Some("invalid_key"));
        assert_token_never_logged(&logger, "wrong-guess-token");
        assert_token_never_logged(&logger, "correct-horse-battery-staple");
    }

    #[tokio::test]
    async fn missing_header_rejection_logs_missing_header_reason() {
        let logger = Arc::new(RecordingLogger::default());
        let state = WithKeyAndRecordingLogger {
            key: "secret",
            logger: Arc::clone(&logger),
        };
        let req = Request::builder().body(()).unwrap();

        let _ = extract(req, &state).await.unwrap_err();

        assert_eq!(logged_reason(&logger).as_deref(), Some("missing_header"));
    }

    #[tokio::test]
    async fn bad_scheme_rejection_logs_bad_scheme_reason() {
        let logger = Arc::new(RecordingLogger::default());
        let state = WithKeyAndRecordingLogger {
            key: "secret",
            logger: Arc::clone(&logger),
        };
        let req = Request::builder()
            .header(header::AUTHORIZATION, "Basic secret")
            .body(())
            .unwrap();

        let _ = extract(req, &state).await.unwrap_err();

        assert_eq!(logged_reason(&logger).as_deref(), Some("bad_scheme"));
    }

    #[tokio::test]
    async fn auth_disabled_rejection_logs_auth_disabled_reason() {
        let logger = Arc::new(RecordingLogger::default());
        let state = WithoutKeyAndRecordingLogger {
            logger: Arc::clone(&logger),
        };
        let req = Request::builder().body(()).unwrap();

        let _ = extract(req, &state).await.unwrap_err();

        assert_eq!(logged_reason(&logger).as_deref(), Some("auth_disabled"));
    }

    async fn extract<S: ApiKeyProvider + Send + Sync>(
        req: Request<()>,
        state: &S,
    ) -> Result<AuthToken, (StatusCode, Json<ErrorBody>)> {
        let (mut parts, _) = req.into_parts();
        AuthToken::from_request_parts(&mut parts, state).await
    }

    #[tokio::test]
    async fn rejects_all_when_no_key_configured() {
        // No API key configured → every request must be rejected.
        let req = Request::builder().body(()).unwrap();
        let result = extract(req, &WithoutKey).await;
        assert_eq!(result.unwrap_err().0, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn rejects_all_when_no_key_configured_even_with_header() {
        // Even a well-formed Bearer token must not pass when no key is configured.
        let req = Request::builder()
            .header(header::AUTHORIZATION, "Bearer sometoken")
            .body(())
            .unwrap();
        let result = extract(req, &WithoutKey).await;
        assert_eq!(result.unwrap_err().0, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn accepts_correct_key() {
        let req = Request::builder()
            .header(header::AUTHORIZATION, "Bearer secret")
            .body(())
            .unwrap();
        assert!(extract(req, &WithKey("secret")).await.is_ok());
    }

    #[tokio::test]
    async fn rejects_wrong_key() {
        let req = Request::builder()
            .header(header::AUTHORIZATION, "Bearer wrong")
            .body(())
            .unwrap();
        assert_eq!(
            extract(req, &WithKey("secret")).await.unwrap_err().0,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn rejects_missing_header() {
        let req = Request::builder().body(()).unwrap();
        assert_eq!(
            extract(req, &WithKey("secret")).await.unwrap_err().0,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn rejects_non_bearer_scheme() {
        let req = Request::builder()
            .header(header::AUTHORIZATION, "Basic secret")
            .body(())
            .unwrap();
        assert_eq!(
            extract(req, &WithKey("secret")).await.unwrap_err().0,
            StatusCode::UNAUTHORIZED
        );
    }

    #[test]
    fn constant_time_eq_identical() {
        assert!(constant_time_eq(b"secret", b"secret"));
    }

    #[test]
    fn constant_time_eq_different_content() {
        assert!(!constant_time_eq(b"secret", b"SECRET"));
    }

    #[test]
    fn constant_time_eq_different_length() {
        assert!(!constant_time_eq(b"sec", b"secret"));
    }

    #[test]
    fn constant_time_eq_empty() {
        assert!(constant_time_eq(b"", b""));
    }
}
