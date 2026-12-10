use std::sync::Arc;
use std::time::Duration;

use reqwest::{Client, header};
use serde::Serialize;
use tokio::signal::unix::{SignalKind, signal};

use crate::config::service_config::IxtrServiceConfig;
use crate::utils::backoff::ExponentialBackoff;
use crate::utils::instance_id::generate_instance_id;
use crate::utils::logger::{JsonLogger, LogLevel, LogRecord, Logger};
use crate::utils::time::RealClock;

/// Wait before retrying after transient failures: 1 s, doubling per
/// consecutive failure, up to 5 minutes.
const RETRY_BACKOFF: ExponentialBackoff =
    ExponentialBackoff::new(Duration::from_secs(1), Duration::from_secs(300));

#[derive(Serialize)]
struct RegisterBody {
    ttl_server_secs: u32,
    ttl_client_secs: u32,
}

enum AttemptResult {
    Success,
    // Explicit wait duration from a Retry-After response header (ms).
    RetryAfter(u64),
    // Network-level failure; message is logged and caller applies exponential backoff.
    NetworkError(String),
    // Transient server-side failure with no explicit retry hint; caller applies exponential backoff.
    Backoff,
    // 4xx response: bad request or auth failure; fixing config is required before retrying.
    ClientError(String),
}

pub fn run(once: bool) -> Result<(), Box<dyn std::error::Error>> {
    run_with_config(IxtrServiceConfig::from_env(), once)
}

/// Runs the service registrar with an explicit configuration instead of reading from the environment.
///
/// Intended for integration tests that need to drive the client against a live server
/// without polluting environment variables. Behaves identically to `run`.
pub fn run_with_config(
    config: IxtrServiceConfig,
    once: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    validate(&config)?;

    let logger = Arc::new(JsonLogger::new(
        std::io::stderr(),
        Arc::new(RealClock),
        config.log_level,
    ));

    let logger: Arc<dyn Logger> = logger;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(event_loop(config, once, logger))
}

fn validate(config: &IxtrServiceConfig) -> Result<(), Box<dyn std::error::Error>> {
    if config.api_url.is_none() {
        return Err("IXTR_API_URL is required".into());
    }
    if config.name.is_empty() {
        return Err("IXTR_SERVICE_NAME is required".into());
    }
    if config.zone.is_empty() {
        return Err("IXTR_SERVICE_ZONE is required".into());
    }
    Ok(())
}

async fn event_loop(
    config: IxtrServiceConfig,
    once: bool,
    logger: Arc<dyn Logger>,
) -> Result<(), Box<dyn std::error::Error>> {
    let client = Client::new();
    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigterm = signal(SignalKind::terminate())?;
    // Transient failures since the last success; selects the backoff delay.
    let mut consecutive_failures: u32 = 0;

    // Resolved once and reused for every renewal in this process run: renewals
    // must reuse the same instance_id so they update the same registry entry
    // instead of accumulating a new one on every attempt.
    let instance_id = config
        .instance_id
        .clone()
        .unwrap_or_else(generate_instance_id);

    loop {
        let outcome = tokio::select! {
            o = attempt(&client, &config, &instance_id) => o,
            _ = sigint.recv() => return Ok(()),
            _ = sigterm.recv() => return Ok(()),
        };

        // Each arm either returns early or produces the duration to sleep before the next attempt.
        let sleep = match outcome {
            AttemptResult::Success => {
                // Reset backoff on success so the next transient failure starts fresh.
                consecutive_failures = 0;
                if once {
                    return Ok(());
                }
                Duration::from_millis(config.register_interval_ms)
            }
            AttemptResult::ClientError(msg) => return Err(msg.into()),
            AttemptResult::RetryAfter(wait_ms) => {
                if once {
                    return Err(format!(
                        "registration failed; server requested retry after {wait_ms}ms"
                    )
                    .into());
                }
                logger.log(
                    LogRecord::new(
                        LogLevel::Warn,
                        "registration failed, retrying (Retry-After)",
                    )
                    .field("wait_ms", wait_ms as i64),
                );
                Duration::from_millis(wait_ms)
            }
            AttemptResult::NetworkError(msg) => {
                if once {
                    return Err(format!("network error: {msg}").into());
                }
                consecutive_failures = consecutive_failures.saturating_add(1);
                let wait = RETRY_BACKOFF.delay(consecutive_failures);
                logger.log(
                    LogRecord::new(LogLevel::Warn, "network error, retrying (backoff)")
                        .field("error", msg)
                        .field("wait_ms", wait.as_millis() as i64),
                );
                wait
            }
            AttemptResult::Backoff => {
                if once {
                    return Err("registration failed".into());
                }
                consecutive_failures = consecutive_failures.saturating_add(1);
                let wait = RETRY_BACKOFF.delay(consecutive_failures);
                logger.log(
                    LogRecord::new(LogLevel::Warn, "registration failed, retrying (backoff)")
                        .field("wait_ms", wait.as_millis() as i64),
                );
                wait
            }
        };

        tokio::select! {
            _ = tokio::time::sleep(sleep) => {}
            _ = sigint.recv() => return Ok(()),
            _ = sigterm.recv() => return Ok(()),
        }
    }
}

async fn attempt(client: &Client, config: &IxtrServiceConfig, instance_id: &str) -> AttemptResult {
    let url = format!(
        "{}/api/v1/zones/{}/services/{}/instances/{}",
        config.api_url.as_deref().unwrap(),
        config.zone,
        config.name,
        instance_id,
    );
    let body = RegisterBody {
        ttl_server_secs: config.ttl_server_secs,
        ttl_client_secs: config.ttl_client_secs,
    };

    let mut req = client.post(&url).json(&body);
    if let Some(key) = &config.api_key {
        req = req.bearer_auth(key);
    }

    let res = match req.send().await {
        Ok(r) => r,
        Err(e) => {
            // Network errors are transient; surface the message and let the caller backoff.
            return AttemptResult::NetworkError(e.to_string());
        }
    };

    let status = res.status();

    if status.is_success() {
        return AttemptResult::Success;
    }

    // 4xx - bad request or auth failure; retrying without fixing the config won't help.
    if status.is_client_error() {
        return AttemptResult::ClientError(format!("server rejected registration: {status}"));
    }

    // 5xx or unexpected status - honour Retry-After if present, otherwise backoff.
    if let Some(secs) = parse_retry_after(res.headers()) {
        return AttemptResult::RetryAfter(secs * 1_000);
    }

    AttemptResult::Backoff
}

// Parse the Retry-After header as delta-seconds (integer form only).
fn parse_retry_after(headers: &reqwest::header::HeaderMap) -> Option<u64> {
    headers
        .get(header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()
}
