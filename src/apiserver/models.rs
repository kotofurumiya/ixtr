use serde::{Deserialize, Deserializer, Serialize};

pub use crate::server::zone_registry::RecordContent;

use crate::dns::dns_message::MAX_TTL;

/// A DNS Resource Record Set: all records sharing the same (owner name, type).
///
/// `name` is zone-relative ("www", "@" for the apex).
/// `record_type` is the uppercase type string ("A", "AAAA", "MX", …).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RRset {
    pub name: String,
    pub record_type: String,
    /// DNS TTL as seen by resolvers, in seconds.
    pub ttl_client_secs: u32,
    pub records: Vec<RecordContent>,
}

/// Deserializes a client-facing TTL, rejecting values above [`MAX_TTL`].
///
/// A receiver treats a TTL with the top bit set as zero (RFC 2181 §8), so
/// accepting one here would publish records that resolvers do not cache at all.
fn dns_ttl<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u32, D::Error> {
    let ttl = u32::deserialize(deserializer)?;
    if ttl > MAX_TTL {
        return Err(serde::de::Error::custom(format!(
            "TTL {ttl} exceeds the DNS maximum of {MAX_TTL} (RFC 2181 §8)"
        )));
    }
    Ok(ttl)
}

/// Request body for `POST /api/v1/zones/{zone}/records/{name}/{type}`.
///
/// `ttl_client_secs` is written into the DNS wire record (what resolvers see).
/// Zone records have no server-side expiry; they persist until explicitly deleted.
#[derive(Debug, Deserialize)]
pub struct UpsertRRset {
    #[serde(deserialize_with = "dns_ttl")]
    pub ttl_client_secs: u32,
    pub records: Vec<RecordContent>,
}

/// Zone resource returned by zone endpoints.
#[derive(Debug, Clone, Serialize)]
pub struct ZoneResponse {
    /// FQDN without trailing dot (e.g. "example.com").
    pub name: String,
    pub rrsets: Vec<RRset>,
    pub services: Vec<ServiceResponse>,
}

/// Response body for `GET /api/v1/zones`.
#[derive(Debug, Serialize)]
pub struct ZoneList {
    pub zones: Vec<ZoneResponse>,
}

/// Response body for `GET /api/v1/zones/{zone}/records`.
#[derive(Debug, Serialize)]
pub struct RRsetList {
    pub rrsets: Vec<RRset>,
}

/// Response body for `GET /api/v1/services`.
#[derive(Debug, Serialize)]
pub struct ServiceList {
    pub services: Vec<ServiceResponse>,
}

/// Request body for `POST /zones`.
#[derive(Debug, Deserialize)]
pub struct CreateZone {
    /// FQDN without trailing dot (e.g. "example.com").
    pub name: String,
}

/// Health check probe status.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ProbeStatus {
    NotConfigured,
    Unknown,
    Success,
    Failed,
}

/// HTTP method used by an HTTP health check probe.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpMethod {
    Get,
    Head,
    Post,
}

/// The target and protocol for a health check probe.
///
/// The `type` field discriminates the variant in JSON (e.g. `"type": "tcp"`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HealthCheckProbe {
    /// Probe by opening a TCP connection to the given host and port.
    Tcp { host: String, port: u16 },
    /// Probe by sending an HTTP request and checking for a 2xx response.
    Http {
        url: String,
        method: Option<HttpMethod>,
    },
}

/// Shortest accepted interval between two runs of one health check probe.
///
/// The probe loop sleeps `interval_ms` after each run, so without a floor an
/// interval of zero would probe the target back to back for as long as the
/// instance stays registered. 100 ms still allows sub-second failover.
pub const MIN_PROBE_INTERVAL_MS: u32 = 100;

/// Deserializes a probe interval, rejecting values below [`MIN_PROBE_INTERVAL_MS`].
fn probe_interval<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u32, D::Error> {
    let interval = u32::deserialize(deserializer)?;
    if interval < MIN_PROBE_INTERVAL_MS {
        return Err(serde::de::Error::custom(format!(
            "interval_ms {interval} is below the minimum of {MIN_PROBE_INTERVAL_MS}"
        )));
    }
    Ok(interval)
}

/// Configuration for a server-initiated (pull) health check probe.
///
/// When present on a service registration, ixtr will periodically probe the
/// configured target.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HealthCheckConfig {
    pub probe: HealthCheckProbe,
    #[serde(deserialize_with = "probe_interval")]
    pub interval_ms: u32,
    pub timeout_ms: u32,
}

/// Which of the two probe slots (liveness or readiness) a result applies to.
#[derive(Debug, Clone, Copy)]
pub enum ProbeKind {
    Liveness,
    Readiness,
}

/// Request body for `POST /api/v1/zones/{zone}/services/{name}/instances` and
/// `POST /api/v1/zones/{zone}/services/{name}/instances/{instance_id}`.
///
/// `ip` is optional; when omitted the handler uses the client's remote address.
/// `health_check_liveness` and `health_check_readiness` configure pull-model probes.
/// When omitted, the existing probe configuration and status are preserved.
#[derive(Debug, Deserialize)]
pub struct RegisterInstanceBody {
    pub ttl_server_secs: u32,
    #[serde(deserialize_with = "dns_ttl")]
    pub ttl_client_secs: u32,
    pub ip: Option<String>,
    pub health_check_liveness: Option<HealthCheckConfig>,
    pub health_check_readiness: Option<HealthCheckConfig>,
}

/// One registered instance within a service group, as returned by the API.
#[derive(Debug, Clone, Serialize)]
pub struct InstanceResponse {
    pub instance_id: String,
    pub ip: String,
    pub record_type: String,
    pub ttl_server_secs: u32,
    pub ttl_client_secs: u32,
    /// Unix milliseconds of the most recent registration or renewal.
    pub last_renewed_at: u64,
    pub liveness: ProbeStatus,
    pub readiness: ProbeStatus,
    pub health_check_liveness: Option<HealthCheckConfig>,
    pub health_check_readiness: Option<HealthCheckConfig>,
}

/// A service group (one domain) with every instance currently registered under it.
#[derive(Debug, Clone, Serialize)]
pub struct ServiceResponse {
    pub name: String,
    pub zone: String,
    pub domain: String,
    pub instances: Vec<InstanceResponse>,
}

/// Standard error body returned on 4xx/5xx responses.
#[derive(Debug, Serialize)]
pub struct ErrorBody {
    pub error: String,
}

impl ErrorBody {
    pub fn new(msg: impl Into<String>) -> Self {
        Self { error: msg.into() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rrset_ttl_accepts_the_dns_maximum() {
        let body: UpsertRRset =
            serde_json::from_str(&format!(r#"{{"ttl_client_secs":{MAX_TTL},"records":[]}}"#))
                .unwrap();
        assert_eq!(body.ttl_client_secs, MAX_TTL);
    }

    #[test]
    fn rrset_ttl_above_the_dns_maximum_is_rejected() {
        let json = format!(r#"{{"ttl_client_secs":{},"records":[]}}"#, MAX_TTL + 1);
        assert!(serde_json::from_str::<UpsertRRset>(&json).is_err());
    }

    #[test]
    fn instance_ttl_above_the_dns_maximum_is_rejected() {
        let json = format!(
            r#"{{"ttl_server_secs":60,"ttl_client_secs":{}}}"#,
            MAX_TTL + 1
        );
        assert!(serde_json::from_str::<RegisterInstanceBody>(&json).is_err());

        let json = r#"{"ttl_server_secs":60,"ttl_client_secs":30}"#;
        assert!(serde_json::from_str::<RegisterInstanceBody>(json).is_ok());
    }

    fn health_check_json(interval_ms: u32) -> String {
        format!(
            r#"{{"probe":{{"type":"tcp","host":"127.0.0.1","port":80}},"interval_ms":{interval_ms},"timeout_ms":50}}"#
        )
    }

    #[test]
    fn health_check_accepts_the_minimum_interval() {
        let config: HealthCheckConfig =
            serde_json::from_str(&health_check_json(MIN_PROBE_INTERVAL_MS)).unwrap();
        assert_eq!(config.interval_ms, MIN_PROBE_INTERVAL_MS);
    }

    #[test]
    fn health_check_rejects_an_interval_below_the_minimum() {
        for interval in [0, MIN_PROBE_INTERVAL_MS - 1] {
            let err = serde_json::from_str::<HealthCheckConfig>(&health_check_json(interval))
                .unwrap_err();
            assert!(
                err.to_string().contains("below the minimum"),
                "interval {interval}: {err}"
            );
        }
    }
}
