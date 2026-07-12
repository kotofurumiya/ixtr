use serde::{Deserialize, Serialize};
use std::env;

use crate::utils::logger::LogLevel;

/// Configuration for the `ixtr service register` subcommand (service self-registration).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IxtrServiceConfig {
    pub log_level: LogLevel,

    /// Base URL of the Ixtr API server (e.g. "http://127.0.0.1:8853").
    /// None means unset; the registrar must reject this before making any requests.
    pub api_url: Option<String>,
    /// Optional bearer token for API authentication. None disables authentication.
    pub api_key: Option<String>,

    /// Zone-relative name of the service to register (e.g. "my-api", "web-frontend", or "@" for the zone apex).
    pub name: String,
    /// Zone this service registers into (e.g. "internal.example.com").
    /// The registered domain is derived as `{name}.{zone}` (or just `zone` when `name` is "@").
    pub zone: String,
    /// Identifier for this registrant within the service group. `None` means the
    /// server generates one on first registration; subsequent renewals must reuse
    /// the same id (the client resolves and caches it once per process run).
    pub instance_id: Option<String>,

    /// How often to re-register the service, in milliseconds.
    /// Should be well below `ttl_server_secs` so the entry never expires under normal operation.
    pub register_interval_ms: u64,
    /// Server-side TTL: how long the server retains this entry before considering it stale, in seconds.
    pub ttl_server_secs: u32,
    /// Client-side TTL: the DNS TTL returned to resolvers, in seconds.
    pub ttl_client_secs: u32,
}

impl Default for IxtrServiceConfig {
    /// Returns a neutral default configuration, independent of the environment.
    /// Use [`IxtrServiceConfig::from_env`] to load values from environment variables.
    fn default() -> Self {
        Self {
            log_level: LogLevel::Info,
            api_url: None,
            api_key: None,
            name: String::new(),
            zone: String::new(),
            instance_id: None,
            register_interval_ms: 30_000,
            ttl_server_secs: 60,
            ttl_client_secs: 30,
        }
    }
}

impl IxtrServiceConfig {
    /// Builds a configuration by overlaying environment variables onto the defaults.
    /// Variables are prefixed with `IXTR_`; unset variables fall back to [`Default`] values.
    pub fn from_env() -> Self {
        let defaults = Self::default();

        Self {
            log_level: env::var("IXTR_LOG_LEVEL")
                .ok()
                .and_then(|l| match l.to_lowercase().as_str() {
                    "debug" => Some(LogLevel::Debug),
                    "info" => Some(LogLevel::Info),
                    "warn" => Some(LogLevel::Warn),
                    "error" => Some(LogLevel::Error),
                    _ => None,
                })
                .unwrap_or(defaults.log_level),

            api_url: env::var("IXTR_API_URL").ok().filter(|v| !v.is_empty()),
            api_key: env::var("IXTR_API_KEY").ok().filter(|v| !v.is_empty()),

            name: env::var("IXTR_SERVICE_NAME").unwrap_or(defaults.name),
            zone: env::var("IXTR_SERVICE_ZONE").unwrap_or(defaults.zone),
            instance_id: env::var("IXTR_INSTANCE_ID").ok().filter(|v| !v.is_empty()),

            register_interval_ms: env::var("IXTR_INTERVAL_MS")
                .ok()
                .and_then(|v| parse_positive(&v, "IXTR_INTERVAL_MS", defaults.register_interval_ms))
                .unwrap_or(defaults.register_interval_ms),

            ttl_server_secs: env::var("IXTR_TTL_SERVER_SECS")
                .ok()
                .and_then(|v| parse_positive(&v, "IXTR_TTL_SERVER_SECS", defaults.ttl_server_secs))
                .unwrap_or(defaults.ttl_server_secs),

            ttl_client_secs: env::var("IXTR_TTL_CLIENT_SECS")
                .ok()
                .and_then(|v| parse_positive(&v, "IXTR_TTL_CLIENT_SECS", defaults.ttl_client_secs))
                .unwrap_or(defaults.ttl_client_secs),
        }
    }

    pub fn with_log_level(mut self, level: LogLevel) -> Self {
        self.log_level = level;
        self
    }

    pub fn with_api_url(mut self, url: impl Into<String>) -> Self {
        self.api_url = Some(url.into());
        self
    }

    pub fn with_api_key(mut self, key: Option<String>) -> Self {
        self.api_key = key;
        self
    }

    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    pub fn with_zone(mut self, zone: impl Into<String>) -> Self {
        self.zone = zone.into();
        self
    }

    pub fn with_instance_id(mut self, instance_id: Option<String>) -> Self {
        self.instance_id = instance_id;
        self
    }

    pub fn with_register_interval_ms(mut self, ms: u64) -> Self {
        self.register_interval_ms = ms;
        self
    }

    pub fn with_ttl_server_secs(mut self, secs: u32) -> Self {
        self.ttl_server_secs = secs;
        self
    }

    pub fn with_ttl_client_secs(mut self, secs: u32) -> Self {
        self.ttl_client_secs = secs;
        self
    }
}

fn parse_positive<T>(s: &str, var: &str, default: T) -> Option<T>
where
    T: std::str::FromStr + PartialOrd + Default + std::fmt::Display,
{
    match s.parse::<T>() {
        Ok(n) if n > T::default() => Some(n),
        Ok(_) => {
            eprintln!("warning: {var}=0 must be > 0, using default {default}");
            None
        }
        Err(_) => {
            eprintln!("warning: {var}={s:?} is not a valid integer, using default {default}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_var<F: FnOnce()>(key: &str, val: &str, f: F) {
        let prev = env::var(key).ok();
        unsafe { env::set_var(key, val) };
        f();
        match prev {
            Some(v) => unsafe { env::set_var(key, v) },
            None => unsafe { env::remove_var(key) },
        }
    }

    #[test]
    fn default_returns_hardcoded_values() {
        let c = IxtrServiceConfig::default();
        assert_eq!(c.log_level, LogLevel::Info);
        assert!(c.api_url.is_none());
        assert!(c.api_key.is_none());
        assert_eq!(c.name, "");
        assert_eq!(c.zone, "");
        assert!(c.instance_id.is_none());
        assert_eq!(c.register_interval_ms, 30_000);
        assert_eq!(c.ttl_server_secs, 60);
        assert_eq!(c.ttl_client_secs, 30);
    }

    #[test]
    fn builder_overrides_individual_fields() {
        let c = IxtrServiceConfig::default()
            .with_api_url("http://10.0.0.1:8853")
            .with_api_key(Some("secret".to_string()))
            .with_name("my-api")
            .with_zone("internal.example.com")
            .with_instance_id(Some("i1".to_string()))
            .with_register_interval_ms(10_000)
            .with_ttl_server_secs(120)
            .with_ttl_client_secs(60);

        assert_eq!(c.api_url.as_deref(), Some("http://10.0.0.1:8853"));
        assert_eq!(c.api_key.as_deref(), Some("secret"));
        assert_eq!(c.name, "my-api");
        assert_eq!(c.zone, "internal.example.com");
        assert_eq!(c.instance_id.as_deref(), Some("i1"));
        assert_eq!(c.register_interval_ms, 10_000);
        assert_eq!(c.ttl_server_secs, 120);
        assert_eq!(c.ttl_client_secs, 60);
    }

    #[test]
    fn from_env_reads_name_and_zone() {
        with_var("IXTR_SERVICE_NAME", "web-frontend", || {
            assert_eq!(IxtrServiceConfig::from_env().name, "web-frontend");
        });
        with_var("IXTR_SERVICE_ZONE", "internal.example.com", || {
            assert_eq!(IxtrServiceConfig::from_env().zone, "internal.example.com");
        });
    }

    #[test]
    fn from_env_reads_ttl_secs() {
        with_var("IXTR_TTL_SERVER_SECS", "120", || {
            assert_eq!(IxtrServiceConfig::from_env().ttl_server_secs, 120);
        });
        with_var("IXTR_TTL_CLIENT_SECS", "60", || {
            assert_eq!(IxtrServiceConfig::from_env().ttl_client_secs, 60);
        });
        with_var("IXTR_TTL_SERVER_SECS", "0", || {
            assert_eq!(
                IxtrServiceConfig::from_env().ttl_server_secs,
                IxtrServiceConfig::default().ttl_server_secs
            );
        });
    }

    #[test]
    fn from_env_empty_string_treated_as_unset() {
        with_var("IXTR_API_URL", "", || {
            assert!(IxtrServiceConfig::from_env().api_url.is_none());
        });
        with_var("IXTR_API_KEY", "", || {
            assert!(IxtrServiceConfig::from_env().api_key.is_none());
        });
    }
}
