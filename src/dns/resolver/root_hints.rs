// Manages root name server addresses used as the starting point for iterative resolution.
//
// The store holds the current address set. It is filled from a hints file at
// startup and then kept current by RFC 9609 priming, which asks a root server
// for the live root NS RRset. IterativeResolver only reads the set, so it stays
// free of loading and refresh concerns.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use rand::seq::SliceRandom;
use tokio::sync::watch;

use crate::dns::dns_message::{DnsMessage, Domain, RecordType, ResponseCode};
use crate::dns::zone::ZoneFile;
use crate::utils::backoff::ExponentialBackoff;
use crate::utils::logger::{LogLevel, LogRecord, Logger};

use super::iterative::build_iterative_query;
use super::transport::DnsTransport;

/// Shortest wait before priming again after a success.
///
/// Bounds the refresh rate when a root server answers with a tiny TTL.
const MIN_REPRIME_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// Longest wait before priming again after a success.
///
/// The root NS RRset carries a six-day TTL; this cap keeps a forged huge TTL
/// from pinning one answer for the life of the process.
const MAX_REPRIME_INTERVAL: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// Wait before retrying after consecutive priming failures.
const PRIMING_RETRY: ExponentialBackoff =
    ExponentialBackoff::new(Duration::from_secs(30), Duration::from_secs(60 * 60));

/// Errors produced when loading or refreshing root hints.
#[derive(Debug, thiserror::Error)]
pub enum RootHintError {
    #[error("zone file error: {0}")]
    Zone(#[from] crate::dns::zone::ZoneError),
    #[error("source contains no usable A/AAAA records")]
    NoAddresses,
    #[error("priming query failed: {0}")]
    PrimingFailed(String),
}

/// Stores the current set of root name server addresses.
///
/// Reads in the hot resolution path are lock-based and synchronous; writes occur only
/// during `load` or `prime`, which happen infrequently.
pub struct RootHintStore {
    addrs: RwLock<Vec<SocketAddr>>,
}

impl Default for RootHintStore {
    fn default() -> Self {
        Self::new()
    }
}

impl RootHintStore {
    /// Creates a store with an empty address list.
    ///
    /// Call `load` to populate before use.
    pub fn new() -> Self {
        Self {
            addrs: RwLock::new(Vec::new()),
        }
    }

    /// Loads root server addresses from a file path or HTTP(S) URL in RFC 1035 zone
    /// file format. Extracts A and AAAA records and replaces the current address list.
    ///
    /// Pass a path like `/etc/named.root` or a URL like
    /// `https://www.internic.net/domain/named.root`.
    pub async fn load(&self, source: &str) -> Result<(), RootHintError> {
        // The published hints file (named.root) has no $ORIGIN line; its
        // names are all absolute, and the root is the only sensible origin.
        let origin = Some(Domain::new("."));
        let zone = if source.starts_with("http://") || source.starts_with("https://") {
            ZoneFile::from_url(source, origin).await?
        } else {
            ZoneFile::from_file(source, origin)?
        };

        let addrs = extract_addrs(&zone);
        if addrs.is_empty() {
            return Err(RootHintError::NoAddresses);
        }
        *self.addrs.write().unwrap() = addrs;
        Ok(())
    }

    /// Returns a snapshot of the current root server addresses.
    ///
    /// Called on the hot resolution path; synchronous to avoid async overhead.
    pub fn addrs(&self) -> Vec<SocketAddr> {
        self.addrs.read().unwrap().clone()
    }

    /// RFC 9609 priming: replaces the address list with the root servers named
    /// in a live `. NS` answer.
    ///
    /// Current hint addresses are tried in random order until one returns a
    /// usable answer. The addresses come from the glue in that answer; root
    /// server names without glue are skipped. On success, returns the TTL of
    /// the root NS RRset. On failure, the current addresses are kept.
    ///
    /// RFC 9609 §3: https://datatracker.ietf.org/doc/html/rfc9609#section-3
    pub async fn prime(&self, transport: &DnsTransport) -> Result<Duration, RootHintError> {
        let query =
            build_iterative_query(".", RecordType::NS).expect("the root name always encodes");

        let mut hints = self.addrs();
        hints.shuffle(&mut rand::rng());

        let mut last_err = RootHintError::NoAddresses;
        for hint in hints {
            let primed = match transport.exchange(&query, hint).await {
                Ok(response) => parse_priming_response(&response),
                Err(e) => Err(RootHintError::PrimingFailed(format!("{hint}: {e}"))),
            };
            match primed {
                Ok((addrs, ttl)) => {
                    *self.addrs.write().unwrap() = addrs;
                    return Ok(ttl);
                }
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    /// Primes now, then again whenever the root NS RRset expires, until
    /// `shutdown` fires.
    ///
    /// Each outcome is logged. A failure is retried with backoff, and the
    /// addresses in use stay unchanged until a priming attempt succeeds, so
    /// resolution keeps working from the hints meanwhile.
    pub async fn keep_primed(
        &self,
        transport: DnsTransport,
        logger: Arc<dyn Logger>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let mut failures = 0u32;
        loop {
            let wait = match self.prime(&transport).await {
                Ok(ttl) => {
                    failures = 0;
                    let wait = reprime_interval(ttl);
                    logger.log(
                        LogRecord::new(LogLevel::Info, "primed root hints")
                            .field("root_servers", self.addrs().len() as i64)
                            .field("next_priming_secs", wait.as_secs() as i64),
                    );
                    wait
                }
                Err(e) => {
                    failures = failures.saturating_add(1);
                    let wait = PRIMING_RETRY.delay(failures);
                    logger.log(
                        LogRecord::new(
                            LogLevel::Warn,
                            "root priming failed; keeping current root hints",
                        )
                        .field("error", e.to_string())
                        .field("retry_secs", wait.as_secs() as i64),
                    );
                    wait
                }
            };
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = shutdown.changed() => return,
            }
        }
    }
}

/// Returns how long to wait before priming again, given the TTL of the
/// primed root NS RRset.
fn reprime_interval(ttl: Duration) -> Duration {
    ttl.clamp(MIN_REPRIME_INTERVAL, MAX_REPRIME_INTERVAL)
}

/// Extracts the root server addresses and the root NS RRset TTL from the
/// response to a priming query.
fn parse_priming_response(raw: &[u8]) -> Result<(Vec<SocketAddr>, Duration), RootHintError> {
    let invalid = |reason: &str| Err(RootHintError::PrimingFailed(reason.to_string()));

    let Ok(msg) = DnsMessage::from_bytes(raw) else {
        return invalid("malformed priming response");
    };
    if msg.header.response_code != ResponseCode::NoError {
        return Err(RootHintError::PrimingFailed(format!(
            "priming response has rcode {:?}",
            msg.header.response_code
        )));
    }

    let root_ns: Vec<_> = msg
        .answers
        .iter()
        .filter(|rr| rr.record_type == RecordType::NS)
        .collect();
    // The question is ". NS", so any NS record owned by another name is not
    // part of a well-formed answer.
    if root_ns.is_empty() || root_ns.iter().any(|rr| !rr.name.to_string().is_empty()) {
        return invalid("priming response has no root NS RRset");
    }
    let ttl = root_ns.iter().map(|rr| rr.ttl).min().unwrap_or(0);

    let addrs: Vec<SocketAddr> = msg
        .answer_ns_names(raw)
        .iter()
        .flat_map(|name| msg.glue_for_ns(name))
        .collect();
    if addrs.is_empty() {
        return Err(RootHintError::NoAddresses);
    }
    Ok((addrs, Duration::from_secs(u64::from(ttl))))
}

/// Parses A and AAAA records from a zone file into `SocketAddr` values on port 53.
fn extract_addrs(zone: &ZoneFile) -> Vec<SocketAddr> {
    zone.records
        .iter()
        .filter(|r| matches!(r.rtype, RecordType::A | RecordType::AAAA))
        .filter_map(|r| r.rdata.parse::<IpAddr>().ok())
        .map(|ip| SocketAddr::new(ip, 53))
        .collect()
}

/// Creates a `RootHintStore` pre-populated with the given addresses.
///
/// Intended for tests that inject a local authoritative server in place of the real
/// root name servers.
pub fn store_with_addrs(addrs: Vec<SocketAddr>) -> RootHintStore {
    RootHintStore {
        addrs: RwLock::new(addrs),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use super::*;
    use crate::dns::dns_message::{DnsResourceRecord, Domain, RecordClass, RecordType};
    use crate::dns::zone::{ZoneFile, ZoneRecord};

    fn zone_with_records(records: Vec<ZoneRecord>) -> ZoneFile {
        ZoneFile {
            origin: Domain::new("."),
            default_ttl: 518400,
            records,
        }
    }

    fn a_record(name: &str, ip: &str) -> ZoneRecord {
        ZoneRecord {
            name: Domain::new(name),
            ttl: 518400,
            class: RecordClass::IN,
            rtype: RecordType::A,
            rdata: ip.to_string(),
        }
    }

    fn aaaa_record(name: &str, ip: &str) -> ZoneRecord {
        ZoneRecord {
            name: Domain::new(name),
            ttl: 518400,
            class: RecordClass::IN,
            rtype: RecordType::AAAA,
            rdata: ip.to_string(),
        }
    }

    fn ns_record(name: &str, ns: &str) -> ZoneRecord {
        ZoneRecord {
            name: Domain::new(name),
            ttl: 518400,
            class: RecordClass::IN,
            rtype: RecordType::NS,
            rdata: ns.to_string(),
        }
    }

    #[test]
    fn extracts_a_records() {
        let zone = zone_with_records(vec![a_record("a.root-servers.net", "198.41.0.4")]);
        let addrs = extract_addrs(&zone);
        assert_eq!(addrs.len(), 1);
        assert_eq!(
            addrs[0],
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 41, 0, 4)), 53)
        );
    }

    #[test]
    fn extracts_aaaa_records() {
        let zone = zone_with_records(vec![aaaa_record(
            "a.root-servers.net",
            "2001:503:ba3e::2:30",
        )]);
        let addrs = extract_addrs(&zone);
        assert_eq!(addrs.len(), 1);
        let expected: IpAddr = "2001:503:ba3e::2:30".parse().unwrap();
        assert_eq!(addrs[0], SocketAddr::new(expected, 53));
    }

    #[test]
    fn ignores_non_address_records() {
        let zone = zone_with_records(vec![
            ns_record(".", "a.root-servers.net"),
            a_record("a.root-servers.net", "198.41.0.4"),
        ]);
        let addrs = extract_addrs(&zone);
        assert_eq!(addrs.len(), 1);
    }

    #[test]
    fn new_store_is_empty() {
        let store = RootHintStore::new();
        assert!(store.addrs().is_empty());
    }

    #[test]
    fn store_with_addrs_returns_given_addresses() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 53);
        let store = store_with_addrs(vec![addr]);
        assert_eq!(store.addrs(), vec![addr]);
    }

    fn write_temp_zone(name: &str, content: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(name);
        std::fs::write(&path, content).unwrap();
        path
    }

    #[tokio::test]
    async fn load_from_file_populates_store() {
        let path = write_temp_zone(
            "ixtr_test_named.root",
            "$ORIGIN .\n$TTL 518400\n. NS a.root-servers.net.\na.root-servers.net. A 198.41.0.4\n",
        );

        let store = RootHintStore::new();
        store.load(path.to_str().unwrap()).await.unwrap();

        let addrs = store.addrs();
        assert_eq!(addrs.len(), 1);
        assert_eq!(
            addrs[0],
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 41, 0, 4)), 53)
        );
    }

    /// The layout of https://www.internic.net/domain/named.root: comments,
    /// no `$ORIGIN` or `$TTL`, absolute names, and no class field.
    #[tokio::test]
    async fn load_accepts_the_published_hints_layout() {
        let path = write_temp_zone(
            "ixtr_test_published_named.root",
            ";       This file holds the information on root name servers\n\
             ;\n\
             .                        3600000      NS    A.ROOT-SERVERS.NET.\n\
             A.ROOT-SERVERS.NET.      3600000      A     198.41.0.4\n\
             A.ROOT-SERVERS.NET.      3600000      AAAA  2001:503:ba3e::2:30\n\
             ; End of file\n",
        );

        let store = RootHintStore::new();
        store.load(path.to_str().unwrap()).await.unwrap();

        assert_eq!(store.addrs().len(), 2);
    }

    #[tokio::test]
    async fn load_from_missing_file_returns_error() {
        let store = RootHintStore::new();
        let result = store.load("/nonexistent/named.root").await;
        assert!(result.is_err());
        assert!(
            store.addrs().is_empty(),
            "store should remain empty on error"
        );
    }

    #[tokio::test]
    async fn load_from_zone_with_no_address_records_returns_error() {
        let path = write_temp_zone(
            "ixtr_test_no_addrs.root",
            "$ORIGIN .\n$TTL 518400\n. NS a.root-servers.net.\n",
        );

        let store = RootHintStore::new();
        let result = store.load(path.to_str().unwrap()).await;
        assert!(matches!(result, Err(RootHintError::NoAddresses)));
        assert!(
            store.addrs().is_empty(),
            "store should remain empty on error"
        );
    }

    #[tokio::test]
    async fn load_replaces_existing_addresses() {
        let p1 = write_temp_zone(
            "ixtr_test_first.root",
            "$ORIGIN .\n$TTL 518400\n. NS a.root-servers.net.\na.root-servers.net. A 198.41.0.4\n",
        );
        let p2 = write_temp_zone(
            "ixtr_test_second.root",
            "$ORIGIN .\n$TTL 518400\n. NS b.root-servers.net.\nb.root-servers.net. A 170.247.170.2\n",
        );

        let store = RootHintStore::new();
        store.load(p1.to_str().unwrap()).await.unwrap();
        store.load(p2.to_str().unwrap()).await.unwrap();

        let addrs = store.addrs();
        assert_eq!(addrs.len(), 1);
        assert_eq!(
            addrs[0],
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(170, 247, 170, 2)), 53)
        );
    }

    fn priming_response(
        answers: Vec<DnsResourceRecord>,
        glue: Vec<DnsResourceRecord>,
    ) -> DnsMessage {
        let query = DnsMessage::query(1, ".", RecordType::NS);
        let mut response = DnsMessage::response_to(&query, false);
        response.header.answer_count = answers.len() as u16;
        response.header.additional_count = glue.len() as u16;
        response.answers = answers;
        response.additional = glue;
        response
    }

    fn ns(owner: &str, target: &str, ttl: u32) -> DnsResourceRecord {
        DnsResourceRecord::new(
            Domain::new(owner),
            RecordType::NS,
            RecordClass::IN,
            ttl,
            Domain::new(target).to_qname_full(),
        )
    }

    fn glue(name: &str, ip: [u8; 4]) -> DnsResourceRecord {
        DnsResourceRecord::new(
            Domain::new(name),
            RecordType::A,
            RecordClass::IN,
            518400,
            ip.to_vec(),
        )
    }

    #[test]
    fn priming_response_yields_glue_addresses_and_smallest_ttl() {
        let response = priming_response(
            vec![ns(".", "a.root.test", 518400), ns(".", "b.root.test", 3600)],
            vec![
                glue("a.root.test", [192, 0, 2, 1]),
                glue("b.root.test", [192, 0, 2, 2]),
            ],
        );
        let (addrs, ttl) = parse_priming_response(&response.to_bytes()).unwrap();
        let addr = |ip: [u8; 4]| SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), 53);
        assert_eq!(addrs, vec![addr([192, 0, 2, 1]), addr([192, 0, 2, 2])]);
        assert_eq!(ttl, Duration::from_secs(3600));
    }

    #[test]
    fn priming_response_with_error_rcode_is_rejected() {
        let mut response = priming_response(
            vec![ns(".", "a.root.test", 518400)],
            vec![glue("a.root.test", [192, 0, 2, 1])],
        );
        response.header.response_code = ResponseCode::ServerFailure;
        assert!(parse_priming_response(&response.to_bytes()).is_err());
    }

    #[test]
    fn priming_response_with_ns_for_another_owner_is_rejected() {
        let response = priming_response(
            vec![
                ns(".", "a.root.test", 518400),
                ns("test", "a.root.test", 518400),
            ],
            vec![glue("a.root.test", [192, 0, 2, 1])],
        );
        assert!(parse_priming_response(&response.to_bytes()).is_err());
    }

    #[test]
    fn priming_response_without_glue_is_rejected() {
        let response = priming_response(vec![ns(".", "a.root.test", 518400)], vec![]);
        assert!(matches!(
            parse_priming_response(&response.to_bytes()),
            Err(RootHintError::NoAddresses)
        ));
    }

    #[test]
    fn reprime_interval_stays_within_bounds() {
        assert_eq!(reprime_interval(Duration::ZERO), MIN_REPRIME_INTERVAL);
        assert_eq!(
            reprime_interval(Duration::from_secs(518400)),
            Duration::from_secs(518400)
        );
        assert_eq!(reprime_interval(Duration::MAX), MAX_REPRIME_INTERVAL);
    }
}
