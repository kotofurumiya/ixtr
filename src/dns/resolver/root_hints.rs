// Manages root name server addresses used as the starting point for iterative resolution.
//
// Loading and priming are the caller's responsibility; this type only stores the current
// address set and exposes methods to update it. The separation lets callers decide when
// to prime (at startup, periodically, or not at all), and keeps IterativeResolver free
// of I/O concerns.

use std::net::{IpAddr, SocketAddr};
use std::sync::RwLock;

use crate::dns::dns_message::RecordType;
use crate::dns::zone::ZoneFile;

use super::transport::DnsTransport;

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
        let zone = if source.starts_with("http://") || source.starts_with("https://") {
            ZoneFile::from_url(source).await?
        } else {
            ZoneFile::from_file(source)?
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

    /// RFC 9609 priming: refreshes the address list by querying NS records for "."
    /// from a current hint address and resolving the resulting NS names.
    ///
    /// After a successful prime the store contains addresses derived from the live
    /// root zone rather than the static hint file.
    ///
    /// RFC 9609 §2-3: https://datatracker.ietf.org/doc/html/rfc9609
    ///
    /// Full priming implementation is a future enhancement; this is currently a no-op.
    #[allow(dead_code)]
    pub(crate) async fn prime(&self, _transport: &DnsTransport) -> Result<(), RootHintError> {
        Ok(())
    }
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
    use crate::dns::dns_message::{Domain, RecordClass, RecordType};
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
}
