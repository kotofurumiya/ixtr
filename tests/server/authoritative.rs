//! Integration tests for authoritative server behaviour.
//!
//! The server under test has no upstream resolver. All responses are served
//! directly from the in-memory store:
//!   - Domain present, type matches → NOERROR with answers.
//!   - Domain present, type absent → NODATA (NOERROR, zero answers, RFC 2308 §2.2).
//!   - Domain absent entirely → NameError (NXDOMAIN, RFC 1035 §4.3.1).
//!
//! Sub-modules:
//! - `record_a`     -- A record queries and multi-record RRset responses
//! - `record_aaaa`  -- AAAA record queries and type-mismatch NODATA
//! - `record_cname` -- CNAME direct and indirect queries (RFC 1034 §3.6.2)
//! - `record_https` -- HTTPS binding record (RFC 9460)
//! - `record_mx`    -- MX record and priority field preservation
//! - `record_ns`    -- NS record and multi-NS responses
//! - `record_srv`   -- SRV record and field preservation (RFC 2782)
//! - `record_txt`   -- TXT record and payload content
//! - `nxdomain`     -- NXDOMAIN, NODATA, and NXDOMAIN override by positive record
//! - `edns`         -- EDNS OPT presence and TC bit on truncation
//! - `tcp`          -- TCP transport and persistent connection
//! - `zone_boundary` -- zone-owned NXDOMAIN/NODATA carrying the zone's SOA in Authority

#[path = "authoritative/record_a.rs"]
mod record_a;

#[path = "authoritative/record_aaaa.rs"]
mod record_aaaa;

#[path = "authoritative/record_cname.rs"]
mod record_cname;

#[path = "authoritative/record_https.rs"]
mod record_https;

#[path = "authoritative/record_mx.rs"]
mod record_mx;

#[path = "authoritative/record_ns.rs"]
mod record_ns;

#[path = "authoritative/record_srv.rs"]
mod record_srv;

#[path = "authoritative/record_txt.rs"]
mod record_txt;

#[path = "authoritative/nxdomain.rs"]
mod nxdomain;

#[path = "authoritative/edns.rs"]
mod edns;

#[path = "authoritative/tcp.rs"]
mod tcp;

#[path = "authoritative/zone_boundary.rs"]
mod zone_boundary;
