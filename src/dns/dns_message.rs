mod domain;
mod header;
mod opcode;
mod record;
mod record_class;
mod resource_record;
mod response_code;
mod section_question;
pub mod wire;

#[allow(unused_imports)]
mod sub_mods {
    pub use super::domain::*;
    pub use super::header::*;
    pub use super::opcode::*;
    pub use super::record::{RdataDecodeError, RdataEncodeError, RecordType, SoaFields};
    pub use super::record_class::*;
    pub use super::resource_record::*;
    pub use super::response_code::*;
    pub use super::section_question::*;
}

pub use sub_mods::*;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::dns::errors::DnsMessageError;

#[derive(Debug, Clone)]
pub struct DnsMessage {
    pub header: DnsHeader,
    pub questions: Vec<DnsQuestion>,
    pub answers: Vec<DnsResourceRecord>,
    pub authority: Vec<DnsResourceRecord>,
    pub additional: Vec<DnsResourceRecord>,
}

impl DnsMessage {
    pub fn from_bytes(msg: &[u8]) -> Result<Self, DnsMessageError> {
        // Parse the fixed-size header first.
        let header = DnsHeader::from_bytes(msg)?;
        let mut pos = header.size;

        // Sanity-check section counts before entering any parse loop.
        // Legitimate DNS messages almost never exceed a handful of records per section;
        // an inflated count is a sign of a malformed or adversarial packet and would
        // waste significant CPU time in the inner parsers.
        const MAX_RECORD_COUNT: u16 = 100;
        if header.question_count > MAX_RECORD_COUNT
            || header.answer_count > MAX_RECORD_COUNT
            || header.authority_count > MAX_RECORD_COUNT
            || header.additional_count > MAX_RECORD_COUNT
        {
            return Err(DnsMessageError::InvalidSection(
                "section count exceeds sanity limit".into(),
            ));
        }

        // Parse each section in wire order, advancing pos by each record's size.
        let mut questions = Vec::new();
        for _ in 0..header.question_count {
            let q = DnsQuestion::from_dns_message(msg, pos)?;
            pos += q.size;
            questions.push(q);
        }

        let mut answers = Vec::new();
        for _ in 0..header.answer_count {
            let rr = DnsResourceRecord::from_dns_message(msg, pos)?;
            pos += rr.size;
            answers.push(rr);
        }

        let mut authority = Vec::new();
        for _ in 0..header.authority_count {
            let rr = DnsResourceRecord::from_dns_message(msg, pos)?;
            pos += rr.size;
            authority.push(rr);
        }

        let mut additional = Vec::new();
        for _ in 0..header.additional_count {
            let rr = DnsResourceRecord::from_dns_message(msg, pos)?;
            pos += rr.size;
            additional.push(rr);
        }

        Ok(DnsMessage {
            header,
            questions,
            answers,
            authority,
            additional,
        })
    }

    /// Builds a response skeleton from `request`.
    ///
    /// Copies the header fields that a compliant reply must echo (ID, opcode, RD, CD) and
    /// sets QR=1, RA=`recursion_available`, AA=0. The question section is cloned; all answer,
    /// authority, and additional sections are empty.
    ///
    /// This server is a caching forwarder, not an authoritative name server, so AA must not
    /// be set on any response it generates (RFC 1035 §3.2.1).
    pub fn response_to(request: &Self, recursion_available: bool) -> Self {
        let mut header = DnsHeader::new();
        header.id = request.header.id;
        header.query_response = true;
        header.opcode = request.header.opcode;
        header.authoritative_answer = false;
        header.recursion_desired = request.header.recursion_desired;
        header.recursion_available = recursion_available;
        header.checking_disabled = request.header.checking_disabled;
        header.response_code = ResponseCode::NoError;
        header.question_count = request.header.question_count;

        DnsMessage {
            header,
            questions: request.questions.clone(),
            answers: vec![],
            authority: vec![],
            additional: vec![],
        }
    }

    /// Attaches a zone-apex SOA to the Authority section of a negative response
    /// (RFC 2308 §3), when the caller found one for the queried zone. A no-op
    /// when `soa` is `None` (no zone claims authority over the queried name).
    pub fn attach_soa_authority(&mut self, soa: Option<DnsResourceRecord>) {
        if let Some(soa) = soa {
            self.authority = vec![soa];
            self.header.authority_count = 1;
        }
    }

    /// Removes all EDNS OPT records from the additional section and updates ARCOUNT.
    ///
    /// OPT records carry per-response transport metadata (UDP payload size, TCP keepalive)
    /// and must not be stored in the cache (RFC 6891 §6.1.1).
    pub fn strip_opt(&mut self) {
        if self
            .additional
            .iter()
            .any(|rr| rr.record_type == RecordType::OPT)
        {
            self.additional
                .retain(|rr| rr.record_type != RecordType::OPT);
            self.header.additional_count = self.additional.len() as u16;
        }
    }

    /// Normalizes every RRset (matching owner name and type) in the answer, authority,
    /// and additional sections to a single TTL: the minimum among its members
    /// (RFC 2181 §5.2: "In no case may a server send an RRSet with TTLs not all equal").
    ///
    /// Mirrors `RawDnsWire::decrement_ttls`'s normalization for responses built from
    /// a decoded `DnsMessage` (e.g. a freshly forwarded upstream answer) rather than
    /// served directly from a cached wire.
    pub fn normalize_rrset_ttls(&mut self) {
        normalize_section_ttls(&mut self.answers);
        normalize_section_ttls(&mut self.authority);
        normalize_section_ttls(&mut self.additional);
    }

    /// Extracts the EDNS requestor UDP payload size from the OPT record in the additional section.
    ///
    /// Returns `None` when the client did not include an OPT record (non-EDNS client).
    pub fn edns_payload_size(&self) -> Option<u16> {
        self.additional
            .iter()
            .find(|rr| rr.record_type == RecordType::OPT)
            .map(|opt| match opt.record_class {
                // OPT CLASS field carries the requestor's UDP payload size.
                RecordClass::Unknown(size) => size,
                // Standard class codes are not valid here; fall back to RFC 1035 minimum.
                _ => 512,
            })
    }

    /// Extracts NS names from the authority section, handling wire compression.
    ///
    /// The raw bytes are required for decompression context because pre-parsed
    /// `rr.rdata` fields do not retain compression pointer targets.
    pub fn authority_ns_names(&self, raw: &[u8]) -> Vec<String> {
        let Some(auth_offset) = self.authority_section_offset(raw) else {
            return Vec::new();
        };

        let mut names = Vec::new();
        let mut pos = auth_offset;

        for _ in 0..self.authority.len() {
            let (_, name_size) = match domain::parse_domain_from_message(raw, pos) {
                Ok(v) => v,
                Err(_) => break,
            };
            pos += name_size;

            if pos + 10 > raw.len() {
                break;
            }
            let rtype = u16::from_be_bytes([raw[pos], raw[pos + 1]]);
            let rdlength = u16::from_be_bytes([raw[pos + 8], raw[pos + 9]]) as usize;
            pos += 10;

            let rdata_start = pos;
            pos += rdlength;

            // Only parse NS RDATA (type 2).
            if rtype != 2 {
                continue;
            }

            // NS RDATA is a domain name; parse it with compression support.
            if let Ok((ns_name, _)) = domain::parse_domain_from_message(raw, rdata_start)
                && !ns_name.is_empty()
            {
                names.push(ns_name.to_lowercase());
            }
        }

        names
    }

    /// Returns the byte offset where the authority section begins in `raw`.
    fn authority_section_offset(&self, raw: &[u8]) -> Option<usize> {
        if raw.len() < 12 {
            return None;
        }
        // Header is always 12 bytes.
        let mut pos = 12usize;

        // Skip question section.
        for _ in 0..self.questions.len() {
            let (_, qname_size) = domain::parse_domain_from_message(raw, pos).ok()?;
            pos += qname_size + 4; // QTYPE(2) + QCLASS(2)
        }

        // Skip answer section by re-parsing each record to advance correctly.
        // The stored rr.size reflects actual wire bytes consumed including compressed names,
        // so we cannot use it directly; the raw bytes are the authoritative source.
        for _ in 0..self.answers.len() {
            let (_, name_size) = domain::parse_domain_from_message(raw, pos).ok()?;
            pos += name_size;
            if pos + 10 > raw.len() {
                return None;
            }
            let rdlength = u16::from_be_bytes([raw[pos + 8], raw[pos + 9]]) as usize;
            pos += 10 + rdlength;
        }

        Some(pos)
    }

    /// Returns socket addresses from glue A/AAAA records in the additional section for `ns_name`.
    ///
    /// Only records whose owner name exactly matches `ns_name` (case-insensitive) are
    /// included. The caller is responsible for verifying `ns_name` is in-bailiwick.
    /// Addresses are returned with port 53, the standard DNS port.
    pub fn glue_for_ns(&self, ns_name: &str) -> Vec<SocketAddr> {
        let ns_lower = ns_name.to_lowercase();
        let mut addrs = Vec::new();

        for rr in &self.additional {
            if rr.name.to_string().to_lowercase() != ns_lower {
                continue;
            }
            match rr.record_type {
                RecordType::A if rr.rdata.len() == 4 => {
                    let ip = Ipv4Addr::new(rr.rdata[0], rr.rdata[1], rr.rdata[2], rr.rdata[3]);
                    addrs.push(SocketAddr::new(IpAddr::V4(ip), 53));
                }
                RecordType::AAAA if rr.rdata.len() == 16 => {
                    let octets: [u8; 16] = rr.rdata[..16].try_into().unwrap();
                    addrs.push(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), 53));
                }
                _ => {}
            }
        }

        addrs
    }

    /// Builds a standard DNS query (QR=0, one question, no records).
    pub fn query(id: u16, domain: &str, qtype: RecordType) -> Self {
        let name = Domain::new(domain);
        let question = DnsQuestion {
            size: name.wire_len() + 4,
            name,
            record_type: qtype,
            record_class: RecordClass::IN,
        };
        let mut header = DnsHeader::new();
        header.id = id;
        header.question_count = 1;
        DnsMessage {
            header,
            questions: vec![question],
            answers: vec![],
            authority: vec![],
            additional: vec![],
        }
    }

    /// Builds a wire-format A record response for use as a resolver reply.
    ///
    /// The question section echoes the query domain so that the anti-poisoning
    /// check in the upstream cache writer accepts the response.
    pub fn a_response(id: u16, domain: &str, ip: [u8; 4], ttl: u32) -> Self {
        let name = Domain::new(domain);
        let question = DnsQuestion {
            size: name.wire_len() + 4,
            name: name.clone(),
            record_type: RecordType::A,
            record_class: RecordClass::IN,
        };
        let answer = DnsResourceRecord::new(name, RecordType::A, RecordClass::IN, ttl, ip.to_vec());
        let mut header = DnsHeader::new();
        header.id = id;
        header.query_response = true;
        header.response_code = ResponseCode::NoError;
        header.question_count = 1;
        header.answer_count = 1;
        DnsMessage {
            header,
            questions: vec![question],
            answers: vec![answer],
            authority: vec![],
            additional: vec![],
        }
    }

    /// Builds a wire-format NXDOMAIN response for use as a resolver reply.
    pub fn nxdomain_response(id: u16, domain: &str) -> Self {
        let name = Domain::new(domain);
        let question = DnsQuestion {
            size: name.wire_len() + 4,
            name,
            record_type: RecordType::A,
            record_class: RecordClass::IN,
        };
        let mut header = DnsHeader::new();
        header.id = id;
        header.query_response = true;
        header.response_code = ResponseCode::NameError;
        header.question_count = 1;
        DnsMessage {
            header,
            questions: vec![question],
            answers: vec![],
            authority: vec![],
            additional: vec![],
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        // Use uncompressed sizes as an upper bound for capacity; actual output
        // may be smaller once name compression reduces repeated suffixes.
        let capacity = self.header.size
            + self.questions.iter().map(|q| q.size).sum::<usize>()
            + self.answers.iter().map(|r| r.size).sum::<usize>()
            + self.authority.iter().map(|r| r.size).sum::<usize>()
            + self.additional.iter().map(|r| r.size).sum::<usize>();

        // Use write_to for each section to avoid intermediate Vec allocations.
        let mut buf = Vec::with_capacity(capacity);
        self.header.write_to(&mut buf); // buf.len() == 12 after this

        // Shared compression table initialized after the header so that
        // buf.len() values used as pointer targets are correct message offsets.
        let mut names: HashMap<String, u16> = HashMap::with_capacity(16);

        for q in &self.questions {
            q.write_to(&mut buf, &mut names);
        }
        for rr in &self.answers {
            rr.write_to(&mut buf, &mut names);
        }
        for rr in &self.authority {
            rr.write_to(&mut buf, &mut names);
        }
        for rr in &self.additional {
            rr.write_to(&mut buf, &mut names);
        }
        buf
    }
}

/// Clamps every member of each RRset (matching name and type) in `records` to the
/// minimum TTL of that RRset. The OPT pseudo-record carries no meaningful TTL and
/// is left untouched.
fn normalize_section_ttls(records: &mut [DnsResourceRecord]) {
    for i in 0..records.len() {
        if records[i].record_type == RecordType::OPT {
            continue;
        }
        let rtype = records[i].record_type;
        let name = records[i].name.clone();
        let min_ttl = records
            .iter()
            .filter(|r| r.record_type == rtype && r.name == name)
            .map(|r| r.ttl)
            .min()
            .unwrap();
        records[i].ttl = min_ttl;
    }
}
