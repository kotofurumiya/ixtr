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

/// DO ("DNSSEC OK") bit within the flags half of the EDNS OPT TTL field
/// (RFC 6891 §6.1.3, RFC 3225 §3).
const EDNS_FLAG_DO: u32 = 0x8000;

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

    /// Reports whether the requester set the EDNS DO bit, asking for DNSSEC
    /// records in the response (RFC 3225 §3).
    ///
    /// A request without an OPT record never has DO set.
    pub fn dnssec_ok(&self) -> bool {
        self.additional
            .iter()
            .find(|rr| rr.record_type == RecordType::OPT)
            .is_some_and(|opt| opt.ttl & EDNS_FLAG_DO != 0)
    }

    /// Reports whether the Answer section holds data relevant to `question`: an
    /// RRset of the queried type at the queried name, or a CNAME there that
    /// redirects the query. Any record at the name counts for a query of type
    /// ANY.
    ///
    /// A NOERROR response for which this is false is a NODATA answer (RFC 2308
    /// §2.2), even when its Answer section carries other records such as an
    /// RRSIG or NSEC with no covered RRset.
    pub fn answers_question(&self, question: &DnsQuestion) -> bool {
        let qname = question.name.to_string();
        self.answers.iter().any(|rr| {
            rr.name.to_string().eq_ignore_ascii_case(&qname)
                && (question.record_type == RecordType::ANY
                    || rr.record_type == question.record_type
                    || rr.record_type == RecordType::CNAME)
        })
    }

    /// Returns the EDNS version the requester speaks, read from its OPT record
    /// (RFC 6891 §6.1.3), or `None` when the message carries no OPT record.
    pub fn edns_version(&self) -> Option<u8> {
        self.additional
            .iter()
            .find(|rr| rr.record_type == RecordType::OPT)
            // The OPT TTL packs extended RCODE, VERSION, then flags, high byte first.
            .map(|opt| (opt.ttl >> 16) as u8)
    }

    /// Replaces any EDNS OPT record with one that advertises `udp_payload_size` and
    /// sets the DO bit, so that the answering server includes DNSSEC records
    /// (RFC 3225 §3, RFC 6891 §6.1.3).
    ///
    /// Options carried in the original OPT record are dropped: they describe the
    /// original requester's transport, not the hop this message is sent over.
    pub fn request_dnssec_records(&mut self, udp_payload_size: u16) {
        self.strip_opt();
        let mut opt = DnsResourceRecord::edns_opt(udp_payload_size, None);
        opt.ttl = EDNS_FLAG_DO;
        self.additional.push(opt);
        self.header.additional_count = self.additional.len() as u16;
    }

    /// Removes DNSSEC records from a response to a requester that did not set DO
    /// (RFC 4035 §3.2.1).
    ///
    /// RRSIG, NSEC and NSEC3 records are removed from every section, except answer
    /// records whose type is `qtype`: a requester that asked for one of those types
    /// explicitly receives it regardless of DO.
    pub fn strip_dnssec_records(&mut self, qtype: RecordType) {
        self.answers
            .retain(|rr| rr.record_type == qtype || !rr.record_type.is_dnssec_proof());
        self.authority
            .retain(|rr| !rr.record_type.is_dnssec_proof());
        self.additional
            .retain(|rr| !rr.record_type.is_dnssec_proof());
        self.header.answer_count = self.answers.len() as u16;
        self.header.authority_count = self.authority.len() as u16;
        self.header.additional_count = self.additional.len() as u16;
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

    /// Extracts NS names from the answer section, handling wire compression.
    ///
    /// A priming response (RFC 9609) carries the root NS RRset here, unlike a
    /// referral, which carries it in the authority section.
    pub fn answer_ns_names(&self, raw: &[u8]) -> Vec<String> {
        let Some(offset) = self.answer_section_offset(raw) else {
            return Vec::new();
        };
        ns_names_in_section(raw, offset, self.answers.len())
    }

    /// Extracts NS names from the authority section, handling wire compression.
    ///
    /// The raw bytes are required for decompression context because pre-parsed
    /// `rr.rdata` fields do not retain compression pointer targets.
    pub fn authority_ns_names(&self, raw: &[u8]) -> Vec<String> {
        let Some(offset) = self.authority_section_offset(raw) else {
            return Vec::new();
        };
        ns_names_in_section(raw, offset, self.authority.len())
    }

    /// Returns the byte offset where the answer section begins in `raw`.
    fn answer_section_offset(&self, raw: &[u8]) -> Option<usize> {
        if raw.len() < 12 {
            return None;
        }
        // Header is always 12 bytes.
        let mut pos = 12usize;
        for _ in 0..self.questions.len() {
            let (_, qname_size) = domain::parse_domain_from_message(raw, pos).ok()?;
            pos += qname_size + 4; // QTYPE(2) + QCLASS(2)
        }
        Some(pos)
    }

    /// Returns the byte offset where the authority section begins in `raw`.
    fn authority_section_offset(&self, raw: &[u8]) -> Option<usize> {
        let mut pos = self.answer_section_offset(raw)?;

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
        let ns_lower = ns_name.to_ascii_lowercase();
        let mut addrs = Vec::new();

        for rr in &self.additional {
            if rr.name.to_string().to_ascii_lowercase() != ns_lower {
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
    ///
    /// The Authority section carries a SOA for the parent of `domain` with a
    /// negative TTL of 60 seconds, as an authoritative server would send
    /// (RFC 2308 §3).
    pub fn nxdomain_response(id: u16, domain: &str) -> Self {
        let name = Domain::new(domain);
        let zone = Domain::new(name.parent_zone().unwrap_or_default());
        let question = DnsQuestion {
            size: name.wire_len() + 4,
            name,
            record_type: RecordType::A,
            record_class: RecordClass::IN,
        };
        // SOA RDATA: root MNAME and RNAME, then SERIAL, REFRESH, RETRY,
        // EXPIRE, and MINIMUM.
        let mut soa_rdata = vec![0x00, 0x00];
        for field in [1u32, 3_600, 600, 86_400, 60] {
            soa_rdata.extend_from_slice(&field.to_be_bytes());
        }
        let soa = DnsResourceRecord::new(zone, RecordType::SOA, RecordClass::IN, 60, soa_rdata);
        let mut header = DnsHeader::new();
        header.id = id;
        header.query_response = true;
        header.response_code = ResponseCode::NameError;
        header.question_count = 1;
        header.authority_count = 1;
        DnsMessage {
            header,
            questions: vec![question],
            answers: vec![],
            authority: vec![soa],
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

/// Returns the target names of the NS records among the `count` records that
/// start at byte `offset` of `raw`, lowercased.
///
/// NS RDATA may use compression pointers into the rest of the message, so the
/// names are decoded from the raw bytes rather than from parsed records.
fn ns_names_in_section(raw: &[u8], offset: usize, count: usize) -> Vec<String> {
    let mut names = Vec::new();
    let mut pos = offset;

    for _ in 0..count {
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

        if rtype != RecordType::NS.to_u16() {
            continue;
        }

        if let Ok((ns_name, _)) = domain::parse_domain_from_message(raw, rdata_start)
            && !ns_name.is_empty()
        {
            names.push(ns_name.to_ascii_lowercase());
        }
    }

    names
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(rtype: RecordType) -> DnsResourceRecord {
        DnsResourceRecord::new(
            Domain::new("example.com"),
            rtype,
            RecordClass::IN,
            300,
            vec![0; 4],
        )
    }

    fn signed_response() -> DnsMessage {
        let mut msg = DnsMessage::query(1, "example.com", RecordType::A);
        msg.answers = vec![record(RecordType::A), record(RecordType::RRSIG)];
        msg.authority = vec![record(RecordType::NSEC), record(RecordType::SOA)];
        msg.additional = vec![record(RecordType::NSEC3)];
        msg.header.answer_count = 2;
        msg.header.authority_count = 2;
        msg.header.additional_count = 1;
        msg
    }

    #[test]
    fn request_dnssec_records_sets_do_and_replaces_client_opt() {
        let mut msg = DnsMessage::query(1, "example.com", RecordType::A);
        assert!(!msg.dnssec_ok());
        msg.additional
            .push(DnsResourceRecord::edns_opt(512, Some(10)));
        msg.header.additional_count = 1;
        assert!(!msg.dnssec_ok(), "an OPT without DO must not count as DO=1");

        msg.request_dnssec_records(1232);

        assert!(msg.dnssec_ok());
        assert_eq!(msg.header.additional_count, 1);
        let opts: Vec<_> = msg
            .additional
            .iter()
            .filter(|r| r.record_type == RecordType::OPT)
            .collect();
        assert_eq!(opts.len(), 1, "the client's OPT must be replaced, not kept");
        assert!(
            opts[0].rdata.is_empty(),
            "client EDNS options must not be forwarded"
        );
    }

    #[test]
    fn strip_dnssec_records_removes_proofs_from_every_section() {
        let mut msg = signed_response();
        msg.strip_dnssec_records(RecordType::A);

        let types = |rs: &[DnsResourceRecord]| rs.iter().map(|r| r.record_type).collect::<Vec<_>>();
        assert_eq!(types(&msg.answers), [RecordType::A]);
        assert_eq!(types(&msg.authority), [RecordType::SOA]);
        assert!(msg.additional.is_empty());
        assert_eq!(msg.header.answer_count, 1);
        assert_eq!(msg.header.authority_count, 1);
        assert_eq!(msg.header.additional_count, 0);
    }

    #[test]
    fn strip_dnssec_records_keeps_explicitly_queried_type_in_answers() {
        // RFC 4035 §3.2.1: a query for RRSIG itself gets the RRSIG answer.
        let mut msg = signed_response();
        msg.strip_dnssec_records(RecordType::RRSIG);
        assert_eq!(msg.answers.len(), 2);
        assert!(
            msg.authority
                .iter()
                .all(|r| r.record_type != RecordType::NSEC)
        );
    }
}
