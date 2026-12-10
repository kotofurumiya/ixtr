use std::collections::HashMap;

use crate::dns::{
    dns_message::{Domain, RecordClass, RecordType, parse_domain_from_message},
    errors::DnsMessageError,
};

/// Largest valid TTL: RFC 2181 §8 defines the TTL as an unsigned value from 0
/// to 2^31 - 1, with the top bit of the 32-bit field clear. A receiver treats a
/// TTL with the top bit set as zero.
pub const MAX_TTL: u32 = i32::MAX as u32;

/// A single DNS resource record (RR) as it appears on the wire.
///
/// One struct covers the Answer, Authority, and Additional sections; all three
/// share the same wire format (RFC 1035 §4.1.3). The section a record belongs to
/// is determined by which Vec in [`DnsMessage`] it is stored in.
///
/// ### Resource Record Wire Format
///
/// ```text
///                                     1  1  1  1  1  1
///       0  1  2  3  4  5  6  7  8  9  0  1  2  3  4  5
///     +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
///     /                     NAME                      /
///     +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
///     |                     TYPE                      |
///     +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
///     |                     CLASS                     |
///     +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
///     |                      TTL                      |
///     |                                               |
///     +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
///     |                   RDLENGTH                    |
///     +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
///     /                     RDATA                     /
///     +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DnsResourceRecord {
    /// Owner name: the domain name this RR pertains to.
    pub name: Domain,
    /// Resource record type (e.g. A, AAAA, NS, OPT).
    pub record_type: RecordType,
    /// Record class (typically IN). OPT records reuse this field for UDP payload size.
    pub record_class: RecordClass,
    /// Time-to-live in seconds.
    pub ttl: u32,
    /// Length of the RDATA field in bytes.
    pub rdata_length: u16,
    /// Raw RDATA bytes; format is record-type-specific.
    pub rdata: Vec<u8>,
    /// Total bytes consumed from the wire message during parsing.
    ///
    /// Stored at parse time rather than recomputed from fields so that DNS name
    /// compression (RFC 1035 §4.1.4) is accounted for correctly. A compressed NAME
    /// pointer is 2 bytes on the wire but `name.to_qname_full()` always produces
    /// the expanded form; recomputing from fields would yield the wrong offset.
    pub size: usize,
}

impl DnsResourceRecord {
    /// Constructs a resource record, computing `size` and `rdata_length` automatically.
    ///
    /// Prefer this over struct literal syntax to avoid the fragile manual calculation
    /// `name.wire_len() + 10 + rdata.len()` at every call site.
    pub fn new(
        name: Domain,
        record_type: RecordType,
        record_class: RecordClass,
        ttl: u32,
        rdata: Vec<u8>,
    ) -> Self {
        let rdata_length = rdata.len() as u16;
        let size = name.wire_len() + 10 + rdata.len();
        DnsResourceRecord {
            name,
            record_type,
            record_class,
            ttl,
            rdata_length,
            rdata,
            size,
        }
    }

    /// Constructs an EDNS OPT record for inclusion in a response's additional section.
    ///
    /// RFC 6891 §6.1.2: owner = root (""), TYPE = OPT (41), CLASS = server UDP payload size,
    /// TTL encodes extended RCODE (0) + version (0) + flags (0).
    ///
    /// When `tcp_keepalive_100ms` is `Some(t)`, the EDNS TCP Keepalive option (RFC 7828,
    /// code 11) is appended to the RDATA with `t` in 100 ms units.
    pub fn edns_opt(server_payload_size: u16, tcp_keepalive_100ms: Option<u16>) -> Self {
        let rdata = match tcp_keepalive_100ms {
            Some(t) => {
                // EDNS option wire format: OPTION-CODE(2) + OPTION-LENGTH(2) + OPTION-DATA.
                // TCP Keepalive (code 11) carries a 2-byte timeout in 100ms units.
                vec![
                    0x00,
                    0x0B, // option code 11
                    0x00,
                    0x02, // option length 2
                    (t >> 8) as u8,
                    t as u8,
                ]
            }
            None => vec![],
        };

        DnsResourceRecord::new(
            Domain::new(""),
            RecordType::OPT,
            RecordClass::Unknown(server_payload_size),
            0,
            rdata,
        )
    }

    /// Parses a resource record from `msg` starting at byte offset `pos`.
    pub fn from_dns_message(msg: &[u8], pos: usize) -> Result<Self, DnsMessageError> {
        // Parse variable-length NAME field.
        let (domain, name_size) = parse_domain_from_message(msg, pos)?;
        let name = Domain::new(&domain);
        let mut cur = pos + name_size;

        // Read TYPE (2 bytes).
        let type_slice = msg
            .get(cur..cur + 2)
            .ok_or(DnsMessageError::InvalidSection("cannot read TYPE".into()))?;
        let record_type = RecordType::from_u16(u16::from_be_bytes(type_slice.try_into().unwrap()));
        cur += 2;

        // Read CLASS (2 bytes).
        let class_slice = msg
            .get(cur..cur + 2)
            .ok_or(DnsMessageError::InvalidSection("cannot read CLASS".into()))?;
        let record_class =
            RecordClass::from_u16(u16::from_be_bytes(class_slice.try_into().unwrap()));
        cur += 2;

        // Read TTL (4 bytes).
        let ttl_slice = msg
            .get(cur..cur + 4)
            .ok_or(DnsMessageError::InvalidSection("cannot read TTL".into()))?;
        let ttl = u32::from_be_bytes(ttl_slice.try_into().unwrap());
        cur += 4;

        // Read RDLENGTH (2 bytes).
        let rdlen_slice = msg
            .get(cur..cur + 2)
            .ok_or(DnsMessageError::InvalidSection(
                "cannot read RDLENGTH".into(),
            ))?;
        let rdata_length = u16::from_be_bytes(rdlen_slice.try_into().unwrap());
        cur += 2;

        // Read RDATA (variable).
        let rdata_wire = msg
            .get(cur..cur + rdata_length as usize)
            .ok_or(DnsMessageError::InvalidSection("cannot read RDATA".into()))?;
        let rdata = Self::decompress_rdata(msg, cur, rdata_wire, record_type)?;

        let size = name_size + 2 + 2 + 4 + 2 + rdata_length as usize;
        let rdata_length = rdata.len() as u16;

        Ok(DnsResourceRecord {
            name,
            record_type,
            record_class,
            ttl,
            rdata_length,
            rdata,
            size,
        })
    }

    /// Expands compression pointers inside RDATA so that the stored bytes are
    /// self-contained and stay valid wherever the record is re-serialized.
    ///
    /// RFC 3597 §4 permits compression in RDATA only for the RFC 1035 types; among
    /// those this server models NS, CNAME, PTR, MX and SOA. Every other type is
    /// returned verbatim.
    fn decompress_rdata(
        msg: &[u8],
        rdata_start: usize,
        rdata_wire: &[u8],
        record_type: RecordType,
    ) -> Result<Vec<u8>, DnsMessageError> {
        let rdata_end = rdata_start + rdata_wire.len();
        // Byte layout of each type: fixed-size prefix, number of domain names, then
        // a fixed-size suffix (RFC 1035 §3.3).
        let (prefix_len, name_count) = match record_type {
            RecordType::NS | RecordType::CNAME | RecordType::PTR => (0, 1),
            RecordType::MX => (2, 1),
            RecordType::SOA => (0, 2),
            _ => return Ok(rdata_wire.to_vec()),
        };
        if rdata_wire.len() < prefix_len {
            return Err(DnsMessageError::InvalidSection("RDATA too short".into()));
        }

        let mut out = rdata_wire[..prefix_len].to_vec();
        let mut pos = rdata_start + prefix_len;
        for _ in 0..name_count {
            let (name, consumed) = parse_domain_from_message(msg, pos)?;
            Domain::new(&name).write_qname_to(&mut out);
            pos += consumed;
        }
        if pos > rdata_end {
            return Err(DnsMessageError::InvalidSection(
                "domain name overruns RDATA".into(),
            ));
        }
        out.extend_from_slice(&msg[pos..rdata_end]);
        Ok(out)
    }

    /// Appends the resource record's DNS wire encoding directly to `buf`.
    ///
    /// `names` is the shared compression table for the DNS message being built;
    /// pass `&mut HashMap::new()` for standalone serialization without compression.
    pub fn write_to(&self, buf: &mut Vec<u8>, names: &mut HashMap<String, u16>) {
        self.name.write_qname_compressed(buf, names);
        buf.extend_from_slice(&self.record_type.to_bytes());
        buf.extend_from_slice(&self.record_class.to_bytes());
        buf.extend_from_slice(&self.ttl.to_be_bytes());
        buf.extend_from_slice(&self.rdata_length.to_be_bytes());
        buf.extend_from_slice(&self.rdata);
    }

    /// Serializes the record into its DNS wire format.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(self.size);
        self.write_to(&mut buf, &mut HashMap::new());
        buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_msg(name: &[u8], rtype: u16, rclass: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
        let mut msg = vec![0u8; 12];
        msg.extend_from_slice(name);
        msg.extend_from_slice(&rtype.to_be_bytes());
        msg.extend_from_slice(&rclass.to_be_bytes());
        msg.extend_from_slice(&ttl.to_be_bytes());
        msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        msg.extend_from_slice(rdata);
        msg
    }

    #[test]
    fn compressed_ns_rdata_is_expanded() {
        // The NS target "ns.example.com" points back at the owner name at offset 12.
        let name = b"\x07example\x03com\x00";
        let rdata = b"\x02ns\xc0\x0c";
        let msg = make_msg(name, 2, 1, 300, rdata);
        let rr = DnsResourceRecord::from_dns_message(&msg, 12).unwrap();
        assert_eq!(rr.rdata, b"\x02ns\x07example\x03com\x00");
        assert_eq!(rr.rdata_length as usize, rr.rdata.len());
        assert_eq!(
            rr.size,
            msg.len() - 12,
            "size must count the bytes consumed on the wire"
        );
    }

    #[test]
    fn compressed_mx_rdata_keeps_preference() {
        let name = b"\x07example\x03com\x00";
        let rdata = b"\x00\x0a\x04mail\xc0\x0c";
        let msg = make_msg(name, 15, 1, 300, rdata);
        let rr = DnsResourceRecord::from_dns_message(&msg, 12).unwrap();
        assert_eq!(rr.rdata, b"\x00\x0a\x04mail\x07example\x03com\x00");
    }

    #[test]
    fn compressed_soa_rdata_expands_both_names() {
        let name = b"\x07example\x03com\x00";
        let mut rdata = b"\x02ns\xc0\x0c\x05admin\xc0\x0c".to_vec();
        rdata.extend_from_slice(&[0u8; 20]);
        let msg = make_msg(name, 6, 1, 300, &rdata);
        let rr = DnsResourceRecord::from_dns_message(&msg, 12).unwrap();
        let mut expected = b"\x02ns\x07example\x03com\x00\x05admin\x07example\x03com\x00".to_vec();
        expected.extend_from_slice(&[0u8; 20]);
        assert_eq!(rr.rdata, expected);
    }

    #[test]
    fn rdata_name_overrunning_rdlength_is_rejected() {
        // RDLENGTH claims 3 bytes but the name inside needs 5.
        let name = b"\x07example\x03com\x00";
        let mut msg = make_msg(name, 2, 1, 300, b"\x02ns");
        msg.extend_from_slice(b"\xc0\x0c");
        assert!(DnsResourceRecord::from_dns_message(&msg, 12).is_err());
    }

    #[test]
    fn rdata_of_unlisted_types_is_kept_verbatim() {
        // RFC 3597 §4: types outside RFC 1035 must not be decompressed, so bytes
        // resembling a pointer stay as they are.
        let name = b"\x07example\x03com\x00";
        let rdata = b"\x02ns\xc0\x0c";
        let msg = make_msg(name, 46, 1, 300, rdata);
        let rr = DnsResourceRecord::from_dns_message(&msg, 12).unwrap();
        assert_eq!(rr.rdata, rdata);
    }

    #[test]
    fn parse_a_record() {
        let name = b"\x07example\x03com\x00";
        let rdata = [192u8, 0, 2, 1];
        let msg = make_msg(name, 1, 1, 300, &rdata);
        let rr = DnsResourceRecord::from_dns_message(&msg, 12).unwrap();
        assert_eq!(rr.name.to_string(), "example.com");
        assert_eq!(rr.record_type, RecordType::A);
        assert_eq!(rr.record_class, RecordClass::IN);
        assert_eq!(rr.ttl, 300);
        assert_eq!(rr.rdata, rdata);
        assert_eq!(rr.rdata_length, 4);
    }

    #[test]
    fn parse_aaaa_record() {
        let name = b"\x04test\x09localhost\x00";
        let mut rdata = [0u8; 16];
        rdata[15] = 1;
        let msg = make_msg(name, 28, 1, 60, &rdata);
        let rr = DnsResourceRecord::from_dns_message(&msg, 12).unwrap();
        assert_eq!(rr.record_type, RecordType::AAAA);
        assert_eq!(rr.rdata_length, 16);
        assert_eq!(rr.rdata, rdata.to_vec());
    }

    #[test]
    fn parse_txt_record() {
        let name = b"\x07example\x03com\x00";
        let rdata = b"\x05hello";
        let msg = make_msg(name, 16, 1, 60, rdata);
        let rr = DnsResourceRecord::from_dns_message(&msg, 12).unwrap();
        assert_eq!(rr.record_type, RecordType::TXT);
        assert_eq!(rr.rdata, rdata.to_vec());
    }

    #[test]
    fn parse_ns_record() {
        let name = b"\x07example\x03com\x00";
        let rdata = b"\x02ns\x07example\x03com\x00";
        let msg = make_msg(name, 2, 1, 3600, rdata);
        let rr = DnsResourceRecord::from_dns_message(&msg, 12).unwrap();
        assert_eq!(rr.name.to_string(), "example.com");
        assert_eq!(rr.record_type, RecordType::NS);
        assert_eq!(rr.record_class, RecordClass::IN);
        assert_eq!(rr.ttl, 3600);
        assert_eq!(rr.rdata, rdata.to_vec());
    }

    /// dig sends an EDNS0 OPT record in the additional section. CLASS carries the
    /// requestor's UDP payload size, which must be preserved as Unknown(u16).
    #[test]
    fn parse_edns0_opt_record() {
        let name = b"\x00"; // root label
        let msg = make_msg(name, 41, 4096, 0, &[]);
        let rr = DnsResourceRecord::from_dns_message(&msg, 12).unwrap();
        assert_eq!(rr.record_type, RecordType::OPT);
        assert_eq!(rr.record_class, RecordClass::Unknown(4096));
        assert_eq!(rr.ttl, 0);
        assert!(rr.rdata.is_empty());
    }

    #[test]
    fn to_bytes_round_trip() {
        let name = b"\x07example\x03com\x00";
        let rdata = [1u8, 2, 3, 4];
        let msg = make_msg(name, 1, 1, 300, &rdata);
        let original = DnsResourceRecord::from_dns_message(&msg, 12).unwrap();

        let msg2 = [vec![0u8; 12], original.to_bytes()].concat();
        let parsed = DnsResourceRecord::from_dns_message(&msg2, 12).unwrap();

        assert_eq!(parsed.name.to_string(), original.name.to_string());
        assert_eq!(parsed.record_type, original.record_type);
        assert_eq!(parsed.record_class, original.record_class);
        assert_eq!(parsed.ttl, original.ttl);
        assert_eq!(parsed.rdata, original.rdata);
    }

    #[test]
    fn size_matches_wire_bytes() {
        let name = b"\x07example\x03com\x00"; // 13 wire bytes
        let rdata = [1u8, 2, 3, 4];
        let msg = make_msg(name, 1, 1, 300, &rdata);
        let rr = DnsResourceRecord::from_dns_message(&msg, 12).unwrap();
        // NAME(13) + TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2) + RDATA(4)
        assert_eq!(rr.size, 13 + 2 + 2 + 4 + 2 + 4);
        assert_eq!(rr.size, rr.to_bytes().len());
    }

    #[test]
    fn parse_truncated_buffer_returns_error() {
        let name = b"\x07example\x03com\x00";
        let mut msg = vec![0u8; 12];
        msg.extend_from_slice(name);
        msg.extend_from_slice(&1u16.to_be_bytes()); // TYPE only, no CLASS → error
        assert!(DnsResourceRecord::from_dns_message(&msg, 12).is_err());
    }
}
