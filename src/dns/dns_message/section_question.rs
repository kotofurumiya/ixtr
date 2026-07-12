use std::collections::HashMap;

use crate::dns::{
    dns_message::{Domain, RecordClass, RecordType, parse_domain_from_message},
    errors::DnsMessageError,
};

/// A single question entry in the DNS question section.
///
/// The question section specifies the domain name being queried together with the
/// desired record type and class. It appears in both query and response messages.
///
/// ### Question Section Wire Format (RFC 1035 §4.1.2)
///
/// ```text
///                                     1  1  1  1  1  1
///       0  1  2  3  4  5  6  7  8  9  0  1  2  3  4  5
///     +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
///     /                     QNAME                     /
///     +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
///     |                     QTYPE                     |
///     +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
///     |                     QCLASS                    |
///     +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DnsQuestion {
    /// The domain name being queried (QNAME), e.g. "www.example.com".
    pub name: Domain,
    /// The requested resource record type (QTYPE), e.g. A, AAAA, MX.
    pub record_type: RecordType,
    /// The query class (QCLASS). IN (Internet) is almost always used.
    pub record_class: RecordClass,
    /// Total bytes consumed by this question on the wire.
    pub size: usize,
}

impl DnsQuestion {
    /// Appends the question's DNS wire encoding directly to `buf`.
    ///
    /// `names` is the shared compression table for the DNS message being built;
    /// pass `&mut HashMap::new()` for standalone serialization without compression.
    pub fn write_to(&self, buf: &mut Vec<u8>, names: &mut HashMap<String, u16>) {
        self.name.write_qname_compressed(buf, names);
        buf.extend_from_slice(&self.record_type.to_bytes());
        buf.extend_from_slice(&self.record_class.to_bytes());
    }

    /// Serializes the question into its DNS wire format.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(self.size);
        self.write_to(&mut buf, &mut HashMap::new());
        buf
    }

    /// Parses a question from `msg` starting at byte offset `pos`.
    pub fn from_dns_message(msg: &[u8], pos: usize) -> Result<Self, DnsMessageError> {
        let (domain, qsize) = parse_domain_from_message(msg, pos)?;
        let name = Domain::new(&domain);

        // QNAME(variable) + QTYPE(2) + QCLASS(2)
        let size = qsize + 2 + 2;

        // Read QTYPE.
        let qtype_offset = pos + qsize;
        let qtype_slice =
            msg.get(qtype_offset..qtype_offset + 2)
                .ok_or(DnsMessageError::InvalidSection(format!(
                    "cannot read QTYPE at bytes {}..{}",
                    qtype_offset,
                    qtype_offset + 2
                )))?;
        let record_type =
            RecordType::from_u16(u16::from_be_bytes(qtype_slice[0..2].try_into().unwrap()));

        // Read QCLASS.
        let qclass_offset = qtype_offset + 2;
        let qclass_slice =
            msg.get(qclass_offset..qclass_offset + 2)
                .ok_or(DnsMessageError::InvalidSection(format!(
                    "cannot read QCLASS at bytes {}..{}",
                    qclass_offset,
                    qclass_offset + 2
                )))?;
        let record_class =
            RecordClass::from_u16(u16::from_be_bytes(qclass_slice[0..2].try_into().unwrap()));

        Ok(Self {
            name,
            record_type,
            record_class,
            size,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_msg(name_bytes: &[u8], qtype: u16, qclass: u16) -> Vec<u8> {
        let mut msg = vec![0u8; 12];
        msg.extend_from_slice(name_bytes);
        msg.extend_from_slice(&qtype.to_be_bytes());
        msg.extend_from_slice(&qclass.to_be_bytes());
        msg
    }

    #[test]
    fn parse_a_query() {
        let name = b"\x07example\x03com\x00";
        let msg = make_msg(name, 1, 1);
        let q = DnsQuestion::from_dns_message(&msg, 12).unwrap();
        assert_eq!(q.name.to_string(), "example.com");
        assert_eq!(q.record_type, RecordType::A);
        assert_eq!(q.record_class, RecordClass::IN);
        assert_eq!(q.size, name.len() + 4);
    }

    #[test]
    fn parse_aaaa_query() {
        let name = b"\x04test\x09localhost\x00";
        let msg = make_msg(name, 28, 1);
        let q = DnsQuestion::from_dns_message(&msg, 12).unwrap();
        assert_eq!(q.name.to_string(), "test.localhost");
        assert_eq!(q.record_type, RecordType::AAAA);
    }

    /// EDNS0 OPT records use an unknown class (UDP payload size). The parser must accept it.
    #[test]
    fn parse_unknown_class_is_accepted() {
        let name = b"\x00"; // root label
        let msg = make_msg(name, 41, 4096); // OPT, Unknown(4096)
        let q = DnsQuestion::from_dns_message(&msg, 12).unwrap();
        assert_eq!(q.record_type, RecordType::OPT);
        assert_eq!(q.record_class, RecordClass::Unknown(4096));
    }

    #[test]
    fn to_bytes_round_trip() {
        let name = b"\x07example\x03com\x00";
        let msg = make_msg(name, 1, 1);
        let q = DnsQuestion::from_dns_message(&msg, 12).unwrap();

        let serialized = q.to_bytes();
        let msg2 = [vec![0u8; 12], serialized].concat();
        let q2 = DnsQuestion::from_dns_message(&msg2, 12).unwrap();

        assert_eq!(q2.name.to_string(), q.name.to_string());
        assert_eq!(q2.record_type, q.record_type);
        assert_eq!(q2.record_class, q.record_class);
    }

    #[test]
    fn parse_truncated_buffer_returns_error() {
        // Buffer ends before QCLASS - must not panic.
        let msg = vec![0u8; 12 + 2];
        assert!(DnsQuestion::from_dns_message(&msg, 12).is_err());
    }
}
