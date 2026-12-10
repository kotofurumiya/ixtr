use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::dns::errors::DnsMessageError;

/// Error returned when encoding record content to RDATA fails.
///
/// Produced by [`RecordType::encode_content`] for unsupported record types or malformed input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RdataEncodeError;

/// Error returned when decoding RDATA to record content fails.
///
/// Produced by [`RecordType::decode_rdata`] for unsupported record types or malformed RDATA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RdataDecodeError;

/// Named fields of an SOA record's human-readable content string, per RFC 1035
/// §3.3.13: "<mname> <rname> <serial> <refresh> <retry> <expire> <minimum>".
///
/// Parsing this once and passing the struct around avoids indexing into an
/// unnamed vector of whitespace-split fields at each call site.
pub struct SoaFields<'a> {
    pub mname: &'a str,
    pub rname: &'a str,
    pub serial: &'a str,
    pub refresh: &'a str,
    pub retry: &'a str,
    pub expire: &'a str,
    pub minimum: &'a str,
}

impl<'a> SoaFields<'a> {
    /// Parses `content`, rejecting anything but exactly seven whitespace-separated fields.
    pub fn parse(content: &'a str) -> Option<Self> {
        let mut parts = content.split_whitespace();
        let fields = Self {
            mname: parts.next()?,
            rname: parts.next()?,
            serial: parts.next()?,
            refresh: parts.next()?,
            retry: parts.next()?,
            expire: parts.next()?,
            minimum: parts.next()?,
        };
        parts.next().is_none().then_some(fields)
    }
}

/// Represents the type of a DNS record.
///
/// These correspond to the various resource record (RR) types.
/// `Unknown(u16)` preserves unrecognised type codes so that messages
/// containing newer or private-use RR types can still be parsed and
/// forwarded without discarding the entire response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(dead_code, clippy::upper_case_acronyms)]
pub enum RecordType {
    /// Host address (IPv4)
    A,
    /// Authoritative name server
    NS,
    /// Canonical name for an alias
    CNAME,
    /// Start of a zone of authority
    SOA,
    /// Domain name pointer (reverse DNS)
    PTR,
    /// Mail exchange
    MX,
    /// Text strings
    TXT,
    /// Responsible Person
    RP,
    /// AFS Database location
    AFSDB,
    /// Signature (obsoleted by RRSIG)
    SIG,
    /// Key record (obsoleted by DNSKEY)
    KEY,
    /// IPv6 address
    AAAA,
    /// Location information
    LOC,
    /// Service locator
    SRV,
    /// Naming Authority Pointer
    NAPTR,
    /// Key Exchanger
    KX,
    /// Certificate record
    CERT,
    /// Delegation name (aliases a domain tree)
    DNAME,
    /// Pseudo-record for EDNS
    OPT,
    /// Address Prefix List
    APL,
    /// Delegation Signer (used with DNSSEC)
    DS,
    /// SSH Public Key Fingerprint
    SSHFP,
    /// IPsec Key
    IPSECKEY,
    /// Resource Record Signature (used with DNSSEC)
    RRSIG,
    /// Next Secure record (used with DNSSEC)
    NSEC,
    /// DNS Key record (used with DNSSEC)
    DNSKEY,
    /// DHCP Identifier
    DHCID,
    /// Next Secure record version 3 (used with DNSSEC)
    NSEC3,
    /// NSEC3 parameters (used with DNSSEC)
    NSEC3PARAM,
    /// TLSA certificate association (used with DANE)
    TLSA,
    /// Host Identity Protocol
    HIP,
    /// Child DS record
    CDS,
    /// Child DNSKEY record
    CDNSKEY,
    /// Service Binding
    SVCB,
    /// HTTPS Binding
    HTTPS,
    /// Transaction Key
    TKEY,
    /// Transaction Signature
    TSIG,
    /// Incremental zone transfer
    IXFR,
    /// Full zone transfer
    AXFR,
    /// A request for all records
    ANY,
    /// Certification Authority Authorization
    CAA,
    /// Trust Anchor for DNSSEC
    TA,
    /// DNSSEC Lookaside Validation
    DLV,
    /// Any type code not explicitly enumerated above.
    ///
    /// Preserved for forward-compatibility (RFC 3597): a resolver must be able
    /// to handle unknown RR types without discarding the containing message.
    Unknown(u16),
}

impl std::fmt::Display for RecordType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match *self {
            Self::A => "A",
            Self::NS => "NS",
            Self::CNAME => "CNAME",
            Self::SOA => "SOA",
            Self::PTR => "PTR",
            Self::MX => "MX",
            Self::TXT => "TXT",
            Self::RP => "RP",
            Self::AFSDB => "AFSDB",
            Self::SIG => "SIG",
            Self::KEY => "KEY",
            Self::AAAA => "AAAA",
            Self::LOC => "LOC",
            Self::SRV => "SRV",
            Self::NAPTR => "NAPTR",
            Self::KX => "KX",
            Self::CERT => "CERT",
            Self::DNAME => "DNAME",
            Self::OPT => "OPT",
            Self::APL => "APL",
            Self::DS => "DS",
            Self::SSHFP => "SSHFP",
            Self::IPSECKEY => "IPSECKEY",
            Self::RRSIG => "RRSIG",
            Self::NSEC => "NSEC",
            Self::DNSKEY => "DNSKEY",
            Self::DHCID => "DHCID",
            Self::NSEC3 => "NSEC3",
            Self::NSEC3PARAM => "NSEC3PARAM",
            Self::TLSA => "TLSA",
            Self::HIP => "HIP",
            Self::CDS => "CDS",
            Self::CDNSKEY => "CDNSKEY",
            Self::SVCB => "SVCB",
            Self::HTTPS => "HTTPS",
            Self::TKEY => "TKEY",
            Self::TSIG => "TSIG",
            Self::IXFR => "IXFR",
            Self::AXFR => "AXFR",
            Self::ANY => "ANY",
            Self::CAA => "CAA",
            Self::TA => "TA",
            Self::DLV => "DLV",
            // RFC 3597 generic notation for unrecognised types.
            Self::Unknown(v) => return write!(f, "TYPE{v}"),
        };
        write!(f, "{s}")
    }
}

impl From<IpAddr> for RecordType {
    fn from(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(_) => Self::A,
            IpAddr::V6(_) => Self::AAAA,
        }
    }
}

impl std::str::FromStr for RecordType {
    type Err = DnsMessageError;

    fn from_str(s: &str) -> Result<Self, DnsMessageError> {
        // DNS record types are case-insensitive.
        match s.to_uppercase().as_str() {
            "A" => Ok(RecordType::A),
            "NS" => Ok(RecordType::NS),
            "CNAME" => Ok(RecordType::CNAME),
            "SOA" => Ok(RecordType::SOA),
            "PTR" => Ok(RecordType::PTR),
            "MX" => Ok(RecordType::MX),
            "TXT" => Ok(RecordType::TXT),
            "RP" => Ok(RecordType::RP),
            "AFSDB" => Ok(RecordType::AFSDB),
            "SIG" => Ok(RecordType::SIG),
            "KEY" => Ok(RecordType::KEY),
            "AAAA" => Ok(RecordType::AAAA),
            "LOC" => Ok(RecordType::LOC),
            "SRV" => Ok(RecordType::SRV),
            "NAPTR" => Ok(RecordType::NAPTR),
            "KX" => Ok(RecordType::KX),
            "CERT" => Ok(RecordType::CERT),
            "DNAME" => Ok(RecordType::DNAME),
            "OPT" => Ok(RecordType::OPT),
            "APL" => Ok(RecordType::APL),
            "DS" => Ok(RecordType::DS),
            "SSHFP" => Ok(RecordType::SSHFP),
            "IPSECKEY" => Ok(RecordType::IPSECKEY),
            "RRSIG" => Ok(RecordType::RRSIG),
            "NSEC" => Ok(RecordType::NSEC),
            "DNSKEY" => Ok(RecordType::DNSKEY),
            "DHCID" => Ok(RecordType::DHCID),
            "NSEC3" => Ok(RecordType::NSEC3),
            "NSEC3PARAM" => Ok(RecordType::NSEC3PARAM),
            "TLSA" => Ok(RecordType::TLSA),
            "HIP" => Ok(RecordType::HIP),
            "CDS" => Ok(RecordType::CDS),
            "CDNSKEY" => Ok(RecordType::CDNSKEY),
            "SVCB" => Ok(RecordType::SVCB),
            "HTTPS" => Ok(RecordType::HTTPS),
            "TKEY" => Ok(RecordType::TKEY),
            "TSIG" => Ok(RecordType::TSIG),
            "IXFR" => Ok(RecordType::IXFR),
            "AXFR" => Ok(RecordType::AXFR),
            "ANY" | "*" => Ok(RecordType::ANY), // "*" is a common alias for ANY
            "CAA" => Ok(RecordType::CAA),
            "TA" => Ok(RecordType::TA),
            "DLV" => Ok(RecordType::DLV),
            v => Err(DnsMessageError::UnknownRecordType(v.into())),
        }
    }
}

impl RecordType {
    /// Reports whether this type carries DNSSEC proof material (signatures and
    /// denial-of-existence records) that RFC 4035 §3.2.1 withholds from requesters
    /// that did not set the DO bit.
    pub fn is_dnssec_proof(self) -> bool {
        matches!(
            self,
            RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3
        )
    }

    /// Converts a numeric wire-format type code to a `RecordType`.
    ///
    /// Unknown codes are returned as `Unknown(v)` rather than erroring so that
    /// messages containing newer or private-use RR types (RFC 3597) can still
    /// be parsed without discarding the entire response.
    pub fn from_u16(value: u16) -> Self {
        match value {
            1 => RecordType::A,
            2 => RecordType::NS,
            5 => RecordType::CNAME,
            6 => RecordType::SOA,
            12 => RecordType::PTR,
            15 => RecordType::MX,
            16 => RecordType::TXT,
            17 => RecordType::RP,
            18 => RecordType::AFSDB,
            24 => RecordType::SIG,
            25 => RecordType::KEY,
            28 => RecordType::AAAA,
            29 => RecordType::LOC,
            33 => RecordType::SRV,
            35 => RecordType::NAPTR,
            36 => RecordType::KX,
            37 => RecordType::CERT,
            39 => RecordType::DNAME,
            41 => RecordType::OPT,
            42 => RecordType::APL,
            43 => RecordType::DS,
            44 => RecordType::SSHFP,
            45 => RecordType::IPSECKEY,
            46 => RecordType::RRSIG,
            47 => RecordType::NSEC,
            48 => RecordType::DNSKEY,
            49 => RecordType::DHCID,
            50 => RecordType::NSEC3,
            51 => RecordType::NSEC3PARAM,
            52 => RecordType::TLSA,
            55 => RecordType::HIP,
            59 => RecordType::CDS,
            60 => RecordType::CDNSKEY,
            64 => RecordType::SVCB,
            65 => RecordType::HTTPS,
            249 => RecordType::TKEY,
            250 => RecordType::TSIG,
            251 => RecordType::IXFR,
            252 => RecordType::AXFR,
            255 => RecordType::ANY,
            257 => RecordType::CAA,
            32786 => RecordType::TA,
            32769 => RecordType::DLV,
            v => RecordType::Unknown(v),
        }
    }

    /// Returns the numeric wire-format type code for this record type.
    pub(crate) fn to_u16(self) -> u16 {
        match self {
            RecordType::A => 1,
            RecordType::NS => 2,
            RecordType::CNAME => 5,
            RecordType::SOA => 6,
            RecordType::PTR => 12,
            RecordType::MX => 15,
            RecordType::TXT => 16,
            RecordType::RP => 17,
            RecordType::AFSDB => 18,
            RecordType::SIG => 24,
            RecordType::KEY => 25,
            RecordType::AAAA => 28,
            RecordType::LOC => 29,
            RecordType::SRV => 33,
            RecordType::NAPTR => 35,
            RecordType::KX => 36,
            RecordType::CERT => 37,
            RecordType::DNAME => 39,
            RecordType::OPT => 41,
            RecordType::APL => 42,
            RecordType::DS => 43,
            RecordType::SSHFP => 44,
            RecordType::IPSECKEY => 45,
            RecordType::RRSIG => 46,
            RecordType::NSEC => 47,
            RecordType::DNSKEY => 48,
            RecordType::DHCID => 49,
            RecordType::NSEC3 => 50,
            RecordType::NSEC3PARAM => 51,
            RecordType::TLSA => 52,
            RecordType::HIP => 55,
            RecordType::CDS => 59,
            RecordType::CDNSKEY => 60,
            RecordType::SVCB => 64,
            RecordType::HTTPS => 65,
            RecordType::TKEY => 249,
            RecordType::TSIG => 250,
            RecordType::IXFR => 251,
            RecordType::AXFR => 252,
            RecordType::ANY => 255,
            RecordType::CAA => 257,
            RecordType::TA => 32786,
            RecordType::DLV => 32769,
            RecordType::Unknown(v) => v,
        }
    }

    pub fn to_bytes(self) -> [u8; 2] {
        self.to_u16().to_be_bytes()
    }

    /// Encodes a human-readable content string to DNS RDATA bytes.
    ///
    /// Supports A, AAAA, CNAME, NS, PTR, TXT, MX, and SOA. Returns `Err(RdataEncodeError)`
    /// for unsupported types or malformed content.
    pub fn encode_content(self, content: &str) -> Result<Vec<u8>, RdataEncodeError> {
        use super::domain::Domain;
        match self {
            RecordType::A => content
                .parse::<Ipv4Addr>()
                .map(|a| a.octets().to_vec())
                .map_err(|_| RdataEncodeError),
            RecordType::AAAA => content
                .parse::<Ipv6Addr>()
                .map(|a| a.octets().to_vec())
                .map_err(|_| RdataEncodeError),
            RecordType::CNAME | RecordType::NS | RecordType::PTR => {
                let mut buf = Vec::new();
                Domain::new(content).write_qname_to(&mut buf);
                Ok(buf)
            }
            RecordType::TXT => {
                let b = content.as_bytes();
                // RFC 1035: a single character-string is limited to 255 octets.
                if b.len() > 255 {
                    return Err(RdataEncodeError);
                }
                let mut rdata = vec![b.len() as u8];
                rdata.extend_from_slice(b);
                Ok(rdata)
            }
            RecordType::MX => {
                // Content format: "<priority> <exchange>" e.g. "10 mail.example.com".
                let (prio_str, exchange) = content.split_once(' ').ok_or(RdataEncodeError)?;
                let prio: u16 = prio_str.parse().map_err(|_| RdataEncodeError)?;
                let mut rdata = prio.to_be_bytes().to_vec();
                Domain::new(exchange).write_qname_to(&mut rdata);
                Ok(rdata)
            }
            RecordType::SOA => {
                let fields = SoaFields::parse(content).ok_or(RdataEncodeError)?;
                let serial: u32 = fields.serial.parse().map_err(|_| RdataEncodeError)?;
                let refresh: u32 = fields.refresh.parse().map_err(|_| RdataEncodeError)?;
                let retry: u32 = fields.retry.parse().map_err(|_| RdataEncodeError)?;
                let expire: u32 = fields.expire.parse().map_err(|_| RdataEncodeError)?;
                let minimum: u32 = fields.minimum.parse().map_err(|_| RdataEncodeError)?;

                let mut rdata = Vec::new();
                Domain::new(fields.mname).write_qname_to(&mut rdata);
                Domain::new(fields.rname).write_qname_to(&mut rdata);
                rdata.extend_from_slice(&serial.to_be_bytes());
                rdata.extend_from_slice(&refresh.to_be_bytes());
                rdata.extend_from_slice(&retry.to_be_bytes());
                rdata.extend_from_slice(&expire.to_be_bytes());
                rdata.extend_from_slice(&minimum.to_be_bytes());
                Ok(rdata)
            }
            _ => Err(RdataEncodeError),
        }
    }

    /// Reads a big-endian `u32` from `bytes[offset..offset + 4]`.
    ///
    /// Panics if `offset + 4 > bytes.len()`; callers must slice to a known-valid
    /// length first (see the SOA case in [`RecordType::decode_rdata`], which checks
    /// the tail is exactly 20 bytes before calling this for five fixed offsets).
    fn be_u32_at(bytes: &[u8], offset: usize) -> u32 {
        u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap())
    }

    /// Decodes DNS RDATA bytes to a human-readable content string.
    ///
    /// Supports A, AAAA, CNAME, NS, PTR, TXT, MX, and SOA. Returns `Err(RdataDecodeError)`
    /// for unsupported types or malformed RDATA.
    pub fn decode_rdata(self, rdata: &[u8]) -> Result<String, RdataDecodeError> {
        use super::domain::parse_domain_from_message;
        match self {
            RecordType::A => {
                let bytes = <[u8; 4]>::try_from(rdata).map_err(|_| RdataDecodeError)?;
                Ok(Ipv4Addr::from(bytes).to_string())
            }
            RecordType::AAAA => {
                let bytes = <[u8; 16]>::try_from(rdata).map_err(|_| RdataDecodeError)?;
                Ok(Ipv6Addr::from(bytes).to_string())
            }
            RecordType::CNAME | RecordType::NS | RecordType::PTR => {
                // RDATA is an uncompressed QNAME (stored without message context).
                let (domain, _) =
                    parse_domain_from_message(rdata, 0).map_err(|_| RdataDecodeError)?;
                Ok(domain)
            }
            RecordType::TXT => {
                if rdata.is_empty() {
                    return Ok(String::new());
                }
                // Strip the one-byte length prefix of the first character-string.
                let len = rdata[0] as usize;
                let bytes = rdata.get(1..1 + len).ok_or(RdataDecodeError)?;
                String::from_utf8(bytes.to_vec()).map_err(|_| RdataDecodeError)
            }
            RecordType::MX => {
                if rdata.len() < 2 {
                    return Err(RdataDecodeError);
                }
                let prio = u16::from_be_bytes([rdata[0], rdata[1]]);
                let (domain, _) =
                    parse_domain_from_message(rdata, 2).map_err(|_| RdataDecodeError)?;
                Ok(format!("{prio} {domain}"))
            }
            RecordType::SOA => {
                // `parse_domain_from_message` returns the qname's wire size, not an
                // absolute offset, so each call's end position is `start + size`.
                let (mname, mname_size) =
                    parse_domain_from_message(rdata, 0).map_err(|_| RdataDecodeError)?;
                let rname_start = mname_size;
                let (rname, rname_size) =
                    parse_domain_from_message(rdata, rname_start).map_err(|_| RdataDecodeError)?;
                let tail_start = rname_start + rname_size;
                let tail = rdata
                    .get(tail_start..tail_start + 20)
                    .ok_or(RdataDecodeError)?;
                // Five back-to-back u32 fields (RFC 1035 §3.3.13): serial, refresh,
                // retry, expire, minimum. `be_u32_at` reads one 4-byte field at a time
                // instead of five near-identical `tail[..].try_into().unwrap()` lines.
                let serial = Self::be_u32_at(tail, 0);
                let refresh = Self::be_u32_at(tail, 4);
                let retry = Self::be_u32_at(tail, 8);
                let expire = Self::be_u32_at(tail, 12);
                let minimum = Self::be_u32_at(tail, 16);
                Ok(format!(
                    "{mname} {rname} {serial} {refresh} {retry} {expire} {minimum}"
                ))
            }
            _ => Err(RdataDecodeError),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn test_from_u16_common_types() {
        assert_eq!(RecordType::from_u16(1), RecordType::A);
        assert_eq!(RecordType::from_u16(28), RecordType::AAAA);
        assert_eq!(RecordType::from_u16(16), RecordType::TXT);
        assert_eq!(RecordType::from_u16(15), RecordType::MX);
        assert_eq!(RecordType::from_u16(41), RecordType::OPT);
        assert_eq!(RecordType::from_u16(255), RecordType::ANY);
    }

    /// Unknown type codes are preserved as Unknown(v) rather than rejected,
    /// so that messages with newer or private-use RR types can still be parsed.
    #[test]
    fn test_from_u16_unknown_returns_variant() {
        assert_eq!(RecordType::from_u16(0), RecordType::Unknown(0));
        assert_eq!(RecordType::from_u16(999), RecordType::Unknown(999));
    }

    #[test]
    fn test_to_bytes() {
        assert_eq!(RecordType::A.to_bytes(), [0x00, 0x01]);
        assert_eq!(RecordType::AAAA.to_bytes(), [0x00, 0x1C]);
        assert_eq!(RecordType::TXT.to_bytes(), [0x00, 0x10]);
        assert_eq!(RecordType::ANY.to_bytes(), [0x00, 0xFF]);
    }

    /// from_u16 followed by to_bytes must produce the original big-endian bytes.
    #[test]
    fn test_round_trip_via_bytes() {
        let types = [
            RecordType::A,
            RecordType::AAAA,
            RecordType::MX,
            RecordType::TXT,
            RecordType::OPT,
            RecordType::ANY,
        ];
        for t in types {
            let v = u16::from_be_bytes(t.to_bytes());
            assert_eq!(RecordType::from_u16(v), t);
        }
    }

    #[test]
    fn test_from_str_case_insensitive() {
        assert_eq!(RecordType::from_str("A").unwrap(), RecordType::A);
        assert_eq!(RecordType::from_str("a").unwrap(), RecordType::A);
        assert_eq!(RecordType::from_str("aaaa").unwrap(), RecordType::AAAA);
        assert_eq!(RecordType::from_str("Txt").unwrap(), RecordType::TXT);
    }

    /// "*" is a common alias for the ANY query type.
    #[test]
    fn test_from_str_any_alias() {
        assert_eq!(RecordType::from_str("*").unwrap(), RecordType::ANY);
        assert_eq!(RecordType::from_str("ANY").unwrap(), RecordType::ANY);
    }

    #[test]
    fn test_from_str_unknown_returns_error() {
        assert!(RecordType::from_str("BOGUS").is_err());
        assert!(RecordType::from_str("").is_err());
    }

    #[test]
    fn test_display() {
        assert_eq!(RecordType::A.to_string(), "A");
        assert_eq!(RecordType::AAAA.to_string(), "AAAA");
        assert_eq!(RecordType::TXT.to_string(), "TXT");
        assert_eq!(RecordType::OPT.to_string(), "OPT");
    }

    #[test]
    fn test_soa_encode_decode_round_trip() {
        let content = "ns1.example.com rname.example.com 2026070601 3600 900 604800 60";
        let rdata = RecordType::SOA.encode_content(content).unwrap();
        let decoded = RecordType::SOA.decode_rdata(&rdata).unwrap();
        assert_eq!(decoded, content);
    }

    #[test]
    fn test_soa_encode_rejects_missing_fields() {
        assert!(
            RecordType::SOA
                .encode_content("ns1.example.com rname.example.com 1 2 3")
                .is_err()
        );
    }

    #[test]
    fn test_soa_decode_rejects_truncated_tail() {
        let content = "ns1.example.com rname.example.com 2026070601 3600 900 604800 60";
        let rdata = RecordType::SOA.encode_content(content).unwrap();
        // Chop off the last byte of the fixed 20-byte numeric tail: the two QNAMEs
        // decode fine, but the tail slice is one byte short of the required 20.
        let truncated = &rdata[..rdata.len() - 1];
        assert!(RecordType::SOA.decode_rdata(truncated).is_err());
    }

    #[test]
    fn test_soa_encode_rejects_trailing_garbage() {
        assert!(
            RecordType::SOA
                .encode_content("ns1.example.com rname.example.com 1 2 3 4 5 extra")
                .is_err()
        );
    }
}
