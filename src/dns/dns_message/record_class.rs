use std::fmt;

use crate::dns::errors::DnsMessageError;

/// Represents the CLASS field of a DNS resource record.
///
/// This field indicates the protocol family or instance of the network. While
/// several classes exist, `IN` for the Internet is the only one in common use.
/// The others are largely historical or used for specialized queries.
///
/// See RFC 1035, Section 3.2.4 for official definitions.
///
/// Note: EDNS0 OPT pseudo-RRs (RFC 6891) reuse the CLASS field to carry the
/// UDP payload size. Those values (typically 512-4096) do not correspond to any
/// named class, so they are preserved as `Unknown(u16)` rather than rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecordClass {
    /// 1: IN (Internet). The class for all standard Internet and IP-based records.
    IN,
    /// 2: CS (CSNET). An obsolete class once used for the Computer Science Network.
    CS,
    /// 3: CH (Chaos). Originally for the MIT Chaosnet protocol, it's sometimes
    /// used to query a DNS server's software version.
    CH,
    /// 4: HS (Hesiod). Used by the Hesiod naming and directory service from MIT.
    HS,
    /// Any other value, preserved as-is for forward compatibility and EDNS0 OPT records.
    Unknown(u16),
}

impl RecordClass {
    /// Converts a 16-bit unsigned integer into a `RecordClass`.
    ///
    /// Unknown values (including EDNS0 OPT UDP payload sizes) are preserved as
    /// `Unknown(u16)` rather than causing a parse error.
    pub fn from_u16(value: u16) -> Self {
        match value {
            1 => RecordClass::IN,
            2 => RecordClass::CS,
            3 => RecordClass::CH,
            4 => RecordClass::HS,
            v => RecordClass::Unknown(v),
        }
    }

    pub fn to_bytes(self) -> [u8; 2] {
        let v: u16 = match self {
            RecordClass::IN => 1,
            RecordClass::CS => 2,
            RecordClass::CH => 3,
            RecordClass::HS => 4,
            RecordClass::Unknown(v) => v,
        };
        v.to_be_bytes()
    }
}

impl fmt::Display for RecordClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IN => write!(f, "IN"),
            Self::CS => write!(f, "CS"),
            Self::CH => write!(f, "CH"),
            Self::HS => write!(f, "HS"),
            // RFC 3597 generic notation for unrecognised classes.
            Self::Unknown(v) => write!(f, "CLASS{v}"),
        }
    }
}

impl std::str::FromStr for RecordClass {
    type Err = DnsMessageError;

    fn from_str(s: &str) -> Result<Self, DnsMessageError> {
        // DNS class names are case-insensitive.
        match s.to_uppercase().as_str() {
            "IN" => Ok(Self::IN),
            "CS" => Ok(Self::CS),
            "CH" => Ok(Self::CH),
            "HS" => Ok(Self::HS),
            _ => Err(DnsMessageError::UnknownRecordClass(s.into())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_from_u16_known() {
        assert_eq!(RecordClass::from_u16(1), RecordClass::IN);
        assert_eq!(RecordClass::from_u16(2), RecordClass::CS);
        assert_eq!(RecordClass::from_u16(3), RecordClass::CH);
        assert_eq!(RecordClass::from_u16(4), RecordClass::HS);
    }

    /// Unknown values (e.g. EDNS0 UDP payload sizes) must be preserved, not rejected.
    #[test]
    fn test_from_u16_unknown_preserved() {
        assert_eq!(RecordClass::from_u16(512), RecordClass::Unknown(512));
        assert_eq!(RecordClass::from_u16(4096), RecordClass::Unknown(4096));
    }

    #[test]
    fn test_to_bytes_known() {
        assert_eq!(RecordClass::IN.to_bytes(), [0x00, 0x01]);
        assert_eq!(RecordClass::CS.to_bytes(), [0x00, 0x02]);
        assert_eq!(RecordClass::CH.to_bytes(), [0x00, 0x03]);
        assert_eq!(RecordClass::HS.to_bytes(), [0x00, 0x04]);
    }

    #[test]
    fn test_to_bytes_unknown_preserves_value() {
        // EDNS0 OPT records use the CLASS field for UDP payload size.
        assert_eq!(RecordClass::Unknown(4096).to_bytes(), [0x10, 0x00]);
    }

    /// from_u16 followed by to_bytes must reconstruct the original u16 value.
    #[test]
    fn test_round_trip() {
        for v in [1u16, 2, 3, 4, 512, 4096] {
            let bytes = RecordClass::from_u16(v).to_bytes();
            assert_eq!(
                u16::from_be_bytes(bytes),
                v,
                "round-trip failed for class {v}"
            );
        }
    }
}
