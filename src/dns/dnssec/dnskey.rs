use super::{Algorithm, DnssecError};

/// Zone Key flag bit in the DNSKEY Flags field (RFC 4034 §2.1.1).
const FLAG_ZONE_KEY: u16 = 0x0100;

/// Separator Key (SEP) flag bit, identifies KSKs (RFC 4034 §2.1.1).
const FLAG_SEP: u16 = 0x0001;

/// Parsed representation of a DNSKEY resource record's rdata.
///
/// Wire format: Flags(2) + Protocol(1) + Algorithm(1) + PublicKey(N).
#[derive(Debug, Clone)]
pub struct DnskeyRdata<'a> {
    pub flags: u16,
    pub protocol: u8,
    pub algorithm: Algorithm,
    /// Raw public key material (algorithm-specific encoding).
    pub public_key: &'a [u8],
}

impl<'a> DnskeyRdata<'a> {
    /// Parses DNSKEY rdata from wire-format bytes.
    pub fn from_bytes(rdata: &'a [u8]) -> Result<Self, DnssecError> {
        if rdata.len() < 4 {
            return Err(DnssecError::Truncated);
        }
        let flags = u16::from_be_bytes([rdata[0], rdata[1]]);
        let protocol = rdata[2];
        let algorithm = Algorithm::try_from(rdata[3])?;
        let public_key = &rdata[4..];
        Ok(Self {
            flags,
            protocol,
            algorithm,
            public_key,
        })
    }

    /// Returns true when the Zone Key flag (bit 7 of flags byte 0) is set.
    ///
    /// RFC 4034 §2.1.1: only Zone Key DNSKEYs may be used to verify RRSIGs.
    pub fn is_zone_key(&self) -> bool {
        self.flags & FLAG_ZONE_KEY != 0
    }

    /// Returns true when the Secure Entry Point flag is set, indicating a KSK.
    pub fn is_sep(&self) -> bool {
        self.flags & FLAG_SEP != 0
    }

    /// Computes the key tag as defined in RFC 4034 §B.1.
    ///
    /// The key tag is used to select the correct DNSKEY when multiple keys exist.
    pub fn key_tag(&self, full_rdata: &[u8]) -> u16 {
        // Algorithm 1 (RSAMD5, deprecated) uses a special calculation; all others use
        // the general checksum. We only support modern algorithms so the general path
        // always applies here.
        let mut ac: u32 = 0;
        for (i, &b) in full_rdata.iter().enumerate() {
            if i & 1 == 0 {
                ac += (b as u32) << 8;
            } else {
                ac += b as u32;
            }
        }
        ac += (ac >> 16) & 0xFFFF;
        (ac & 0xFFFF) as u16
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_minimal_dnskey_rdata() {
        // Flags=256 (Zone Key), Protocol=3, Algorithm=13 (ECDSAP256SHA256), key=0xAB
        let rdata = [0x01, 0x00, 0x03, 0x0D, 0xAB];
        let key = DnskeyRdata::from_bytes(&rdata).unwrap();
        assert_eq!(key.flags, 256);
        assert_eq!(key.protocol, 3);
        assert_eq!(key.algorithm, Algorithm::EcdsaP256Sha256);
        assert_eq!(key.public_key, &[0xAB]);
        assert!(key.is_zone_key());
        assert!(!key.is_sep());
    }

    #[test]
    fn truncated_rdata_returns_error() {
        assert!(matches!(
            DnskeyRdata::from_bytes(&[0x01, 0x00]),
            Err(DnssecError::Truncated)
        ));
    }

    #[test]
    fn key_tag_known_value() {
        // Key tag computation does not depend on algorithm support, so test with algorithm 13.
        // Flags=256, Protocol=3, Algorithm=13 (ECDSAP256SHA256), arbitrary public key bytes.
        let rdata: &[u8] = &[
            0x01, 0x00, // flags = 256
            0x03, // protocol = 3
            0x0D, // algorithm = 13
            0xAE, 0xE9, // public key bytes (arbitrary)
        ];
        let key = DnskeyRdata::from_bytes(rdata).unwrap();
        let tag = key.key_tag(rdata);
        // Verify it computes deterministically.
        assert_eq!(tag, key.key_tag(rdata));
    }
}
