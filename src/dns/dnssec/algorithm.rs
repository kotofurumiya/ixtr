use super::DnssecError;

/// DNSSEC signing algorithm numbers (RFC 9904 §3).
///
/// RFC 9904 §3 classifies algorithms separately for zone signing and for
/// signature validation; a validator must accept every algorithm marked MUST
/// or RECOMMENDED in the validation column even when that same algorithm is
/// NOT RECOMMENDED for signing new zones. This type implements the validation
/// column for the algorithms currently supported: RSASHA256 (8) and
/// ECDSAP256SHA256 (13) are MUST, RSASHA512 (10) is MUST, and
/// ECDSAP384SHA384 (14) and ED25519 (15) are RECOMMENDED.
///
/// RSASHA1 (5) and RSASHA1-NSEC3-SHA1 (7) are also MUST-implement for
/// validation per RFC 9904 §3, and ED448 (16) is RECOMMENDED, but none of
/// the three are implemented here yet; `TryFrom<u8>` rejects them along with
/// genuinely MUST-NOT-implement and unassigned algorithm numbers. RFC 9905
/// §2 lets operators treat the two SHA-1 algorithms as unsupported, which is
/// how this type behaves today.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// RSASHA256 (RFC 5702). Algorithm number 8.
    RsaSha256 = 8,
    /// RSASHA512 (RFC 5702). Algorithm number 10.
    RsaSha512 = 10,
    /// ECDSAP256SHA256 (RFC 6605). Algorithm number 13.
    EcdsaP256Sha256 = 13,
    /// ECDSAP384SHA384 (RFC 6605). Algorithm number 14.
    EcdsaP384Sha384 = 14,
    /// Ed25519 (RFC 8080). Algorithm number 15.
    Ed25519 = 15,
}

impl TryFrom<u8> for Algorithm {
    type Error = DnssecError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            8 => Ok(Self::RsaSha256),
            10 => Ok(Self::RsaSha512),
            13 => Ok(Self::EcdsaP256Sha256),
            14 => Ok(Self::EcdsaP384Sha384),
            15 => Ok(Self::Ed25519),
            _ => Err(DnssecError::UnsupportedAlgorithm(value)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_algorithms_round_trip() {
        assert_eq!(Algorithm::try_from(8).unwrap(), Algorithm::RsaSha256);
        assert_eq!(Algorithm::try_from(13).unwrap(), Algorithm::EcdsaP256Sha256);
        assert_eq!(Algorithm::try_from(15).unwrap(), Algorithm::Ed25519);
    }

    #[test]
    fn unknown_algorithm_returns_error() {
        assert!(matches!(
            Algorithm::try_from(0),
            Err(DnssecError::UnsupportedAlgorithm(0))
        ));
        assert!(matches!(
            Algorithm::try_from(255),
            Err(DnssecError::UnsupportedAlgorithm(255))
        ));
    }
}
