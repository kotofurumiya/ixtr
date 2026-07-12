//! RFC 8624 -- DNSSEC algorithm implementation requirements.
//! https://datatracker.ietf.org/doc/html/rfc8624
//!
//! ## RFC Coverage
//!
//! RFC 8624 §3.1 gives separate Signing and Validation columns per algorithm;
//! a validator must accept everything MUST or RECOMMENDED in the Validation
//! column even where Signing says NOT RECOMMENDED. For validation:
//!
//! - MUST: RSASHA256 (8), RSASHA512 (10), ECDSAP256SHA256 (13),
//!   RSASHA1 (5), RSASHA1-NSEC3-SHA1 (7).
//! - RECOMMENDED: ECDSAP384SHA384 (14), ED25519 (15), ED448 (16).
//! - MUST NOT (both signing and validation, deprecated/insecure):
//!   RSAMD5 (1), DSA (3), DSA-NSEC3-SHA1 (6), ECC-GOST (12).
//!
//! `ixtr::dns::dnssec::Algorithm` currently implements RSASHA256 (8),
//! RSASHA512 (10), ECDSAP256SHA256 (13), ECDSAP384SHA384 (14), and
//! ED25519 (15). RSASHA1 (5), RSASHA1-NSEC3-SHA1 (7), and ED448 (16) are
//! validation-MUST/RECOMMENDED per the RFC but not yet implemented; this is
//! a known gap tracked below rather than treated as compliant MUST-NOT
//! rejection.
//!
//! A validator that accepts a MUST-NOT-implement algorithm would validate
//! signatures produced with a broken or deprecated cipher; a validator that
//! rejects a MUST-implement algorithm would fail to validate a compliant zone.
//!
//! ## What is tested here
//!
//! This exercises `ixtr::dns::dnssec::Algorithm`, the gate through which every
//! RRSIG/DNSKEY algorithm number passes before any cryptographic verification
//! is attempted (`rrsig.rs`, `dnskey.rs`). Full end-to-end signature validation
//! per algorithm lives in the `dnssec` test suite; this file covers the RFC
//! 8624 algorithm-acceptance table specifically.

use ixtr::dns::dnssec::{Algorithm, DnssecError};

/// Spec: RFC 8624 §3.1 -- MUST-implement validation algorithms are accepted.
/// Verifies:
/// - RSASHA256 (8), RSASHA512 (10), and ECDSAP256SHA256 (13) are accepted by `Algorithm`.
///
/// Known Limitation:
/// - RSASHA1 (5) and RSASHA1-NSEC3-SHA1 (7) are also MUST-implement for validation but are not implemented yet; see `rfc8624_validation_must_algorithms_not_yet_implemented_are_documented` below.
#[test]
fn rfc8624_must_implement_algorithms_are_supported() {
    assert_eq!(Algorithm::try_from(8).unwrap(), Algorithm::RsaSha256);
    assert_eq!(Algorithm::try_from(10).unwrap(), Algorithm::RsaSha512);
    assert_eq!(Algorithm::try_from(13).unwrap(), Algorithm::EcdsaP256Sha256);
}

/// Spec: RFC 8624 §3.1 -- RECOMMENDED validation algorithms are accepted.
/// Verifies:
/// - ECDSAP384SHA384 (14) and ED25519 (15) are accepted by `Algorithm`.
///
/// Known Limitation:
/// - ED448 (16) is also RECOMMENDED for validation but is not implemented yet; see `rfc8624_validation_must_algorithms_not_yet_implemented_are_documented` below.
#[test]
fn rfc8624_recommended_algorithms_are_supported() {
    assert_eq!(Algorithm::try_from(14).unwrap(), Algorithm::EcdsaP384Sha384);
    assert_eq!(Algorithm::try_from(15).unwrap(), Algorithm::Ed25519);
}

/// Spec: RFC 8624 §3.1 -- MUST NOT implement algorithms are rejected.
/// Verifies:
/// - RSAMD5 (1), DSA (3), DSA-NSEC3-SHA1 (6), and ECC-GOST (12) are all rejected as unsupported.
///
/// Known Limitation:
/// - RSASHA1 (5) and RSASHA1-NSEC3-SHA1 (7) are excluded from this set.
/// - Those two are NOT RECOMMENDED for signing but remain MUST-implement for validation, so their current rejection is a gap rather than RFC-compliant behavior.
#[test]
fn rfc8624_must_not_implement_algorithms_are_rejected() {
    let must_not_implement = [
        1u8, // RSAMD5
        3,   // DSA
        6,   // DSA-NSEC3-SHA1
        12,  // ECC-GOST
    ];
    for algo in must_not_implement {
        assert!(
            matches!(
                Algorithm::try_from(algo),
                Err(DnssecError::UnsupportedAlgorithm(a)) if a == algo
            ),
            "algorithm {algo} is MUST NOT implement per RFC 8624 §3.1 and must be rejected"
        );
    }
}

/// Spec: RFC 8624 §3.1 -- validation MUST/RECOMMENDED algorithms not yet implemented.
/// Verifies:
/// - RSASHA1 (5), RSASHA1-NSEC3-SHA1 (7), and ED448 (16) are currently rejected as unsupported.
///
/// Known Limitation:
/// - This rejection is a known implementation gap, not RFC-compliant behavior; these algorithms are MUST or RECOMMENDED for validation per RFC 8624 §3.1.
#[test]
fn rfc8624_validation_must_algorithms_not_yet_implemented_are_documented() {
    let not_yet_implemented = [5u8, 7, 16];
    for algo in not_yet_implemented {
        assert!(
            matches!(Algorithm::try_from(algo), Err(DnssecError::UnsupportedAlgorithm(a)) if a == algo),
            "algorithm {algo} is validation MUST/RECOMMENDED per RFC 8624 §3.1 but is not implemented"
        );
    }
}

/// Spec: RFC 8624 §3.1 -- reserved and private-use algorithm numbers rejected.
/// Verifies:
/// - Algorithm number 0 (reserved) is rejected as unsupported.
/// - Algorithm number 255 (reserved) is rejected as unsupported.
#[test]
fn rfc8624_reserved_algorithm_numbers_are_rejected() {
    assert!(matches!(
        Algorithm::try_from(0),
        Err(DnssecError::UnsupportedAlgorithm(0))
    ));
    assert!(matches!(
        Algorithm::try_from(255),
        Err(DnssecError::UnsupportedAlgorithm(255))
    ));
}
