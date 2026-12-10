use std::sync::LazyLock;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;

use super::Algorithm;

/// A statically-configured DNSSEC trust anchor.
///
/// The root zone trust anchors are the only anchors needed for a public recursive resolver.
/// Multiple anchors are supported to allow key rollover (RFC 5011).
pub struct TrustAnchor {
    /// Zone owner name (e.g., `"."` for root).
    pub zone: &'static str,
    /// Key tag computed from the DNSKEY rdata (RFC 4034 §B.1).
    pub key_tag: u16,
    /// Signing algorithm.
    pub algorithm: Algorithm,
    /// Full DNSKEY rdata bytes (Flags + Protocol + Algorithm + PublicKey).
    pub dnskey_rdata: Vec<u8>,
}

/// A Secure Entry Point (RFC 4034 §2.1.1) always carries both the Zone Key and
/// SEP flag bits, so every root KSK trust anchor uses this same flags value.
const KSK_FLAGS: u16 = 257;

/// Builds RFC 4034 §2.1 DNSKEY rdata (Flags + Protocol(3) + Algorithm + PublicKey)
/// from a public key encoded the same way IANA publishes it in root-anchors.xml:
/// base64 of the RFC 3110 wire-format key (exponent length/value + modulus).
fn dnskey_rdata(algorithm: Algorithm, public_key_base64: &str) -> Vec<u8> {
    let public_key = BASE64
        .decode(public_key_base64)
        .expect("trust anchor public key must be valid base64");

    let mut rdata = Vec::with_capacity(4 + public_key.len());
    rdata.extend_from_slice(&KSK_FLAGS.to_be_bytes());
    rdata.push(3); // Protocol, always 3 (RFC 4034 §2.1.2).
    rdata.push(algorithm as u8);
    rdata.extend_from_slice(&public_key);
    rdata
}

/// Returns the root zone trust anchors (KSK-2017 and KSK-2024).
///
/// KSK-2017 (key tag 20326, RSASHA256) published at:
///   <https://www.iana.org/dnssec/files>
///
/// KSK-2024 (key tag 38696, RSASHA256), the successor key published by IANA.
pub fn root_trust_anchors() -> &'static [TrustAnchor] {
    &*ROOT_TRUST_ANCHORS
}

static ROOT_TRUST_ANCHORS: LazyLock<[TrustAnchor; 2]> = LazyLock::new(|| {
    [
        TrustAnchor {
            zone: ".",
            key_tag: 20326,
            algorithm: Algorithm::RsaSha256,
            dnskey_rdata: dnskey_rdata(Algorithm::RsaSha256, KSK_2017_PUBLIC_KEY_BASE64),
        },
        TrustAnchor {
            zone: ".",
            key_tag: 38696,
            algorithm: Algorithm::RsaSha256,
            dnskey_rdata: dnskey_rdata(Algorithm::RsaSha256, KSK_2024_PUBLIC_KEY_BASE64),
        },
    ]
});

/// KSK-2017 public key (key tag 20326, RSASHA256, 2048-bit RSA), exactly as
/// published by IANA in root-anchors.xml: base64 of the RFC 3110 wire-format
/// key (exponent length/value followed by modulus).
///
/// Source: <https://data.iana.org/root-anchors/root-anchors.xml>
/// Rollover background: <https://www.icann.org/resources/pages/ksk-rollover-en>
const KSK_2017_PUBLIC_KEY_BASE64: &str = "AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3+/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kvArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+eoZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuDWfdRUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwNR1AkUTV74bU=";

/// KSK-2024 public key (key tag 38696, RSASHA256, 2048-bit RSA), the successor
/// root key published by IANA for the 2024 rollover, in the same base64 form.
///
/// Source: <https://data.iana.org/root-anchors/root-anchors.xml>
/// Rollover background: <https://www.icann.org/resources/pages/ksk-rollover-en>
const KSK_2024_PUBLIC_KEY_BASE64: &str = "AwEAAa96jeuknZlaeSrvyAJj6ZHv28hhOKkx3rLGXVaC6rXTsDc449/cidltpkyGwCJNnOAlFNKF2jBosZBU5eeHspaQWOmOElZsjICMQMC3aeHbGiShvZsx4wMYSjH8e7Vrhbu6irwCzVBApESjbUdpWWmEnhathWu1jo+siFUiRAAxm9qyJNg/wOZqqzL/dL/q8PkcRU5oUKEpUge71M3ej2/7CPqpdVwuMoTvoB+ZOT4YeGyxMvHmbrxlFzGOHOijtzN+u1TQNatX2XBuzZNQ1K+s2CXkPIZo7s6JgZyvaBevYtxPvYLw4z9mR7K2vaF18UYH9Z9GNUUeayffKC73PYc=";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_anchors_have_expected_key_tags() {
        let anchors = root_trust_anchors();
        let tags: Vec<u16> = anchors.iter().map(|a| a.key_tag).collect();
        assert!(tags.contains(&20326), "KSK-2017 missing");
        assert!(tags.contains(&38696), "KSK-2024 missing");
    }

    #[test]
    fn all_root_anchors_are_root_zone() {
        for anchor in root_trust_anchors() {
            assert_eq!(anchor.zone, ".");
        }
    }

    #[test]
    fn root_anchors_match_iana_published_digests() {
        // SHA-256 DS digests from https://data.iana.org/root-anchors/root-anchors.xml,
        // checked independently of the public keys so a corrupted key cannot
        // pass by agreeing with itself.
        let published = [
            (
                20326,
                "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
            ),
            (
                38696,
                "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16",
            ),
        ];
        for (key_tag, digest_hex) in published {
            let anchor = root_trust_anchors()
                .iter()
                .find(|a| a.key_tag == key_tag)
                .expect("every published anchor must be compiled in");
            let key = super::super::DnskeyRdata::from_bytes(&anchor.dnskey_rdata).unwrap();
            assert_eq!(key.key_tag(&anchor.dnskey_rdata), key_tag);

            let mut ds_rdata = key_tag.to_be_bytes().to_vec();
            ds_rdata.extend_from_slice(&[anchor.algorithm as u8, 2]);
            ds_rdata.extend(
                (0..digest_hex.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&digest_hex[i..i + 2], 16).unwrap()),
            );
            assert_eq!(
                super::super::verify_ds(&[0], &anchor.dnskey_rdata, &ds_rdata),
                Ok(()),
                "anchor {key_tag} must hash to the IANA-published digest"
            );
        }
    }
}
