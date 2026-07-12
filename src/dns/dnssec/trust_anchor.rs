use std::sync::LazyLock;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;

use crate::dns::dns_message::{
    DnsHeader, DnsMessage, DnsResourceRecord, Domain, RecordClass, RecordType,
};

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

/// Builds a synthetic root DNSKEY response wire from the built-in trust anchors.
///
/// Pre-seeded into the store at startup so the chain walk for the first client
/// query does not need a round trip to fetch the root DNSKEY. Root-zone keys are
/// authenticated by comparing their raw rdata directly against the trust anchors,
/// so this synthetic, unsigned response is exactly as trustworthy as the real
/// upstream one for that comparison. Once its TTL expires, the normal upstream
/// fetch path takes over and refreshes the entry.
pub fn root_dnskey_response_wire() -> Vec<u8> {
    let name = Domain::new(".");
    let answers = ROOT_TRUST_ANCHORS
        .iter()
        .map(|a| {
            DnsResourceRecord::new(
                name.clone(),
                RecordType::DNSKEY,
                RecordClass::IN,
                ROOT_DNSKEY_SEED_TTL_SECS,
                a.dnskey_rdata.to_vec(),
            )
        })
        .collect::<Vec<_>>();

    let mut header = DnsHeader::new();
    header.query_response = true;
    header.answer_count = answers.len() as u16;

    DnsMessage {
        header,
        questions: vec![],
        answers,
        authority: vec![],
        additional: vec![],
    }
    .to_bytes()
}

/// TTL for the pre-seeded root DNSKEY entry: long enough to skip the round trip
/// for every query during a typical process lifetime, short enough that a restart
/// eventually re-fetches the real upstream response rather than relying on this
/// synthetic one forever.
pub const ROOT_DNSKEY_SEED_TTL_SECS: u32 = 3600;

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
const KSK_2017_PUBLIC_KEY_BASE64: &str = "AwEAAaz/tAm+xWvGSUvbAZBqVs1WJx7oqqEbOiFH0PANut2tZi5jN/OrF1LbOdoyPN5q4LMmy1qK+4iobz4CRgnLZogBJhKanlFR9IFp01KTVJDENRjO9oP298gxoCPYO20IGmH21/t827OjUjbzYwrewyuYUmgKMthuOnl7Y/sSiI6OzvenacFtS3uM37kuNPuMX5274jLZvC5lvXR3GnveHnRqL512ku/bjSMqpHon1kxaNtsuQQ0/gPKdNlJOcW78hX8WwY6wicT98VoZmL2GpAuk5nMXPDKkCI8j5LQAccUCYLBlawC3jVQleZu8pw8AW7uzIbqqTAq4iXTbClRVB60=";

/// KSK-2024 public key (key tag 38696, RSASHA256, 2048-bit RSA), the successor
/// root key published by IANA for the 2024 rollover, in the same base64 form.
///
/// Source: <https://data.iana.org/root-anchors/root-anchors.xml>
/// Rollover background: <https://www.icann.org/resources/pages/ksk-rollover-en>
const KSK_2024_PUBLIC_KEY_BASE64: &str = "AwEAAewI3jhRJFU+UCC/aRUTTWl/+35g+U1VN0TdWoZbBuUc2KoIf7m0qtPKk4v9yI7hkoBobZBk1yIf7ER652f+DdtIi7qaz8P9qrnsXS6cIAV6yjhAWabNiKGqoHAYB+H61wvaf85kOAECPEP0JPc8eZbeZuxIGgMiG+p462GftMKG3fKPMxJV/Wd84SpbvA4N+y9OjZZPc5AdGuwpmnsQ5iLHFSgctHBbQERfFeJ5SNmhySIoA1AbVITrg6cUglC+6wBpE15qIhpA1YWncTra7hATAkTrcEVnub1J9cpgRd2+W19Y8R8Z49eMIHOuNUu8/V0soSVx6XU0Cn1cH77YKXs=";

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
    fn root_dnskey_response_wire_contains_every_trust_anchor_rdata() {
        let msg = DnsMessage::from_bytes(&root_dnskey_response_wire())
            .expect("must produce a parseable DNS message");

        for anchor in root_trust_anchors() {
            assert!(
                msg.answers
                    .iter()
                    .any(|rr| rr.record_type == RecordType::DNSKEY
                        && rr.rdata == anchor.dnskey_rdata),
                "response must carry an answer matching trust anchor key tag {}",
                anchor.key_tag
            );
        }
    }

    #[test]
    fn root_dnskey_response_wire_owner_is_root() {
        let msg = DnsMessage::from_bytes(&root_dnskey_response_wire()).unwrap();
        for rr in &msg.answers {
            assert_eq!(rr.name, Domain::new("."));
        }
    }
}
