//! Signed zones built at test time with real ECDSA P-256 keys, so DNSSEC tests
//! run the production signature checks against data they fully control instead
//! of depending on captures of public zones.
//!
//! Every signature is valid from [`INCEPTION`] to [`EXPIRATION`], a window that
//! holds both the fixed [`NOW`] and the current wall-clock time. Validator unit
//! tests pass [`NOW`] explicitly, while server-level tests rely on the
//! production validator reading the system clock.

use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

use crate::dns::dns_message::{
    DnsHeader, DnsMessage, DnsResourceRecord, Domain, RecordClass, RecordType, ResponseCode,
};
use crate::dns::dnssec::nsec3::nsec3_hash;
use crate::dns::dnssec::trust_anchor::TrustAnchor;
use crate::dns::dnssec::{Algorithm, DnskeyRdata, RrsigData};

use crate::dns::dnssec::validator::zone_keys::{encode_rr_canonical, rrsig_labels};

/// Signature inception used for every RRSIG a [`SignedZone`] makes.
pub const INCEPTION: u32 = 1_000_000;
/// Signature expiration used for every RRSIG a [`SignedZone`] makes. It lies
/// decades past the current time so the production validator, which reads the
/// system clock, accepts these signatures too.
pub const EXPIRATION: u32 = 4_000_000_000;
/// A validation time inside every signature's validity window.
pub const NOW: u32 = 1_500_000;

/// TTL for every record the fixtures build.
const TTL: u32 = 300;

/// A zone with a single key that has both the Zone Key and SEP flags, which
/// signs the DNSKEY RRset and the zone's data alike.
pub struct SignedZone {
    name: Domain,
    key: EcdsaKeyPair,
    dnskey_rdata: Vec<u8>,
}

impl SignedZone {
    pub fn new(name: &str) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .expect("key generation must succeed");
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .expect("generated key must parse");

        // RFC 6605 §4: a P-256 DNSKEY carries the uncompressed point without
        // its leading 0x04 tag.
        let mut dnskey_rdata = vec![0x01, 0x01, 3, Algorithm::EcdsaP256Sha256 as u8];
        dnskey_rdata.extend_from_slice(&key.public_key().as_ref()[1..]);

        Self {
            name: Domain::new(name),
            key,
            dnskey_rdata,
        }
    }

    pub fn dnskey(&self) -> DnsResourceRecord {
        self.record(&self.name, RecordType::DNSKEY, self.dnskey_rdata.clone())
    }

    /// Returns the DS record a parent publishes for this zone (SHA-256 digest).
    pub fn ds(&self) -> DnsResourceRecord {
        self.record(
            &self.name,
            RecordType::DS,
            self.ds_rdata(Algorithm::EcdsaP256Sha256 as u8),
        )
    }

    /// Returns DS rdata for this zone's key that claims `algorithm`, which lets a
    /// test build a DS RRset whose algorithm the validator does not implement.
    pub fn ds_rdata(&self, algorithm: u8) -> Vec<u8> {
        let owner = self.name.to_canonical_wire();
        let mut digest_input = owner;
        digest_input.extend_from_slice(&self.dnskey_rdata);
        let digest = ring::digest::digest(&ring::digest::SHA256, &digest_input);

        let mut rdata = self.key_tag().to_be_bytes().to_vec();
        rdata.push(algorithm);
        rdata.push(2); // Digest type SHA-256
        rdata.extend_from_slice(digest.as_ref());
        rdata
    }

    pub fn trust_anchor(&self) -> TrustAnchor {
        TrustAnchor {
            zone: ".",
            key_tag: self.key_tag(),
            algorithm: Algorithm::EcdsaP256Sha256,
            dnskey_rdata: self.dnskey_rdata.clone(),
        }
    }

    /// Returns `rrset` followed by this zone's RRSIG over it.
    ///
    /// All records must share one owner, type and TTL.
    pub fn signed(&self, rrset: Vec<DnsResourceRecord>) -> Vec<DnsResourceRecord> {
        let rrsig = self.sign(&rrset);
        rrset.into_iter().chain([rrsig]).collect()
    }

    /// Returns `rrset`, owned by a wildcard, signed and then expanded into an
    /// answer for `name`: every record, the RRSIG included, renamed to `name`
    /// while the signature still covers the wildcard (RFC 4035 §5.3.4).
    pub fn expanded(&self, rrset: Vec<DnsResourceRecord>, name: &str) -> Vec<DnsResourceRecord> {
        self.signed(rrset)
            .into_iter()
            .map(|rr| DnsResourceRecord {
                name: Domain::new(name),
                ..rr
            })
            .collect()
    }

    /// Builds this zone's NSEC record at `owner`, signed, proving that `owner`
    /// holds exactly `types` and that no name sorts between it and `next`.
    pub fn nsec(&self, owner: &str, next: &str, types: &[RecordType]) -> Vec<DnsResourceRecord> {
        let mut rdata = Domain::new(next).to_canonical_wire();
        rdata.extend_from_slice(&type_bitmap(types));
        self.signed(vec![self.record(
            &Domain::new(owner),
            RecordType::NSEC,
            rdata,
        )])
    }

    /// Builds this zone's NSEC3 record (SHA-1, no salt, `iterations` extra
    /// hash rounds), signed, for the hash range from `owner_hash` to `next_hash`.
    pub fn nsec3(
        &self,
        owner_hash: &[u8],
        next_hash: &[u8],
        iterations: u16,
        opt_out: bool,
        types: &[RecordType],
    ) -> Vec<DnsResourceRecord> {
        let mut rdata = vec![1, u8::from(opt_out)];
        rdata.extend_from_slice(&iterations.to_be_bytes());
        rdata.extend_from_slice(&[0, next_hash.len() as u8]);
        rdata.extend_from_slice(next_hash);
        rdata.extend_from_slice(&type_bitmap(types));
        let owner = Domain::new(format!("{}.{}", base32hex(owner_hash), self.name));
        self.signed(vec![self.record(&owner, RecordType::NSEC3, rdata)])
    }

    fn sign(&self, rrset: &[DnsResourceRecord]) -> DnsResourceRecord {
        let first = &rrset[0];
        let owner = first.name.to_canonical_wire();

        let mut rdata = first.record_type.to_u16().to_be_bytes().to_vec();
        rdata.push(Algorithm::EcdsaP256Sha256 as u8);
        rdata.push(rrsig_labels(&owner));
        rdata.extend_from_slice(&first.ttl.to_be_bytes());
        rdata.extend_from_slice(&EXPIRATION.to_be_bytes());
        rdata.extend_from_slice(&INCEPTION.to_be_bytes());
        rdata.extend_from_slice(&self.key_tag().to_be_bytes());
        rdata.extend_from_slice(&self.name.to_canonical_wire());

        let mut sorted: Vec<&DnsResourceRecord> = rrset.iter().collect();
        sorted.sort_by(|a, b| a.rdata.cmp(&b.rdata));
        let canonical: Vec<Vec<u8>> = sorted
            .iter()
            .map(|rr| encode_rr_canonical(&owner, rr, first.ttl))
            .collect();
        let base = RrsigData::from_bytes(&rdata)
            .expect("RRSIG header must parse")
            .build_signature_base(&self.dnskey_rdata, &canonical);
        let signature = self
            .key
            .sign(&SystemRandom::new(), &base)
            .expect("signing must succeed");
        rdata.extend_from_slice(signature.as_ref());

        self.record(&first.name, RecordType::RRSIG, rdata)
    }

    fn record(&self, owner: &Domain, rtype: RecordType, rdata: Vec<u8>) -> DnsResourceRecord {
        DnsResourceRecord::new(owner.clone(), rtype, RecordClass::IN, TTL, rdata)
    }

    fn key_tag(&self) -> u16 {
        DnskeyRdata::from_bytes(&self.dnskey_rdata)
            .expect("DNSKEY rdata must parse")
            .key_tag(&self.dnskey_rdata)
    }
}

/// Builds an unsigned record, for data a test expects the validator to reject.
pub fn unsigned(owner: &str, rtype: RecordType, rdata: Vec<u8>) -> DnsResourceRecord {
    DnsResourceRecord::new(Domain::new(owner), rtype, RecordClass::IN, TTL, rdata)
}

/// Encodes a response with the given rcode and sections.
pub fn response(
    rcode: ResponseCode,
    answers: Vec<DnsResourceRecord>,
    authority: Vec<DnsResourceRecord>,
) -> Vec<u8> {
    let mut header = DnsHeader::new();
    header.query_response = true;
    header.response_code = rcode;
    header.answer_count = answers.len() as u16;
    header.authority_count = authority.len() as u16;
    DnsMessage {
        header,
        questions: vec![],
        answers,
        authority,
        additional: vec![],
    }
    .to_bytes()
}

/// NSEC3 hash of `name` with the parameters [`SignedZone::nsec3`] uses.
pub fn hashed(name: &str, iterations: u16) -> Vec<u8> {
    nsec3_hash(1, iterations, &[], &Domain::new(name).to_canonical_wire())
        .expect("SHA-1 is supported")
}

/// Encodes an RFC 4034 §4.1.2 type bitmap; every type must be below 256.
fn type_bitmap(types: &[RecordType]) -> Vec<u8> {
    let codes: Vec<u16> = types.iter().map(|t| t.to_u16()).collect();
    let Some(&max) = codes.iter().max() else {
        return Vec::new();
    };
    let mut bits = vec![0u8; usize::from(max / 8) + 1];
    for code in codes {
        bits[usize::from(code / 8)] |= 0x80 >> (code % 8);
    }
    let mut bitmap = vec![0, bits.len() as u8];
    bitmap.extend_from_slice(&bits);
    bitmap
}

/// RFC 4648 §7 base32hex without padding, as NSEC3 owner labels use it.
fn base32hex(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
    let mut out = String::new();
    let mut buffer = 0u32;
    let mut bits = 0;
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buffer >> bits) & 0x1f) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(
            ALPHABET[((buffer << (5 - bits)) & 0x1f) as usize],
        ));
    }
    out
}
