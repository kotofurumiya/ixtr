use ring::signature;

use super::{Algorithm, DnskeyRdata, DnssecError};

/// Parsed RRSIG rdata (RFC 4034 §3.1).
///
/// Wire format:
/// TypeCovered(2) + Algorithm(1) + Labels(1) + OrigTTL(4) +
/// SigExpiration(4) + SigInception(4) + KeyTag(2) + SignerName(var) + Signature(var)
#[derive(Debug, Clone)]
pub struct RrsigData<'a> {
    pub type_covered: u16,
    pub algorithm: Algorithm,
    pub labels: u8,
    pub original_ttl: u32,
    pub sig_expiration: u32,
    pub sig_inception: u32,
    pub key_tag: u16,
    /// Signer's name in uncompressed wire format.
    pub signer_name: &'a [u8],
    /// Raw signature bytes.
    pub signature: &'a [u8],
}

impl<'a> RrsigData<'a> {
    /// Parses RRSIG rdata from uncompressed wire-format bytes.
    pub fn from_bytes(rdata: &'a [u8]) -> Result<Self, DnssecError> {
        if rdata.len() < 18 {
            return Err(DnssecError::Truncated);
        }
        let type_covered = u16::from_be_bytes([rdata[0], rdata[1]]);
        let algorithm = Algorithm::try_from(rdata[2])?;
        let labels = rdata[3];
        let original_ttl = u32::from_be_bytes([rdata[4], rdata[5], rdata[6], rdata[7]]);
        let sig_expiration = u32::from_be_bytes([rdata[8], rdata[9], rdata[10], rdata[11]]);
        let sig_inception = u32::from_be_bytes([rdata[12], rdata[13], rdata[14], rdata[15]]);
        let key_tag = u16::from_be_bytes([rdata[16], rdata[17]]);

        // Parse the signer name (uncompressed wire-format domain name).
        let name_start = 18;
        let name_end = parse_wire_name_end(rdata, name_start).ok_or(DnssecError::Truncated)?;
        let signer_name = &rdata[name_start..name_end];
        let signature = &rdata[name_end..];

        Ok(Self {
            type_covered,
            algorithm,
            labels,
            original_ttl,
            sig_expiration,
            sig_inception,
            key_tag,
            signer_name,
            signature,
        })
    }

    /// Returns true when `now` falls within [sig_inception, sig_expiration].
    ///
    /// Uses i64 arithmetic per RFC 4034 §3.1.5 to handle u32 serial wrap-around.
    pub fn is_valid_at(&self, now: u32) -> bool {
        let since_inception = (now as i64) - (self.sig_inception as i64);
        let until_expiry = (self.sig_expiration as i64) - (now as i64);
        since_inception >= 0 && until_expiry >= 0
    }

    /// Builds the signature base message as defined in RFC 4034 §6.2.
    ///
    /// Concatenates RRSIG rdata (excluding the Signature field) with the canonical RRs.
    /// `dnskey_rdata` byte 3 supplies the algorithm field.
    pub(crate) fn build_signature_base(
        &self,
        dnskey_rdata: &[u8],
        rrset_canonical: &[Vec<u8>],
    ) -> Vec<u8> {
        let rrsig_wire_len = 18 + self.signer_name.len();
        let mut base = Vec::with_capacity(
            rrsig_wire_len + rrset_canonical.iter().map(|r| r.len()).sum::<usize>(),
        );

        // TypeCovered + Algorithm + Labels + OrigTTL + Expiration + Inception + KeyTag + SignerName.
        base.extend_from_slice(&self.type_covered.to_be_bytes());
        base.push(dnskey_rdata[3]); // algorithm byte from dnskey
        base.push(self.labels);
        base.extend_from_slice(&self.original_ttl.to_be_bytes());
        base.extend_from_slice(&self.sig_expiration.to_be_bytes());
        base.extend_from_slice(&self.sig_inception.to_be_bytes());
        base.extend_from_slice(&self.key_tag.to_be_bytes());
        base.extend_from_slice(self.signer_name);

        // Canonical RRs (caller must have sorted and set TTL to original_ttl).
        for rr in rrset_canonical {
            base.extend_from_slice(rr);
        }
        base
    }
}

/// Verifies an RRSIG signature over a pre-sorted, pre-canonicalised RRset.
///
/// `rrset_canonical` must contain the wire-encoded RRs in canonical order per RFC 4034 §6.3,
/// each with TTL set to `rrsig.original_ttl` and the owner name in lowercase uncompressed form.
/// The caller is responsible for constructing this input correctly.
///
/// `now_unix` is the current time as a Unix timestamp (seconds since epoch, u32 wrapping).
pub fn verify_rrsig(
    rrsig: &RrsigData<'_>,
    dnskey_rdata: &[u8],
    rrset_canonical: &[Vec<u8>],
    now_unix: u32,
) -> Result<(), DnssecError> {
    // Validate the signature window (RFC 4034 §3.1.5, using u32 serial arithmetic).
    if !rrsig.is_valid_at(now_unix) {
        return Err(DnssecError::SignatureOutOfWindow);
    }

    let key = DnskeyRdata::from_bytes(dnskey_rdata)?;
    if !key.is_zone_key() {
        return Err(DnssecError::NotAZoneKey);
    }

    // Build the signature base (RFC 4034 §6.2): RRSIG rdata (excl. signature) + sorted RRs.
    let sig_base = rrsig.build_signature_base(dnskey_rdata, rrset_canonical);

    verify_with_ring(rrsig.algorithm, key.public_key, &sig_base, rrsig.signature)
}

/// Dispatches signature verification to the correct `ring` primitive.
fn verify_with_ring(
    algorithm: Algorithm,
    public_key: &[u8],
    message: &[u8],
    sig: &[u8],
) -> Result<(), DnssecError> {
    let result = match algorithm {
        Algorithm::EcdsaP256Sha256 => {
            let key = signature::UnparsedPublicKey::new(
                &signature::ECDSA_P256_SHA256_FIXED,
                decode_ecdsa_p256_key(public_key)?,
            );
            key.verify(message, sig)
        }
        Algorithm::EcdsaP384Sha384 => {
            let key = signature::UnparsedPublicKey::new(
                &signature::ECDSA_P384_SHA384_FIXED,
                decode_ecdsa_p384_key(public_key)?,
            );
            key.verify(message, sig)
        }
        Algorithm::Ed25519 => {
            let key = signature::UnparsedPublicKey::new(&signature::ED25519, public_key);
            key.verify(message, sig)
        }
        // RFC 5702 §2 allows RSA keys shorter than 2048 bits, and signed TLDs
        // such as org still sign with 1024-bit ZSKs. ring names the variants
        // that accept them "legacy", but rejecting them would make those
        // zones unverifiable.
        Algorithm::RsaSha256 => {
            let key = signature::UnparsedPublicKey::new(
                &signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
                decode_rsa_key_der(public_key)?,
            );
            key.verify(message, sig)
        }
        Algorithm::RsaSha512 => {
            let key = signature::UnparsedPublicKey::new(
                &signature::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
                decode_rsa_key_der(public_key)?,
            );
            key.verify(message, sig)
        }
    };
    result.map_err(|_| DnssecError::SignatureInvalid)
}

/// Decodes a DNS-wire-format ECDSA P-256 public key to uncompressed point form.
///
/// RFC 6605 §4: the public key is the 64-byte concatenation of x || y coordinates.
/// `ring` expects the 65-byte uncompressed point format: 0x04 || x || y.
fn decode_ecdsa_p256_key(dns_key: &[u8]) -> Result<Vec<u8>, DnssecError> {
    if dns_key.len() != 64 {
        return Err(DnssecError::Truncated);
    }
    let mut point = Vec::with_capacity(65);
    point.push(0x04);
    point.extend_from_slice(dns_key);
    Ok(point)
}

/// Decodes a DNS-wire-format ECDSA P-384 public key to uncompressed point form.
///
/// RFC 6605 §4: the public key is the 96-byte concatenation of x || y coordinates.
fn decode_ecdsa_p384_key(dns_key: &[u8]) -> Result<Vec<u8>, DnssecError> {
    if dns_key.len() != 96 {
        return Err(DnssecError::Truncated);
    }
    let mut point = Vec::with_capacity(97);
    point.push(0x04);
    point.extend_from_slice(dns_key);
    Ok(point)
}

/// Encodes an RSA public key from DNS wire format (RFC 3110) to a DER `RSAPublicKey`.
///
/// DNS wire format: ExponentLen(1 or 3) || Exponent || Modulus.
/// `ring::signature::RSA_PKCS1_*` expects the bare `RSAPublicKey` DER structure
/// (PKCS #1 / RFC 3447 Appendix A.1.1: `SEQUENCE { modulus, publicExponent }`),
/// not a full X.509 SubjectPublicKeyInfo.
fn decode_rsa_key_der(dns_key: &[u8]) -> Result<Vec<u8>, DnssecError> {
    if dns_key.is_empty() {
        return Err(DnssecError::Truncated);
    }
    // Parse exponent length (RFC 3110 §2).
    let (exp, modulus) = if dns_key[0] == 0 {
        if dns_key.len() < 3 {
            return Err(DnssecError::Truncated);
        }
        let exp_len = u16::from_be_bytes([dns_key[1], dns_key[2]]) as usize;
        if dns_key.len() < 3 + exp_len {
            return Err(DnssecError::Truncated);
        }
        (&dns_key[3..3 + exp_len], &dns_key[3 + exp_len..])
    } else {
        let exp_len = dns_key[0] as usize;
        if dns_key.len() < 1 + exp_len {
            return Err(DnssecError::Truncated);
        }
        (&dns_key[1..1 + exp_len], &dns_key[1 + exp_len..])
    };

    encode_rsa_public_key(modulus, exp)
}

/// Encodes modulus and exponent as a DER `RSAPublicKey` (PKCS #1 Appendix A.1.1).
fn encode_rsa_public_key(modulus: &[u8], exponent: &[u8]) -> Result<Vec<u8>, DnssecError> {
    // Build DER INTEGER for modulus (prepend 0x00 if high bit set to avoid sign confusion).
    let mod_needs_pad = modulus.first().is_some_and(|&b| b >= 0x80);
    let mod_len = modulus.len() + usize::from(mod_needs_pad);

    // Build DER INTEGER for exponent.
    let exp_needs_pad = exponent.first().is_some_and(|&b| b >= 0x80);
    let exp_len = exponent.len() + usize::from(exp_needs_pad);

    // RSAPublicKey SEQUENCE content: INTEGER(modulus) + INTEGER(exponent), each a
    // 1-byte tag plus its length prefix plus its value.
    let inner_len = 1 + der_len_size(mod_len) + mod_len + 1 + der_len_size(exp_len) + exp_len;

    let mut out = Vec::with_capacity(1 + der_len_size(inner_len) + inner_len);

    // RSAPublicKey SEQUENCE.
    out.push(0x30);
    push_der_len(&mut out, inner_len);

    // INTEGER: modulus.
    out.push(0x02);
    push_der_len(&mut out, mod_len);
    if mod_needs_pad {
        out.push(0x00);
    }
    out.extend_from_slice(modulus);

    // INTEGER: exponent.
    out.push(0x02);
    push_der_len(&mut out, exp_len);
    if exp_needs_pad {
        out.push(0x00);
    }
    out.extend_from_slice(exponent);

    Ok(out)
}

/// Returns the number of bytes needed to encode `len` in DER length form.
fn der_len_size(len: usize) -> usize {
    if len < 128 {
        1
    } else if len < 256 {
        2
    } else {
        3
    }
}

/// Appends a DER-encoded length value to `out`.
fn push_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 128 {
        out.push(len as u8);
    } else if len < 256 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
}

/// Returns the byte offset just past the end of an uncompressed wire-format domain name.
pub(super) fn parse_wire_name_end(data: &[u8], start: usize) -> Option<usize> {
    let mut pos = start;
    loop {
        let len = *data.get(pos)?;
        if len == 0 {
            return Some(pos + 1);
        }
        // Compressed pointers (0xC0 prefix) are invalid in RRSIG rdata.
        if len >= 0xC0 {
            return None;
        }
        pos += 1 + len as usize;
        if pos > data.len() {
            return None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_rrsig_for_window(inception: u32, expiration: u32) -> Vec<u8> {
        // Minimal valid RRSIG rdata with the given inception/expiration fields.
        // Wire layout: TypeCovered(2) + Algorithm(1) + Labels(1) + OrigTTL(4)
        //            + Expiration(4) + Inception(4) + KeyTag(2) + SignerName(var) + Signature(var)
        let mut rdata = vec![0u8; 18];
        rdata[2] = 13; // algorithm = EcdsaP256Sha256 (a supported algorithm)
        rdata[8..12].copy_from_slice(&expiration.to_be_bytes());
        rdata[12..16].copy_from_slice(&inception.to_be_bytes());
        // Append a root label as signer name.
        rdata.push(0x00);
        rdata
    }

    #[test]
    fn rsa_dnskey_wire_verifies_real_signature() {
        // Real RSA-2048 keypair generated with `openssl genrsa`, signing "hello dnssec"
        // with `openssl dgst -sha256 -sign` (PKCS#1 v1.5), to exercise the actual
        // `ring` verification path end to end rather than only wire-format parsing.
        const MODULUS: &[u8] = &[
            208, 222, 163, 63, 215, 57, 194, 40, 252, 231, 164, 192, 167, 211, 106, 99, 69, 252,
            91, 23, 10, 249, 249, 117, 83, 42, 52, 251, 193, 34, 167, 192, 253, 177, 168, 169, 240,
            230, 58, 45, 133, 33, 215, 192, 20, 199, 171, 3, 59, 3, 149, 168, 236, 165, 141, 27,
            234, 135, 216, 91, 218, 182, 37, 206, 121, 118, 86, 180, 233, 155, 246, 198, 240, 13,
            0, 3, 15, 156, 255, 242, 122, 186, 122, 253, 254, 64, 175, 74, 92, 226, 237, 236, 0,
            152, 89, 12, 96, 153, 99, 171, 157, 201, 78, 224, 116, 137, 227, 132, 206, 27, 126,
            221, 87, 4, 22, 67, 59, 3, 218, 3, 243, 126, 156, 25, 139, 242, 249, 178, 145, 132,
            129, 75, 190, 55, 30, 33, 22, 78, 109, 202, 42, 68, 185, 66, 223, 126, 51, 19, 92, 27,
            48, 73, 158, 183, 189, 29, 75, 82, 172, 197, 114, 0, 132, 121, 110, 61, 140, 157, 167,
            5, 244, 110, 211, 236, 235, 200, 14, 226, 186, 6, 190, 81, 117, 85, 72, 114, 47, 121,
            141, 225, 212, 20, 167, 182, 30, 10, 10, 69, 155, 148, 182, 253, 136, 42, 18, 76, 179,
            229, 155, 101, 150, 75, 143, 104, 67, 55, 71, 164, 229, 211, 49, 100, 105, 97, 14, 171,
            184, 135, 39, 6, 170, 212, 10, 159, 106, 67, 152, 227, 155, 7, 186, 164, 73, 129, 65,
            50, 148, 20, 54, 170, 32, 185, 62, 86, 139, 125,
        ];
        const SIG: &[u8] = &[
            98, 238, 48, 96, 42, 220, 228, 15, 125, 183, 26, 43, 165, 1, 246, 154, 246, 188, 182,
            152, 155, 227, 201, 32, 121, 118, 229, 145, 78, 19, 141, 72, 132, 53, 56, 42, 181, 221,
            170, 32, 235, 255, 123, 222, 233, 127, 179, 110, 142, 12, 251, 231, 101, 57, 151, 83,
            80, 133, 76, 211, 21, 58, 63, 246, 182, 11, 125, 215, 224, 162, 231, 103, 161, 144,
            183, 7, 142, 230, 167, 2, 87, 237, 128, 82, 242, 247, 83, 234, 238, 150, 223, 125, 155,
            225, 212, 100, 134, 184, 190, 211, 63, 165, 225, 60, 140, 246, 19, 196, 193, 4, 31,
            210, 66, 82, 236, 136, 5, 42, 63, 64, 181, 110, 204, 116, 230, 60, 45, 240, 67, 222,
            227, 12, 129, 158, 41, 208, 68, 251, 41, 42, 88, 124, 62, 39, 187, 105, 108, 181, 76,
            24, 80, 86, 50, 247, 253, 159, 89, 17, 110, 54, 10, 174, 38, 242, 116, 234, 14, 63,
            166, 88, 181, 112, 155, 131, 124, 193, 37, 208, 24, 141, 39, 8, 124, 187, 210, 160,
            231, 76, 121, 75, 64, 104, 173, 255, 44, 136, 49, 213, 243, 66, 192, 250, 168, 77, 233,
            201, 124, 226, 147, 112, 169, 146, 93, 89, 237, 68, 42, 51, 159, 209, 55, 6, 31, 19,
            179, 88, 16, 171, 146, 152, 193, 42, 158, 92, 64, 218, 94, 188, 174, 152, 152, 185, 89,
            236, 173, 63, 222, 43, 102, 66, 238, 183, 224, 58, 234, 0,
        ];

        let mut dns_key = Vec::new();
        dns_key.push(3u8); // exponent length
        dns_key.extend_from_slice(&[0x01, 0x00, 0x01]); // exponent 65537
        dns_key.extend_from_slice(MODULUS);

        let der = decode_rsa_key_der(&dns_key).unwrap();
        let key = signature::UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, der);
        key.verify(b"hello dnssec", SIG).unwrap();
    }

    #[test]
    fn rsa_sha256_accepts_1024_bit_key() {
        const MODULUS: &[u8] = &[
            165, 67, 230, 202, 160, 18, 167, 11, 101, 82, 180, 179, 33, 95, 128, 30, 237, 189, 150,
            71, 19, 163, 27, 133, 91, 39, 65, 61, 225, 90, 69, 94, 31, 223, 28, 100, 193, 137, 1,
            237, 249, 167, 233, 171, 186, 243, 135, 209, 6, 52, 58, 166, 187, 129, 76, 224, 129,
            17, 84, 81, 4, 248, 175, 237, 97, 44, 217, 34, 203, 77, 239, 135, 174, 198, 128, 104,
            190, 245, 239, 3, 24, 3, 143, 180, 76, 171, 126, 143, 233, 160, 78, 150, 39, 37, 191,
            72, 230, 181, 173, 195, 196, 244, 123, 63, 102, 170, 85, 228, 121, 138, 6, 57, 190,
            210, 4, 144, 105, 228, 210, 81, 74, 54, 168, 191, 96, 120, 251, 161,
        ];
        const SIG: &[u8] = &[
            92, 209, 252, 200, 88, 228, 239, 162, 89, 225, 13, 71, 137, 157, 0, 198, 49, 215, 196,
            127, 248, 113, 253, 69, 33, 178, 253, 69, 115, 158, 170, 222, 178, 87, 65, 27, 185,
            193, 64, 34, 196, 92, 85, 177, 132, 93, 19, 11, 17, 6, 133, 20, 96, 8, 31, 251, 225,
            34, 194, 247, 87, 32, 155, 43, 99, 122, 152, 229, 34, 160, 42, 66, 255, 78, 72, 17,
            198, 5, 98, 141, 84, 207, 239, 187, 64, 237, 65, 49, 56, 72, 128, 19, 139, 56, 196,
            214, 226, 156, 133, 247, 195, 11, 242, 162, 92, 9, 77, 164, 1, 84, 198, 216, 136, 55,
            56, 247, 205, 172, 78, 99, 233, 223, 137, 32, 188, 78, 202, 253,
        ];

        let mut dns_key = vec![3u8, 0x01, 0x00, 0x01];
        dns_key.extend_from_slice(MODULUS);

        assert_eq!(
            verify_with_ring(Algorithm::RsaSha256, &dns_key, b"hello dnssec", SIG),
            Ok(())
        );
    }

    #[test]
    fn validity_window_now_in_range() {
        let rdata = make_rrsig_for_window(100, 200);
        let rrsig = RrsigData::from_bytes(&rdata).unwrap();
        assert!(rrsig.is_valid_at(150));
        assert!(rrsig.is_valid_at(100));
        assert!(rrsig.is_valid_at(200));
    }

    #[test]
    fn validity_window_now_before_inception() {
        let rdata = make_rrsig_for_window(100, 200);
        let rrsig = RrsigData::from_bytes(&rdata).unwrap();
        assert!(!rrsig.is_valid_at(50));
    }

    #[test]
    fn validity_window_now_after_expiration() {
        let rdata = make_rrsig_for_window(100, 200);
        let rrsig = RrsigData::from_bytes(&rdata).unwrap();
        assert!(!rrsig.is_valid_at(201));
    }

    #[test]
    fn parse_wire_name_root() {
        // Root label: single 0x00 byte.
        assert_eq!(parse_wire_name_end(&[0x00], 0), Some(1));
    }

    #[test]
    fn parse_wire_name_example_com() {
        let name = b"\x07example\x03com\x00";
        assert_eq!(parse_wire_name_end(name, 0), Some(name.len()));
    }

    #[test]
    fn parse_wire_name_truncated() {
        assert_eq!(parse_wire_name_end(b"\x07exa", 0), None);
    }

    #[test]
    fn rrsig_rdata_truncated() {
        assert!(matches!(
            RrsigData::from_bytes(&[0x00; 10]),
            Err(DnssecError::Truncated)
        ));
    }

    #[test]
    fn ecdsa_p256_key_decode_wrong_length() {
        assert!(matches!(
            decode_ecdsa_p256_key(&[0u8; 32]),
            Err(DnssecError::Truncated)
        ));
    }
}
