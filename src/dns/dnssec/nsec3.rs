use ring::digest;

use super::nsec::bitmap_has_type;

/// Computes the NSEC3 hash of a domain name (RFC 5155 §5).
///
/// `owner_name_wire` must be the domain name in uncompressed wire format (lowercase).
/// Only algorithm 1 (SHA-1) is currently defined by RFC 5155.
pub fn nsec3_hash(
    algorithm: u8,
    iterations: u16,
    salt: &[u8],
    owner_name_wire: &[u8],
) -> Option<Vec<u8>> {
    // Only SHA-1 is defined for NSEC3 (RFC 5155 §11).
    if algorithm != 1 {
        return None;
    }

    // IH(0) = SHA-1(owner_name || salt).
    // IH(n) = SHA-1(IH(n-1) || salt) for n in 1..=iterations.
    let mut hash = {
        let mut ctx = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
        ctx.update(owner_name_wire);
        ctx.update(salt);
        ctx.finish().as_ref().to_vec()
    };

    for _ in 0..iterations {
        let mut ctx = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
        ctx.update(&hash);
        ctx.update(salt);
        hash = ctx.finish().as_ref().to_vec();
    }

    Some(hash)
}

/// Checks whether a set of NSEC3 records proves NXDOMAIN for `qname_wire`.
///
/// `nsec3_hashed_owners` are the base32hex-decoded hash values of the NSEC3 owners.
/// `nsec3_next_hashes` are the Next Hashed Owner Name fields from the NSEC3 rdata.
/// `algorithm`, `iterations`, `salt` are the NSEC3 parameters (must be consistent across records).
///
/// Returns `true` when at least one NSEC3 record covers the hash of `qname_wire`.
pub fn prove_nxdomain_nsec3(
    qname_wire: &[u8],
    algorithm: u8,
    iterations: u16,
    salt: &[u8],
    nsec3_hashed_owners: &[&[u8]],
    nsec3_next_hashes: &[&[u8]],
) -> bool {
    let Some(qhash) = nsec3_hash(algorithm, iterations, salt, qname_wire) else {
        return false;
    };
    if nsec3_hashed_owners.len() != nsec3_next_hashes.len() {
        return false;
    }
    nsec3_hashed_owners
        .iter()
        .zip(nsec3_next_hashes.iter())
        .any(|(owner, next)| hash_covers(&qhash, owner, next))
}

/// Checks whether a single NSEC3 record proves NODATA for `qname_wire` and `qtype`.
pub fn prove_nodata_nsec3(
    qname_wire: &[u8],
    algorithm: u8,
    iterations: u16,
    salt: &[u8],
    nsec3_hashed_owner: &[u8],
    type_bitmap: &[u8],
    qtype: u16,
) -> bool {
    let Some(qhash) = nsec3_hash(algorithm, iterations, salt, qname_wire) else {
        return false;
    };
    qhash.as_slice() == nsec3_hashed_owner && !bitmap_has_type(type_bitmap, qtype)
}

/// The fields of NSEC3 rdata (RFC 5155 §3.2).
pub struct Nsec3Rdata<'a> {
    pub hash_algorithm: u8,
    pub flags: u8,
    pub iterations: u16,
    pub salt: &'a [u8],
    /// Hash of the next owner name in hash order, already binary (not base32hex).
    pub next_hashed_owner: &'a [u8],
    pub type_bitmap: &'a [u8],
}

impl<'a> Nsec3Rdata<'a> {
    /// Parses NSEC3 rdata; returns `None` when a length field runs past the end.
    pub fn from_bytes(rdata: &'a [u8]) -> Option<Self> {
        let (&hash_algorithm, rest) = rdata.split_first()?;
        let (&flags, rest) = rest.split_first()?;
        let (iterations, rest) = rest.split_first_chunk::<2>()?;
        let (&salt_len, rest) = rest.split_first()?;
        let (salt, rest) = rest.split_at_checked(salt_len as usize)?;
        let (&hash_len, rest) = rest.split_first()?;
        let (next_hashed_owner, type_bitmap) = rest.split_at_checked(hash_len as usize)?;
        Some(Self {
            hash_algorithm,
            flags,
            iterations: u16::from_be_bytes(*iterations),
            salt,
            next_hashed_owner,
            type_bitmap,
        })
    }

    /// Whether this record may span insecure delegations that have no NSEC3 of
    /// their own (RFC 5155 §6).
    pub fn opt_out(&self) -> bool {
        self.flags & 0x01 != 0
    }

    /// Whether this record's owner is the NSEC3 hash of `name_wire`.
    pub fn matches(&self, hashed_owner: &[u8], name_wire: &[u8]) -> bool {
        self.hash_of(name_wire).as_deref() == Some(hashed_owner)
    }

    /// Whether the hash of `name_wire` falls strictly between this record's owner
    /// hash and its next hash, which proves that `name_wire` does not exist.
    pub fn covers(&self, hashed_owner: &[u8], name_wire: &[u8]) -> bool {
        self.hash_of(name_wire)
            .is_some_and(|hash| hash_covers(&hash, hashed_owner, self.next_hashed_owner))
    }

    fn hash_of(&self, name_wire: &[u8]) -> Option<Vec<u8>> {
        nsec3_hash(self.hash_algorithm, self.iterations, self.salt, name_wire)
    }
}

/// Decodes the first label of an NSEC3 owner name, the base32hex hash of the name
/// it stands for (RFC 5155 §3, RFC 4648 §7, unpadded and case-insensitive).
pub fn decode_hashed_label(label: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(label.len() * 5 / 8);
    let mut buffer = 0u32;
    let mut bits = 0;
    for &c in label {
        let value = match c.to_ascii_lowercase() {
            c @ b'0'..=b'9' => c - b'0',
            c @ b'a'..=b'v' => c - b'a' + 10,
            _ => return None,
        };
        buffer = (buffer << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    Some(out)
}

/// Returns `true` when `hash` falls in the half-open interval `(owner, next)` in hash order.
fn hash_covers(hash: &[u8], owner: &[u8], next: &[u8]) -> bool {
    let normal = owner < next;
    if normal {
        owner < hash && hash < next
    } else {
        // Wrap-around: last interval in the zone.
        owner < hash || hash < next
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nsec3_rdata_parses_fields() {
        // alg 1, opt-out, 10 iterations, salt AB CD, 2-byte hash, bitmap.
        let rdata = [1, 1, 0, 10, 2, 0xAB, 0xCD, 2, 0x11, 0x22, 0, 1, 0x40];
        let r = Nsec3Rdata::from_bytes(&rdata).unwrap();
        assert_eq!(r.hash_algorithm, 1);
        assert!(r.opt_out());
        assert_eq!(r.iterations, 10);
        assert_eq!(r.salt, &[0xAB, 0xCD]);
        assert_eq!(r.next_hashed_owner, &[0x11, 0x22]);
        assert_eq!(r.type_bitmap, &[0, 1, 0x40]);
    }

    #[test]
    fn nsec3_rdata_rejects_truncated_salt() {
        assert!(Nsec3Rdata::from_bytes(&[1, 0, 0, 0, 4, 0xAB]).is_none());
    }

    #[test]
    fn decode_hashed_label_matches_rfc5155_example() {
        // RFC 5155 Appendix A: H(example) = 0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.
        let hash = decode_hashed_label(b"0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TOM").unwrap();
        let expected = nsec3_hash(1, 12, &[0xAA, 0xBB, 0xCC, 0xDD], b"\x07example\x00");
        assert_eq!(Some(hash), expected);
    }

    #[test]
    fn decode_hashed_label_rejects_non_base32hex() {
        assert!(decode_hashed_label(b"0p9z").is_none());
    }

    #[test]
    fn nsec3_hash_unknown_algorithm_returns_none() {
        assert!(nsec3_hash(2, 0, &[], b"\x00").is_none());
    }

    #[test]
    fn nsec3_hash_zero_iterations_deterministic() {
        let h1 = nsec3_hash(1, 0, &[], b"\x07example\x03com\x00").unwrap();
        let h2 = nsec3_hash(1, 0, &[], b"\x07example\x03com\x00").unwrap();
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 20); // SHA-1 output
    }

    #[test]
    fn nsec3_hash_salt_changes_result() {
        let h1 = nsec3_hash(1, 0, &[], b"\x07example\x03com\x00").unwrap();
        let h2 = nsec3_hash(1, 0, &[0xAB], b"\x07example\x03com\x00").unwrap();
        assert_ne!(h1, h2);
    }

    #[test]
    fn hash_covers_normal_interval() {
        assert!(hash_covers(&[0x50], &[0x40], &[0x60]));
        assert!(!hash_covers(&[0x70], &[0x40], &[0x60]));
    }

    #[test]
    fn hash_covers_wraparound() {
        // Wrap: owner=0xF0, next=0x10, covers 0xFF and 0x05.
        assert!(hash_covers(&[0xFF], &[0xF0], &[0x10]));
        assert!(hash_covers(&[0x05], &[0xF0], &[0x10]));
        assert!(!hash_covers(&[0x50], &[0xF0], &[0x10]));
    }
}
