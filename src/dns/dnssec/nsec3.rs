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
