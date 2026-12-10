/// Checks whether a sorted NSEC chain proves that `qname` does not exist (NXDOMAIN).
///
/// Returns `true` when at least one NSEC record covers the canonical interval
/// `(owner, next_name)` that encloses `qname` (RFC 4035 §5.4).
///
/// `nsec_owners` and `nsec_next_names` are parallel slices of lowercase wire-format
/// domain names extracted from the Authority section of the response.
pub fn prove_nxdomain_nsec(
    qname_wire: &[u8],
    nsec_owners: &[&[u8]],
    nsec_next_names: &[&[u8]],
) -> bool {
    if nsec_owners.len() != nsec_next_names.len() {
        return false;
    }
    nsec_owners
        .iter()
        .zip(nsec_next_names.iter())
        .any(|(owner, next)| covers_name(owner, next, qname_wire))
}

/// Checks whether a sorted NSEC chain proves that `qname` has no records of `qtype` (NODATA).
///
/// Returns `true` when an NSEC record matches `qname` exactly and the type bitmap does not
/// include `qtype` (RFC 4035 §5.4).
///
/// `nsec_owner` is the NSEC owner name; `type_bitmap` is the raw bitmap field from NSEC rdata.
pub fn prove_nodata_nsec(
    qname_wire: &[u8],
    nsec_owner: &[u8],
    type_bitmap: &[u8],
    qtype: u16,
) -> bool {
    // Owner must match the queried name exactly.
    if !names_equal(nsec_owner, qname_wire) {
        return false;
    }
    // The type must NOT appear in the bitmap.
    !bitmap_has_type(type_bitmap, qtype)
}

/// The fields of NSEC rdata (RFC 4034 §4.1) that denial proofs read.
pub struct NsecRdata<'a> {
    /// Next owner name in the zone's canonical order, uncompressed wire format.
    pub next_name: &'a [u8],
    /// Types present at the NSEC owner (RFC 4034 §4.1.2).
    pub type_bitmap: &'a [u8],
}

impl<'a> NsecRdata<'a> {
    /// Parses NSEC rdata; returns `None` when the next name is malformed.
    pub fn from_bytes(rdata: &'a [u8]) -> Option<Self> {
        let name_len = uncompressed_name_len(rdata)?;
        Some(Self {
            next_name: &rdata[..name_len],
            type_bitmap: &rdata[name_len..],
        })
    }
}

/// Returns the byte length of the uncompressed wire name at the start of `wire`.
///
/// NSEC rdata may not use compression (RFC 4034 §4.1.1), so a pointer is malformed.
fn uncompressed_name_len(wire: &[u8]) -> Option<usize> {
    let mut pos = 0;
    loop {
        let len = *wire.get(pos)? as usize;
        if len == 0 {
            return Some(pos + 1);
        }
        if len > 63 {
            return None;
        }
        pos += 1 + len;
    }
}

/// Iterates `name` and then each of its ancestors up to and including the root.
///
/// Every item is a suffix of `name`, so no allocation happens. `name` must be a
/// well-formed uncompressed wire name.
pub(super) fn self_and_ancestors(name: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut next = Some(0usize);
    std::iter::from_fn(move || {
        let pos = next?;
        let len = *name.get(pos)? as usize;
        next = (len != 0).then_some(pos + 1 + len);
        Some(&name[pos..])
    })
}

/// Returns whether `name` sits strictly below `ancestor` in the DNS tree.
pub(super) fn is_strict_subdomain(name: &[u8], ancestor: &[u8]) -> bool {
    self_and_ancestors(name)
        .skip(1)
        .any(|suffix| names_equal(suffix, ancestor))
}

/// Returns `true` when `qname` falls strictly between `owner` and `next` in canonical DNS order.
///
/// Handles the zone apex wrap-around case: when `next` sorts before `owner` (last interval
/// in the zone), the covered range is `(owner, end-of-zone] ∪ [start-of-zone, next)`.
pub(super) fn covers_name(owner: &[u8], next: &[u8], qname: &[u8]) -> bool {
    let normal = canonical_compare(owner, next).is_lt();
    if normal {
        // Normal interval: owner < next.
        canonical_compare(owner, qname).is_lt() && canonical_compare(qname, next).is_lt()
    } else {
        // Wrap-around: next <= owner (last interval wraps to start of zone).
        canonical_compare(owner, qname).is_lt() || canonical_compare(qname, next).is_lt()
    }
}

/// Compares two wire-format domain names in canonical DNS order (RFC 4034 §6.1).
///
/// Canonical order compares labels right-to-left, with each label compared
/// octet-by-octet in case-insensitive ASCII order.
fn canonical_compare(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    let a_labels = collect_labels(a);
    let b_labels = collect_labels(b);

    // Compare from the rightmost label inward.
    let max_len = a_labels.len().max(b_labels.len());
    for i in 0..max_len {
        let a_label = a_labels
            .get(a_labels.len().wrapping_sub(1 + i))
            .copied()
            .unwrap_or(&[][..]);
        let b_label = b_labels
            .get(b_labels.len().wrapping_sub(1 + i))
            .copied()
            .unwrap_or(&[][..]);

        for (ac, bc) in a_label.iter().zip(b_label.iter()) {
            let ac = ac.to_ascii_lowercase();
            let bc = bc.to_ascii_lowercase();
            match ac.cmp(&bc) {
                std::cmp::Ordering::Equal => {}
                other => return other,
            }
        }
        match a_label.len().cmp(&b_label.len()) {
            std::cmp::Ordering::Equal => {}
            other => return other,
        }
    }
    a_labels.len().cmp(&b_labels.len())
}

/// Collects labels from a wire-format domain name into a `Vec` of byte slices.
fn collect_labels(name: &[u8]) -> Vec<&[u8]> {
    let mut labels = Vec::new();
    let mut pos = 0;
    while pos < name.len() {
        let len = name[pos] as usize;
        if len == 0 {
            break;
        }
        let end = pos + 1 + len;
        if end > name.len() {
            break;
        }
        labels.push(&name[pos + 1..end]);
        pos = end;
    }
    labels
}

/// Case-insensitive equality for wire-format domain names.
pub(super) fn names_equal(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .all(|(x, y)| x.eq_ignore_ascii_case(y))
}

/// Returns `true` when the NSEC type bitmap includes the given RR type.
///
/// Type bitmap format per RFC 4034 §4.1.2: a series of Window blocks, each with
/// Window(1) + Bitmap Length(1) + Bitmap(N) bytes.
pub fn bitmap_has_type(bitmap: &[u8], rtype: u16) -> bool {
    let window = (rtype >> 8) as u8;
    let bit_offset = (rtype & 0xFF) as usize;
    let byte_idx = bit_offset / 8;
    let bit_idx = 7 - (bit_offset % 8);

    let mut pos = 0;
    while pos + 2 <= bitmap.len() {
        let win = bitmap[pos];
        let blen = bitmap[pos + 1] as usize;
        pos += 2;
        if pos + blen > bitmap.len() {
            break;
        }
        if win == window {
            if byte_idx < blen {
                return bitmap[pos + byte_idx] & (1 << bit_idx) != 0;
            }
            return false;
        }
        pos += blen;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nsec_rdata_splits_next_name_from_bitmap() {
        let rdata = b"\x01b\x07example\x00\x00\x01\x40";
        let nsec = NsecRdata::from_bytes(rdata).unwrap();
        assert_eq!(nsec.next_name, b"\x01b\x07example\x00");
        assert_eq!(nsec.type_bitmap, b"\x00\x01\x40");
    }

    #[test]
    fn nsec_rdata_rejects_compression_pointer() {
        assert!(NsecRdata::from_bytes(b"\xc0\x0c\x00").is_none());
    }

    #[test]
    fn self_and_ancestors_walks_to_root() {
        let names: Vec<&[u8]> = self_and_ancestors(b"\x01a\x07example\x00").collect();
        assert_eq!(
            names,
            vec![&b"\x01a\x07example\x00"[..], b"\x07example\x00", b"\x00"]
        );
    }

    #[test]
    fn strict_subdomain_excludes_self_and_siblings() {
        let zone = b"\x07example\x00";
        assert!(is_strict_subdomain(b"\x01a\x07EXAMPLE\x00", zone));
        assert!(!is_strict_subdomain(zone, zone));
        assert!(!is_strict_subdomain(b"\x08xexample\x00", zone));
    }

    #[test]
    fn canonical_compare_root_is_smallest() {
        let root = b"\x00";
        let a = b"\x01a\x00";
        assert!(canonical_compare(root, a).is_lt());
    }

    #[test]
    fn canonical_compare_right_to_left() {
        // "b.example" > "a.example" (compare "b" vs "a" in leftmost label after zone)
        let a = b"\x01a\x07example\x00";
        let b = b"\x01b\x07example\x00";
        assert!(canonical_compare(a, b).is_lt());
    }

    #[test]
    fn canonical_compare_depth_matters() {
        // "example." < "a.example." (shorter name sorts before longer in same zone)
        let zone = b"\x07example\x00";
        let sub = b"\x01a\x07example\x00";
        assert!(canonical_compare(zone, sub).is_lt());
    }

    #[test]
    fn bitmap_has_type_a_record() {
        // Type A = 1 → window 0, bit offset 1 → byte 0, bit 6.
        // Byte 0 = 0b01000000 = 0x40.
        let bitmap = &[0x00, 0x01, 0x40u8]; // window=0, len=1, bitmap=0x40
        assert!(bitmap_has_type(bitmap, 1));
        assert!(!bitmap_has_type(bitmap, 2));
    }

    #[test]
    fn bitmap_has_type_ns_record() {
        // Type NS = 2 → window 0, bit offset 2 → byte 0, bit 5 = 0x20.
        let bitmap = &[0x00, 0x01, 0x20u8];
        assert!(bitmap_has_type(bitmap, 2));
        assert!(!bitmap_has_type(bitmap, 1));
    }

    #[test]
    fn covers_name_normal_interval() {
        let owner = b"\x01a\x07example\x00";
        let next = b"\x01c\x07example\x00";
        let qname = b"\x01b\x07example\x00";
        assert!(covers_name(owner, next, qname));
    }

    #[test]
    fn covers_name_outside_interval() {
        let owner = b"\x01a\x07example\x00";
        let next = b"\x01c\x07example\x00";
        let qname = b"\x01d\x07example\x00";
        assert!(!covers_name(owner, next, qname));
    }

    #[test]
    fn prove_nodata_matching_owner_without_type() {
        let qname = b"\x07example\x00";
        // Bitmap has only NS (type 2), not A (type 1).
        let bitmap = &[0x00, 0x01, 0x20u8]; // NS present, A absent
        assert!(prove_nodata_nsec(qname, qname, bitmap, 1 /* A */));
    }
}
