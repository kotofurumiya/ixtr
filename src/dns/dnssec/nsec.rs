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

/// Returns `true` when `qname` falls strictly between `owner` and `next` in canonical DNS order.
///
/// Handles the zone apex wrap-around case: when `next` sorts before `owner` (last interval
/// in the zone), the covered range is `(owner, end-of-zone] ∪ [start-of-zone, next)`.
fn covers_name(owner: &[u8], next: &[u8], qname: &[u8]) -> bool {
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
fn names_equal(a: &[u8], b: &[u8]) -> bool {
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
