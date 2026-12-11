use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;

use crate::dns::errors::DnsMessageError;

/// Represents a DNS domain name as a single dot-separated string (e.g. "www.example.com").
///
/// Storing the name as a flat `String` avoids the `Vec<String>` overhead that
/// would arise from splitting into individual labels.  Label encoding is deferred
/// to serialization time via [`write_qname_to`](Domain::write_qname_to).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Domain {
    name: String,
}

impl FromStr for Domain {
    type Err = std::convert::Infallible;

    /// Creates a `Domain` from a string slice.
    ///
    /// A trailing dot (root label) is stripped so that "example.com." and
    /// "example.com" hash identically.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self::new(s))
    }
}

impl Domain {
    /// Creates a `Domain` from a string.
    ///
    /// A trailing dot (root label) is stripped so that "example.com." and
    /// "example.com" hash identically.
    pub fn new(domain: impl AsRef<str>) -> Self {
        let mut name = domain.as_ref().to_owned();
        // Strip the trailing root dot to normalise "example.com." → "example.com".
        if name.ends_with('.') {
            name.pop();
        }
        Self { name }
    }

    /// Returns the number of bytes this domain occupies in DNS wire format.
    ///
    /// Each label contributes 1 byte for its length prefix plus the label bytes.
    /// The root null terminator adds 1 more byte.  No allocation is performed.
    pub fn wire_len(&self) -> usize {
        if self.name.is_empty() {
            // Root domain: just the null terminator.
            return 1;
        }
        self.name.split('.').map(|s| 1 + s.len()).sum::<usize>() + 1
    }

    /// Writes the domain in DNS QNAME wire format directly into `buf`.
    ///
    /// Each label is prefixed with its 1-byte length and the sequence is terminated
    /// with a zero byte.  No name compression is applied.
    pub fn write_qname_to(&self, buf: &mut Vec<u8>) {
        for label in self.name.split('.') {
            if label.is_empty() {
                continue;
            }
            let bytes = label.as_bytes();
            buf.push(bytes.len() as u8);
            buf.extend_from_slice(bytes);
        }
        buf.push(0);
    }

    /// Writes the domain in DNS QNAME wire format with RFC 1035 name compression.
    ///
    /// `names` maps suffix strings to their first absolute write offset within the
    /// DNS message.  `buf` must contain all message bytes written so far so that
    /// `buf.len()` equals the current message write offset.
    ///
    /// When a suffix already appears in `names`, a 2-byte pointer replaces it
    /// (top 2 bits = 11, lower 14 bits = target offset).  Otherwise the label is
    /// written verbatim and every suffix starting at that label is recorded.
    pub fn write_qname_compressed(&self, buf: &mut Vec<u8>, names: &mut HashMap<String, u16>) {
        if self.name.is_empty() {
            // Root domain: single null byte terminator.
            buf.push(0);
            return;
        }

        // Walk each label position via byte offset into self.name.
        let mut pos = 0usize;
        loop {
            let suffix = &self.name[pos..];

            if let Some(&ptr_offset) = names.get(suffix) {
                // Suffix already written: emit a compression pointer and stop.
                let ptr = 0xC000u16 | ptr_offset;
                buf.extend_from_slice(&ptr.to_be_bytes());
                return;
            }

            // Record this suffix's write position before emitting any bytes.
            let write_offset = buf.len() as u16;
            if write_offset <= 0x3FFF {
                names.insert(suffix.to_string(), write_offset);
            }

            // Determine where this label ends (at the next dot or end of string).
            let label_end = suffix.find('.').map(|i| pos + i).unwrap_or(self.name.len());
            let label = &self.name[pos..label_end];
            buf.push(label.len() as u8);
            buf.extend_from_slice(label.as_bytes());

            if label_end == self.name.len() {
                // All labels written without finding a compressible suffix.
                break;
            }
            pos = label_end + 1; // Advance past the dot.
        }
        buf.push(0); // Null terminator.
    }

    /// Serializes the `Domain` into a DNS QNAME format (vector of bytes).
    /// This serialization does not handle DNS name compression.
    ///
    /// Each label is prefixed with its length byte and terminated with a zero byte.
    pub fn to_qname_full(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(self.wire_len());
        self.write_qname_to(&mut buf);
        buf
    }

    /// Returns the uncompressed wire encoding with all labels lowercased (RFC 4034 §6.2).
    ///
    /// DNSSEC canonical form requires lowercase labels when building the signed data.
    /// This differs from `to_qname_full`, which preserves the original label casing.
    pub fn to_canonical_wire(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.wire_len());
        for label in self.name.split('.') {
            if label.is_empty() {
                continue;
            }
            let lower = label.to_ascii_lowercase();
            out.push(lower.len() as u8);
            out.extend_from_slice(lower.as_bytes());
        }
        out.push(0);
        out
    }

    /// Returns the parent zone name, or `None` for the root zone.
    ///
    /// "example.com" → `Some("com")`, "com" → `Some(".")`, "." → `None`.
    /// Root is represented as `"."` so callers can match it against trust anchor zone names.
    pub fn parent_zone(&self) -> Option<String> {
        let trimmed = self.name.trim_end_matches('.');
        if trimmed.is_empty() {
            return None;
        }
        match trimmed.find('.') {
            Some(dot) => Some(trimmed[dot + 1..].to_string()),
            None => Some(".".to_string()), // TLD's parent is the root
        }
    }

    /// Parses an uncompressed wire-format name and returns the dotted-label string.
    ///
    /// Used to extract signer names from RRSIG rdata, where RFC 4034 §3.1.7 prohibits
    /// name compression.  Returns `"."` for the root zone so callers can match against
    /// trust anchor zone names, and `None` on malformed input.
    pub fn from_uncompressed_wire(wire: &[u8]) -> Option<String> {
        let (domain, _) = parse_domain_from_message(wire, 0).ok()?;
        // Represent root as "." to match trust anchor zone naming conventions.
        if domain.is_empty() {
            Some(".".to_string())
        } else {
            Some(domain)
        }
    }
}

impl fmt::Display for Domain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)
    }
}

/// Parses a DNS domain name (QNAME) from a raw message buffer.
///
/// A QNAME is represented as a sequence of labels, and the sequence terminates
/// with a zero-length label (a single null byte `0x00`). Each label is prefixed
/// by a single byte specifying its length.
///
/// To reduce message size, DNS uses a compression scheme (RFC 1035, Section 4.1.4).
/// If a length byte's two most significant bits are `11`, the following 14 bits
/// form a pointer to another location in the message where the rest of the name is stored.
///
/// ### Example of an uncompressed name "www.example.com":
/// `\x03www\x07example\x03com\x00`
///
/// ### Example of a compression pointer:
/// `\xc0\x0c` (binary `11000000 00001100`) is a pointer to offset 12 in the message.
///
/// Returns parsed domain and QNAME size as byte.
pub fn parse_domain_from_message(
    msg: &[u8],
    pos: usize,
) -> Result<(String, usize), DnsMessageError> {
    // `cur` tracks the current parsing position in the message buffer.
    // It's initialized to `pos` and may jump if compression pointers are followed.
    let mut cur = pos;
    let mut domain = "".to_string();
    let mut qname_size: usize = 0;

    // To prevent infinite loops from malformed messages with circular
    // compression pointers, we limit the number of jumps.
    let mut jump_count = 0;
    const MAX_JUMPS: u8 = 8;

    loop {
        // Read the label's length or the first byte of a compression pointer.
        let size = match msg.get(cur) {
            Some(s) => *s as usize,
            None => return Err(DnsMessageError::InvalidQnamePointer(cur)),
        };

        // A size of 0x00 indicates the null label, which terminates the domain name.
        if size == 0x00 {
            break;
        }

        // Check if the two most significant bits are `11`, indicating a compression pointer.
        // Pointer format (16 bits):
        // +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
        // | 1| 1|                OFFSET (14 bits)         |
        // +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
        if size & 0b1100_0000 == 0b1100_0000 {
            // A pointer is two bytes long, so we must read the next byte.
            let second_byte = match msg.get(cur + 1) {
                Some(b) => *b as usize,
                None => return Err(DnsMessageError::InvalidQnamePointer(cur + 1)),
            };

            // Construct the 14-bit offset from the two bytes. The offset is calculated
            // from the beginning of the DNS message (`msg` slice).
            let offset = ((size & 0b0011_1111) << 8) | second_byte;

            jump_count += 1;
            if jump_count > MAX_JUMPS {
                return Err(DnsMessageError::InvalidSection(
                    "too many compression pointer jumps".into(),
                ));
            }

            // Follow the pointer. We `continue` here because a pointer can point
            // to another pointer, and the name parsing should resume from the new location.
            cur = offset;
            continue;
        }

        // If it's not a pointer, it's a standard label (length followed by content).

        // Enforce RFC 1035 §2.3.4: each label must be 63 octets or fewer.
        if size > 63 {
            return Err(DnsMessageError::InvalidSection(
                "label exceeds 63-byte RFC 1035 limit".into(),
            ));
        }

        let s_start = cur + 1;
        let s_end = s_start + size;

        // Extract the label bytes and convert them to a string.
        let label_bytes = match msg.get(s_start..s_end) {
            Some(s) => s,
            None => return Err(DnsMessageError::InvalidQnamePointer(s_start)),
        };
        let label_part = match std::str::from_utf8(label_bytes) {
            Ok(s) => s,
            // DNS labels are technically binary (RFC 1035 §2.3.1 permits any octet except
            // the null byte), but storing them as arbitrary bytes would require the Domain
            // type to become Vec<u8> throughout the codebase. Rejecting non-UTF-8 labels
            // is a deliberate strictness trade-off: it simplifies downstream handling while
            // only affecting rare binary-label usage in practice.
            Err(e) => return Err(DnsMessageError::InternalError(format!("{e}"))),
        };

        if !domain.is_empty() {
            domain.push('.');
        }

        domain.push_str(label_part);

        // Enforce RFC 1035 §2.3.4: total name must be 253 characters or fewer
        // (255 wire bytes minus the leading length byte and trailing null).
        if domain.len() > 253 {
            return Err(DnsMessageError::InvalidSection(
                "domain name exceeds 253-character RFC 1035 limit".into(),
            ));
        }

        // If we're not following a compression pointer, add this label's on-wire size
        // to our total. The size consists of the label's content (`size`) plus its
        // 1-byte length prefix.
        if jump_count == 0 {
            qname_size += 1 + size;
        }

        // Advance the cursor past the current label to read the next one.
        cur = s_end;
    }

    // Finalize the QNAME size based on how the name terminated.
    match jump_count {
        // If jump_count is 0, the name was not compressed and ends with a 1-byte
        // null terminator (0x00).
        0 => qname_size += 1,
        // Otherwise, the name was compressed and terminated with a 2-byte pointer.
        _ => qname_size += 2,
    }

    Ok((domain, qname_size))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use crate::dns::{
        dns_message::{DnsMessage, Domain, parse_domain_from_message},
        errors::DnsMessageError,
    };

    #[test]
    fn to_canonical_wire_root() {
        assert_eq!(Domain::new(".").to_canonical_wire(), &[0x00]);
    }

    #[test]
    fn to_canonical_wire_example_com() {
        assert_eq!(
            Domain::new("example.com").to_canonical_wire(),
            b"\x07example\x03com\x00"
        );
    }

    #[test]
    fn to_canonical_wire_lowercases_labels() {
        assert_eq!(
            Domain::new("EXAMPLE.COM").to_canonical_wire(),
            b"\x07example\x03com\x00"
        );
    }

    // RFC 4343 §3: only ASCII letters fold. Folding other code points would change
    // the signed bytes (and for some, their length), breaking valid signatures.
    #[test]
    fn to_canonical_wire_folds_only_ascii_letters() {
        assert_eq!(
            Domain::new("ÉX.COM").to_canonical_wire(),
            "\x03Éx\x03com\x00".as_bytes()
        );
    }

    #[test]
    fn from_uncompressed_wire_root() {
        assert_eq!(
            Domain::from_uncompressed_wire(&[0x00]),
            Some(".".to_string())
        );
    }

    #[test]
    fn from_uncompressed_wire_example_com() {
        let wire = b"\x07example\x03com\x00";
        assert_eq!(
            Domain::from_uncompressed_wire(wire),
            Some("example.com".to_string())
        );
    }

    #[test]
    fn parent_zone_tld_returns_root() {
        assert_eq!(Domain::new("com").parent_zone(), Some(".".to_string()));
    }

    #[test]
    fn parent_zone_example_com() {
        assert_eq!(
            Domain::new("example.com").parent_zone(),
            Some("com".to_string())
        );
    }

    #[test]
    fn parent_zone_root_returns_none() {
        assert!(Domain::new(".").parent_zone().is_none());
    }

    #[test]
    fn test_parse_domain() {
        let d = Domain::new("www.example.com");
        assert_eq!(d.to_string(), "www.example.com");
    }

    #[test]
    fn test_parse_domain_with_trailing_period() {
        let d = Domain::new("www.example.com.");
        assert_eq!(d.to_string(), "www.example.com");
    }

    #[test]
    fn test_parse_domain_from_dns_message() {
        // header has 12 bytes length
        let header: Vec<u8> = vec![0; 12];
        let name = b"\x03www\x07example\x03com\x00".to_vec();
        let msg = [header, name].concat();

        match parse_domain_from_message(&msg, 12) {
            Ok(p) => assert_eq!(p, ("www.example.com".to_string(), 17)),
            Err(e) => panic!("failed to parse domain: {e}"),
        }
    }

    #[test]
    fn test_parse_compressed_domain_from_dns_message() {
        // This test simulates a DNS message with multiple records and name compression.
        // The layout is as follows:
        //
        // Offset | Content
        // -------|----------------------------------------------------
        // 0-11   | Dummy Header
        // 12     | \x07example\x03com\x00  (example.com)
        // 25     | \x03www\xc0\x0c          (www.example.com, pointer to offset 12)
        //
        // \xc0\x0c -> 11000000 00001100 -> pointer to offset 12
        let header: Vec<u8> = vec![0; 12]; // 12-byte dummy header

        // 1. "example.com" at offset 12
        let name1 = b"\x07example\x03com\x00".to_vec();

        // 2. "www.example.com" at offset 25 (12 + name1.len())
        //    It starts with "www" and then points to "example.com" at offset 12.
        let name2 = b"\x03www\xc0\x0c".to_vec(); // \xc0\x0c is a pointer to offset 12

        let msg = [header, name1, name2].concat();

        // Parse "www.example.com" starting at offset 25.
        // The parser should read "www" and then jump to offset 12 for "example.com".
        let offset_name2 = 25;
        match parse_domain_from_message(&msg, offset_name2) {
            Ok(p) => assert_eq!(
                p,
                ("www.example.com".to_string(), 6),
                "Failed simple compression test"
            ),
            Err(e) => panic!("Failed to parse simple compressed domain: {e}"),
        }
    }

    #[test]
    fn test_parse_multiple_compressed_domain_from_dns_message() {
        // This test simulates a DNS message with multiple records and name compression.
        // The layout is as follows:
        //
        // Offset | Content
        // -------|----------------------------------------------------
        // 0-11   | Dummy Header
        // 12     | \x07example\x03com\x00  (example.com)
        // 25     | \x03www\xc0\x0c          (www.example.com, pointer to offset 12)
        // 31     | \x04mail\xc0\x19          (mail.www.example.com, pointer to offset 25)
        //
        // \xc0\x0c -> 11000000 00001100 -> pointer to offset 12
        // \xc0\x19 -> 11000000 00011001 -> pointer to offset 25
        let header: Vec<u8> = vec![0; 12]; // 12-byte dummy header

        // 1. "example.com" at offset 12
        let name1 = b"\x07example\x03com\x00".to_vec();

        // 2. "www.example.com" at offset 25 (12 + name1.len())
        //    It starts with "www" and then points to "example.com" at offset 12.
        let name2 = b"\x03www\xc0\x0c".to_vec(); // \xc0\x0c is a pointer to offset 12

        // 3. "mail.www.example.com" at offset 30 (25 + name2.len())
        //    This demonstrates a multi-jump. It starts with "mail" and points to the
        //    start of "www.example.com" at offset 25. The parser must then follow
        //    the next pointer at offset 25 to resolve the full name.
        let name3 = b"\x04mail\xc0\x19".to_vec(); // \xc0\x19 is a pointer to offset 25

        let msg = [header, name1, name2, name3].concat();

        // Parse "mail.www.example.com" starting at offset 31.
        // The parser should:
        // 1. Read "mail".
        // 2. Jump to offset 25 based on the pointer \xc0\x19.
        // 3. Read "www".
        // 4. Jump to offset 12 based on the pointer \xc0\x0c.
        // 5. Read "example.com".
        let offset_name3 = 31;
        match parse_domain_from_message(&msg, offset_name3) {
            Ok(p) => assert_eq!(
                p,
                ("mail.www.example.com".to_string(), 7),
                "Failed multi-jump compression test"
            ),
            Err(e) => panic!("Failed to parse multi-jump compressed domain: {e}"),
        }
    }

    #[test]
    fn test_parse_domain_with_infinite_loop() {
        // This test ensures the parser handles malformed messages with circular
        // compression pointers, which would otherwise cause an infinite loop.
        //
        // Layout:
        // Offset | Content
        // -------|----------------------------------------------------
        // 0-11   | Dummy Header
        // 12     | \x03abc\xc0\x10  (points to offset 16)
        // 16     | \x03def\xc0\x0c  (points back to offset 12, creating a loop)

        let header = vec![0; 12];
        // Part 1 at offset 12, points to offset 16 (\xc0\x10)
        let part1 = b"\x03abc\xc0\x10";
        // Part 2 at offset 16, points back to offset 12 (\xc0\x0c)
        let part2 = b"\x03def\xc0\x0c";

        let msg = [header, part1.to_vec(), part2.to_vec()].concat();

        // Attempt to parse starting at the beginning of the loop.
        let result = parse_domain_from_message(&msg, 12);

        // We expect an error because the jump limit should be exceeded.
        assert!(
            matches!(
                result,
                Err(DnsMessageError::InvalidSection(s)) if s == "too many compression pointer jumps"
            ),
            "Parser did not detect an infinite loop"
        );
    }

    #[test]
    fn test_domain_to_qname() {
        let d = Domain::new("www.example.com");

        let bytes = d.to_qname_full();
        let expected = b"\x03www\x07example\x03com\x00".to_vec();

        assert_eq!(bytes, expected);
    }

    #[test]
    fn test_compressed_single_write_populates_table() {
        // Writing a fresh name with an empty table produces full uncompressed QNAME
        // and records all suffix positions in the compression table.
        let d = Domain::new("www.example.com");
        let mut buf: Vec<u8> = vec![0u8; 12]; // simulate 12-byte header
        let mut names = HashMap::new();

        d.write_qname_compressed(&mut buf, &mut names);

        // Full uncompressed QNAME appended after the header.
        assert_eq!(
            &buf[12..],
            b"\x03www\x07example\x03com\x00",
            "unexpected wire bytes"
        );
        // All three suffixes must be recorded at their correct offsets.
        assert_eq!(names.get("www.example.com"), Some(&12u16));
        assert_eq!(names.get("example.com"), Some(&16u16));
        assert_eq!(names.get("com"), Some(&24u16));
    }

    #[test]
    fn test_compressed_full_duplicate_emits_pointer() {
        // Writing the same name twice: the second write must be a 2-byte pointer.
        let d = Domain::new("example.com");
        let mut buf: Vec<u8> = vec![0u8; 12];
        let mut names = HashMap::new();

        d.write_qname_compressed(&mut buf, &mut names); // offset 12: \x07example\x03com\x00
        let first_len = buf.len() - 12; // should be 13

        d.write_qname_compressed(&mut buf, &mut names); // should emit \xC0\x0C

        let second_write = &buf[12 + first_len..];
        // Pointer to offset 12 = 0xC00C
        assert_eq!(second_write, &[0xC0, 0x0C], "expected 2-byte pointer");
    }

    #[test]
    fn test_compressed_suffix_match_emits_partial_pointer() {
        // Write "example.com" first, then "www.example.com".
        // The second write must emit "www" label + pointer to "example.com".
        let base = Domain::new("example.com");
        let full = Domain::new("www.example.com");
        let mut buf: Vec<u8> = vec![0u8; 12];
        let mut names = HashMap::new();

        base.write_qname_compressed(&mut buf, &mut names); // 13 bytes: \x07example\x03com\x00
        let after_base = buf.len(); // 25

        full.write_qname_compressed(&mut buf, &mut names);

        // Expected: \x03www + pointer to "example.com" at offset 12 = \xC0\x0C
        let second_write = &buf[after_base..];
        assert_eq!(second_write, b"\x03www\xC0\x0C", "expected label + pointer");
    }

    #[test]
    fn test_compressed_root_domain() {
        // Root domain ("") must produce a single null byte without touching the table.
        let d = Domain::new("");
        let mut buf: Vec<u8> = vec![0u8; 12];
        let mut names = HashMap::new();

        d.write_qname_compressed(&mut buf, &mut names);

        assert_eq!(&buf[12..], &[0x00]);
        assert!(
            names.is_empty(),
            "root domain should not populate the table"
        );
    }

    #[test]
    fn test_compressed_round_trip_via_dns_message() {
        // Build a DnsMessage with repeated names, serialize with compression,
        // parse back with from_bytes, and verify all domain names are intact.

        // Craft a minimal DnsHeader (response with 1 question and 2 answers).
        let header_bytes: Vec<u8> = {
            let mut h = vec![0u8; 12];
            h[0] = 0x00;
            h[1] = 0x01; // ID = 1
            h[2] = 0x81;
            h[3] = 0x80; // QR=1 (response), RD=1, RA=1
            h[4] = 0x00;
            h[5] = 0x01; // QDCOUNT = 1
            h[6] = 0x00;
            h[7] = 0x02; // ANCOUNT = 2
            h[8] = 0x00;
            h[9] = 0x00; // NSCOUNT = 0
            h[10] = 0x00;
            h[11] = 0x00; // ARCOUNT = 0
            h
        };

        // Question: example.com / A / IN
        let qname = b"\x07example\x03com\x00";
        let mut question_bytes = qname.to_vec();
        question_bytes.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
        question_bytes.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN

        // Answer 1: example.com / A / IN / TTL 300 / 192.0.2.1
        let mut ans1_bytes = qname.to_vec();
        ans1_bytes.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
        ans1_bytes.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        ans1_bytes.extend_from_slice(&300u32.to_be_bytes()); // TTL
        ans1_bytes.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        ans1_bytes.extend_from_slice(&[192, 0, 2, 1]); // RDATA

        // Answer 2: example.com / A / IN / TTL 300 / 192.0.2.2
        let mut ans2_bytes = qname.to_vec();
        ans2_bytes.extend_from_slice(&1u16.to_be_bytes());
        ans2_bytes.extend_from_slice(&1u16.to_be_bytes());
        ans2_bytes.extend_from_slice(&300u32.to_be_bytes());
        ans2_bytes.extend_from_slice(&4u16.to_be_bytes());
        ans2_bytes.extend_from_slice(&[192, 0, 2, 2]);

        let wire = [header_bytes, question_bytes, ans1_bytes, ans2_bytes].concat();
        let msg = DnsMessage::from_bytes(&wire).unwrap();

        // Serialize with compression, then parse the compressed form.
        let compressed = msg.to_bytes();
        let reparsed = DnsMessage::from_bytes(&compressed)
            .expect("compressed message must round-trip through from_bytes");

        assert_eq!(reparsed.questions.len(), 1);
        assert_eq!(reparsed.answers.len(), 2);
        assert_eq!(reparsed.questions[0].name.to_string(), "example.com");
        assert_eq!(reparsed.answers[0].name.to_string(), "example.com");
        assert_eq!(reparsed.answers[1].name.to_string(), "example.com");
        assert_eq!(reparsed.answers[0].rdata, vec![192, 0, 2, 1]);
        assert_eq!(reparsed.answers[1].rdata, vec![192, 0, 2, 2]);

        // Compressed output must be shorter than uncompressed: each repeated
        // "example.com" (13 bytes) is replaced by a 2-byte pointer.
        assert!(
            compressed.len() < wire.len(),
            "compressed={} bytes should be < uncompressed={} bytes",
            compressed.len(),
            wire.len()
        );
    }
}
