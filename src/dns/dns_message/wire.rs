use std::io;

use crate::dns::dns_message::{DnsMessage, RecordType, ResponseCode};

/// Size of the fixed DNS message header (RFC 1035 §4.1.1).
const HEADER_LEN: usize = 12;

/// How an upstream reply relates to the query it claims to answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyMatch {
    /// Repeats the query's question: a reply to this query.
    Echoed,
    /// Truncated and without a question. Nothing in it is used: it only sends
    /// the exchange to TCP, where the reply must be complete (RFC 7766 §5).
    TruncatedWithoutQuestion,
    /// Reports a failure RCODE without a question. It cannot be tied to the
    /// query (RFC 5452 §9.1), so an off-path attacker who guesses the TXID can
    /// forge one; use it only when no echoed reply arrives.
    FailureWithoutQuestion,
    /// Not a reply to the query, for the reason given.
    Invalid(&'static str),
}

/// A DNS response in raw wire format, stored as a contiguous byte buffer.
///
/// Retaining the raw bytes avoids re-serialising responses on every cache hit.
/// The transaction ID can be patched in-place via [`set_transaction_id`] to
/// match the client's query without re-encoding the full message.
#[derive(Debug, Clone, PartialEq)]
pub struct RawDnsWire {
    buffer: Box<[u8]>,
}

impl RawDnsWire {
    /// Wraps raw DNS wire bytes without copying.
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        RawDnsWire {
            buffer: bytes.into_boxed_slice(),
        }
    }

    /// Checks that this message is a reply to `query`, then overwrites its TXID
    /// with `orig_txid`.
    ///
    /// Accepts every reply that [`RawDnsWire::match_reply`] does not find
    /// [`ReplyMatch::Invalid`], and rejects the rest with
    /// `ErrorKind::InvalidData` so the caller treats them as a failed exchange
    /// instead of serving or caching them. A caller that can wait for more
    /// replies, as over UDP, should prefer an [`ReplyMatch::Echoed`] one.
    pub fn verify_reply_and_restore_transaction_id(
        &mut self,
        query: &[u8],
        orig_txid: &[u8; 2],
    ) -> io::Result<()> {
        if let ReplyMatch::Invalid(reason) = Self::match_reply(&self.buffer, query) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, reason));
        }
        self.buffer[0..2].copy_from_slice(orig_txid);
        Ok(())
    }

    /// Classifies `reply` against `query`, the message as sent upstream.
    ///
    /// A reply must carry the query's TXID, have QR set, and repeat its OPCODE.
    /// It must also repeat the question section, with names compared
    /// case-insensitively (RFC 5452 §9.1, RFC 4343 §3). Servers commonly omit
    /// the question from truncated and failure replies, so those are classified
    /// separately instead of being rejected outright.
    pub fn match_reply(reply: &[u8], query: &[u8]) -> ReplyMatch {
        if reply.len() < HEADER_LEN || query.len() < HEADER_LEN {
            return ReplyMatch::Invalid("upstream reply shorter than a DNS header");
        }
        if reply[0..2] != query[0..2] {
            return ReplyMatch::Invalid("upstream TXID mismatch");
        }
        // QR is the top bit of the first flags byte, OPCODE the four bits below
        // it (RFC 1035 §4.1.1).
        if reply[2] & 0x80 == 0 {
            return ReplyMatch::Invalid("upstream reply has QR clear");
        }
        if reply[2] & 0x78 != query[2] & 0x78 {
            return ReplyMatch::Invalid("upstream reply OPCODE differs from the query");
        }
        if u16::from_be_bytes([reply[4], reply[5]]) == 0 {
            let truncated = reply[2] & 0x02 != 0;
            let rcode = ResponseCode::from(reply[3] & 0x0F);
            if truncated {
                return ReplyMatch::TruncatedWithoutQuestion;
            }
            if !matches!(rcode, ResponseCode::NoError | ResponseCode::NameError) {
                return ReplyMatch::FailureWithoutQuestion;
            }
        }
        if !Self::same_question_section(query, reply) {
            return ReplyMatch::Invalid("upstream reply question differs from the query");
        }
        ReplyMatch::Echoed
    }

    /// Returns whether `a` and `b` have the same QDCOUNT and question entries,
    /// comparing names case-insensitively and QTYPE and QCLASS exactly.
    ///
    /// Names are read label by label without following compression pointers:
    /// nothing precedes the first question, and this server's own queries never
    /// compress, so a pointer here means the reply is not a plain echo.
    fn same_question_section(a: &[u8], b: &[u8]) -> bool {
        let qdcount = u16::from_be_bytes([a[4], a[5]]);
        if qdcount != u16::from_be_bytes([b[4], b[5]]) {
            return false;
        }
        let mut pos = HEADER_LEN;
        for _ in 0..qdcount {
            loop {
                let (Some(&len_a), Some(&len_b)) = (a.get(pos), b.get(pos)) else {
                    return false;
                };
                if len_a != len_b || len_a & 0xC0 != 0 {
                    return false;
                }
                let label_end = pos + 1 + len_a as usize;
                let (Some(label_a), Some(label_b)) =
                    (a.get(pos + 1..label_end), b.get(pos + 1..label_end))
                else {
                    return false;
                };
                if !label_a.eq_ignore_ascii_case(label_b) {
                    return false;
                }
                pos = label_end;
                if len_a == 0 {
                    break;
                }
            }
            // QTYPE and QCLASS.
            let fixed = pos..pos + 4;
            match (a.get(fixed.clone()), b.get(fixed)) {
                (Some(fa), Some(fb)) if fa == fb => pos += 4,
                _ => return false,
            }
        }
        true
    }

    pub fn get_transaction_id(&self) -> u16 {
        u16::from_be_bytes([self.buffer[0], self.buffer[1]])
    }

    pub fn set_transaction_id(&mut self, id: u16) {
        self.buffer[0..2].copy_from_slice(&id.to_be_bytes());
    }

    /// Returns whether the Recursion Available (RA) flag is set.
    ///
    /// RA occupies bit 7 (MSB) of the flags' second byte (wire offset 3, RFC 1035 §4.1.1).
    pub fn get_recursion_available(&self) -> bool {
        self.buffer[3] & 0x80 != 0
    }

    /// Sets or clears the Recursion Available (RA) flag in-place.
    ///
    /// RA occupies bit 7 (MSB) of the flags' second byte (wire offset 3, RFC 1035 §4.1.1).
    pub fn set_recursion_available(&mut self, ra: bool) {
        if ra {
            self.buffer[3] |= 0x80;
        } else {
            self.buffer[3] &= !0x80;
        }
    }

    /// Sets or clears the Recursion Desired (RD) flag in-place.
    ///
    /// RD occupies bit 0 (LSB) of the flags' first byte (wire offset 2, RFC 1035 §4.1.1).
    /// Must be mirrored from the client request to every response, including cache hits.
    pub fn set_recursion_desired(&mut self, rd: bool) {
        if rd {
            self.buffer[2] |= 0x01;
        } else {
            self.buffer[2] &= !0x01;
        }
    }

    /// Returns whether the Authentic Data (AD) flag is set.
    ///
    /// AD occupies bit 5 of the flags' second byte (wire offset 3, RFC 4035 §3.2.3).
    pub fn get_authentic_data(&self) -> bool {
        self.buffer[3] & 0x20 != 0
    }

    /// Clears the Authentic Data (AD) flag in-place.
    ///
    /// AD occupies bit 5 of the flags' second byte (wire offset 3, RFC 4035 §3.2.3).
    pub fn clear_authentic_data(&mut self) {
        self.buffer[3] &= !0x20;
    }

    /// Sets or clears the Authentic Data (AD) flag in-place.
    ///
    /// Call with `true` only after local DNSSEC validation has confirmed the RRset is Secure
    /// (RFC 6840 §5.7). AD occupies bit 5 of wire offset 3.
    pub fn set_authentic_data(&mut self, ad: bool) {
        if ad {
            self.buffer[3] |= 0x20;
        } else {
            self.buffer[3] &= !0x20;
        }
    }

    /// Sets or clears the Checking Disabled (CD) flag in-place.
    ///
    /// CD occupies bit 4 of the flags' second byte (wire offset 3, RFC 4035 §3.2).
    /// Must be mirrored from the client query to every response, including cache hits.
    pub fn set_checking_disabled(&mut self, cd: bool) {
        if cd {
            self.buffer[3] |= 0x10;
        } else {
            self.buffer[3] &= !0x10;
        }
    }

    /// Length of the message in bytes.
    pub fn len(&self) -> usize {
        self.buffer.len()
    }

    /// `true` for a message with no bytes at all.
    pub fn is_empty(&self) -> bool {
        self.buffer.is_empty()
    }

    /// Consumes the wrapper and returns the raw bytes, avoiding a copy.
    pub fn into_bytes(self) -> Vec<u8> {
        self.buffer.into_vec()
    }

    /// Applies in-place UDP truncation when the buffer exceeds `limit` bytes.
    ///
    /// Preserves only the 12-byte header and the question section, then:
    /// - Sets TC=1 (bit 1 of byte 2, RFC 1035 §4.1.1).
    /// - Zeros ANCOUNT, NSCOUNT, and ARCOUNT.
    ///
    /// Returns `true` when truncation was applied, `false` when the buffer fits.
    /// The caller should call [`append_edns_opt`] afterwards when the query was EDNS.
    pub fn apply_udp_limit(&mut self, limit: usize) -> bool {
        if self.buffer.len() <= limit {
            return false;
        }
        let msg = &*self.buffer;
        if msg.len() < 12 {
            return false;
        }
        // Advance past all questions to find the truncation boundary.
        let qdcount = u16::from_be_bytes([msg[4], msg[5]]) as usize;
        let mut pos = 12;
        for _ in 0..qdcount {
            let Some(after_name) = skip_name(msg, pos) else {
                return false;
            };
            // QTYPE(2) + QCLASS(2)
            let end = after_name + 4;
            if end > msg.len() {
                return false;
            }
            pos = end;
        }
        let mut buf = self.buffer[..pos].to_vec();
        buf[2] |= 0x02; // TC=1 is bit 1 of byte 2
        buf[6] = 0;
        buf[7] = 0; // ANCOUNT = 0
        buf[8] = 0;
        buf[9] = 0; // NSCOUNT = 0
        buf[10] = 0;
        buf[11] = 0; // ARCOUNT = 0
        self.buffer = buf.into_boxed_slice();
        true
    }

    /// Appends an EDNS OPT record to the buffer and increments ARCOUNT.
    ///
    /// Wire encoding: root name(1) + TYPE OPT(2) + CLASS=`server_payload`(2) +
    /// TTL(4) + RDLENGTH(2) + optional TCP-Keepalive option(6).
    ///
    /// When `tcp_keepalive_100ms` is `Some(t)`, the TCP Keepalive EDNS option
    /// (RFC 7828, option code 11) is appended with `t` in 100 ms units.
    pub fn append_edns_opt(&mut self, server_payload: u16, tcp_keepalive_100ms: Option<u16>) {
        self.append_opt_record(server_payload, 0, tcp_keepalive_100ms);
    }

    /// Appends an OPT record whose TTL field is `ttl`, which carries the extended
    /// RCODE, the EDNS version and the flags (RFC 6891 §6.1.3).
    fn append_opt_record(
        &mut self,
        server_payload: u16,
        ttl: u32,
        tcp_keepalive_100ms: Option<u16>,
    ) {
        let mut buf = self.buffer.to_vec();
        buf.push(0x00); // root name
        buf.extend_from_slice(&41u16.to_be_bytes()); // TYPE OPT = 41
        buf.extend_from_slice(&server_payload.to_be_bytes()); // CLASS = UDP payload size
        buf.extend_from_slice(&ttl.to_be_bytes());
        match tcp_keepalive_100ms {
            Some(t) => {
                // RDLENGTH(2) + option-code 11(2) + option-length 2(2) + value(2)
                buf.extend_from_slice(&6u16.to_be_bytes());
                buf.extend_from_slice(&11u16.to_be_bytes());
                buf.extend_from_slice(&2u16.to_be_bytes());
                buf.extend_from_slice(&t.to_be_bytes());
            }
            None => {
                buf.extend_from_slice(&0u16.to_be_bytes()); // RDLENGTH = 0
            }
        }
        // Increment ARCOUNT.
        let arcount = u16::from_be_bytes([buf[10], buf[11]]).saturating_add(1);
        buf[10..12].copy_from_slice(&arcount.to_be_bytes());
        self.buffer = buf.into_boxed_slice();
    }

    /// Builds a minimal error response from a raw 2-byte transaction ID and RCODE.
    ///
    /// Used when a DNS message fails to parse but the first two bytes (TXID) are still
    /// readable.  RFC 1035 §4.1.1 recommends sending FORMERR in this case to prevent
    /// the client from retrying indefinitely.  The response is a 12-byte header only
    /// (QR=1, all section counts zero) - no question section is included because the
    /// request's question section may itself be malformed.
    pub fn build_error_response_from_txid(txid: [u8; 2], rcode: ResponseCode) -> Self {
        let mut buf = vec![0u8; 12];
        // ID
        buf[0] = txid[0];
        buf[1] = txid[1];
        // Flags: QR=1 (response), Opcode=0, AA=0, TC=0, RD=0, RA=0, Z=0, AD=0, CD=0
        // Byte 2: QR(1) | Opcode(4) | AA(1) | TC(1) | RD(1)
        buf[2] = 0b1000_0000; // QR=1
        // Byte 3: RA(1) | Z(1) | AD(1) | CD(1) | RCODE(4)
        buf[3] = u8::from(rcode);
        // QDCOUNT = 0, ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0 (already zero)
        RawDnsWire {
            buffer: buf.into_boxed_slice(),
        }
    }

    /// Builds a minimal error response from a parsed request with the specified RCODE.
    ///
    /// Mirrors the TXID and opcode from the request, sets QR=1, and includes no
    /// question section so the response is valid regardless of whether the request's
    /// question section itself is well-formed.
    pub fn build_error_response(request: &DnsMessage, rcode: ResponseCode) -> Self {
        let mut buf = vec![0u8; 12];
        // ID
        buf[0..2].copy_from_slice(&request.header.id.to_be_bytes());
        // Flags: QR=1, Opcode=mirrored, AA=0, TC=0, RD=0, RA=0, Z=0, AD=0, CD=0
        // Byte 2: QR(1) | Opcode(4) | AA(1) | TC(1) | RD(1)
        buf[2] = 0b1000_0000 | (u8::from(request.header.opcode) << 3);
        // Byte 3: RA(1) | Z(1) | AD(1) | CD(1) | RCODE(4)
        buf[3] = u8::from(rcode);
        // QDCOUNT = 0, ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0 (already zero)
        RawDnsWire {
            buffer: buf.into_boxed_slice(),
        }
    }

    /// Builds the BADVERS response to a request whose EDNS version this server
    /// does not implement (RFC 6891 §6.1.3).
    ///
    /// BADVERS is extended RCODE 16, which does not fit the 4-bit header field:
    /// the header carries its low 4 bits (0) and the OPT record carries the high
    /// 8 bits (1). The OPT record also advertises version 0, the highest version
    /// this server implements, and `server_payload` as its UDP payload size.
    pub fn build_badvers_response(request: &DnsMessage, server_payload: u16) -> Self {
        const BADVERS: u16 = 16;
        let mut wire =
            Self::build_error_response(request, ResponseCode::from((BADVERS & 0x0F) as u8));
        let extended_rcode = u32::from(BADVERS >> 4);
        wire.append_opt_record(server_payload, extended_rcode << 24, None);
        wire
    }

    /// Extracts the first question name (QNAME) in wire format without allocation.
    ///
    /// Skips the 12-byte header and reads only the first question's domain name
    /// in label-encoded wire format (e.g. `\x03www\x07example\x03com\x00`).
    /// Returns `None` when the buffer is too short to contain a valid header or question section.
    pub fn get_qname(&self) -> Option<&[u8]> {
        let msg = &*self.buffer;
        if msg.len() < 12 {
            return None;
        }
        let question_count = u16::from_be_bytes([msg[4], msg[5]]) as usize;
        if question_count == 0 {
            return None;
        }
        let (_, qname_size) = crate::dns::dns_message::parse_domain_from_message(msg, 12).ok()?;
        Some(&msg[12..12 + qname_size])
    }

    /// Decodes the DNS question-section domain name from wire format into `out` as
    /// lowercase ASCII bytes, without any heap allocation.
    ///
    /// The qname is expected at wire offset 12 (immediately after the fixed header).
    /// Labels are written to `out` dot-separated; the terminal zero label is not written.
    /// Returns `(decoded_slice, wire_bytes_consumed)` where `wire_bytes_consumed` is the
    /// number of bytes the qname occupies in `wire` (including the terminal `\x00`).
    ///
    /// Returns `None` when the buffer is too short, the qname is malformed, or a
    /// compression pointer (`0xC0..`) is encountered. Callers should fall back to
    /// `qname_str` in those cases.
    pub fn decode_qname_lower<'a>(wire: &[u8], out: &'a mut [u8]) -> Option<(&'a [u8], usize)> {
        if wire.len() < 12 {
            return None;
        }
        let mut pos = 12usize;
        let mut out_len = 0usize;
        loop {
            if pos >= wire.len() {
                return None;
            }
            let label_len = wire[pos] as usize;
            pos += 1;
            if label_len == 0 {
                // Terminal label: qname ends here.
                break;
            }
            // Compression pointers have the two high bits set; we do not follow
            // them in this fast path.
            if label_len & 0xC0 != 0 {
                return None;
            }
            if out_len > 0 {
                if out_len >= out.len() {
                    return None;
                }
                out[out_len] = b'.';
                out_len += 1;
            }
            if pos + label_len > wire.len() || out_len + label_len > out.len() {
                return None;
            }
            for &b in &wire[pos..pos + label_len] {
                out[out_len] = b.to_ascii_lowercase();
                out_len += 1;
            }
            pos += label_len;
        }
        // wire_bytes_consumed = pos - 12 (includes the terminal \x00).
        Some((&out[..out_len], pos - 12))
    }

    /// Decodes the first question name from raw DNS wire bytes as a human-readable string.
    ///
    /// Accepts a bare `&[u8]` so callers can avoid constructing a `RawDnsWire` (and
    /// the allocation that implies) when only the qname is needed.
    pub fn qname_str(raw: &[u8]) -> Option<String> {
        if raw.len() < 12 {
            return None;
        }
        if u16::from_be_bytes([raw[4], raw[5]]) == 0 {
            return None;
        }
        let (domain, _) = crate::dns::dns_message::parse_domain_from_message(raw, 12).ok()?;
        Some(domain)
    }

    /// Extracts the first question type (QTYPE) from raw DNS wire bytes without allocation.
    ///
    /// Returns `None` for malformed input or compression pointers.
    pub fn qtype(raw: &[u8]) -> Option<u16> {
        let fixed = Self::first_question_fixed_fields(raw)?;
        Some(u16::from_be_bytes([fixed[0], fixed[1]]))
    }

    /// Extracts the first question class (QCLASS) from raw DNS wire bytes without allocation.
    ///
    /// Returns `None` for malformed input or compression pointers.
    pub fn qclass(raw: &[u8]) -> Option<u16> {
        let fixed = Self::first_question_fixed_fields(raw)?;
        Some(u16::from_be_bytes([fixed[2], fixed[3]]))
    }

    /// Returns the wire encoding of the first question in raw DNS wire bytes:
    /// its name with the terminal zero label, then QTYPE and QCLASS. Does not
    /// allocate.
    ///
    /// Returns `None` for malformed input or compression pointers.
    pub fn question(raw: &[u8]) -> Option<&[u8]> {
        let end = Self::first_question_end(raw)?;
        Some(&raw[HEADER_LEN..end])
    }

    /// Replaces the first question with `question`, the wire-encoded question
    /// of the query being answered.
    ///
    /// A stored reply carries the question of whichever query filled the cache.
    /// That question can differ from the asker's in letter case, and also in
    /// type when one entry answers several types: a CNAME answers every type at
    /// its owner name (RFC 1034 §3.6.2) and an NXDOMAIN covers the whole name
    /// (RFC 2308 §5). A response must repeat the asker's question exactly
    /// (RFC 1035 §4.1.1, RFC 4343 §4). Compression pointers into the question
    /// pick up the asker's name spelling. Leaves the message unchanged unless
    /// its first question names the same domain as `question`, differing at
    /// most in ASCII letter case.
    pub fn set_question(&mut self, question: &[u8]) {
        let Some(end) = Self::first_question_end(&self.buffer) else {
            return;
        };
        let Some(name_len) = question.len().checked_sub(4) else {
            return;
        };
        let (asked_name, asked_fixed) = question.split_at(name_len);
        let current = &mut self.buffer[HEADER_LEN..end];
        let (name, fixed) = current.split_at_mut(current.len() - 4);
        // Length octets are at most 63 and so never ASCII letters: a
        // case-insensitive match over the whole encoding also requires the
        // label boundaries to line up.
        if name.eq_ignore_ascii_case(asked_name) {
            name.copy_from_slice(asked_name);
            fixed.copy_from_slice(asked_fixed);
        }
    }

    /// Returns the QTYPE and QCLASS bytes that follow the first question's name.
    fn first_question_fixed_fields(raw: &[u8]) -> Option<&[u8]> {
        let end = Self::first_question_end(raw)?;
        Some(&raw[end - 4..end])
    }

    /// Returns the offset just past the first question (its QCLASS).
    ///
    /// Skips over the qname labels via a direct byte scan instead of
    /// `parse_domain_from_message`, avoiding the intermediate `String`.
    /// Returns `None` for malformed input or compression pointers.
    fn first_question_end(raw: &[u8]) -> Option<usize> {
        if raw.len() < HEADER_LEN {
            return None;
        }
        if u16::from_be_bytes([raw[4], raw[5]]) == 0 {
            return None;
        }
        // Skip qname labels without decoding: we only need the end offset.
        let mut pos = HEADER_LEN;
        loop {
            if pos >= raw.len() {
                return None;
            }
            let label_len = raw[pos] as usize;
            if label_len & 0xC0 != 0 {
                return None; // compression pointer, fall back to slow path
            }
            pos += 1;
            if label_len == 0 {
                break;
            }
            pos += label_len;
        }
        let end = pos + 4;
        (end <= raw.len()).then_some(end)
    }

    /// Builds an empty truncated reply to `query`: its TXID, OPCODE, RD and
    /// first question, with QR and TC set, NOERROR, and no records.
    ///
    /// TC tells the client to retry over TCP (RFC 1035 §4.2.1, RFC 7766 §5).
    /// The reply holds only the header and the question, so it is never larger
    /// than the query. Returns `None` unless `query` is a query (QR clear)
    /// whose first question can be read.
    pub fn build_truncated_reply(query: &[u8]) -> Option<Self> {
        let end = Self::first_question_end(query)?;
        if query[2] & 0x80 != 0 {
            return None;
        }
        let mut reply = query[..end].to_vec();
        // QR and TC set; OPCODE and RD kept; AA cleared.
        reply[2] = 0x80 | (query[2] & 0x79) | 0x02;
        // RA, Z, AD, CD and RCODE all clear.
        reply[3] = 0;
        // One question, no records.
        reply[4..HEADER_LEN].copy_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
        Some(Self::from_bytes(reply))
    }

    /// Extracts the response code (RCODE) from raw DNS wire bytes.
    ///
    /// RCODE occupies the low 4 bits of the flags' second byte (wire offset 3,
    /// RFC 1035 §4.1.1). Returns `None` when the header is incomplete.
    pub fn response_code(raw: &[u8]) -> Option<ResponseCode> {
        if raw.len() < 12 {
            return None;
        }
        Some(ResponseCode::from(raw[3] & 0x0F))
    }

    /// Decodes the first question name as a human-readable domain string (e.g. `"example.com"`).
    pub fn get_qname_str(&self) -> Option<String> {
        Self::qname_str(&self.buffer)
    }

    /// Extracts the first question type (QTYPE) without allocation.
    pub fn get_qtype(&self) -> Option<u16> {
        Self::qtype(&self.buffer)
    }

    /// Decrements every resource-record TTL in the Answer, Authority, and Additional
    /// sections by `elapsed_secs`, saturating at zero (RFC 1035 §3.2.1: TTL is the
    /// time a record may still be cached, so a client must see it count down rather
    /// than the full value on every cache hit), then normalizes each RRset (records
    /// sharing an owner name and type within the same section) to the minimum of
    /// its members' post-decrement TTLs (RFC 2181 §5.2: "In no case may a server
    /// send an RRSet with TTLs not all equal").
    ///
    /// This is the single point every cache-hit response passes through (both the
    /// UDP fastpath and the general/TCP path), so normalization applies regardless
    /// of how mismatched TTLs entered the store.
    ///
    /// EDNS OPT pseudo-records (type 41) are skipped: their TTL field encodes the
    /// extended RCODE and flags (RFC 6891 §6.1.3), not a cache lifetime.
    /// Silently leaves the buffer untouched when the message is malformed.
    pub fn decrement_ttls(&mut self, elapsed_secs: u32) {
        let msg = &mut *self.buffer;
        if msg.len() < 12 {
            return;
        }
        let qd_count = u16::from_be_bytes([msg[4], msg[5]]) as usize;
        let an_count = u16::from_be_bytes([msg[6], msg[7]]) as usize;
        let ns_count = u16::from_be_bytes([msg[8], msg[9]]) as usize;
        let ar_count = u16::from_be_bytes([msg[10], msg[11]]) as usize;

        let mut pos = 12;
        for _ in 0..qd_count {
            let Some(after_name) = skip_name(msg, pos) else {
                return;
            };
            pos = match after_name.checked_add(4).filter(|&p| p <= msg.len()) {
                Some(p) => p,
                None => return,
            };
        }

        for count in [an_count, ns_count, ar_count] {
            let Some(next) = normalize_section_ttls(msg, pos, count, elapsed_secs) else {
                return;
            };
            pos = next;
        }
    }

    /// Reports whether any resource record is an RRSIG, NSEC or NSEC3 record, the
    /// types withheld from requesters that did not set DO (RFC 4035 §3.2.1).
    ///
    /// Scans record types without decoding names. A malformed message reports
    /// `true` so that callers fall back to the decoding path rather than serve
    /// bytes they could not inspect.
    pub fn carries_dnssec_proof(&self) -> bool {
        let msg = &*self.buffer;
        let scan = || -> Option<bool> {
            if msg.len() < 12 {
                return None;
            }
            let qd_count = u16::from_be_bytes([msg[4], msg[5]]) as usize;
            let rr_count = [6, 8, 10]
                .iter()
                .map(|&i| u16::from_be_bytes([msg[i], msg[i + 1]]) as usize)
                .sum::<usize>();
            let mut pos = 12;
            for _ in 0..qd_count {
                pos = skip_name(msg, pos)?;
                pos = pos.checked_add(4).filter(|&p| p <= msg.len())?;
            }
            for _ in 0..rr_count {
                let after_name = skip_name(msg, pos)?;
                let rtype = u16::from_be_bytes([*msg.get(after_name)?, *msg.get(after_name + 1)?]);
                if RecordType::from_u16(rtype).is_dnssec_proof() {
                    return Some(true);
                }
                pos = skip_rr(msg, pos)?;
            }
            Some(false)
        };
        scan().unwrap_or(true)
    }

    /// Removes DNSSEC proof records for a requester that did not set DO, following
    /// [`DnsMessage::strip_dnssec_records`].
    ///
    /// Re-encodes the message only when it carries such records, because removing a
    /// record in place would invalidate compression pointers that follow it. A
    /// message that fails to decode is left unchanged.
    pub fn strip_dnssec_records(&mut self, qtype: RecordType) {
        if !self.carries_dnssec_proof() {
            return;
        }
        let Ok(mut msg) = DnsMessage::from_bytes(&self.buffer) else {
            return;
        };
        msg.strip_dnssec_records(qtype);
        self.buffer = msg.to_bytes().into_boxed_slice();
    }

    /// Returns how long a negative answer may be cached, taken from the SOA
    /// record in the Authority section as the smaller of its TTL and MINIMUM
    /// field (RFC 2308 §5).
    ///
    /// Returns `None` when the message is malformed or carries no SOA record;
    /// such a negative answer should not be cached at all.
    pub fn negative_ttl(&self) -> Option<u32> {
        let msg = &self.buffer;
        if msg.len() < 12 {
            return None;
        }

        // Extract section counts from the fixed-length 12-byte header.
        let qd_count = u16::from_be_bytes([msg[4], msg[5]]) as usize;
        let an_count = u16::from_be_bytes([msg[6], msg[7]]) as usize;
        let ns_count = u16::from_be_bytes([msg[8], msg[9]]) as usize;

        let mut pos = 12;

        // Skip the Question section: each entry is QNAME + QTYPE(2) + QCLASS(2).
        for _ in 0..qd_count {
            pos = skip_name(msg, pos)?;
            pos = pos.checked_add(4).filter(|&p| p <= msg.len())?;
        }

        // Skip the Answer section.
        for _ in 0..an_count {
            pos = skip_rr(msg, pos)?;
        }

        // Search the Authority section for the first SOA record (type code 6).
        for _ in 0..ns_count {
            // Peek TYPE without allocating to decide whether to parse or skip.
            let after_name = skip_name(msg, pos)?;
            if after_name + 2 > msg.len() {
                return None;
            }
            let rtype = u16::from_be_bytes([msg[after_name], msg[after_name + 1]]);

            // SOA = 6 (RFC 1035 §3.2.2). Extract TTL and RDATA directly without
            // constructing a DnsResourceRecord to avoid heap allocation on the hot path.
            if rtype == 6 {
                // Fixed RR header at after_name: TYPE(2) CLASS(2) TTL(4) RDLENGTH(2).
                if after_name + 10 > msg.len() {
                    return None;
                }
                let ttl = u32::from_be_bytes(msg[after_name + 4..after_name + 8].try_into().ok()?);
                let rdlen = u16::from_be_bytes([msg[after_name + 8], msg[after_name + 9]]) as usize;
                let rdata_start = after_name + 10;
                let rdata = msg.get(rdata_start..rdata_start + rdlen)?;
                // RFC 2308 §5: negative TTL = min(SOA TTL, SOA MINIMUM field).
                return Some(ttl.min(soa_minimum(rdata)?));
            }

            pos = skip_rr(msg, pos)?;
        }

        None
    }
}

/// Advances past a DNS wire-format name without decoding or allocating.
///
/// Handles both label sequences (terminated by a null byte) and RFC 1035 §4.1.4
/// compression pointers (two-byte sequence with top bits `11`).
///
/// Returns the byte offset immediately after the name, or `None` on truncated input.
fn skip_name(msg: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let b = *msg.get(pos)?;
        if b == 0x00 {
            // Null byte terminates an uncompressed name.
            return Some(pos + 1);
        }
        if b & 0xC0 == 0xC0 {
            // Two-byte compression pointer; name resolution ends here on the wire.
            msg.get(pos + 1)?; // validate second byte is present
            return Some(pos + 2);
        }
        // Regular label: 1-byte length prefix followed by that many content bytes.
        pos += 1 + (b as usize);
    }
}

/// Advances past a complete Resource Record (NAME + 10-byte fixed header + RDATA).
///
/// Returns the byte offset immediately after the record, or `None` on truncated input.
fn skip_rr(msg: &[u8], pos: usize) -> Option<usize> {
    let after_name = skip_name(msg, pos)?;
    // Fixed RR header: TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2) = 10 bytes.
    if after_name + 10 > msg.len() {
        return None;
    }
    let rdlen = u16::from_be_bytes([msg[after_name + 8], msg[after_name + 9]]) as usize;
    // Guard against integer overflow and out-of-bounds access.
    after_name
        .checked_add(10 + rdlen)
        .filter(|&p| p <= msg.len())
}

/// Decrements and RRset-normalizes the TTLs of `count` resource records
/// starting at `pos` within a single message section.
///
/// Records sharing the same owner name and type form one RRset (RFC 2181
/// §5.2) and are all clamped to the minimum of their own post-decrement
/// TTLs, so the response never carries unequal TTLs within one RRset. EDNS
/// OPT pseudo-records (type 41) are excluded from both decrementing and
/// normalization; their TTL field is not a cache lifetime.
///
/// Returns the byte offset immediately after the section, or `None` if the
/// message is truncated.
fn normalize_section_ttls(
    msg: &mut [u8],
    pos: usize,
    count: usize,
    elapsed_secs: u32,
) -> Option<usize> {
    struct Member {
        name_start: usize,
        name_end: usize,
        rtype: u16,
        ttl_start: usize,
        ttl: u32,
    }

    let mut members = Vec::with_capacity(count);
    let mut cursor = pos;
    for _ in 0..count {
        let name_start = cursor;
        let after_name = skip_name(msg, cursor)?;
        if after_name + 10 > msg.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([msg[after_name], msg[after_name + 1]]);
        if rtype != 41 {
            // OPT = 41; every other type carries a real cache TTL at this offset.
            let ttl_start = after_name + 4;
            let ttl = u32::from_be_bytes(msg[ttl_start..ttl_start + 4].try_into().unwrap());
            members.push(Member {
                name_start,
                name_end: after_name,
                rtype,
                ttl_start,
                ttl: ttl.saturating_sub(elapsed_secs),
            });
        }
        cursor = skip_rr(msg, cursor)?;
    }

    fn same_rrset(msg: &[u8], a: &Member, b: &Member) -> bool {
        a.rtype == b.rtype && msg[a.name_start..a.name_end] == msg[b.name_start..b.name_end]
    }

    let mut normalized = vec![false; members.len()];
    for i in 0..members.len() {
        if normalized[i] {
            continue;
        }
        let min_ttl = (i..members.len())
            .filter(|&j| j == i || same_rrset(msg, &members[j], &members[i]))
            .map(|j| members[j].ttl)
            .min()
            .unwrap();
        for j in i..members.len() {
            if j == i || same_rrset(msg, &members[j], &members[i]) {
                msg[members[j].ttl_start..members[j].ttl_start + 4]
                    .copy_from_slice(&min_ttl.to_be_bytes());
                normalized[j] = true;
            }
        }
    }

    Some(cursor)
}

/// Extracts the MINIMUM field from SOA RDATA (RFC 1035 §3.3.13).
///
/// SOA RDATA ends with five consecutive 32-bit fields; MINIMUM is always the last 4 bytes.
fn soa_minimum(rdata: &[u8]) -> Option<u32> {
    let end = rdata.len();
    let bytes: [u8; 4] = rdata.get(end.checked_sub(4)?..end)?.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

impl From<DnsMessage> for RawDnsWire {
    fn from(value: DnsMessage) -> Self {
        RawDnsWire {
            buffer: value.to_bytes().into_boxed_slice(),
        }
    }
}

impl From<Vec<u8>> for RawDnsWire {
    fn from(bytes: Vec<u8>) -> Self {
        RawDnsWire {
            buffer: bytes.into_boxed_slice(),
        }
    }
}

impl AsRef<[u8]> for RawDnsWire {
    fn as_ref(&self) -> &[u8] {
        &self.buffer
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::dns_message::{
        DnsHeader, DnsMessage, DnsQuestion, DnsResourceRecord, Domain, RecordClass, RecordType,
        ResponseCode,
    };

    /// Query for `Example.com` A IN as sent upstream, TXID 0x1234.
    fn upstream_query() -> Vec<u8> {
        let mut q = DnsMessage::query(0x1234, "Example.com", RecordType::A).to_bytes();
        q[2] |= 0x01; // RD
        q
    }

    /// A reply to `upstream_query()`: same bytes with QR set.
    fn reply_to(query: &[u8]) -> Vec<u8> {
        let mut r = query.to_vec();
        r[2] |= 0x80;
        r
    }

    fn verify(reply: Vec<u8>) -> io::Result<Vec<u8>> {
        let mut wire = RawDnsWire::from(reply);
        wire.verify_reply_and_restore_transaction_id(&upstream_query(), &[0xAB, 0xCD])?;
        Ok(wire.into_bytes())
    }

    #[test]
    fn verify_reply_accepts_echoed_question_and_restores_txid() {
        let reply = verify(reply_to(&upstream_query())).unwrap();
        assert_eq!(&reply[0..2], &[0xAB, 0xCD]);
    }

    #[test]
    fn verify_reply_compares_names_case_insensitively() {
        let mut r = reply_to(&upstream_query());
        // Byte 13 is the first letter of the first label; flip its case.
        r[13] ^= 0x20;
        assert!(verify(r).is_ok());
    }

    #[test]
    fn verify_reply_rejects_header_only_reply() {
        let r = reply_to(&upstream_query())[..6].to_vec();
        assert_eq!(verify(r).unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn verify_reply_rejects_other_txid() {
        let mut r = reply_to(&upstream_query());
        r[1] ^= 0xFF;
        assert!(verify(r).is_err());
    }

    #[test]
    fn verify_reply_rejects_qr_clear() {
        assert!(verify(upstream_query()).is_err());
    }

    #[test]
    fn verify_reply_rejects_other_opcode() {
        let mut r = reply_to(&upstream_query());
        r[2] |= 9 << 3;
        assert!(verify(r).is_err());
    }

    #[test]
    fn verify_reply_rejects_other_qname() {
        let mut r = reply_to(&upstream_query());
        r[14] = b'y';
        assert!(verify(r).is_err());
    }

    #[test]
    fn verify_reply_rejects_other_qtype_or_qclass() {
        let query = upstream_query();
        let qtype_at = query.len() - 4;
        // 'A' (0x41) and 'a' (0x61) as QTYPE low bytes must not compare equal.
        for (offset, value) in [(1, 0x61), (3, 0x03)] {
            let mut r = reply_to(&query);
            r[qtype_at + offset] = value;
            assert!(verify(r).is_err(), "byte {offset} of QTYPE/QCLASS");
        }
    }

    #[test]
    fn verify_reply_rejects_missing_question_in_noerror_reply() {
        let mut r = reply_to(&upstream_query())[..12].to_vec();
        r[5] = 0;
        assert!(verify(r).is_err());
    }

    #[test]
    fn verify_reply_accepts_missing_question_in_error_or_truncated_reply() {
        let mut formerr = reply_to(&upstream_query())[..12].to_vec();
        formerr[5] = 0;
        formerr[3] |= u8::from(ResponseCode::FormatError);
        assert!(verify(formerr).is_ok());

        let mut truncated = reply_to(&upstream_query())[..12].to_vec();
        truncated[5] = 0;
        truncated[2] |= 0x02;
        assert!(verify(truncated).is_ok());
    }

    #[test]
    fn set_question_takes_the_asker_spelling() {
        let asked = DnsMessage::query(1, "wWw.ExAmple.COM", RecordType::A).to_bytes();
        let mut reply = RawDnsWire::from(reply_to(&upstream_query()));
        // The stored reply names "Example.com"; only a same-name query rewrites it.
        reply.set_question(RawDnsWire::question(&asked).unwrap());
        assert_eq!(reply.get_qname(), Some(&b"\x07Example\x03com\x00"[..]));

        let asked = DnsMessage::query(1, "eXAMPLE.cOM", RecordType::A).to_bytes();
        reply.set_question(RawDnsWire::question(&asked).unwrap());
        assert_eq!(reply.get_qname(), Some(&b"\x07eXAMPLE\x03cOM\x00"[..]));
    }

    #[test]
    fn set_question_takes_the_asker_type() {
        // A cached CNAME reply also answers other types at its owner name.
        let stored = DnsMessage::query(1, "www.example.com", RecordType::CNAME).to_bytes();
        let asked = DnsMessage::query(1, "WWW.example.com", RecordType::DS).to_bytes();
        let mut reply = RawDnsWire::from(reply_to(&stored));
        reply.set_question(RawDnsWire::question(&asked).unwrap());
        assert_eq!(
            RawDnsWire::question(reply.as_ref()),
            RawDnsWire::question(&asked)
        );
    }

    #[test]
    fn set_question_ignores_a_name_differing_outside_ascii_letters() {
        let stored = DnsMessage::query(1, "É.test", RecordType::A).to_bytes();
        let asked = DnsMessage::query(1, "é.test", RecordType::AAAA).to_bytes();
        let mut reply = RawDnsWire::from(stored.clone());
        reply.set_question(RawDnsWire::question(&asked).unwrap());
        assert_eq!(reply.into_bytes(), stored);
    }

    #[test]
    fn truncated_reply_echoes_the_question_and_sets_tc() {
        let mut query = DnsMessage::query(0x4242, "slip.example", RecordType::A).to_bytes();
        query[2] |= 0x01; // RD
        let reply = RawDnsWire::build_truncated_reply(&query)
            .unwrap()
            .into_bytes();

        let msg = DnsMessage::from_bytes(&reply).unwrap();
        assert_eq!(msg.header.id, 0x4242);
        assert!(msg.header.query_response);
        assert!(msg.header.truncation);
        assert!(msg.header.recursion_desired);
        assert_eq!(msg.header.response_code, ResponseCode::NoError);
        assert_eq!(msg.questions.len(), 1);
        assert_eq!(msg.questions[0].name.to_string(), "slip.example");
        assert!(msg.answers.is_empty() && msg.authority.is_empty() && msg.additional.is_empty());
        assert!(reply.len() <= query.len());
    }

    #[test]
    fn truncated_reply_drops_extra_sections_of_the_query() {
        let mut query = DnsMessage::query(1, "slip.example", RecordType::A).to_bytes();
        let question_end = query.len();
        // A trailing OPT record, as an EDNS query carries.
        query[11] = 1;
        query.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]);
        let reply = RawDnsWire::build_truncated_reply(&query)
            .unwrap()
            .into_bytes();
        assert_eq!(reply.len(), question_end);
        assert_eq!(&reply[10..12], &[0, 0]);
    }

    #[test]
    fn truncated_reply_refuses_responses_and_unreadable_questions() {
        let query = DnsMessage::query(1, "slip.example", RecordType::A).to_bytes();
        let mut response = query.clone();
        response[2] |= 0x80;
        assert!(RawDnsWire::build_truncated_reply(&response).is_none());
        assert!(RawDnsWire::build_truncated_reply(&query[..query.len() - 1]).is_none());
        assert!(RawDnsWire::build_truncated_reply(&query[..12]).is_none());
    }

    fn wire_with_answers(types: &[RecordType]) -> RawDnsWire {
        let mut msg = DnsMessage::query(1, "example.com", RecordType::A);
        msg.header.query_response = true;
        msg.answers = types
            .iter()
            .map(|&t| {
                DnsResourceRecord::new(
                    Domain::new("example.com"),
                    t,
                    RecordClass::IN,
                    300,
                    vec![0; 4],
                )
            })
            .collect();
        msg.header.answer_count = msg.answers.len() as u16;
        RawDnsWire::from(msg)
    }

    #[test]
    fn carries_dnssec_proof_detects_rrsig() {
        assert!(wire_with_answers(&[RecordType::A, RecordType::RRSIG]).carries_dnssec_proof());
        assert!(!wire_with_answers(&[RecordType::A]).carries_dnssec_proof());
    }

    #[test]
    fn carries_dnssec_proof_treats_malformed_input_as_signed() {
        // Callers use a false answer to skip stripping, so the safe default is true.
        let bytes = wire_with_answers(&[RecordType::A]);
        let truncated = RawDnsWire::from(bytes.as_ref()[..bytes.as_ref().len() - 2].to_vec());
        assert!(truncated.carries_dnssec_proof());
    }

    #[test]
    fn strip_dnssec_records_leaves_unsigned_wire_untouched() {
        let mut w = wire_with_answers(&[RecordType::A]);
        let before = w.as_ref().to_vec();
        w.strip_dnssec_records(RecordType::A);
        assert_eq!(w.as_ref(), before.as_slice());
    }

    #[test]
    fn strip_dnssec_records_removes_rrsig_from_wire() {
        let mut w = wire_with_answers(&[RecordType::A, RecordType::RRSIG]);
        w.strip_dnssec_records(RecordType::A);
        let msg = DnsMessage::from_bytes(w.as_ref()).unwrap();
        assert_eq!(msg.answers.len(), 1);
        assert_eq!(msg.answers[0].record_type, RecordType::A);
    }

    fn make_soa_rdata(serial: u32, refresh: u32, retry: u32, expire: u32, minimum: u32) -> Vec<u8> {
        let mut rdata = vec![0x00u8, 0x00]; // root labels for MNAME and RNAME
        rdata.extend_from_slice(&serial.to_be_bytes());
        rdata.extend_from_slice(&refresh.to_be_bytes());
        rdata.extend_from_slice(&retry.to_be_bytes());
        rdata.extend_from_slice(&expire.to_be_bytes());
        rdata.extend_from_slice(&minimum.to_be_bytes());
        rdata
    }

    fn make_nxdomain_with_soa(soa_ttl: u32, minimum: u32) -> Vec<u8> {
        let name = Domain::new("example.com");
        let question = DnsQuestion {
            size: name.wire_len() + 4,
            name: name.clone(),
            record_type: RecordType::A,
            record_class: RecordClass::IN,
        };
        let soa_rdata = make_soa_rdata(1, 3600, 900, 86400, minimum);
        let soa =
            DnsResourceRecord::new(name, RecordType::SOA, RecordClass::IN, soa_ttl, soa_rdata);
        let mut header = DnsHeader::new();
        header.query_response = true;
        header.response_code = ResponseCode::NameError;
        header.question_count = 1;
        header.authority_count = 1;
        DnsMessage {
            header,
            questions: vec![question],
            answers: vec![],
            authority: vec![soa],
            additional: vec![],
        }
        .to_bytes()
    }

    fn make_nxdomain_no_soa() -> Vec<u8> {
        let name = Domain::new("example.com");
        let question = DnsQuestion {
            size: name.wire_len() + 4,
            name,
            record_type: RecordType::A,
            record_class: RecordClass::IN,
        };
        let mut header = DnsHeader::new();
        header.query_response = true;
        header.response_code = ResponseCode::NameError;
        header.question_count = 1;
        DnsMessage {
            header,
            questions: vec![question],
            answers: vec![],
            authority: vec![],
            additional: vec![],
        }
        .to_bytes()
    }

    #[test]
    fn negative_ttl_uses_soa_ttl_when_lower() {
        // SOA TTL(60) < MINIMUM(300) → negative TTL must be 60.
        let wire = RawDnsWire::from(make_nxdomain_with_soa(60, 300));
        assert_eq!(wire.negative_ttl(), Some(60));
    }

    #[test]
    fn negative_ttl_uses_minimum_when_lower() {
        // MINIMUM(60) < SOA TTL(300) → negative TTL must be 60.
        let wire = RawDnsWire::from(make_nxdomain_with_soa(300, 60));
        assert_eq!(wire.negative_ttl(), Some(60));
    }

    #[test]
    fn negative_ttl_is_none_without_soa() {
        let wire = RawDnsWire::from(make_nxdomain_no_soa());
        assert_eq!(wire.negative_ttl(), None);
    }

    #[test]
    fn negative_ttl_is_none_for_truncated_header() {
        let wire = RawDnsWire::from(vec![0u8; 6]); // shorter than 12-byte header
        assert_eq!(wire.negative_ttl(), None);
    }

    #[test]
    fn transaction_id_round_trip() {
        let mut wire = RawDnsWire::from(make_nxdomain_no_soa());
        wire.set_transaction_id(0xABCD);
        assert_eq!(wire.get_transaction_id(), 0xABCD);
    }

    #[test]
    fn recursion_available_defaults_false_for_query() {
        // A freshly built NXDOMAIN response has RA=0 before any flag is set.
        let wire = RawDnsWire::from(make_nxdomain_no_soa());
        assert!(!wire.get_recursion_available());
    }

    #[test]
    fn set_recursion_available_true() {
        let mut wire = RawDnsWire::from(make_nxdomain_no_soa());
        wire.set_recursion_available(true);
        assert!(wire.get_recursion_available());
    }

    #[test]
    fn set_recursion_available_false_clears_bit() {
        let mut wire = RawDnsWire::from(make_nxdomain_no_soa());
        wire.set_recursion_available(true);
        wire.set_recursion_available(false);
        assert!(!wire.get_recursion_available());
    }

    #[test]
    fn skip_name_null_terminator() {
        assert_eq!(skip_name(&[0x00], 0), Some(1));
    }

    #[test]
    fn skip_name_compression_pointer() {
        // 0xC0 0x0C → 2-byte pointer
        assert_eq!(skip_name(&[0xC0, 0x0C], 0), Some(2));
    }

    #[test]
    fn skip_name_single_label() {
        // \x03abc\x00 → 1 + 3 + 1 = 5 bytes
        assert_eq!(skip_name(b"\x03abc\x00", 0), Some(5));
    }

    #[test]
    fn skip_name_multi_label() {
        // \x07example\x03com\x00 → 1+7+1+3+1 = 13 bytes
        assert_eq!(skip_name(b"\x07example\x03com\x00", 0), Some(13));
    }

    #[test]
    fn skip_name_truncated_returns_none() {
        // Length says 3 bytes but only 1 follows.
        assert_eq!(skip_name(&[0x03, 0x61], 0), None);
    }

    #[test]
    fn skip_rr_advances_past_full_record() {
        // Construct a minimal A record: \x00 (root name) + TYPE(2)+CLASS(2)+TTL(4)+RDLEN(2)+RDATA(4)
        let mut rr = vec![0x00u8]; // root name
        rr.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
        rr.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        rr.extend_from_slice(&300u32.to_be_bytes()); // TTL
        rr.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        rr.extend_from_slice(&[1, 2, 3, 4]); // RDATA
        assert_eq!(skip_rr(&rr, 0), Some(rr.len()));
    }

    fn make_positive_answer(ttl: u32) -> Vec<u8> {
        let name = Domain::new("example.com");
        let question = DnsQuestion {
            size: name.wire_len() + 4,
            name: name.clone(),
            record_type: RecordType::A,
            record_class: RecordClass::IN,
        };
        let answer = DnsResourceRecord::new(
            name,
            RecordType::A,
            RecordClass::IN,
            ttl,
            vec![192, 0, 2, 1],
        );
        let mut header = DnsHeader::new();
        header.query_response = true;
        header.question_count = 1;
        header.answer_count = 1;
        DnsMessage {
            header,
            questions: vec![question],
            answers: vec![answer],
            authority: vec![],
            additional: vec![],
        }
        .to_bytes()
    }

    /// Builds an answer section with two same-name-and-type records carrying
    /// different TTLs, plus one record for a distinct name, to test RRset
    /// normalization without cross-contaminating unrelated RRsets.
    fn make_mismatched_rrset_answer() -> Vec<u8> {
        let name = Domain::new("example.com");
        let question = DnsQuestion {
            size: name.wire_len() + 4,
            name: name.clone(),
            record_type: RecordType::A,
            record_class: RecordClass::IN,
        };
        let mut header = DnsHeader::new();
        header.query_response = true;
        header.question_count = 1;
        header.answer_count = 3;
        DnsMessage {
            header,
            questions: vec![question],
            answers: vec![
                DnsResourceRecord::new(
                    name.clone(),
                    RecordType::A,
                    RecordClass::IN,
                    300,
                    vec![192, 0, 2, 1],
                ),
                DnsResourceRecord::new(
                    name,
                    RecordType::A,
                    RecordClass::IN,
                    60,
                    vec![192, 0, 2, 2],
                ),
                DnsResourceRecord::new(
                    Domain::new("other.example.com"),
                    RecordType::A,
                    RecordClass::IN,
                    120,
                    vec![192, 0, 2, 3],
                ),
            ],
            authority: vec![],
            additional: vec![],
        }
        .to_bytes()
    }

    #[test]
    fn decrement_ttls_normalizes_rrset_to_minimum_ttl() {
        let mut wire = RawDnsWire::from(make_mismatched_rrset_answer());
        wire.decrement_ttls(0);
        let msg = DnsMessage::from_bytes(wire.as_ref()).unwrap();
        assert_eq!(
            msg.answers[0].ttl, 60,
            "first member of the RRset must be clamped to the group minimum"
        );
        assert_eq!(
            msg.answers[1].ttl, 60,
            "second member of the RRset must keep its own (already minimum) TTL"
        );
        assert_eq!(
            msg.answers[2].ttl, 120,
            "an unrelated name's record must not be affected by normalization"
        );
    }

    #[test]
    fn decrement_ttls_reduces_answer_ttl_by_elapsed() {
        let mut wire = RawDnsWire::from(make_positive_answer(300));
        wire.decrement_ttls(60);
        // Re-parse the answer TTL directly from the patched buffer.
        let msg = wire.as_ref();
        let an_ttl_offset = msg.len() - 4 - 2 /* rdlength */ - 4 /* rdata */;
        let ttl = u32::from_be_bytes(msg[an_ttl_offset..an_ttl_offset + 4].try_into().unwrap());
        assert_eq!(ttl, 240);
    }

    #[test]
    fn decrement_ttls_floors_at_zero() {
        let mut wire = RawDnsWire::from(make_positive_answer(30));
        wire.decrement_ttls(60);
        let msg = wire.as_ref();
        let an_ttl_offset = msg.len() - 4 - 2 - 4;
        let ttl = u32::from_be_bytes(msg[an_ttl_offset..an_ttl_offset + 4].try_into().unwrap());
        assert_eq!(ttl, 0);
    }

    #[test]
    fn decrement_ttls_skips_opt_pseudo_record() {
        let mut wire = RawDnsWire::from(make_positive_answer(300));
        wire.append_edns_opt(1232, None);
        wire.decrement_ttls(60);
        // The OPT record's TTL field (extended RCODE/flags) must remain zero.
        let msg = wire.as_ref();
        let opt_ttl_offset = msg.len() - 2 /* rdlength */ - 4 /* ttl */;
        let opt_ttl =
            u32::from_be_bytes(msg[opt_ttl_offset..opt_ttl_offset + 4].try_into().unwrap());
        assert_eq!(opt_ttl, 0);
    }

    #[test]
    fn decrement_ttls_noop_for_zero_elapsed() {
        let mut wire = RawDnsWire::from(make_positive_answer(300));
        let before = wire.as_ref().to_vec();
        wire.decrement_ttls(0);
        assert_eq!(wire.as_ref(), before.as_slice());
    }

    #[test]
    fn soa_minimum_last_four_bytes() {
        let rdata = make_soa_rdata(1, 3600, 900, 86400, 300);
        assert_eq!(soa_minimum(&rdata), Some(300));
    }

    #[test]
    fn soa_minimum_too_short_returns_none() {
        assert_eq!(soa_minimum(&[0x00, 0x01, 0x02]), None);
    }
}
