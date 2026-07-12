//! EDNS processing and response finalization for the server layer.
//!
//! Only `finalize_response` remains here because it depends on `ResponseContext`,
//! a server-layer type, and therefore cannot live in the DNS layer without
//! creating an upward dependency.  All other response-building primitives
//! (`response_to`, `strip_opt`, `edns_payload_size`, `DnsResourceRecord::edns_opt`)
//! live on their respective DNS types.

use crate::dns::dns_message::{DnsMessage, DnsResourceRecord, RecordType};
use crate::server::protocol::Transport;

/// Server's advertised UDP payload size for EDNS(0) responses (RFC 9210 / DNS Flag Day 2020).
pub(crate) const SERVER_UDP_PAYLOAD_SIZE: u16 = 1232;

/// Transport and EDNS context bundled for response finalization.
///
/// Groups values that are always passed together to `finalize_response` and
/// the wire-patch helpers, eliminating repeated parallel parameter lists.
/// All fields are scalars; the struct is stack-allocated with no heap cost.
pub(crate) struct ResponseContext {
    pub edns_payload: Option<u16>,
    pub transport: Transport,
    /// Server idle timeout advertised to TCP clients via EDNS TCP Keepalive (RFC 7828).
    /// Stored in 100 ms units to match the wire format.
    pub tcp_keepalive_100ms: u16,
}

impl ResponseContext {
    /// TCP Keepalive option value for this context; `None` for non-TCP transports.
    ///
    /// RFC 7828: EDNS TCP Keepalive MUST NOT appear in UDP responses.
    /// It is equally inapplicable to QUIC, which uses its own stream-level flow control.
    /// The exhaustive match ensures that any new `Transport` variant is explicitly handled here.
    pub fn tcp_keepalive(&self) -> Option<u16> {
        match self.transport {
            Transport::Tcp => Some(self.tcp_keepalive_100ms),
            Transport::Udp | Transport::Quic => None,
        }
    }

    pub fn is_udp(&self) -> bool {
        self.transport == Transport::Udp
    }
}

/// Attaches an EDNS OPT record to a locally-built response and applies UDP truncation.
///
/// OPT is only added when the client advertised EDNS (i.e., sent an OPT record).
/// For UDP, the response is truncated to the requestor's advertised payload size.
/// When truncation is required, the answer and authority sections are cleared and the
/// TC bit is set (RFC 1035 §4.2.1), prompting the client to retry over TCP.
pub(crate) fn finalize_response(mut msg: DnsMessage, ctx: &ResponseContext) -> Vec<u8> {
    // RFC 2181 §5.2: an RRset must not be sent with mismatched TTLs. Cache-hit
    // responses are normalized in `RawDnsWire::decrement_ttls`; this covers every
    // other response built from a decoded `DnsMessage` (most importantly a freshly
    // forwarded upstream answer, which may carry a malformed RRset verbatim).
    msg.normalize_rrset_ttls();

    let is_udp = ctx.is_udp();
    if ctx.edns_payload.is_some() {
        // Drop any OPT copied from the request to prevent duplicates.
        msg.additional
            .retain(|rr| rr.record_type != RecordType::OPT);
        // Pass keepalive only for TCP; UDP responses carry no keepalive option (RFC 7828).
        msg.additional.push(DnsResourceRecord::edns_opt(
            SERVER_UDP_PAYLOAD_SIZE,
            ctx.tcp_keepalive(),
        ));
        msg.header.additional_count = msg.additional.len() as u16;
    }

    // For UDP, cap the payload limit at SERVER_UDP_PAYLOAD_SIZE regardless of
    // what the client advertises: larger datagrams risk fragmentation drops
    // (DNS Flag Day 2020), which is a silent timeout instead of a TCP retry.
    if is_udp {
        let limit =
            ctx.edns_payload
                .map_or(512, |payload| payload.min(SERVER_UDP_PAYLOAD_SIZE)) as usize;
        let est = msg.header.size
            + msg.questions.iter().map(|q| q.size).sum::<usize>()
            + msg.answers.iter().map(|r| r.size).sum::<usize>()
            + msg.authority.iter().map(|r| r.size).sum::<usize>()
            + msg.additional.iter().map(|r| r.size).sum::<usize>();
        if est > limit {
            msg.header.truncation = true;
            msg.answers.clear();
            msg.authority.clear();
            msg.header.answer_count = 0;
            msg.header.authority_count = 0;
        }
    }

    msg.to_bytes()
}
