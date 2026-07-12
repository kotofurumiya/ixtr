//! RFC 7828 §3 -- TCP Keepalive EDNS option compliance tests.
//! https://datatracker.ietf.org/doc/html/rfc7828
//!
//! ## RFC Coverage
//!
//! RFC 7828 (The edns-tcp-keepalive EDNS0 Option) specifies:
//!
//! - §3.3.2: a server that receives a query over TCP with an OPT RR MAY include
//!   the edns-tcp-keepalive option in its response, specifying the TIMEOUT
//!   currently associated with the TCP session.
//! - §3.2: a client MUST NOT include the option in a query sent over UDP.
//! - §3.2.2 / §3.3.1: a client or server that receives the option in a message
//!   sent over UDP MUST ignore it. RFC 7828 defines no rule that forbids a
//!   *server* from emitting the option in a UDP response; §3.3.2 simply never
//!   grants that case, since it only describes responses to TCP queries. This
//!   server never sends the option over UDP, but that is a consequence of only
//!   implementing the TCP-response case that §3.3.2 describes, not an RFC
//!   MUST NOT on servers.
//!
//! ## Wire format of the keepalive option within OPT RDATA
//!
//!   Bytes [0..2]: option code  = 0x000B (11)
//!   Bytes [2..4]: option-length = 0x0002 (2)
//!   Bytes [4..6]: idle timeout in units of 100 ms (server-chosen)
//!
//! ## Test strategy
//!
//! TCP test uses `helpers::tcp_query` to force a TCP connection and checks the
//! OPT RDATA for the keepalive option prefix.  UDP test uses `helpers::udp_query`
//! and verifies that option code 11 does not appear in the OPT RDATA.

use super::super::helpers;

use ixtr::dns::dns_message::RecordType;
use ixtr::dns::dnssec::ValidationState;

/// Spec: RFC 7828 §3.3.2 -- server includes edns-tcp-keepalive option in TCP responses.
/// Verifies:
/// - An EDNS query over TCP receives an OPT record in the additional section.
/// - OPT RDATA begins with option code 11 (0x000B) and option length 2.
#[tokio::test]
async fn rfc7828_tcp_keepalive_option_in_tcp_response() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "ka.test",
        RecordType::A,
        vec![3, 3, 3, 3],
        300,
        ValidationState::Indeterminate,
    );

    let query = helpers::build_edns_query(9, "ka.test", RecordType::A, 4096);
    let raw = helpers::tcp_query(srv.tcp_addr, &query).await;
    let msg = ixtr::dns::dns_message::DnsMessage::from_bytes(&raw).unwrap();

    let opt = msg
        .additional
        .iter()
        .find(|rr| rr.record_type == RecordType::OPT)
        .expect("OPT must be present in TCP EDNS response");

    // RFC 7828 §3: option code 11 (0x000B), option length 2, then 2-byte timeout.
    assert!(
        opt.rdata.len() >= 4,
        "TCP EDNS OPT RDATA must contain at least 4 bytes for the keepalive option"
    );
    assert_eq!(
        &opt.rdata[0..2],
        &[0x00, 0x0B],
        "first 2 RDATA bytes must be TCP Keepalive option code 11"
    );
    assert_eq!(
        &opt.rdata[2..4],
        &[0x00, 0x02],
        "TCP Keepalive option length must be 2"
    );
}

/// Spec: RFC 7828 §3.3.1 -- keepalive option absent from UDP responses.
/// Verifies:
/// - An EDNS query over UDP either has no OPT record, or has an OPT record
///   whose RDATA does not contain option code 11 (0x000B).
///
/// Known Limitation:
/// - RFC 7828 does not impose a MUST NOT on servers here: §3.3.2 only defines
///   the option for responses to TCP queries, so its absence over UDP is a
///   consequence of only implementing that case, and a client that saw the
///   option over UDP anyway would be required (§3.2.2) to ignore it regardless.
#[tokio::test]
async fn rfc7828_no_keepalive_in_udp_response() {
    let srv = helpers::spawn_non_recursive().await;

    let query = helpers::build_edns_query(10, "no-ka.test", RecordType::A, 4096);
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = ixtr::dns::dns_message::DnsMessage::from_bytes(&raw).unwrap();

    if let Some(opt) = msg
        .additional
        .iter()
        .find(|rr| rr.record_type == RecordType::OPT)
    {
        // If OPT is present, it must not contain option code 11.
        let has_keepalive = opt.rdata.windows(2).any(|w| w == [0x00, 0x0B]);
        assert!(
            !has_keepalive,
            "this server never emits the TCP Keepalive option over UDP, consistent \
             with RFC 7828 §3.3.2 only defining it for responses to TCP queries"
        );
    }
    // If no OPT, no keepalive either - test passes.
}
