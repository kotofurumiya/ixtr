//! EDNS query and truncation tests for the non-recursive server.
//!
//! Covers:
//! - OPT record presence in response when client advertises EDNS (RFC 6891 §7)
//! - TC bit set and answer section cleared when response exceeds EDNS payload limit
//!   (RFC 1035 §4.2.1)

use super::super::helpers;

use ixtr::dns::dns_message::{DnsMessage, RecordType, ResponseCode};
use ixtr::dns::dnssec::ValidationState;

/// EDNS query (with OPT record) triggers an OPT record in the response.
#[tokio::test]
async fn udp_edns_opt_returned_in_response() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "edns.test",
        RecordType::A,
        vec![9, 9, 9, 9],
        300,
        ValidationState::Indeterminate,
    );

    let query = helpers::build_edns_query(4, "edns.test", RecordType::A, 4096);
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    let has_opt = msg
        .additional
        .iter()
        .any(|rr| rr.record_type == RecordType::OPT);
    assert!(
        has_opt,
        "EDNS response must include OPT record in additional section"
    );
}

/// When the response would exceed the EDNS payload limit, TC=1 is set and the
/// answer section is cleared so the client retries over TCP (RFC 1035 §4.2.1).
///
/// Size calculation for domain "t.test" (wire_len = 8):
///   header(12) + question(12) + OPT(11) + 5 × A-record(22) = 145 bytes > limit(64).
#[tokio::test]
async fn udp_truncation_sets_tc_bit() {
    let srv = helpers::spawn_non_recursive().await;
    for i in 0..5u8 {
        srv.store.insert_record(
            "t.test",
            RecordType::A,
            vec![i, i, i, i],
            300,
            ValidationState::Indeterminate,
        );
    }

    let query = helpers::build_edns_query(5, "t.test", RecordType::A, 64);
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert!(
        msg.header.truncation,
        "TC bit must be set when response exceeds the EDNS payload limit"
    );
    assert_eq!(
        msg.answers.len(),
        0,
        "truncated response must have an empty answer section"
    );
}
