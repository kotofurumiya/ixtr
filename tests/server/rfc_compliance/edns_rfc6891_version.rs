//! RFC 6891 §6.1.3 -- EDNS version negotiation tests.
//! https://datatracker.ietf.org/doc/html/rfc6891
//!
//! ## RFC Coverage
//!
//! RFC 6891 §6.1.3 (OPT Record TTL Field Use) defines EDNS version negotiation:
//!
//! - The OPT record TTL field carries the extended RCODE (high 8 bits) and the
//!   EDNS version (next 8 bits) in its high 16 bits.
//! - A client that sends an EDNS version > 0 is requesting a higher EDNS version
//!   than the server supports.
//! - A server that only supports EDNS version 0 must respond with RCODE=BADVERS
//!   (extended RCODE 16) when it receives a query with EDNS version > 0, and
//!   advertise its own highest version (0) in the response OPT record.
//!
//! ## Separation note
//!
//! RFC 6891 §7 (OPT record presence / payload size / stripping) → edns_rfc6891_opt.rs.
//! This file covers only the EDNS version negotiation requirements.

use super::super::helpers;

use ixtr::dns::dns_message::{
    DnsHeader, DnsMessage, DnsQuestion, DnsResourceRecord, Domain, RecordClass, RecordType,
    ResponseCode,
};
use ixtr::dns::dnssec::ValidationState;

/// Builds an EDNS query with a non-zero EDNS version in the OPT TTL field.
///
/// OPT TTL layout (RFC 6891 §6.1.3):
///   Byte 0: Extended RCODE (0 for no extended error)
///   Byte 1: EDNS version
///   Bytes 2-3: DNSSEC OK bit + zero
fn build_edns_version_query(id: u16, domain: &str, edns_version: u8) -> Vec<u8> {
    let name = Domain::new(domain);
    let question = DnsQuestion {
        size: name.wire_len() + 4,
        name,
        record_type: RecordType::A,
        record_class: RecordClass::IN,
    };
    // OPT TTL: [extended_rcode=0][version][z=0][z=0]
    let opt_ttl: u32 = (edns_version as u32) << 16;
    let opt = DnsResourceRecord {
        name: Domain::new(""),
        record_type: RecordType::OPT,
        record_class: RecordClass::Unknown(4096),
        ttl: opt_ttl,
        rdata_length: 0,
        rdata: vec![],
        size: 1 + 2 + 2 + 4 + 2,
    };
    let mut header = DnsHeader::new();
    header.id = id;
    header.question_count = 1;
    header.additional_count = 1;
    DnsMessage {
        header,
        questions: vec![question],
        answers: vec![],
        authority: vec![],
        additional: vec![opt],
    }
    .to_bytes()
}

/// Spec: RFC 6891 §6.1.3 -- EDNS version 0 must be accepted normally.
/// Verifies:
/// - A version=0 EDNS query returns NOERROR.
/// - The registered A record is returned, not merely the absence of BADVERS.
#[tokio::test]
async fn rfc6891_edns_version_zero_accepted() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "edns-v0.test",
        RecordType::A,
        vec![1, 2, 3, 4],
        300,
        ValidationState::Indeterminate,
    );

    // EDNS version=0 is the only currently defined version.
    let query = helpers::build_edns_query(1, "edns-v0.test", RecordType::A, 4096);
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NoError,
        "EDNS version=0 must be accepted and resolved normally"
    );
    assert!(
        msg.answers
            .iter()
            .any(|r| r.record_type == RecordType::A && r.rdata == [1, 2, 3, 4]),
        "the registered A record must be returned for an EDNS version=0 query"
    );
}

/// Spec: RFC 6891 §6.1.3: EDNS version > 0 is rejected with BADVERS.
/// Verifies:
/// - The header RCODE carries the low 4 bits of BADVERS (0).
/// - The response OPT carries the high 8 bits of BADVERS (1) and version 0.
/// - The query is not answered: the answer section is empty even though a
///   record exists for the name.
#[tokio::test]
async fn rfc6891_edns_version_nonzero_rejected_with_badvers() {
    let srv = helpers::spawn_non_recursive().await;
    srv.store.insert_record(
        "edns-v1.test",
        RecordType::A,
        vec![1, 2, 3, 4],
        300,
        ValidationState::Indeterminate,
    );

    for transport_is_udp in [true, false] {
        let query = build_edns_version_query(2, "edns-v1.test", 1);
        let raw = if transport_is_udp {
            helpers::udp_query(srv.udp_addr, &query).await
        } else {
            helpers::tcp_query(srv.tcp_addr, &query).await
        };
        let msg = DnsMessage::from_bytes(&raw).unwrap();

        assert_eq!(msg.header.id, 2);
        assert_eq!(
            msg.header.response_code,
            ResponseCode::NoError,
            "BADVERS (16) leaves 0 in the 4-bit header RCODE"
        );
        assert!(
            msg.answers.is_empty(),
            "a BADVERS response must not answer the query"
        );
        let opts: Vec<_> = msg
            .additional
            .iter()
            .filter(|rr| rr.record_type == RecordType::OPT)
            .collect();
        assert_eq!(
            opts.len(),
            1,
            "a BADVERS response must carry exactly one OPT record"
        );
        let ttl = opts[0].ttl;
        assert_eq!(
            ttl >> 24,
            1,
            "OPT extended RCODE must hold the high bits of BADVERS"
        );
        assert_eq!((ttl >> 16) & 0xFF, 0, "OPT must advertise version 0");
    }
}
