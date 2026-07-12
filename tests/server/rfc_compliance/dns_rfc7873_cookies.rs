//! RFC 7873 -- DNS Cookies (EDNS option code 10) resilience tests.
//! https://datatracker.ietf.org/doc/html/rfc7873
//!
//! ## RFC Coverage
//!
//! RFC 7873 (Domain Name System (DNS) Cookies) defines an EDNS option (code 10)
//! for source IP verification:
//!
//! - A client may include a DNS Cookie option in its query.
//! - A server that does not support cookies must still respond normally
//!   (ignore the unknown EDNS option and process the query).
//! - A server that does not support cookies must not return BADCOOKIE (RCODE=23).
//!
//! ## What is tested here
//!
//! This server does not implement DNS Cookies.  These tests verify that:
//! - Queries carrying an EDNS Cookie option are processed normally (not rejected).
//! - The response is NOERROR or the expected negative code, never BADCOOKIE.

use super::super::helpers;

use std::sync::Arc;

use ixtr::dns::dns_message::{
    DnsHeader, DnsMessage, DnsQuestion, DnsResourceRecord, Domain, RecordClass, RecordType,
    ResponseCode,
};
use ixtr::dns::dnssec::ValidationState;
use ixtr::server::store::DnsStoreMemory;

/// Builds an EDNS query that includes a DNS Cookie option (option code 10).
///
/// Cookie option wire format:
///   OPTION-CODE:   0x000A (10)
///   OPTION-LENGTH: 0x0008 (client cookie = 8 bytes)
///   OPTION-DATA:   8 bytes of client cookie
fn build_query_with_cookie(id: u16, domain: &str) -> Vec<u8> {
    let name = Domain::new(domain);
    let question = DnsQuestion {
        size: name.wire_len() + 4,
        name,
        record_type: RecordType::A,
        record_class: RecordClass::IN,
    };
    // OPT RDATA: cookie option [code=10, len=8, 8-byte client cookie]
    let cookie_option: Vec<u8> = vec![
        0x00, 0x0A, // option code 10
        0x00, 0x08, // option length 8
        0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE, // client cookie
    ];
    let opt = DnsResourceRecord {
        name: Domain::new(""),
        record_type: RecordType::OPT,
        record_class: RecordClass::Unknown(4096),
        ttl: 0,
        rdata_length: cookie_option.len() as u16,
        rdata: cookie_option.clone(),
        size: 1 + 2 + 2 + 4 + 2 + cookie_option.len(),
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

/// Spec: RFC 7873 §5.2 -- server without cookie support must process query normally.
/// Verifies:
/// - A query carrying a DNS Cookie option (code 10) is processed normally.
/// - The server returns the answer, ignoring the unimplemented cookie option.
#[tokio::test]
async fn rfc7873_query_with_cookie_is_processed_normally() {
    let store = Arc::new(DnsStoreMemory::new());
    store.insert_record(
        "cookie.test",
        RecordType::A,
        vec![1, 2, 3, 4],
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = build_query_with_cookie(1, "cookie.test");
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NoError,
        "cookie-carrying query must be processed normally (RFC 7873)"
    );
    assert!(
        !msg.answers.is_empty(),
        "answer must be returned when cookie is present but not processed"
    );
}

/// Spec: RFC 7873 §5.2 -- server without cookie support must not return BADCOOKIE.
/// Verifies:
/// - A cookie-carrying query for an unknown name returns NXDOMAIN.
/// - The response code is never BADCOOKIE (RCODE=23).
#[tokio::test]
async fn rfc7873_cookie_on_unknown_name_returns_nxdomain_not_badcookie() {
    let srv = helpers::spawn_non_recursive().await;

    let query = build_query_with_cookie(2, "no-cookie.test");
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NameError,
        "NXDOMAIN must be returned for unknown name with cookie; BADCOOKIE must not appear"
    );
}

/// Builds an EDNS query with a full-length cookie option: an 8-byte client
/// cookie plus a 32-byte server cookie (the maximum defined by RFC 7873 §4).
fn build_query_with_full_length_cookie(id: u16, domain: &str) -> Vec<u8> {
    let name = Domain::new(domain);
    let question = DnsQuestion {
        size: name.wire_len() + 4,
        name,
        record_type: RecordType::A,
        record_class: RecordClass::IN,
    };
    let mut cookie_option: Vec<u8> = vec![0x00, 0x0A, 0x00, 0x28]; // code=10, length=40
    cookie_option.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE]); // client cookie
    cookie_option.extend_from_slice(&[0x42; 32]); // server cookie
    let opt = DnsResourceRecord {
        name: Domain::new(""),
        record_type: RecordType::OPT,
        record_class: RecordClass::Unknown(4096),
        ttl: 0,
        rdata_length: cookie_option.len() as u16,
        rdata: cookie_option.clone(),
        size: 1 + 2 + 2 + 4 + 2 + cookie_option.len(),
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

/// Spec: RFC 7873 §4 -- maximum-length cookie option (40 bytes) must not be rejected.
/// Verifies:
/// - A query carrying a full-length cookie (8-byte client + 32-byte server) is processed normally.
/// - The response is NOERROR with an answer returned.
#[tokio::test]
async fn rfc7873_full_length_cookie_is_processed_normally() {
    let store = Arc::new(DnsStoreMemory::new());
    store.insert_record(
        "full-cookie.test",
        RecordType::A,
        vec![4, 3, 2, 1],
        300,
        ValidationState::Indeterminate,
    );
    let srv = helpers::spawn_non_recursive_with_store(Arc::clone(&store)).await;

    let query = build_query_with_full_length_cookie(3, "full-cookie.test");
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NoError,
        "full-length (40-byte) cookie option must not cause query rejection (RFC 7873 §4)"
    );
    assert!(!msg.answers.is_empty());
}
