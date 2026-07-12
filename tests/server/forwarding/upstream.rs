//! Forwarding tests for the upstream resolver.
//!
//! A cache-miss query must be forwarded to the upstream resolver, and the
//! upstream's wire response must be delivered unchanged to the client.
//! Both UDP (RFC 1035 §4.2.1) and TCP (RFC 1035 §4.2.2) transports are covered.
//! Error RCODEs from upstream (SERVFAIL, REFUSED) are also forwarded unchanged.

use super::super::helpers;

use std::sync::Arc;

use ixtr::dns::dns_message::{
    DnsHeader, DnsMessage, DnsQuestion, DnsResourceRecord, Domain, RecordClass, RecordType,
    ResponseCode,
};
use ixtr::dns::resolver::FakeResolver;
use ixtr::server::store::DnsStoreMemory;

const FIXED_ID: u16 = 0x0001;

/// A cache-miss query is forwarded to the FakeResolver; the A response passes through.
#[tokio::test]
async fn basic_forwarding_udp() {
    let fake_resp = DnsMessage::a_response(FIXED_ID, "fwd.test", [10, 0, 0, 1], 300).to_bytes();
    let store = Arc::new(DnsStoreMemory::new());
    let srv =
        helpers::spawn_with_resolver(Arc::clone(&store), FakeResolver::instant(fake_resp)).await;

    let query = DnsMessage::query(FIXED_ID, "fwd.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert_eq!(msg.answers.len(), 1);
    assert_eq!(msg.answers[0].rdata, vec![10, 0, 0, 1]);
}

/// Same forwarding behaviour over TCP.
#[tokio::test]
async fn basic_forwarding_tcp() {
    let fake_resp = DnsMessage::a_response(FIXED_ID, "fwdtcp.test", [10, 0, 0, 2], 300).to_bytes();
    let store = Arc::new(DnsStoreMemory::new());
    let srv =
        helpers::spawn_with_resolver(Arc::clone(&store), FakeResolver::instant(fake_resp)).await;

    let query = DnsMessage::query(FIXED_ID, "fwdtcp.test", RecordType::A).to_bytes();
    let raw = helpers::tcp_query(srv.tcp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert_eq!(msg.answers[0].rdata, vec![10, 0, 0, 2]);
}

/// A SERVFAIL response from upstream is forwarded to the client unchanged.
#[tokio::test]
async fn upstream_servfail_propagated() {
    let name = Domain::new("err.test");
    let question = DnsQuestion {
        size: name.wire_len() + 4,
        name,
        record_type: RecordType::A,
        record_class: RecordClass::IN,
    };
    let mut header = DnsHeader::new();
    header.id = FIXED_ID;
    header.query_response = true;
    header.response_code = ResponseCode::ServerFailure;
    header.question_count = 1;
    let fake_resp = DnsMessage {
        header,
        questions: vec![question],
        answers: vec![],
        authority: vec![],
        additional: vec![],
    }
    .to_bytes();

    let store = Arc::new(DnsStoreMemory::new());
    let srv =
        helpers::spawn_with_resolver(Arc::clone(&store), FakeResolver::instant(fake_resp)).await;

    let query = DnsMessage::query(FIXED_ID, "err.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::ServerFailure);
}

/// A REFUSED response from upstream is forwarded to the client unchanged.
#[tokio::test]
async fn upstream_refused_propagated() {
    let name = Domain::new("refused.test");
    let question = DnsQuestion {
        size: name.wire_len() + 4,
        name,
        record_type: RecordType::A,
        record_class: RecordClass::IN,
    };
    let mut header = DnsHeader::new();
    header.id = FIXED_ID;
    header.query_response = true;
    header.response_code = ResponseCode::Refused;
    header.question_count = 1;
    let fake_resp = DnsMessage {
        header,
        questions: vec![question],
        answers: vec![],
        authority: vec![],
        additional: vec![],
    }
    .to_bytes();

    let store = Arc::new(DnsStoreMemory::new());
    let srv =
        helpers::spawn_with_resolver(Arc::clone(&store), FakeResolver::instant(fake_resp)).await;

    let query = DnsMessage::query(FIXED_ID, "refused.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::Refused);
}

/// An upstream response with multiple A records delivers all of them to the client.
#[tokio::test]
async fn multiple_a_records_forwarded() {
    let name = Domain::new("multi.test");
    let question = DnsQuestion {
        size: name.wire_len() + 4,
        name: name.clone(),
        record_type: RecordType::A,
        record_class: RecordClass::IN,
    };
    let answers: Vec<DnsResourceRecord> = [[1u8, 1, 1, 1], [2, 2, 2, 2], [3, 3, 3, 3]]
        .iter()
        .map(|ip| {
            DnsResourceRecord::new(
                name.clone(),
                RecordType::A,
                RecordClass::IN,
                300,
                ip.to_vec(),
            )
        })
        .collect();
    let mut header = DnsHeader::new();
    header.id = FIXED_ID;
    header.query_response = true;
    header.response_code = ResponseCode::NoError;
    header.question_count = 1;
    header.answer_count = 3;
    let fake_resp = DnsMessage {
        header,
        questions: vec![question],
        answers,
        authority: vec![],
        additional: vec![],
    }
    .to_bytes();

    let store = Arc::new(DnsStoreMemory::new());
    let srv =
        helpers::spawn_with_resolver(Arc::clone(&store), FakeResolver::instant(fake_resp)).await;

    let query = DnsMessage::query(FIXED_ID, "multi.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert_eq!(
        msg.answers.len(),
        3,
        "all three A records must be forwarded"
    );
    let rdatas: Vec<_> = msg.answers.iter().map(|rr| rr.rdata.clone()).collect();
    assert!(rdatas.contains(&vec![1, 1, 1, 1]));
    assert!(rdatas.contains(&vec![2, 2, 2, 2]));
    assert!(rdatas.contains(&vec![3, 3, 3, 3]));
}
