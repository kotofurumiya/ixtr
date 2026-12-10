//! RFC 1035 §3.2.4, §4.1.2: the class of a query.
//! https://datatracker.ietf.org/doc/html/rfc1035
//!
//! ## RFC Coverage
//!
//! Every question names a class (QCLASS), and data in one class says nothing
//! about another: an IN record is not an answer to a CH query for the same
//! name and type.
//!
//! ## What is tested here
//!
//! This server stores class IN data only, for its own zones and for cached
//! upstream answers alike, keyed by name and type. These tests check that the
//! store never crosses classes:
//!
//! - Without a resolver, a query in another class is refused instead of being
//!   answered from IN data.
//! - With a resolver, such a query is forwarded even when IN data for the same
//!   name and type is stored, and the upstream answer is not cached.

use super::super::helpers;

use std::sync::Arc;

use ixtr::dns::dns_message::{DnsMessage, RecordClass, RecordType, ResponseCode};
use ixtr::dns::dnssec::ValidationState;
use ixtr::dns::resolver::FakeResolver;
use ixtr::server::store::{DnsStore, DnsStoreMemory, LookupResult};
use ixtr::utils::time::RealClock;

const CH: u16 = 3;

/// Returns `msg` as wire bytes with the class of its first question set to CH.
fn in_chaos_class(msg: DnsMessage) -> Vec<u8> {
    let mut wire = msg.to_bytes();
    let question_end = 12 + msg.questions[0].size;
    wire[question_end - 2..question_end].copy_from_slice(&CH.to_be_bytes());
    wire
}

fn store_with_a_record(name: &str) -> Arc<DnsStoreMemory<RealClock>> {
    let store = Arc::new(DnsStoreMemory::new());
    store.insert_record(
        name,
        RecordType::A,
        vec![192, 0, 2, 1],
        300,
        ValidationState::Indeterminate,
    );
    store
}

/// Spec: RFC 1035 §3.2.4: data in one class does not answer another.
/// Verifies:
/// - With no resolver, a CH query for a name with stored IN data is refused.
/// - The same query in class IN is answered, over UDP and TCP alike.
#[tokio::test]
async fn rfc1035_other_class_is_refused_without_resolver() {
    let srv = helpers::spawn_non_recursive_with_store(store_with_a_record("class.test")).await;
    let query = DnsMessage::query(1, "class.test", RecordType::A);
    let chaos = in_chaos_class(query.clone());

    for reply in [
        helpers::udp_query(srv.udp_addr, &chaos).await,
        helpers::tcp_query(srv.tcp_addr, &chaos).await,
    ] {
        let reply = DnsMessage::from_bytes(&reply).unwrap();
        assert_eq!(reply.header.response_code, ResponseCode::Refused);
        assert!(
            reply.answers.is_empty(),
            "IN data must not answer a CH query"
        );
    }

    let reply =
        DnsMessage::from_bytes(&helpers::udp_query(srv.udp_addr, &query.to_bytes()).await).unwrap();
    assert_eq!(reply.header.response_code, ResponseCode::NoError);
    assert_eq!(reply.answers.len(), 1);
}

/// Spec: RFC 1035 §3.2.4: data in one class does not answer another.
/// Verifies:
/// - With a resolver, a CH query is forwarded although IN data for the same
///   name and type is stored.
/// - The CH answer from upstream is not written to the store.
#[tokio::test]
async fn rfc1035_other_class_is_forwarded_and_not_cached() {
    let name = "chaos.test";
    let store = Arc::new(DnsStoreMemory::new());
    let mut upstream = DnsMessage::a_response(1, name, [198, 51, 100, 7], 300);
    upstream.questions[0].record_class = RecordClass::CH;
    upstream.answers[0].record_class = RecordClass::CH;
    let resolver = FakeResolver::instant(upstream.to_bytes());
    let srv = helpers::spawn_with_resolver(Arc::clone(&store), Arc::clone(&resolver)).await;

    // An IN answer for the same name and type is already cached.
    store.insert_record(
        name,
        RecordType::A,
        vec![192, 0, 2, 1],
        300,
        ValidationState::Indeterminate,
    );

    let chaos = in_chaos_class(DnsMessage::query(2, name, RecordType::A));
    let reply = DnsMessage::from_bytes(&helpers::udp_query(srv.udp_addr, &chaos).await).unwrap();

    assert!(
        resolver.last_request().is_some(),
        "the CH query must be forwarded, not answered from IN data"
    );
    assert_eq!(reply.answers.len(), 1);
    assert_eq!(reply.answers[0].rdata, vec![198, 51, 100, 7]);

    let LookupResult::RawWire { wire, .. } = store.lookup(name, RecordType::A) else {
        panic!("the IN entry must still be cached");
    };
    let cached = DnsMessage::from_bytes((*wire).as_ref()).unwrap();
    assert_eq!(
        cached.answers[0].rdata,
        vec![192, 0, 2, 1],
        "the CH answer must not replace the IN entry"
    );
}
