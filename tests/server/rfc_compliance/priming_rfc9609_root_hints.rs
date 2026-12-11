//! RFC 9609 Initializing a DNS Resolver with Priming Queries.
//! https://datatracker.ietf.org/doc/html/rfc9609
//!
//! ## RFC Coverage
//!
//! RFC 9609 §2-3 describes the priming query: an iterative resolver queries a
//! known root hint address for NS records of "." and takes the root server
//! addresses from the response, replacing the static hint file with a live
//! view of the root server set. These tests drive `RootHintStore::prime`
//! against a fake root server on a local UDP socket.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::net::UdpSocket;

use ixtr::dns::dns_message::{
    DnsMessage, DnsResourceRecord, Domain, RecordClass, RecordType, ResponseCode,
};
use ixtr::dns::resolver::{DnsTransport, store_with_addrs};

/// Root NS RRset TTL used by the fake root, matching the real root zone.
const ROOT_NS_TTL: u32 = 518_400;

/// Answers one priming query with two root servers and their A glue.
async fn serve_one_priming_response(socket: UdpSocket) {
    let mut buf = [0u8; 512];
    let (len, from) = socket.recv_from(&mut buf).await.unwrap();
    let query = DnsMessage::from_bytes(&buf[..len]).unwrap();
    assert_eq!(query.questions[0].record_type, RecordType::NS);
    assert_eq!(query.questions[0].name.to_string(), "");

    let ns = |name: &str| {
        DnsResourceRecord::new(
            Domain::new("."),
            RecordType::NS,
            RecordClass::IN,
            ROOT_NS_TTL,
            Domain::new(name).to_qname_full(),
        )
    };
    let glue = |name: &str, ip: [u8; 4]| {
        DnsResourceRecord::new(
            Domain::new(name),
            RecordType::A,
            RecordClass::IN,
            ROOT_NS_TTL,
            ip.to_vec(),
        )
    };

    let mut response = DnsMessage::response_to(&query, false);
    response.header.authoritative_answer = true;
    response.header.response_code = ResponseCode::NoError;
    response.answers = vec![ns("a.root.test"), ns("b.root.test")];
    response.additional = vec![
        glue("a.root.test", [192, 0, 2, 1]),
        glue("b.root.test", [192, 0, 2, 2]),
    ];
    response.header.answer_count = response.answers.len() as u16;
    response.header.additional_count = response.additional.len() as u16;
    socket.send_to(&response.to_bytes(), from).await.unwrap();
}

/// Spec: RFC 9609 §2-3, priming replaces static hints with a live root NS/address set.
/// Verifies:
/// - After priming, the hint store holds the glue addresses from the live `. NS`
///   answer rather than the hint that was queried.
/// - The returned refresh interval is the root NS RRset TTL.
#[tokio::test]
async fn rfc9609_priming_replaces_hints_with_live_root_ns_addresses() {
    let root = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let hint = root.local_addr().unwrap();
    let server = tokio::spawn(serve_one_priming_response(root));

    let store = store_with_addrs(vec![hint]);
    let transport = DnsTransport::default().with_timeout(Duration::from_secs(2));
    let ttl = store.prime(&transport).await.unwrap();
    server.await.unwrap();

    let primed = |ip: [u8; 4]| SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), 53);
    assert_eq!(
        store.addrs(),
        vec![primed([192, 0, 2, 1]), primed([192, 0, 2, 2])]
    );
    assert_eq!(ttl, Duration::from_secs(u64::from(ROOT_NS_TTL)));
}

/// Spec: RFC 9609 §2-3, a failed priming attempt must not clear existing hints.
/// Verifies:
/// - If every hint address stays silent, priming fails and the existing hint set
///   remains unchanged.
#[tokio::test]
async fn rfc9609_priming_failure_preserves_existing_hints() {
    // Bound but never read, so every priming query times out.
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let hint = silent.local_addr().unwrap();

    let store = store_with_addrs(vec![hint]);
    let transport = DnsTransport::default().with_timeout(Duration::from_millis(200));
    assert!(store.prime(&transport).await.is_err());

    assert_eq!(store.addrs(), vec![hint]);
}
