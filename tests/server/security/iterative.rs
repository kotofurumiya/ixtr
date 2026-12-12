//! Cache-poisoning and TXID isolation tests exercising the full iterative resolver path.
//!
//! Unlike the forwarding-based poisoning tests, these use a two-server setup
//! (client → resolver with IterativeResolver → local auth server) so that the
//! iterative traversal code path is exercised end-to-end.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::UdpSocket;

use ixtr::dns::dns_message::wire::RawDnsWire;
use ixtr::dns::dns_message::{
    DnsHeader, DnsMessage, DnsQuestion, DnsResourceRecord, Domain, RecordClass, RecordType,
    ResponseCode,
};
use ixtr::dns::dnssec::ValidationState;
use ixtr::dns::resolver::{DnsTransport, IterativeResolver, Resolve};
use ixtr::server::store::{CacheUpdate, DnsStore, DnsStoreMemory, LookupResult};

use super::helpers;

/// A poisoned A record in the additional section of an upstream response is NOT
/// written to the resolver's cache.
///
/// This exercises the full iterative path (client → resolver → auth server) rather
/// than a FakeResolver.
#[tokio::test]
async fn additional_section_not_cached() {
    let auth_store = Arc::new(DnsStoreMemory::new());

    let legit = Domain::new("legit.iter.test");
    let victim = Domain::new("victim.iter.test");
    let legit_q = DnsQuestion {
        size: legit.wire_len() + 4,
        name: legit.clone(),
        record_type: RecordType::A,
        record_class: RecordClass::IN,
    };
    let mut hdr = DnsHeader::new();
    hdr.query_response = true;
    hdr.response_code = ResponseCode::NoError;
    hdr.question_count = 1;
    hdr.answer_count = 1;
    hdr.additional_count = 1;
    auth_store.update(CacheUpdate::Positive {
        qname: "legit.iter.test".to_string(),
        qtype: RecordType::A,
        wire: Arc::new(RawDnsWire::from(DnsMessage {
            header: hdr,
            questions: vec![legit_q],
            answers: vec![DnsResourceRecord::new(
                legit,
                RecordType::A,
                RecordClass::IN,
                300,
                vec![1, 2, 3, 4],
            )],
            authority: vec![],
            additional: vec![DnsResourceRecord::new(
                victim,
                RecordType::A,
                RecordClass::IN,
                300,
                vec![6, 6, 6, 6], // poison
            )],
        })),
        ttl_secs: Some(300),
        state: ValidationState::Indeterminate,
    });

    let auth = helpers::spawn_non_recursive_with_store(Arc::clone(&auth_store)).await;
    let resolver_store = Arc::new(DnsStoreMemory::new());
    let resolver = Arc::new(IterativeResolver::default().with_root_hints(vec![auth.udp_addr]));
    let srv = helpers::spawn_with_resolver(Arc::clone(&resolver_store), resolver).await;

    let query = DnsMessage::query(0x0001, "legit.iter.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NoError);
    assert!(msg.answers.iter().any(|rr| rr.rdata == vec![1, 2, 3, 4]));
    assert!(
        matches!(
            srv.store.lookup("victim.iter.test", RecordType::A),
            LookupResult::Miss
        ),
        "additional section A record for unrelated domain must not be written to the cache"
    );
}

/// A CNAME record injected in the additional section is NOT written to the cache.
#[tokio::test]
async fn cname_injection_in_additional_not_cached() {
    let auth_store = Arc::new(DnsStoreMemory::new());

    let safe = Domain::new("safe.iter.test");
    let safe_q = DnsQuestion {
        size: safe.wire_len() + 4,
        name: safe.clone(),
        record_type: RecordType::A,
        record_class: RecordClass::IN,
    };
    let injected_cname_rdata = Domain::new("attacker.evil").to_qname_full();
    let mut hdr = DnsHeader::new();
    hdr.query_response = true;
    hdr.response_code = ResponseCode::NoError;
    hdr.question_count = 1;
    hdr.answer_count = 1;
    hdr.additional_count = 1;
    auth_store.update(CacheUpdate::Positive {
        qname: "safe.iter.test".to_string(),
        qtype: RecordType::A,
        wire: Arc::new(RawDnsWire::from(DnsMessage {
            header: hdr,
            questions: vec![safe_q],
            answers: vec![DnsResourceRecord::new(
                safe,
                RecordType::A,
                RecordClass::IN,
                300,
                vec![10, 0, 0, 1],
            )],
            authority: vec![],
            additional: vec![DnsResourceRecord::new(
                Domain::new("bank.example"),
                RecordType::CNAME,
                RecordClass::IN,
                300,
                injected_cname_rdata,
            )],
        })),
        ttl_secs: Some(300),
        state: ValidationState::Indeterminate,
    });

    let auth = helpers::spawn_non_recursive_with_store(Arc::clone(&auth_store)).await;
    let resolver_store = Arc::new(DnsStoreMemory::new());
    let resolver = Arc::new(IterativeResolver::default().with_root_hints(vec![auth.udp_addr]));
    let srv = helpers::spawn_with_resolver(Arc::clone(&resolver_store), resolver).await;

    helpers::udp_query(
        srv.udp_addr,
        &DnsMessage::query(0x0001, "safe.iter.test", RecordType::A).to_bytes(),
    )
    .await;

    assert!(
        matches!(
            srv.store.lookup("bank.example", RecordType::CNAME),
            LookupResult::Miss
        ),
        "CNAME injected via additional section must not be written to the resolver cache"
    );
}

/// An out-of-bailiwick NS referral from a non-root server, with unreachable
/// glue, does not produce an answer with the glue's IP and returns SERVFAIL
/// instead.
///
/// This uses a two-hop chain (root hints → mid server) so the poisoned
/// referral is evaluated as a *non-root* response: the root hints only ever
/// send the resolver to "mid.test" (in-bailiwick, so that hop's glue is
/// legitimately trusted). The mid server then serves the poisoned OOB
/// referral. `trusts_glue`'s root-bootstrap exception applies only to the
/// response directly from root hints, so this second-hop glue must still be
/// rejected, and iterative resolution of the OOB NS name fails since it is
/// not in any auth store.
#[tokio::test]
async fn oob_glue_not_followed() {
    let mid_store = Arc::new(DnsStoreMemory::new());

    let qname_d = Domain::new("delegated.iter.test");
    let ns_rdata = Domain::new("ns1.other-domain.test").to_qname_full();
    let mut hdr = DnsHeader::new();
    hdr.query_response = true;
    hdr.response_code = ResponseCode::NoError;
    hdr.question_count = 1;
    hdr.authority_count = 1;
    hdr.additional_count = 1;
    mid_store.update(CacheUpdate::Positive {
        qname: "delegated.iter.test".to_string(),
        qtype: RecordType::A,
        wire: Arc::new(RawDnsWire::from(DnsMessage {
            header: hdr,
            questions: vec![DnsQuestion {
                size: qname_d.wire_len() + 4,
                name: qname_d,
                record_type: RecordType::A,
                record_class: RecordClass::IN,
            }],
            answers: vec![],
            authority: vec![DnsResourceRecord::new(
                Domain::new("delegated.iter.test"),
                RecordType::NS,
                RecordClass::IN,
                3600,
                ns_rdata,
            )],
            additional: vec![DnsResourceRecord::new(
                Domain::new("ns1.other-domain.test"),
                RecordType::A,
                RecordClass::IN,
                3600,
                vec![127, 0, 0, 99], // poison glue IP
            )],
        })),
        ttl_secs: Some(3600),
        state: ValidationState::Indeterminate,
    });
    let mid = helpers::spawn_non_recursive_with_store(Arc::clone(&mid_store)).await;

    // Root hints: refers delegated.iter.test to "mid.test" (in-bailiwick NS
    // name). Glue only ever carries port 53, so the mid server's real
    // ephemeral-port address is supplied via `with_ns_addrs` below instead of
    // fabricated glue; what matters here is that this first hop's NS name is
    // in-bailiwick, keeping the root exception unexercised for it.
    let root_store = Arc::new(DnsStoreMemory::new());
    {
        let qname = Domain::new("delegated.iter.test");
        let ns_rdata = Domain::new("ns1.mid.test").to_qname_full();
        let ns_rr = DnsResourceRecord::new(
            Domain::new("mid.test"),
            RecordType::NS,
            RecordClass::IN,
            3600,
            ns_rdata,
        );
        let mut hdr = DnsHeader::new();
        hdr.query_response = true;
        hdr.response_code = ResponseCode::NoError;
        hdr.question_count = 1;
        hdr.authority_count = 1;
        root_store.update(CacheUpdate::Positive {
            qname: "delegated.iter.test".to_string(),
            qtype: RecordType::A,
            wire: Arc::new(RawDnsWire::from(DnsMessage {
                header: hdr,
                questions: vec![DnsQuestion {
                    size: qname.wire_len() + 4,
                    name: qname,
                    record_type: RecordType::A,
                    record_class: RecordClass::IN,
                }],
                answers: vec![],
                authority: vec![ns_rr],
                additional: vec![],
            })),
            ttl_secs: Some(3600),
            state: ValidationState::Indeterminate,
        });
    }
    let root = helpers::spawn_non_recursive_with_store(root_store).await;

    // ns1.mid.test is pinned to the mid server's real (ephemeral port)
    // address; ns1.other-domain.test is deliberately left unpinned so the
    // poisoned OOB glue is the only path that could produce an answer.
    let resolver_store = Arc::new(DnsStoreMemory::new());
    let resolver = Arc::new(
        IterativeResolver::default()
            .with_root_hints(vec![root.udp_addr])
            .with_ns_addrs([("ns1.mid.test", mid.udp_addr)]),
    );
    let srv = helpers::spawn_with_resolver(Arc::clone(&resolver_store), resolver).await;

    let query = DnsMessage::query(0x0001, "delegated.iter.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query_timeout(srv.udp_addr, &query, 3000)
        .await
        .expect("expected SERVFAIL, not silence");
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::ServerFailure,
        "OOB glue from a non-root referral must not be followed; resolver should fail with SERVFAIL"
    );
    assert!(
        !msg.answers
            .iter()
            .any(|rr| rr.record_type == RecordType::A && rr.rdata == vec![127, 0, 0, 99]),
        "poison glue IP must never appear in the answer section"
    );
}

/// Each client receives a response with its own TXID regardless of query coalescing.
///
/// When the InflightTracker coalesces concurrent queries for the same name, each
/// follower must still get its own TXID in the response, not the leader's.
#[tokio::test]
async fn txid_isolation_under_concurrent_queries() {
    let auth_store = Arc::new(DnsStoreMemory::new());
    auth_store.insert_record(
        "coal.iter.test",
        RecordType::A,
        vec![1, 1, 1, 1],
        300,
        ValidationState::Indeterminate,
    );

    let auth = helpers::spawn_non_recursive_with_store(Arc::clone(&auth_store)).await;
    let resolver = Arc::new(IterativeResolver::default().with_root_hints(vec![auth.udp_addr]));
    let srv = helpers::spawn_with_resolver(Arc::new(DnsStoreMemory::new()), resolver).await;

    let queries: Vec<Vec<u8>> = (1u16..=5)
        .map(|id| DnsMessage::query(id * 0x1111, "coal.iter.test", RecordType::A).to_bytes())
        .collect();

    let results =
        futures::future::join_all(queries.iter().map(|q| helpers::udp_query(srv.udp_addr, q)))
            .await;

    for (i, raw) in results.iter().enumerate() {
        let sent_id = (i as u16 + 1) * 0x1111;
        let recv_id = u16::from_be_bytes([raw[0], raw[1]]);
        assert_eq!(
            recv_id, sent_id,
            "client {i}: TXID in response ({recv_id:#06x}) must match sent TXID ({sent_id:#06x})"
        );
    }
}

/// A CNAME record pointing to a non-existent target must yield an NXDOMAIN response.
///
/// The iterative resolver follows the CNAME, queries the auth server for the target,
/// and propagates the NXDOMAIN back to the client rather than returning NoError
/// with an incomplete answer.
#[tokio::test]
async fn cname_target_nxdomain() {
    let auth_store = Arc::new(DnsStoreMemory::new());

    // Store a CNAME for the alias: alias.cname.test → missing.cname.test.
    // The target (missing.cname.test) is not in the store, so querying it yields NXDOMAIN.
    let alias = Domain::new("alias.cname.test");
    let alias_q = DnsQuestion {
        size: alias.wire_len() + 4,
        name: alias.clone(),
        record_type: RecordType::A,
        record_class: RecordClass::IN,
    };
    let cname_rdata = Domain::new("missing.cname.test").to_qname_full();
    let cname_rr = DnsResourceRecord::new(
        alias.clone(),
        RecordType::CNAME,
        RecordClass::IN,
        300,
        cname_rdata,
    );
    let mut hdr = DnsHeader::new();
    hdr.query_response = true;
    hdr.response_code = ResponseCode::NoError;
    hdr.question_count = 1;
    hdr.answer_count = 1;
    auth_store.update(CacheUpdate::Positive {
        qname: "alias.cname.test".to_string(),
        qtype: RecordType::A,
        wire: Arc::new(RawDnsWire::from(DnsMessage {
            header: hdr,
            questions: vec![alias_q],
            answers: vec![cname_rr],
            authority: vec![],
            additional: vec![],
        })),
        ttl_secs: Some(300),
        state: ValidationState::Indeterminate,
    });
    // missing.cname.test is intentionally absent → auth returns NXDOMAIN.

    let auth = helpers::spawn_non_recursive_with_store(Arc::clone(&auth_store)).await;
    let resolver = Arc::new(IterativeResolver::default().with_root_hints(vec![auth.udp_addr]));
    let srv = helpers::spawn_with_resolver(Arc::new(DnsStoreMemory::new()), resolver).await;

    let query = DnsMessage::query(0x0001, "alias.cname.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(
        msg.header.response_code,
        ResponseCode::NameError,
        "CNAME pointing to a non-existent target must yield NXDOMAIN"
    );
}

/// Questions a [`spawn_scripted_server`] has received, as `(qname, qtype)` in
/// arrival order.
type ReceivedQuestions = Arc<Mutex<Vec<(String, RecordType)>>>;

/// Spawns a UDP name server that answers each query with `respond(request)`,
/// and returns its address and the questions it receives.
async fn spawn_scripted_server(
    respond: impl Fn(&DnsMessage) -> DnsMessage + Send + 'static,
) -> (SocketAddr, ReceivedQuestions) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let received = ReceivedQuestions::default();
    let log = Arc::clone(&received);
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                return;
            };
            let Ok(request) = DnsMessage::from_bytes(&buf[..len]) else {
                continue;
            };
            if let Some(q) = request.questions.first() {
                log.lock()
                    .unwrap()
                    .push((q.name.to_string(), q.record_type));
            }
            let _ = socket.send_to(&respond(&request).to_bytes(), peer).await;
        }
    });
    (addr, received)
}

/// Builds a response to `request` with the given rcode and sections.
fn response(
    request: &DnsMessage,
    rcode: ResponseCode,
    answers: Vec<DnsResourceRecord>,
    authority: Vec<DnsResourceRecord>,
) -> DnsMessage {
    let mut header = DnsHeader::new();
    header.id = request.header.id;
    header.query_response = true;
    header.response_code = rcode;
    header.question_count = request.questions.len() as u16;
    header.answer_count = answers.len() as u16;
    header.authority_count = authority.len() as u16;
    DnsMessage {
        header,
        questions: request.questions.clone(),
        answers,
        authority,
        additional: vec![],
    }
}

fn ns_record(zone: &str, ns_name: &str) -> DnsResourceRecord {
    DnsResourceRecord::new(
        Domain::new(zone),
        RecordType::NS,
        RecordClass::IN,
        3600,
        Domain::new(ns_name).to_qname_full(),
    )
}

/// How many of the `received` questions asked for the `qtype` records of `qname`.
fn times_asked(received: &ReceivedQuestions, qname: &str, qtype: RecordType) -> usize {
    received
        .lock()
        .unwrap()
        .iter()
        .filter(|(name, t)| name.trim_end_matches('.') == qname && *t == qtype)
        .count()
}

/// A referral fan-out of glue-less NS names stays within the per-query upstream budget.
///
/// The fake server answers every query, including the resolver's own NS address
/// lookups, with a referral to many out-of-bailiwick NS names and no glue. Each NS
/// name then needs its own walk from the root, which meets the same referral, so
/// without a budget one client query would expand multiplicatively (the
/// NXNSAttack pattern, https://www.nxnsattack.com/).
#[tokio::test]
async fn glueless_referral_fan_out_is_bounded() {
    const NS_PER_REFERRAL: usize = 20;
    // Mirrors the resolver's per-query exchange budget.
    const MAX_EXCHANGES_PER_QUERY: usize = 100;

    let (addr, received) = spawn_scripted_server(|request| {
        let authority = (0..NS_PER_REFERRAL)
            .map(|i| ns_record("victim.test", &format!("ns{i}.fanout{i}.example")))
            .collect();
        response(request, ResponseCode::NoError, vec![], authority)
    })
    .await;

    let resolver = IterativeResolver::default().with_root_hints(vec![addr]);
    let query = DnsMessage::query(0x0001, "www.victim.test", RecordType::A).to_bytes();
    let result = resolver.forward(&query).await;

    assert!(
        result.is_err(),
        "an endless referral chain must not resolve"
    );
    let sent = received.lock().unwrap().len();
    assert!(
        sent <= MAX_EXCHANGES_PER_QUERY,
        "one client query sent {sent} upstream queries, above the budget of {MAX_EXCHANGES_PER_QUERY}"
    );
}

/// The address of a glue-less NS name is resolved once and reused by later
/// client queries whose referrals name the same NS.
///
/// The NS name resolves to a TEST-NET address that never answers, so each
/// client query fails after the NS address is known; the point is how often
/// the NS name itself is looked up.
#[tokio::test]
async fn glueless_ns_address_is_reused_across_queries() {
    let (addr, received) = spawn_scripted_server(|request| {
        let qname = request.questions[0].name.to_string();
        if qname.trim_end_matches('.') == "ns.elsewhere.test" {
            let answer = DnsResourceRecord::new(
                Domain::new("ns.elsewhere.test"),
                RecordType::A,
                RecordClass::IN,
                300,
                vec![192, 0, 2, 1],
            );
            response(request, ResponseCode::NoError, vec![answer], vec![])
        } else {
            let referral = vec![ns_record("target.test", "ns.elsewhere.test")];
            response(request, ResponseCode::NoError, vec![], referral)
        }
    })
    .await;

    let resolver = IterativeResolver::default()
        .with_root_hints(vec![addr])
        .with_transport(DnsTransport::default().with_timeout(Duration::from_millis(50)));
    for (id, qname) in [(1, "a.target.test"), (2, "b.target.test")] {
        let query = DnsMessage::query(id, qname, RecordType::A).to_bytes();
        let _ = resolver.forward(&query).await;
    }

    assert_eq!(
        times_asked(&received, "ns.elsewhere.test", RecordType::A),
        1,
        "the second referral to ns.elsewhere.test must reuse the cached address"
    );
}

/// A glue-less NS name that failed to resolve is not looked up again by the
/// next client query while the failure is remembered (RFC 9520 §3.2).
#[tokio::test]
async fn glueless_ns_failure_is_remembered_across_queries() {
    let (addr, received) = spawn_scripted_server(|request| {
        let qname = request.questions[0].name.to_string();
        if qname.trim_end_matches('.') == "ns.missing.test" {
            response(request, ResponseCode::NameError, vec![], vec![])
        } else {
            let referral = vec![ns_record("target.test", "ns.missing.test")];
            response(request, ResponseCode::NoError, vec![], referral)
        }
    })
    .await;

    let resolver = IterativeResolver::default().with_root_hints(vec![addr]);
    for (id, qname) in [(1, "a.target.test"), (2, "b.target.test")] {
        let query = DnsMessage::query(id, qname, RecordType::A).to_bytes();
        let result = resolver.forward(&query).await;
        assert!(result.is_err(), "{qname} has no reachable name server");
    }

    assert_eq!(
        times_asked(&received, "ns.missing.test", RecordType::A),
        1,
        "the failed NS name must not be looked up again while its failure is remembered"
    );
}

/// A referral naming many glue-less NS names next to a server with a known
/// address starts only a few background lookups of those names, and the
/// client's answer does not wait for them.
///
/// The referral lists eight glue-less NS names and one name server whose
/// address is pinned. The pinned server answers; at most three of the
/// glue-less names are ever looked up.
#[tokio::test]
async fn glueless_ns_names_beside_a_known_server_are_looked_up_a_few_at_a_time() {
    const GLUELESS: usize = 8;
    let referred = AtomicBool::new(false);
    let (addr, received) = spawn_scripted_server(move |request| {
        let qname = request.questions[0].name.to_string();
        // The same server plays the root, which refers the first query, and
        // the pinned name server, which answers the repeated one. Lookups of
        // the glue-less names get an empty answer.
        if qname.starts_with("ns") {
            response(request, ResponseCode::NoError, vec![], vec![])
        } else if referred.swap(true, Ordering::SeqCst) {
            let answer = DnsResourceRecord::new(
                Domain::new("www.target.test"),
                RecordType::A,
                RecordClass::IN,
                300,
                vec![192, 0, 2, 10],
            );
            response(request, ResponseCode::NoError, vec![answer], vec![])
        } else {
            let mut referral: Vec<_> = (0..GLUELESS)
                .map(|i| ns_record("target.test", &format!("ns{i}.glueless.test")))
                .collect();
            referral.push(ns_record("target.test", "ns.pinned.test"));
            response(request, ResponseCode::NoError, vec![], referral)
        }
    })
    .await;

    let resolver = IterativeResolver::default()
        .with_root_hints(vec![addr])
        .with_ns_addrs([("ns.pinned.test", addr)]);
    let query = DnsMessage::query(1, "www.target.test", RecordType::A).to_bytes();
    let result = resolver.forward(&query).await;
    assert!(result.is_ok(), "the pinned name server answers");

    tokio::time::sleep(Duration::from_millis(200)).await;
    let looked_up = (0..GLUELESS)
        .filter(|i| times_asked(&received, &format!("ns{i}.glueless.test"), RecordType::A) > 0)
        .count();
    assert!(
        (1..=3).contains(&looked_up),
        "{looked_up} glue-less NS names were looked up"
    );
}

/// A glue-less NS name is looked up for both A and AAAA, so a name server
/// keeps its IPv6 addresses even when it also has IPv4 ones.
///
/// Both addresses are documentation addresses that never answer; the point is
/// which record types are asked for, and that the result is reused afterwards.
#[tokio::test]
async fn glueless_ns_is_looked_up_for_both_address_families() {
    let (addr, received) = spawn_scripted_server(|request| {
        let question = &request.questions[0];
        let qname = question.name.to_string();
        if qname.trim_end_matches('.') != "ns.dual.test" {
            let referral = vec![ns_record("target.test", "ns.dual.test")];
            return response(request, ResponseCode::NoError, vec![], referral);
        }
        let rdata = match question.record_type {
            RecordType::A => vec![192, 0, 2, 1],
            RecordType::AAAA => {
                let ip: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
                ip.octets().to_vec()
            }
            _ => return response(request, ResponseCode::NoError, vec![], vec![]),
        };
        let answer = DnsResourceRecord::new(
            Domain::new("ns.dual.test"),
            question.record_type,
            RecordClass::IN,
            300,
            rdata,
        );
        response(request, ResponseCode::NoError, vec![answer], vec![])
    })
    .await;

    let resolver = IterativeResolver::default()
        .with_root_hints(vec![addr])
        .with_transport(DnsTransport::default().with_timeout(Duration::from_millis(50)));
    for (id, qname) in [(1, "a.target.test"), (2, "b.target.test")] {
        let query = DnsMessage::query(id, qname, RecordType::A).to_bytes();
        let _ = resolver.forward(&query).await;
    }

    for qtype in [RecordType::A, RecordType::AAAA] {
        assert_eq!(
            times_asked(&received, "ns.dual.test", qtype),
            1,
            "ns.dual.test {qtype:?} must be asked once and then reused"
        );
    }
}
