//! A fake [`AnyQueryProcessor`] implementation for testing.
//!
//! [`FakeQueryProcessor`] responds to any qname with a fixed, valid answer for
//! the queried record type after an optional simulated delay.  It never contacts
//! the network and requires no external dependencies.

use std::pin::Pin;
use std::time::Duration;

use crate::dns::dns_message::{
    DnsMessage, DnsResourceRecord, Domain, RecordClass, RecordType, ResponseCode, wire::RawDnsWire,
};
use crate::server::protocol::{RequestContext, Transport};
use crate::server::query_processor::{AnyQueryProcessor, QueryResult};

/// Fixed A record address returned for every query: 192.168.0.1.
pub const FAKE_A: [u8; 4] = [192, 168, 0, 1];

/// Fixed AAAA record address returned for every query: fd00::1.
pub const FAKE_AAAA: [u8; 16] = [0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01];

/// Fixed TTL (seconds) used in all fake answers.
pub const FAKE_TTL: u32 = 300;

const FAKE_MAIL: &str = "mail.example.com";
const FAKE_NS: &str = "ns1.example.com";
const FAKE_CNAME: &str = "cname.example.com";
const FAKE_PTR: &str = "ptr.example.com";
const FAKE_SOA_MNAME: &str = "ns1.example.com";
const FAKE_SOA_RNAME: &str = "admin.example.com";

/// A fake query processor that returns fixed valid answers after an optional delay.
///
/// - `delay = None`: responds immediately, suitable for fast unit tests.
/// - `delay = Some(d)`: simulates network latency before responding.
#[derive(Clone)]
pub struct FakeQueryProcessor {
    pub delay: Option<Duration>,
}

impl FakeQueryProcessor {
    pub fn instant() -> Self {
        Self { delay: None }
    }

    pub fn with_latency(delay: Duration) -> Self {
        Self { delay: Some(delay) }
    }

    /// Builds a response for `request`, inserting a fixed answer for the first question's qtype.
    fn build_response_bytes(request: &DnsMessage) -> Vec<u8> {
        let mut resp = DnsMessage::response_to(request, false);

        let Some(q) = request.questions.first() else {
            return resp.to_bytes();
        };

        let rdata: Option<Vec<u8>> = match q.record_type {
            RecordType::A => Some(FAKE_A.to_vec()),
            RecordType::AAAA => Some(FAKE_AAAA.to_vec()),
            RecordType::MX => {
                // Priority (2 bytes) followed by exchange name in wire format.
                let mut d = vec![0x00, 0x0a]; // priority 10
                Domain::new(FAKE_MAIL).write_qname_to(&mut d);
                Some(d)
            }
            RecordType::TXT => {
                let text = b"v=fake";
                let mut d = Vec::with_capacity(1 + text.len());
                d.push(text.len() as u8);
                d.extend_from_slice(text);
                Some(d)
            }
            RecordType::NS => {
                let mut d = vec![];
                Domain::new(FAKE_NS).write_qname_to(&mut d);
                Some(d)
            }
            RecordType::CNAME => {
                let mut d = vec![];
                Domain::new(FAKE_CNAME).write_qname_to(&mut d);
                Some(d)
            }
            RecordType::PTR => {
                let mut d = vec![];
                Domain::new(FAKE_PTR).write_qname_to(&mut d);
                Some(d)
            }
            RecordType::SOA => {
                let mut d = vec![];
                Domain::new(FAKE_SOA_MNAME).write_qname_to(&mut d);
                Domain::new(FAKE_SOA_RNAME).write_qname_to(&mut d);
                // serial, refresh, retry, expire, minimum - each 4 bytes big-endian.
                d.extend_from_slice(&1u32.to_be_bytes()); // serial
                d.extend_from_slice(&3600u32.to_be_bytes()); // refresh
                d.extend_from_slice(&600u32.to_be_bytes()); // retry
                d.extend_from_slice(&86400u32.to_be_bytes()); // expire
                d.extend_from_slice(&60u32.to_be_bytes()); // minimum
                Some(d)
            }
            // Return NODATA (NOERROR with empty answer section) for all other types.
            _ => None,
        };

        if let Some(rdata) = rdata {
            let rr = DnsResourceRecord::new(
                q.name.clone(),
                q.record_type,
                RecordClass::IN,
                FAKE_TTL,
                rdata,
            );
            resp.answers.push(rr);
            resp.header.answer_count = 1;
        }

        resp.to_bytes()
    }

    /// Core processing: parse → build fixed response.
    async fn respond(&self, data: &[u8]) -> QueryResult {
        if let Some(d) = self.delay {
            tokio::time::sleep(d).await;
        }

        let request = match DnsMessage::from_bytes(data) {
            Ok(r) => r,
            Err(_) => {
                // Send FORMERR when the TXID is extractable (RFC 1035 §4.1.1).
                if data.len() >= 2 {
                    let txid = [data[0], data[1]];
                    return QueryResult::FormerrResponse(
                        RawDnsWire::build_error_response_from_txid(txid, ResponseCode::FormatError)
                            .as_ref()
                            .to_vec(),
                    );
                }
                return QueryResult::Drop;
            }
        };

        QueryResult::Response(Self::build_response_bytes(&request))
    }
}

impl AnyQueryProcessor for FakeQueryProcessor {
    fn process_query_dyn<'a>(
        &'a self,
        raw: &'a [u8],
        _transport: Transport,
        _req_ctx: &'a RequestContext,
    ) -> Pin<Box<dyn std::future::Future<Output = QueryResult> + Send + 'a>> {
        Box::pin(self.respond(raw))
    }

    // Fake processor has no cache; always fall back to process_query_dyn.
    fn try_wire_fastpath(&self, _raw: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::*;
    use crate::dns::dns_message::{DnsHeader, DnsMessage, DnsQuestion, RecordClass, RecordType};

    fn query(qtype: RecordType) -> Vec<u8> {
        let mut header = DnsHeader::new();
        header.id = 0x1234;
        header.question_count = 1;
        let msg = DnsMessage {
            header,
            questions: vec![DnsQuestion {
                name: Domain::new("example.com"),
                record_type: qtype,
                record_class: RecordClass::IN,
                size: 0,
            }],
            answers: vec![],
            authority: vec![],
            additional: vec![],
        };
        msg.to_bytes()
    }

    fn parse_first_answer(resp: &[u8]) -> DnsMessage {
        DnsMessage::from_bytes(resp).expect("failed to parse fake response")
    }

    #[tokio::test]
    async fn a_record_returns_fixed_ip() {
        let svc = FakeQueryProcessor::instant();
        let result = svc.respond(&query(RecordType::A)).await;
        let resp = match result {
            QueryResult::Response(r) => r,
            _ => panic!("expected Response"),
        };

        let msg = parse_first_answer(&resp);
        assert_eq!(msg.answers.len(), 1);
        let rdata = &msg.answers[0].rdata;
        let ip = Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]);
        assert_eq!(ip, Ipv4Addr::new(192, 168, 0, 1));
    }

    #[tokio::test]
    async fn aaaa_record_returns_fixed_ip() {
        let svc = FakeQueryProcessor::instant();
        let result = svc.respond(&query(RecordType::AAAA)).await;
        let resp = match result {
            QueryResult::Response(r) => r,
            _ => panic!("expected Response"),
        };

        let msg = parse_first_answer(&resp);
        assert_eq!(msg.answers.len(), 1);
        let rdata: [u8; 16] = msg.answers[0].rdata.as_slice().try_into().unwrap();
        let ip = Ipv6Addr::from(rdata);
        assert_eq!(ip, IpAddr::V6("fd00::1".parse().unwrap()));
    }

    #[tokio::test]
    async fn mx_record_returns_answer() {
        let svc = FakeQueryProcessor::instant();
        let result = svc.respond(&query(RecordType::MX)).await;
        let resp = match result {
            QueryResult::Response(r) => r,
            _ => panic!("expected Response"),
        };

        let msg = parse_first_answer(&resp);
        assert_eq!(msg.answers.len(), 1);
        assert_eq!(msg.answers[0].record_type, RecordType::MX);
        // First 2 bytes are priority.
        let priority = u16::from_be_bytes([msg.answers[0].rdata[0], msg.answers[0].rdata[1]]);
        assert_eq!(priority, 10);
    }

    #[tokio::test]
    async fn unknown_type_returns_nodata() {
        let svc = FakeQueryProcessor::instant();
        let result = svc.respond(&query(RecordType::Unknown(999))).await;
        let resp = match result {
            QueryResult::Response(r) => r,
            _ => panic!("expected Response"),
        };

        let msg = parse_first_answer(&resp);
        assert_eq!(msg.answers.len(), 0);
    }
}
