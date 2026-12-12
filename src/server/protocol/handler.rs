//! DNS protocol handling: request validation, response assembly, and upstream forwarding.
//!
//! [`QueryHandler`] is the stateless protocol core of the DNS server. It receives a
//! parsed [`DnsMessage`] together with a pre-fetched [`LookupResult`] from the
//! server layer and returns wire-format bytes ready to transmit.
//!
//! Cache orchestration (lookup and write-back) is deliberately absent here; it is the
//! responsibility of [`IxtrServer`], which calls [`crate::server::store`] before
//! and after delegating to this handler.  This separation keeps [`QueryHandler`]
//! independently unit-testable without any shared state.

use std::sync::Arc;
use std::time::Instant;

use crate::dns::dns_message::wire::RawDnsWire;
use crate::dns::dns_message::{DnsMessage, Opcode, RecordClass, RecordType, ResponseCode};
use crate::dns::dnssec::ValidationState;
use crate::dns::resolver::{NoopResolver, Resolve};
use crate::server::dns_metrics::{
    DNS_UPSTREAM_DURATION, DNS_UPSTREAM_REQUEST_COUNT, UpstreamOutcome,
    dns_upstream_request_count_attrs,
};
use crate::server::response::{ResponseContext, SERVER_UDP_PAYLOAD_SIZE, finalize_response};
use crate::server::store::LookupResult;
use crate::utils::logger::{LogLevel, LogRecord, Logger};
use crate::utils::metrics::MetricsHandle;

use super::Transport;

/// Outcome of [`QueryHandler::handle`].
pub enum HandleOutcome {
    /// Wire bytes ready to send to the client.
    Reply(Vec<u8>),
    /// A fresh upstream answer, without OPT and with AD cleared. It has not been
    /// judged yet: the caller validates it, optionally caches it, and builds the
    /// client reply with [`QueryHandler::serve_wire`]. Answering before validation
    /// would let a forged or tampered answer reach the client (RFC 4035 §4.3).
    Upstream(RawDnsWire),
}

/// The highest EDNS version this server implements (RFC 6891 §6.1.3).
const SUPPORTED_EDNS_VERSION: u8 = 0;

/// Why a request is answered with an error before any cache or upstream work.
enum Rejection {
    /// Answered with this header RCODE and no other content.
    Rcode(ResponseCode),
    /// The request asks for an EDNS version above [`SUPPORTED_EDNS_VERSION`].
    UnsupportedEdnsVersion,
}

impl Rejection {
    /// Builds the error response this rejection sends back for `request`.
    fn response(self, request: &DnsMessage) -> RawDnsWire {
        match self {
            Self::Rcode(rcode) => RawDnsWire::build_error_response(request, rcode),
            Self::UnsupportedEdnsVersion => {
                RawDnsWire::build_badvers_response(request, SERVER_UDP_PAYLOAD_SIZE)
            }
        }
    }
}

/// Handles DNS query processing: request validation, response assembly, and upstream forwarding.
///
/// `QueryHandler` owns only the optional upstream resolver and logger; it has no network
/// handles or cache state.  Callers supply the pre-fetched [`LookupResult`] so that
/// cache orchestration remains at the server layer.
pub struct QueryHandler<R: Resolve = NoopResolver> {
    resolver: Option<Arc<R>>,
    logger: Arc<dyn Logger>,
    /// Server-side idle timeout advertised to TCP clients via EDNS TCP Keepalive (RFC 7828).
    /// Stored in 100 ms units to match the wire format. Derived from `tcp_read_timeout`.
    tcp_keepalive_100ms: u16,
    /// When false, QTYPE=ANY queries are rejected with NOTIMPL (RFC 8482).
    enable_any_query: bool,
    metrics: Option<MetricsHandle>,
}

impl<R: Resolve> QueryHandler<R> {
    /// Creates a new handler from the two dependencies every caller needs:
    /// the upstream resolver (`None` disables forwarding) and the logger.
    /// The remaining, independently optional settings default to their
    /// safest values and are overridden via the `with_*` methods below.
    pub fn new(resolver: Option<Arc<R>>, logger: Arc<dyn Logger>) -> Self {
        Self {
            resolver,
            logger,
            tcp_keepalive_100ms: 0,
            enable_any_query: false,
            metrics: None,
        }
    }

    /// Sets the server-side idle timeout advertised to TCP clients via EDNS
    /// TCP Keepalive (RFC 7828), in 100 ms units to match the wire format.
    pub fn with_tcp_keepalive_100ms(mut self, tcp_keepalive_100ms: u16) -> Self {
        self.tcp_keepalive_100ms = tcp_keepalive_100ms;
        self
    }

    /// When `true`, QTYPE=ANY queries are answered instead of rejected with
    /// NOTIMPL (RFC 8482).
    pub fn with_any_query_enabled(mut self, enable_any_query: bool) -> Self {
        self.enable_any_query = enable_any_query;
        self
    }

    /// Attaches a metrics handle used to record upstream request outcomes
    /// and latency.
    pub fn with_metrics(mut self, metrics: MetricsHandle) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Returns true if an upstream resolver is configured.
    pub fn has_resolver(&self) -> bool {
        self.resolver.is_some()
    }

    /// Resolves a DNS query using a pre-fetched cache result or upstream forwarding.
    ///
    /// `cache_hit` carries the result of a cache lookup performed by [`IxtrServer`]:
    /// - `LookupResult::RawWire { .. }` / `Nxdomain` or `Nodata` with a wire - serve cached wire.
    /// - `LookupResult::Nxdomain` / `Nodata` without a wire - synthetic negative response.
    /// - `LookupResult::Miss` - forward to upstream or return NXDOMAIN when no resolver.
    ///
    /// Every path except a successful forward yields [`HandleOutcome::Reply`]. A
    /// successful forward yields [`HandleOutcome::Upstream`], which the caller must
    /// validate before anything reaches the client.
    pub async fn handle(
        &self,
        request: &DnsMessage,
        cache_hit: LookupResult,
        transport: Transport,
    ) -> HandleOutcome {
        // Validate: reject malformed or unsupported requests before any cache/upstream work.
        if let Err(rejection) = self.check_request(request) {
            return HandleOutcome::Reply(rejection.response(request).as_ref().to_vec());
        }

        let ctx = self.response_context(request, transport);

        // Dispatch on wire availability: a negative entry with a wire reuses the
        // positive-hit path because the wire bytes already carry the correct RCODE
        // and proof. Only entries without a wire need a response built from scratch.
        match cache_hit {
            LookupResult::RawWire {
                wire,
                without_proof,
                state,
                elapsed_secs,
                ..
            } => {
                let wire = match without_proof {
                    Some(w) if !request.dnssec_ok() => w,
                    _ => wire,
                };
                return HandleOutcome::Reply(self.serve_wire(
                    &wire,
                    request,
                    state,
                    elapsed_secs,
                    transport,
                ));
            }
            LookupResult::Nxdomain {
                wire: Some(wire),
                validation_state,
                elapsed_secs,
                ..
            }
            | LookupResult::Nodata {
                wire: Some(wire),
                validation_state,
                elapsed_secs,
                ..
            } => {
                return HandleOutcome::Reply(self.serve_wire(
                    &wire,
                    request,
                    validation_state,
                    elapsed_secs,
                    transport,
                ));
            }
            LookupResult::Nxdomain {
                wire: None, soa, ..
            } => {
                let mut response = DnsMessage::response_to(request, self.resolver.is_some());
                response.header.response_code = ResponseCode::NameError;
                response.attach_soa_authority(soa);
                return HandleOutcome::Reply(finalize_response(response, &ctx));
            }
            LookupResult::Nodata {
                wire: None, soa, ..
            } => {
                let mut response = DnsMessage::response_to(request, self.resolver.is_some());
                response.attach_soa_authority(soa);
                return HandleOutcome::Reply(finalize_response(response, &ctx));
            }
            // Cache miss - fall through to upstream forwarding.
            LookupResult::Miss => {}
        }

        // Cache miss or disabled: forward to upstream when a resolver is configured.
        let Some(resolver) = &self.resolver else {
            // No resolver: surface a local NXDOMAIN (no authoritative data available).
            let mut response = DnsMessage::response_to(request, false);
            response.header.response_code = ResponseCode::NameError;
            return HandleOutcome::Reply(finalize_response(response, &ctx));
        };

        // Always ask upstream for DNSSEC records, whatever the client sent: local
        // validation needs the signatures, and the answer is cached for clients that
        // do set DO. Records a DO=0 client must not see are removed in `serve_wire`.
        let mut upstream_query = request.clone();
        upstream_query.request_dnssec_records(SERVER_UDP_PAYLOAD_SIZE);

        let upstream_start = Instant::now();
        let upstream_result = resolver.forward(&upstream_query.to_bytes()).await;
        if let Some(metrics) = &self.metrics {
            let outcome = if upstream_result.is_ok() {
                UpstreamOutcome::Success
            } else {
                UpstreamOutcome::Error
            };
            metrics.increment_counter(
                &DNS_UPSTREAM_REQUEST_COUNT,
                dns_upstream_request_count_attrs(outcome),
                1,
            );
            metrics.observe_histogram(
                &DNS_UPSTREAM_DURATION,
                &[],
                upstream_start.elapsed().as_secs_f64(),
            );
        }

        let upstream_msg = upstream_result
            .map_err(|e| e.to_string())
            .and_then(|bytes| DnsMessage::from_bytes(&bytes).map_err(|e| e.to_string()));
        match upstream_msg {
            Ok(mut msg) => {
                // OPT describes the upstream hop and is rebuilt per client in
                // `serve_wire`. AD is cleared because only this server's own
                // validation may set it (RFC 4035 §3.2.3, RFC 6840 §5.8). AA is
                // cleared because this server is not an authority for data it
                // resolved, however the authority that sent it marked it
                // (RFC 1035 §4.1.1).
                msg.strip_opt();
                msg.header.authoritative_answer = false;
                let mut wire = RawDnsWire::from(msg);
                wire.clear_authentic_data();
                HandleOutcome::Upstream(wire)
            }
            Err(error) => {
                self.logger.log(
                    LogRecord::new(LogLevel::Warn, "upstream resolver failed")
                        .field("error", error),
                );
                let mut fail = DnsMessage::response_to(request, true);
                fail.header.response_code = ResponseCode::ServerFailure;
                HandleOutcome::Reply(finalize_response(fail, &ctx))
            }
        }
    }

    /// Collects the per-client EDNS and transport parameters that shape a reply.
    fn response_context(&self, request: &DnsMessage, transport: Transport) -> ResponseContext {
        ResponseContext {
            edns_payload: request.edns_payload_size(),
            transport,
            tcp_keepalive_100ms: self.tcp_keepalive_100ms,
        }
    }

    /// Validates a DNS request and returns why it is answered without a lookup.
    ///
    /// Rejects: response messages (QR=1), non-Query opcodes, malformed OPT usage,
    /// EDNS versions above 0, zone transfers, and (optionally) ANY.
    fn check_request(&self, request: &DnsMessage) -> Result<(), Rejection> {
        // Reject response messages (QR=1) to prevent reflection/confusion attacks.
        if request.header.query_response {
            return Err(Rejection::Rcode(ResponseCode::FormatError));
        }

        // Reject unsupported opcodes with NOTIMPL (RFC 1035 §4.1.1).
        if request.header.opcode != Opcode::Query {
            return Err(Rejection::Rcode(ResponseCode::NotImplemented));
        }

        // Reject messages with zero or more than one question. RFC 1035 §4.1.2 requires
        // exactly one question in a standard query; zero questions is malformed, and
        // allowing QDCOUNT > 1 creates confused-deputy and amplification risks.
        if request.questions.is_empty() || request.questions.len() > 1 {
            return Err(Rejection::Rcode(ResponseCode::FormatError));
        }

        // Reject messages with duplicate OPT records (RFC 6891 §6.1.1: "Only one OPT RR
        // MAY be included in any DNS message").
        let opt_count = request
            .additional
            .iter()
            .filter(|rr| rr.record_type == RecordType::OPT)
            .count();
        if opt_count > 1 {
            return Err(Rejection::Rcode(ResponseCode::FormatError));
        }

        // RFC 6891 §6.1.3: a responder that does not implement the requested
        // EDNS version answers BADVERS without processing the query further.
        if request
            .edns_version()
            .is_some_and(|v| v > SUPPORTED_EDNS_VERSION)
        {
            return Err(Rejection::UnsupportedEdnsVersion);
        }

        // This server holds only class IN data. Without a resolver to pass the
        // query on to, any other class is refused rather than answered from IN
        // data or denied as if the name did not exist.
        if self.resolver.is_none()
            && request
                .questions
                .iter()
                .any(|q| q.record_class != RecordClass::IN)
        {
            return Err(Rejection::Rcode(ResponseCode::Refused));
        }

        // Reject zone-transfer queries; AXFR/IXFR span multiple TCP messages.
        if request
            .questions
            .iter()
            .any(|q| matches!(q.record_type, RecordType::AXFR | RecordType::IXFR))
        {
            return Err(Rejection::Rcode(ResponseCode::NotImplemented));
        }

        // Reject ANY queries when disabled; QTYPE=255 is a known amplification vector (RFC 8482).
        if !self.enable_any_query
            && request
                .questions
                .iter()
                .any(|q| q.record_type == RecordType::ANY)
        {
            return Err(Rejection::Rcode(ResponseCode::NotImplemented));
        }

        Ok(())
    }

    /// Builds the client reply for a complete response wire, either from the cache
    /// or freshly forwarded, given the DNSSEC verdict this server reached for it.
    ///
    /// Patches the header for this client, sets AD only for a `Secure` verdict,
    /// answers SERVFAIL for a `Bogus` verdict unless the client set CD (RFC 4035
    /// §3.2.2), removes DNSSEC proof records when the client did not set DO
    /// (RFC 4035 §3.2.1), and applies the client's EDNS and UDP size limits.
    /// `elapsed_secs` is how long the wire has been cached; pass 0 for a fresh one.
    pub fn serve_wire(
        &self,
        wire: &RawDnsWire,
        request: &DnsMessage,
        state: ValidationState,
        elapsed_secs: u32,
        transport: Transport,
    ) -> Vec<u8> {
        let ctx = self.response_context(request, transport);
        let has_resolver = self.resolver.is_some();
        let mut w = wire.clone();
        if !request.dnssec_ok()
            && let Some(question) = request.questions.first()
        {
            w.strip_dnssec_records(question.record_type);
        }
        // RFC 1035 §3.2.1: show the client how much of the original TTL has already
        // elapsed since this response was cached, rather than the full value every time.
        w.decrement_ttls(elapsed_secs);
        w.set_transaction_id(request.header.id);
        if let Some(question) = request.questions.first() {
            w.set_question(&question.to_bytes());
        }
        w.set_recursion_available(has_resolver);
        // Mirror RD from the client request (RFC 1035 §4.1.1). The cached wire retains the
        // RD bit of the query that originally filled the cache, which may differ from this
        // client's request.
        w.set_recursion_desired(request.header.recursion_desired);
        // Mirror CD from the client request (RFC 4035 §3.2).
        w.set_checking_disabled(request.header.checking_disabled);
        // Always clear AD first; conditionally re-set it below for Secure responses.
        w.clear_authentic_data();

        // Set AD (Authentic Data) only when a resolver is present and this server's own
        // validation found the chain of trust intact. A standalone authoritative server
        // MUST NOT set AD on its own answers (RFC 4035 §3.1.6).
        match state {
            // Bogus: return SERVFAIL unless the client set CD=1 to bypass validation (RFC 4035 §3.2.2).
            ValidationState::Bogus if !request.header.checking_disabled => {
                let mut fail = DnsMessage::response_to(request, has_resolver);
                fail.header.response_code = ResponseCode::ServerFailure;
                return finalize_response(fail, &ctx);
            }
            // Only set AD when a resolver is present; a proxy without a resolver has
            // no validation authority and must not claim the chain of trust.
            ValidationState::Secure if has_resolver => w.set_authentic_data(true),
            _ => {}
        }

        if ctx.is_udp() {
            // Cap at SERVER_UDP_PAYLOAD_SIZE regardless of the client's advertised
            // buffer: see the matching comment in `finalize_response`.
            let udp_limit =
                ctx.edns_payload
                    .map_or(512, |p| p.min(SERVER_UDP_PAYLOAD_SIZE)) as usize;
            w.apply_udp_limit(udp_limit);
        }
        if ctx.edns_payload.is_some() {
            w.append_edns_opt(SERVER_UDP_PAYLOAD_SIZE, ctx.tcp_keepalive());
        }
        w.as_ref().to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::dns_message::{
        DnsHeader, DnsMessage, DnsQuestion, DnsResourceRecord, Domain, Opcode, RecordClass,
        RecordType, ResponseCode,
    };
    use crate::dns::resolver::NoopResolver;
    use crate::server::response::ResponseContext;
    use crate::server::store::LookupResult;
    use crate::utils::logger::NoopLogger;
    use std::sync::Arc;

    impl HandleOutcome {
        /// Unwraps a reply, failing the test when the handler forwarded instead.
        fn into_reply(self) -> Vec<u8> {
            match self {
                HandleOutcome::Reply(bytes) => bytes,
                HandleOutcome::Upstream(_) => panic!("expected a reply, got an upstream wire"),
            }
        }
    }

    fn make_handler() -> QueryHandler<NoopResolver> {
        // Use 50 × 100ms = 5 s as the default TCP keepalive for tests.
        QueryHandler::new(None, Arc::new(NoopLogger)).with_tcp_keepalive_100ms(50)
    }

    /// Builds a minimal query `DnsMessage` for the given domain and type.
    fn make_query(domain: &str, qtype: RecordType) -> DnsMessage {
        let name = Domain::new(domain);
        let question = DnsQuestion {
            size: name.wire_len() + 4,
            name,
            record_type: qtype,
            record_class: RecordClass::IN,
        };
        let mut header = DnsHeader::new();
        header.question_count = 1;
        DnsMessage {
            header,
            questions: vec![question],
            answers: vec![],
            authority: vec![],
            additional: vec![],
        }
    }

    /// A message with QR=1 (a response, not a query) is rejected with FORMERR.
    #[tokio::test]
    async fn handle_rejects_qr_bit() {
        let handler = make_handler();
        let mut msg = make_query("example.com", RecordType::A);
        msg.header.query_response = true;

        let response_bytes = handler
            .handle(&msg, LookupResult::Miss, Transport::Udp)
            .await
            .into_reply();
        let response = DnsMessage::from_bytes(&response_bytes).unwrap();
        assert_eq!(response.header.response_code, ResponseCode::FormatError);
    }

    /// A message with a non-Query opcode is rejected with NOTIMPL.
    #[tokio::test]
    async fn handle_rejects_unknown_opcode() {
        let handler = make_handler();
        let mut msg = make_query("example.com", RecordType::A);
        msg.header.opcode = Opcode::Status;

        let response_bytes = handler
            .handle(&msg, LookupResult::Miss, Transport::Udp)
            .await
            .into_reply();
        let response = DnsMessage::from_bytes(&response_bytes).unwrap();
        assert_eq!(response.header.response_code, ResponseCode::NotImplemented);
    }

    /// A pre-fetched cache hit is served without touching upstream.
    ///
    /// The handler returns the raw wire bytes from the cache directly.
    #[tokio::test]
    async fn handle_serves_cache_hit() {
        use crate::dns::dns_message::wire::RawDnsWire;
        use std::sync::Arc;

        let handler = make_handler();
        let msg = make_query("example.com", RecordType::A);

        // Build a wire response that includes an A record answer.
        let answer = DnsResourceRecord::new(
            Domain::new("example.com"),
            RecordType::A,
            RecordClass::IN,
            300,
            vec![1, 2, 3, 4],
        );
        let mut resp_header = DnsHeader::new();
        resp_header.query_response = true;
        resp_header.answer_count = 1;
        let cached_msg = DnsMessage {
            header: resp_header,
            questions: vec![],
            answers: vec![answer],
            authority: vec![],
            additional: vec![],
        };
        let wire = Arc::new(RawDnsWire::from(cached_msg));
        let cache_hit = LookupResult::RawWire {
            wire,
            without_proof: None,
            state: Default::default(),
            elapsed_secs: 0,
            prefetch: false,
        };

        let response_bytes = handler
            .handle(&msg, cache_hit, Transport::Udp)
            .await
            .into_reply();
        let response = DnsMessage::from_bytes(&response_bytes).unwrap();
        assert_eq!(response.header.response_code, ResponseCode::NoError);
        assert_eq!(response.answers.len(), 1);
        assert_eq!(response.answers[0].rdata, vec![1, 2, 3, 4]);
    }

    /// A cached NXDOMAIN is served as a NameError response.
    #[tokio::test]
    async fn handle_serves_nxdomain_hit() {
        let handler = make_handler();
        let msg = make_query("gone.example.com", RecordType::A);

        let cache_hit = LookupResult::Nxdomain {
            wire: None,
            validation_state: ValidationState::Indeterminate,
            soa: None,
            elapsed_secs: 0,
            prefetch: false,
        };
        let response_bytes = handler
            .handle(&msg, cache_hit, Transport::Udp)
            .await
            .into_reply();
        let response = DnsMessage::from_bytes(&response_bytes).unwrap();
        assert_eq!(response.header.response_code, ResponseCode::NameError);
        assert!(response.answers.is_empty());
    }

    /// A cached NODATA is served as a NoError response with no answers.
    #[tokio::test]
    async fn handle_serves_nodata_hit() {
        let handler = make_handler();
        let msg = make_query("nodata.example.com", RecordType::AAAA);

        let cache_hit = LookupResult::Nodata {
            wire: None,
            validation_state: ValidationState::Indeterminate,
            soa: None,
            elapsed_secs: 0,
            prefetch: false,
        };
        let response_bytes = handler
            .handle(&msg, cache_hit, Transport::Udp)
            .await
            .into_reply();
        let response = DnsMessage::from_bytes(&response_bytes).unwrap();
        assert_eq!(response.header.response_code, ResponseCode::NoError);
        assert!(response.answers.is_empty());
    }

    /// A cache miss with no resolver configured returns NXDOMAIN.
    #[tokio::test]
    async fn handle_cache_miss_no_resolver_returns_nxdomain() {
        let handler = make_handler();
        let msg = make_query("notfound.example.com", RecordType::A);

        let response_bytes = handler
            .handle(&msg, LookupResult::Miss, Transport::Udp)
            .await
            .into_reply();
        let response = DnsMessage::from_bytes(&response_bytes).unwrap();
        assert_eq!(response.header.response_code, ResponseCode::NameError);
        assert!(response.answers.is_empty());
    }

    /// Forwarding a cache miss to a configured resolver records
    /// `dns.upstream.request.count{outcome=success}` and `dns.upstream.duration`.
    #[tokio::test]
    async fn handle_forward_records_dns_upstream_metrics() {
        use crate::dns::resolver::FakeResolver;
        use crate::utils::metrics::MetricsRegistry;

        let msg = make_query("upstream-metrics.example.com", RecordType::A);
        let upstream_response = DnsMessage::a_response(
            msg.header.id,
            "upstream-metrics.example.com",
            [127, 0, 0, 1],
            300,
        )
        .to_bytes();
        let resolver = FakeResolver::instant(upstream_response);

        let registry = MetricsRegistry::spawn();
        let handle = registry.handle();
        let handler = QueryHandler::new(Some(resolver), Arc::new(NoopLogger))
            .with_tcp_keepalive_100ms(50)
            .with_metrics(handle);

        handler
            .handle(&msg, LookupResult::Miss, Transport::Udp)
            .await;

        registry.shutdown();
        let snapshot = handler.metrics.as_ref().unwrap().snapshot();

        let request_count = snapshot
            .counters
            .iter()
            .find(|c| c.name == DNS_UPSTREAM_REQUEST_COUNT.name)
            .expect("dns.upstream.request.count must be recorded after forwarding to upstream");
        assert_eq!(request_count.value, 1);
        assert_eq!(
            request_count.attributes,
            dns_upstream_request_count_attrs(UpstreamOutcome::Success)
        );

        let duration = snapshot
            .histograms
            .iter()
            .find(|h| h.name == DNS_UPSTREAM_DURATION.name)
            .expect("dns.upstream.duration must be recorded after forwarding to upstream");
        assert_eq!(duration.count, 1);
    }

    /// A response that exceeds the EDNS payload limit on UDP has TC=1 and empty answers.
    #[test]
    fn finalize_response_truncates_on_udp() {
        let msg = make_query("example.com", RecordType::A);
        let mut response = msg.clone();
        response.header.query_response = true;
        // Five A records serialize to well over 64 bytes.
        for i in 0..5u8 {
            response.answers.push(DnsResourceRecord::new(
                Domain::new("example.com"),
                RecordType::A,
                RecordClass::IN,
                300,
                vec![1, 2, 3, i],
            ));
        }
        response.header.answer_count = response.answers.len() as u16;

        // Advertise a tiny EDNS payload size (64 bytes) to force truncation.
        let ctx = ResponseContext {
            edns_payload: Some(64),
            transport: Transport::Udp,
            tcp_keepalive_100ms: 0,
        };
        let response_bytes = crate::server::response::finalize_response(response, &ctx);
        let parsed = DnsMessage::from_bytes(&response_bytes).unwrap();
        assert!(
            parsed.header.truncation,
            "TC bit must be set when response exceeds EDNS limit"
        );
        assert!(
            parsed.answers.is_empty(),
            "answers must be cleared on truncation"
        );
    }

    /// UDP truncation caps at `SERVER_UDP_PAYLOAD_SIZE` even when the client
    /// advertises a larger EDNS payload: otherwise oversized datagrams risk
    /// silent fragmentation drops instead of a clean TCP retry.
    #[test]
    fn finalize_response_caps_at_server_udp_payload_size_regardless_of_client_advertisement() {
        let msg = make_query("big.example.com", RecordType::A);
        let mut response = msg.clone();
        response.header.query_response = true;
        // 80 compressed A records: 12 (header) + 14 (question) + 80*16 = 1306
        // bytes, which exceeds the 1232-byte server cap but fits comfortably
        // under the 4096 bytes the client advertises below.
        for i in 0..80u8 {
            response.answers.push(DnsResourceRecord::new(
                Domain::new("big.example.com"),
                RecordType::A,
                RecordClass::IN,
                300,
                vec![10, 0, 0, i],
            ));
        }
        response.header.answer_count = response.answers.len() as u16;

        let ctx = ResponseContext {
            edns_payload: Some(4096),
            transport: Transport::Udp,
            tcp_keepalive_100ms: 0,
        };
        let response_bytes = crate::server::response::finalize_response(response, &ctx);
        let parsed = DnsMessage::from_bytes(&response_bytes).unwrap();
        assert!(
            parsed.header.truncation,
            "response exceeding the 1232-byte server cap must be truncated even though \
             the client advertised a 4096-byte buffer"
        );
        assert!(
            parsed.answers.is_empty(),
            "answers must be cleared on truncation"
        );
    }

    /// A forward truncated for this client still returns the untruncated upstream
    /// response for the caller to cache: caching the truncated view would poison
    /// the shared cache entry for every other client.
    #[tokio::test]
    async fn handle_forward_caches_untruncated_response_even_when_client_response_is_truncated() {
        use crate::dns::resolver::FakeResolver;

        let mut msg = make_query("big-upstream.example.com", RecordType::A);
        // Advertise a small EDNS buffer so the client-facing response gets truncated.
        msg.additional.push(DnsResourceRecord::edns_opt(64, None));
        msg.header.additional_count = 1;

        // Build an upstream response with enough records to exceed both the
        // client's 64-byte buffer and the server's 1232-byte cap.
        let mut upstream_response = DnsMessage::response_to(&msg, false);
        upstream_response.header.response_code = ResponseCode::NoError;
        for i in 0..80u8 {
            upstream_response.answers.push(DnsResourceRecord::new(
                Domain::new("big-upstream.example.com"),
                RecordType::A,
                RecordClass::IN,
                300,
                vec![10, 0, 1, i],
            ));
        }
        upstream_response.header.answer_count = upstream_response.answers.len() as u16;
        let resolver = FakeResolver::instant(upstream_response.to_bytes());

        let handler =
            QueryHandler::new(Some(resolver), Arc::new(NoopLogger)).with_tcp_keepalive_100ms(50);
        let HandleOutcome::Upstream(wire) = handler
            .handle(&msg, LookupResult::Miss, Transport::Udp)
            .await
        else {
            panic!("a successful forward must hand the upstream wire back for validation");
        };

        let cached_msg = DnsMessage::from_bytes(wire.as_ref()).unwrap();
        assert_eq!(
            cached_msg.answers.len(),
            80,
            "the upstream wire must retain every record, not the client-truncated view"
        );

        let client_bytes = handler.serve_wire(
            &wire,
            &msg,
            ValidationState::Indeterminate,
            0,
            Transport::Udp,
        );
        let client_msg = DnsMessage::from_bytes(&client_bytes).unwrap();
        assert!(
            client_msg.header.truncation,
            "client response must be truncated: it exceeds the client's advertised buffer"
        );
        assert!(client_msg.answers.is_empty());
    }

    /// AXFR queries are rejected with NOTIMPL.
    #[tokio::test]
    async fn handle_rejects_axfr_with_notimpl() {
        let handler = make_handler();
        let msg = make_query("example.com", RecordType::AXFR);

        let response_bytes = handler
            .handle(&msg, LookupResult::Miss, Transport::Udp)
            .await
            .into_reply();
        let response = DnsMessage::from_bytes(&response_bytes).unwrap();
        assert_eq!(response.header.response_code, ResponseCode::NotImplemented);
    }

    /// IXFR queries are rejected with NOTIMPL.
    #[tokio::test]
    async fn handle_rejects_ixfr_with_notimpl() {
        let handler = make_handler();
        let msg = make_query("example.com", RecordType::IXFR);

        let response_bytes = handler
            .handle(&msg, LookupResult::Miss, Transport::Udp)
            .await
            .into_reply();
        let response = DnsMessage::from_bytes(&response_bytes).unwrap();
        assert_eq!(response.header.response_code, ResponseCode::NotImplemented);
    }

    /// ANY queries are rejected with NOTIMPL when enable_any_query is false (RFC 8482).
    #[tokio::test]
    async fn handle_rejects_any_when_disabled() {
        let handler = make_handler(); // enable_any_query = false
        let msg = make_query("example.com", RecordType::ANY);

        let response_bytes = handler
            .handle(&msg, LookupResult::Miss, Transport::Udp)
            .await
            .into_reply();
        let response = DnsMessage::from_bytes(&response_bytes).unwrap();
        assert_eq!(response.header.response_code, ResponseCode::NotImplemented);
    }

    /// ANY queries are forwarded normally when enable_any_query is true.
    #[tokio::test]
    async fn handle_allows_any_when_enabled() {
        let handler: QueryHandler<NoopResolver> = QueryHandler::new(None, Arc::new(NoopLogger))
            .with_tcp_keepalive_100ms(50)
            .with_any_query_enabled(true);
        let msg = make_query("example.com", RecordType::ANY);

        // No resolver configured: falls through to NXDOMAIN, not NOTIMPL.
        let response_bytes = handler
            .handle(&msg, LookupResult::Miss, Transport::Udp)
            .await
            .into_reply();
        let response = DnsMessage::from_bytes(&response_bytes).unwrap();
        assert_ne!(response.header.response_code, ResponseCode::NotImplemented);
    }

    /// A message with QDCOUNT > 1 is rejected with FORMERR.
    ///
    /// RFC 1035 §4.1.2 defines the question section as carrying one entry in practice.
    /// Servers that blindly resolve all questions expose a confused-deputy risk and may
    /// behave unexpectedly with split answers. FORMERR is the correct rejection code.
    #[tokio::test]
    async fn handle_rejects_multiple_questions() {
        let handler = make_handler();

        let make_question = |domain: &str| {
            let name = Domain::new(domain);
            let size = name.wire_len() + 4;
            DnsQuestion {
                size,
                name,
                record_type: RecordType::A,
                record_class: RecordClass::IN,
            }
        };

        let mut header = DnsHeader::new();
        header.question_count = 2;
        let msg = DnsMessage {
            header,
            questions: vec![
                make_question("q1.example.com"),
                make_question("q2.example.com"),
            ],
            answers: vec![],
            authority: vec![],
            additional: vec![],
        };

        let response_bytes = handler
            .handle(&msg, LookupResult::Miss, Transport::Udp)
            .await
            .into_reply();
        let response = DnsMessage::from_bytes(&response_bytes).unwrap();
        assert_eq!(
            response.header.response_code,
            ResponseCode::FormatError,
            "QDCOUNT > 1 must be rejected with FORMERR"
        );
    }

    /// A message containing two OPT records is rejected with FORMERR.
    ///
    /// RFC 6891 §6.1.1: "Only one OPT RR MAY be included in any DNS message."
    /// A message with duplicate OPT records MUST be treated as ill-formed.
    #[tokio::test]
    async fn handle_rejects_duplicate_edns_opt() {
        let handler = make_handler();

        let make_opt = || {
            DnsResourceRecord::new(
                Domain::new(""),
                RecordType::OPT,
                RecordClass::Unknown(4096),
                0,
                vec![],
            )
        };

        let name = Domain::new("dup-opt.example.com");
        let question = DnsQuestion {
            size: name.wire_len() + 4,
            name,
            record_type: RecordType::A,
            record_class: RecordClass::IN,
        };
        let mut header = DnsHeader::new();
        header.question_count = 1;
        header.additional_count = 2;
        let msg = DnsMessage {
            header,
            questions: vec![question],
            answers: vec![],
            authority: vec![],
            additional: vec![make_opt(), make_opt()],
        };

        let response_bytes = handler
            .handle(&msg, LookupResult::Miss, Transport::Udp)
            .await
            .into_reply();
        let response = DnsMessage::from_bytes(&response_bytes).unwrap();
        assert_eq!(
            response.header.response_code,
            ResponseCode::FormatError,
            "duplicate OPT records must be rejected with FORMERR (RFC 6891 §6.1.1)"
        );
    }

    /// Without a resolver, AD bit must not be set regardless of cache state.
    #[tokio::test]
    async fn handle_does_not_set_ad_without_resolver() {
        use crate::dns::dns_message::wire::RawDnsWire;

        let handler = make_handler(); // no resolver
        let msg = make_query("example.com", RecordType::A);

        let mut resp_header = DnsHeader::new();
        resp_header.query_response = true;
        resp_header.answer_count = 1;
        let cached_msg = DnsMessage {
            header: resp_header,
            questions: vec![],
            answers: vec![DnsResourceRecord::new(
                Domain::new("example.com"),
                RecordType::A,
                RecordClass::IN,
                300,
                vec![1, 2, 3, 4],
            )],
            authority: vec![],
            additional: vec![],
        };
        let wire = Arc::new(RawDnsWire::from(cached_msg));
        let cache_hit = LookupResult::RawWire {
            wire,
            without_proof: None,
            state: ValidationState::Secure,
            elapsed_secs: 0,
            prefetch: false,
        };

        let bytes = handler
            .handle(&msg, cache_hit, Transport::Udp)
            .await
            .into_reply();
        let response = DnsMessage::from_bytes(&bytes).unwrap();
        assert!(
            !response.header.authentic_data,
            "AD must not be set when no resolver is configured"
        );
    }

    /// With ValidationState::Bogus and CD=0, the handler must return SERVFAIL.
    #[tokio::test]
    async fn handle_returns_servfail_for_bogus_state() {
        use crate::dns::dns_message::wire::RawDnsWire;

        let handler = make_handler();
        let msg = make_query("bogus.example.com", RecordType::A);

        let mut resp_header = DnsHeader::new();
        resp_header.query_response = true;
        let cached_msg = DnsMessage {
            header: resp_header,
            questions: vec![],
            answers: vec![],
            authority: vec![],
            additional: vec![],
        };
        let wire = Arc::new(RawDnsWire::from(cached_msg));
        let cache_hit = LookupResult::RawWire {
            wire,
            without_proof: None,
            state: ValidationState::Bogus,
            elapsed_secs: 0,
            prefetch: false,
        };

        let bytes = handler
            .handle(&msg, cache_hit, Transport::Udp)
            .await
            .into_reply();
        let response = DnsMessage::from_bytes(&bytes).unwrap();
        assert_eq!(
            response.header.response_code,
            ResponseCode::ServerFailure,
            "Bogus validation state with CD=0 must return SERVFAIL"
        );
    }
}
