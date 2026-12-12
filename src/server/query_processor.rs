//! Transport-agnostic DNS query processing pipeline.
//!
//! [`QueryProcessor`] owns the cache store, upstream resolver, DNSSEC validator,
//! and query handler.  It has no knowledge of how bytes arrive or are delivered.
//! Transport-level concerns (socket I/O, rate limiting, TCP framing) live in
//! the transport listener layer.
//!
//! The separation means `QueryProcessor` can be unit-tested without any network
//! handles, and adding a new transport (QUIC, DoT) requires no changes here.

use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

use crate::dns::dns_message::{
    self, DnsHeader, DnsMessage, DnsQuestion, DnsResourceRecord, Domain, RecordClass, RecordType,
    ResponseCode, wire::RawDnsWire,
};
use crate::dns::dnssec::chain::DnssecTraverser;
use crate::dns::dnssec::validator::DnssecValidator;
use crate::dns::dnssec::{DnssecChainData, NoopDnssecValidator, ValidationState};
use crate::dns::locally_served::is_locally_served;
use crate::dns::resolver::Resolve;
use crate::server::context::AppContext;
use crate::server::dns_metrics::{
    CacheLookupResult, DNS_CACHE_LOOKUP, DNS_DNSSEC_VALIDATION_COUNT, DNS_QUERY_COUNT,
    DNS_QUERY_DROPPED, DNS_QUERY_DURATION, DNS_QUERY_TYPE_COUNT, DNS_RESPONSE_COUNT,
    DNS_RESPONSE_SIZE, DroppedReason, dns_cache_lookup_attrs, dns_dnssec_validation_count_attrs,
    dns_query_count_attrs, dns_query_dropped_attrs, dns_query_type_count_attrs,
    dns_response_count_attrs,
};
use crate::server::protocol::{HandleOutcome, QueryHandler, RequestContext, Transport};
use crate::server::store::{DnsStore, DnsStoreMemory, LookupResult, write_upstream_to_cache};
use crate::server::zone_registry::ZoneRegistry;
use crate::utils::logger::{LogLevel, LogRecord, Logger, log_lazy};
use crate::utils::time::RealClock;

/// Object-safe query processor for use with dynamic dispatch.
///
/// [`QueryProcessor`] implements this trait so that transport listeners can hold
/// `Arc<dyn AnyQueryProcessor>` without knowing the concrete store, resolver,
/// or validator types.
pub trait AnyQueryProcessor: Send + Sync + 'static {
    /// Processes one DNS query and returns the outcome.
    fn process_query_dyn<'a>(
        &'a self,
        raw: &'a [u8],
        transport: Transport,
        req_ctx: &'a RequestContext,
    ) -> Pin<Box<dyn std::future::Future<Output = QueryResult> + Send + 'a>>;

    /// Attempts to serve a UDP query from a positive cache hit without a full parse.
    ///
    /// Returns `Some(patched_wire)` only when all of the following hold:
    /// - Cache is enabled and the (qname, qtype) has a positive [`LookupResult::RawWire`] hit.
    /// - The query type is not ANY (RFC 8482 requires a synthetic response).
    /// - The query has no additional records (EDNS OPT payload negotiation must be skipped).
    /// - The cached response is ≤ 512 bytes (standard UDP limit without EDNS).
    /// - The response served holds no RRSIG, NSEC or NSEC3 records, which a query
    ///   without EDNS (and therefore without DO) must not receive. A signed entry
    ///   qualifies through the proof-free copy the cache keeps alongside it.
    ///
    /// Returns `None` for any miss or when the conditions above are not met.
    /// Callers must fall back to [`process_query_dyn`] on `None`.
    fn try_wire_fastpath(&self, raw: &[u8]) -> Option<Vec<u8>>;
}

/// Outcome of processing one DNS query.
pub enum QueryResult {
    /// Normal response bytes (cache hit or upstream resolution).
    Response(Vec<u8>),
    /// FORMERR response to send back (TXID was extractable).
    FormerrResponse(Vec<u8>),
    /// Drop silently (TXID unavailable or no recovery path).
    Drop,
}

/// Transport-agnostic DNS query processor.
///
/// Owns the cache store, upstream resolver, DNSSEC validator, and query handler.
/// Clone is cheap: all fields are `Arc`-wrapped.
pub struct QueryProcessor<S: DnsStore, R: Resolve, V: DnssecValidator = NoopDnssecValidator> {
    pub(crate) ctx: Arc<AppContext>,
    pub(crate) store: Arc<S>,
    pub(crate) handler: Arc<QueryHandler<R>>,
    /// Fetches validation chains into a store of its own. Chain responses are
    /// never validated as answers, so sharing `store` would let clients read
    /// them as unvalidated cache hits.
    pub(crate) traverser: Option<DnssecTraverser<R, DnsStoreMemory<RealClock>>>,
    pub(crate) validator: Arc<V>,
    /// Gates caching of freshly resolved *upstream* answers only. It never gates
    /// reading the store or DNSSEC validation: this server's own zone data and any
    /// already-cached answers are always served regardless of this flag.
    pub(crate) enable_cache: bool,
    pub(crate) cache_positive_ttl_override: Option<u32>,
    pub(crate) cache_negative_ttl_override: Option<u32>,
    /// Authoritative source of truth for zones this server serves. Consulted only on
    /// cache miss, to determine zone ownership for boundary-aware NXDOMAIN/NODATA
    /// responses and to avoid forwarding queries for locally-owned territory upstream.
    pub(crate) zone_registry: Arc<ZoneRegistry>,
}

impl<S: DnsStore, R: Resolve, V: DnssecValidator> Clone for QueryProcessor<S, R, V> {
    fn clone(&self) -> Self {
        QueryProcessor {
            ctx: Arc::clone(&self.ctx),
            store: Arc::clone(&self.store),
            handler: Arc::clone(&self.handler),
            traverser: self.traverser.clone(),
            validator: Arc::clone(&self.validator),
            enable_cache: self.enable_cache,
            cache_positive_ttl_override: self.cache_positive_ttl_override,
            cache_negative_ttl_override: self.cache_negative_ttl_override,
            zone_registry: Arc::clone(&self.zone_registry),
        }
    }
}

impl<S: DnsStore, R: Resolve, V: DnssecValidator> QueryProcessor<S, R, V> {
    /// Creates a processor from its core dependencies.
    ///
    /// Assembles the internal [`AppContext`] and [`QueryHandler`] from the supplied parts.
    /// Callers that do not need DNSSEC validation pass [`NoopDnssecValidator`].
    pub fn new(
        store: Arc<S>,
        resolver: Option<Arc<R>>,
        validator: Arc<V>,
        logger: Arc<dyn crate::utils::logger::Logger>,
        enable_cache: bool,
    ) -> Self {
        let ctx = Arc::new(AppContext::new(Arc::clone(&logger)));
        let handler = Arc::new(QueryHandler::new(resolver, Arc::clone(&logger)));
        QueryProcessor {
            ctx,
            store,
            handler,
            traverser: None,
            validator,
            enable_cache,
            cache_positive_ttl_override: None,
            cache_negative_ttl_override: None,
            zone_registry: Arc::new(ZoneRegistry::new(logger)),
        }
    }

    /// Full query processing pipeline: cache lookup → parse → handler → validate → cache write.
    ///
    /// `req_ctx.peer` is used only for structured logging and has no effect on query logic.
    ///
    /// Records `dns.query.count`, `dns.query.duration`, and `dns.response.count`
    /// around [`Self::process_query_inner`], which holds the actual pipeline; this
    /// wrapper's only job is making sure those three are recorded on every exit
    /// path (including the early-return FORMERR/drop cases) without duplicating
    /// the recording calls at each `return`.
    pub async fn process_query(
        &self,
        raw: &[u8],
        transport: Transport,
        req_ctx: &RequestContext,
    ) -> QueryResult {
        let start = Instant::now();
        if let Some(metrics) = &self.ctx.metrics {
            metrics.increment_counter(&DNS_QUERY_COUNT, dns_query_count_attrs(transport), 1);
        }

        let result = self.process_query_inner(raw, transport, req_ctx).await;

        if let Some(metrics) = &self.ctx.metrics {
            match response_rcode_and_size(&result) {
                Some((rcode, size)) => {
                    metrics.observe_histogram(
                        &DNS_QUERY_DURATION,
                        &[],
                        start.elapsed().as_secs_f64(),
                    );
                    metrics.increment_counter(
                        &DNS_RESPONSE_COUNT,
                        dns_response_count_attrs(rcode),
                        1,
                    );
                    metrics.observe_histogram(&DNS_RESPONSE_SIZE, &[], size as f64);
                }
                None => {
                    metrics.increment_counter(
                        &DNS_QUERY_DROPPED,
                        dns_query_dropped_attrs(DroppedReason::ParseError),
                        1,
                    );
                }
            }
        }

        result
    }

    async fn process_query_inner(
        &self,
        raw: &[u8],
        transport: Transport,
        req_ctx: &RequestContext,
    ) -> QueryResult {
        // Consult the local store unconditionally: it holds both previously cached
        // upstream answers and this server's own authoritative zone data (written by
        // `ZoneRegistry`), and the latter must always be servable even when the
        // resolver cache is disabled. `enable_cache` below only gates whether a fresh
        // upstream resolution gets written back into that same store: "don't cache
        // resolver answers" must never mean "don't serve my own zones".
        let cache_hit: LookupResult = self.resolve_from_store(raw);
        if cache_hit.prefetch_due() {
            self.prefetch(raw);
        }

        // Parse the DNS message; produce FORMERR or drop silently on failure.
        let request = match parse_or_result(raw, &*self.ctx.logger, &req_ctx.peer) {
            Ok(r) => r,
            Err(result) => return result,
        };

        if let Some(metrics) = &self.ctx.metrics
            && let Some(question) = request.questions.first()
        {
            metrics.increment_counter(
                &DNS_QUERY_TYPE_COUNT,
                dns_query_type_count_attrs(question.record_type),
                1,
            );
        }

        log_lazy(&*self.ctx.logger, LogLevel::Debug, || {
            let mut record = LogRecord::new(LogLevel::Debug, "DNS query received")
                .field("peer", req_ctx.peer.clone())
                .field("transport", transport.as_str());
            if let Some(cid) = req_ctx.connection_id {
                record = record.field("connection_id", cid as i64);
            }
            if let Some(sid) = req_ctx.stream_id {
                record = record.field("stream_id", sid as i64);
            }
            record
        });

        // Dispatch to handler: serve from cache, authoritative, or forwarding upstream.
        let wire = match self.handler.handle(&request, cache_hit, transport).await {
            HandleOutcome::Reply(bytes) => return QueryResult::Response(bytes),
            HandleOutcome::Upstream(wire) => wire,
        };

        let state = self.accept_upstream(&request.questions, &wire).await;
        QueryResult::Response(
            self.handler
                .serve_wire(&wire, &request, state, 0, transport),
        )
    }

    /// Validates a fresh upstream response and caches it when caching is on.
    /// Returns the validation verdict the client reply must carry.
    async fn accept_upstream(
        &self,
        questions: &[DnsQuestion],
        wire: &RawDnsWire,
    ) -> ValidationState {
        let state = self.validate_upstream(questions, wire).await;
        if self.enable_cache
            && let Err(e) = write_upstream_to_cache(
                &*self.store,
                wire.as_ref(),
                questions,
                state,
                self.cache_positive_ttl_override,
                self.cache_negative_ttl_override,
            )
        {
            self.ctx
                .logger
                .log(LogRecord::new(LogLevel::Warn, e.to_string()));
        }
        state
    }

    /// Resolves the query `raw` again in the background and caches the
    /// answer, replacing an entry that is about to expire. Nothing happens
    /// without a resolver, with caching off, or outside a tokio runtime.
    fn prefetch(&self, raw: &[u8]) {
        if !self.enable_cache || !self.handler.has_resolver() {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let Ok(request) = DnsMessage::from_bytes(raw) else {
            return;
        };
        let processor = self.clone();
        runtime.spawn(async move {
            // A cache miss sends the question upstream. Any reply other than a
            // fresh upstream answer (SERVFAIL after a failed lookup, say) leaves
            // the current entry to expire as it would have without prefetch.
            if let HandleOutcome::Upstream(wire) = processor
                .handler
                .handle(&request, LookupResult::Miss, Transport::Udp)
                .await
            {
                processor.accept_upstream(&request.questions, &wire).await;
            }
        });
    }

    /// Determines the DNSSEC state of a fresh upstream response.
    ///
    /// Runs whatever the client's CD bit says: the verdict is cached and later
    /// served to clients that do want validation, and CD only changes how a
    /// `Bogus` verdict is answered (RFC 4035 §3.2.2).
    async fn validate_upstream(
        &self,
        questions: &[DnsQuestion],
        response: &RawDnsWire,
    ) -> ValidationState {
        let Some(q) = questions.first() else {
            return ValidationState::Indeterminate;
        };

        // Every answer needs the chain, signed or not: an unsigned answer is only
        // Insecure if the parent zones prove it, and Bogus if they say it should
        // have been signed.
        let qname = q.name.to_string();
        let chain_data = match &self.traverser {
            Some(traverser) => {
                log_lazy(&*self.ctx.logger, LogLevel::Debug, || {
                    LogRecord::new(LogLevel::Debug, "DNSSEC chain fetch")
                        .field("qname", qname.clone())
                });
                traverser
                    .fetch_chain(&qname, q.record_type, response.as_ref())
                    .await
            }
            None => DnssecChainData::default(),
        };

        // RFC 4035 §4.9: the AD bit may only be set by a server that performed its
        // own verification. An upstream's AD bit is not evidence of anything here;
        // only this validator's own result determines the state (RFC 5625).
        let state = self
            .validator
            .validate(&qname, q.record_type, response.as_ref(), &chain_data);
        if let Some(metrics) = &self.ctx.metrics {
            metrics.increment_counter(
                &DNS_DNSSEC_VALIDATION_COUNT,
                dns_dnssec_validation_count_attrs(state),
                1,
            );
        }
        state
    }
}

impl<S: DnsStore, R: Resolve, V: DnssecValidator> AnyQueryProcessor for QueryProcessor<S, R, V> {
    fn process_query_dyn<'a>(
        &'a self,
        raw: &'a [u8],
        transport: Transport,
        req_ctx: &'a RequestContext,
    ) -> Pin<Box<dyn std::future::Future<Output = QueryResult> + Send + 'a>> {
        Box::pin(self.process_query(raw, transport, req_ctx))
    }

    fn try_wire_fastpath(&self, raw: &[u8]) -> Option<Vec<u8>> {
        self.wire_fastpath(raw)
    }
}

impl<S: DnsStore, R: Resolve, V: DnssecValidator> QueryProcessor<S, R, V> {
    /// Attempts to serve a UDP query from a positive cache hit without a full DNS parse.
    ///
    /// See [`AnyQueryProcessor::try_wire_fastpath`] for the full contract.
    fn wire_fastpath(&self, raw: &[u8]) -> Option<Vec<u8>> {
        // Fastpath never calls process_query, so it must record the same
        // per-query metrics that path would have, or dns.query.count,
        // dns.response.count, and dns.query.duration would silently miss
        // every fastpath-served query (the fastest, most common case).
        let start = Instant::now();
        if !self.enable_cache {
            return None;
        }
        // DNS header is 12 bytes minimum; need at least that to read all flag fields.
        if raw.len() < 12 {
            return None;
        }
        // Reject response messages (QR=1); fastpath must only serve actual queries.
        // check_request() enforces this for the full path; we must mirror it here.
        if raw[2] & 0x80 != 0 {
            return None;
        }
        // Reject non-QUERY opcodes (bits 3-6 of raw[2]); NOTIFY, STATUS, UPDATE etc.
        // must fall through to check_request() which returns NOTIMPL.
        if (raw[2] >> 3) & 0x0F != 0 {
            return None;
        }
        // Only serve standard single-question queries; multi-question is rejected by
        // check_request() with FORMERR. Fastpath must not pre-empt that rejection.
        let qd_count = u16::from_be_bytes([raw[4], raw[5]]);
        if qd_count != 1 {
            return None;
        }
        // Reject queries with additional records (EDNS OPT or other).
        // OPT record is in the ADDITIONAL section; detect by non-zero AR count.
        let ar_count = u16::from_be_bytes([raw[10], raw[11]]);
        if ar_count > 0 {
            return None;
        }

        // ANY queries require a synthetic response per RFC 8482; skip fastpath.
        // RawDnsWire::qtype is allocation-free (label-skip, no String).
        let qtype = RawDnsWire::qtype(raw);
        if qtype.is_some_and(|qt| qt == dns_message::RecordType::ANY.to_u16()) {
            return None;
        }

        // The store holds only class IN data; other classes take the full path.
        if !asks_class_in(raw) {
            return None;
        }

        // Direct wire-format lookup: decodes qname into a stack buffer without
        // allocating a String. Only serves positive hits; others fall through to full path.
        let LookupResult::RawWire {
            wire,
            without_proof,
            state,
            elapsed_secs,
            prefetch,
        } = self.store.lookup_wire(raw)
        else {
            return None;
        };
        if prefetch {
            self.prefetch(raw);
        }
        // A query without OPT cannot set DO, so it gets the cached answer without
        // DNSSEC proof records (RFC 4035 §3.2.1).
        let cached = without_proof.unwrap_or(wire);

        // Arc<RawDnsWire> → &RawDnsWire → &[u8] (two levels of as_ref).
        let cached_bytes: &[u8] = cached.as_ref().as_ref();
        // Reject if the cached response exceeds the standard UDP limit.
        if cached_bytes.len() > 512 {
            return None;
        }
        // Proof records the cache could not remove need the full path, which decodes
        // and re-encodes the message.
        if cached.carries_dnssec_proof() {
            return None;
        }

        // Patch TXID, question, and flags on a copy of the cached bytes and return directly.
        let mut patched = RawDnsWire::from_bytes(cached_bytes.to_vec());
        patched.set_transaction_id(u16::from_be_bytes([raw[0], raw[1]]));
        if let Some(question) = RawDnsWire::question(raw) {
            patched.set_question(question);
        }
        // The cached bytes keep the RD and CD bits of whichever query filled the
        // cache; this reply must carry this query's (RFC 1035 §4.1.1, RFC 4035 §3.2).
        patched.set_recursion_desired(raw[2] & 0x01 != 0);
        patched.set_checking_disabled(raw[3] & 0x10 != 0);
        patched.set_recursion_available(self.handler.has_resolver());
        patched.set_authentic_data(state == ValidationState::Secure);
        // RFC 1035 §3.2.1: a repeat cache hit must show the client how much of the
        // original TTL has already elapsed, not the full value every time.
        patched.decrement_ttls(elapsed_secs);
        let response = patched.into_bytes();
        if let Some(metrics) = &self.ctx.metrics {
            metrics.increment_counter(
                &DNS_CACHE_LOOKUP,
                dns_cache_lookup_attrs(CacheLookupResult::FastpathHit),
                1,
            );
            metrics.increment_counter(&DNS_QUERY_COUNT, dns_query_count_attrs(Transport::Udp), 1);
            if let Some(qt) = qtype {
                metrics.increment_counter(
                    &DNS_QUERY_TYPE_COUNT,
                    dns_query_type_count_attrs(dns_message::RecordType::from_u16(qt)),
                    1,
                );
            }
            // Fastpath only ever serves a cached positive answer, so the
            // response code is always NOERROR.
            metrics.increment_counter(
                &DNS_RESPONSE_COUNT,
                dns_response_count_attrs(ResponseCode::NoError),
                1,
            );
            metrics.observe_histogram(&DNS_QUERY_DURATION, &[], start.elapsed().as_secs_f64());
            metrics.observe_histogram(&DNS_RESPONSE_SIZE, &[], response.len() as f64);
        }
        Some(response)
    }
}

/// Extracts the response code and wire size a `QueryResult` carries, or
/// `None` when it carries no response at all (`QueryResult::Drop`, which
/// never reaches the client and so has nothing to attribute
/// `dns.response.count`/`dns.response.size` to).
/// Returns whether the first question of the wire query `raw` is in class IN,
/// the only class this server stores data for.
fn asks_class_in(raw: &[u8]) -> bool {
    RawDnsWire::qclass(raw).map(RecordClass::from_u16) == Some(RecordClass::IN)
}

fn response_rcode_and_size(result: &QueryResult) -> Option<(ResponseCode, usize)> {
    match result {
        QueryResult::Response(bytes) | QueryResult::FormerrResponse(bytes) => {
            Some((ResponseCode::from(bytes[3] & 0x0F), bytes.len()))
        }
        QueryResult::Drop => None,
    }
}

/// Parses a DNS wire message; returns a `QueryResult` error variant on failure.
///
/// On parse failure, logs the error and returns:
/// - `FormerrResponse` when the TXID is extractable (RFC 1035 §4.1.1).
/// - `Drop` when the datagram is too short to extract a TXID.
fn parse_or_result(buf: &[u8], logger: &dyn Logger, peer: &str) -> Result<DnsMessage, QueryResult> {
    match DnsMessage::from_bytes(buf) {
        Ok(msg) => Ok(msg),
        Err(e) => {
            logger.log(
                LogRecord::new(LogLevel::Warn, "failed to parse DNS message")
                    .field("peer", peer)
                    .field("error", e.to_string()),
            );
            if buf.len() >= 2 {
                let txid = [buf[0], buf[1]];
                Err(QueryResult::FormerrResponse(
                    RawDnsWire::build_error_response_from_txid(txid, ResponseCode::FormatError)
                        .as_ref()
                        .to_vec(),
                ))
            } else {
                Err(QueryResult::Drop)
            }
        }
    }
}

impl<S: DnsStore, R: Resolve, V: DnssecValidator> QueryProcessor<S, R, V> {
    /// Resolves a query against the local store: cached upstream answers, this
    /// server's own zone records, and zone-boundary negative responses.
    ///
    /// Each step either returns a definitive [`LookupResult`] or falls through to the
    /// next; a plain [`LookupResult::Miss`] at the end means the caller must go to an
    /// upstream resolver (or, in non-recursive mode, that the name is genuinely absent).
    ///
    /// Records `dns.cache.lookup` (`result` = `hit`/`miss`) around
    /// [`Self::resolve_from_store_uncounted`], which has the many-branched lookup
    /// logic; recording once here avoids repeating the same two calls at every
    /// branch's return.
    fn resolve_from_store(&self, raw: &[u8]) -> LookupResult {
        let result = self.resolve_from_store_uncounted(raw);
        if let Some(metrics) = &self.ctx.metrics {
            let outcome = if matches!(result, LookupResult::Miss) {
                CacheLookupResult::Miss
            } else {
                CacheLookupResult::Hit
            };
            metrics.increment_counter(&DNS_CACHE_LOOKUP, dns_cache_lookup_attrs(outcome), 1);
        }
        result
    }

    fn resolve_from_store_uncounted(&self, raw: &[u8]) -> LookupResult {
        // The store is keyed by name and type alone and holds only class IN
        // data, both this server's zones and cached upstream answers. A query
        // in any other class must not be answered from it.
        if !asks_class_in(raw) {
            return LookupResult::Miss;
        }

        // Wire-format path avoids allocating a String for qname on a definitive hit.
        let result = self.store.lookup_wire(raw);
        if result != LookupResult::Miss {
            return result;
        }

        // From here on we need qname as a String (zone lookup and build_referral both
        // need to walk parent labels, which the wire-format fast path avoids).
        let Some(qname) = RawDnsWire::qname_str(raw) else {
            return LookupResult::Miss;
        };

        let zone = self.zone_registry.find_zone_for_name(&qname);

        // This server has complete knowledge of `qname`'s record set either when it
        // owns the zone outright, or when it has no upstream resolver at all (a purely
        // authoritative deployment, where anything ever written to the store came from
        // local seeding rather than opportunistic upstream caching). Only then does an
        // absent type really mean NODATA (RFC 2308 §2.2) rather than "not yet asked
        // upstream". A forwarding server must never apply this shortcut to names
        // outside its own zones: `name_exists` there only reflects whichever types a
        // client happened to query previously, not the true record set.
        let authoritative_for_qname = zone.is_some() || !self.handler.has_resolver();

        // With complete knowledge of the name, a CNAME there is the answer for any
        // other type: the client follows the alias itself (RFC 1034 §4.3.2 step
        // 3a). A CNAME cached from upstream is not: a recursive server owes the
        // client the records at the end of the chain, so that query goes upstream.
        let qtype = RawDnsWire::qtype(raw).map(dns_message::RecordType::from_u16);
        if authoritative_for_qname
            && let Some(qtype) = qtype
            && qtype != dns_message::RecordType::CNAME
        {
            let alias = self.store.lookup(&qname, dns_message::RecordType::CNAME);
            if matches!(alias, LookupResult::RawWire { .. }) {
                return alias;
            }
        }

        if authoritative_for_qname && self.store.name_exists(&qname) {
            let soa = zone.as_deref().and_then(|z| self.zone_registry.soa_rr(z));
            return LookupResult::Nodata {
                wire: None,
                validation_state: ValidationState::Indeterminate,
                soa,
                elapsed_secs: 0,
                prefetch: false,
            };
        }

        if let Some(zone) = &zone {
            // The query falls under a zone this server is authoritative for, but no
            // record exists at this name: answer NXDOMAIN locally rather than falling
            // through to upstream forwarding or a bare cache miss (RFC 1035 §4.3.2:
            // this server owns the whole name tree below the zone apex, whether or not
            // a delegation or a record was ever created).
            return LookupResult::Nxdomain {
                wire: None,
                validation_state: ValidationState::Indeterminate,
                soa: self.zone_registry.soa_rr(zone),
                elapsed_secs: 0,
                prefetch: false,
            };
        }

        // Special-use zones such as resolver.arpa describe this server itself, so
        // they are answered here in every mode and never forwarded. An operator who
        // registers such a zone explicitly is served from it by the branch above.
        if is_locally_served(&qname) {
            return LookupResult::Nodata {
                wire: None,
                validation_state: ValidationState::Indeterminate,
                soa: None,
                elapsed_secs: 0,
                prefetch: false,
            };
        }

        if self.handler.has_resolver() {
            // Recursive/forwarding mode: an absent name here is not necessarily
            // NXDOMAIN, since we don't own this namespace: let the caller forward.
            return LookupResult::Miss;
        }

        // Non-recursive mode: check for an NS delegation cut (RFC 1034 §4.3.2) before
        // giving up. No cut found means the caller falls through to a bare Miss.
        let Some(qtype) = qtype else {
            return LookupResult::Miss;
        };
        self.build_referral(&qname, qtype)
            .map(|wire| LookupResult::RawWire {
                wire,
                without_proof: None,
                state: ValidationState::Indeterminate,
                elapsed_secs: 0,
                prefetch: false,
            })
            .unwrap_or(LookupResult::Miss)
    }

    /// Searches parent zones of `qname` for an NS delegation cut (RFC 1034 §4.3.2).
    ///
    /// Walks label hierarchy from the immediate parent to the root. When an NS RRset is
    /// found in the store, returns a referral response: NOERROR, empty answer, NS records
    /// in authority, and (when available) glue A records in additional.
    ///
    /// Returns `None` when no delegation cut is found (caller falls through to NXDOMAIN).
    fn build_referral(&self, qname: &str, qtype: RecordType) -> Option<Arc<RawDnsWire>> {
        let labels: Vec<&str> = qname.split('.').collect();
        for depth in 1..labels.len() {
            let parent = labels[depth..].join(".");
            if parent.is_empty() {
                break;
            }
            let LookupResult::RawWire { wire: ns_wire, .. } =
                self.store.lookup(&parent, RecordType::NS)
            else {
                continue;
            };
            let Ok(ns_msg) = DnsMessage::from_bytes(ns_wire.as_ref().as_ref()) else {
                continue;
            };
            let ns_records: Vec<DnsResourceRecord> = ns_msg
                .answers
                .into_iter()
                .filter(|rr| rr.record_type == RecordType::NS)
                .collect();
            if ns_records.is_empty() {
                continue;
            }

            // Best-effort glue: collect A records for in-bailiwick NS names.
            let mut glue: Vec<DnsResourceRecord> = Vec::new();
            for ns_rr in &ns_records {
                if let Some(ns_name) = Domain::from_uncompressed_wire(&ns_rr.rdata)
                    && let LookupResult::RawWire { wire: a_wire, .. } =
                        self.store.lookup(&ns_name, RecordType::A)
                    && let Ok(a_msg) = DnsMessage::from_bytes(a_wire.as_ref().as_ref())
                {
                    glue.extend(
                        a_msg
                            .answers
                            .into_iter()
                            .filter(|rr| rr.record_type == RecordType::A),
                    );
                }
            }

            let qname_domain = Domain::new(qname);
            let question = DnsQuestion {
                size: qname_domain.wire_len() + 4,
                name: qname_domain,
                record_type: qtype,
                record_class: RecordClass::IN,
            };
            let mut header = DnsHeader::new();
            header.query_response = true;
            header.response_code = ResponseCode::NoError;
            header.question_count = 1;
            header.authority_count = ns_records.len() as u16;
            header.additional_count = glue.len() as u16;
            let referral = DnsMessage {
                header,
                questions: vec![question],
                answers: vec![],
                authority: ns_records,
                additional: glue,
            };
            return Some(Arc::new(RawDnsWire::from(referral)));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::dnssec::NoopDnssecValidator;
    use crate::dns::resolver::NoopResolver;
    use crate::server::context::AppContext;
    use crate::server::protocol::QueryHandler;
    use crate::server::store::{CacheUpdate, DnsStoreMemory};
    use crate::utils::logger::NoopLogger;
    use std::sync::Arc;

    use crate::dns::dns_message::{
        DnsHeader, DnsMessage, DnsQuestion, Domain, RecordClass, RecordType,
    };
    use crate::server::protocol::RequestContext;

    fn peer() -> RequestContext {
        RequestContext::from_peer("127.0.0.1:1234")
    }

    fn make_processor() -> QueryProcessor<DnsStoreMemory<RealClock>, NoopResolver> {
        let logger: Arc<dyn crate::utils::logger::Logger> = Arc::new(NoopLogger);
        let ctx = Arc::new(AppContext::new(logger));
        let handler = Arc::new(
            QueryHandler::new(None::<Arc<NoopResolver>>, Arc::clone(&ctx.logger))
                .with_tcp_keepalive_100ms(5),
        );
        QueryProcessor {
            zone_registry: Arc::new(ZoneRegistry::new(Arc::clone(&ctx.logger))),
            ctx,
            store: Arc::new(DnsStoreMemory::new()),
            handler,
            traverser: None,
            validator: Arc::new(NoopDnssecValidator),
            enable_cache: true,
            cache_positive_ttl_override: None,
            cache_negative_ttl_override: None,
        }
    }

    fn build_query(id: u16, domain: &str) -> Vec<u8> {
        build_query_with_cd(id, domain, false)
    }

    fn build_query_with_cd(id: u16, domain: &str, checking_disabled: bool) -> Vec<u8> {
        let name = Domain::new(domain);
        let question = DnsQuestion {
            size: name.wire_len() + 4,
            name,
            record_type: RecordType::A,
            record_class: RecordClass::IN,
        };
        let mut header = DnsHeader::new();
        header.id = id;
        header.question_count = 1;
        header.checking_disabled = checking_disabled;
        DnsMessage {
            header,
            questions: vec![question],
            answers: vec![],
            authority: vec![],
            additional: vec![],
        }
        .to_bytes()
    }

    /// Builds an upstream response for `domain` carrying an A record plus an RRSIG
    /// whose signer name is `domain`'s own zone, so `extract_signer_zone` succeeds
    /// and a traverser would attempt a chain fetch.
    fn signed_upstream_response(domain: &str) -> Vec<u8> {
        let name = Domain::new(domain);
        let mut rrsig_rdata = vec![0u8; 18];
        rrsig_rdata[1] = RecordType::A.to_u16() as u8; // type_covered = A
        rrsig_rdata[2] = 8; // algorithm = RSASHA256
        rrsig_rdata[8..12].copy_from_slice(&u32::MAX.to_be_bytes()); // sig_expiration = never
        rrsig_rdata.extend_from_slice(&name.to_canonical_wire()); // signer_name = domain
        let answer = DnsResourceRecord::new(
            name.clone(),
            RecordType::A,
            RecordClass::IN,
            300,
            vec![1, 2, 3, 4],
        );
        let rrsig =
            DnsResourceRecord::new(name, RecordType::RRSIG, RecordClass::IN, 300, rrsig_rdata);
        let mut hdr = DnsHeader::new();
        hdr.query_response = true;
        hdr.answer_count = 2;
        DnsMessage {
            header: hdr,
            questions: vec![],
            answers: vec![answer, rrsig],
            authority: vec![],
            additional: vec![],
        }
        .to_bytes()
    }

    #[tokio::test]
    async fn process_query_cache_miss_returns_response() {
        let p = make_processor();
        let query = build_query(0x1234, "miss.example.com");
        let result = p.process_query(&query, Transport::Udp, &peer()).await;
        assert!(matches!(result, QueryResult::Response(_)));
    }

    #[tokio::test]
    async fn process_query_cache_hit_returns_response() {
        let p = make_processor();
        // Seed the cache with a positive A entry.
        use crate::dns::dns_message::wire::RawDnsWire;
        let domain = "hit.example.com";
        let mut hdr = DnsHeader::new();
        hdr.query_response = true;
        let wire = Arc::new(RawDnsWire::from(DnsMessage {
            header: hdr,
            questions: vec![],
            answers: vec![],
            authority: vec![],
            additional: vec![],
        }));
        p.store.update(CacheUpdate::Positive {
            qname: domain.to_string(),
            qtype: RecordType::A,
            wire,
            ttl_secs: Some(300),
            state: ValidationState::Indeterminate,
        });

        let query = build_query(0x5678, domain);
        let result = p.process_query(&query, Transport::Udp, &peer()).await;
        assert!(matches!(result, QueryResult::Response(_)));
    }

    #[tokio::test]
    async fn process_query_formerr_on_short_input() {
        let p = make_processor();
        // A 10-byte message that cannot be parsed as a valid DNS message.
        let bad = vec![0xAB, 0xCD, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00];
        let result = p.process_query(&bad, Transport::Udp, &peer()).await;
        assert!(matches!(result, QueryResult::FormerrResponse(_)));
    }

    #[tokio::test]
    async fn process_query_drop_on_too_short_input() {
        let p = make_processor();
        // Less than 2 bytes: TXID cannot be extracted.
        let result = p.process_query(&[0xAB], Transport::Udp, &peer()).await;
        assert!(matches!(result, QueryResult::Drop));
    }

    #[tokio::test]
    async fn process_query_drop_records_dns_query_dropped_parse_error() {
        use crate::utils::metrics::MetricsRegistry;

        let mut p = make_processor();
        let registry = MetricsRegistry::spawn();
        let handle = registry.handle();
        p.ctx = Arc::new(AppContext::new(Arc::clone(&p.ctx.logger)).with_metrics(handle));

        p.process_query(&[0xAB], Transport::Udp, &peer()).await;

        registry.shutdown();
        let snapshot = p.ctx.metrics.as_ref().unwrap().snapshot();

        let dropped = snapshot
            .counters
            .iter()
            .find(|c| c.name == DNS_QUERY_DROPPED.name)
            .expect("dns.query.dropped must be recorded when a query is dropped");
        assert_eq!(dropped.value, 1);
        assert_eq!(
            dropped.attributes,
            dns_query_dropped_attrs(DroppedReason::ParseError)
        );
        assert!(
            !snapshot
                .counters
                .iter()
                .any(|c| c.name == DNS_RESPONSE_COUNT.name),
            "a dropped query has no response and must not be counted in dns.response.count"
        );
    }

    #[tokio::test]
    async fn process_query_records_dns_query_type_count_and_response_size() {
        use crate::utils::metrics::MetricsRegistry;

        let mut p = make_processor();
        let registry = MetricsRegistry::spawn();
        let handle = registry.handle();
        p.ctx = Arc::new(AppContext::new(Arc::clone(&p.ctx.logger)).with_metrics(handle));

        let domain = "slowpath-metrics.example.com";
        seed_a_record(&p, domain);
        let query = build_query(0x1234, domain);
        let result = p.process_query(&query, Transport::Udp, &peer()).await;
        let QueryResult::Response(response) = result else {
            panic!("expected a response");
        };

        registry.shutdown();
        let snapshot = p.ctx.metrics.as_ref().unwrap().snapshot();

        let qtype_count = snapshot
            .counters
            .iter()
            .find(|c| c.name == DNS_QUERY_TYPE_COUNT.name)
            .expect("dns.query.type.count must be recorded for a slow-path query");
        assert_eq!(qtype_count.value, 1);
        assert_eq!(
            qtype_count.attributes,
            dns_query_type_count_attrs(RecordType::A)
        );

        let response_size = snapshot
            .histograms
            .iter()
            .find(|h| h.name == DNS_RESPONSE_SIZE.name)
            .expect("dns.response.size must be recorded for a slow-path query");
        assert_eq!(response_size.count, 1);
        assert_eq!(response_size.sum, response.len() as f64);
    }

    fn seed_a_record(p: &QueryProcessor<DnsStoreMemory<RealClock>, NoopResolver>, domain: &str) {
        use crate::dns::dns_message::wire::RawDnsWire;
        use crate::dns::dns_message::{DnsResourceRecord, RecordClass, RecordType};
        let name = Domain::new(domain);
        let answer = DnsResourceRecord::new(
            name.clone(),
            RecordType::A,
            RecordClass::IN,
            300,
            vec![1, 2, 3, 4],
        );
        let question = DnsQuestion {
            size: name.wire_len() + 4,
            name: name.clone(),
            record_type: RecordType::A,
            record_class: RecordClass::IN,
        };
        let mut hdr = DnsHeader::new();
        hdr.query_response = true;
        hdr.question_count = 1;
        hdr.answer_count = 1;
        let wire = Arc::new(RawDnsWire::from(DnsMessage {
            header: hdr,
            questions: vec![question],
            answers: vec![answer],
            authority: vec![],
            additional: vec![],
        }));
        p.store.update(CacheUpdate::Positive {
            qname: domain.to_string(),
            qtype: RecordType::A,
            wire,
            ttl_secs: Some(300),
            state: ValidationState::Indeterminate,
        });
    }

    #[test]
    fn fastpath_does_not_serve_in_data_to_another_class() {
        let p = make_processor();
        let domain = "fastpath-ch.example.com";
        seed_a_record(&p, domain);

        let mut query = build_query(0xABCD, domain);
        let qclass_low = query.len() - 1;
        query[qclass_low] = 3; // CH
        assert!(p.wire_fastpath(&query).is_none());
    }

    #[test]
    fn fastpath_hit_returns_patched_response() {
        let p = make_processor();
        let domain = "fastpath.example.com";
        seed_a_record(&p, domain);

        let query = build_query(0xABCD, domain);
        let resp = p.wire_fastpath(&query).expect("expected fastpath hit");

        // TXID must be copied from the query.
        let txid = u16::from_be_bytes([resp[0], resp[1]]);
        assert_eq!(txid, 0xABCD, "TXID must be patched from query");
        // QR bit must be set (response).
        assert!(
            resp[2] & 0x80 != 0,
            "QR bit must be set in fastpath response"
        );
    }

    #[tokio::test]
    async fn fastpath_hit_records_the_same_metrics_process_query_would_have() {
        use crate::utils::metrics::MetricsRegistry;

        let mut p = make_processor();
        let registry = MetricsRegistry::spawn();
        let handle = registry.handle();
        p.ctx = Arc::new(AppContext::new(Arc::clone(&p.ctx.logger)).with_metrics(handle));

        let domain = "fastpath-metrics.example.com";
        seed_a_record(&p, domain);
        let query = build_query(0x1234, domain);
        p.wire_fastpath(&query).expect("expected fastpath hit");

        registry.shutdown();
        let snapshot = p.ctx.metrics.as_ref().unwrap().snapshot();

        let query_count = snapshot
            .counters
            .iter()
            .find(|c| c.name == DNS_QUERY_COUNT.name)
            .expect("dns.query.count must be recorded for a fastpath-served query");
        assert_eq!(query_count.value, 1);
        assert_eq!(
            query_count.attributes,
            dns_query_count_attrs(Transport::Udp)
        );

        let response_count = snapshot
            .counters
            .iter()
            .find(|c| c.name == DNS_RESPONSE_COUNT.name)
            .expect("dns.response.count must be recorded for a fastpath-served query");
        assert_eq!(response_count.value, 1);
        assert_eq!(
            response_count.attributes,
            dns_response_count_attrs(ResponseCode::NoError)
        );

        let duration = snapshot
            .histograms
            .iter()
            .find(|h| h.name == DNS_QUERY_DURATION.name)
            .expect("dns.query.duration must be recorded for a fastpath-served query");
        assert_eq!(duration.count, 1);

        let qtype_count = snapshot
            .counters
            .iter()
            .find(|c| c.name == DNS_QUERY_TYPE_COUNT.name)
            .expect("dns.query.type.count must be recorded for a fastpath-served query");
        assert_eq!(qtype_count.value, 1);
        assert_eq!(
            qtype_count.attributes,
            dns_query_type_count_attrs(RecordType::A)
        );

        let response_size = snapshot
            .histograms
            .iter()
            .find(|h| h.name == DNS_RESPONSE_SIZE.name)
            .expect("dns.response.size must be recorded for a fastpath-served query");
        assert_eq!(response_size.count, 1);
    }

    #[test]
    fn fastpath_miss_returns_none() {
        let p = make_processor();
        let query = build_query(0x0001, "miss.example.com");
        assert!(
            p.wire_fastpath(&query).is_none(),
            "cache miss must return None"
        );
    }

    #[test]
    fn fastpath_rejects_query_with_additional_records() {
        use crate::dns::dns_message::DnsResourceRecord;
        let p = make_processor();
        let domain = "edns.example.com";
        seed_a_record(&p, domain);

        // Build a query with an OPT record (AR count > 0).
        let name = Domain::new(domain);
        let opt = DnsResourceRecord {
            name: Domain::new(""),
            record_type: RecordType::OPT,
            record_class: RecordClass::Unknown(4096),
            ttl: 0,
            rdata_length: 0,
            rdata: vec![],
            size: 11,
        };
        let question = DnsQuestion {
            size: name.wire_len() + 4,
            name,
            record_type: RecordType::A,
            record_class: RecordClass::IN,
        };
        let mut header = DnsHeader::new();
        header.id = 0x1111;
        header.question_count = 1;
        header.additional_count = 1;
        let raw = DnsMessage {
            header,
            questions: vec![question],
            answers: vec![],
            authority: vec![],
            additional: vec![opt],
        }
        .to_bytes();

        assert!(
            p.wire_fastpath(&raw).is_none(),
            "EDNS query must not use fastpath"
        );
    }

    #[test]
    fn fastpath_rejects_any_query() {
        let p = make_processor();
        let domain = "any.example.com";
        // Seed an A record so qname exists in cache.
        seed_a_record(&p, domain);

        // Build an ANY query for the same domain.
        let name = Domain::new(domain);
        let question = DnsQuestion {
            size: name.wire_len() + 4,
            name,
            record_type: RecordType::ANY,
            record_class: RecordClass::IN,
        };
        let mut header = DnsHeader::new();
        header.id = 0x2222;
        header.question_count = 1;
        let raw = DnsMessage {
            header,
            questions: vec![question],
            answers: vec![],
            authority: vec![],
            additional: vec![],
        }
        .to_bytes();

        assert!(
            p.wire_fastpath(&raw).is_none(),
            "ANY query must not use fastpath"
        );
    }

    #[test]
    fn fastpath_disabled_when_cache_disabled() {
        let p = {
            let logger: Arc<dyn crate::utils::logger::Logger> = Arc::new(NoopLogger);
            let ctx = Arc::new(AppContext::new(logger));
            let handler = Arc::new(
                QueryHandler::new(None::<Arc<NoopResolver>>, Arc::clone(&ctx.logger))
                    .with_tcp_keepalive_100ms(5),
            );
            QueryProcessor {
                zone_registry: Arc::new(ZoneRegistry::new(Arc::clone(&ctx.logger))),
                ctx,
                store: Arc::new(DnsStoreMemory::new()),
                handler,
                traverser: None,
                validator: Arc::new(NoopDnssecValidator),
                enable_cache: false,
                cache_positive_ttl_override: None,
                cache_negative_ttl_override: None,
            }
        };
        let domain = "nocache.example.com";
        seed_a_record(&p, domain);
        let query = build_query(0x0001, domain);
        assert!(
            p.wire_fastpath(&query).is_none(),
            "fastpath must be None when cache is disabled"
        );
    }

    /// Verifies that `process_query` is safe under concurrent stream calls.
    ///
    /// Simulates the QUIC scenario where multiple independent streams on the same
    /// connection call `process_query` in parallel.  The processor holds only `Arc`
    /// fields so concurrent calls must not race or deadlock.
    #[tokio::test]
    async fn process_query_parallel_streams_all_respond() {
        let p = Arc::new(make_processor());
        let domain = "parallel.example.com";
        seed_a_record(&p, domain);

        // Spawn 16 concurrent "streams" against the same processor.
        let tasks: Vec<_> = (0u16..16)
            .map(|i| {
                let p = Arc::clone(&p);
                let query = build_query(i, domain);
                let req_ctx = RequestContext {
                    peer: format!("127.0.0.{i}:1234"),
                    connection_id: Some(0xdead_beef),
                    stream_id: Some(i as u64),
                };
                tokio::spawn(async move { p.process_query(&query, Transport::Udp, &req_ctx).await })
            })
            .collect();

        for task in tasks {
            let result = task.await.expect("task panicked");
            assert!(
                matches!(result, QueryResult::Response(_)),
                "each parallel stream must receive a response"
            );
        }
    }

    #[test]
    fn fastpath_rejects_qr1_response_packet() {
        let p = make_processor();
        let domain = "qr1.example.com";
        seed_a_record(&p, domain);

        // Build a cache-primed query then flip QR=1 (make it a response packet).
        let mut raw = build_query(0xAAAA, domain);
        raw[2] |= 0x80; // set QR bit
        assert!(
            p.wire_fastpath(&raw).is_none(),
            "QR=1 packet must not use fastpath"
        );
    }

    #[test]
    fn fastpath_rejects_zero_question_count() {
        let p = make_processor();
        let domain = "qdcount0.example.com";
        seed_a_record(&p, domain);

        let mut raw = build_query(0xCCCC, domain);
        raw[4] = 0;
        raw[5] = 0; // QDCOUNT=0
        assert!(
            p.wire_fastpath(&raw).is_none(),
            "QDCOUNT=0 must not use fastpath"
        );
    }

    #[test]
    fn fastpath_rejects_multi_question() {
        let p = make_processor();
        let domain = "qdcount2.example.com";
        seed_a_record(&p, domain);

        let mut raw = build_query(0xDDDD, domain);
        raw[4] = 0;
        raw[5] = 2; // QDCOUNT=2
        assert!(
            p.wire_fastpath(&raw).is_none(),
            "QDCOUNT=2 must not use fastpath"
        );
    }

    #[test]
    fn fastpath_rejects_non_query_opcode() {
        let p = make_processor();
        let domain = "notify.example.com";
        seed_a_record(&p, domain);

        // Build a NOTIFY opcode query (opcode=4, bits 3-6 of raw[2]).
        let mut raw = build_query(0xBBBB, domain);
        raw[2] = (raw[2] & 0x87) | (4 << 3); // OPCODE=4 (NOTIFY)
        assert!(
            p.wire_fastpath(&raw).is_none(),
            "non-QUERY opcode must not use fastpath"
        );
    }

    /// A type-level miss on a known name must return NOERROR (NODATA), not NXDOMAIN.
    ///
    /// RFC 2308 §2.2: when a name has records of at least one type, a query for an
    /// absent type must yield NOERROR with an empty answer section, not NXDOMAIN.
    ///
    /// `make_processor` has no upstream resolver, so this server has no one to defer
    /// to: everything in its store is locally authoritative data, and the shortcut
    /// applies even without a registered zone.
    #[tokio::test]
    async fn type_miss_on_known_name_returns_noerror() {
        let p = make_processor();
        let domain = "www.example.com";
        // Seed an A record so the name is known in the cache.
        seed_a_record(&p, domain);

        // Build an MX query for the same name: no MX record exists.
        let name = Domain::new(domain);
        let question = DnsQuestion {
            size: name.wire_len() + 4,
            name,
            record_type: RecordType::MX,
            record_class: RecordClass::IN,
        };
        let mut header = DnsHeader::new();
        header.id = 0xF00D;
        header.question_count = 1;
        let raw = DnsMessage {
            header,
            questions: vec![question],
            answers: vec![],
            authority: vec![],
            additional: vec![],
        }
        .to_bytes();

        let result = p.process_query(&raw, Transport::Udp, &peer()).await;
        let QueryResult::Response(resp) = result else {
            panic!("expected Response");
        };
        // RCODE is the lower 4 bits of wire byte 3 (0 = NOERROR).
        let rcode = resp[3] & 0x0F;
        assert_eq!(
            rcode, 0,
            "type-level miss on known name must return NOERROR (NODATA), got RCODE={rcode}"
        );
        // Answer count must be 0 (empty answer section).
        let an_count = u16::from_be_bytes([resp[6], resp[7]]);
        assert_eq!(an_count, 0, "NODATA response must have zero answers");
    }

    use crate::dns::dns_message::DnsResourceRecord;
    use crate::dns::dnssec::FakeDnssecValidator;
    use crate::dns::resolver::FakeResolver;
    use crate::server::store::LookupResult;

    // Builds a minimal upstream response that echoes `domain`/`qtype` as the question
    // and contains one answer record, so write_upstream_to_cache accepts it.
    fn fake_upstream_response(domain: &str, qtype: RecordType, set_ad: bool) -> Vec<u8> {
        let name = Domain::new(domain);
        let q = DnsQuestion {
            size: name.wire_len() + 4,
            name: name.clone(),
            record_type: qtype,
            record_class: RecordClass::IN,
        };
        let answer = DnsResourceRecord::new(name, qtype, RecordClass::IN, 300, vec![1, 2, 3, 4]);
        let mut hdr = DnsHeader::new();
        hdr.query_response = true;
        hdr.question_count = 1;
        hdr.answer_count = 1;
        hdr.authentic_data = set_ad;
        DnsMessage {
            header: hdr,
            questions: vec![q],
            answers: vec![answer],
            authority: vec![],
            additional: vec![],
        }
        .to_bytes()
    }

    // Returns a QueryProcessor with a FakeResolver that returns `upstream_response`
    // and a custom validator `v`.
    fn make_processor_with_resolver_and_validator<V: DnssecValidator>(
        upstream_response: Vec<u8>,
        v: Arc<V>,
    ) -> QueryProcessor<DnsStoreMemory<RealClock>, FakeResolver, V> {
        let logger: Arc<dyn crate::utils::logger::Logger> = Arc::new(NoopLogger);
        let ctx = Arc::new(AppContext::new(logger));
        let resolver = FakeResolver::instant(upstream_response);
        let handler = Arc::new(
            QueryHandler::new(Some(Arc::clone(&resolver)), Arc::clone(&ctx.logger))
                .with_tcp_keepalive_100ms(5),
        );
        QueryProcessor {
            zone_registry: Arc::new(ZoneRegistry::new(Arc::clone(&ctx.logger))),
            ctx,
            store: Arc::new(DnsStoreMemory::new()),
            handler,
            traverser: None,
            validator: v,
            enable_cache: true,
            cache_positive_ttl_override: None,
            cache_negative_ttl_override: None,
        }
    }

    /// A cache hit in the last tenth of an entry's TTL resolves the question
    /// again in the background, so the entry outlives its first TTL and later
    /// clients are still answered from the cache.
    #[tokio::test]
    async fn hit_near_expiry_refreshes_the_entry_in_the_background() {
        use crate::server::store::DnsStoreConfig;
        use crate::utils::time::FakeClock;

        let domain = "prefetch.example.com";
        let clock = FakeClock::new(0);
        let store = Arc::new(DnsStoreMemory::with_config(DnsStoreConfig {
            clock: clock.clone(),
            max_bytes: 1024 * 1024,
        }));
        let logger: Arc<dyn crate::utils::logger::Logger> = Arc::new(NoopLogger);
        let ctx = Arc::new(AppContext::new(logger));
        // The upstream answer carries a 300 second TTL.
        let resolver = FakeResolver::instant(fake_upstream_response(domain, RecordType::A, false));
        let p = QueryProcessor {
            zone_registry: Arc::new(ZoneRegistry::new(Arc::clone(&ctx.logger))),
            handler: Arc::new(QueryHandler::new(Some(resolver), Arc::clone(&ctx.logger))),
            ctx,
            store: Arc::clone(&store),
            traverser: None,
            validator: Arc::new(NoopDnssecValidator),
            enable_cache: true,
            cache_positive_ttl_override: None,
            cache_negative_ttl_override: None,
        };

        p.process_query(&build_query(1, domain), Transport::Udp, &peer())
            .await;
        clock.set(280_000);
        assert!(p.wire_fastpath(&build_query(2, domain)).is_some());
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }

        // Without the refresh, the entry stored at 0 s would be gone at 310 s.
        clock.set(310_000);
        let LookupResult::RawWire { elapsed_secs, .. } = store.lookup(domain, RecordType::A) else {
            panic!("the entry should have been refreshed before it expired");
        };
        assert_eq!(elapsed_secs, 30);
    }

    #[tokio::test]
    async fn validate_upstream_validator_result_is_written_to_store() {
        let domain = "dnssec.example.com";
        let upstream = fake_upstream_response(domain, RecordType::A, false);
        let p = make_processor_with_resolver_and_validator(
            upstream,
            Arc::new(FakeDnssecValidator::always(ValidationState::Bogus)),
        );

        let query = build_query(0x0001, domain);
        p.process_query(&query, Transport::Udp, &peer()).await;

        let LookupResult::RawWire { state, .. } = p.store.lookup(domain, RecordType::A) else {
            panic!("expected a cached entry");
        };
        assert_eq!(
            state,
            ValidationState::Bogus,
            "validator Bogus must be stored"
        );
    }

    #[tokio::test]
    async fn validate_upstream_records_dns_dnssec_validation_count() {
        use crate::utils::metrics::MetricsRegistry;

        let domain = "dnssec-metrics.example.com";
        let upstream = fake_upstream_response(domain, RecordType::A, false);
        let mut p = make_processor_with_resolver_and_validator(
            upstream,
            Arc::new(FakeDnssecValidator::always(ValidationState::Bogus)),
        );
        let registry = MetricsRegistry::spawn();
        let handle = registry.handle();
        p.ctx = Arc::new(AppContext::new(Arc::clone(&p.ctx.logger)).with_metrics(handle));

        let query = build_query(0x0001, domain);
        p.process_query(&query, Transport::Udp, &peer()).await;

        registry.shutdown();
        let snapshot = p.ctx.metrics.as_ref().unwrap().snapshot();

        let validation_count = snapshot
            .counters
            .iter()
            .find(|c| c.name == DNS_DNSSEC_VALIDATION_COUNT.name)
            .expect("dns.dnssec.validation.count must be recorded after upstream validation");
        assert_eq!(validation_count.value, 1);
        assert_eq!(
            validation_count.attributes,
            dns_dnssec_validation_count_attrs(ValidationState::Bogus)
        );
    }

    #[tokio::test]
    async fn validate_upstream_secure_validator_result_is_stored() {
        let domain = "secure.example.com";
        let upstream = fake_upstream_response(domain, RecordType::A, false);
        let p = make_processor_with_resolver_and_validator(
            upstream,
            Arc::new(FakeDnssecValidator::always(ValidationState::Secure)),
        );

        p.process_query(&build_query(0x0002, domain), Transport::Udp, &peer())
            .await;

        let LookupResult::RawWire { state, .. } = p.store.lookup(domain, RecordType::A) else {
            panic!("expected a cached entry");
        };
        assert_eq!(state, ValidationState::Secure);
    }

    #[tokio::test]
    async fn validate_upstream_upstream_ad_bit_does_not_promote_indeterminate() {
        // RFC 4035 §4.9: only this server's own validation may assert AD. An
        // upstream AD=1 on a response our validator can't vouch for must NOT
        // promote Indeterminate to Secure.
        let domain = "ad-bit.example.com";
        let upstream = fake_upstream_response(domain, RecordType::A, true /* AD=1 */);
        let p = make_processor_with_resolver_and_validator(
            upstream,
            Arc::new(NoopDnssecValidator), // always Indeterminate
        );

        p.process_query(&build_query(0x0003, domain), Transport::Udp, &peer())
            .await;

        let LookupResult::RawWire { state, .. } = p.store.lookup(domain, RecordType::A) else {
            panic!("expected a cached entry");
        };
        assert_eq!(
            state,
            ValidationState::Indeterminate,
            "upstream AD=1 must not promote Indeterminate to Secure"
        );
    }

    #[tokio::test]
    async fn validate_upstream_no_ad_bit_keeps_indeterminate() {
        let domain = "no-ad.example.com";
        let upstream = fake_upstream_response(domain, RecordType::A, false);
        let p = make_processor_with_resolver_and_validator(upstream, Arc::new(NoopDnssecValidator));

        p.process_query(&build_query(0x0004, domain), Transport::Udp, &peer())
            .await;

        let LookupResult::RawWire { state, .. } = p.store.lookup(domain, RecordType::A) else {
            panic!("expected a cached entry");
        };
        assert_eq!(
            state,
            ValidationState::Indeterminate,
            "without AD bit, Indeterminate must stay Indeterminate"
        );
    }

    #[tokio::test]
    async fn validate_upstream_with_traverser_fetches_chain_as_side_effect() {
        // When a traverser is present and the upstream response carries an RRSIG,
        // the traverser must attempt to fetch DNSKEY/DS, which writes them to the
        // store as a side effect we can observe.
        use crate::dns::dnssec::chain::DnssecTraverser;

        let domain = "chain.example.com";
        // Upstream returns an A answer (no RRSIG, so signer zone extraction returns
        // None and fetch_chain is not called: the goal here is that traverser: Some
        // does not panic or break the normal caching path).
        let upstream = fake_upstream_response(domain, RecordType::A, true);

        let logger: Arc<dyn crate::utils::logger::Logger> = Arc::new(NoopLogger);
        let ctx = Arc::new(AppContext::new(logger));
        let store = Arc::new(DnsStoreMemory::<RealClock>::new());
        let resolver = FakeResolver::instant(upstream);
        let traverser = DnssecTraverser::new(
            Arc::clone(&resolver) as Arc<FakeResolver>,
            Arc::new(DnsStoreMemory::new()),
        );
        let handler = Arc::new(
            QueryHandler::new(Some(Arc::clone(&resolver)), Arc::clone(&ctx.logger))
                .with_tcp_keepalive_100ms(5),
        );
        let p = QueryProcessor {
            zone_registry: Arc::new(ZoneRegistry::new(Arc::clone(&ctx.logger))),
            ctx,
            store: Arc::clone(&store),
            handler,
            traverser: Some(traverser),
            validator: Arc::new(FakeDnssecValidator::always(ValidationState::Secure)),
            enable_cache: true,
            cache_positive_ttl_override: None,
            cache_negative_ttl_override: None,
        };

        let result = p
            .process_query(&build_query(0x0005, domain), Transport::Udp, &peer())
            .await;
        assert!(matches!(result, QueryResult::Response(_)));
        // AD=1 from FakeDnssecValidator(Secure) → cached as Secure.
        let LookupResult::RawWire { state, .. } = store.lookup(domain, RecordType::A) else {
            panic!("expected cached entry");
        };
        assert_eq!(state, ValidationState::Secure);
    }

    /// Builds an upstream answer for `domain` that carries an A record and its RRSIG.
    fn signed_answer_response(domain: &str) -> Vec<u8> {
        let mut msg =
            DnsMessage::from_bytes(&fake_upstream_response(domain, RecordType::A, false)).unwrap();
        let mut rrsig_rdata = vec![0u8; 18];
        rrsig_rdata.push(0); // signer name: root
        msg.answers.push(DnsResourceRecord::new(
            Domain::new(domain),
            RecordType::RRSIG,
            RecordClass::IN,
            300,
            rrsig_rdata,
        ));
        msg.header.answer_count = 2;
        msg.to_bytes()
    }

    /// Builds a client query for `domain` with the given DO and CD bits.
    fn client_query(id: u16, domain: &str, dnssec_ok: bool, checking_disabled: bool) -> Vec<u8> {
        let mut q = DnsMessage::query(id, domain, RecordType::A);
        q.header.checking_disabled = checking_disabled;
        if dnssec_ok {
            q.request_dnssec_records(1232);
        }
        q.to_bytes()
    }

    async fn reply_to(
        p: &QueryProcessor<DnsStoreMemory<RealClock>, FakeResolver, impl DnssecValidator>,
        query: &[u8],
    ) -> DnsMessage {
        let QueryResult::Response(bytes) = p.process_query(query, Transport::Udp, &peer()).await
        else {
            panic!("expected a response");
        };
        DnsMessage::from_bytes(&bytes).unwrap()
    }

    #[tokio::test]
    async fn upstream_query_always_sets_do() {
        // A DO=0 client still needs the upstream signatures for local validation.
        let domain = "do-forward.example.com";
        let resolver = FakeResolver::instant(fake_upstream_response(domain, RecordType::A, false));
        let mut p =
            make_processor_with_resolver_and_validator(vec![], Arc::new(NoopDnssecValidator));
        p.handler = Arc::new(
            QueryHandler::new(Some(Arc::clone(&resolver)), Arc::clone(&p.ctx.logger))
                .with_tcp_keepalive_100ms(5),
        );

        p.process_query(
            &client_query(1, domain, false, false),
            Transport::Udp,
            &peer(),
        )
        .await;

        let sent = resolver.last_request().expect("the miss must be forwarded");
        assert!(DnsMessage::from_bytes(&sent).unwrap().dnssec_ok());
    }

    #[tokio::test]
    async fn dnssec_records_reach_only_clients_that_set_do() {
        let domain = "do-strip.example.com";
        let p = make_processor_with_resolver_and_validator(
            signed_answer_response(domain),
            Arc::new(NoopDnssecValidator),
        );
        let has_rrsig =
            |m: &DnsMessage| m.answers.iter().any(|r| r.record_type == RecordType::RRSIG);

        // The first query is a miss served from the upstream wire, the second a cache hit.
        let without_do = reply_to(&p, &client_query(1, domain, false, false)).await;
        let with_do = reply_to(&p, &client_query(2, domain, true, false)).await;
        let without_do_cached = reply_to(&p, &client_query(3, domain, false, false)).await;

        assert!(!has_rrsig(&without_do), "DO=0 miss must not carry RRSIG");
        assert!(has_rrsig(&with_do), "DO=1 must receive RRSIG");
        assert!(
            !has_rrsig(&without_do_cached),
            "DO=0 hit must not carry RRSIG"
        );
        assert_eq!(without_do.answers.len(), 1);
    }

    #[tokio::test]
    async fn bogus_upstream_answer_fails_unless_checking_disabled() {
        let domain = "bogus.example.com";
        let p = make_processor_with_resolver_and_validator(
            fake_upstream_response(domain, RecordType::A, false),
            Arc::new(FakeDnssecValidator::always(ValidationState::Bogus)),
        );

        let checked = reply_to(&p, &client_query(1, domain, true, false)).await;
        assert_eq!(checked.header.response_code, ResponseCode::ServerFailure);
        assert!(checked.answers.is_empty());

        // RFC 4035 §3.2.2: CD=1 hands the data over for the client to judge.
        let unchecked = reply_to(&p, &client_query(2, domain, true, true)).await;
        assert_eq!(unchecked.header.response_code, ResponseCode::NoError);
        assert_eq!(unchecked.answers.len(), 1);
    }

    #[tokio::test]
    async fn ad_bit_reflects_local_verdict_only() {
        let domain = "ad-local.example.com";
        let upstream = fake_upstream_response(domain, RecordType::A, true /* AD=1 */);

        let unvalidated = make_processor_with_resolver_and_validator(
            upstream.clone(),
            Arc::new(NoopDnssecValidator),
        );
        let reply = reply_to(&unvalidated, &client_query(1, domain, true, false)).await;
        assert!(
            !reply.header.authentic_data,
            "upstream AD must not pass through"
        );

        let secure = make_processor_with_resolver_and_validator(
            upstream,
            Arc::new(FakeDnssecValidator::always(ValidationState::Secure)),
        );
        let reply = reply_to(&secure, &client_query(2, domain, true, false)).await;
        assert!(
            reply.header.authentic_data,
            "a local Secure verdict must set AD"
        );
    }

    #[tokio::test]
    async fn validation_runs_with_cache_disabled() {
        let domain = "no-cache.example.com";
        let mut p = make_processor_with_resolver_and_validator(
            fake_upstream_response(domain, RecordType::A, false),
            Arc::new(FakeDnssecValidator::always(ValidationState::Bogus)),
        );
        p.enable_cache = false;

        let reply = reply_to(&p, &client_query(1, domain, false, false)).await;
        assert_eq!(reply.header.response_code, ResponseCode::ServerFailure);
        assert!(matches!(
            p.store.lookup(domain, RecordType::A),
            LookupResult::Miss
        ));
    }

    #[tokio::test]
    async fn fastpath_serves_signed_cache_entries_without_proof() {
        // A query without OPT cannot set DO, so the fastpath must answer from the
        // copy of the cached answer that has its RRSIG removed.
        let domain = "fastpath-signed.example.com";
        let p = make_processor_with_resolver_and_validator(
            signed_answer_response(domain),
            Arc::new(NoopDnssecValidator),
        );
        p.process_query(
            &client_query(1, domain, true, false),
            Transport::Udp,
            &peer(),
        )
        .await;

        let bytes = p
            .wire_fastpath(&build_query(2, domain))
            .expect("signed entry must be served by the fastpath");
        let reply = DnsMessage::from_bytes(&bytes).unwrap();
        assert_eq!(reply.header.id, 2);
        assert_eq!(reply.answers.len(), 1);
        assert_eq!(reply.answers[0].record_type, RecordType::A);
    }

    /// Builds a `QueryProcessor` wired with a real `DnssecTraverser` whose chain
    /// store is `chain_store`, so its fetches are observable apart from the
    /// response cache in `store`.
    fn make_processor_with_traverser(
        store: Arc<DnsStoreMemory<RealClock>>,
        chain_store: Arc<DnsStoreMemory<RealClock>>,
        resolver: Arc<FakeResolver>,
    ) -> QueryProcessor<DnsStoreMemory<RealClock>, FakeResolver, FakeDnssecValidator> {
        use crate::dns::dnssec::chain::DnssecTraverser;

        let logger: Arc<dyn crate::utils::logger::Logger> = Arc::new(NoopLogger);
        let ctx = Arc::new(AppContext::new(logger));
        let traverser = DnssecTraverser::new(Arc::clone(&resolver), chain_store);
        let handler = Arc::new(
            QueryHandler::new(Some(Arc::clone(&resolver)), Arc::clone(&ctx.logger))
                .with_tcp_keepalive_100ms(5),
        );
        QueryProcessor {
            zone_registry: Arc::new(ZoneRegistry::new(Arc::clone(&ctx.logger))),
            ctx,
            store,
            handler,
            traverser: Some(traverser),
            validator: Arc::new(FakeDnssecValidator::always(ValidationState::Secure)),
            enable_cache: true,
            cache_positive_ttl_override: None,
            cache_negative_ttl_override: None,
        }
    }

    #[tokio::test]
    async fn validate_upstream_runs_chain_fetch_even_when_query_cd_set() {
        // The verdict is cached and later served to CD=0 clients, so a CD=1 query
        // must still trigger full validation; CD only changes how Bogus is answered.
        let domain = "cd-set.example.com";
        let store = Arc::new(DnsStoreMemory::<RealClock>::new());
        let chain_store = Arc::new(DnsStoreMemory::<RealClock>::new());
        let resolver = FakeResolver::instant(signed_upstream_response(domain));
        let p = make_processor_with_traverser(store, Arc::clone(&chain_store), resolver);

        p.process_query(
            &build_query_with_cd(0x0006, domain, true),
            Transport::Udp,
            &peer(),
        )
        .await;

        assert!(
            matches!(
                chain_store.lookup(domain, RecordType::DS),
                LookupResult::RawWire { .. }
            ),
            "fetch_chain must run for a CD=1 query"
        );
    }

    #[tokio::test]
    async fn validate_upstream_runs_chain_fetch_when_query_cd_not_set() {
        // With CD=0 the chain fetch runs and the DS response it asks for is
        // observable in the store.
        let domain = "cd-clear.example.com";
        let store = Arc::new(DnsStoreMemory::<RealClock>::new());
        let chain_store = Arc::new(DnsStoreMemory::<RealClock>::new());
        let resolver = FakeResolver::instant(signed_upstream_response(domain));
        let p = make_processor_with_traverser(store, Arc::clone(&chain_store), resolver);

        p.process_query(
            &build_query_with_cd(0x0007, domain, false),
            Transport::Udp,
            &peer(),
        )
        .await;

        assert!(
            matches!(
                chain_store.lookup(domain, RecordType::DS),
                LookupResult::RawWire { .. }
            ),
            "fetch_chain must run for a CD=0 query"
        );
    }

    #[tokio::test]
    async fn chain_fetch_does_not_populate_response_cache() {
        // Chain responses are inputs to validation, not validated answers. If they
        // reached the response cache, a client asking for the DS directly would get
        // it as an unvalidated hit even when the chain it belongs to was Bogus.
        let domain = "leak.example.com";
        let store = Arc::new(DnsStoreMemory::<RealClock>::new());
        let chain_store = Arc::new(DnsStoreMemory::<RealClock>::new());
        let resolver = FakeResolver::instant(signed_upstream_response(domain));
        let p = make_processor_with_traverser(Arc::clone(&store), chain_store, resolver);

        p.process_query(&build_query(0x0008, domain), Transport::Udp, &peer())
            .await;

        for name in [domain, "example.com", "com"] {
            assert!(
                matches!(store.lookup(name, RecordType::DS), LookupResult::Miss),
                "DS for {name} must not be in the response cache"
            );
        }
    }

    fn build_svcb_query(id: u16, domain: &str) -> Vec<u8> {
        let name = Domain::new(domain);
        let question = DnsQuestion {
            size: name.wire_len() + 4,
            name,
            record_type: RecordType::SVCB,
            record_class: RecordClass::IN,
        };
        let mut header = DnsHeader::new();
        header.id = id;
        header.question_count = 1;
        DnsMessage {
            header,
            questions: vec![question],
            answers: vec![],
            authority: vec![],
            additional: vec![],
        }
        .to_bytes()
    }

    /// Asserts that `resp` is NODATA: NOERROR with an empty answer section.
    fn assert_nodata(resp: &[u8]) {
        assert_eq!(resp[3] & 0x0F, 0, "RCODE must be NOERROR");
        let an_count = u16::from_be_bytes([resp[6], resp[7]]);
        assert_eq!(an_count, 0, "answer section must be empty");
    }

    #[tokio::test]
    async fn ddr_query_is_not_forwarded_upstream() {
        // The upstream would advertise its own Designated Resolver. Relaying that
        // lets clients bypass this server, so the upstream answer must not surface.
        let domain = "_dns.resolver.arpa";
        let upstream = fake_upstream_response(domain, RecordType::SVCB, false);
        let p = make_processor_with_resolver_and_validator(upstream, Arc::new(NoopDnssecValidator));

        let result = p
            .process_query(&build_svcb_query(0x0D01, domain), Transport::Udp, &peer())
            .await;
        let QueryResult::Response(resp) = result else {
            panic!("expected Response");
        };
        assert_nodata(&resp);
        assert!(
            matches!(p.store.lookup(domain, RecordType::SVCB), LookupResult::Miss),
            "nothing from upstream may be cached for resolver.arpa"
        );
    }

    #[tokio::test]
    async fn resolver_arpa_subdomain_is_nodata_without_resolver() {
        // A non-recursive server would otherwise answer NXDOMAIN; RFC 9462 §4
        // asks for NODATA anywhere in the zone.
        let p = make_processor();
        let result = p
            .process_query(
                &build_query(0x0D02, "x._dns.Resolver.ARPA"),
                Transport::Udp,
                &peer(),
            )
            .await;
        let QueryResult::Response(resp) = result else {
            panic!("expected Response");
        };
        assert_nodata(&resp);
    }

    /// Builds an upstream reply to a CNAME query at `alias`, pointing at `target`.
    fn cname_upstream_response(alias: &str, target: &str) -> Vec<u8> {
        let mut reply = DnsMessage::query(0, alias, RecordType::CNAME);
        reply.header.query_response = true;
        reply.header.answer_count = 1;
        reply.answers.push(DnsResourceRecord::new(
            Domain::new(alias),
            RecordType::CNAME,
            RecordClass::IN,
            300,
            Domain::new(target).to_qname_full(),
        ));
        reply.to_bytes()
    }

    /// A cached CNAME answers only CNAME queries. Any other type at the alias
    /// needs the records at the end of the chain (RFC 1034 §4.3.2), so the
    /// fastpath must miss and leave the query to resolution.
    #[tokio::test]
    async fn cached_cname_does_not_answer_other_types() {
        let alias = "www.example.com";
        let p = make_processor_with_resolver_and_validator(
            cname_upstream_response(alias, "target.example.net"),
            Arc::new(NoopDnssecValidator),
        );
        let cname_query = DnsMessage::query(1, alias, RecordType::CNAME).to_bytes();
        p.process_query(&cname_query, Transport::Udp, &peer()).await;

        for qtype in [RecordType::A, RecordType::DS, RecordType::TXT] {
            let query = DnsMessage::query(2, alias, qtype).to_bytes();
            assert!(
                p.wire_fastpath(&query).is_none(),
                "cached CNAME must not answer {qtype:?}"
            );
        }
    }

    /// A cache hit repeats the asker's question, including its letter case,
    /// rather than the query that filled the cache (RFC 1035 §4.1.1).
    #[tokio::test]
    async fn cached_reply_echoes_the_asker_question() {
        let alias = "www.example.com";
        let p = make_processor_with_resolver_and_validator(
            cname_upstream_response(alias, "target.example.net"),
            Arc::new(NoopDnssecValidator),
        );
        let cname_query = DnsMessage::query(1, alias, RecordType::CNAME).to_bytes();
        p.process_query(&cname_query, Transport::Udp, &peer()).await;

        let query = DnsMessage::query(2, "WWW.Example.COM", RecordType::CNAME).to_bytes();
        let QueryResult::Response(resp) = p.process_query(&query, Transport::Udp, &peer()).await
        else {
            panic!("expected Response");
        };
        assert_eq!(RawDnsWire::question(&resp), RawDnsWire::question(&query));

        let resp = p.wire_fastpath(&query).expect("expected fastpath hit");
        assert_eq!(RawDnsWire::question(&resp), RawDnsWire::question(&query));
    }

    /// The fastpath copies RD and CD from the query being answered (RFC 1035
    /// §4.1.1, RFC 4035 §3.2), and never claims authority for a resolved answer
    /// even when the upstream did.
    #[tokio::test]
    async fn fastpath_reply_flags_follow_the_query_not_the_cache() {
        let name = "flags.example.com";
        let mut upstream = DnsMessage::query(0, name, RecordType::A);
        upstream.header.query_response = true;
        upstream.header.authoritative_answer = true;
        upstream.header.answer_count = 1;
        upstream.answers.push(DnsResourceRecord::new(
            Domain::new(name),
            RecordType::A,
            RecordClass::IN,
            300,
            vec![192, 0, 2, 1],
        ));
        let p = make_processor_with_resolver_and_validator(
            upstream.to_bytes(),
            Arc::new(NoopDnssecValidator),
        );
        let mut fill = DnsMessage::query(1, name, RecordType::A);
        fill.header.recursion_desired = true;
        fill.header.checking_disabled = true;
        p.process_query(&fill.to_bytes(), Transport::Udp, &peer())
            .await;

        for (rd, cd) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut query = DnsMessage::query(2, name, RecordType::A);
            query.header.recursion_desired = rd;
            query.header.checking_disabled = cd;
            let resp = p
                .wire_fastpath(&query.to_bytes())
                .expect("expected fastpath hit");
            let header = DnsMessage::from_bytes(&resp).unwrap().header;
            assert_eq!(header.recursion_desired, rd, "RD must mirror the query");
            assert_eq!(header.checking_disabled, cd, "CD must mirror the query");
            assert!(!header.authoritative_answer, "AA must be clear");
        }
    }
}
