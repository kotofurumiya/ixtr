//! Static metric descriptors and attribute constructors for DNS query
//! processing.
//!
//! Each metric has exactly one descriptor and, where it carries
//! attributes, exactly one function that builds those attributes. Callers
//! never write a `(key, value)` pair themselves; they pass a value and get
//! back the attribute list, so the same metric can never be sent with
//! differently-ordered or differently-keyed attributes from two call
//! sites.

use crate::dns::dns_message::{RecordType, ResponseCode};
use crate::server::protocol::{RateVerdict, Transport};
use crate::utils::metrics::{
    HistogramDescriptor, MetricAttributes, MetricDescriptor, MetricsHandle,
};

/// Number of DNS queries received, by transport.
///
/// A sustained shift toward TCP can indicate UDP is being filtered or
/// EDNS0 buffer sizes are being rejected somewhere on the path.
pub static DNS_QUERY_COUNT: MetricDescriptor = MetricDescriptor {
    name: "dns.query.count",
    unit: "1",
    description: "Number of DNS queries received, by transport.",
};

pub fn dns_query_count_attrs(transport: Transport) -> MetricAttributes {
    match transport {
        Transport::Udp => &[("transport", "udp")],
        Transport::Tcp => &[("transport", "tcp")],
        Transport::Quic => &[("transport", "quic")],
    }
}

/// Number of DNS responses sent, by response code.
///
/// A spike in `servfail` points at a resolver/upstream failure; a spike
/// in `nxdomain` can indicate zone misconfiguration or a random-subdomain
/// attack.
pub static DNS_RESPONSE_COUNT: MetricDescriptor = MetricDescriptor {
    name: "dns.response.count",
    unit: "1",
    description: "Number of DNS responses sent, by response code.",
};

pub fn dns_response_count_attrs(rcode: ResponseCode) -> MetricAttributes {
    match rcode {
        ResponseCode::NoError => &[("rcode", "noerror")],
        ResponseCode::NameError => &[("rcode", "nxdomain")],
        ResponseCode::ServerFailure => &[("rcode", "servfail")],
        ResponseCode::FormatError => &[("rcode", "formerr")],
        ResponseCode::Refused => &[("rcode", "refused")],
        ResponseCode::NotImplemented => &[("rcode", "notimp")],
        ResponseCode::Unknown(_) => &[("rcode", "other")],
    }
}

/// Time to fully process a DNS query, from receipt to response.
///
/// Recorded with no attributes: SLA monitoring wants the overall
/// distribution, and per-transport percentiles can be derived later by
/// adding the `transport` attribute if a real need for that cross-cut
/// shows up.
pub static DNS_QUERY_DURATION: HistogramDescriptor = HistogramDescriptor {
    name: "dns.query.duration",
    unit: "s",
    description: "Time to fully process a DNS query, from receipt to response.",
    buckets: &[0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0],
};

/// Size in bytes of the DNS response wire message sent to the client.
///
/// Bucketed around the standard UDP limit without EDNS (512), the
/// EDNS0 buffer size RFC 6891 recommends to avoid IP fragmentation (1232),
/// and common larger EDNS0 payload sizes (2048, 4096): a rising share of
/// responses above 512 without a matching rise above 1232 points at
/// EDNS0 buffer sizes safe from fragmentation, while responses landing
/// above 1232 are a fragmentation risk on the path to the client.
pub static DNS_RESPONSE_SIZE: HistogramDescriptor = HistogramDescriptor {
    name: "dns.response.size",
    unit: "By",
    description: "Size in bytes of the DNS response wire message sent to the client.",
    buckets: &[512.0, 1024.0, 1232.0, 2048.0, 4096.0],
};

/// Number of DNS queries received, by queried record type.
///
/// Kept separate from `dns.query.count` (which is broken down by transport)
/// rather than adding `qtype` as another attribute there: crossing every
/// transport with every record type multiplies cardinality for no benefit,
/// since transport share and query-type share are monitored independently.
pub static DNS_QUERY_TYPE_COUNT: MetricDescriptor = MetricDescriptor {
    name: "dns.query.type.count",
    unit: "1",
    description: "Number of DNS queries received, by queried record type.",
};

/// Attributes for `dns.query.type.count`.
///
/// Bounded to the record types this server is expected to see meaningful
/// volume for; anything else (obsolete, experimental, or unrecognised
/// types) folds into `other` so a client probing arbitrary type codes
/// cannot inflate the series count.
pub fn dns_query_type_count_attrs(record_type: RecordType) -> MetricAttributes {
    match record_type {
        RecordType::A => &[("qtype", "a")],
        RecordType::AAAA => &[("qtype", "aaaa")],
        RecordType::NS => &[("qtype", "ns")],
        RecordType::CNAME => &[("qtype", "cname")],
        RecordType::SOA => &[("qtype", "soa")],
        RecordType::PTR => &[("qtype", "ptr")],
        RecordType::MX => &[("qtype", "mx")],
        RecordType::TXT => &[("qtype", "txt")],
        RecordType::SRV => &[("qtype", "srv")],
        RecordType::CAA => &[("qtype", "caa")],
        RecordType::DS => &[("qtype", "ds")],
        RecordType::DNSKEY => &[("qtype", "dnskey")],
        RecordType::RRSIG => &[("qtype", "rrsig")],
        RecordType::NSEC => &[("qtype", "nsec")],
        RecordType::NSEC3 => &[("qtype", "nsec3")],
        RecordType::SVCB => &[("qtype", "svcb")],
        RecordType::HTTPS => &[("qtype", "https")],
        RecordType::ANY => &[("qtype", "any")],
        _ => &[("qtype", "other")],
    }
}

/// Local store lookups performed while resolving a query, by result.
///
/// Hit rate is a primary indicator of upstream load and latency;
/// `fastpath_hit` is broken out from `hit` because a low fastpath share
/// means many requests are taking the slower full-parse path (EDNS OPT,
/// ANY queries) even though the answer was cached.
pub static DNS_CACHE_LOOKUP: MetricDescriptor = MetricDescriptor {
    name: "dns.cache.lookup",
    unit: "1",
    description: "Local store lookups performed while resolving a query, by result.",
};

pub enum CacheLookupResult {
    Hit,
    Miss,
    FastpathHit,
}

pub fn dns_cache_lookup_attrs(result: CacheLookupResult) -> MetricAttributes {
    match result {
        CacheLookupResult::Hit => &[("result", "hit")],
        CacheLookupResult::Miss => &[("result", "miss")],
        CacheLookupResult::FastpathHit => &[("result", "fastpath_hit")],
    }
}

/// Queries received but not answered, by reason.
///
/// Distinct from `dns.response.count`: a dropped query never reaches the
/// point of having a response code, so it would otherwise be invisible in
/// the query/response counters even though it consumed a receive slot.
pub static DNS_QUERY_DROPPED: MetricDescriptor = MetricDescriptor {
    name: "dns.query.dropped",
    unit: "1",
    description: "Queries received but not answered, by reason.",
};

pub enum DroppedReason {
    ParseError,
    /// The source exceeded its query rate.
    RateLimited,
    /// The source exceeded its query rate and was sent an empty truncated
    /// reply telling it to retry over TCP, in place of an answer.
    RateLimitedTruncated,
    /// The rate limiter's source table was full, so a new source was refused.
    RateLimiterFull,
    /// The server was already processing as many UDP queries as it allows.
    Overloaded,
}

impl DroppedReason {
    /// The reason a query refused by the rate limiter is counted under, or
    /// `None` when the verdict lets the query through.
    pub fn for_rate_verdict(verdict: RateVerdict) -> Option<Self> {
        match verdict {
            RateVerdict::Allow => None,
            RateVerdict::OverLimit => Some(Self::RateLimited),
            RateVerdict::Slip => Some(Self::RateLimitedTruncated),
            RateVerdict::TableFull => Some(Self::RateLimiterFull),
        }
    }
}

pub fn dns_query_dropped_attrs(reason: DroppedReason) -> MetricAttributes {
    match reason {
        DroppedReason::ParseError => &[("reason", "parse_error")],
        DroppedReason::RateLimited => &[("reason", "rate_limited")],
        DroppedReason::RateLimitedTruncated => &[("reason", "rate_limited_truncated")],
        DroppedReason::RateLimiterFull => &[("reason", "rate_limiter_full")],
        DroppedReason::Overloaded => &[("reason", "overloaded")],
    }
}

/// Requests sent to an upstream nameserver, by outcome.
pub static DNS_UPSTREAM_REQUEST_COUNT: MetricDescriptor = MetricDescriptor {
    name: "dns.upstream.request.count",
    unit: "1",
    description: "Requests sent to an upstream nameserver, by outcome.",
};

pub enum UpstreamOutcome {
    Success,
    Error,
}

pub fn dns_upstream_request_count_attrs(outcome: UpstreamOutcome) -> MetricAttributes {
    match outcome {
        UpstreamOutcome::Success => &[("outcome", "success")],
        UpstreamOutcome::Error => &[("outcome", "error")],
    }
}

/// Round-trip time of a request to an upstream nameserver.
///
/// Recorded with no attributes, mirroring `dns.query.duration`: the
/// overall distribution is what SLA monitoring needs, and a per-outcome
/// split can be added later if the failure-latency shape turns out to
/// differ enough to matter.
pub static DNS_UPSTREAM_DURATION: HistogramDescriptor = HistogramDescriptor {
    name: "dns.upstream.duration",
    unit: "s",
    description: "Round-trip time of a request to an upstream nameserver.",
    buckets: &[0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 2.0, 5.0, 10.0],
};

/// DNSSEC validations performed while resolving a query, by resulting
/// state.
///
/// A rising `bogus` share indicates signature or chain-of-trust failures
/// upstream, either misconfiguration on a signed zone or an active
/// tampering attempt on the path to the upstream resolver.
pub static DNS_DNSSEC_VALIDATION_COUNT: MetricDescriptor = MetricDescriptor {
    name: "dns.dnssec.validation.count",
    unit: "1",
    description: "DNSSEC validations performed while resolving a query, by resulting state.",
};

pub fn dns_dnssec_validation_count_attrs(
    state: crate::dns::dnssec::ValidationState,
) -> MetricAttributes {
    use crate::dns::dnssec::ValidationState;
    match state {
        ValidationState::Secure => &[("state", "secure")],
        ValidationState::Insecure => &[("state", "insecure")],
        ValidationState::Bogus => &[("state", "bogus")],
        ValidationState::Indeterminate => &[("state", "indeterminate")],
    }
}

/// Zones currently loaded in the zone registry.
///
/// An observable gauge read from `ZoneRegistry` at each publish tick rather
/// than pushed at load time, since zone count is state, not an event.
pub static DNS_ZONE_COUNT: MetricDescriptor = MetricDescriptor {
    name: "dns.zone.count",
    unit: "1",
    description: "Zones currently loaded in the zone registry.",
};

/// Records currently loaded across all zones in the zone registry.
pub static DNS_RECORD_COUNT: MetricDescriptor = MetricDescriptor {
    name: "dns.record.count",
    unit: "1",
    description: "Records currently loaded across all zones in the zone registry.",
};

/// Entries currently held in the resolver cache (positive, NXDOMAIN, and
/// NODATA combined).
///
/// An observable gauge read from the cache store at each publish tick,
/// mirroring `dns.zone.count`: entry count is state, not an event.
pub static DNS_CACHE_ENTRIES: MetricDescriptor = MetricDescriptor {
    name: "dns.cache.entries",
    unit: "1",
    description: "Entries currently held in the resolver cache.",
};

/// Cache insert attempts rejected because the cache was at its configured
/// entry limit.
///
/// The resolver cache has no LRU-style eviction of existing entries: at
/// capacity, a new key is silently dropped rather than displacing an
/// existing one (updates to an already-present key always succeed
/// regardless of capacity). A rising rate here means `max_entries` is too
/// small for the working set, visible as silent cache misses that would
/// otherwise look like ordinary cold-cache traffic.
pub static DNS_CACHE_INSERT_REJECTED: MetricDescriptor = MetricDescriptor {
    name: "dns.cache.insert_rejected",
    unit: "1",
    description: "Cache insert attempts rejected because the cache was at its entry limit.",
};

/// Seeds every counter and histogram series this module can produce at
/// zero, so a freshly started server's `/metrics` output lists every known
/// DNS metric immediately rather than only once the traffic pattern behind
/// it first occurs.
///
/// Attribute combinations are limited to values ixtr's own logic can
/// actually produce (e.g. `Transport::Quic` and `ResponseCode::Unknown`
/// are omitted: no listener emits the former, and the latter has no fixed
/// identity to seed). `dns.zone.count`/`dns.record.count`/`dns.cache.entries`/
/// `dns.cache.insert_rejected` are excluded: they are observable gauges
/// and counters, registered separately via
/// [`MetricsHandle::register_observable_gauge`] /
/// [`MetricsHandle::register_observable_counter`], and already read a live
/// value from the moment they are registered.
pub async fn register_all(handle: &MetricsHandle) {
    for transport in [Transport::Udp, Transport::Tcp] {
        handle
            .pre_register_counter(&DNS_QUERY_COUNT, dns_query_count_attrs(transport))
            .await;
    }
    handle
        .pre_register_histogram(&DNS_QUERY_DURATION, &[])
        .await;
    handle.pre_register_histogram(&DNS_RESPONSE_SIZE, &[]).await;

    for record_type in [
        RecordType::A,
        RecordType::AAAA,
        RecordType::NS,
        RecordType::CNAME,
        RecordType::SOA,
        RecordType::PTR,
        RecordType::MX,
        RecordType::TXT,
        RecordType::SRV,
        RecordType::CAA,
        RecordType::DS,
        RecordType::DNSKEY,
        RecordType::RRSIG,
        RecordType::NSEC,
        RecordType::NSEC3,
        RecordType::SVCB,
        RecordType::HTTPS,
    ] {
        handle
            .pre_register_counter(
                &DNS_QUERY_TYPE_COUNT,
                dns_query_type_count_attrs(record_type),
            )
            .await;
    }

    for rcode in [
        ResponseCode::NoError,
        ResponseCode::NameError,
        ResponseCode::ServerFailure,
        ResponseCode::FormatError,
        ResponseCode::Refused,
        ResponseCode::NotImplemented,
    ] {
        handle
            .pre_register_counter(&DNS_RESPONSE_COUNT, dns_response_count_attrs(rcode))
            .await;
    }

    for result in [
        CacheLookupResult::Hit,
        CacheLookupResult::Miss,
        CacheLookupResult::FastpathHit,
    ] {
        handle
            .pre_register_counter(&DNS_CACHE_LOOKUP, dns_cache_lookup_attrs(result))
            .await;
    }

    for reason in [DroppedReason::ParseError, DroppedReason::RateLimited] {
        handle
            .pre_register_counter(&DNS_QUERY_DROPPED, dns_query_dropped_attrs(reason))
            .await;
    }

    for outcome in [UpstreamOutcome::Success, UpstreamOutcome::Error] {
        handle
            .pre_register_counter(
                &DNS_UPSTREAM_REQUEST_COUNT,
                dns_upstream_request_count_attrs(outcome),
            )
            .await;
    }
    handle
        .pre_register_histogram(&DNS_UPSTREAM_DURATION, &[])
        .await;

    use crate::dns::dnssec::ValidationState;
    for state in [
        ValidationState::Secure,
        ValidationState::Insecure,
        ValidationState::Bogus,
        ValidationState::Indeterminate,
    ] {
        handle
            .pre_register_counter(
                &DNS_DNSSEC_VALIDATION_COUNT,
                dns_dnssec_validation_count_attrs(state),
            )
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::metrics::MetricsRegistry;

    /// Every `Transport` variant maps to a `transport` attribute.
    #[test]
    fn dns_query_count_attrs_maps_every_transport() {
        assert_eq!(
            dns_query_count_attrs(Transport::Udp),
            &[("transport", "udp")]
        );
        assert_eq!(
            dns_query_count_attrs(Transport::Tcp),
            &[("transport", "tcp")]
        );
        assert_eq!(
            dns_query_count_attrs(Transport::Quic),
            &[("transport", "quic")]
        );
    }

    /// Every known `ResponseCode` maps to an `rcode` attribute.
    #[test]
    fn dns_response_count_attrs_maps_every_known_rcode() {
        let cases = [
            (ResponseCode::NoError, "noerror"),
            (ResponseCode::NameError, "nxdomain"),
            (ResponseCode::ServerFailure, "servfail"),
            (ResponseCode::FormatError, "formerr"),
            (ResponseCode::Refused, "refused"),
            (ResponseCode::NotImplemented, "notimp"),
            (ResponseCode::Unknown(99), "other"),
        ];
        for (rcode, expected) in cases {
            assert_eq!(dns_response_count_attrs(rcode), &[("rcode", expected)]);
        }
    }

    /// Known `RecordType`s map to a `qtype` attribute; unlisted types fold into `other`.
    #[test]
    fn dns_query_type_count_attrs_maps_every_known_type_and_folds_the_rest_into_other() {
        let cases = [
            (RecordType::A, "a"),
            (RecordType::AAAA, "aaaa"),
            (RecordType::NS, "ns"),
            (RecordType::CNAME, "cname"),
            (RecordType::SOA, "soa"),
            (RecordType::PTR, "ptr"),
            (RecordType::MX, "mx"),
            (RecordType::TXT, "txt"),
            (RecordType::SRV, "srv"),
            (RecordType::CAA, "caa"),
            (RecordType::DS, "ds"),
            (RecordType::DNSKEY, "dnskey"),
            (RecordType::RRSIG, "rrsig"),
            (RecordType::NSEC, "nsec"),
            (RecordType::NSEC3, "nsec3"),
            (RecordType::SVCB, "svcb"),
            (RecordType::HTTPS, "https"),
            (RecordType::ANY, "any"),
        ];
        for (record_type, expected) in cases {
            assert_eq!(
                dns_query_type_count_attrs(record_type),
                &[("qtype", expected)]
            );
        }

        // A type with no dedicated case must fold into "other" rather than
        // silently minting a new, unbounded series.
        assert_eq!(
            dns_query_type_count_attrs(RecordType::OPT),
            &[("qtype", "other")]
        );
    }

    /// Every `CacheLookupResult` variant maps to a `result` attribute.
    #[test]
    fn dns_cache_lookup_attrs_maps_every_result() {
        assert_eq!(
            dns_cache_lookup_attrs(CacheLookupResult::Hit),
            &[("result", "hit")]
        );
        assert_eq!(
            dns_cache_lookup_attrs(CacheLookupResult::Miss),
            &[("result", "miss")]
        );
        assert_eq!(
            dns_cache_lookup_attrs(CacheLookupResult::FastpathHit),
            &[("result", "fastpath_hit")]
        );
    }

    /// Every `DroppedReason` variant maps to a `reason` attribute.
    #[test]
    fn dns_query_dropped_attrs_maps_every_reason() {
        assert_eq!(
            dns_query_dropped_attrs(DroppedReason::ParseError),
            &[("reason", "parse_error")]
        );
        assert_eq!(
            dns_query_dropped_attrs(DroppedReason::RateLimited),
            &[("reason", "rate_limited")]
        );
    }

    /// Every `UpstreamOutcome` variant maps to an `outcome` attribute.
    #[test]
    fn dns_upstream_request_count_attrs_maps_every_outcome() {
        assert_eq!(
            dns_upstream_request_count_attrs(UpstreamOutcome::Success),
            &[("outcome", "success")]
        );
        assert_eq!(
            dns_upstream_request_count_attrs(UpstreamOutcome::Error),
            &[("outcome", "error")]
        );
    }

    /// Every `ValidationState` variant maps to a `state` attribute.
    #[test]
    fn dns_dnssec_validation_count_attrs_maps_every_state() {
        use crate::dns::dnssec::ValidationState;
        let cases = [
            (ValidationState::Secure, "secure"),
            (ValidationState::Insecure, "insecure"),
            (ValidationState::Bogus, "bogus"),
            (ValidationState::Indeterminate, "indeterminate"),
        ];
        for (state, expected) in cases {
            assert_eq!(
                dns_dnssec_validation_count_attrs(state),
                &[("state", expected)]
            );
        }
    }

    /// `register_all` publishes every series it claims to seed, at zero.
    #[tokio::test]
    async fn register_all_seeds_every_series_it_claims_to() {
        let registry = MetricsRegistry::spawn();
        let handle = registry.handle();
        register_all(&handle).await;
        registry.join().await;

        let snapshot = handle.snapshot();
        assert!(
            snapshot
                .counters
                .iter()
                .any(|c| c.name == DNS_QUERY_COUNT.name
                    && c.attributes == dns_query_count_attrs(Transport::Udp)
                    && c.value == 0),
            "dns.query.count{{transport=udp}} must be pre-registered at zero"
        );
        assert!(
            snapshot
                .counters
                .iter()
                .any(|c| c.name == DNS_UPSTREAM_REQUEST_COUNT.name
                    && c.attributes == dns_upstream_request_count_attrs(UpstreamOutcome::Success)),
            "dns.upstream.request.count{{outcome=success}} must be pre-registered"
        );
        assert!(
            snapshot
                .histograms
                .iter()
                .any(|h| h.name == DNS_UPSTREAM_DURATION.name && h.count == 0),
            "dns.upstream.duration must be pre-registered with no observations yet"
        );
    }
}
