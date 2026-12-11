//! RFC compliance tests: verify that the server's responses conform to relevant
//! DNS protocol standards.
//!
//! Each sub-module targets a specific RFC clause so that regressions can be
//! traced back to the exact specification.  Related but distinct aspects of the
//! same RFC are intentionally split into separate files.
//!
//! ## Implemented sub-modules
//!
//! ### RFC 1034
//! - dns_rfc1034_cname_chaining   -- CNAME chasing (§3.6.2)
//! - dns_rfc1034_referral         -- NS delegation (§4.3.2, partial)
//!
//! ### RFC 1035
//! - dns_rfc1035_header_fields    -- ID, QR, RD, opcode, RA (§4.1.1)
//! - dns_rfc1035_tcp_framing      -- TCP length-prefix framing (§4.2.2)
//! - dns_rfc1035_message_format: QDCOUNT (§4.1.1, RFC 9619), QR rejection, opcode, echoed question (§4.1)
//! - dns_rfc1035_udp_message_size -- 512-byte limit, TC bit, EDNS size override (§4.2.1)
//! - dns_rfc1035_nxdomain_behavior -- NXDOMAIN semantics (§4.3.1)
//! - dns_rfc1035_query_class: classes other than IN are not answered from IN data (§3.2.4)
//!
//! ### RFC 1123
//! - dns_rfc1123_hostname_requirements -- digit/underscore labels (§2.1)
//!
//! ### RFC 2181
//! - dns_rfc2181_ttl              -- TTL field semantics (§8)
//! - dns_rfc2181_rrset            -- RRset atomicity (§5)
//! - dns_rfc2181_name_syntax      -- Name syntax generality (§11)
//! - dns_rfc2181_cname_special_types -- CNAME special-type interaction (§10)
//!
//! ### RFC 2308
//! - dns_rfc2308_negative_caching -- SOA in negative responses, NCACHE TTL
//!
//! ### RFC 3425
//! - iquery_rfc3425_removal       -- IQUERY opcode rejection
//!
//! ### RFC 3596
//! - dns_rfc3596_aaaa_records     -- AAAA record wire format (§2)
//!
//! ### RFC 4035, RFC 5155
//! - dnssec_rfc4035_denial_of_existence: NSEC and NSEC3 proofs for NXDOMAIN, NODATA and wildcards (§5.4)
//!
//! ### RFC 4343
//! - dns_rfc4343_case_insensitivity -- ASCII-only case folding (§3), case preserved on output (§4)
//!
//! ### RFC 5452
//! - dns_rfc5452_forged_answer_resilience  -- reply matching and anti-poisoning (§9.1)
//! - dns_rfc5452_source_port_randomization -- UDP source port unpredictability (§2.2)
//!
//! ### RFC 5936
//! - dns_rfc5936_axfr_rejection   -- AXFR rejection
//!
//! ### RFC 6840
//! - dns_rfc6840_dnssec_clarifications -- AD bit / CD bit handling
//!
//! ### RFC 6891
//! - edns_rfc6891_opt             -- OPT record presence, payload size, stripping (§7)
//! - edns_rfc6891_version         -- EDNS version negotiation (§6.1.3)
//!
//! ### RFC 7766
//! - tcp_rfc7766_transport        -- TCP session management, pipelining
//!
//! ### RFC 7828
//! - keepalive_rfc7828_tcp        -- TCP keepalive EDNS option (§3)
//!
//! ### RFC 7873
//! - dns_rfc7873_cookies          -- DNS Cookies option resilience
//!
//! ### RFC 8482
//! - any_rfc8482_query            -- QTYPE=ANY minimal response
//!
//! ### RFC 9520
//! - dns_rfc9520_failure_caching: resolution failure caching (§3.2)
//!
//! ### RFC 9904
//! - dnssec_rfc9904_algorithm_support: MUST/RECOMMENDED/MUST-NOT algorithm table (§3)
//!
//! ### RFC 1996
//! - notify_rfc1996_opcode_rejection -- NOTIFY opcode rejection
//!
//! ### RFC 2136
//! - update_rfc2136_opcode_rejection -- dynamic UPDATE opcode rejection
//!
//! ## Future (not yet implemented)
//! - dot_rfc7858               -- DNS over TLS (RFC 7858)
//! - doh_rfc8484               -- DNS over HTTPS (RFC 8484)
//! - doq_rfc9250               -- DNS over QUIC (RFC 9250)
//! - tsig_rfc8945_signing      -- TSIG signed request/response authentication (RFC 8945)
//! - priming_rfc9609_root_hints -- live root hint priming (RFC 9609)

#[path = "rfc_compliance/dns_rfc1035_header_fields.rs"]
mod dns_rfc1035_header_fields;

#[path = "rfc_compliance/dns_rfc1035_tcp_framing.rs"]
mod dns_rfc1035_tcp_framing;

#[path = "rfc_compliance/edns_rfc6891_opt.rs"]
mod edns_rfc6891_opt;

#[path = "rfc_compliance/keepalive_rfc7828_tcp.rs"]
mod keepalive_rfc7828_tcp;

#[path = "rfc_compliance/dns_rfc1034_cname_chaining.rs"]
mod dns_rfc1034_cname_chaining;

#[path = "rfc_compliance/dns_rfc1034_referral.rs"]
mod dns_rfc1034_referral;

#[path = "rfc_compliance/dns_rfc1123_hostname_requirements.rs"]
mod dns_rfc1123_hostname_requirements;

#[path = "rfc_compliance/dns_rfc2181_ttl.rs"]
mod dns_rfc2181_ttl;

#[path = "rfc_compliance/dns_rfc2181_rrset.rs"]
mod dns_rfc2181_rrset;

#[path = "rfc_compliance/dns_rfc2308_negative_caching.rs"]
mod dns_rfc2308_negative_caching;

#[path = "rfc_compliance/iquery_rfc3425_removal.rs"]
mod iquery_rfc3425_removal;

#[path = "rfc_compliance/dns_rfc3596_aaaa_records.rs"]
mod dns_rfc3596_aaaa_records;

#[path = "rfc_compliance/dns_rfc4343_case_insensitivity.rs"]
mod dns_rfc4343_case_insensitivity;

#[path = "rfc_compliance/dns_rfc5452_forged_answer_resilience.rs"]
mod dns_rfc5452_forged_answer_resilience;

#[path = "rfc_compliance/dns_rfc5452_source_port_randomization.rs"]
mod dns_rfc5452_source_port_randomization;

#[path = "rfc_compliance/dns_rfc5936_axfr_rejection.rs"]
mod dns_rfc5936_axfr_rejection;

#[path = "rfc_compliance/tcp_rfc7766_transport.rs"]
mod tcp_rfc7766_transport;

#[path = "rfc_compliance/any_rfc8482_query.rs"]
mod any_rfc8482_query;

#[path = "rfc_compliance/dns_rfc1035_message_format.rs"]
mod dns_rfc1035_message_format;

#[path = "rfc_compliance/dns_rfc1035_udp_message_size.rs"]
mod dns_rfc1035_udp_message_size;

#[path = "rfc_compliance/dns_rfc1035_nxdomain_behavior.rs"]
mod dns_rfc1035_nxdomain_behavior;

#[path = "rfc_compliance/dns_rfc2181_name_syntax.rs"]
mod dns_rfc2181_name_syntax;

#[path = "rfc_compliance/dns_rfc2181_cname_special_types.rs"]
mod dns_rfc2181_cname_special_types;

#[path = "rfc_compliance/edns_rfc6891_version.rs"]
mod edns_rfc6891_version;

#[path = "rfc_compliance/dns_rfc6840_dnssec_clarifications.rs"]
mod dns_rfc6840_dnssec_clarifications;

#[path = "rfc_compliance/dns_rfc7873_cookies.rs"]
mod dns_rfc7873_cookies;

#[path = "rfc_compliance/dot_rfc7858.rs"]
mod dot_rfc7858;

#[path = "rfc_compliance/doh_rfc8484.rs"]
mod doh_rfc8484;

#[path = "rfc_compliance/doq_rfc9250.rs"]
mod doq_rfc9250;

#[path = "rfc_compliance/notify_rfc1996_opcode_rejection.rs"]
mod notify_rfc1996_opcode_rejection;

#[path = "rfc_compliance/update_rfc2136_opcode_rejection.rs"]
mod update_rfc2136_opcode_rejection;

#[path = "rfc_compliance/tsig_rfc8945_signing.rs"]
mod tsig_rfc8945_signing;

#[path = "rfc_compliance/priming_rfc9609_root_hints.rs"]
mod priming_rfc9609_root_hints;

#[path = "rfc_compliance/dnssec_rfc9904_algorithm_support.rs"]
mod dnssec_rfc9904_algorithm_support;

#[path = "rfc_compliance/dns_rfc9520_failure_caching.rs"]
mod dns_rfc9520_failure_caching;

#[path = "rfc_compliance/dns_rfc1035_query_class.rs"]
mod dns_rfc1035_query_class;

#[path = "rfc_compliance/dnssec_rfc4035_denial_of_existence.rs"]
mod dnssec_rfc4035_denial_of_existence;
