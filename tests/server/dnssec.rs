//! DNSSEC RFC compliance tests.
//!
//! - **RFC 3225**: Indicating Resolver Support for DNSSEC (DO bit)
//! - **RFC 4033**: DNS Security Introduction and Requirements
//! - **RFC 4034**: Resource Records for DNS Security Extensions
//! - **RFC 4035**: Protocol Modifications for the DNS Security Extensions
//! - **RFC 5155**: NSEC3: DNS Security Hashed Authenticated Denial of Existence
//! - **RFC 5625**: DNS Proxy Implementation Guidelines (AD bit preservation)
//! - **RFC 6840**: Clarifications and Implementation Notes for DNS Security
//! - **RFC 6891**: Extension Mechanisms for DNS (EDNS0), OPT record uniqueness
//! - **RFC 7344**: Automating DNSSEC Delegation Trust Maintenance (CDS/CDNSKEY)

#[path = "dnssec/ad_bit.rs"]
mod ad_bit;

#[path = "dnssec/cd_bit.rs"]
mod cd_bit;

#[path = "dnssec/do_bit.rs"]
mod do_bit;

#[path = "dnssec/record_types.rs"]
mod record_types;

#[path = "dnssec/validation.rs"]
mod validation;
