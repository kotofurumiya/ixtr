//! DNSSEC validation primitives: signature verification, DS matching, and denial-of-existence proofs.
//!
//! This module provides pure cryptographic and record-processing functions with no network I/O.
//! The higher-level trust-chain traversal lives in [`validator`].

pub mod algorithm;
pub mod chain;
pub mod dnskey;
pub mod ds;
pub mod fake;
pub mod nsec;
pub mod nsec3;
pub mod rrsig;
pub mod trust_anchor;
pub mod validator;

pub use algorithm::Algorithm;
pub use chain::{DnssecChainData, DnssecTraverser};
pub use dnskey::DnskeyRdata;
pub use ds::verify_ds;
pub use fake::FakeDnssecValidator;
pub use nsec::{prove_nodata_nsec, prove_nxdomain_nsec};
pub use rrsig::{RrsigData, verify_rrsig};
pub use validator::{
    DnssecValidator, NoopDnssecValidator, StandardDnssecValidator, ValidationState,
};

/// Errors produced by DNSSEC operations.
#[derive(Debug, PartialEq, thiserror::Error)]
pub enum DnssecError {
    #[error("algorithm {0} is not supported")]
    UnsupportedAlgorithm(u8),

    #[error("unsupported DS digest type {0}")]
    UnsupportedDigestType(u8),

    #[error("rdata is truncated")]
    Truncated,

    #[error("signature has expired or is not yet valid")]
    SignatureOutOfWindow,

    #[error("signature verification failed")]
    SignatureInvalid,

    #[error("DS digest does not match DNSKEY")]
    DigestMismatch,

    #[error("key is not a Zone Key (bit 7 of flags must be set)")]
    NotAZoneKey,

    #[error("name encoding error")]
    NameEncodingError,
}
