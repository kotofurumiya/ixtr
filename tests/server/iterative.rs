//! Integration tests for the iterative resolver.
//!
//! The server under test resolves queries by walking NS delegations from root
//! hints via IterativeResolver, without relying on an external recursive resolver.
//!
//! Sub-modules:
//! - `resolution`    -- end-to-end iterative resolution (two-server setup)
//! - `nodata`        -- NODATA (RCODE=0, empty answer) propagation and caching
//! - `multi_hop`     -- NS delegation chains and referral loop detection
//! - `record_types`  -- MX, TXT, NS resolution
//! - `dnssec`        -- validation of answers assembled from several zones

#[path = "iterative/resolution.rs"]
mod resolution;

#[path = "iterative/nodata.rs"]
mod nodata;

#[path = "iterative/multi_hop.rs"]
mod multi_hop;

#[path = "iterative/record_types.rs"]
mod record_types;

#[path = "iterative/dnssec.rs"]
mod dnssec;
