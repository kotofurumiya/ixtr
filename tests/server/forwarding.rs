//! Integration tests for the forwarding resolver.
//!
//! The server under test delegates cache-miss queries to an upstream resolver
//! via ForwardingResolver. Tests cover the full forwarding path, NXDOMAIN
//! propagation, and cache population.
//!
//! Sub-modules:
//! - `upstream`  -- upstream forwarding over UDP and TCP
//! - `nxdomain`  -- NXDOMAIN propagation from upstream
//! - `cache`     -- cache population, negative caching, TTL expiry

#[path = "forwarding/upstream.rs"]
mod upstream;

#[path = "forwarding/nxdomain.rs"]
mod nxdomain;

#[path = "forwarding/cache.rs"]
mod cache;

#[path = "forwarding/nodata.rs"]
mod nodata;
