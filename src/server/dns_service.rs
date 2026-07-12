//! Fake DNS query processor for testing.
//!
//! [`fake::FakeQueryProcessor`] implements [`AnyQueryProcessor`] and responds to
//! any query with a fixed, valid answer for the queried record type.  It never
//! contacts the network and requires no external dependencies.

pub mod fake;
