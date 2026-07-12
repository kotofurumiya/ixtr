#[path = "server/helpers.rs"]
mod helpers;

#[path = "server/edge_cases.rs"]
mod edge_cases;

#[path = "server/authoritative.rs"]
mod authoritative;

#[path = "server/forwarding.rs"]
mod forwarding;

#[path = "server/iterative.rs"]
mod iterative;

#[path = "server/rfc_compliance.rs"]
mod rfc_compliance;

#[path = "server/dnssec.rs"]
mod dnssec;

#[path = "server/security.rs"]
mod security;
