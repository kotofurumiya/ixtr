//! Adversarial tests for the ixtr DNS server.
//!
//! Each sub-module targets a distinct attack surface:
//!   - `poisoning`  -- cache-poisoning vectors and forged-response injection (forwarding path)
//!   - `iterative`  -- TXID isolation and poisoning resistance for the iterative resolver
//!   - `dos`        -- rate limiting, resource exhaustion, and amplification
//!   - `malformed`  -- protocol-invalid inputs (bad opcode, wrong question count, truncated)

use super::helpers;

#[path = "security/poisoning.rs"]
mod poisoning;

#[path = "security/iterative.rs"]
mod iterative;

#[path = "security/dos.rs"]
mod dos;

#[path = "security/malformed.rs"]
mod malformed;
