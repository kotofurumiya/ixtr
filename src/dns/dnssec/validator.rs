mod delegation;
mod zone_keys;

use std::time::{SystemTime, UNIX_EPOCH};

use crate::dns::dns_message::{DnsMessage, Domain, RecordType};

use super::Algorithm;
use super::chain::{DnssecChainData, cut_candidates};
use super::ds::{DigestType, verify_ds};
use super::trust_anchor::TrustAnchor;
use delegation::Delegation;
use zone_keys::ZoneKeys;

/// The DNSSEC validation state of a cached DNS response (RFC 4035 §4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ValidationState {
    /// The RRset has a valid signature chain from a trust anchor to the root.
    Secure,
    /// The RRset is in an unsigned delegation zone; no chain of trust is expected.
    Insecure,
    /// A signature was present but verification failed, or the chain is broken.
    Bogus,
    /// Validation has not been attempted (validator disabled or data insufficient).
    #[default]
    Indeterminate,
}

/// Validates DNSSEC signatures for a DNS response.
///
/// Receives pre-fetched DNSKEY/DS records via [`DnssecChainData`]; performs only
/// cryptographic verification with no network I/O.
pub trait DnssecValidator: Send + Sync + 'static {
    /// Whether [`validate`](Self::validate) reads its `chain_data` argument.
    ///
    /// Fetching the chain costs upstream queries, so servers skip it for
    /// validators that would ignore the result.
    const USES_CHAIN_DATA: bool = true;

    fn validate(
        &self,
        qname: &str,
        qtype: RecordType,
        response_wire: &[u8],
        chain_data: &DnssecChainData,
    ) -> ValidationState;
}

/// No-op validator that always returns `Indeterminate`.
///
/// Used as the default type parameter so callers that do not need DNSSEC validation
/// pay zero runtime cost.
pub struct NoopDnssecValidator;

impl DnssecValidator for NoopDnssecValidator {
    const USES_CHAIN_DATA: bool = false;

    fn validate(&self, _: &str, _: RecordType, _: &[u8], _: &DnssecChainData) -> ValidationState {
        ValidationState::Indeterminate
    }
}

/// Full chain-of-trust DNSSEC validator.
///
/// Performs pure cryptographic verification against pre-fetched DNSKEY/DS records.
/// Has no network dependencies: all required records must be supplied via `chain_data`.
pub struct StandardDnssecValidator {
    pub trust_anchors: &'static [TrustAnchor],
}

impl StandardDnssecValidator {
    pub fn new(trust_anchors: &'static [TrustAnchor]) -> Self {
        Self { trust_anchors }
    }

    /// Validates the `qtype` RRset at `qname` in `response` as of Unix time `now`.
    ///
    /// Trust starts at the root keys and moves down one name at a time, following
    /// the DS answers for every ancestor of `qname` (RFC 4035 §5). The walk stops
    /// as soon as a signed proof shows an unsigned delegation. Otherwise it ends at
    /// the zone that serves `qname`, whose keys must have signed the answer.
    fn validate_at(
        &self,
        qname: &str,
        qtype: RecordType,
        response: &DnsMessage,
        chain_data: &DnssecChainData,
        now: u32,
    ) -> ValidationState {
        let Some(root_response) = chain_data.dnskey_wires.get(".") else {
            return ValidationState::Indeterminate;
        };
        let Ok(root_response) = DnsMessage::from_bytes(root_response) else {
            return ValidationState::Bogus;
        };
        let Some(mut keys) = ZoneKeys::authenticate(".", &root_response, now, |key| {
            self.matches_trust_anchor(".", key)
        }) else {
            return ValidationState::Bogus;
        };

        for name in cut_candidates(qname, qtype) {
            let Some(ds_response) = chain_data.ds_wires.get(&name) else {
                return ValidationState::Indeterminate;
            };
            let Ok(ds_response) = DnsMessage::from_bytes(ds_response) else {
                return ValidationState::Bogus;
            };
            match Delegation::from_ds_response(&name, &ds_response, &keys, now) {
                Delegation::NoCut => {}
                Delegation::Unsigned => return ValidationState::Insecure,
                Delegation::Unknown => return ValidationState::Indeterminate,
                Delegation::Unproven => return ValidationState::Bogus,
                Delegation::Signed(ds_rdata) => {
                    // RFC 4035 §5.2: a DS RRset this validator cannot use at all
                    // leaves the child unverifiable, which is treated as unsigned.
                    let usable: Vec<_> = ds_rdata.iter().filter(|ds| is_usable_ds(ds)).collect();
                    if usable.is_empty() {
                        return ValidationState::Insecure;
                    }
                    let Some(dnskey_response) = chain_data.dnskey_wires.get(&name) else {
                        return ValidationState::Indeterminate;
                    };
                    let Ok(dnskey_response) = DnsMessage::from_bytes(dnskey_response) else {
                        return ValidationState::Bogus;
                    };
                    let owner = Domain::new(&name).to_canonical_wire();
                    let child = ZoneKeys::authenticate(&name, &dnskey_response, now, |key| {
                        usable.iter().any(|ds| verify_ds(&owner, key, ds).is_ok())
                    });
                    let Some(child) = child else {
                        return ValidationState::Bogus;
                    };
                    keys = child;
                }
            }
        }

        let owner = Domain::new(qname).to_canonical_wire();
        let has_answer = response
            .answers
            .iter()
            .any(|rr| rr.record_type == qtype && rr.name.to_canonical_wire() == owner);
        // Negative answers and CNAME chains need denial-of-existence and per-target
        // validation, which this validator does not perform; it makes no claim
        // about them.
        if !has_answer {
            return ValidationState::Indeterminate;
        }
        if keys.verify_rrset(&response.answers, &owner, qtype, now) {
            ValidationState::Secure
        } else {
            ValidationState::Bogus
        }
    }

    fn matches_trust_anchor(&self, zone: &str, dnskey_rdata: &[u8]) -> bool {
        self.trust_anchors
            .iter()
            .any(|a| a.zone.eq_ignore_ascii_case(zone) && a.dnskey_rdata == dnskey_rdata)
    }
}

/// Whether this validator implements both the key algorithm and the digest type
/// of a DS record (RFC 4035 §5.2).
fn is_usable_ds(ds_rdata: &[u8]) -> bool {
    ds_rdata.len() > 4
        && Algorithm::try_from(ds_rdata[2]).is_ok()
        && DigestType::try_from(ds_rdata[3]).is_ok()
}

impl DnssecValidator for StandardDnssecValidator {
    fn validate(
        &self,
        qname: &str,
        qtype: RecordType,
        response_wire: &[u8],
        chain_data: &DnssecChainData,
    ) -> ValidationState {
        let Ok(response) = DnsMessage::from_bytes(response_wire) else {
            return ValidationState::Indeterminate;
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0);
        self.validate_at(qname, qtype, &response, chain_data, now)
    }
}

#[cfg(test)]
mod test_zone;
#[cfg(test)]
mod tests;
