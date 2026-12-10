mod delegation;
mod denial;
mod zone_keys;

use std::time::{SystemTime, UNIX_EPOCH};

use crate::dns::dns_message::{DnsMessage, Domain, RecordType, ResponseCode};

use super::Algorithm;
use super::alias::{Alias, AliasChain};
use super::chain::{DnssecChainData, cut_candidates};
use super::ds::{DigestType, verify_ds};
use super::trust_anchor::TrustAnchor;
use delegation::Delegation;
use denial::DenialRecords;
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

    /// Validates the answer to a `qtype` query for `qname` in `response` as of
    /// Unix time `now`.
    ///
    /// The answer may pass through CNAME and DNAME redirections before reaching
    /// the name that owns the data or its denial, and each of those names can
    /// belong to a different zone. Every step is judged with the keys of its
    /// own zone, and the answer is only as trustworthy as its weakest step.
    fn validate_at(
        &self,
        qname: &str,
        qtype: RecordType,
        response: &DnsMessage,
        chain_data: &DnssecChainData,
        now: u32,
    ) -> ValidationState {
        // RFC 8482 lets a server answer ANY with any subset of the data, so no
        // proof can show that the answer is complete.
        if qtype == RecordType::ANY {
            return ValidationState::Indeterminate;
        }
        let root = match self.root_keys(chain_data, now) {
            Ok(root) => root,
            Err(state) => return state,
        };
        let chain = AliasChain::follow(qname, qtype, &response.answers);
        let ctx = Walk {
            root: &root,
            chain_data,
            qtype,
            now,
        };

        let aliases = chain
            .aliases
            .iter()
            .map(|alias| ctx.judge_alias(alias, response));
        let terminal = match &chain.terminal {
            Some(name) => ctx.judge_terminal(name, response),
            None => ValidationState::Indeterminate,
        };
        aliases
            .chain([terminal])
            .fold(ValidationState::Secure, weakest)
    }

    /// Authenticates the root DNSKEY RRset against the trust anchors.
    fn root_keys(
        &self,
        chain_data: &DnssecChainData,
        now: u32,
    ) -> Result<ZoneKeys, ValidationState> {
        let response = chain_data
            .dnskey_wires
            .get(".")
            .ok_or(ValidationState::Indeterminate)?;
        let response = DnsMessage::from_bytes(response).map_err(|_| ValidationState::Bogus)?;
        ZoneKeys::authenticate(".", &response, now, |key| {
            self.matches_trust_anchor(".", key)
        })
        .ok_or(ValidationState::Bogus)
    }

    fn matches_trust_anchor(&self, zone: &str, dnskey_rdata: &[u8]) -> bool {
        self.trust_anchors
            .iter()
            .any(|a| a.zone.eq_ignore_ascii_case(zone) && a.dnskey_rdata == dnskey_rdata)
    }
}

/// The inputs shared by every step of one validation.
struct Walk<'a> {
    root: &'a ZoneKeys,
    chain_data: &'a DnssecChainData,
    qtype: RecordType,
    now: u32,
}

impl Walk<'_> {
    /// Finds the authenticated keys of the zone that serves `name`.
    ///
    /// Trust starts at the root keys and moves down one name at a time,
    /// following the DS answers for every ancestor of `name` (RFC 4035 §5).
    /// `Err` carries the final state when the walk cannot reach a signed zone:
    /// `Insecure` once a signed proof shows an unsigned delegation, and `Bogus`
    /// or `Indeterminate` when the chain is broken or missing.
    fn zone_keys(&self, name: &[u8]) -> Result<ZoneKeys, ValidationState> {
        let name = Domain::from_uncompressed_wire(name).ok_or(ValidationState::Bogus)?;
        let mut keys: Option<ZoneKeys> = None;
        for candidate in cut_candidates(&name, self.qtype) {
            let parent = keys.as_ref().unwrap_or(self.root);
            let ds_response = self
                .chain_data
                .ds_wires
                .get(&candidate)
                .ok_or(ValidationState::Indeterminate)?;
            let ds_response =
                DnsMessage::from_bytes(ds_response).map_err(|_| ValidationState::Bogus)?;
            match Delegation::from_ds_response(&candidate, &ds_response, parent, self.now) {
                Delegation::NoCut => {}
                Delegation::Nonexistent => break,
                Delegation::Unsigned => return Err(ValidationState::Insecure),
                Delegation::Unknown => return Err(ValidationState::Indeterminate),
                Delegation::Unproven => return Err(ValidationState::Bogus),
                Delegation::Signed(ds_rdata) => {
                    keys = Some(self.child_keys(&candidate, &ds_rdata)?);
                }
            }
        }
        Ok(match keys {
            Some(keys) => keys,
            None => self.root.clone(),
        })
    }

    /// Authenticates the DNSKEY RRset of `zone` with the DS rdata its parent
    /// signed for it.
    fn child_keys(&self, zone: &str, ds_rdata: &[Vec<u8>]) -> Result<ZoneKeys, ValidationState> {
        // RFC 4035 §5.2: a DS RRset this validator cannot use at all leaves the
        // child unverifiable, which is treated as unsigned.
        let usable: Vec<_> = ds_rdata.iter().filter(|ds| is_usable_ds(ds)).collect();
        if usable.is_empty() {
            return Err(ValidationState::Insecure);
        }
        let response = self
            .chain_data
            .dnskey_wires
            .get(zone)
            .ok_or(ValidationState::Indeterminate)?;
        let response = DnsMessage::from_bytes(response).map_err(|_| ValidationState::Bogus)?;
        let owner = Domain::new(zone).to_canonical_wire();
        ZoneKeys::authenticate(zone, &response, self.now, |key| {
            usable.iter().any(|ds| verify_ds(&owner, key, ds).is_ok())
        })
        .ok_or(ValidationState::Bogus)
    }

    /// Judges one redirection of the answer.
    ///
    /// A CNAME must be signed by the zone of its owner. A CNAME synthesized
    /// from a DNAME carries no signature of its own (RFC 6672 §5.3.1), so the
    /// DNAME that produced it must be signed instead; [`AliasChain`] has
    /// already checked that the redirection follows from it.
    fn judge_alias(&self, alias: &Alias, response: &DnsMessage) -> ValidationState {
        let keys = match self.zone_keys(&alias.owner) {
            Ok(keys) => keys,
            Err(state) => return state,
        };
        let signed = match &alias.dname {
            Some(dname) => keys.verify_answer(response, dname, RecordType::DNAME, self.now),
            None => keys.verify_answer(response, &alias.owner, RecordType::CNAME, self.now),
        };
        if signed {
            ValidationState::Secure
        } else {
            ValidationState::Bogus
        }
    }

    /// Judges the data, or the denial of it, at `name`, where the answer's
    /// redirections end.
    fn judge_terminal(&self, name: &[u8], response: &DnsMessage) -> ValidationState {
        let keys = match self.zone_keys(name) {
            Ok(keys) => keys,
            Err(state) => return state,
        };
        let has_answer = response
            .answers
            .iter()
            .any(|rr| rr.record_type == self.qtype && rr.name.to_canonical_wire() == name);
        if has_answer {
            return if keys.verify_answer(response, name, self.qtype, self.now) {
                ValidationState::Secure
            } else {
                ValidationState::Bogus
            };
        }
        let denial = DenialRecords::collect(&response.authority, &keys, self.now);
        match response.header.response_code {
            ResponseCode::NoError => denial.nodata(name, self.qtype),
            ResponseCode::NameError => denial.nxdomain(name),
            _ => ValidationState::Indeterminate,
        }
    }
}

/// Returns the less trustworthy of two states, for an answer that depends on
/// both: Bogus, then Indeterminate, then Insecure, then Secure.
fn weakest(a: ValidationState, b: ValidationState) -> ValidationState {
    let rank = |state: ValidationState| match state {
        ValidationState::Secure => 0,
        ValidationState::Insecure => 1,
        ValidationState::Indeterminate => 2,
        ValidationState::Bogus => 3,
    };
    if rank(b) > rank(a) { b } else { a }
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
