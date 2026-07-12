use std::time::{SystemTime, UNIX_EPOCH};

use crate::dns::dns_message::{DnsResourceRecord, Domain, RecordType};

use super::chain::DnssecChainData;
use super::trust_anchor::TrustAnchor;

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

    fn validate_response(
        &self,
        qtype: RecordType,
        response_wire: &[u8],
        chain_data: &DnssecChainData,
    ) -> ValidationState {
        let Ok(msg) = crate::dns::dns_message::DnsMessage::from_bytes(response_wire) else {
            return ValidationState::Indeterminate;
        };

        let rrsig_records: Vec<_> = msg
            .answers
            .iter()
            .filter(|rr| rr.record_type == RecordType::RRSIG)
            .collect();

        if rrsig_records.is_empty() {
            return ValidationState::Indeterminate;
        }

        // Return Secure on the first successfully verified RRSIG.
        for rrsig_rr in &rrsig_records {
            match self.verify_rrsig(qtype, rrsig_rr, &msg, chain_data) {
                ValidationState::Secure => return ValidationState::Secure,
                ValidationState::Bogus => continue,
                other => return other,
            }
        }

        ValidationState::Bogus
    }

    /// Verifies a single RRSIG using pre-fetched DNSKEY records from `chain_data`.
    fn verify_rrsig(
        &self,
        qtype: RecordType,
        rrsig_rr: &DnsResourceRecord,
        msg: &crate::dns::dns_message::DnsMessage,
        chain_data: &DnssecChainData,
    ) -> ValidationState {
        let Ok(rrsig) = super::rrsig::RrsigData::from_bytes(&rrsig_rr.rdata) else {
            return ValidationState::Bogus;
        };

        if rrsig.type_covered != qtype.to_u16() {
            return ValidationState::Indeterminate;
        }

        let Some(signer_name) = Domain::from_uncompressed_wire(rrsig.signer_name) else {
            return ValidationState::Bogus;
        };

        // Look up the DNSKEY response for the signer zone.
        let Some(dnskey_wire) = chain_data.dnskey_wires.get(&signer_name) else {
            return ValidationState::Indeterminate;
        };

        let Ok(dnskey_msg) = crate::dns::dns_message::DnsMessage::from_bytes(dnskey_wire) else {
            return ValidationState::Bogus;
        };
        let dnskey_rdata = dnskey_msg.answers.iter().find(|rr| {
            rr.record_type == RecordType::DNSKEY
                && crate::dns::dnssec::DnskeyRdata::from_bytes(&rr.rdata)
                    .map(|k| k.key_tag(&rr.rdata) == rrsig.key_tag)
                    .unwrap_or(false)
        });
        let Some(dnskey_rr) = dnskey_rdata else {
            return ValidationState::Indeterminate;
        };

        let mut rrset: Vec<_> = msg
            .answers
            .iter()
            .filter(|rr| rr.record_type == qtype)
            .collect();
        rrset.sort_by(|a, b| a.rdata.cmp(&b.rdata));

        let canonical: Vec<Vec<u8>> = rrset
            .iter()
            .map(|rr| encode_rr_canonical(rr, rrsig.original_ttl))
            .collect();

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0);

        if super::verify_rrsig(&rrsig, &dnskey_rr.rdata, &canonical, now_unix).is_err() {
            return ValidationState::Bogus;
        }

        // The key that signs an ordinary RRset (the ZSK) is a member of `signer_name`'s
        // DNSKEY RRset; its trustworthiness comes from that RRset as a whole being
        // endorsed by a KSK the parent (or a trust anchor) vouches for, not from this
        // key's own bytes matching anything directly.
        self.verify_zone_is_trusted(&signer_name, &dnskey_msg, chain_data)
    }

    /// Establishes that `zone`'s DNSKEY RRset, as fetched into `dnskey_msg`, is trustworthy.
    ///
    /// A zone's RRsets are signed by its ZSK, but the parent's DS record (or, at the
    /// root, the trust anchor) only ever names the KSK. Trust reaches the ZSK
    /// transitively: some KSK in this RRset must both match the parent's DS (RFC 4035
    /// §5.2) and have actually signed this exact RRset (RFC 4035 §5.3.3), which is what
    /// vouches for every other key in it, including the ZSK used by the caller.
    fn verify_zone_is_trusted(
        &self,
        zone: &str,
        dnskey_msg: &crate::dns::dns_message::DnsMessage,
        chain_data: &DnssecChainData,
    ) -> ValidationState {
        let dnskeys: Vec<_> = dnskey_msg
            .answers
            .iter()
            .filter(|rr| rr.record_type == RecordType::DNSKEY)
            .collect();

        // A trust anchor's bytes are the out-of-band root of trust (RFC 4033 §2) and
        // need no further proof; this is also what makes the root's pre-seeded,
        // deliberately unsigned synthetic DNSKEY response (see `trust_anchor.rs`) valid.
        if dnskeys
            .iter()
            .any(|rr| self.matches_trust_anchor(zone, &rr.rdata))
        {
            return ValidationState::Secure;
        }

        let Some(parent) = Domain::new(zone).parent_zone() else {
            return ValidationState::Bogus;
        };
        let Some(ds_wire) = chain_data.ds_wires.get(zone) else {
            return ValidationState::Indeterminate;
        };
        let Ok(ds_msg) = crate::dns::dns_message::DnsMessage::from_bytes(ds_wire) else {
            return ValidationState::Bogus;
        };

        let Some(dnskey_rrsig_rr) = dnskey_msg.answers.iter().find(|rr| {
            rr.record_type == RecordType::RRSIG
                && super::rrsig::RrsigData::from_bytes(&rr.rdata)
                    .map(|r| r.type_covered == RecordType::DNSKEY.to_u16())
                    .unwrap_or(false)
        }) else {
            return ValidationState::Indeterminate;
        };
        let Ok(rrsig) = super::rrsig::RrsigData::from_bytes(&dnskey_rrsig_rr.rdata) else {
            return ValidationState::Bogus;
        };

        let owner_wire = Domain::new(zone).to_canonical_wire();
        let mut rrset = dnskeys.clone();
        rrset.sort_by(|a, b| a.rdata.cmp(&b.rdata));
        let canonical: Vec<Vec<u8>> = rrset
            .iter()
            .map(|rr| encode_rr_canonical(rr, rrsig.original_ttl))
            .collect();
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0);

        for candidate in &dnskeys {
            let Ok(candidate_key) = crate::dns::dnssec::DnskeyRdata::from_bytes(&candidate.rdata)
            else {
                continue;
            };
            if candidate_key.key_tag(&candidate.rdata) != rrsig.key_tag {
                continue;
            }
            let ds_verified = ds_msg.answers.iter().any(|rr| {
                crate::dns::dnssec::verify_ds(&owner_wire, &candidate.rdata, &rr.rdata).is_ok()
            });
            if !ds_verified {
                continue;
            }
            if super::verify_rrsig(&rrsig, &candidate.rdata, &canonical, now_unix).is_err() {
                continue;
            }

            let Some(parent_dnskey_wire) = chain_data.dnskey_wires.get(&parent) else {
                return ValidationState::Indeterminate;
            };
            let Ok(parent_msg) =
                crate::dns::dns_message::DnsMessage::from_bytes(parent_dnskey_wire)
            else {
                return ValidationState::Bogus;
            };
            return self.verify_zone_is_trusted(&parent, &parent_msg, chain_data);
        }

        ValidationState::Bogus
    }

    fn matches_trust_anchor(&self, zone: &str, dnskey_rdata: &[u8]) -> bool {
        let zone_lower = zone.to_lowercase();
        self.trust_anchors
            .iter()
            .any(|a| a.zone == zone_lower.as_str() && a.dnskey_rdata == dnskey_rdata)
    }
}

impl DnssecValidator for StandardDnssecValidator {
    fn validate(
        &self,
        _qname: &str,
        qtype: RecordType,
        response_wire: &[u8],
        chain_data: &DnssecChainData,
    ) -> ValidationState {
        self.validate_response(qtype, response_wire, chain_data)
    }
}

/// Encodes a single RR in canonical wire format with the given TTL override.
fn encode_rr_canonical(rr: &DnsResourceRecord, ttl_override: u32) -> Vec<u8> {
    let owner = rr.name.to_canonical_wire();
    let mut out = Vec::new();
    out.extend_from_slice(&owner);
    out.extend_from_slice(&rr.record_type.to_u16().to_be_bytes());
    out.extend_from_slice(&rr.record_class.to_bytes());
    out.extend_from_slice(&ttl_override.to_be_bytes());
    out.extend_from_slice(&(rr.rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(&rr.rdata);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_state_default_is_indeterminate() {
        assert_eq!(ValidationState::default(), ValidationState::Indeterminate);
    }

    #[test]
    fn noop_validator_is_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<NoopDnssecValidator>();
    }
}
