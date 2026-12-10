//! The authenticated DNSKEY RRset of a single zone, and RRset signature checks
//! made against it.

use crate::dns::dns_message::{DnsMessage, DnsResourceRecord, Domain, RecordType};
use crate::dns::dnssec::nsec::{is_strict_subdomain, names_equal, self_and_ancestors};
use crate::dns::dnssec::{DnskeyRdata, RrsigData, verify_rrsig};

use super::denial::DenialRecords;

/// A zone's DNSKEY RRset that has been accepted as trustworthy.
///
/// Holding one means a key in the set was vouched for from outside the zone (a
/// trust anchor or the parent's DS) and that key signed the whole set, so every
/// key in it, including the ZSKs, may sign the zone's data (RFC 4035 §5.2, §5.3.3).
#[derive(Clone)]
pub(super) struct ZoneKeys {
    /// Canonical wire form of the zone apex; every RRSIG must name it as signer.
    zone: Vec<u8>,
    /// DNSKEY rdata of every key in the RRset.
    keys: Vec<Vec<u8>>,
}

impl ZoneKeys {
    /// Accepts `zone`'s DNSKEY RRset from `dnskey_response` if a key that
    /// `is_vouched` endorses has signed it at time `now`.
    pub(super) fn authenticate(
        zone: &str,
        dnskey_response: &DnsMessage,
        now: u32,
        is_vouched: impl Fn(&[u8]) -> bool,
    ) -> Option<Self> {
        let zone = Domain::new(zone).to_canonical_wire();
        let keys: Vec<Vec<u8>> = dnskey_response
            .answers
            .iter()
            .filter(|rr| rr.record_type == RecordType::DNSKEY && owned_by(rr, &zone))
            .map(|rr| rr.rdata.clone())
            .collect();

        // Only the vouched-for keys may sign the DNSKEY RRset itself; the rest of
        // the set earns trust from that signature.
        let vouched = Self {
            zone,
            keys: keys.iter().filter(|k| is_vouched(k)).cloned().collect(),
        };
        if !vouched.verify_rrset(
            &dnskey_response.answers,
            &vouched.zone,
            RecordType::DNSKEY,
            now,
        ) {
            return None;
        }
        Some(Self {
            zone: vouched.zone,
            keys,
        })
    }

    /// Canonical wire form of the zone apex these keys belong to.
    pub(super) fn zone(&self) -> &[u8] {
        &self.zone
    }

    /// Returns whether the `rtype` RRset owned by `owner` within `records` carries
    /// an RRSIG from this zone that verifies at time `now`.
    ///
    /// `records` is one message section, holding both the RRset and its RRSIGs.
    /// `owner` must be in canonical wire form. An absent RRset never verifies,
    /// and neither does one expanded from a wildcard: DS, DNSKEY and denial
    /// records only exist at their own names.
    pub(super) fn verify_rrset(
        &self,
        records: &[DnsResourceRecord],
        owner: &[u8],
        rtype: RecordType,
        now: u32,
    ) -> bool {
        let owner_labels = rrsig_labels(owner);
        self.verified_labels(records, owner, rtype, now, |labels| labels == owner_labels)
            .is_some()
    }

    /// Returns whether the `rtype` RRset owned by `owner` in the answer section
    /// of `response` is authentic data from this zone.
    ///
    /// Besides an RRset signed at its own name, this accepts one expanded from
    /// a wildcard, provided this zone's denial records in the authority section
    /// show that no closer name exists (RFC 4035 §5.3.4, RFC 5155 §8.8).
    pub(super) fn verify_answer(
        &self,
        response: &DnsMessage,
        owner: &[u8],
        rtype: RecordType,
        now: u32,
    ) -> bool {
        let owner_labels = rrsig_labels(owner);
        // RFC 4035 §5.3.1: a Labels field above the owner's label count cannot
        // describe this name.
        match self.verified_labels(&response.answers, owner, rtype, now, |labels| {
            labels <= owner_labels
        }) {
            None => false,
            Some(labels) if labels == owner_labels => true,
            Some(labels) => {
                let closest_encloser = ancestor_with_labels(owner, labels);
                DenialRecords::collect(&response.authority, self, now)
                    .proves_expansion(owner, closest_encloser)
            }
        }
    }

    /// Returns the Labels field of an RRSIG from this zone that verifies the
    /// `rtype` RRset at `owner`, among those whose Labels field `accepts`.
    ///
    /// Signatures over the name itself are tried before wildcard ones. A
    /// Labels value below the owner's own label count means the RRset was
    /// synthesized from a wildcard, and the signature covers the wildcard name
    /// formed from the rightmost `labels` labels of `owner` (RFC 4035 §5.3.2).
    fn verified_labels(
        &self,
        records: &[DnsResourceRecord],
        owner: &[u8],
        rtype: RecordType,
        now: u32,
        accepts: impl Fn(u8) -> bool,
    ) -> Option<u8> {
        // RFC 4035 §5.3.1: only the zone that holds the RRset may sign it, so
        // these keys say nothing about names outside their zone.
        if !(names_equal(owner, &self.zone) || is_strict_subdomain(owner, &self.zone)) {
            return None;
        }
        let mut rrset: Vec<&DnsResourceRecord> = records
            .iter()
            .filter(|rr| rr.record_type == rtype && owned_by(rr, owner))
            .collect();
        if rrset.is_empty() {
            return None;
        }
        // RFC 4034 §6.3: the signed form is the RRset sorted by rdata, without duplicates.
        rrset.sort_by(|a, b| a.rdata.cmp(&b.rdata));
        rrset.dedup_by(|a, b| a.rdata == b.rdata);

        let mut signatures: Vec<RrsigData> = self
            .signatures(records, owner, rtype)
            .filter(|sig| accepts(sig.labels))
            .collect();
        signatures.sort_by_key(|sig| std::cmp::Reverse(sig.labels));

        // Every RRSIG and every key sharing its key tag costs one public-key
        // operation, and the sender chooses how many of each to supply
        // (CVE-2023-50387). A real zone needs a handful at most, even during
        // a key rollover.
        let mut checks_left = MAX_SIGNATURE_CHECKS;
        signatures
            .into_iter()
            .find(|sig| {
                let signed_owner = if sig.labels == rrsig_labels(owner) {
                    owner.to_vec()
                } else {
                    let mut wildcard = vec![1, b'*'];
                    wildcard.extend_from_slice(ancestor_with_labels(owner, sig.labels));
                    wildcard
                };
                let canonical: Vec<Vec<u8>> = rrset
                    .iter()
                    .map(|rr| encode_rr_canonical(&signed_owner, rr, sig.original_ttl))
                    .collect();
                self.keys
                    .iter()
                    .filter(|key| key_tag(key) == Some(sig.key_tag))
                    .any(|key| {
                        if checks_left == 0 {
                            return false;
                        }
                        checks_left -= 1;
                        verify_rrsig(sig, key, &canonical, now).is_ok()
                    })
            })
            .map(|sig| sig.labels)
    }

    /// Iterates the RRSIGs at `owner` in `records` that this zone made over an
    /// `rtype` RRset, without checking them.
    fn signatures<'r>(
        &self,
        records: &'r [DnsResourceRecord],
        owner: &[u8],
        rtype: RecordType,
    ) -> impl Iterator<Item = RrsigData<'r>> {
        records
            .iter()
            .filter(move |rr| rr.record_type == RecordType::RRSIG && owned_by(rr, owner))
            .filter_map(|rr| RrsigData::from_bytes(&rr.rdata).ok())
            .filter(move |sig| {
                sig.type_covered == rtype.to_u16()
                    && sig.signer_name.eq_ignore_ascii_case(&self.zone)
            })
    }
}

/// The most public-key operations spent on verifying one RRset.
const MAX_SIGNATURE_CHECKS: usize = 8;

/// Whether `rr` is owned by `owner`, given in canonical wire form.
pub(super) fn owned_by(rr: &DnsResourceRecord, owner: &[u8]) -> bool {
    rr.name.to_canonical_wire() == owner
}

fn key_tag(dnskey_rdata: &[u8]) -> Option<u16> {
    DnskeyRdata::from_bytes(dnskey_rdata)
        .ok()
        .map(|key| key.key_tag(dnskey_rdata))
}

/// Returns the Labels value an RRSIG over an RRset at `owner` carries when it
/// signs that name itself: the label count, not counting a leading wildcard
/// label or the root (RFC 4034 §3.1.3).
pub(super) fn rrsig_labels(owner: &[u8]) -> u8 {
    let labels = self_and_ancestors(owner).count() - 1;
    let wildcard = owner.starts_with(&[1, b'*']);
    (labels - usize::from(wildcard)) as u8
}

/// Returns the ancestor of `name` (or `name` itself) made of its rightmost
/// `labels` labels.
fn ancestor_with_labels(name: &[u8], labels: u8) -> &[u8] {
    let depth = self_and_ancestors(name).count() - 1;
    self_and_ancestors(name)
        .nth(depth.saturating_sub(usize::from(labels)))
        .unwrap_or(name)
}

/// Encodes one RR in the canonical form that RRSIGs cover (RFC 4034 §6.2), with
/// the owner replaced by `owner`, the name the signature was made over, and the
/// TTL replaced by the RRSIG's Original TTL.
pub(super) fn encode_rr_canonical(
    owner: &[u8],
    rr: &DnsResourceRecord,
    original_ttl: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(owner.len() + 10 + rr.rdata.len());
    out.extend_from_slice(owner);
    out.extend_from_slice(&rr.record_type.to_u16().to_be_bytes());
    out.extend_from_slice(&rr.record_class.to_bytes());
    out.extend_from_slice(&original_ttl.to_be_bytes());
    out.extend_from_slice(&(rr.rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(&rr.rdata);
    out
}
