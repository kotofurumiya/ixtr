//! The authenticated DNSKEY RRset of a single zone, and RRset signature checks
//! made against it.

use crate::dns::dns_message::{DnsMessage, DnsResourceRecord, Domain, RecordType};
use crate::dns::dnssec::{DnskeyRdata, RrsigData, verify_rrsig};

/// A zone's DNSKEY RRset that has been accepted as trustworthy.
///
/// Holding one means a key in the set was vouched for from outside the zone (a
/// trust anchor or the parent's DS) and that key signed the whole set, so every
/// key in it, including the ZSKs, may sign the zone's data (RFC 4035 §5.2, §5.3.3).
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
    /// `owner` must be in canonical wire form. An absent RRset never verifies.
    pub(super) fn verify_rrset(
        &self,
        records: &[DnsResourceRecord],
        owner: &[u8],
        rtype: RecordType,
        now: u32,
    ) -> bool {
        let mut rrset: Vec<&DnsResourceRecord> = records
            .iter()
            .filter(|rr| rr.record_type == rtype && owned_by(rr, owner))
            .collect();
        if rrset.is_empty() {
            return false;
        }
        // RFC 4034 §6.3: the signed form is the RRset sorted by rdata, without duplicates.
        rrset.sort_by(|a, b| a.rdata.cmp(&b.rdata));
        rrset.dedup_by(|a, b| a.rdata == b.rdata);

        records
            .iter()
            .filter(|rr| rr.record_type == RecordType::RRSIG && owned_by(rr, owner))
            .filter_map(|rr| RrsigData::from_bytes(&rr.rdata).ok())
            .filter(|sig| {
                sig.type_covered == rtype.to_u16()
                    && sig.signer_name.eq_ignore_ascii_case(&self.zone)
            })
            .any(|sig| {
                let canonical: Vec<Vec<u8>> = rrset
                    .iter()
                    .map(|rr| encode_rr_canonical(rr, sig.original_ttl))
                    .collect();
                self.keys
                    .iter()
                    .filter(|key| key_tag(key) == Some(sig.key_tag))
                    .any(|key| verify_rrsig(&sig, key, &canonical, now).is_ok())
            })
    }
}

/// Whether `rr` is owned by `owner`, given in canonical wire form.
pub(super) fn owned_by(rr: &DnsResourceRecord, owner: &[u8]) -> bool {
    rr.name.to_canonical_wire() == owner
}

fn key_tag(dnskey_rdata: &[u8]) -> Option<u16> {
    DnskeyRdata::from_bytes(dnskey_rdata)
        .ok()
        .map(|key| key.key_tag(dnskey_rdata))
}

/// Encodes one RR in the canonical form that RRSIGs cover (RFC 4034 §6.2), with
/// the TTL replaced by the RRSIG's Original TTL.
pub(super) fn encode_rr_canonical(rr: &DnsResourceRecord, original_ttl: u32) -> Vec<u8> {
    let owner = rr.name.to_canonical_wire();
    let mut out = Vec::with_capacity(owner.len() + 10 + rr.rdata.len());
    out.extend_from_slice(&owner);
    out.extend_from_slice(&rr.record_type.to_u16().to_be_bytes());
    out.extend_from_slice(&rr.record_class.to_bytes());
    out.extend_from_slice(&original_ttl.to_be_bytes());
    out.extend_from_slice(&(rr.rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(&rr.rdata);
    out
}
