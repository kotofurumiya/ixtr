//! Signed denial-of-existence records from one zone and what they prove about
//! names in it (RFC 4035 §5.4, RFC 5155 §8).
//!
//! Each proof starts from the same question: does a name own records, and if
//! not, what is its closest encloser? NXDOMAIN, NODATA, wildcard answers and
//! the delegation walk all read their verdict from that answer.

use crate::dns::dns_message::{DnsResourceRecord, RecordType};
use crate::dns::dnssec::ValidationState;
use crate::dns::dnssec::nsec::{
    NsecRdata, bitmap_has_type, covers_name, is_strict_subdomain, names_equal, self_and_ancestors,
};
use crate::dns::dnssec::nsec3::{Nsec3Rdata, decode_hashed_label};

use super::zone_keys::ZoneKeys;

/// What a zone's signed NSEC or NSEC3 records establish about one name.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum NameProof<'a> {
    /// The name owns records of exactly the types in this type bitmap.
    Owner(&'a [u8]),
    /// The name owns no records but has descendants that do.
    EmptyNonTerminal,
    /// The name does not exist. `closest_encloser` is its deepest ancestor that
    /// does, in canonical wire form.
    Absent { closest_encloser: Vec<u8> },
    /// An Opt-Out NSEC3 covers the name's next closer name, so an unsigned
    /// delegation may exist there without any NSEC3 of its own (RFC 5155 §6).
    OptOut,
    /// The zone's NSEC3 records cost more hashing than this validator spends,
    /// so the zone is treated as unsigned (RFC 9276 §3.2).
    TooCostly,
}

/// What the denial records say about the wildcard at a closest encloser.
enum WildcardProof<'a> {
    /// The wildcard owns records of exactly the types in this type bitmap.
    Exists(&'a [u8]),
    /// No wildcard exists, so nothing can be synthesized from it.
    Absent,
}

/// The NSEC and NSEC3 records of one section that a zone's keys have signed.
///
/// Records signed by any other zone are dropped, so a proof never mixes data
/// from two zones.
pub(super) struct DenialRecords<'a> {
    /// Canonical wire form of the zone apex.
    zone: Vec<u8>,
    nsec: Vec<VerifiedNsec<'a>>,
    nsec3: Vec<Nsec3Chain<'a>>,
    /// Whether signed NSEC3 records were set aside for exceeding
    /// [`MAX_NSEC3_ITERATIONS`] or [`MAX_NSEC3_CHAINS`].
    nsec3_too_costly: bool,
}

impl<'a> DenialRecords<'a> {
    /// Keeps the NSEC and NSEC3 records in `records` that `keys` signed and
    /// that verify at time `now`.
    pub(super) fn collect(records: &'a [DnsResourceRecord], keys: &ZoneKeys, now: u32) -> Self {
        let nsec = records
            .iter()
            .filter(|rr| rr.record_type == RecordType::NSEC)
            .filter_map(|rr| {
                let owner = rr.name.to_canonical_wire();
                let rdata = NsecRdata::from_bytes(&rr.rdata)?;
                keys.verify_rrset(records, &owner, RecordType::NSEC, now)
                    .then_some(VerifiedNsec { owner, rdata })
            })
            .collect();
        let mut nsec3: Vec<Nsec3Chain<'a>> = Vec::new();
        let mut nsec3_too_costly = false;
        for rr in records
            .iter()
            .filter(|rr| rr.record_type == RecordType::NSEC3)
        {
            let Some(record) = VerifiedNsec3::verify(rr, records, keys, now) else {
                continue;
            };
            if record.rdata.iterations > MAX_NSEC3_ITERATIONS {
                nsec3_too_costly = true;
                continue;
            }
            let chain = nsec3
                .iter()
                .position(|chain| chain.parameters().same_parameters(&record.rdata));
            match chain {
                Some(i) => nsec3[i].records.push(record),
                None if nsec3.len() < MAX_NSEC3_CHAINS => nsec3.push(Nsec3Chain {
                    records: vec![record],
                }),
                None => nsec3_too_costly = true,
            }
        }
        Self {
            zone: keys.zone().to_vec(),
            nsec,
            nsec3,
            nsec3_too_costly,
        }
    }

    /// Returns what these records prove about `name`, or `None` when they
    /// prove nothing about it.
    pub(super) fn prove(&self, name: &[u8]) -> Option<NameProof<'a>> {
        self.prove_with_nsec(name)
            .or_else(|| self.prove_with_nsec3(name))
            .or_else(|| self.nsec3_too_costly.then_some(NameProof::TooCostly))
    }

    /// Judges a NXDOMAIN answer for `name`.
    ///
    /// The name must be absent and so must the wildcard that could have stood
    /// in for it (RFC 4035 §3.1.3.2, RFC 5155 §8.4). An Opt-Out span over the
    /// next closer name only shows that no signed name is there, which leaves
    /// the answer Insecure (RFC 5155 §9.2).
    pub(super) fn nxdomain(&self, name: &[u8]) -> ValidationState {
        match self.prove(name) {
            Some(NameProof::Absent { closest_encloser })
                if matches!(
                    self.wildcard(&closest_encloser),
                    Some(WildcardProof::Absent)
                ) =>
            {
                ValidationState::Secure
            }
            Some(NameProof::OptOut | NameProof::TooCostly) => ValidationState::Insecure,
            _ => ValidationState::Bogus,
        }
    }

    /// Judges a NOERROR answer that holds no `qtype` RRset for `name`.
    ///
    /// The name, or the wildcard that answers for it, must exist without
    /// `qtype` and without a CNAME, which would have been returned instead
    /// (RFC 4035 §3.1.3.1, RFC 5155 §8.5 to §8.7). An Opt-Out span only
    /// explains a missing DS, at an unsigned delegation (RFC 5155 §9.2).
    pub(super) fn nodata(&self, name: &[u8], qtype: RecordType) -> ValidationState {
        let lacks_answer = |bitmap: &[u8]| {
            !bitmap_has_type(bitmap, qtype.to_u16())
                && !bitmap_has_type(bitmap, RecordType::CNAME.to_u16())
        };
        let proven = match self.prove(name) {
            Some(NameProof::Owner(bitmap)) => lacks_answer(bitmap),
            Some(NameProof::EmptyNonTerminal) => true,
            Some(NameProof::Absent { closest_encloser }) => matches!(
                self.wildcard(&closest_encloser),
                Some(WildcardProof::Exists(bitmap)) if lacks_answer(bitmap)
            ),
            Some(NameProof::OptOut) if qtype == RecordType::DS => {
                return ValidationState::Insecure;
            }
            Some(NameProof::TooCostly) => return ValidationState::Insecure,
            Some(NameProof::OptOut) | None => false,
        };
        if proven {
            ValidationState::Secure
        } else {
            ValidationState::Bogus
        }
    }

    /// Returns whether these records show that no name closer to `name` than
    /// `closest_encloser` exists, which an answer synthesized from the wildcard
    /// at `closest_encloser` needs (RFC 4035 §5.3.4, RFC 5155 §8.8).
    pub(super) fn proves_expansion(&self, name: &[u8], closest_encloser: &[u8]) -> bool {
        let by_nsec = self.nsec.iter().any(|nsec| {
            nsec.covers(name) && names_equal(nsec.closest_encloser(name), closest_encloser)
        });
        let by_nsec3 = || {
            next_closer(name, closest_encloser)
                .is_some_and(|next_closer| self.nsec3_covering(next_closer).is_some())
        };
        by_nsec || by_nsec3()
    }

    fn prove_with_nsec(&self, name: &[u8]) -> Option<NameProof<'a>> {
        if let Some(nsec) = self.nsec.iter().find(|n| names_equal(&n.owner, name)) {
            return Some(NameProof::Owner(nsec.rdata.type_bitmap));
        }
        let nsec = self.nsec.iter().find(|n| n.covers(name))?;
        // An NSEC that skips over `name` straight to one of its descendants
        // shows `name` exists only as the parent of other names.
        if is_strict_subdomain(nsec.rdata.next_name, name) {
            return Some(NameProof::EmptyNonTerminal);
        }
        Some(NameProof::Absent {
            closest_encloser: nsec.closest_encloser(name).to_vec(),
        })
    }

    /// Proves `name` with NSEC3 records: either one matches it, or the closest
    /// provable encloser proof applies (RFC 5155 §8.3).
    fn prove_with_nsec3(&self, name: &[u8]) -> Option<NameProof<'a>> {
        if let Some(record) = self.nsec3_matching(name) {
            return Some(NameProof::Owner(record.rdata.type_bitmap));
        }
        // Walk up from `name` to the apex, keeping the previous step as the
        // next closer name of whichever ancestor turns out to be the closest
        // encloser.
        let mut next_closer = name;
        for encloser in self_and_ancestors(name).skip(1) {
            if let Some(record) = self.nsec3_matching(encloser) {
                // RFC 5155 §8.3: names below a delegation or a DNAME are not
                // part of this zone, so such an encloser proves nothing.
                if cuts_off_descendants(record.rdata.type_bitmap) {
                    return None;
                }
                // Ranges of an old and a new NSEC3 chain can overlap while a
                // zone is re-signed; any Opt-Out span among them leaves room
                // for an unsigned delegation.
                let mut covering = self
                    .nsec3
                    .iter()
                    .flat_map(|chain| chain.covering(next_closer))
                    .peekable();
                covering.peek()?;
                return Some(if covering.any(|r| r.rdata.opt_out()) {
                    NameProof::OptOut
                } else {
                    NameProof::Absent {
                        closest_encloser: encloser.to_vec(),
                    }
                });
            }
            if names_equal(encloser, &self.zone) {
                break;
            }
            next_closer = encloser;
        }
        None
    }

    /// Returns what the records say about the wildcard directly below
    /// `closest_encloser`.
    fn wildcard(&self, closest_encloser: &[u8]) -> Option<WildcardProof<'a>> {
        let mut wildcard = vec![1, b'*'];
        wildcard.extend_from_slice(closest_encloser);

        if let Some(nsec) = self.nsec.iter().find(|n| names_equal(&n.owner, &wildcard)) {
            return Some(WildcardProof::Exists(nsec.rdata.type_bitmap));
        }
        if self.nsec.iter().any(|n| n.covers(&wildcard)) {
            return Some(WildcardProof::Absent);
        }
        if let Some(record) = self.nsec3_matching(&wildcard) {
            return Some(WildcardProof::Exists(record.rdata.type_bitmap));
        }
        self.nsec3_covering(&wildcard)
            .map(|_| WildcardProof::Absent)
    }

    fn nsec3_matching(&self, name: &[u8]) -> Option<&VerifiedNsec3<'a>> {
        self.nsec3.iter().find_map(|chain| chain.matching(name))
    }

    fn nsec3_covering(&self, name: &[u8]) -> Option<&VerifiedNsec3<'a>> {
        self.nsec3
            .iter()
            .find_map(|chain| chain.covering(name).next())
    }
}

/// An NSEC record whose signature has been checked.
struct VerifiedNsec<'a> {
    /// Canonical wire form of the owner name.
    owner: Vec<u8>,
    rdata: NsecRdata<'a>,
}

impl VerifiedNsec<'_> {
    /// Whether this record proves that `name` owns nothing, by `name` sorting
    /// strictly between its owner and its next name.
    ///
    /// RFC 6840 §4.1: an NSEC at a delegation comes from the parent side of the
    /// cut, and one at a DNAME redirects everything below it, so neither says
    /// anything about the names beneath its owner.
    fn covers(&self, name: &[u8]) -> bool {
        covers_name(&self.owner, self.rdata.next_name, name)
            && !(cuts_off_descendants(self.rdata.type_bitmap)
                && is_strict_subdomain(name, &self.owner))
    }

    /// Returns the deepest ancestor of `name` that this record shows to exist,
    /// for a `name` it covers.
    ///
    /// Both ends of the record exist, and every ancestor they share with
    /// `name` exists with them; nothing between them does.
    fn closest_encloser<'n>(&self, name: &'n [u8]) -> &'n [u8] {
        let by_owner = common_ancestor(name, &self.owner);
        let by_next = common_ancestor(name, self.rdata.next_name);
        if by_owner.len() >= by_next.len() {
            by_owner
        } else {
            by_next
        }
    }
}

/// An NSEC3 record whose signature has been checked.
struct VerifiedNsec3<'a> {
    hashed_owner: Vec<u8>,
    rdata: Nsec3Rdata<'a>,
}

impl<'a> VerifiedNsec3<'a> {
    /// Accepts `rr` if it is an NSEC3 of the zone of `keys`, signed by it and
    /// valid at time `now`. `records` is the section that holds its RRSIG.
    fn verify(
        rr: &'a DnsResourceRecord,
        records: &[DnsResourceRecord],
        keys: &ZoneKeys,
        now: u32,
    ) -> Option<Self> {
        let owner = rr.name.to_canonical_wire();
        // An NSEC3 owner is exactly one hash label directly under the zone apex.
        let (&label_len, rest) = owner.split_first()?;
        let (label, apex) = rest.split_at_checked(label_len as usize)?;
        if !names_equal(apex, keys.zone()) {
            return None;
        }
        let hashed_owner = decode_hashed_label(label)?;
        let rdata = Nsec3Rdata::from_bytes(&rr.rdata)?;
        keys.verify_rrset(records, &owner, RecordType::NSEC3, now)
            .then_some(Self {
                hashed_owner,
                rdata,
            })
    }
}

/// NSEC3 records that share one hash algorithm, iteration count and salt, so
/// a single hash of a name can be compared against all of them.
///
/// A zone has one chain, or two while it changes its NSEC3 parameters.
struct Nsec3Chain<'a> {
    /// Never empty.
    records: Vec<VerifiedNsec3<'a>>,
}

impl<'a> Nsec3Chain<'a> {
    fn parameters(&self) -> &Nsec3Rdata<'a> {
        &self.records[0].rdata
    }

    /// Returns the record whose owner is the hash of `name`.
    fn matching(&self, name: &[u8]) -> Option<&VerifiedNsec3<'a>> {
        let hash = self.parameters().hash(name)?;
        self.records.iter().find(|r| r.hashed_owner == hash)
    }

    /// Iterates the records whose hash range covers `name`.
    fn covering(&self, name: &[u8]) -> impl Iterator<Item = &VerifiedNsec3<'a>> {
        let hash = self.parameters().hash(name);
        self.records.iter().filter(move |r| {
            hash.as_deref()
                .is_some_and(|hash| r.rdata.covers(&r.hashed_owner, hash))
        })
    }
}

/// The highest NSEC3 iteration count this validator hashes with. Each
/// iteration is one more SHA-1 per name checked; above this, the zone is
/// treated as unsigned (RFC 9276 §3.2). BIND and Unbound use the same limit.
///
/// The sender chooses the iteration count, so without this cap a single
/// closest encloser proof can cost unbounded CPU (CVE-2023-50868).
const MAX_NSEC3_ITERATIONS: u16 = 150;

/// The most NSEC3 parameter sets one proof may use. Every extra set means
/// hashing each name again, which bounds the same cost as
/// `MAX_NSEC3_ITERATIONS` (CVE-2023-50868).
const MAX_NSEC3_CHAINS: usize = 2;

/// Whether a name with these types hands everything below it elsewhere: a
/// delegation (NS without SOA) or a DNAME.
fn cuts_off_descendants(bitmap: &[u8]) -> bool {
    let has = |rtype: RecordType| bitmap_has_type(bitmap, rtype.to_u16());
    has(RecordType::DNAME) || (has(RecordType::NS) && !has(RecordType::SOA))
}

/// Returns the deepest name that is both `name` or an ancestor of it and
/// `other` or an ancestor of it.
fn common_ancestor<'n>(name: &'n [u8], other: &[u8]) -> &'n [u8] {
    self_and_ancestors(name)
        .find(|ancestor| names_equal(ancestor, other) || is_strict_subdomain(other, ancestor))
        .unwrap_or(&name[name.len() - 1..])
}

/// Returns the ancestor of `name` (or `name` itself) one label longer than
/// `closest_encloser`, or `None` when `name` is not below it.
fn next_closer<'n>(name: &'n [u8], closest_encloser: &[u8]) -> Option<&'n [u8]> {
    let mut previous = None;
    for ancestor in self_and_ancestors(name) {
        if names_equal(ancestor, closest_encloser) {
            return previous;
        }
        previous = Some(ancestor);
    }
    None
}
