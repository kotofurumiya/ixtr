//! Reads the parent zone's answer to a DS query to decide whether a zone cut sits
//! at a name and, if so, whether the child zone below it is signed.
//!
//! RFC 4035 §5.2 makes this the step that carries the chain of trust down one
//! level: a signed DS RRset passes trust to the child, while a signed proof that
//! no DS exists at a delegation ends it (RFC 4035 §5.4, RFC 5155 §8.5, §8.6).

use crate::dns::dns_message::{DnsMessage, DnsResourceRecord, Domain, RecordType, ResponseCode};
use crate::dns::dnssec::nsec::{
    NsecRdata, bitmap_has_type, covers_name, is_strict_subdomain, names_equal, self_and_ancestors,
};
use crate::dns::dnssec::nsec3::{Nsec3Rdata, decode_hashed_label};

use super::zone_keys::{ZoneKeys, owned_by};

/// What the parent zone's DS response says about one name below it.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Delegation {
    /// A signed DS RRset exists: the child is a signed zone vouched for by these
    /// DS rdata.
    Signed(Vec<Vec<u8>>),
    /// A signed proof shows a delegation without DS: everything below is unsigned.
    Unsigned,
    /// A signed proof shows the name is inside the parent zone, not a cut.
    NoCut,
    /// The response carries no verdict, such as an upstream failure or a name that
    /// does not exist.
    Unknown,
    /// The response claims a state the parent's signatures do not back up.
    Unproven,
}

impl Delegation {
    /// Classifies `response`, the answer to a DS query for `name`, using the keys
    /// of the zone that must hold that DS RRset or its denial.
    pub(super) fn from_ds_response(
        name: &str,
        response: &DnsMessage,
        parent: &ZoneKeys,
        now: u32,
    ) -> Self {
        if response.header.response_code != ResponseCode::NoError {
            return Self::Unknown;
        }
        let name = Domain::new(name).to_canonical_wire();

        let ds_rdata: Vec<Vec<u8>> = response
            .answers
            .iter()
            .filter(|rr| rr.record_type == RecordType::DS && owned_by(rr, &name))
            .map(|rr| rr.rdata.clone())
            .collect();
        if !ds_rdata.is_empty() {
            return if parent.verify_rrset(&response.answers, &name, RecordType::DS, now) {
                Self::Signed(ds_rdata)
            } else {
                Self::Unproven
            };
        }

        if is_signed_alias(&name, &response.answers, parent, now) {
            return Self::NoCut;
        }
        nsec_proof(&name, &response.authority, parent, now)
            .or_else(|| nsec3_proof(&name, &response.authority, parent, now))
            .unwrap_or(Self::Unproven)
    }

    /// Reads the type bitmap of a denial record that matches the DS owner name.
    fn from_type_bitmap(bitmap: &[u8]) -> Self {
        let has = |rtype: RecordType| bitmap_has_type(bitmap, rtype.to_u16());
        // A DS bit contradicts the missing DS RRset, and an SOA bit means the
        // record came from the child apex rather than the parent side of the cut
        // (RFC 6840 §4.1).
        if has(RecordType::DS) || has(RecordType::SOA) {
            Self::Unproven
        } else if has(RecordType::NS) {
            Self::Unsigned
        } else {
            Self::NoCut
        }
    }
}

/// A CNAME at the name, or a DNAME above it, means the name cannot be a zone cut
/// (RFC 2181 §10.1, RFC 6672 §2.4), so a signed alias settles the question.
fn is_signed_alias(
    name: &[u8],
    answers: &[DnsResourceRecord],
    parent: &ZoneKeys,
    now: u32,
) -> bool {
    let cname = parent.verify_rrset(answers, name, RecordType::CNAME, now);
    let dname = answers
        .iter()
        .filter(|rr| rr.record_type == RecordType::DNAME)
        .map(|rr| rr.name.to_canonical_wire())
        .filter(|owner| is_strict_subdomain(name, owner))
        .any(|owner| parent.verify_rrset(answers, &owner, RecordType::DNAME, now));
    cname || dname
}

/// Looks for a signed NSEC record that settles the delegation status of `name`.
fn nsec_proof(
    name: &[u8],
    authority: &[DnsResourceRecord],
    parent: &ZoneKeys,
    now: u32,
) -> Option<Delegation> {
    authority
        .iter()
        .filter(|rr| rr.record_type == RecordType::NSEC)
        .find_map(|rr| {
            let owner = rr.name.to_canonical_wire();
            let nsec = NsecRdata::from_bytes(&rr.rdata)?;
            if !parent.verify_rrset(authority, &owner, RecordType::NSEC, now) {
                return None;
            }
            if names_equal(&owner, name) {
                return Some(Delegation::from_type_bitmap(nsec.type_bitmap));
            }
            // An NSEC that skips over `name` to one of its descendants shows that
            // `name` is an empty non-terminal, which cannot be a delegation.
            (covers_name(&owner, nsec.next_name, name) && is_strict_subdomain(nsec.next_name, name))
                .then_some(Delegation::NoCut)
        })
}

/// An NSEC3 record from the parent zone whose signature has been checked.
struct VerifiedNsec3<'a> {
    hashed_owner: Vec<u8>,
    rdata: Nsec3Rdata<'a>,
}

/// Looks for signed NSEC3 records that settle the delegation status of `name`.
///
/// Either an NSEC3 matches `name` and its bitmap decides, or the closest provable
/// encloser proof (RFC 5155 §8.3) shows the next closer name is covered by an
/// Opt-Out NSEC3, which leaves `name` an unsigned delegation (RFC 5155 §8.6).
fn nsec3_proof(
    name: &[u8],
    authority: &[DnsResourceRecord],
    parent: &ZoneKeys,
    now: u32,
) -> Option<Delegation> {
    let records: Vec<VerifiedNsec3<'_>> = authority
        .iter()
        .filter(|rr| rr.record_type == RecordType::NSEC3)
        .filter_map(|rr| {
            let owner = rr.name.to_canonical_wire();
            // An NSEC3 owner is exactly one hash label directly under the zone apex.
            let (&label_len, rest) = owner.split_first()?;
            let (label, apex) = rest.split_at_checked(label_len as usize)?;
            if !names_equal(apex, parent.zone()) {
                return None;
            }
            let hashed_owner = decode_hashed_label(label)?;
            let rdata = Nsec3Rdata::from_bytes(&rr.rdata)?;
            parent
                .verify_rrset(authority, &owner, RecordType::NSEC3, now)
                .then_some(VerifiedNsec3 {
                    hashed_owner,
                    rdata,
                })
        })
        .collect();
    if records.is_empty() {
        return None;
    }
    let matching = |n: &[u8]| records.iter().find(|r| r.rdata.matches(&r.hashed_owner, n));

    if let Some(r) = matching(name) {
        return Some(Delegation::from_type_bitmap(r.rdata.type_bitmap));
    }

    // Walk up from `name` to the apex, keeping the previous step as the next
    // closer name of whichever ancestor turns out to be the closest encloser.
    let mut next_closer = name;
    for encloser in self_and_ancestors(name).skip(1) {
        if matching(encloser).is_some() {
            let opt_out_covered = records
                .iter()
                .any(|r| r.rdata.opt_out() && r.rdata.covers(&r.hashed_owner, next_closer));
            return Some(if opt_out_covered {
                Delegation::Unsigned
            } else {
                Delegation::Unproven
            });
        }
        if names_equal(encloser, parent.zone()) {
            break;
        }
        next_closer = encloser;
    }
    Some(Delegation::Unproven)
}
