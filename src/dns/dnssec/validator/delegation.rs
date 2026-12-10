//! Reads the parent zone's answer to a DS query to decide whether a zone cut sits
//! at a name and, if so, whether the child zone below it is signed.
//!
//! RFC 4035 §5.2 makes this the step that carries the chain of trust down one
//! level: a signed DS RRset passes trust to the child, while a signed proof that
//! no DS exists at a delegation ends it (RFC 4035 §5.4, RFC 5155 §8.5, §8.6).

use crate::dns::dns_message::{DnsMessage, DnsResourceRecord, Domain, RecordType, ResponseCode};
use crate::dns::dnssec::ValidationState;
use crate::dns::dnssec::nsec::{bitmap_has_type, is_strict_subdomain};

use super::denial::{DenialRecords, NameProof};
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
    /// A signed proof shows the name does not exist, so neither it nor any name
    /// below it can be a cut.
    Nonexistent,
    /// The response carries no verdict, such as an upstream failure.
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
        let name = Domain::new(name).to_canonical_wire();
        let denial = DenialRecords::collect(&response.authority, parent, now);
        match response.header.response_code {
            ResponseCode::NoError => {}
            ResponseCode::NameError => {
                return match denial.nxdomain(&name) {
                    ValidationState::Secure => Self::Nonexistent,
                    // An Opt-Out span may hide an unsigned delegation above `name`.
                    ValidationState::Insecure => Self::Unsigned,
                    _ => Self::Unproven,
                };
            }
            _ => return Self::Unknown,
        }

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
        match denial.prove(&name) {
            Some(NameProof::Owner(bitmap)) => Self::from_type_bitmap(bitmap),
            Some(NameProof::EmptyNonTerminal) => Self::NoCut,
            // RFC 5155 §8.6: an Opt-Out span over the name leaves room for an
            // unsigned delegation there.
            Some(NameProof::OptOut) => Self::Unsigned,
            // RFC 9276 §3.2: NSEC3 records too costly to check leave the zone
            // treated as unsigned.
            Some(NameProof::TooCostly) => Self::Unsigned,
            // A name that does not exist can still answer through a wildcard,
            // which owns no DS and so is no cut; otherwise the NOERROR answer
            // contradicts the records.
            Some(NameProof::Absent { .. })
                if denial.nodata(&name, RecordType::DS) == ValidationState::Secure =>
            {
                Self::NoCut
            }
            Some(NameProof::Absent { .. }) | None => Self::Unproven,
        }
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
