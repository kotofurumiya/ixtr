//! The CNAME and DNAME redirections an answer follows from the query name to
//! the name that finally answers it.
//!
//! Each name on the way may sit in a different zone, so both the chain fetcher
//! and the validator walk this same chain: one to learn which zones to fetch
//! keys for, the other to check each step against its own zone.

use crate::dns::dns_message::{DnsResourceRecord, Domain, RecordType};
use crate::dns::dnssec::nsec::{is_strict_subdomain, names_equal, self_and_ancestors};

/// The most redirections followed before giving up on an answer. Matches the
/// common resolver limit; real chains rarely go past three or four.
const MAX_ALIASES: usize = 8;

/// RFC 1035 §3.1: the longest a domain name may be in wire form.
const MAX_NAME_LEN: usize = 255;

/// One redirection from a name to another.
#[derive(Debug, PartialEq, Eq)]
pub struct Alias {
    /// The name being redirected, in canonical wire form.
    pub owner: Vec<u8>,
    /// Owner of the DNAME whose substitution produced `target`, or `None` when
    /// a CNAME at `owner` did.
    pub dname: Option<Vec<u8>>,
    /// Where the redirection points, in canonical wire form.
    pub target: Vec<u8>,
}

/// The redirections that lead from a query name through one answer section.
#[derive(Debug, PartialEq, Eq)]
pub struct AliasChain {
    /// Every redirection taken, in order.
    pub aliases: Vec<Alias>,
    /// The name the chain ends at, which owns the answer or its absence. `None`
    /// when the chain loops, grows past the length limit, or synthesizes a name
    /// too long to exist.
    pub terminal: Option<Vec<u8>>,
}

impl AliasChain {
    /// Follows the aliases in `answers` from `qname` for a `qtype` query.
    ///
    /// A name that owns a `qtype` RRset ends the chain, so a CNAME or DNAME
    /// query stops at the first name owning that type. Where a DNAME applies,
    /// its substitution decides the target (RFC 6672 §3.3), and an accompanying
    /// CNAME counts only when it agrees with it.
    pub fn follow(qname: &str, qtype: RecordType, answers: &[DnsResourceRecord]) -> Self {
        let mut aliases: Vec<Alias> = Vec::new();
        let mut name = Domain::new(qname).to_canonical_wire();
        loop {
            let owns = |rtype: RecordType| {
                answers
                    .iter()
                    .any(|rr| rr.record_type == rtype && rr.name.to_canonical_wire() == name)
            };
            if owns(qtype) || qtype == RecordType::ANY {
                break;
            }
            let cname = answers
                .iter()
                .filter(|rr| rr.record_type == RecordType::CNAME)
                .filter(|rr| rr.name.to_canonical_wire() == name)
                .find_map(|rr| canonical_name(&rr.rdata));
            let dname = (qtype != RecordType::DNAME)
                .then(|| dname_substitution(&name, answers))
                .flatten();
            let alias = match (cname, dname) {
                (Some(cname), Some((_, synthesized))) if cname != synthesized => Alias {
                    owner: name,
                    dname: None,
                    target: cname,
                },
                (_, Some((owner, synthesized))) => Alias {
                    owner: name,
                    dname: Some(owner),
                    target: synthesized,
                },
                (Some(cname), None) => Alias {
                    owner: name,
                    dname: None,
                    target: cname,
                },
                (None, None) => break,
            };
            let looped = aliases.iter().any(|a| names_equal(&a.owner, &alias.target))
                || names_equal(&alias.owner, &alias.target);
            let too_long = alias.target.len() > MAX_NAME_LEN;
            name = alias.target.clone();
            aliases.push(alias);
            if looped || too_long || aliases.len() > MAX_ALIASES {
                return Self {
                    aliases,
                    terminal: None,
                };
            }
        }
        Self {
            aliases,
            terminal: Some(name),
        }
    }

    /// Iterates every name the chain visits, from the query name to the
    /// terminal, in canonical wire form.
    pub fn names(&self) -> impl Iterator<Item = &[u8]> {
        self.aliases
            .iter()
            .map(|a| a.owner.as_slice())
            .chain(self.terminal.as_deref())
    }
}

/// Returns a domain name from rdata in canonical wire form, or `None` when the
/// rdata does not hold one.
fn canonical_name(rdata: &[u8]) -> Option<Vec<u8>> {
    let name = Domain::from_uncompressed_wire(rdata)?;
    Some(Domain::new(name).to_canonical_wire())
}

/// Finds a DNAME at a strict ancestor of `name` and returns its owner with the
/// name it rewrites `name` into (RFC 6672 §2.2). The deepest DNAME wins.
fn dname_substitution(name: &[u8], answers: &[DnsResourceRecord]) -> Option<(Vec<u8>, Vec<u8>)> {
    self_and_ancestors(name).skip(1).find_map(|ancestor| {
        let target = answers
            .iter()
            .filter(|rr| rr.record_type == RecordType::DNAME)
            .filter(|rr| names_equal(&rr.name.to_canonical_wire(), ancestor))
            .find_map(|rr| canonical_name(&rr.rdata))?;
        debug_assert!(is_strict_subdomain(name, ancestor));
        // Keep the labels of `name` below the DNAME owner and graft them onto
        // the DNAME target; both parts are already in canonical form.
        let prefix = &name[..name.len() - ancestor.len()];
        let mut synthesized = prefix.to_vec();
        synthesized.extend_from_slice(&target);
        Some((ancestor.to_vec(), synthesized))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::dns_message::RecordClass;

    fn rr(owner: &str, rtype: RecordType, rdata: Vec<u8>) -> DnsResourceRecord {
        DnsResourceRecord::new(Domain::new(owner), rtype, RecordClass::IN, 300, rdata)
    }

    fn alias(owner: &str, rtype: RecordType, target: &str) -> DnsResourceRecord {
        rr(owner, rtype, Domain::new(target).to_canonical_wire())
    }

    fn wire(name: &str) -> Vec<u8> {
        Domain::new(name).to_canonical_wire()
    }

    #[test]
    fn answer_at_the_query_name_ends_the_chain_there() {
        let answers = [rr("www.example.com", RecordType::A, vec![192, 0, 2, 1])];
        let chain = AliasChain::follow("WWW.Example.com.", RecordType::A, &answers);
        assert!(chain.aliases.is_empty());
        assert_eq!(chain.terminal, Some(wire("www.example.com")));
    }

    #[test]
    fn cnames_are_followed_to_the_answering_name() {
        let answers = [
            alias("www.example.com", RecordType::CNAME, "cdn.example.net"),
            alias("cdn.example.net", RecordType::CNAME, "edge.example.org"),
            rr("edge.example.org", RecordType::A, vec![192, 0, 2, 1]),
        ];
        let chain = AliasChain::follow("www.example.com", RecordType::A, &answers);
        let names: Vec<&[u8]> = chain.names().collect();
        assert_eq!(
            names,
            vec![
                &wire("www.example.com")[..],
                &wire("cdn.example.net"),
                &wire("edge.example.org")
            ]
        );
    }

    #[test]
    fn cname_query_stops_at_the_cname() {
        let answers = [alias(
            "www.example.com",
            RecordType::CNAME,
            "cdn.example.net",
        )];
        let chain = AliasChain::follow("www.example.com", RecordType::CNAME, &answers);
        assert!(chain.aliases.is_empty());
    }

    #[test]
    fn dname_rewrites_the_suffix_below_its_owner() {
        let answers = [alias("old.example", RecordType::DNAME, "new.example")];
        let chain = AliasChain::follow("a.b.old.example", RecordType::A, &answers);
        assert_eq!(
            chain.aliases,
            vec![Alias {
                owner: wire("a.b.old.example"),
                dname: Some(wire("old.example")),
                target: wire("a.b.new.example"),
            }]
        );
        assert_eq!(chain.terminal, Some(wire("a.b.new.example")));
    }

    #[test]
    fn cname_that_disagrees_with_the_dname_is_followed_as_a_plain_cname() {
        let answers = [
            alias("old.example", RecordType::DNAME, "new.example"),
            alias("www.old.example", RecordType::CNAME, "evil.example"),
        ];
        let chain = AliasChain::follow("www.old.example", RecordType::A, &answers);
        assert_eq!(chain.aliases[0].dname, None);
        assert_eq!(chain.terminal, Some(wire("evil.example")));
    }

    #[test]
    fn loop_leaves_no_terminal() {
        let answers = [
            alias("a.example", RecordType::CNAME, "b.example"),
            alias("b.example", RecordType::CNAME, "a.example"),
        ];
        let chain = AliasChain::follow("a.example", RecordType::A, &answers);
        assert_eq!(chain.terminal, None);
    }

    #[test]
    fn chain_past_the_limit_leaves_no_terminal() {
        let answers: Vec<_> = (0..=MAX_ALIASES)
            .map(|i| {
                alias(
                    &format!("n{i}.example"),
                    RecordType::CNAME,
                    &format!("n{}.example", i + 1),
                )
            })
            .collect();
        let chain = AliasChain::follow("n0.example", RecordType::A, &answers);
        assert_eq!(chain.terminal, None);
    }
}
