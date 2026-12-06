//! Special-use zones that a resolver answers itself instead of forwarding.
//!
//! A query for a name in one of these zones asks about the resolver that
//! receives it, so an upstream's answer would describe the wrong server.

/// Zones answered locally, lowercase and without the trailing root dot.
///
/// `resolver.arpa`: RFC 9462 §6.1 says a forwarder should not send these
/// queries upstream. A client that receives the upstream's Designated
/// Resolver records may switch all its queries to that upstream over an
/// encrypted transport, which bypasses this server and its zones. This server
/// offers no encrypted transport, so it has no Designated Resolver to
/// advertise and RFC 9462 §4 asks for NODATA.
const LOCALLY_SERVED_ZONES: &[&str] = &["resolver.arpa"];

/// Reports whether `qname` is at or below a zone this server must answer
/// itself with NODATA rather than forward upstream.
///
/// Matching is case-insensitive and tolerates a trailing root dot.
pub fn is_locally_served(qname: &str) -> bool {
    let name = qname.trim_end_matches('.').to_ascii_lowercase();
    LOCALLY_SERVED_ZONES.iter().any(|zone| {
        name == *zone
            || name
                .strip_suffix(zone)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_zone_apex_and_subdomains() {
        assert!(is_locally_served("resolver.arpa"));
        assert!(is_locally_served("_dns.resolver.arpa"));
        assert!(is_locally_served("a.b._dns.resolver.arpa"));
    }

    #[test]
    fn matches_case_insensitively_with_trailing_dot() {
        assert!(is_locally_served("_DNS.Resolver.ARPA."));
    }

    #[test]
    fn rejects_names_outside_the_zone() {
        assert!(!is_locally_served("arpa"));
        assert!(!is_locally_served("notresolver.arpa"));
        assert!(!is_locally_served("resolver.arpa.example.com"));
        assert!(!is_locally_served("example.com"));
    }
}
