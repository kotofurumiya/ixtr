/// Strips trailing dot and lowercases the zone name, normalizing API input
/// to the internal representation used by the DNS store.
pub(super) fn normalize_zone(zone: &str) -> String {
    zone.trim_end_matches('.').to_ascii_lowercase()
}
