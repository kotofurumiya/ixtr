// Generates identifiers for service instances that did not supply their own.

use rand::RngExt;

/// Generates a random instance identifier: 128 bits of randomness hex-encoded,
/// the same low-collision approach as a UUIDv4 without pulling in a dedicated
/// crate. Used both by the server (`POST .../instances`, when the client omits
/// an instance_id) and by the CLI client (to pick a stable id reused across
/// renewals within one process run).
pub fn generate_instance_id() -> String {
    let bytes: [u8; 16] = rand::rng().random();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_instance_id_produces_32_hex_chars() {
        let id = generate_instance_id();
        assert_eq!(id.len(), 32);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
    }
}
