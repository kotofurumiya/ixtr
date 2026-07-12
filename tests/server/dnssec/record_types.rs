//! DNSSEC record type serving tests.
//!
//! Verifies that each DNSSEC-related record type is stored and returned verbatim
//! as specified by:
//!
//! - **RFC 4034**: Resource Records for DNS Security Extensions
//!   (DNSKEY §2, RRSIG §3, NSEC §4, DS §5)
//! - **RFC 5155**: NSEC3 §3, NSEC3PARAM §4
//! - **RFC 7344**: CDS §3.1, CDNSKEY §3.2

use super::super::helpers;

use ixtr::dns::dns_message::{DnsMessage, RecordType};
use ixtr::dns::dnssec::ValidationState;

/// DNSKEY records stored in the cache must be returned verbatim (RFC 4034 §2).
///
/// DNSKEY rdata: Flags(2) + Protocol(1) + Algorithm(1) + PublicKey(N).
/// Flags=257 (0x0101) sets Zone Key (bit 8) and Secure Entry Point (bit 0).
#[tokio::test]
async fn dnssec_dnskey_record_served_from_cache() {
    let srv = helpers::spawn_non_recursive().await;
    let rdata = vec![0x01, 0x01, 0x03, 0x0D, 0xDE, 0xAD, 0xBE, 0xEF];
    srv.store.insert_record(
        "dnskey.test",
        RecordType::DNSKEY,
        rdata.clone(),
        3600,
        ValidationState::Indeterminate,
    );

    let query = DnsMessage::query(500, "dnskey.test", RecordType::DNSKEY).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert!(!msg.answers.is_empty(), "DNSKEY record must be returned");
    assert_eq!(msg.answers[0].record_type, RecordType::DNSKEY);
    assert_eq!(msg.answers[0].rdata, rdata, "DNSKEY rdata must be verbatim");
}

/// RRSIG records stored in the cache must be returned verbatim (RFC 4034 §3).
///
/// RRSIG rdata: TypeCovered(2) + Algorithm(1) + Labels(1) + OrigTTL(4) +
/// SigExpiration(4) + SigInception(4) + KeyTag(2) + SignerName + Signature.
#[tokio::test]
async fn dnssec_rrsig_record_served_from_cache() {
    let srv = helpers::spawn_non_recursive().await;
    let rdata = vec![
        0x00, 0x01, // Type Covered = A (1)
        0x0D, // Algorithm = ECDSAP256SHA256 (13)
        0x02, // Labels = 2
        0x00, 0x00, 0x01, 0x2C, // Original TTL = 300
        0x66, 0x00, 0x00, 0x00, // Signature Expiration (stub)
        0x65, 0x00, 0x00, 0x00, // Signature Inception (stub)
        0x12, 0x34, // Key Tag
        0x04, b'r', b's', b'i', b'g', 0x04, b't', b'e', b's', b't',
        0x00, // signer "rsig.test."
        0xDE, 0xAD, 0xBE, 0xEF, // Signature (stub)
    ];
    srv.store.insert_record(
        "rsig.test",
        RecordType::RRSIG,
        rdata.clone(),
        300,
        ValidationState::Indeterminate,
    );

    let query = DnsMessage::query(501, "rsig.test", RecordType::RRSIG).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert!(!msg.answers.is_empty(), "RRSIG record must be returned");
    assert_eq!(msg.answers[0].record_type, RecordType::RRSIG);
    assert_eq!(msg.answers[0].rdata, rdata, "RRSIG rdata must be verbatim");
}

/// NSEC records stored in the cache must be returned verbatim (RFC 4034 §4).
///
/// NSEC rdata: NextDomainName + TypeBitMaps.
#[tokio::test]
async fn dnssec_nsec_record_served_from_cache() {
    let srv = helpers::spawn_non_recursive().await;
    // Next domain "b.test." + type bitmap asserting A (type 1 → window 0, byte 0, bit 6).
    let rdata = vec![
        0x01, b'b', 0x04, b't', b'e', b's', b't', 0x00, 0x00, 0x01, 0x40,
    ];
    srv.store.insert_record(
        "a.test",
        RecordType::NSEC,
        rdata.clone(),
        300,
        ValidationState::Indeterminate,
    );

    let query = DnsMessage::query(502, "a.test", RecordType::NSEC).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert!(!msg.answers.is_empty(), "NSEC record must be returned");
    assert_eq!(msg.answers[0].record_type, RecordType::NSEC);
    assert_eq!(msg.answers[0].rdata, rdata, "NSEC rdata must be verbatim");
}

/// DS records stored in the cache must be returned verbatim (RFC 4034 §5).
///
/// DS rdata: KeyTag(2) + Algorithm(1) + DigestType(1) + Digest(N).
#[tokio::test]
async fn dnssec_ds_record_served_from_cache() {
    let srv = helpers::spawn_non_recursive().await;
    let rdata = vec![
        0x12, 0x34, // Key Tag
        0x0D, // Algorithm = 13
        0x02, // Digest Type = SHA-256
        0xAB, 0xCD, 0xEF, 0x01,
    ];
    srv.store.insert_record(
        "ds.test",
        RecordType::DS,
        rdata.clone(),
        3600,
        ValidationState::Indeterminate,
    );

    let query = DnsMessage::query(503, "ds.test", RecordType::DS).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert!(!msg.answers.is_empty(), "DS record must be returned");
    assert_eq!(msg.answers[0].record_type, RecordType::DS);
    assert_eq!(msg.answers[0].rdata, rdata, "DS rdata must be verbatim");
}

/// NSEC3 records stored in the cache must be returned verbatim (RFC 5155 §3).
///
/// NSEC3 rdata: HashAlg(1) + Flags(1) + Iterations(2) + SaltLen(1) + Salt(N) +
/// HashLen(1) + NextHashedOwner(N) + TypeBitMaps.
#[tokio::test]
async fn dnssec_nsec3_record_served_from_cache() {
    let srv = helpers::spawn_non_recursive().await;
    let rdata = vec![
        0x01, // Hash Algorithm = SHA-1 (1)
        0x00, // Flags = 0 (no opt-out)
        0x00, 0x00, // Iterations = 0
        0x00, // Salt Length = 0
        0x14, // Hash Length = 20 (SHA-1 output size)
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x00, 0x01,
        0x40, // Type Bit Maps: window=0, len=1, A bit set
    ];
    srv.store.insert_record(
        "nsec3.test",
        RecordType::NSEC3,
        rdata.clone(),
        300,
        ValidationState::Indeterminate,
    );

    let query = DnsMessage::query(504, "nsec3.test", RecordType::NSEC3).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert!(!msg.answers.is_empty(), "NSEC3 record must be returned");
    assert_eq!(msg.answers[0].record_type, RecordType::NSEC3);
    assert_eq!(msg.answers[0].rdata, rdata, "NSEC3 rdata must be verbatim");
}

/// NSEC3PARAM records stored in the cache must be returned verbatim (RFC 5155 §4).
///
/// NSEC3PARAM rdata: HashAlg(1) + Flags(1) + Iterations(2) + SaltLen(1) + Salt(N).
#[tokio::test]
async fn dnssec_nsec3param_record_served_from_cache() {
    let srv = helpers::spawn_non_recursive().await;
    let rdata = vec![0x01, 0x00, 0x00, 0x00, 0x00];
    srv.store.insert_record(
        "nsec3param.test",
        RecordType::NSEC3PARAM,
        rdata.clone(),
        3600,
        ValidationState::Indeterminate,
    );

    let query = DnsMessage::query(505, "nsec3param.test", RecordType::NSEC3PARAM).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert!(
        !msg.answers.is_empty(),
        "NSEC3PARAM record must be returned"
    );
    assert_eq!(msg.answers[0].record_type, RecordType::NSEC3PARAM);
    assert_eq!(
        msg.answers[0].rdata, rdata,
        "NSEC3PARAM rdata must be verbatim"
    );
}

/// CDS records stored in the cache must be returned verbatim (RFC 7344 §3.1).
///
/// CDS (Child DS) uses the same wire format as DS.
#[tokio::test]
async fn dnssec_cds_record_served_from_cache() {
    let srv = helpers::spawn_non_recursive().await;
    let rdata = vec![0x56, 0x78, 0x0D, 0x02, 0xCA, 0xFE, 0xBA, 0xBE];
    srv.store.insert_record(
        "cds.test",
        RecordType::CDS,
        rdata.clone(),
        3600,
        ValidationState::Indeterminate,
    );

    let query = DnsMessage::query(506, "cds.test", RecordType::CDS).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert!(!msg.answers.is_empty(), "CDS record must be returned");
    assert_eq!(msg.answers[0].record_type, RecordType::CDS);
    assert_eq!(msg.answers[0].rdata, rdata, "CDS rdata must be verbatim");
}

/// CDNSKEY records stored in the cache must be returned verbatim (RFC 7344 §3.2).
///
/// CDNSKEY (Child DNSKEY) uses the same wire format as DNSKEY.
#[tokio::test]
async fn dnssec_cdnskey_record_served_from_cache() {
    let srv = helpers::spawn_non_recursive().await;
    let rdata = vec![0x01, 0x01, 0x03, 0x0D, 0xFE, 0xED, 0xFA, 0xCE];
    srv.store.insert_record(
        "cdnskey.test",
        RecordType::CDNSKEY,
        rdata.clone(),
        3600,
        ValidationState::Indeterminate,
    );

    let query = DnsMessage::query(507, "cdnskey.test", RecordType::CDNSKEY).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert!(!msg.answers.is_empty(), "CDNSKEY record must be returned");
    assert_eq!(msg.answers[0].record_type, RecordType::CDNSKEY);
    assert_eq!(
        msg.answers[0].rdata, rdata,
        "CDNSKEY rdata must be verbatim"
    );
}
