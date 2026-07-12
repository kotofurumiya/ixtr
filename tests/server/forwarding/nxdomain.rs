//! NXDOMAIN forwarding tests for the forwarding resolver.
//!
//! An NXDOMAIN response from the upstream resolver must be forwarded to the
//! client with ResponseCode::NameError preserved (RFC 1035 §4.1.1).

use super::super::helpers;

use std::sync::Arc;

use ixtr::dns::dns_message::{DnsMessage, RecordType, ResponseCode};
use ixtr::dns::resolver::FakeResolver;
use ixtr::server::store::DnsStoreMemory;

const FIXED_ID: u16 = 0x0001;

/// A NXDOMAIN response from the upstream is forwarded to the client unchanged.
#[tokio::test]
async fn nxdomain_forwarding() {
    let fake_resp = DnsMessage::nxdomain_response(FIXED_ID, "ghost.test").to_bytes();
    let store = Arc::new(DnsStoreMemory::new());
    let srv =
        helpers::spawn_with_resolver(Arc::clone(&store), FakeResolver::instant(fake_resp)).await;

    let query = DnsMessage::query(FIXED_ID, "ghost.test", RecordType::A).to_bytes();
    let raw = helpers::udp_query(srv.udp_addr, &query).await;
    let msg = DnsMessage::from_bytes(&raw).unwrap();

    assert_eq!(msg.header.response_code, ResponseCode::NameError);
}
