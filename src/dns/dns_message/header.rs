use super::opcode::Opcode;
use super::response_code::ResponseCode;
use crate::dns::errors::DnsMessageError;

const SIZE: usize = 12;

/// Represents the header of a DNS packet.
/// The header contains information about the query/response,
/// including various flags and counts of the records that follow.
///
/// The header's 12-byte structure is as follows:
///
/// ```text
///                                     1  1  1  1  1  1
///       0  1  2  3  4  5  6  7  8  9  0  1  2  3  4  5
///     +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
///     |                      ID                       |
///     +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
///     |QR|   Opcode  |AA|TC|RD|RA|Z |AD|CD|   RCODE   |
///     +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
///     |                    QDCOUNT                    |
///     +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
///     |                    ANCOUNT                    |
///     +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
///     |                    NSCOUNT                    |
///     +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
///     |                    ARCOUNT                    |
///     +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
/// ```
#[derive(Debug, Clone)]
pub struct DnsHeader {
    /// A 16-bit identifier assigned by the program that generates any kind of query.
    /// This identifier is copied into the corresponding response and can be used by the
    /// requester to match responses with requests.
    pub id: u16,

    /// A 1-bit field that specifies whether this message is a query (0) or a response (1).
    pub query_response: bool,

    /// A 4-bit field that specifies the kind of query in this message.
    /// This value is set by the originator of a query and copied into the response.
    pub opcode: Opcode,

    /// Authoritative Answer - a 1-bit flag. Valid in responses, it specifies that the
    /// responding name server is an authority for the domain name in the question section.
    pub authoritative_answer: bool,

    /// TrunCation - a 1-bit flag. Specifies that this message was truncated due to
    /// length greater than that permitted on the transmission channel.
    pub truncation: bool,

    /// Recursion Desired - a 1-bit flag. This bit may be set in a query and is copied into the response.
    /// If RD is set, it directs the name server to pursue the query recursively.
    pub recursion_desired: bool,

    /// Recursion Available - a 1-bit flag. This bit is set or cleared in a response,
    /// and denotes whether recursive query support is available in the name server.
    pub recursion_available: bool,

    /// Reserved bit, must be zero. Part of the original 3-bit Z field in RFC 1035.
    pub z: bool,

    /// Authentic Data (AD bit). Indicates the server has validated the data with DNSSEC.
    pub authentic_data: bool,

    /// Checking Disabled (CD bit). In a query, requests data without server-side validation.
    pub checking_disabled: bool,

    /// Response Code - a 4-bit field set as part of responses.
    pub response_code: ResponseCode,

    /// A 16-bit integer specifying the number of entries in the question section.
    pub question_count: u16,

    /// A 16-bit integer specifying the number of resource records in the answer section.
    pub answer_count: u16,

    /// A 16-bit integer specifying the number of name server resource records in the authority records section.
    pub authority_count: u16,

    /// A 16-bit integer specifying the number of resource records in the additional records section.
    pub additional_count: u16,

    /// Total bytes. It must be 12.
    pub size: usize,
}

impl Default for DnsHeader {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsHeader {
    /// Creates a new default DnsHeader.
    pub fn new() -> Self {
        DnsHeader {
            id: 0,
            query_response: false,
            opcode: Opcode::Query,
            authoritative_answer: false,
            truncation: false,
            recursion_desired: false,
            recursion_available: false,
            z: false,
            authentic_data: false,
            checking_disabled: false,
            response_code: ResponseCode::NoError,
            question_count: 0,
            answer_count: 0,
            authority_count: 0,
            additional_count: 0,
            size: SIZE,
        }
    }

    /// Parses a DnsHeader from the beginning of a byte slice.
    /// Returns the parsed header.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DnsMessageError> {
        // A DNS header is exactly 12 bytes long.
        if bytes.len() < 12 {
            return Err(DnsMessageError::InvalidHeader);
        }

        let id = u16::from_be_bytes([bytes[0], bytes[1]]);

        //                                  1  1  1  1  1  1
        //    0  1  2  3  4  5  6  7  8  9  0  1  2  3  4  5
        //  +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
        //  |QR|   Opcode  |AA|TC|RD|RA|Z |AD|CD|   RCODE   |
        //  +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
        // The first byte of the flags field (bits 0-7).
        let flags1 = bytes[2];
        // The second byte of the flags field (bits 8-15).
        let flags2 = bytes[3];

        // Isolate bit 0 (the 'QR' bit) to determine if this is a query (0) or a response (1).
        let query_response = (flags1 & 0b1000_0000) != 0;

        // Shift right by 3 to align the Opcode, then mask to isolate the 4 'Opcode' bits (bits 1-4).
        let opcode = Opcode::from((flags1 >> 3) & 0b0000_1111);

        // Isolate bit 5 (the 'AA' bit) to check if the response is from an authoritative server.
        let authoritative_answer = (flags1 & 0b0000_0100) != 0;

        // Isolate bit 6 (the 'TC' bit) to check if the message was truncated.
        let truncation = (flags1 & 0b0000_0010) != 0;

        // Isolate bit 7 (the 'RD' bit) to check if the client desires recursion.
        let recursion_desired = (flags1 & 0b0000_0001) != 0;

        // Isolate bit 8 (the 'RA' bit) to check if the server supports recursion.
        let recursion_available = (flags2 & 0b1000_0000) != 0;

        // Isolate bit 9 (the 'Z' bit) to be zero(reserved).
        let z = (flags2 & 0b0100_0000) != 0;

        // Isolate bit 10 (the 'AD' bit) to check if the message is authenticated for DNSSEC successfully.
        let authentic_data = (flags2 & 0b0010_0000) != 0;

        // Isolate bit 11 (the 'CD' bit) to check if checking is disabled.
        let checking_disabled = (flags2 & 0b0001_0000) != 0;

        // Mask to isolate the 4 'RCODE' bits (bits 12-15) which indicate the response status.
        let response_code = ResponseCode::from(flags2 & 0b0000_1111);

        let question_count = u16::from_be_bytes([bytes[4], bytes[5]]);
        let answer_count = u16::from_be_bytes([bytes[6], bytes[7]]);
        let authority_count = u16::from_be_bytes([bytes[8], bytes[9]]);
        let additional_count = u16::from_be_bytes([bytes[10], bytes[11]]);

        Ok(DnsHeader {
            id,
            query_response,
            opcode,
            authoritative_answer,
            truncation,
            recursion_desired,
            recursion_available,
            z,
            authentic_data,
            checking_disabled,
            response_code,
            question_count,
            answer_count,
            authority_count,
            additional_count,
            size: SIZE,
        })
    }

    /// Converts the DnsHeader into a byte vector.
    /// Appends the 12-byte DNS header wire encoding to `buf`.
    pub fn write_to(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&self.id.to_be_bytes());

        //                                  1  1  1  1  1  1
        //    0  1  2  3  4  5  6  7  8  9  0  1  2  3  4  5
        //  +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
        //  |QR|   Opcode  |AA|TC|RD|RA|Z |AD|CD|   RCODE   |
        //  +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+

        let mut flags1: u8 = 0;
        if self.query_response {
            flags1 |= 0b1000_0000;
        }
        flags1 |= u8::from(self.opcode) << 3;
        if self.authoritative_answer {
            flags1 |= 0b0000_0100;
        }
        if self.truncation {
            flags1 |= 0b0000_0010;
        }
        if self.recursion_desired {
            flags1 |= 0b0000_0001;
        }
        buf.push(flags1);

        let mut flags2: u8 = 0;
        if self.recursion_available {
            flags2 |= 0b1000_0000;
        }

        // Isolated bit 9: Reserved (Z). This bit must be zero, so we don't set it.

        // Isolated bit 10: Authentic Data (AD)
        if self.authentic_data {
            flags2 |= 0b0010_0000;
        }

        // Isolated bit 11: Checking Disabled (CD)
        if self.checking_disabled {
            flags2 |= 0b0001_0000;
        }

        flags2 |= u8::from(self.response_code);
        buf.push(flags2);

        buf.extend_from_slice(&self.question_count.to_be_bytes());
        buf.extend_from_slice(&self.answer_count.to_be_bytes());
        buf.extend_from_slice(&self.authority_count.to_be_bytes());
        buf.extend_from_slice(&self.additional_count.to_be_bytes());
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(12);
        self.write_to(&mut buf);
        buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::dns_message::{Opcode, ResponseCode};

    /// Builds a minimal 12-byte header with only the given flags byte 1 set.
    fn header_bytes(flags1: u8, flags2: u8) -> [u8; 12] {
        let mut b = [0u8; 12];
        b[2] = flags1;
        b[3] = flags2;
        b
    }

    #[test]
    fn test_from_bytes_too_short_returns_error() {
        assert!(DnsHeader::from_bytes(&[0u8; 11]).is_err());
        assert!(DnsHeader::from_bytes(&[]).is_err());
    }

    #[test]
    fn test_from_bytes_id() {
        let mut b = [0u8; 12];
        b[0..2].copy_from_slice(&0xABCDu16.to_be_bytes());
        assert_eq!(DnsHeader::from_bytes(&b).unwrap().id, 0xABCD);
    }

    #[test]
    fn test_from_bytes_qr_flag() {
        // QR=0 means query; QR=1 means response.
        assert!(
            !DnsHeader::from_bytes(&header_bytes(0b0000_0000, 0))
                .unwrap()
                .query_response
        );
        assert!(
            DnsHeader::from_bytes(&header_bytes(0b1000_0000, 0))
                .unwrap()
                .query_response
        );
    }

    #[test]
    fn test_from_bytes_opcode() {
        // Opcode sits in bits 6-3 of flags1: value 1 → 0b0000_1000.
        assert_eq!(
            DnsHeader::from_bytes(&header_bytes(0b0000_0000, 0))
                .unwrap()
                .opcode,
            Opcode::Query
        );
        assert_eq!(
            DnsHeader::from_bytes(&header_bytes(0b0000_1000, 0))
                .unwrap()
                .opcode,
            Opcode::InverseQuery
        );
        assert_eq!(
            DnsHeader::from_bytes(&header_bytes(0b0001_0000, 0))
                .unwrap()
                .opcode,
            Opcode::Status
        );
    }

    #[test]
    fn test_from_bytes_aa_tc_rd_flags() {
        // AA=bit2, TC=bit1, RD=bit0 of flags1.
        let h = DnsHeader::from_bytes(&header_bytes(0b0000_0111, 0)).unwrap();
        assert!(h.authoritative_answer);
        assert!(h.truncation);
        assert!(h.recursion_desired);
    }

    #[test]
    fn test_from_bytes_ra_z_ad_cd_flags() {
        // RA=bit7, Z=bit6, AD=bit5, CD=bit4 of flags2.
        let h = DnsHeader::from_bytes(&header_bytes(0, 0b1111_0000)).unwrap();
        assert!(h.recursion_available);
        assert!(h.z);
        assert!(h.authentic_data);
        assert!(h.checking_disabled);
    }

    #[test]
    fn test_from_bytes_rcode() {
        assert_eq!(
            DnsHeader::from_bytes(&header_bytes(0, 0))
                .unwrap()
                .response_code,
            ResponseCode::NoError
        );
        assert_eq!(
            DnsHeader::from_bytes(&header_bytes(0, 3))
                .unwrap()
                .response_code,
            ResponseCode::NameError
        );
        assert_eq!(
            DnsHeader::from_bytes(&header_bytes(0, 2))
                .unwrap()
                .response_code,
            ResponseCode::ServerFailure
        );
    }

    #[test]
    fn test_from_bytes_section_counts() {
        let mut b = [0u8; 12];
        b[4..6].copy_from_slice(&2u16.to_be_bytes()); // QDCOUNT
        b[6..8].copy_from_slice(&3u16.to_be_bytes()); // ANCOUNT
        b[8..10].copy_from_slice(&4u16.to_be_bytes()); // NSCOUNT
        b[10..12].copy_from_slice(&5u16.to_be_bytes()); // ARCOUNT
        let h = DnsHeader::from_bytes(&b).unwrap();
        assert_eq!(h.question_count, 2);
        assert_eq!(h.answer_count, 3);
        assert_eq!(h.authority_count, 4);
        assert_eq!(h.additional_count, 5);
    }

    /// A header parsed from its own serialized bytes must reproduce every field identically.
    #[test]
    fn test_to_bytes_round_trip() {
        let original = DnsHeader {
            id: 0x1234,
            query_response: true,
            opcode: Opcode::Query,
            authoritative_answer: true,
            truncation: false,
            recursion_desired: true,
            recursion_available: true,
            z: false,
            authentic_data: true,
            checking_disabled: false,
            response_code: ResponseCode::NameError,
            question_count: 1,
            answer_count: 2,
            authority_count: 0,
            additional_count: 1,
            size: SIZE,
        };
        let parsed = DnsHeader::from_bytes(&original.to_bytes()).unwrap();
        assert_eq!(parsed.id, original.id);
        assert_eq!(parsed.query_response, original.query_response);
        assert_eq!(parsed.opcode, original.opcode);
        assert_eq!(parsed.authoritative_answer, original.authoritative_answer);
        assert_eq!(parsed.truncation, original.truncation);
        assert_eq!(parsed.recursion_desired, original.recursion_desired);
        assert_eq!(parsed.recursion_available, original.recursion_available);
        assert_eq!(parsed.authentic_data, original.authentic_data);
        assert_eq!(parsed.checking_disabled, original.checking_disabled);
        assert_eq!(parsed.response_code, original.response_code);
        assert_eq!(parsed.question_count, original.question_count);
        assert_eq!(parsed.answer_count, original.answer_count);
        assert_eq!(parsed.authority_count, original.authority_count);
        assert_eq!(parsed.additional_count, original.additional_count);
    }

    /// to_bytes must always produce exactly 12 bytes (RFC 1035 §4.1.1).
    #[test]
    fn test_to_bytes_is_12_bytes() {
        assert_eq!(DnsHeader::new().to_bytes().len(), 12);
    }
}
