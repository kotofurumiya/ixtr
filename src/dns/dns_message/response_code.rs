// Represents the 4-bit Response Code in a DNS header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ResponseCode {
    /// No error condition.
    NoError = 0,
    /// The name server was unable to interpret the query.
    FormatError = 1,
    /// The name server was unable to process this query due to a problem with the name server.
    ServerFailure = 2,
    /// The domain name referenced in the query does not exist.
    NameError = 3,
    /// The name server does not support the requested kind of query.
    NotImplemented = 4,
    /// The name server refuses to perform the specified operation for policy reasons.
    Refused = 5,
    /// A unknown value, can be used for other response codes.
    Unknown(u8),
}

impl From<u8> for ResponseCode {
    /// Converts a u8 to a ResponseCode. Values 6-15 are mapped to Unknown.
    fn from(val: u8) -> Self {
        match val {
            0 => ResponseCode::NoError,
            1 => ResponseCode::FormatError,
            2 => ResponseCode::ServerFailure,
            3 => ResponseCode::NameError,
            4 => ResponseCode::NotImplemented,
            5 => ResponseCode::Refused,
            _ => ResponseCode::Unknown(val),
        }
    }
}

impl From<ResponseCode> for u8 {
    /// Converts a ResponseCode to its u8 representation.
    fn from(code: ResponseCode) -> Self {
        match code {
            ResponseCode::NoError => 0,
            ResponseCode::FormatError => 1,
            ResponseCode::ServerFailure => 2,
            ResponseCode::NameError => 3,
            ResponseCode::NotImplemented => 4,
            ResponseCode::Refused => 5,
            ResponseCode::Unknown(val) => val,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_from_u8_known() {
        assert_eq!(ResponseCode::from(0u8), ResponseCode::NoError);
        assert_eq!(ResponseCode::from(1u8), ResponseCode::FormatError);
        assert_eq!(ResponseCode::from(2u8), ResponseCode::ServerFailure);
        assert_eq!(ResponseCode::from(3u8), ResponseCode::NameError);
        assert_eq!(ResponseCode::from(4u8), ResponseCode::NotImplemented);
        assert_eq!(ResponseCode::from(5u8), ResponseCode::Refused);
    }

    #[test]
    fn test_from_u8_unknown_preserved() {
        assert_eq!(ResponseCode::from(6u8), ResponseCode::Unknown(6));
        assert_eq!(ResponseCode::from(15u8), ResponseCode::Unknown(15));
    }

    /// Every value 0-15 (the 4-bit RCODE field range) must round-trip unchanged.
    #[test]
    fn test_round_trip() {
        for v in 0u8..=15 {
            let back: u8 = ResponseCode::from(v).into();
            assert_eq!(back, v, "round-trip failed for RCODE value {v}");
        }
    }
}
