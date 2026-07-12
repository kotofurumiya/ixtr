// Represents the 4-bit Operation Code in a DNS header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opcode {
    /// Standard Query (QUERY)
    Query,
    /// Inverse Query (IQUERY) - Obsolete
    InverseQuery,
    /// Server Status Request (STATUS)
    Status,
    /// A unknown value, can be used for other opcodes.
    Unknown(u8),
}

impl From<u8> for Opcode {
    /// Converts a u8 to an Opcode. Values 3-15 are mapped to Unknown.
    fn from(val: u8) -> Self {
        match val {
            0 => Opcode::Query,
            1 => Opcode::InverseQuery,
            2 => Opcode::Status,
            _ => Opcode::Unknown(val),
        }
    }
}

impl From<Opcode> for u8 {
    /// Converts an Opcode to its u8 representation.
    fn from(opcode: Opcode) -> Self {
        match opcode {
            Opcode::Query => 0,
            Opcode::InverseQuery => 1,
            Opcode::Status => 2,
            Opcode::Unknown(val) => val,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_from_u8_known() {
        assert_eq!(Opcode::from(0u8), Opcode::Query);
        assert_eq!(Opcode::from(1u8), Opcode::InverseQuery);
        assert_eq!(Opcode::from(2u8), Opcode::Status);
    }

    #[test]
    fn test_from_u8_unknown_preserved() {
        assert_eq!(Opcode::from(3u8), Opcode::Unknown(3));
        assert_eq!(Opcode::from(15u8), Opcode::Unknown(15));
    }

    /// Every value 0-15 must survive a From<u8> → Into<u8> round-trip unchanged.
    #[test]
    fn test_round_trip() {
        for v in 0u8..=15 {
            let back: u8 = Opcode::from(v).into();
            assert_eq!(back, v, "round-trip failed for opcode value {v}");
        }
    }
}
