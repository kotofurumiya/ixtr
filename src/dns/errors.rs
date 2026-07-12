use thiserror::Error;

#[derive(Debug, Error, PartialEq)]
pub enum DnsMessageError {
    /// The header section is malformed or contains invalid values.
    #[error("invalid message header")]
    InvalidHeader,

    /// The section is malformed or contains invalid values.
    #[error("invalid message section")]
    InvalidSection(String),

    /// A QNAME pointer in a domain name points to an invalid location.
    #[error("invalid QNAME pointer at offset {0}")]
    InvalidQnamePointer(usize),

    /// An unknown or unsupported record type was encountered.
    #[error("unknown record type: {0}")]
    UnknownRecordType(String),

    /// An unknown or unsupported record class was encountered.
    #[error("unknown record class: {0}")]
    UnknownRecordClass(String),

    /// A character string in a record (e.g., TXT) is not valid.
    #[error("invalid character string format")]
    InvalidCharacterString,

    /// Internal error.
    #[error("internal error")]
    InternalError(String),
}
