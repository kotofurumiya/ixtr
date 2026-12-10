use crate::dns::dns_message::RecordType;

use super::chain::DnssecChainData;
use super::validator::{DnssecValidator, ValidationState};

/// Test double for [`DnssecValidator`] that returns a fixed [`ValidationState`].
///
/// Inject via `IxtrServerOpts::with_validator` to drive DNSSEC policy tests
/// without performing real cryptographic operations.
///
/// # Example
/// ```
/// use ixtr::dns::dnssec::FakeDnssecValidator;
/// use ixtr::dns::dnssec::ValidationState;
///
/// let v = FakeDnssecValidator::always(ValidationState::Secure);
/// ```
pub struct FakeDnssecValidator {
    state: ValidationState,
}

impl FakeDnssecValidator {
    /// Creates a validator that always returns `state`.
    pub fn always(state: ValidationState) -> Self {
        Self { state }
    }
}

impl DnssecValidator for FakeDnssecValidator {
    // The verdict is fixed, so fetching the chain would only add upstream queries.
    const USES_CHAIN_DATA: bool = false;

    fn validate(&self, _: &str, _: RecordType, _: &[u8], _: &DnssecChainData) -> ValidationState {
        self.state
    }
}
