//! Normalize secondary identifiers and network addresses before storage.

use bindizr_core::dns::address;
use bindizr_core::dns::address::{AddressTarget, DEFAULT_DNS_PORT};

use crate::error::ServiceError;
use crate::text;
use crate::text::MAX_COLUMN_TEXT_LEN;

/// Normalize a secondary name: lowercased so one name means one secondary on
/// every backend; a plain identifier, since it travels in URL paths.
pub(crate) fn normalize_name(value: &str) -> Result<String, ServiceError> {
    text::normalize_identifier(value, "secondary name", MAX_COLUMN_TEXT_LEN)
}

/// Canonicalize `host[:port]` with an explicit port and a lowercase host without a trailing dot
/// so `UNIQUE(address)` identifies one secondary.
pub(crate) fn normalize_address(value: &str) -> Result<AddressTarget, ServiceError> {
    let address = value.trim();

    if address.is_empty() {
        return Err(ServiceError::invalid_input(
            "secondary address must not be empty",
        ));
    }
    if !address::is_address_target(address) {
        return Err(ServiceError::invalid_input(format!(
            "secondary address '{address}' must be host[:port] with a numeric port"
        )));
    }

    let address = AddressTarget::parse(address, DEFAULT_DNS_PORT);

    if address.to_string().len() > MAX_COLUMN_TEXT_LEN {
        return Err(ServiceError::invalid_input(format!(
            "secondary address must be {MAX_COLUMN_TEXT_LEN} characters or fewer"
        )));
    }

    Ok(address)
}

#[cfg(test)]
mod tests;
