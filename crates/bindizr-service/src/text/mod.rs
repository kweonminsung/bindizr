//! Normalize service text inputs and validate their field constraints.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use crate::error::ServiceError;

/// The width of a VARCHAR(255) column, in characters.
pub(crate) const MAX_COLUMN_TEXT_LEN: usize = 255;

/// Trim an optional input and treat blank text as absent.
pub(crate) fn trim_optional(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|value| !value.is_empty())
}

/// Parse a case-insensitive filter choice, treating blank input as absent.
pub(crate) fn parse_optional_filter<T>(value: Option<&str>) -> Result<Option<T>, ServiceError>
where
    T: FromStr,
    T::Err: fmt::Display,
{
    trim_optional(value)
        .map(|value| value.to_ascii_lowercase().parse::<T>())
        .transpose()
        .map_err(ServiceError::invalid_input)
}

/// Parse an optional IP filter, ignoring blank input and canonicalizing IPv4-mapped addresses.
pub(crate) fn normalize_ip_address(value: Option<&str>) -> Result<Option<IpAddr>, ServiceError> {
    trim_optional(value)
        .map(|address| {
            // Log rows store an IPv4-mapped client as IPv4, so filter keys must too.
            address
                .parse::<IpAddr>()
                .map(|ip| ip.to_canonical())
                .map_err(|_| {
                    ServiceError::invalid_input(format!("address '{address}' is not an IP address"))
                })
        })
        .transpose()
}

/// Trim and lowercase a single URL path segment for consistent backend matching.
/// `field` names the field in errors.
pub(crate) fn normalize_identifier(
    value: &str,
    field: &str,
    max_len: usize,
) -> Result<String, ServiceError> {
    let name = value.trim().to_lowercase();

    if name.is_empty() {
        return Err(ServiceError::invalid_input(format!(
            "{field} must not be empty"
        )));
    }
    if name.len() > max_len {
        return Err(ServiceError::invalid_input(format!(
            "{field} must be {max_len} characters or fewer"
        )));
    }
    if !name
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
    {
        return Err(ServiceError::invalid_input(format!(
            "{field} may contain only letters, digits, '.', '_', and '-'"
        )));
    }
    // URL normalization removes dot segments, so neither names a path segment.
    if name == "." || name == ".." {
        return Err(ServiceError::invalid_input(format!(
            "{field} must not be '{name}'"
        )));
    }

    Ok(name)
}

/// Trim a description; empty clears it, while excess length and NUL yield input errors.
/// `error` supplies the field-specific rejection; PostgreSQL cannot store NUL.
pub(crate) fn normalize_description(
    value: Option<&str>,
    error: fn(String) -> ServiceError,
) -> Result<Option<String>, ServiceError> {
    let Some(description) = trim_optional(value) else {
        return Ok(None);
    };

    if description.chars().count() > MAX_COLUMN_TEXT_LEN {
        return Err(error(format!(
            "description must be {MAX_COLUMN_TEXT_LEN} characters or fewer"
        )));
    }
    if description.contains('\0') {
        return Err(error(
            "description must not contain NUL characters".to_string(),
        ));
    }

    Ok(Some(description.to_string()))
}

#[cfg(test)]
mod tests;
