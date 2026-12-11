//! Listing policy: validate query windows, page collections, and assemble metadata.

use std::str::FromStr;

use bindizr_db::ParseSortError;
use chrono::{DateTime, Datelike, Utc};

use crate::error::ServiceError;
use crate::text;
use crate::types::{PaginatedResponse, PaginationResponse};

/// Maximum explicitly requested page size. An omitted limit remains unbounded.
const MAX_PAGE_LIMIT: u32 = 1000;

/// Validate an explicit page size; transport defaults belong to the caller.
pub(crate) fn validate_page_limit(limit: Option<u32>) -> Result<(), ServiceError> {
    if let Some(limit) = limit
        && (limit == 0 || limit > MAX_PAGE_LIMIT)
    {
        return Err(ServiceError::invalid_input(format!(
            "limit must be between 1 and {MAX_PAGE_LIMIT}"
        )));
    }

    Ok(())
}

/// Validate the UTC bounds and ordering of a listing's time window.
pub(crate) fn validate_time_window(
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
) -> Result<(), ServiceError> {
    // SQLite text comparisons rely on fixed-width UTC years. This range also
    // keeps negative years out of MySQL's timestamp encoder.
    for (name, bound) in [("since", since), ("until", until)] {
        if let Some(bound) = bound
            && !(0..=9999).contains(&bound.year())
        {
            return Err(ServiceError::invalid_input(format!(
                "{name} must have a four-digit UTC year"
            )));
        }
    }

    if let (Some(since), Some(until)) = (since, until)
        && since >= until
    {
        return Err(ServiceError::invalid_input("since must be before until"));
    }

    Ok(())
}

/// Parse a listing's sort or order using its query enum, ignoring case and
/// surrounding space; an omitted or empty value takes `default`.
pub(crate) fn parse_setting<T>(value: Option<&str>, default: T) -> Result<T, ServiceError>
where
    T: FromStr<Err = ParseSortError>,
{
    Ok(text::parse_optional_filter(value)?.unwrap_or(default))
}

/// Build a page already limited and offset at the query layer; an omitted limit
/// reports the whole `total`, saturating at `u32::MAX`.
pub(crate) fn build_paginated_response<T>(
    items: Vec<T>,
    limit: Option<u32>,
    offset: Option<u64>,
    total: u64,
) -> PaginatedResponse<T> {
    PaginatedResponse {
        items,
        pagination: PaginationResponse {
            limit: limit.unwrap_or_else(|| u32::try_from(total).unwrap_or(u32::MAX)),
            offset: offset.unwrap_or(0),
            total,
        },
    }
}

#[cfg(test)]
mod tests;
