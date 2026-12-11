//! Time flags: how a command line names a moment.

use chrono::{DateTime, Duration, NaiveDate, NaiveTime, Utc};
use thiserror::Error;

/// A time flag in none of the forms the command reads.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("'{value}' is not a span ago (7d, 12h, 30m), a date (2026-10-01), or an RFC 3339 time")]
pub(crate) struct ParseTimeError {
    value: String,
}

/// Parse a time flag into UTC: a span ago (`7d`, `12h`, `30m`), a date read
/// as midnight UTC, or an RFC 3339 timestamp.
pub(crate) fn parse_time(value: &str) -> Result<DateTime<Utc>, ParseTimeError> {
    let value = value.trim();
    let invalid = || ParseTimeError {
        value: value.to_string(),
    };

    if let Some(span) = parse_span(value) {
        return Utc::now().checked_sub_signed(span).ok_or_else(invalid);
    }
    if let Ok(date) = NaiveDate::parse_from_str(value, "%Y-%m-%d") {
        return Ok(date.and_time(NaiveTime::MIN).and_utc());
    }

    DateTime::parse_from_rfc3339(value)
        .map(|time| time.with_timezone(&Utc))
        .map_err(|_| invalid())
}

/// Read `<n>m`, `<n>h`, or `<n>d` as a span; anything else is not one.
fn parse_span(value: &str) -> Option<Duration> {
    let (digits, unit) = value.split_at_checked(value.len().checked_sub(1)?)?;
    let count = digits.parse::<u32>().ok().map(i64::from)?;

    match unit {
        "m" => Duration::try_minutes(count),
        "h" => Duration::try_hours(count),
        "d" => Duration::try_days(count),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
