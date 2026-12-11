//! What a listing sorts by, as a closed vocabulary: the query renders its
//! `ORDER BY` from these, so no caller text reaches the SQL.

use std::str::FromStr;

use bindizr_core::model::dnssec_record::DnssecRecordType;
use thiserror::Error;

/// A sort parameter a listing did not recognise.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ParseSortError {
    #[error("unknown sort field '{value}': expected {expected}")]
    UnknownField { value: String, expected: String },
    #[error("unknown sort order '{value}': expected {expected}")]
    UnknownOrder { value: String, expected: String },
}

/// Join a vocabulary as a sentence lists it: `a, b, or c`.
fn list_values(values: &[&str]) -> String {
    match values {
        [] => String::new(),
        [only] => (*only).to_string(),
        [first, second] => format!("{first} or {second}"),
        [rest @ .., last] => format!("{}, or {last}", rest.join(", ")),
    }
}

/// Render an order whose unique tiebreaker follows the requested direction.
fn order_by(column: &str, tiebreaker: &'static str, order: SortOrder) -> String {
    let direction = order.keyword();
    format!("ORDER BY {column} {direction}, {tiebreaker} {direction}")
}

/// The column a zone listing sorts by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ZoneSortField {
    #[default]
    Name,
    Serial,
    DefaultTtl,
    CreatedAt,
}

impl ZoneSortField {
    /// Every field, in the order an error lists them.
    pub const ALL: [Self; 4] = [Self::Name, Self::Serial, Self::DefaultTtl, Self::CreatedAt];

    /// Return the canonical text representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Serial => "serial",
            Self::DefaultTtl => "default_ttl",
            Self::CreatedAt => "created_at",
        }
    }

    /// Return the SQL column for this sort field.
    fn column(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Serial => "serial",
            Self::DefaultTtl => "default_ttl",
            Self::CreatedAt => "created_at",
        }
    }

    /// Return the `ORDER BY` a zone listing pages under. The row id breaks ties in
    /// the same direction, so tied rows neither move between pages nor read
    /// against the order asked for.
    pub(crate) fn order_by_sql(self, order: SortOrder) -> String {
        order_by(self.column(), "id", order)
    }
}

impl FromStr for ZoneSortField {
    type Err = ParseSortError;

    /// Parse a zone sort from its text representation, ignoring case.
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|field| field.as_str().eq_ignore_ascii_case(value))
            .ok_or_else(|| ParseSortError::UnknownField {
                value: value.to_string(),
                expected: list_values(&Self::ALL.map(Self::as_str)),
            })
    }
}

/// The column a record listing sorts by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RecordSortField {
    #[default]
    Name,
    RecordType,
    Ttl,
    Priority,
    CreatedAt,
}

impl RecordSortField {
    /// Every field, in the order an error lists them.
    pub const ALL: [Self; 5] = [
        Self::Name,
        Self::RecordType,
        Self::Ttl,
        Self::Priority,
        Self::CreatedAt,
    ];

    /// Return the canonical text representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::RecordType => "type",
            Self::Ttl => "ttl",
            Self::Priority => "priority",
            Self::CreatedAt => "created_at",
        }
    }

    /// Return the SQL column for this sort field.
    fn column(self) -> &'static str {
        match self {
            Self::Name => "r.name",
            Self::RecordType => "r.record_type",
            Self::Ttl => "r.ttl",
            Self::Priority => "r.priority",
            Self::CreatedAt => "r.created_at",
        }
    }

    /// Return the `ORDER BY` a record listing pages under. The row id breaks ties in
    /// the same direction, so tied rows neither move between pages nor read
    /// against the order asked for.
    pub(crate) fn order_by_sql(self, order: SortOrder) -> String {
        // Only priority is nullable, and backends place NULL apart: PostgreSQL
        // sorts it last ascending, MySQL and SQLite first. The NULL test leads,
        // so every backend puts it first ascending.
        if self == Self::Priority {
            let direction = order.keyword();
            return format!(
                "ORDER BY (r.priority IS NOT NULL) {direction}, r.priority {direction}, r.id {direction}"
            );
        }

        order_by(self.column(), "r.id", order)
    }

    /// Sort generated rows by the same fields available on them, with a stable id tie-break.
    pub(crate) fn dnssec_order_by_sql(self, order: SortOrder) -> String {
        match self {
            Self::Name => order_by("d.name", "d.id", order),
            Self::Ttl => order_by("d.ttl", "d.id", order),
            Self::RecordType => {
                // Derived types are stored as wire numbers. Sort by their mnemonic, like user records.
                let cases = [
                    DnssecRecordType::Cdnskey,
                    DnssecRecordType::Cds,
                    DnssecRecordType::Dnskey,
                    DnssecRecordType::Nsec,
                    DnssecRecordType::Nsec3,
                    DnssecRecordType::Nsec3param,
                    DnssecRecordType::Rrsig,
                ]
                .map(|record_type| format!("WHEN {} THEN '{record_type}'", record_type.wire_type()))
                .join(" ");
                order_by(
                    &format!("CASE d.record_type {cases} ELSE '' END"),
                    "d.id",
                    order,
                )
            }
            Self::Priority | Self::CreatedAt => format!("ORDER BY d.id {}", order.keyword()),
        }
    }
}

impl FromStr for RecordSortField {
    type Err = ParseSortError;

    /// Parse a record sort from its text representation, ignoring case.
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|field| field.as_str().eq_ignore_ascii_case(value))
            .ok_or_else(|| ParseSortError::UnknownField {
                value: value.to_string(),
                expected: list_values(&Self::ALL.map(Self::as_str)),
            })
    }
}

/// The column an activity log listing sorts by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ActivityLogSortField {
    #[default]
    CreatedAt,
    Target,
    Operation,
}

impl ActivityLogSortField {
    /// Every field, in the order an error lists them.
    pub const ALL: [Self; 3] = [Self::CreatedAt, Self::Target, Self::Operation];

    /// Return the canonical text representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CreatedAt => "created_at",
            Self::Target => "target",
            Self::Operation => "operation",
        }
    }

    /// Return the SQL column for this sort field.
    fn column(self) -> &'static str {
        match self {
            Self::CreatedAt => "created_at",
            Self::Target => "COALESCE(target_name, zone_name, record_name, '')",
            Self::Operation => "operation",
        }
    }

    /// Return the `ORDER BY` an activity log listing pages under. The row id breaks ties in
    /// the same direction, so tied rows neither move between pages nor read
    /// against the order asked for.
    pub(crate) fn order_by_sql(self, order: SortOrder) -> String {
        order_by(self.column(), "id", order)
    }
}

impl FromStr for ActivityLogSortField {
    type Err = ParseSortError;

    /// Parse an activity log sort from its text representation, ignoring case.
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|field| field.as_str().eq_ignore_ascii_case(value))
            .ok_or_else(|| ParseSortError::UnknownField {
                value: value.to_string(),
                expected: list_values(&Self::ALL.map(Self::as_str)),
            })
    }
}

/// The column an access log listing sorts by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AccessLogSortField {
    #[default]
    RequestedAt,
    Source,
    Target,
    ResponseCode,
    Result,
    ClientIp,
}

impl AccessLogSortField {
    /// Every field, in the order an error lists them.
    pub const ALL: [Self; 6] = [
        Self::RequestedAt,
        Self::Source,
        Self::Target,
        Self::ResponseCode,
        Self::Result,
        Self::ClientIp,
    ];

    /// Return the canonical text representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RequestedAt => "requested_at",
            Self::Source => "source",
            Self::Target => "target",
            Self::ResponseCode => "response_code",
            Self::Result => "result",
            Self::ClientIp => "client_ip",
        }
    }

    /// Return the `ORDER BY` an access log listing pages under. The row id breaks ties in
    /// the same direction, so tied rows neither move between pages nor read
    /// against the order asked for.
    pub(crate) fn order_by_sql(self, order: SortOrder) -> String {
        order_by(self.as_str(), "id", order)
    }
}

impl FromStr for AccessLogSortField {
    type Err = ParseSortError;

    /// Parse an access log sort from its text representation, ignoring case.
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|field| field.as_str().eq_ignore_ascii_case(value))
            .ok_or_else(|| ParseSortError::UnknownField {
                value: value.to_string(),
                expected: list_values(&Self::ALL.map(Self::as_str)),
            })
    }
}

/// The column a transfer log listing sorts by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TransferLogSortField {
    #[default]
    CreatedAt,
    ClientIp,
    ZoneName,
    Kind,
    Result,
}

impl TransferLogSortField {
    /// Every field, in the order an error lists them.
    pub const ALL: [Self; 5] = [
        Self::CreatedAt,
        Self::ClientIp,
        Self::ZoneName,
        Self::Kind,
        Self::Result,
    ];

    /// Return the canonical text representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CreatedAt => "created_at",
            Self::ClientIp => "client_ip",
            Self::ZoneName => "zone_name",
            Self::Kind => "kind",
            Self::Result => "result",
        }
    }

    /// Return the SQL column for this sort field.
    fn column(self) -> &'static str {
        match self {
            Self::CreatedAt => "t.created_at",
            Self::ClientIp => "t.client_ip",
            Self::ZoneName => "z.name",
            Self::Kind => "t.kind",
            Self::Result => "t.result",
        }
    }

    /// Return the `ORDER BY` a transfer log listing pages under. The row id breaks ties in
    /// the same direction, so tied rows neither move between pages nor read
    /// against the order asked for.
    pub(crate) fn order_by_sql(self, order: SortOrder) -> String {
        order_by(self.column(), "t.id", order)
    }
}

impl FromStr for TransferLogSortField {
    type Err = ParseSortError;

    /// Parse a transfer log sort from its text representation, ignoring case.
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|field| field.as_str().eq_ignore_ascii_case(value))
            .ok_or_else(|| ParseSortError::UnknownField {
                value: value.to_string(),
                expected: list_values(&Self::ALL.map(Self::as_str)),
            })
    }
}

/// The direction a listing sorts its column in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortOrder {
    #[default]
    Asc,
    Desc,
}

impl SortOrder {
    /// Every direction, in the order an error lists them.
    pub const ALL: [Self; 2] = [Self::Asc, Self::Desc];

    /// Return the canonical text representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Asc => "asc",
            Self::Desc => "desc",
        }
    }

    /// Return the SQL keyword for this direction.
    fn keyword(self) -> &'static str {
        match self {
            Self::Asc => "ASC",
            Self::Desc => "DESC",
        }
    }
}

impl FromStr for SortOrder {
    type Err = ParseSortError;

    /// Parse a sort order from its text representation, ignoring case.
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|order| order.as_str().eq_ignore_ascii_case(value))
            .ok_or_else(|| ParseSortError::UnknownOrder {
                value: value.to_string(),
                expected: list_values(&Self::ALL.map(Self::as_str)),
            })
    }
}

#[cfg(test)]
mod tests;
