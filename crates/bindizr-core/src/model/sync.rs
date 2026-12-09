//! Durable secondary observations and synchronization incidents.

use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use thiserror::Error;
use utoipa::ToSchema;

use crate::dns::Serial;
use crate::dns::name::ZoneName;

id_newtype!(
    /// The id of a synchronization incident.
    SyncLogId,
    i64
);

/// A synchronization field contained an unknown textual value.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("unsupported {field} '{value}' (supported: {supported})")]
pub struct ParseSyncValueError {
    field: &'static str,
    value: String,
    supported: String,
}

/// Text columns share the database driver's string type and validate their stored spelling.
macro_rules! stored_sync_value {
    ($name:ident) => {
        impl<DB: sqlx::Database> sqlx::Type<DB> for $name
        where
            String: sqlx::Type<DB>,
        {
            /// Use the backend's text column type.
            fn type_info() -> DB::TypeInfo {
                <String as sqlx::Type<DB>>::type_info()
            }
            /// Accept the SQL types supported by a string column.
            fn compatible(ty: &DB::TypeInfo) -> bool {
                <String as sqlx::Type<DB>>::compatible(ty)
            }
        }
        impl<'r, DB: sqlx::Database> sqlx::Decode<'r, DB> for $name
        where
            &'r str: sqlx::Decode<'r, DB>,
        {
            /// Parse the stored canonical name.
            fn decode(value: DB::ValueRef<'r>) -> Result<Self, sqlx::error::BoxDynError> {
                Ok(<&str as sqlx::Decode<'r, DB>>::decode(value)?.parse()?)
            }
        }
    };
}

/// How the secondary SOA serial compares with the primary serial.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SecondaryStatus {
    InSync,
    Lagging,
    Ahead,
    /// The secondary answered, but its serial could not be ordered.
    Reachable,
    Unreachable,
}

impl SecondaryStatus {
    /// All supported values in declaration order.
    pub const ALL: [Self; 5] = [
        Self::InSync,
        Self::Lagging,
        Self::Ahead,
        Self::Reachable,
        Self::Unreachable,
    ];

    /// Return the canonical text representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InSync => "in_sync",
            Self::Lagging => "lagging",
            Self::Ahead => "ahead",
            Self::Reachable => "reachable",
            Self::Unreachable => "unreachable",
        }
    }
}

impl FromStr for SecondaryStatus {
    type Err = ParseSyncValueError;

    /// Parse a canonical secondary status name.
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|candidate| candidate.as_str() == value)
            .ok_or_else(|| ParseSyncValueError {
                field: "secondary status",
                value: value.to_string(),
                supported: Self::ALL.map(Self::as_str).join(", "),
            })
    }
}

impl fmt::Display for SecondaryStatus {
    /// Render the value in a table or diagnostic.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if *self == Self::InSync {
            "in sync"
        } else {
            self.as_str()
        })
    }
}

stored_sync_value!(SecondaryStatus);

/// Whether a synchronization incident is ongoing or has ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SyncLogState {
    Open,
    Closed,
}

impl SyncLogState {
    /// All supported values in declaration order.
    pub const ALL: [Self; 2] = [Self::Open, Self::Closed];

    /// Return the canonical text representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
        }
    }
}

impl FromStr for SyncLogState {
    type Err = ParseSyncValueError;

    /// Parse a canonical sync log state name.
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|candidate| candidate.as_str() == value)
            .ok_or_else(|| ParseSyncValueError {
                field: "sync log state",
                value: value.to_string(),
                supported: Self::ALL.map(Self::as_str).join(", "),
            })
    }
}

/// Why an incident stopped being monitored as open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SyncCloseReason {
    Recovered,
    Withdrawn,
}

impl SyncCloseReason {
    /// All supported values in declaration order.
    pub const ALL: [Self; 2] = [Self::Recovered, Self::Withdrawn];

    /// Return the canonical text representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Recovered => "recovered",
            Self::Withdrawn => "withdrawn",
        }
    }
}

impl FromStr for SyncCloseReason {
    type Err = ParseSyncValueError;

    /// Parse a canonical sync closure reason name.
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|candidate| candidate.as_str() == value)
            .ok_or_else(|| ParseSyncValueError {
                field: "sync closure reason",
                value: value.to_string(),
                supported: Self::ALL.map(Self::as_str).join(", "),
            })
    }
}

impl fmt::Display for SyncCloseReason {
    /// Render the value in a table or diagnostic.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

stored_sync_value!(SyncCloseReason);

/// The outcome of the latest explicit re-notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SyncNotifyResult {
    Pending,
    Accepted,
    Failed,
}

impl SyncNotifyResult {
    /// All supported values in declaration order.
    pub const ALL: [Self; 3] = [Self::Pending, Self::Accepted, Self::Failed];

    /// Return the canonical text representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Accepted => "accepted",
            Self::Failed => "failed",
        }
    }
}

impl FromStr for SyncNotifyResult {
    type Err = ParseSyncValueError;

    /// Parse a canonical sync NOTIFY result name.
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|candidate| candidate.as_str() == value)
            .ok_or_else(|| ParseSyncValueError {
                field: "sync NOTIFY result",
                value: value.to_string(),
                supported: Self::ALL.map(Self::as_str).join(", "),
            })
    }
}

impl fmt::Display for SyncNotifyResult {
    /// Render the value in a table or diagnostic.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

stored_sync_value!(SyncNotifyResult);

/// Latest completed probe of a managed zone on one secondary.
#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
pub struct SyncObservation {
    pub checked_at: DateTime<Utc>,
    pub status: SecondaryStatus,
    pub expected_serial: Serial,
    pub visible_serial: Option<Serial>,
    pub error: Option<String>,
    pub first_abnormal_at: Option<DateTime<Utc>>,
    pub consecutive_failures: i64,
}

/// One outage from first abnormal observation to recovery or withdrawal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, FromRow)]
pub struct SyncLog {
    #[schema(value_type = i64)]
    pub id: SyncLogId,
    #[schema(value_type = String)]
    pub zone_name: ZoneName,
    pub secondary_name: String,
    pub first_observed_at: DateTime<Utc>,
    pub opened_at: DateTime<Utc>,
    pub status: SecondaryStatus,
    pub expected_serial: Serial,
    pub visible_serial: Option<Serial>,
    pub error: Option<String>,
    pub notified_at: Option<DateTime<Utc>>,
    pub notify_result: Option<SyncNotifyResult>,
    /// Diagnostic from the last failed NOTIFY attempt.
    pub notify_error: Option<String>,
    pub closed_at: Option<DateTime<Utc>>,
    pub close_reason: Option<SyncCloseReason>,
    /// The serial actually served by both sides on recovery.
    pub recovered_serial: Option<Serial>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verify that the row and JSON representations of each secondary status agree.
    #[test]
    fn secondary_status_spells_itself_once() {
        for value in SecondaryStatus::ALL {
            let name = value.as_str();
            assert_eq!(name.parse::<SecondaryStatus>().unwrap(), value);
            assert_eq!(serde_json::to_value(value).unwrap(), name);
            assert_eq!(
                serde_json::from_value::<SecondaryStatus>(serde_json::json!(name)).unwrap(),
                value
            );
        }
    }

    /// Verify that the row and JSON representations of each sync log state agree.
    #[test]
    fn sync_log_state_spells_itself_once() {
        for value in SyncLogState::ALL {
            let name = value.as_str();
            assert_eq!(name.parse::<SyncLogState>().unwrap(), value);
            assert_eq!(serde_json::to_value(value).unwrap(), name);
            assert_eq!(
                serde_json::from_value::<SyncLogState>(serde_json::json!(name)).unwrap(),
                value
            );
        }
    }

    /// Verify that the row and JSON representations of each sync closure reason agree.
    #[test]
    fn sync_close_reason_spells_itself_once() {
        for value in SyncCloseReason::ALL {
            let name = value.as_str();
            assert_eq!(name.parse::<SyncCloseReason>().unwrap(), value);
            assert_eq!(serde_json::to_value(value).unwrap(), name);
            assert_eq!(
                serde_json::from_value::<SyncCloseReason>(serde_json::json!(name)).unwrap(),
                value
            );
        }
    }

    /// Verify that the row and JSON representations of each sync NOTIFY result agree.
    #[test]
    fn sync_notify_result_spells_itself_once() {
        for value in SyncNotifyResult::ALL {
            let name = value.as_str();
            assert_eq!(name.parse::<SyncNotifyResult>().unwrap(), value);
            assert_eq!(serde_json::to_value(value).unwrap(), name);
            assert_eq!(
                serde_json::from_value::<SyncNotifyResult>(serde_json::json!(name)).unwrap(),
                value
            );
        }
    }
}
