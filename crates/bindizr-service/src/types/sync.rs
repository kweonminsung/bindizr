//! Synchronization log listing parameters and payloads.

use bindizr_core::dns::Serial;
use bindizr_core::dns::name::ZoneName;
use bindizr_core::model::sync::{
    SecondaryStatus, SyncCloseReason, SyncLog, SyncLogId, SyncLogState, SyncNotifyResult,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

/// Select synchronization incidents by zone, secondary, state, and opening time.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(deny_unknown_fields)]
pub struct SyncLogFilter {
    pub zone_name: Option<String>,
    pub secondary_name: Option<String>,
    /// Filter by incident state. Values ignore case. Omit to include both open and closed incidents.
    #[param(value_type = Option<SyncLogState>, inline)]
    pub state: Option<String>,
    /// Only incidents opened at or after this time (RFC 3339).
    pub since: Option<DateTime<Utc>>,
    /// Only incidents opened before this time (RFC 3339).
    pub until: Option<DateTime<Utc>>,
    /// Maximum results on one page.
    #[param(minimum = 1, maximum = 1000)]
    pub limit: Option<u32>,
    pub offset: Option<u64>,
}

/// One outage from first abnormal observation to recovery or withdrawal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[schema(as = SyncLog)]
pub struct SyncLogResponse {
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

impl From<SyncLog> for SyncLogResponse {
    /// Project a stored incident row into the shared management response.
    fn from(log: SyncLog) -> Self {
        Self {
            id: log.id,
            zone_name: log.zone_name,
            secondary_name: log.secondary_name,
            first_observed_at: log.first_observed_at,
            opened_at: log.opened_at,
            status: log.status,
            expected_serial: log.expected_serial,
            visible_serial: log.visible_serial,
            error: log.error,
            notified_at: log.notified_at,
            notify_result: log.notify_result,
            notify_error: log.notify_error,
            closed_at: log.closed_at,
            close_reason: log.close_reason,
            recovered_serial: log.recovered_serial,
        }
    }
}
