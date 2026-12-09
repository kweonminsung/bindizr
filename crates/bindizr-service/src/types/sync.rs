//! Synchronization log listing parameters.

use bindizr_core::model::sync::SyncLogState;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::IntoParams;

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
