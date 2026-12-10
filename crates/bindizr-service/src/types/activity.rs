//! Activity log filters and payloads.

use bindizr_core::model::activity_log::{ActivityLog, ActivityOperation, ActivityResult};
use bindizr_core::model::change::{ChangeActor, ChangeSource};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::types::PaginationResponse;

/// Select and page activity log rows, most recent first by default.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(deny_unknown_fields)]
pub struct ActivityLogFilter {
    /// The family of operations, such as `zone`, `record` or `secondary`.
    pub entity: Option<String>,
    /// A canonical operation name, such as `zone.create`. Values ignore case.
    #[param(value_type = Option<ActivityOperation>, inline)]
    pub operation: Option<String>,
    /// An activity result, such as `changed`. Values ignore case.
    #[param(value_type = Option<ActivityResult>, inline)]
    pub result: Option<String>,
    /// The administrative target or zone name.
    pub name: Option<String>,
    /// The zone associated with the operation.
    pub zone_name: Option<String>,
    /// The record owner relative to its zone.
    pub record_name: Option<String>,
    /// The record's type mnemonic.
    pub record_type: Option<String>,
    /// At or after this time (RFC 3339).
    pub since: Option<DateTime<Utc>>,
    /// Before this time (RFC 3339).
    pub until: Option<DateTime<Utc>>,
    /// Order by `created_at` (default), `operation` or `target`.
    pub sort: Option<String>,
    /// `desc` (default) or `asc`.
    pub order: Option<String>,
    /// Items per page; the HTTP API defaults it, the daemon socket does not.
    #[param(minimum = 1, maximum = 1000)]
    pub limit: Option<u32>,
    pub offset: Option<u64>,
}

/// A page of activity log rows and the operations available as filters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ActivityLogResponse {
    pub items: Vec<ActivityLogEntryResponse>,
    pub pagination: PaginationResponse,
    /// Canonical operation names in catalog order, independent of the selected page.
    pub operations: Vec<ActivityOperation>,
}

/// A recorded operation result and its provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[schema(as = ActivityLog)]
pub struct ActivityLogEntryResponse {
    /// The database-assigned activity row ID.
    pub id: i64,
    pub operation: ActivityOperation,
    pub result: ActivityResult,
    pub target: ActivityTargetResponse,
    pub source: ChangeSource,
    /// The verified credential identity, when one was used.
    pub actor: Option<ChangeActor>,
    /// The time this activity was recorded.
    pub created_at: DateTime<Utc>,
    /// Selected change detail that excludes credentials and record values.
    pub detail: Option<String>,
}

/// Selected identity fields for the operation's target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[schema(as = ActivityTarget)]
pub struct ActivityTargetResponse {
    /// The named administrative entity, such as a role or secondary.
    pub name: Option<String>,
    /// The stored zone name associated with the operation.
    pub zone_name: Option<String>,
    /// The identifier of a single stored record, when available.
    pub record_id: Option<i32>,
    /// The record's owner name, using the zone-relative name used in grants.
    pub record_name: Option<String>,
    /// The record's canonical type mnemonic.
    pub record_type: Option<String>,
}

impl From<ActivityLog> for ActivityLogEntryResponse {
    /// Project a stored log row into the shared management response.
    fn from(log: ActivityLog) -> Self {
        Self {
            id: log.id,
            operation: log.operation,
            result: log.result,
            target: ActivityTargetResponse {
                name: log.target.name,
                zone_name: log.target.zone_name,
                record_id: log.target.record_id,
                record_name: log.target.record_name,
                record_type: log.target.record_type,
            },
            source: log.source,
            actor: log.actor,
            created_at: log.created_at,
            detail: log.detail,
        }
    }
}
