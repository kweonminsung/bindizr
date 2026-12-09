//! Synchronization incident history.

use bindizr_core::model::role_grant::Action;
use bindizr_core::model::sync::{SyncLog, SyncLogState};

use crate::authorization::Caller;
use crate::error::ServiceError;
use crate::types::{PaginatedResponse, SyncLogFilter};
use crate::{Context, pagination, secondary, text, zone};

/// List incident history within the caller's readable zones.
pub async fn list(
    cx: &Context,
    caller: &Caller,
    filter: &SyncLogFilter,
) -> Result<PaginatedResponse<SyncLog>, ServiceError> {
    caller.authorize_action(Action::LogRead)?;
    pagination::validate_page_limit(filter.limit)?;
    pagination::validate_time_window(filter.since, filter.until)?;
    let filter = bindizr_db::sync_log::SyncLogFilter {
        zone_name: filter
            .zone_name
            .as_deref()
            .map(zone::normalize_name)
            .transpose()?,
        secondary_name: filter
            .secondary_name
            .as_deref()
            .map(secondary::normalize_name)
            .transpose()?,
        scope_role_id: caller.scope_role_id(),
        state: text::parse_optional_filter::<SyncLogState>(filter.state.as_deref())?,
        since: filter.since,
        until: filter.until,
        limit: filter.limit,
        offset: filter.offset,
    };
    let total = bindizr_db::sync_log::count_by_filter(cx.db(), &filter).await?;
    let items = bindizr_db::sync_log::list_by_filter_with_secondary(cx.db(), &filter).await?;
    Ok(pagination::build_paginated_response(
        items,
        filter.limit,
        filter.offset,
        total,
    ))
}
