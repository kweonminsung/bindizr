//! Synchronization incidents and their notification history.

use bindizr_core::model::role_grant::Action;
use bindizr_core::model::secondary::Secondary;
use bindizr_core::model::sync::{
    SecondaryStatus, SyncLog, SyncLogId, SyncLogState, SyncNotifyResult,
};
use bindizr_core::model::zone::Zone;
use chrono::{DateTime, TimeDelta, Utc};

use crate::authorization::Caller;
use crate::error::ServiceError;
use crate::types::{PaginatedResponse, SyncLogFilter};
use crate::{Context, Transaction, pagination, secondary, text, zone};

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

/// The identity of a send attempt reserved against an open incident.
#[derive(Debug)]
pub(crate) struct NotifyAttempt {
    sync_log_id: SyncLogId,
    at: DateTime<Utc>,
}

impl NotifyAttempt {
    /// Save the outcome if this is still the incident's latest attempt.
    pub(crate) async fn save_result(
        self,
        cx: &Context,
        result: Result<(), String>,
    ) -> Result<(), ServiceError> {
        let (outcome, error) = match result {
            Ok(()) => (SyncNotifyResult::Accepted, None),
            Err(error) => (SyncNotifyResult::Failed, Some(error)),
        };
        bindizr_db::sync_log::update_notify_result(
            cx.db(),
            self.sync_log_id,
            self.at,
            outcome,
            error.as_deref(),
        )
        .await?;
        Ok(())
    }
}

/// Reserve a NOTIFY attempt for a current lagging observation on the locked targets.
pub(crate) async fn reserve_notify_attempt_tx(
    tx: &mut Transaction<'_>,
    cx: &Context,
    zone: &Zone,
    secondary: &Secondary,
) -> Result<NotifyAttempt, ServiceError> {
    let active = bindizr_db::sync_log::get_active_tx(tx, zone.id, secondary.id)
        .await?
        .filter(|row| row.opened_at.is_some())
        .ok_or_else(|| ServiceError::invalid_input("no open synchronization incident"))?;

    let interval = cx.config().sync_log.interval_secs;
    let at = Utc::now();
    let stale_before = at - TimeDelta::seconds(3 * i64::from(interval));
    let observation = active.observation;
    if interval == 0
        || !zone.enabled
        || !secondary.enabled
        || observation.status != SecondaryStatus::Lagging
        || observation.expected_serial != zone.serial
        || observation.checked_at < stale_before
    {
        return Err(ServiceError::invalid_input(
            "the target has no current lagging observation",
        ));
    }

    if !bindizr_db::sync_log::update_notify_attempt_tx(tx, active.id, at).await? {
        return Err(ServiceError::invalid_input(
            "no open synchronization incident",
        ));
    }
    Ok(NotifyAttempt {
        sync_log_id: active.id,
        at,
    })
}
