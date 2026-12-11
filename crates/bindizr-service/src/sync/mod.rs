//! Persisted SOA status and incidents, shared by the scheduler and management front ends.

use bindizr_core::config::SyncLogConfig;
use bindizr_core::dns::Serial;
use bindizr_core::model::role_grant::Action;
use bindizr_core::model::secondary::Secondary;
use bindizr_core::model::sync::{
    SecondaryStatus, SyncLogId, SyncLogState, SyncNotifyResult, SyncObservation,
};
use bindizr_core::model::zone::Zone;
use bindizr_db::LockLevel;
use bindizr_db::system::JobState;
use chrono::{DateTime, TimeDelta, Utc};

use crate::authorization::Caller;
use crate::dns_client::soa::ProbeSoaError;
use crate::error::ServiceError;
use crate::types::{PaginatedResponse, SyncLogFilter, SyncLogResponse};
use crate::{Context, Transaction, pagination, probe, scheduler, secondary, text, zone};

/// List incident history within the caller's readable zones.
pub async fn list(
    cx: &Context,
    caller: &Caller,
    filter: &SyncLogFilter,
) -> Result<PaginatedResponse<SyncLogResponse>, ServiceError> {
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
    let logs = bindizr_db::sync_log::list_by_filter_with_secondary(cx.db(), &filter).await?;

    Ok(pagination::build_paginated_response(
        logs.into_iter().map(SyncLogResponse::from).collect(),
        filter.limit,
        filter.offset,
        total,
    ))
}

/// The identity of a send attempt reserved against an open incident.
#[derive(Debug)]
pub(crate) struct NotifyAttempt {
    sync_log_id: SyncLogId,
    notified_at: DateTime<Utc>,
}

impl NotifyAttempt {
    /// Save the outcome if this is still the incident's latest attempt.
    pub(crate) async fn save_result(
        self,
        cx: &Context,
        send_result: Result<(), String>,
    ) -> Result<(), ServiceError> {
        let (notify_result, notify_error) = match send_result {
            Ok(()) => (SyncNotifyResult::Accepted, None),
            Err(error) => (SyncNotifyResult::Failed, Some(error)),
        };
        bindizr_db::sync_log::update_notify_result(
            cx.db(),
            self.sync_log_id,
            self.notified_at,
            notify_result,
            notify_error.as_deref(),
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
    let active_observation =
        bindizr_db::sync_log::get_by_zone_id_and_secondary_id_active_tx(tx, zone.id, secondary.id)
            .await?
            .filter(|active_observation| active_observation.opened_at.is_some())
            .ok_or_else(|| ServiceError::invalid_input("no open synchronization incident"))?;

    let interval_secs = cx.config().sync_log.interval_secs;
    let observation = active_observation.observation;
    let is_current_lag = interval_secs > 0
        && zone.enabled
        && secondary.enabled
        && observation.status == SecondaryStatus::Lagging
        && observation.expected_serial == zone.serial
        && scheduler::find_sync_state_tx(tx)
            .await?
            .is_some_and(|(state, now)| {
                is_current_round(state, now, observation.round_serial, interval_secs)
            });
    if !is_current_lag {
        return Err(ServiceError::invalid_input(
            "the target has no current lagging observation",
        ));
    }

    let notified_at = Utc::now();
    let sync_log_id = active_observation.id;
    if !bindizr_db::sync_log::update_notify_attempt_tx(tx, sync_log_id, notified_at).await? {
        return Err(ServiceError::invalid_input(
            "no open synchronization incident",
        ));
    }
    Ok(NotifyAttempt {
        sync_log_id,
        notified_at,
    })
}

/// Withdraw incidents and clear pending observations when a zone changes identity or stops serving.
pub(crate) async fn withdraw_on_zone_update_tx(
    tx: &mut Transaction<'_>,
    current_zone: &Zone,
    candidate_zone: &Zone,
) -> Result<(), ServiceError> {
    if !candidate_zone.enabled || candidate_zone.name != current_zone.name {
        let closed_at = Utc::now();
        bindizr_db::sync_log::delete_many_by_zone_id_unconfirmed_tx(tx, current_zone.id).await?;
        bindizr_db::sync_log::update_closure_by_zone_id_tx(tx, current_zone.id, closed_at).await?;
    }
    Ok(())
}

/// Withdraw incidents and clear pending observations when a secondary moves or is disabled.
pub(crate) async fn withdraw_on_secondary_update_tx(
    tx: &mut Transaction<'_>,
    current_secondary: &Secondary,
    candidate_secondary: &Secondary,
) -> Result<(), ServiceError> {
    if !candidate_secondary.enabled || candidate_secondary.address != current_secondary.address {
        let closed_at = Utc::now();
        bindizr_db::sync_log::delete_many_by_secondary_id_unconfirmed_tx(tx, current_secondary.id)
            .await?;
        bindizr_db::sync_log::update_closure_by_secondary_id_tx(
            tx,
            current_secondary.id,
            closed_at,
        )
        .await?;
    }
    Ok(())
}

/// A scheduled round and the completed round that can precede its observations.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Round {
    serial: i64,
    previous_serial: Option<i64>,
}

impl Round {
    /// Carry observations across an uninterrupted scheduler interval.
    pub(crate) fn from_state(state: JobState, interval_secs: u32) -> Self {
        let previous_serial = (state.last_completed_serial > 0
            && state.last_completed_serial.checked_add(1) == Some(state.serial)
            && is_within_round_gap(state.last_completed_at, state.started_at, interval_secs))
        .then_some(state.last_completed_serial);
        Self {
            serial: state.serial,
            previous_serial,
        }
    }
}

/// Return whether the elapsed time since completion is within the allowed scheduling gap.
fn is_within_round_gap(completed_at: i64, reference_at: i64, interval_secs: u32) -> bool {
    (0..=3 * i64::from(interval_secs)).contains(&reference_at.saturating_sub(completed_at))
}

/// Return whether an observation belongs to the current round or its continuous predecessor.
fn is_current_round(state: JobState, now: i64, observed_serial: i64, interval_secs: u32) -> bool {
    if state.is_running(now) {
        let round = Round::from_state(state, interval_secs);
        return observed_serial == round.serial || round.previous_serial == Some(observed_serial);
    }
    state.last_completed_serial > 0
        && state.serial == state.last_completed_serial
        && state.last_completed_serial == observed_serial
        && is_within_round_gap(state.last_completed_at, now, interval_secs)
}

/// Save a probe while the zone serial and registered target still match its inputs.
pub(crate) async fn save_observation_tx(
    tx: &mut Transaction<'_>,
    zone: &Zone,
    secondary: &Secondary,
    probe_result: Result<Serial, ProbeSoaError>,
    checked_at: DateTime<Utc>,
    round: Round,
    config: &SyncLogConfig,
) -> Result<(), ServiceError> {
    let Some(zone) = bindizr_db::zone::get_tx(tx, zone.id, LockLevel::Shared)
        .await?
        .filter(|current_zone| {
            current_zone.enabled
                && current_zone.name == zone.name
                && current_zone.serial == zone.serial
        })
    else {
        return Ok(());
    };
    let registered_secondary = bindizr_db::secondary::get_by_name_tx(tx, &secondary.name).await?;
    if registered_secondary.is_none_or(|current_secondary| {
        !current_secondary.enabled
            || current_secondary.id != secondary.id
            || current_secondary.address != secondary.address
    }) {
        return Ok(());
    }

    let active_observation =
        bindizr_db::sync_log::get_by_zone_id_and_secondary_id_active_tx(tx, zone.id, secondary.id)
            .await?;
    let previous_observation = active_observation
        .as_ref()
        .map(|active| &active.observation);
    let observation = build_observation(
        probe_result,
        zone.serial,
        previous_observation,
        checked_at,
        round,
    );

    match (active_observation, observation.first_abnormal_at) {
        (Some(active), None) if active.opened_at.is_some() => {
            bindizr_db::sync_log::update_recovery_tx(
                tx,
                active.id,
                checked_at,
                observation.expected_serial,
            )
            .await?;
        }
        (Some(active), None) => {
            bindizr_db::sync_log::delete_candidate_tx(tx, active.id).await?;
        }
        (Some(active), Some(first_abnormal_at)) => {
            let opened_at =
                is_persistent(&observation, first_abnormal_at, config).then_some(checked_at);
            bindizr_db::sync_log::update_tx(tx, active.id, &observation, opened_at).await?;
        }
        (None, Some(first_abnormal_at)) => {
            let opened_at =
                is_persistent(&observation, first_abnormal_at, config).then_some(checked_at);
            bindizr_db::sync_log::create_tx(
                tx,
                zone.id,
                secondary.id,
                &zone.name,
                first_abnormal_at,
                &observation,
                opened_at,
            )
            .await?;
        }
        (None, None) => {}
    }
    Ok(())
}

/// Build an observation, carrying the discrepancy forward only from a consecutive sample.
fn build_observation(
    probe_result: Result<Serial, ProbeSoaError>,
    expected_serial: Serial,
    previous_observation: Option<&SyncObservation>,
    checked_at: DateTime<Utc>,
    round: Round,
) -> SyncObservation {
    let visible_serial = probe_result.as_ref().ok().copied();
    let status = probe::classify_soa(Some(expected_serial), visible_serial);
    let matched = status == SecondaryStatus::InSync;
    let failed = visible_serial.is_none();
    let continuous_observation = previous_observation.filter(|previous| {
        round.previous_serial == Some(previous.round_serial)
            && checked_at >= previous.checked_at
            && previous.status == status
    });

    SyncObservation {
        round_serial: round.serial,
        checked_at,
        expected_serial,
        visible_serial,
        error: probe_result.err().map(|error| error.to_string()),
        status,
        first_abnormal_at: if matched {
            None
        } else {
            Some(
                continuous_observation
                    .and_then(|previous| previous.first_abnormal_at)
                    .unwrap_or(checked_at),
            )
        },
        consecutive_failures: if failed {
            continuous_observation.map_or(1, |previous| {
                previous.consecutive_failures.saturating_add(1)
            })
        } else {
            0
        },
    }
}

/// Return whether the observation meets the failure count or lag duration threshold.
fn is_persistent(
    observation: &SyncObservation,
    first_abnormal_at: DateTime<Utc>,
    config: &SyncLogConfig,
) -> bool {
    if observation.visible_serial.is_none() {
        observation.consecutive_failures >= i64::from(config.failure_threshold.get())
    } else {
        observation.checked_at - first_abnormal_at
            >= TimeDelta::seconds(i64::from(config.lag_grace_secs))
    }
}

#[cfg(test)]
mod tests;
