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
    let items = bindizr_db::sync_log::list_by_filter_with_secondary(cx.db(), &filter).await?;
    Ok(pagination::build_paginated_response(
        items.into_iter().map(SyncLogResponse::from).collect(),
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
    let observation = active.observation;
    let current = interval > 0
        && zone.enabled
        && secondary.enabled
        && observation.status == SecondaryStatus::Lagging
        && observation.expected_serial == zone.serial
        && scheduler::find_sync_state_tx(tx)
            .await?
            .is_some_and(|(state, now)| {
                is_current_round(state, now, observation.round_serial, interval)
            });
    if !current {
        return Err(ServiceError::invalid_input(
            "the target has no current lagging observation",
        ));
    }

    let at = Utc::now();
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

/// Withdraw incidents and clear pending observations when a zone changes identity or stops serving.
pub(crate) async fn withdraw_on_zone_update_tx(
    tx: &mut Transaction<'_>,
    current: &Zone,
    candidate: &Zone,
) -> Result<(), ServiceError> {
    if !candidate.enabled || candidate.name != current.name {
        bindizr_db::sync_log::update_closure_by_zone_id_tx(tx, current.id, Utc::now()).await?;
    }
    Ok(())
}

/// Withdraw incidents and clear pending observations when a secondary moves or is disabled.
pub(crate) async fn withdraw_on_secondary_update_tx(
    tx: &mut Transaction<'_>,
    current: &Secondary,
    candidate: &Secondary,
) -> Result<(), ServiceError> {
    if !candidate.enabled || candidate.address != current.address {
        bindizr_db::sync_log::update_closure_by_secondary_id_tx(tx, current.id, Utc::now()).await?;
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
    pub(crate) fn from_state(state: JobState, interval: u32) -> Self {
        let previous_serial = (state.last_completed_serial > 0
            && state.last_completed_serial.checked_add(1) == Some(state.serial)
            && within_round_gap(state.last_completed_at, state.started_at, interval))
        .then_some(state.last_completed_serial);
        Self {
            serial: state.serial,
            previous_serial,
        }
    }
}

/// Check the idle time between runs against the allowed scheduling gap.
fn within_round_gap(completed_at: i64, next: i64, interval: u32) -> bool {
    (0..=3 * i64::from(interval)).contains(&next.saturating_sub(completed_at))
}

/// Accept an observation from the current round or its continuous predecessor.
fn is_current_round(state: JobState, now: i64, observed_serial: i64, interval: u32) -> bool {
    if state.is_running(now) {
        let round = Round::from_state(state, interval);
        return observed_serial == round.serial || round.previous_serial == Some(observed_serial);
    }
    state.last_completed_serial > 0
        && state.serial == state.last_completed_serial
        && state.last_completed_serial == observed_serial
        && within_round_gap(state.last_completed_at, now, interval)
}

/// Save a probe while the zone serial and registered target still match its inputs.
pub(crate) async fn save_observation_tx(
    tx: &mut Transaction<'_>,
    zone: &Zone,
    secondary: &Secondary,
    answer: Result<Serial, ProbeSoaError>,
    now: DateTime<Utc>,
    round: Round,
    config: &SyncLogConfig,
) -> Result<(), ServiceError> {
    let Some(zone) = bindizr_db::zone::get_tx(tx, zone.id, LockLevel::Shared)
        .await?
        .filter(|current| {
            current.enabled && current.name == zone.name && current.serial == zone.serial
        })
    else {
        return Ok(());
    };
    let registered = bindizr_db::secondary::get_by_name_tx(tx, &secondary.name).await?;
    if registered.is_none_or(|current| {
        !current.enabled || current.id != secondary.id || current.address != secondary.address
    }) {
        return Ok(());
    }
    let active = bindizr_db::sync_log::get_active_tx(tx, zone.id, secondary.id).await?;
    let previous = active.as_ref().map(|row| &row.observation);
    let observed = observation(answer, zone.serial, previous, now, round);
    match (active, observed.first_abnormal_at) {
        (Some(row), None) if row.opened_at.is_some() => {
            bindizr_db::sync_log::update_recovery_tx(tx, row.id, now, observed.expected_serial)
                .await?;
        }
        (Some(row), None) => {
            bindizr_db::sync_log::delete_candidate_tx(tx, row.id).await?;
        }
        (Some(row), Some(first)) => {
            let opened_at = is_persistent(&observed, first, config).then_some(now);
            bindizr_db::sync_log::update_tx(tx, row.id, &observed, opened_at).await?;
        }
        (None, Some(first)) => {
            let opened_at = is_persistent(&observed, first, config).then_some(now);
            bindizr_db::sync_log::create_tx(
                tx,
                zone.id,
                secondary.id,
                &zone.name,
                first,
                &observed,
                opened_at,
            )
            .await?;
        }
        (None, None) => {}
    }
    Ok(())
}

/// Carry forward only consecutive samples, tracking the start of the current discrepancy.
fn observation(
    answer: Result<Serial, ProbeSoaError>,
    serial: Serial,
    previous: Option<&SyncObservation>,
    now: DateTime<Utc>,
    round: Round,
) -> SyncObservation {
    let visible_serial = answer.as_ref().ok().copied();
    let status = probe::classify_soa(Some(serial), visible_serial);
    let matched = status == SecondaryStatus::InSync;
    let failed = visible_serial.is_none();
    let same = previous.filter(|previous| {
        round.previous_serial == Some(previous.round_serial)
            && now >= previous.checked_at
            && previous.status == status
    });
    SyncObservation {
        round_serial: round.serial,
        checked_at: now,
        expected_serial: serial,
        visible_serial,
        error: answer.err().map(|error| error.to_string()),
        status,
        first_abnormal_at: if matched {
            None
        } else {
            Some(
                same.and_then(|previous| previous.first_abnormal_at)
                    .unwrap_or(now),
            )
        },
        consecutive_failures: if failed {
            same.map_or(1, |previous| {
                previous.consecutive_failures.saturating_add(1)
            })
        } else {
            0
        },
    }
}

/// Confirm unanswered probes by count and serial discrepancies by observed duration.
fn is_persistent(observed: &SyncObservation, first: DateTime<Utc>, config: &SyncLogConfig) -> bool {
    if observed.visible_serial.is_none() {
        observed.consecutive_failures >= i64::from(config.failure_threshold.get())
    } else {
        observed.checked_at - first >= TimeDelta::seconds(i64::from(config.lag_grace_secs))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::dns_client::ResolveAddressError;

    /// Construct a probe at a specific serial without opening a network socket.
    fn answer(visible: Option<u32>) -> Result<Serial, ProbeSoaError> {
        visible.map(Serial::from).ok_or_else(|| {
            ProbeSoaError::Resolve(Arc::new(ResolveAddressError::NoAddresses).into())
        })
    }

    fn job_state(
        serial: i64,
        started_at: i64,
        last_completed_serial: i64,
        last_completed_at: i64,
    ) -> JobState {
        let mut state = JobState::default();
        state.serial = serial;
        state.started_at = started_at;
        state.last_completed_serial = last_completed_serial;
        state.last_completed_at = last_completed_at;
        state
    }

    /// Three unanswered probes confirm an outage even when each round takes
    /// three seconds and the idle interval is one second.
    #[test]
    fn observation_confirms_failures_across_slow_rounds() {
        let config = SyncLogConfig {
            interval_secs: 1,
            ..SyncLogConfig::default()
        };
        let start = 1_800_000_000;
        let serial = Serial::from(42);
        let mut previous = None;
        for number in 1..=3 {
            let started_at = start + (number - 1) * 4;
            let state = job_state(number, started_at, number - 1, started_at - 1);
            let round = Round::from_state(state, config.interval_secs);
            let now = DateTime::from_timestamp(started_at + 3, 0).unwrap();
            let sample = observation(answer(None), serial, previous.as_ref(), now, round);
            assert_eq!(sample.consecutive_failures, number);
            assert_eq!(
                is_persistent(&sample, sample.first_abnormal_at.unwrap(), &config),
                number == 3,
            );
            previous = Some(sample);
        }
    }

    /// A gap in rounds or in this target's observations breaks a failure streak.
    #[test]
    fn observation_resets_pending_failures_after_a_gap() {
        let start = 1_800_000_000;
        let serial = Serial::from(42);
        let round = Round::from_state(job_state(1, start, 0, 0), 1);
        let checked_at = DateTime::from_timestamp(start + 3, 0).unwrap();
        let failed = observation(answer(None), serial, None, checked_at, round);

        for state in [
            job_state(2, start + 7, 1, start + 3), // The idle gap exceeds the allowed wait.
            job_state(3, start + 5, 1, start + 3), // The intervening round failed.
            job_state(3, start + 8, 2, start + 7), // The intervening round skipped this target.
        ] {
            let round = Round::from_state(state, 1);
            let now = DateTime::from_timestamp(state.started_at + 3, 0).unwrap();
            let sample = observation(answer(None), serial, Some(&failed), now, round);
            assert_eq!(sample.consecutive_failures, 1, "{state:?}");
            assert_eq!(sample.first_abnormal_at, Some(now));
        }
    }

    /// Verify that primary serial changes preserve the start of uninterrupted lag.
    #[test]
    fn observation_preserves_the_grace_period_when_the_primary_serial_changes() {
        let config = SyncLogConfig {
            lag_grace_secs: 120,
            ..SyncLogConfig::default()
        };
        let now = Utc::now();
        let first = Round {
            serial: 1,
            previous_serial: None,
        };
        let mut state = observation(answer(Some(41)), Serial::from(42), None, now, first);
        for i in 1..=2 {
            let round = Round {
                serial: i + 1,
                previous_serial: Some(i),
            };
            state = observation(
                answer(Some(41)),
                Serial::from(43),
                Some(&state),
                now + TimeDelta::minutes(i),
                round,
            );
            assert_eq!(state.first_abnormal_at, Some(now));
            assert_eq!(is_persistent(&state, now, &config), i == 2);
        }
        let recovered = Round {
            serial: 4,
            previous_serial: Some(3),
        };
        let matched = observation(
            answer(Some(43)),
            Serial::from(43),
            Some(&state),
            now + TimeDelta::minutes(3),
            recovered,
        );
        assert!(matched.first_abnormal_at.is_none());
    }
}
