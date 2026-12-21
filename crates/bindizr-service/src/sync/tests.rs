use std::sync::Arc;

use super::*;
use crate::dns_client::ResolveAddressError;

/// Construct a probe at a specific serial without opening a network socket.
fn probe_answer(visible_serial: Option<u32>) -> Result<Serial, ProbeSoaError> {
    visible_serial
        .map(Serial::from)
        .ok_or_else(|| ProbeSoaError::Resolve(Arc::new(ResolveAddressError::NoAddresses).into()))
}

/// Build a stored monitoring round with the specified completion history.
fn job_state(
    serial: i64,
    started_at: i64,
    last_completed_serial: i64,
    last_completed_at: i64,
) -> JobState {
    JobState {
        serial,
        started_at,
        last_completed_serial,
        last_completed_at,
        ..JobState::default()
    }
}

/// Verify that three unanswered probes confirm an outage even when each round takes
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
        let sample = build_observation(probe_answer(None), serial, previous.as_ref(), now, round);
        assert_eq!(
            sample.consecutive_failures, number,
            "number={number}, round={round:?}, sample={sample:?}"
        );
        assert_eq!(
            is_persistent(&sample, sample.first_abnormal_at.unwrap(), &config),
            number == 3,
            "number={number}, round={round:?}, sample={sample:?}"
        );
        previous = Some(sample);
    }
}

/// Verify that a gap in rounds or observations breaks a failure streak.
#[test]
fn observation_resets_pending_failures_after_a_gap() {
    let start = 1_800_000_000;
    let serial = Serial::from(42);
    let round = Round::from_state(job_state(1, start, 0, 0), 1);
    let checked_at = DateTime::from_timestamp(start + 3, 0).unwrap();
    let failed = build_observation(probe_answer(None), serial, None, checked_at, round);

    for state in [
        job_state(2, start + 7, 1, start + 3), // The idle gap exceeds the allowed wait.
        job_state(3, start + 5, 1, start + 3), // The intervening round failed.
        job_state(3, start + 8, 2, start + 7), // The intervening round skipped this target.
    ] {
        let round = Round::from_state(state, 1);
        let now = DateTime::from_timestamp(state.started_at + 3, 0).unwrap();
        let sample = build_observation(probe_answer(None), serial, Some(&failed), now, round);
        assert_eq!(sample.consecutive_failures, 1, "{state:?}");
        assert_eq!(
            sample.first_abnormal_at,
            Some(now),
            "state={state:?}, sample={sample:?}"
        );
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
    let mut state = build_observation(probe_answer(Some(41)), Serial::from(42), None, now, first);
    for i in 1..=2 {
        let round = Round {
            serial: i + 1,
            previous_serial: Some(i),
        };
        state = build_observation(
            probe_answer(Some(41)),
            Serial::from(43),
            Some(&state),
            now + TimeDelta::minutes(i),
            round,
        );
        assert_eq!(
            state.first_abnormal_at,
            Some(now),
            "i={i}, round={round:?}, observation={state:?}"
        );
        assert_eq!(
            is_persistent(&state, now, &config),
            i == 2,
            "i={i}, round={round:?}, observation={state:?}"
        );
    }
    let recovered = Round {
        serial: 4,
        previous_serial: Some(3),
    };
    let matched = build_observation(
        probe_answer(Some(43)),
        Serial::from(43),
        Some(&state),
        now + TimeDelta::minutes(3),
        recovered,
    );
    assert!(matched.first_abnormal_at.is_none());
}
