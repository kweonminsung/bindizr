//! Probe registered secondaries and commit observations under the active run.

use std::sync::Arc;
use std::time::Duration;

use bindizr_core::config::SyncLogConfig;
use bindizr_core::model::zone::Zone;
use chrono::Utc;
use tokio::task::JoinSet;
use tokio::time;
use tokio_util::sync::CancellationToken;

use crate::error::ServiceError;
use crate::scheduler::{self, Job, Run};
use crate::secondary::SecondaryTarget;
use crate::sync::Round;
use crate::{Context, probe, secondary, sync, zone};

/// Poll the monitoring period and stop read-only probes when the scheduler stops.
pub(crate) async fn run(cx: &Arc<Context>, stop: &CancellationToken) {
    while !stop.is_cancelled() {
        let config = cx.config().sync_log;
        let period = u64::from(config.interval_secs);
        if period > 0 {
            scheduler::run_job(cx, Job::Sync(config), period, stop.child_token()).await;
        }

        tokio::select! {
            biased;
            () = stop.cancelled() => break,
            () = time::sleep(Duration::from_secs(period.clamp(1, 5))) => {}
        }
    }
}

/// Resolve each target once, limiting outstanding probes across all zones.
pub(crate) async fn scan(
    cx: &Arc<Context>,
    config: SyncLogConfig,
    run: &Run,
) -> Result<(), ServiceError> {
    let round = Round::from_state(run.state(), config.interval_secs);
    let prepare = async {
        let zones = zone::list_enabled(cx).await?;
        let targets = if zones.is_empty() {
            Vec::new()
        } else {
            secondary::resolve_enabled(cx).await?
        };
        Ok::<_, ServiceError>((zones, targets))
    };
    let (zones, targets) = tokio::select! {
        biased;
        () = run.cancelled() => return Ok(()),
        result = prepare => result?,
    };
    let mut tasks = JoinSet::new();
    'zones: for zone in zones {
        for target in &targets {
            if tasks.len() >= 16 {
                join_one(&mut tasks).await?;
            }
            if run.is_cancelled() {
                break 'zones;
            }
            let cx = cx.clone();
            let zone = zone.clone();
            let target = target.clone();
            let run = run.clone();
            tasks.spawn(async move { sample(&cx, &zone, &target, &config, round, &run).await });
        }
    }
    while !tasks.is_empty() {
        join_one(&mut tasks).await?;
    }
    Ok(())
}

/// Propagate storage failures without converting them to secondary outages.
async fn join_one(tasks: &mut JoinSet<Result<(), ServiceError>>) -> Result<(), ServiceError> {
    if let Some(result) = tasks.join_next().await {
        result.map_err(|error| {
            ServiceError::internal_with_source("SOA monitoring task failed", error)
        })??;
    }
    Ok(())
}

/// Probe one secondary, then save its observation within the scheduled run.
async fn sample(
    cx: &Context,
    zone: &Zone,
    target: &SecondaryTarget,
    config: &SyncLogConfig,
    round: Round,
    run: &Run,
) -> Result<(), ServiceError> {
    let timeout = cx.config().dns.notify.timeout();
    let probe = tokio::select! {
        biased;
        () = run.cancelled() => return Ok(()),
        result = probe::probe_resolved(&zone.name, target, timeout) => result?,
    };
    let checked_at = Utc::now();
    let Some(mut tx) = run
        .begin_tx(cx.db(), "failed to save SOA observation")
        .await?
    else {
        return Ok(());
    };

    let save_result = sync::save_observation_tx(
        tx.transaction(),
        zone,
        &target.secondary,
        probe,
        checked_at,
        round,
        config,
    )
    .await;

    tx.finish(save_result).await?;
    Ok(())
}
