//! Probe registered secondaries and commit observations under the active run.

use std::sync::Arc;

use bindizr_core::config::SyncLogConfig;
use bindizr_core::model::zone::Zone;
use chrono::Utc;
use tokio::task::JoinSet;

use crate::error::ServiceError;
use crate::scheduler::Run;
use crate::secondary::SecondaryTarget;
use crate::{Context, probe, secondary, sync, zone};

/// Resolve each target once, limiting outstanding probes across all zones.
pub(crate) async fn scan(
    cx: &Arc<Context>,
    config: SyncLogConfig,
    run: &Run,
) -> Result<(), ServiceError> {
    let round = sync::Round::from_state(run.lease.state(), config.interval_secs);
    let zones = zone::list_enabled(cx).await?;
    let targets = if zones.is_empty() {
        Vec::new()
    } else {
        secondary::resolve_enabled(cx).await?
    };
    let mut tasks = JoinSet::new();
    'zones: for zone in zones {
        for target in &targets {
            if run.is_cancelled() {
                break 'zones;
            }
            if tasks.len() >= 16 {
                join_one(&mut tasks).await?;
            }
            let cx = Arc::clone(cx);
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
    round: sync::Round,
    run: &Run,
) -> Result<(), ServiceError> {
    let probe = probe::probe_resolved(&zone.name, target, cx.config().dns.notify.timeout()).await?;
    let now = Utc::now();
    let Some(mut tx) = run
        .begin_tx(cx.db(), "failed to save SOA observation")
        .await?
    else {
        return Ok(());
    };
    let result = sync::save_observation_tx(
        tx.transaction(),
        zone,
        &target.secondary,
        probe.serial,
        now,
        round,
        config,
    )
    .await;
    tx.finish(result).await?;
    Ok(())
}
