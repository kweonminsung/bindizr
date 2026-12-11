//! Run due DNSSEC changes under the scheduler lease.

use std::sync::Arc;

use bindizr_core::metrics::SchedulerResult;
use bindizr_core::model::zone::ZoneId;
use tokio::task::JoinSet;

use crate::dnssec::maintenance::{self, ZoneMaintenance};
use crate::error::ServiceError;
use crate::scheduler::{self, Run};
use crate::{Context, notify};

/// Refresh signatures and advance time-eligible DNSSEC key changes.
pub(crate) async fn maintain(cx: &Arc<Context>, run: &Run) -> SchedulerResult {
    let mut notifies = JoinSet::new();
    let result = apply_due_dnssec(cx, run, &mut notifies).await;

    // These zones have committed. Drain their NOTIFYs even after losing ownership.
    while let Some(result) = notifies.join_next().await {
        if let Err(error) = result {
            log::error!("Scheduler NOTIFY task failed: {error:?}");
        }
    }

    result
}

/// Apply the due operations in order, continuing after a failed zone or scan.
async fn apply_due_dnssec(
    cx: &Arc<Context>,
    run: &Run,
    notifies: &mut JoinSet<()>,
) -> SchedulerResult {
    let mut failed = false;
    if !run.is_cancelled() {
        failed |= apply_zones(
            cx,
            run,
            notifies,
            ZoneMaintenance::Resign,
            maintenance::list_due_resign(cx).await,
        )
        .await;
    }

    if !run.is_cancelled() {
        failed |= apply_zones(
            cx,
            run,
            notifies,
            ZoneMaintenance::StartZskRollover,
            maintenance::list_due_zsk_rollover(cx).await,
        )
        .await;
    }

    if !run.is_cancelled() {
        match maintenance::list_due_promotions(cx).await {
            Ok((zsks, sep_keys)) => {
                failed |=
                    apply_zones(cx, run, notifies, ZoneMaintenance::PromoteZsks, Ok(zsks)).await;
                failed |= apply_zones(
                    cx,
                    run,
                    notifies,
                    ZoneMaintenance::PromoteSepKeys,
                    Ok(sep_keys),
                )
                .await;
            }
            Err(error) => {
                failed = true;
                log::error!("Rollover promotion scan failed: {error:?}");
            }
        }
    }

    if !run.is_cancelled() {
        failed |= apply_zones(
            cx,
            run,
            notifies,
            ZoneMaintenance::PruneRetiredKeys,
            maintenance::list_due_retirements(cx).await,
        )
        .await;
    }

    scheduler::pass_result(failed)
}

/// Commit one change at a time under the lease, then announce committed changes.
async fn apply_zones(
    cx: &Arc<Context>,
    run: &Run,
    notifies: &mut JoinSet<()>,
    action: ZoneMaintenance,
    zone_ids: Result<Vec<ZoneId>, ServiceError>,
) -> bool {
    let (operation, message) = match action {
        ZoneMaintenance::Resign => ("signature refresh", "failed to sign zone"),
        ZoneMaintenance::StartZskRollover => ("ZSK rollover", "failed to start key rollover"),
        ZoneMaintenance::PromoteZsks => ("ZSK promotion", "failed to advance key rollover"),
        ZoneMaintenance::PromoteSepKeys => ("SEP key promotion", "failed to advance key rollover"),
        ZoneMaintenance::PruneRetiredKeys => {
            ("retired-key removal", "failed to remove retired keys")
        }
    };
    let zone_ids = match zone_ids {
        Ok(zone_ids) => zone_ids,
        Err(error) => {
            log::error!("DNSSEC {operation} scan failed: {error:?}");
            return true;
        }
    };
    let mut failed = false;
    for zone_id in zone_ids {
        if run.is_cancelled() {
            break;
        }
        let maintenance_result: Result<_, ServiceError> = async {
            let Some(mut tx) = run.begin_tx(cx.db(), message).await? else {
                return Ok(None);
            };

            let apply_result = maintenance::apply_tx(tx.transaction(), cx, zone_id, action).await;

            tx.finish(apply_result).await.map(Option::flatten)
        }
        .await;
        match maintenance_result {
            Ok(Some(zone_name)) => {
                cx.metrics().track_serial_bumps(1);
                log::info!("Completed scheduled DNSSEC {operation} for zone {zone_name}");
                let cx = cx.clone();
                notifies.spawn(async move {
                    notify::send_after_commit(&cx, &zone_name).await;
                });
            }
            Ok(None) => {}
            Err(error) => {
                failed = true;
                log::error!("DNSSEC {operation} for zone id {zone_id} failed: {error:?}");
            }
        }
    }
    failed
}
