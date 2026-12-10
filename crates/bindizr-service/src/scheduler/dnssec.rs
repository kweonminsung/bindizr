//! Scheduled DNSSEC signing and key maintenance.

use std::sync::Arc;

use bindizr_core::dns::name::ZoneName;
use bindizr_core::metrics::SchedulerResult;
use bindizr_core::model::dnssec_key::{DnssecKeyRole, DnssecKeyState};
use bindizr_core::model::zone::ZoneId;
use chrono::Utc;
use tokio::task::JoinSet;

use crate::dnssec::maintenance;
use crate::error::ServiceError;
use crate::scheduler::{self, Run};
use crate::{Context, notify, transaction};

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

/// Apply due DNSSEC changes and schedule their NOTIFYs after commit.
async fn apply_due_dnssec(
    cx: &Arc<Context>,
    run: &Run,
    notifies: &mut JoinSet<()>,
) -> SchedulerResult {
    let mut failed = false;
    if run.is_cancelled() {
        return scheduler::pass_result(failed);
    }
    // Refresh expiring signatures even when the zone's user records have not changed.
    match bindizr_db::dnssec_record::list_zone_ids_expiring_within_refresh(cx.db(), Utc::now())
        .await
    {
        Ok(zone_ids) => {
            for zone_id in zone_ids {
                if run.is_cancelled() {
                    return scheduler::pass_result(failed);
                }
                match apply_zone_maintenance(cx, run, zone_id, ZoneMaintenance::Resign).await {
                    Ok(Some(zone_name)) => {
                        log::info!("Re-signed zone {zone_name} ahead of signature expiry");
                        let cx = Arc::clone(cx);
                        notifies.spawn(async move {
                            notify::send_after_commit(&cx, &zone_name).await;
                        });
                    }
                    Ok(None) => {}
                    Err(error) => {
                        failed = true;
                        log::error!("Re-signing zone id {zone_id} failed: {error:?}");
                    }
                }
            }
        }
        Err(error) => {
            failed = true;
            log::error!("Re-signing scan failed: {error:?}");
        }
    }

    if run.is_cancelled() {
        return scheduler::pass_result(failed);
    }

    // ZSK rollover needs no parent interaction, so a policy lifetime lets
    // the scheduler start it too; CSK rollover stays the operator's.
    match bindizr_db::dnssec_key::list_zone_ids_by_role_and_state_entered_beyond_zsk_lifetime(
        cx.db(),
        DnssecKeyRole::Zsk,
        DnssecKeyState::Active,
        Utc::now(),
    )
    .await
    {
        Ok(zone_ids) => {
            for zone_id in zone_ids {
                if run.is_cancelled() {
                    return scheduler::pass_result(failed);
                }
                match apply_zone_maintenance(cx, run, zone_id, ZoneMaintenance::StartZskRollover)
                    .await
                {
                    Ok(Some(zone_name)) => {
                        log::info!("Started scheduled ZSK rollover for zone {zone_name}");
                        let cx = Arc::clone(cx);
                        notifies.spawn(async move {
                            notify::send_after_commit(&cx, &zone_name).await;
                        });
                    }
                    Ok(None) => {}
                    Err(error) => {
                        failed = true;
                        log::error!(
                            "Scheduled ZSK rollover for zone id {zone_id} failed: {error:?}"
                        );
                    }
                }
            }
        }
        Err(error) => {
            failed = true;
            log::error!("ZSK lifetime scan failed: {error:?}");
        }
    }

    if run.is_cancelled() {
        return scheduler::pass_result(failed);
    }

    // The hold-down stamped at publication is the only gate ZSK promotion has.
    match bindizr_db::dnssec_key::list_by_state_eligible_before(
        cx.db(),
        DnssecKeyState::Published,
        Utc::now(),
    )
    .await
    {
        Ok(keys) => {
            // Keys arrive ordered by zone id, so dedup() leaves one entry per zone.
            let mut zone_ids: Vec<ZoneId> = keys
                .iter()
                .filter(|key| key.role == DnssecKeyRole::Zsk)
                .map(|key| key.zone_id)
                .collect();
            zone_ids.dedup();

            for zone_id in zone_ids {
                if run.is_cancelled() {
                    return scheduler::pass_result(failed);
                }
                match apply_zone_maintenance(cx, run, zone_id, ZoneMaintenance::PromoteZsks).await {
                    Ok(Some(zone_name)) => {
                        log::info!("Promoted pre-published ZSK for zone {zone_name}");
                        let cx = Arc::clone(cx);
                        notifies.spawn(async move {
                            notify::send_after_commit(&cx, &zone_name).await;
                        });
                    }
                    Ok(None) => {}
                    Err(error) => {
                        failed = true;
                        log::error!("ZSK promotion for zone id {zone_id} failed: {error:?}");
                    }
                }
            }

            // SEP promotion requires parent DS confirmation; CDS-aware parents
            // may install the published DS automatically.
            let mut zone_ids: Vec<ZoneId> = keys
                .iter()
                .filter(|key| key.role.is_sep())
                .map(|key| key.zone_id)
                .collect();
            zone_ids.dedup();

            for zone_id in zone_ids {
                if run.is_cancelled() {
                    return scheduler::pass_result(failed);
                }
                match apply_zone_maintenance(cx, run, zone_id, ZoneMaintenance::PromoteSepKeys)
                    .await
                {
                    Ok(Some(zone_name)) => {
                        log::info!(
                            "Promoted pre-published SEP key for zone {zone_name}: the parent serves its DS"
                        );
                        let cx = Arc::clone(cx);
                        notifies.spawn(async move {
                            notify::send_after_commit(&cx, &zone_name).await;
                        });
                    }
                    Ok(None) => {}
                    Err(error) => {
                        failed = true;
                        log::error!("SEP key promotion for zone id {zone_id} failed: {error:?}");
                    }
                }
            }
        }
        Err(error) => {
            failed = true;
            log::error!("Rollover promotion scan failed: {error:?}");
        }
    }

    if run.is_cancelled() {
        return scheduler::pass_result(failed);
    }

    // Remove retired keys after the hold-down for cached signed data has elapsed.
    match bindizr_db::dnssec_key::list_by_state_eligible_before(
        cx.db(),
        DnssecKeyState::Retired,
        Utc::now(),
    )
    .await
    {
        Ok(keys) => {
            // Keys arrive ordered by zone id, so dedup() leaves one entry per zone.
            let mut zone_ids: Vec<ZoneId> = keys.iter().map(|key| key.zone_id).collect();
            zone_ids.dedup();

            for zone_id in zone_ids {
                if run.is_cancelled() {
                    return scheduler::pass_result(failed);
                }
                match apply_zone_maintenance(cx, run, zone_id, ZoneMaintenance::PruneRetiredKeys)
                    .await
                {
                    Ok(Some(zone_name)) => {
                        log::info!("Removed retired DNSSEC key(s) for zone {zone_name}");
                        let cx = Arc::clone(cx);
                        notifies.spawn(async move {
                            notify::send_after_commit(&cx, &zone_name).await;
                        });
                    }
                    Ok(None) => {}
                    Err(error) => {
                        failed = true;
                        log::error!("Retired-key removal for zone id {zone_id} failed: {error:?}");
                    }
                }
            }
        }
        Err(error) => {
            failed = true;
            log::error!("Retired-key scan failed: {error:?}");
        }
    }

    scheduler::pass_result(failed)
}

#[derive(Debug, Clone, Copy)]
enum ZoneMaintenance {
    Resign,
    StartZskRollover,
    PromoteZsks,
    PromoteSepKeys,
    PruneRetiredKeys,
}

/// Commit one DNSSEC change and count the version only after the commit.
async fn apply_zone_maintenance(
    cx: &Context,
    run: &Run,
    zone_id: ZoneId,
    action: ZoneMaintenance,
) -> Result<Option<ZoneName>, ServiceError> {
    let message = match action {
        ZoneMaintenance::Resign => "failed to sign zone",
        ZoneMaintenance::StartZskRollover => "failed to start key rollover",
        ZoneMaintenance::PromoteZsks | ZoneMaintenance::PromoteSepKeys => {
            "failed to advance key rollover"
        }
        ZoneMaintenance::PruneRetiredKeys => "failed to remove retired keys",
    };
    let mut tx = transaction::begin_tx(cx, message).await?;
    let result = match action {
        ZoneMaintenance::Resign => maintenance::resign_zone_by_zone_id_tx(&mut tx, zone_id).await,
        ZoneMaintenance::StartZskRollover => {
            maintenance::start_zsk_rollover_by_zone_id_tx(&mut tx, zone_id).await
        }
        ZoneMaintenance::PromoteZsks => {
            maintenance::promote_zsks_by_zone_id_tx(&mut tx, zone_id).await
        }
        ZoneMaintenance::PromoteSepKeys => {
            maintenance::promote_sep_keys_by_zone_id_tx(&mut tx, cx, zone_id).await
        }
        ZoneMaintenance::PruneRetiredKeys => {
            maintenance::prune_retired_keys_by_zone_id_tx(&mut tx, zone_id).await
        }
    };
    let changed = run.finish_tx(tx, result, message).await?.flatten();
    if changed.is_some() {
        cx.metrics().track_serial_bumps(1);
    }
    Ok(changed)
}
