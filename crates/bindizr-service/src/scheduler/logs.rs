//! Scheduled pruning of activity, access, transfer, and synchronization logs.

use bindizr_core::metrics::SchedulerResult;
use chrono::{DateTime, Utc};

use crate::Context;
use crate::error::ServiceError;
use crate::scheduler::{self, Run};

/// Prune each log in its own transaction.
pub(crate) async fn prune(cx: &Context, run: &Run) -> SchedulerResult {
    let mut failed = false;
    let config = cx.config();
    for (log, max_days) in [
        (Log::Activity, config.activity_log.max_days),
        (Log::Access, config.access_log.max_days),
        (Log::Transfer, config.transfer_log.max_days),
        (Log::Sync, config.sync_log.max_days),
    ] {
        if run.is_cancelled() {
            break;
        }
        let Some(cutoff) = scheduler::prune_cutoff(max_days) else {
            continue;
        };
        match prune_log(cx, run, log, cutoff).await {
            Ok(Some(0)) => {}
            Ok(Some(pruned)) => {
                match log {
                    Log::Activity => cx.metrics().track_pruned_activity_log_rows(pruned),
                    Log::Access => cx.metrics().track_pruned_access_log_rows(pruned),
                    Log::Transfer => cx.metrics().track_pruned_transfer_log_rows(pruned),
                    Log::Sync => cx.metrics().track_pruned_sync_log_rows(pruned),
                }
                log::info!("Pruned {pruned} {log:?} log rows");
            }
            Ok(None) => break,
            Err(error) => {
                failed = true;
                log::error!("{log:?} log pruning failed: {error:?}");
            }
        }
    }
    scheduler::pass_result(failed)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Log {
    Activity,
    Access,
    Transfer,
    Sync,
}

/// Prune one log and count only committed deletions.
async fn prune_log(
    cx: &Context,
    run: &Run,
    log: Log,
    cutoff: DateTime<Utc>,
) -> Result<Option<u64>, ServiceError> {
    let Some(mut tx) = run.begin_tx(cx.db(), "failed to prune log").await? else {
        return Ok(None);
    };

    let prune_result = match log {
        Log::Activity => {
            bindizr_db::activity_log::prune_older_than_tx(tx.transaction(), cutoff).await
        }
        Log::Access => bindizr_db::access_log::prune_older_than_tx(tx.transaction(), cutoff).await,
        Log::Transfer => {
            bindizr_db::transfer_log::prune_older_than_tx(tx.transaction(), cutoff).await
        }
        Log::Sync => bindizr_db::sync_log::prune_older_than_tx(tx.transaction(), cutoff).await,
    };

    tx.finish(prune_result.map_err(ServiceError::from)).await
}
