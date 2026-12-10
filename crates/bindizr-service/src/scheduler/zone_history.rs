//! Scheduled pruning of saved zone versions and record changes.

use bindizr_core::metrics::SchedulerResult;

use crate::error::ServiceError;
use crate::scheduler::{self, Run};
use crate::zone::history;
use crate::{Context, transaction};

/// Prune expired record changes and saved versions in per-zone transactions.
pub(crate) async fn prune(cx: &Context, run: &Run) -> SchedulerResult {
    let Some(cutoff) = scheduler::prune_cutoff(cx.config().history.max_days) else {
        return SchedulerResult::Ok;
    };
    let zones = match bindizr_db::zone::list_all(cx.db()).await {
        Ok(zones) => zones,
        Err(error) => {
            log::error!("Zone history pruning scan failed: {error:?}");
            return SchedulerResult::Failed;
        }
    };
    let mut failed = false;
    let (mut record_change_rows, mut version_rows) = (0, 0);

    for zone in zones {
        if run.is_cancelled() {
            break;
        }
        let result: Result<_, ServiceError> = async {
            let message = "failed to prune zone history";
            let mut tx = transaction::begin_tx(cx, message).await?;
            let result = history::prune_by_zone_id_tx(&mut tx, zone.id, cutoff).await;
            run.finish_tx(tx, result, message).await
        }
        .await;
        match result {
            Ok(Some(pruned)) => {
                record_change_rows += pruned.record_change_rows;
                version_rows += pruned.version_rows;
            }
            Ok(None) => break,
            Err(error) => {
                failed = true;
                log::error!(
                    "Zone history pruning for zone id {} failed: {error:?}",
                    zone.id
                );
            }
        }
    }

    cx.metrics()
        .track_pruned_rows(record_change_rows, version_rows);
    if record_change_rows > 0 || version_rows > 0 {
        log::info!(
            "Pruned {record_change_rows} record change rows and {version_rows} version rows"
        );
    }
    scheduler::pass_result(failed)
}
