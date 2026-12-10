//! Schedule daemon jobs across replicas sharing a database.

mod dnssec;
mod logs;
mod sync;
mod zone_history;

use std::future::Future;
use std::sync::Arc;

use bindizr_core::metrics::{Metrics, SchedulerResult};
use bindizr_db::Db;
use bindizr_db::system::Lease;
use chrono::{DateTime, Duration, Utc};
use tokio::sync::watch::Receiver;
use tokio::task::JoinHandle;
use tokio::time;
use tokio_util::sync::{CancellationToken, DropGuard};

use crate::error::ServiceError;
use crate::{Context, Transaction, transaction};

const LEASE_DURATION: time::Duration = time::Duration::from_secs(45);

/// Independently scheduled work and its stable key in the system table.
#[derive(Debug, Clone, Copy)]
enum Job {
    Sync,
    Dnssec,
    ZoneHistory,
    Log,
}

impl Job {
    /// Return the job's key in the system table.
    fn as_str(self) -> &'static str {
        match self {
            Self::Sync => "sync",
            Self::Dnssec => "dnssec",
            Self::ZoneHistory => "zone_history",
            Self::Log => "log",
        }
    }

    fn track_result(self, metrics: &Metrics, result: SchedulerResult) {
        match self {
            Self::Sync => {}
            Self::Dnssec => metrics.track_dnssec_scheduler(result),
            Self::ZoneHistory => metrics.track_zone_history_scheduler(result),
            Self::Log => metrics.track_log_scheduler(result),
        }
    }
}

/// A scheduler task whose maintenance passes finish before shutdown returns.
#[derive(Debug)]
pub struct SchedulerWorker {
    task: JoinHandle<()>,
    stop: DropGuard,
}

impl SchedulerWorker {
    /// Stop starting passes and return the current pass's task to await.
    pub fn stop(self) -> JoinHandle<()> {
        drop(self.stop);
        self.task
    }
}

/// Start maintenance and secondary monitoring with their reloadable intervals.
pub fn spawn(cx: Arc<Context>, period_rx: Receiver<u64>) -> SchedulerWorker {
    let period = *period_rx.borrow();

    if period == 0 {
        log::info!("Maintenance disabled by dns.scheduler_interval_secs = 0");
    }

    let stop = CancellationToken::new();
    let stop_on_drop = stop.clone().drop_guard();

    let task = tokio::spawn(async move {
        tokio::join!(
            run_periodic(&cx, Job::Dnssec, period_rx.clone(), &stop),
            run_periodic(&cx, Job::ZoneHistory, period_rx.clone(), &stop),
            run_periodic(&cx, Job::Log, period_rx.clone(), &stop),
            run_periodic(&cx, Job::Sync, period_rx, &stop),
        );
    });

    SchedulerWorker {
        task,
        stop: stop_on_drop,
    }
}

/// Read the last completed SOA monitoring round from the shared job state.
pub(crate) async fn sync_last_completed(cx: &Context) -> Result<i64, ServiceError> {
    Ok(bindizr_db::system::find_last_completed(cx.db(), Job::Sync.as_str()).await?)
}

/// Try to claim work immediately, after reload, and while another replica is working.
async fn run_periodic(
    cx: &Arc<Context>,
    job: Job,
    mut period_rx: Receiver<u64>,
    stop: &CancellationToken,
) {
    let monitoring = matches!(job, Job::Sync);
    while !stop.is_cancelled() {
        let sync_config = cx.config().sync_log;
        let period = if monitoring {
            u64::from(sync_config.interval_secs)
        } else {
            *period_rx.borrow_and_update()
        };
        if period > 0 {
            let pass_cx = Arc::clone(cx);
            let stop_work = if monitoring {
                stop.child_token()
            } else {
                CancellationToken::new()
            };
            let result = tokio::spawn(async move {
                let Some(lease) =
                    bindizr_db::system::claim(pass_cx.db(), job.as_str(), period, LEASE_DURATION)
                        .await?
                else {
                    return Ok(None);
                };
                let run = Run::new(lease, stop_work);
                run_leased(pass_cx.db(), &run, async {
                    let result = match job {
                        Job::Sync => {
                            sync::scan(&pass_cx, sync_config, &run).await?;
                            SchedulerResult::Ok
                        }
                        Job::Dnssec => dnssec::maintain(&pass_cx, &run).await,
                        Job::ZoneHistory => zone_history::prune(&pass_cx, &run).await,
                        Job::Log => logs::prune(&pass_cx, &run).await,
                    };
                    Ok((!run.is_cancelled()).then_some(result))
                })
                .await
            })
            .await;
            match result {
                Ok(Ok(Some(result))) => job.track_result(cx.metrics(), result),
                Ok(Ok(None)) => {}
                Ok(Err(error)) => {
                    log::error!("Scheduler {} failed: {error:?}", job.as_str());
                    job.track_result(cx.metrics(), SchedulerResult::Failed);
                }
                Err(error) => {
                    log::error!("Scheduler {} did not finish: {error:?}", job.as_str());
                    job.track_result(cx.metrics(), SchedulerResult::Panicked);
                }
            }
        }

        tokio::select! {
            biased;
            () = stop.cancelled() => break,
            changed = period_rx.changed(), if !monitoring => {
                if changed.is_err() {
                    break;
                }
            }
            () = time::sleep(time::Duration::from_secs(period.clamp(1, 5))),
                if monitoring || period != 0 => {}
        }
    }
}

fn pass_result(failed: bool) -> SchedulerResult {
    if failed {
        SchedulerResult::Failed
    } else {
        SchedulerResult::Ok
    }
}

/// Return a representable cutoff when pruning is enabled.
fn prune_cutoff(max_days: u32) -> Option<DateTime<Utc>> {
    if max_days == 0 {
        return None;
    }

    Utc::now().checked_sub_signed(Duration::try_days(i64::from(max_days))?)
}

/// Share one claimed run and its cancellation with the job's tasks.
#[derive(Debug, Clone)]
struct Run {
    lease: Lease,
    stop: CancellationToken,
}

impl Run {
    fn new(lease: Lease, stop: CancellationToken) -> Self {
        Self { lease, stop }
    }

    /// Return whether this run should stop starting work.
    fn is_cancelled(&self) -> bool {
        self.stop.is_cancelled()
    }

    /// Commit an applied change while its run owns the lease. A successor must
    /// wait for the state-row lock to be released by the transaction.
    async fn finish_tx<T>(
        &self,
        mut tx: Transaction<'static>,
        result: Result<T, ServiceError>,
        message: &'static str,
    ) -> Result<Option<T>, ServiceError> {
        let value = match result {
            Ok(value) => value,
            Err(error) => return transaction::finish_tx(tx, Err(error), message).await,
        };
        let current = if self.is_cancelled() {
            Ok(false)
        } else {
            self.lease.check_tx(&mut tx).await
        };

        match current {
            Ok(true) => transaction::finish_tx(tx, Ok(Some(value)), message).await,
            Ok(false) => {
                self.stop.cancel();
                tx.rollback()
                    .await
                    .map_err(|error| ServiceError::internal_with_source(message, error))?;
                Ok(None)
            }
            Err(error) => transaction::finish_tx(tx, Err(error.into()), message).await,
        }
    }
}

/// Stop starting mutations on lease loss and drain work that already committed.
async fn run_leased<T>(
    db: &Db,
    run: &Run,
    work: impl Future<Output = Result<Option<T>, ServiceError>>,
) -> Result<Option<T>, ServiceError> {
    let renew = async {
        let heartbeat = LEASE_DURATION / 3;
        let mut ticks = time::interval_at(time::Instant::now() + heartbeat, heartbeat);
        loop {
            ticks.tick().await;
            if !run.lease.renew(db).await? {
                return Err(ServiceError::internal("scheduler execution right expired"));
            }
        }
    };

    tokio::pin!(work);
    let result = tokio::select! {
        result = renew => {
            run.stop.cancel();
            work.await?;
            return result;
        }
        result = &mut work => result,
    };
    run.lease.finish(db, matches!(result, Ok(Some(_)))).await?;
    result
}

#[cfg(test)]
mod tests;
