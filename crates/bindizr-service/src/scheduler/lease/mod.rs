//! Claim due runs and fence their writes against replacement by another replica.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use bindizr_db::error::DatabaseError;
use bindizr_db::system::JobState;
use bindizr_db::{Db, LockLevel};
use tokio::sync::{Mutex, MutexGuard};
use tokio::time;
use tokio::time::{Instant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

use crate::error::ServiceError;
use crate::{Transaction, transaction};

/// Read the current state before sampling the clock, so lock waits cannot age the reading.
pub(crate) async fn find_state_tx(
    tx: &mut Transaction<'_>,
    name: &str,
    lock_level: LockLevel,
) -> Result<Option<(JobState, i64)>, DatabaseError> {
    let Some(state) = bindizr_db::system::get_by_name_tx(tx, name, lock_level).await? else {
        return Ok(None);
    };
    Ok(Some((state, bindizr_db::system::now_tx(tx).await?)))
}

/// Calculate a lease deadline in database clock seconds.
fn expires_at(now: i64, duration: Duration) -> i64 {
    now.saturating_add(i64::try_from(duration.as_secs()).unwrap_or(i64::MAX))
}

/// Identify one replica's ownership of one scheduled run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Lease {
    name: &'static str,
    state: JobState,
    duration: Duration,
    single_writer: bool,
}

/// Record what happened when a heartbeat tried to renew a lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeaseRenewal {
    Extended,
    Contended,
    Lost,
}

impl Lease {
    /// Claim a due run under an exclusive lock, initializing its state on first use.
    pub(crate) async fn claim(
        db: &Db,
        name: &'static str,
        interval_secs: u64,
        duration: Duration,
    ) -> Result<Option<Self>, ServiceError> {
        if interval_secs == 0 {
            return Ok(None);
        }
        let mut tx = db.begin().await?;
        let (mut state, now) = match find_state_tx(&mut tx, name, LockLevel::Exclusive).await? {
            Some(current) => current,
            None => {
                bindizr_db::system::create_tx(&mut tx, name).await?;
                find_state_tx(&mut tx, name, LockLevel::Exclusive)
                    .await?
                    .ok_or_else(|| ServiceError::internal("scheduler job state is missing"))?
            }
        };
        let interval = i64::try_from(interval_secs).unwrap_or(i64::MAX);
        let lease = if !state.is_running(now)
            && (state.last_completed_at == 0
                || state.last_completed_at.saturating_add(interval) <= now)
        {
            state.serial = state
                .serial
                .checked_add(1)
                .ok_or_else(|| ServiceError::internal("system job serial is exhausted"))?;
            state.started_at = now;
            state.expires_at = expires_at(now, duration);
            bindizr_db::system::update_tx(&mut tx, name, &state).await?;
            Some(Self {
                name,
                state,
                duration,
                single_writer: db.uses_single_writer(),
            })
        } else {
            None
        };
        tx.commit().await?;
        Ok(lease)
    }

    /// Return whether this is still the unexpired lease on the locked row.
    fn is_active(self, state: &JobState, now: i64) -> bool {
        state.serial == self.state.serial && state.is_running(now)
    }

    /// Verify ownership while holding the job row against replacement until commit.
    async fn check_tx(self, tx: &mut Transaction<'_>) -> Result<bool, DatabaseError> {
        Ok(find_state_tx(tx, self.name, LockLevel::Shared)
            .await?
            .is_some_and(|(state, now)| self.is_active(&state, now)))
    }

    /// Take the writer reservation and verify SQLite ownership before applying changes.
    async fn begin_tx(self, db: &Db) -> Result<Option<Transaction<'static>>, DatabaseError> {
        let mut tx = db.begin().await?;
        if self.single_writer && !self.check_tx(&mut tx).await? {
            tx.rollback().await?;
            return Ok(None);
        }
        Ok(Some(tx))
    }

    /// Fence a commit by checking the lease, or renew the one SQLite's writer has held.
    async fn prepare_commit(self, tx: &mut Transaction<'_>) -> Result<bool, DatabaseError> {
        if !self.single_writer {
            return self.check_tx(tx).await;
        }

        // No replica could claim the job while this transaction held the writer.
        let Some((mut state, now)) = find_state_tx(tx, self.name, LockLevel::Exclusive)
            .await?
            .filter(|(state, _)| state.serial == self.state.serial)
        else {
            return Ok(false);
        };
        state.expires_at = expires_at(now, self.duration);
        bindizr_db::system::update_tx(tx, self.name, &state).await?;
        Ok(true)
    }

    /// Renew a current lease, deferring a heartbeat that cannot get the SQLite writer.
    async fn renew(self, db: &Db) -> Result<LeaseRenewal, DatabaseError> {
        match self
            .update(db, |state, now| {
                state.expires_at = expires_at(now, self.duration);
            })
            .await
        {
            Ok(true) => Ok(LeaseRenewal::Extended),
            Ok(false) => Ok(LeaseRenewal::Lost),
            Err(error) if error.is_sqlite_busy() => Ok(LeaseRenewal::Contended),
            Err(error) => Err(error),
        }
    }

    /// Release the active lease and record its completion when requested.
    async fn finish(self, db: &Db, completed: bool) -> Result<(), DatabaseError> {
        self.update(db, |state, now| {
            state.expires_at = 0;
            if completed {
                state.last_completed_at = now;
                state.last_completed_serial = state.serial;
            }
        })
        .await?;
        Ok(())
    }

    /// Change the state only while this replica still owns the lease.
    async fn update(
        self,
        db: &Db,
        apply: impl FnOnce(&mut JobState, i64),
    ) -> Result<bool, DatabaseError> {
        let mut tx = db.begin().await?;
        let active = match find_state_tx(&mut tx, self.name, LockLevel::Exclusive).await? {
            Some((mut state, now)) if self.is_active(&state, now) => {
                apply(&mut state, now);
                bindizr_db::system::update_tx(&mut tx, self.name, &state).await?;
                true
            }
            _ => false,
        };
        tx.commit().await?;
        Ok(active)
    }
}

/// Share a run's lease and cancellation with the job's tasks.
#[derive(Debug, Clone)]
pub(crate) struct Run {
    lease: Lease,
    stop: CancellationToken,
    writer: Option<Arc<Mutex<()>>>,
}

impl Run {
    /// Use a local writer slot when heartbeats and domain writes cannot overlap.
    pub(crate) fn new(lease: Lease, stop: CancellationToken) -> Self {
        Self {
            lease,
            stop,
            writer: lease.single_writer.then(|| Arc::new(Mutex::new(()))),
        }
    }

    /// Return the scheduling state as it was when the run started.
    pub(crate) fn state(&self) -> JobState {
        self.lease.state
    }

    /// Return whether this run should stop starting work.
    pub(crate) fn is_cancelled(&self) -> bool {
        self.stop.is_cancelled()
    }

    /// Wait until the run stops taking new work.
    pub(crate) async fn cancelled(&self) {
        self.stop.cancelled().await;
    }

    /// Open one transaction fenced by this run's lease.
    pub(crate) async fn begin_tx(
        &self,
        db: &Db,
        message: &'static str,
    ) -> Result<Option<RunTransaction<'_>>, ServiceError> {
        let writer = match &self.writer {
            Some(writer) => Some(writer.lock().await),
            None => None,
        };
        if self.is_cancelled() {
            return Ok(None);
        }
        let Some(tx) = self
            .lease
            .begin_tx(db)
            .await
            .map_err(|error| ServiceError::internal_with_source(message, error))?
        else {
            self.stop.cancel();
            return Ok(None);
        };
        Ok(Some(RunTransaction {
            run: self,
            message,
            tx,
            _writer: writer,
        }))
    }

    /// Defer a SQLite heartbeat while a mutation is using the writer slot.
    async fn renew(&self, db: &Db) -> Result<LeaseRenewal, DatabaseError> {
        let _writer = match &self.writer {
            Some(writer) => match writer.try_lock() {
                Ok(guard) => Some(guard),
                Err(_) => return Ok(LeaseRenewal::Contended),
            },
            None => None,
        };
        self.lease.renew(db).await
    }
}

/// Hold the run's writer slot through commit or rollback.
#[derive(Debug)]
pub(crate) struct RunTransaction<'a> {
    run: &'a Run,
    message: &'static str,
    tx: Transaction<'static>,
    _writer: Option<MutexGuard<'a, ()>>,
}

impl RunTransaction<'_> {
    /// Borrow the transaction for the job's domain changes.
    pub(crate) fn transaction(&mut self) -> &mut Transaction<'static> {
        &mut self.tx
    }

    /// Commit successful work while the run owns the lease and remains active.
    pub(crate) async fn finish<T>(
        self,
        result: Result<T, ServiceError>,
    ) -> Result<Option<T>, ServiceError> {
        let Self {
            run,
            message,
            mut tx,
            _writer,
        } = self;
        let value = match result {
            Ok(value) => value,
            Err(error) => return transaction::finish_tx(tx, Err(error), message).await,
        };
        let current = if run.is_cancelled() {
            Ok(false)
        } else {
            run.lease.prepare_commit(&mut tx).await
        };
        match current {
            Ok(true) => transaction::finish_tx(tx, Ok(Some(value)), message).await,
            Ok(false) => {
                run.stop.cancel();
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
pub(crate) async fn run_leased<T>(
    db: &Db,
    run: &Run,
    work: impl Future<Output = Result<Option<T>, ServiceError>>,
) -> Result<Option<T>, ServiceError> {
    let renew = async {
        let heartbeat = run.lease.duration / 3;
        let mut ticks = time::interval_at(Instant::now() + heartbeat, heartbeat);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            ticks.tick().await;
            if run.renew(db).await? == LeaseRenewal::Lost {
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
