//! Persist named state for operations coordinated across daemon replicas.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::DatabaseError;
use crate::tx::TransactionKind;
use crate::{Backend, Db, LockLevel, Transaction, mysql, postgres, sqlite};

/// Scheduling state for a named job, including its latest completion.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct JobState {
    pub serial: i64,
    pub started_at: i64,
    expires_at: i64,
    pub last_completed_at: i64,
    pub last_completed_serial: i64,
}

impl JobState {
    /// Check whether the current lease is still active at the database time.
    pub fn is_running(&self, now: i64) -> bool {
        self.expires_at > now
    }
}

/// Proof of ownership of a particular run.
#[derive(Debug, Clone, Copy)]
pub struct Lease {
    name: &'static str,
    state: JobState,
    duration_secs: i64,
    single_writer: bool,
}

/// Result of trying to renew a lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseRenewal {
    Extended,
    Contended,
    Lost,
}

impl Lease {
    fn is_active(self, state: &JobState, now: i64) -> bool {
        state.serial == self.state.serial && state.is_running(now)
    }

    /// Return the scheduling state as it was when this run started.
    pub fn state(self) -> JobState {
        self.state
    }

    /// Return whether renewing the lease needs the same writer slot as a mutation.
    pub fn uses_single_writer(self) -> bool {
        self.single_writer
    }

    /// Begin a scheduled mutation. On SQLite, verify ownership after taking
    /// the writer slot, which prevents another claim until the transaction ends.
    pub async fn begin_tx(self, db: &Db) -> Result<Option<LeaseTransaction>, DatabaseError> {
        let mut tx = db.begin().await?;
        if matches!(&tx.0, TransactionKind::Sqlite(_)) && !self.check_tx(&mut tx).await? {
            tx.rollback().await?;
            return Ok(None);
        }
        Ok(Some(LeaseTransaction { lease: self, tx }))
    }

    async fn check_tx(self, tx: &mut Transaction<'_>) -> Result<bool, DatabaseError> {
        Ok(find_tx(tx, self.name, LockLevel::Shared)
            .await?
            .is_some_and(|(state, now)| self.is_active(&state, now)))
    }

    /// Extend a current lease. A busy SQLite writer delays the renewal.
    pub async fn renew(self, db: &Db) -> Result<LeaseRenewal, DatabaseError> {
        match self
            .update(db, |state, now| {
                state.expires_at = now.saturating_add(self.duration_secs);
            })
            .await
        {
            Ok(true) => Ok(LeaseRenewal::Extended),
            Ok(false) => Ok(LeaseRenewal::Lost),
            Err(
                DatabaseError::TransactionFailed(sqlx::Error::Database(error))
                | DatabaseError::QueryFailed(sqlx::Error::Database(error)),
            ) if self.single_writer && sqlite::is_busy(error.as_ref()) => {
                Ok(LeaseRenewal::Contended)
            }
            Err(error) => Err(error),
        }
    }

    /// Release the lease and record the completion time for a finished run.
    pub async fn finish(self, db: &Db, completed: bool) -> Result<(), DatabaseError> {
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

    async fn update(
        self,
        db: &Db,
        apply: impl FnOnce(&mut JobState, i64),
    ) -> Result<bool, DatabaseError> {
        let mut tx = db.begin().await?;
        let active = match find_tx(&mut tx, self.name, LockLevel::Exclusive).await? {
            Some((mut state, now)) if self.is_active(&state, now) => {
                apply(&mut state, now);
                update_tx(&mut tx, self.name, &state).await?;
                true
            }
            _ => false,
        };
        tx.commit().await?;
        Ok(active)
    }
}

/// A mutation started under a lease, with the SQLite writer slot held through commit.
#[derive(Debug)]
pub struct LeaseTransaction {
    lease: Lease,
    tx: Transaction<'static>,
}

impl LeaseTransaction {
    /// Borrow the transaction for the job's domain changes.
    pub fn transaction(&mut self) -> &mut Transaction<'static> {
        &mut self.tx
    }

    /// Verify the lease at commit. SQLite ownership was verified when this
    /// transaction took the writer slot, so it can also renew after the deadline.
    pub async fn prepare_commit(&mut self) -> Result<bool, DatabaseError> {
        let lease = self.lease;
        if !matches!(&self.tx.0, TransactionKind::Sqlite(_)) {
            return lease.check_tx(&mut self.tx).await;
        }

        let Some((mut state, now)) = find_tx(&mut self.tx, lease.name, LockLevel::Exclusive)
            .await?
            .filter(|(state, _)| state.serial == lease.state.serial)
        else {
            return Ok(false);
        };
        state.expires_at = now.saturating_add(lease.duration_secs);
        update_tx(&mut self.tx, lease.name, &state).await?;
        Ok(true)
    }

    /// Return the transaction for commit or rollback.
    pub fn into_transaction(self) -> Transaction<'static> {
        self.tx
    }
}

/// Claim a due run under an exclusive lock, creating its state on the first claim.
pub async fn claim(
    db: &Db,
    name: &'static str,
    interval_secs: u64,
    lease_duration: Duration,
) -> Result<Option<Lease>, DatabaseError> {
    if interval_secs == 0 {
        return Ok(None);
    }
    let mut tx = db.begin().await?;
    let (mut state, now) = match find_tx(&mut tx, name, LockLevel::Exclusive).await? {
        Some(current) => current,
        None => {
            create_tx(&mut tx, name).await?;
            find_tx(&mut tx, name, LockLevel::Exclusive)
                .await?
                .ok_or(sqlx::Error::RowNotFound)?
        }
    };
    let interval = i64::try_from(interval_secs).unwrap_or(i64::MAX);
    let duration_secs = i64::try_from(lease_duration.as_secs()).unwrap_or(i64::MAX);
    let lease = if !state.is_running(now)
        && (state.last_completed_at == 0 || state.last_completed_at.saturating_add(interval) <= now)
    {
        state.serial = state
            .serial
            .checked_add(1)
            .ok_or(DatabaseError::SystemSerialExhausted)?;
        state.started_at = now;
        state.expires_at = now.saturating_add(duration_secs);
        update_tx(&mut tx, name, &state).await?;
        Some(Lease {
            name,
            state,
            duration_secs,
            single_writer: matches!(&db.0, Backend::Sqlite(_)),
        })
    } else {
        None
    };
    tx.commit().await?;
    Ok(lease)
}

/// Read the last completed timestamp of a named run, or zero before its first completion.
pub async fn find_last_completed(db: &Db, name: &str) -> Result<i64, DatabaseError> {
    let value = match &db.0 {
        Backend::MySql(pool) => mysql::system::get(pool, name).await?,
        Backend::Postgres(pool) => postgres::system::get(pool, name).await?,
        Backend::Sqlite(pool) => sqlite::system::get(pool, name).await?,
    };
    let Some(value) = value else {
        return Ok(0);
    };
    let state: JobState = serde_json::from_str(&value).map_err(DatabaseError::SystemValue)?;
    Ok(state.last_completed_at)
}

/// Read the named job state and the current database time under the requested lock.
pub async fn find_tx(
    tx: &mut Transaction<'_>,
    name: &str,
    lock: LockLevel,
) -> Result<Option<(JobState, i64)>, DatabaseError> {
    let value = match &mut tx.0 {
        TransactionKind::MySql(tx) => mysql::system::get_tx(tx, name, lock).await?,
        TransactionKind::Postgres(tx) => postgres::system::get_tx(tx, name, lock).await?,
        TransactionKind::Sqlite(tx) => sqlite::system::get_tx(tx, name, lock).await?,
    };
    let Some(value) = value else {
        return Ok(None);
    };
    let now = match &mut tx.0 {
        TransactionKind::MySql(tx) => mysql::system::now_tx(tx).await?,
        TransactionKind::Postgres(tx) => postgres::system::now_tx(tx).await?,
        TransactionKind::Sqlite(tx) => sqlite::system::now_tx(tx).await?,
    };
    Ok(Some((
        serde_json::from_str(&value).map_err(DatabaseError::SystemValue)?,
        now,
    )))
}

/// Initialize a named run without touching an existing lease or completion timestamp.
async fn create_tx(tx: &mut Transaction<'_>, name: &str) -> Result<(), DatabaseError> {
    let value = serde_json::to_string(&JobState::default()).map_err(DatabaseError::SystemValue)?;
    match &mut tx.0 {
        TransactionKind::MySql(tx) => mysql::system::create_tx(tx, name, &value).await,
        TransactionKind::Postgres(tx) => postgres::system::create_tx(tx, name, &value).await,
        TransactionKind::Sqlite(tx) => sqlite::system::create_tx(tx, name, &value).await,
    }
}

async fn update_tx(
    tx: &mut Transaction<'_>,
    name: &str,
    state: &JobState,
) -> Result<(), DatabaseError> {
    let value = serde_json::to_string(state).map_err(DatabaseError::SystemValue)?;
    match &mut tx.0 {
        TransactionKind::MySql(tx) => mysql::system::update_tx(tx, name, &value).await,
        TransactionKind::Postgres(tx) => postgres::system::update_tx(tx, name, &value).await,
        TransactionKind::Sqlite(tx) => sqlite::system::update_tx(tx, name, &value).await,
    }
}

#[cfg(test)]
mod tests {
    use bindizr_core::config::{DatabaseConfig, DatabaseType};
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

    use super::*;

    const LEASE_DURATION: Duration = Duration::from_secs(30);

    async fn assert_handoff(config: &DatabaseConfig) {
        let first = Db::connect(config).await.unwrap();
        let second = Db::connect(config).await.unwrap();

        let unrelated = claim(&first, "unrelated", 1, LEASE_DURATION)
            .await
            .unwrap()
            .unwrap();
        unrelated.finish(&first, false).await.unwrap();

        for job in ["scan", "cleanup"] {
            assert_eq!(find_last_completed(&second, job).await.unwrap(), 0);
            assert!(
                claim(&first, job, 0, LEASE_DURATION)
                    .await
                    .unwrap()
                    .is_none()
            );
            let (left, right) = tokio::join!(
                claim(&first, job, u64::MAX, LEASE_DURATION),
                claim(&second, job, u64::MAX, LEASE_DURATION)
            );
            let left = left.unwrap();
            let right = right.unwrap();
            assert_ne!(left.is_some(), right.is_some());
            let old = left.or(right).unwrap();
            // Observe independent state without changing the other job's schedule.
            let mut tx = first.begin().await.unwrap();
            assert!(old.check_tx(&mut tx).await.unwrap());
            let (mut state, _) = find_tx(&mut tx, job, LockLevel::Exclusive)
                .await
                .unwrap()
                .unwrap();
            let (other, _) = find_tx(&mut tx, "unrelated", LockLevel::Shared)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(other.expires_at, 0);
            state.expires_at = 0;
            update_tx(&mut tx, job, &state).await.unwrap();
            tx.commit().await.unwrap();

            let new = claim(&second, job, u64::MAX, LEASE_DURATION)
                .await
                .unwrap()
                .unwrap();
            assert!(new.state().serial > old.state().serial);
            let mut tx = first.begin().await.unwrap();
            assert!(!old.check_tx(&mut tx).await.unwrap());
            assert!(new.check_tx(&mut tx).await.unwrap());
            tx.commit().await.unwrap();
            assert_eq!(old.renew(&first).await.unwrap(), LeaseRenewal::Lost);
            old.finish(&first, true).await.unwrap();
            assert_eq!(find_last_completed(&second, job).await.unwrap(), 0);
            assert_eq!(new.renew(&second).await.unwrap(), LeaseRenewal::Extended);
            new.finish(&second, true).await.unwrap();
            assert!(find_last_completed(&first, job).await.unwrap() > 0);
            let mut tx = first.begin_read().await.unwrap();
            let (completed, now) = find_tx(&mut tx, job, LockLevel::Unlocked)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(completed.last_completed_serial, new.state().serial);
            assert!(completed.last_completed_at >= new.state().started_at);
            assert!(!completed.is_running(now));
            tx.commit().await.unwrap();
            assert!(
                claim(&first, job, u64::MAX, LEASE_DURATION)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    }

    /// Verify that SQLite rejects a run superseded by a new owner.
    #[tokio::test]
    async fn sqlite_fences_previous_owner() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = DatabaseConfig::default();
        config.sqlite.file_path = dir.path().join("shared.db").to_string_lossy().into_owned();
        assert_handoff(&config).await;
    }

    /// A SQLite transaction that acquired the writer slot before expiry can
    /// renew its lease atomically with the commit after expiry.
    #[tokio::test]
    async fn sqlite_writer_renews_after_lease_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = DatabaseConfig::default();
        config.sqlite.file_path = dir.path().join("shared.db").to_string_lossy().into_owned();
        let db = Db::connect(&config).await.unwrap();
        let duration = Duration::from_secs(2);
        let lease = claim(&db, "scan", 1, duration).await.unwrap().unwrap();
        let mut writer = lease.begin_tx(&db).await.unwrap().unwrap();

        tokio::time::sleep(duration).await;
        assert!(!lease.check_tx(writer.transaction()).await.unwrap());
        assert!(writer.prepare_commit().await.unwrap());
        assert!(lease.check_tx(writer.transaction()).await.unwrap());
        writer.into_transaction().commit().await.unwrap();
        lease.finish(&db, true).await.unwrap();

        let replacement = claim(&db, "scan", u64::MAX, LEASE_DURATION).await.unwrap();
        assert!(replacement.is_none());
        assert!(lease.begin_tx(&db).await.unwrap().is_none());
    }

    /// SQLite writer contention can delay renewal without losing the lease.
    #[tokio::test]
    async fn sqlite_renewal_reports_writer_contention() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = DatabaseConfig::default();
        config.sqlite.file_path = dir.path().join("shared.db").to_string_lossy().into_owned();
        let first = Db::connect(&config).await.unwrap();
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(&config.sqlite.file_path)
                    .busy_timeout(Duration::ZERO),
            )
            .await
            .unwrap();
        let second = Db(Backend::Sqlite(pool));
        let lease = claim(&first, "scan", 1, LEASE_DURATION)
            .await
            .unwrap()
            .unwrap();

        let writer = first.begin().await.unwrap();
        assert_eq!(lease.renew(&second).await.unwrap(), LeaseRenewal::Contended);
        writer.rollback().await.unwrap();
        assert_eq!(lease.renew(&second).await.unwrap(), LeaseRenewal::Extended);
    }

    /// Verify that PostgreSQL rejects a run superseded by a new owner.
    #[tokio::test]
    #[ignore = "requires a fresh disposable PostgreSQL database in BINDIZR_TEST_SYSTEM_DB_URL"]
    async fn postgres_fences_previous_owner() {
        let mut config = DatabaseConfig {
            database_type: DatabaseType::Postgres,
            ..Default::default()
        };
        config.postgresql.url = std::env::var("BINDIZR_TEST_SYSTEM_DB_URL").unwrap();
        assert_handoff(&config).await;
    }

    /// Verify that MySQL rejects a run superseded by a new owner.
    #[tokio::test]
    #[ignore = "requires a fresh disposable MySQL database in BINDIZR_TEST_SYSTEM_DB_URL"]
    async fn mysql_fences_previous_owner() {
        let mut config = DatabaseConfig {
            database_type: DatabaseType::MySql,
            ..Default::default()
        };
        config.mysql.url = std::env::var("BINDIZR_TEST_SYSTEM_DB_URL").unwrap();
        assert_handoff(&config).await;
    }
}
