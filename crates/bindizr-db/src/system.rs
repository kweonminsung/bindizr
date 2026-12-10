//! Persist named state for operations coordinated across daemon replicas.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::DatabaseError;
use crate::tx::TransactionKind;
use crate::{Backend, Db, LockLevel, Transaction, mysql, postgres, sqlite};

#[derive(Debug, Default, Serialize, Deserialize)]
struct JobState {
    serial: i64,
    expires_at: i64,
    last_completed_at: i64,
}

/// Proof of ownership of a particular run.
#[derive(Debug, Clone, Copy)]
pub struct Lease {
    name: &'static str,
    serial: i64,
    duration_secs: i64,
}

impl Lease {
    fn is_active(self, state: &JobState, now: i64) -> bool {
        state.serial == self.serial && state.expires_at > now
    }

    /// Keep the run current until the caller commits its domain change.
    pub async fn check_tx(self, tx: &mut Transaction<'_>) -> Result<bool, DatabaseError> {
        Ok(get_tx(tx, self.name, LockLevel::Shared)
            .await?
            .is_some_and(|(state, now)| self.is_active(&state, now)))
    }

    /// Extend a lease that still belongs to this run.
    pub async fn renew(self, db: &Db) -> Result<bool, DatabaseError> {
        self.update(db, |state, now| {
            state.expires_at = now.saturating_add(self.duration_secs);
        })
        .await
    }

    /// Release the lease and record the completion time for a finished run.
    pub async fn finish(self, db: &Db, completed: bool) -> Result<(), DatabaseError> {
        self.update(db, |state, now| {
            state.expires_at = 0;
            if completed {
                state.last_completed_at = now;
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
        let active = match get_tx(&mut tx, self.name, LockLevel::Exclusive).await? {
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
    let (mut state, now) = match get_tx(&mut tx, name, LockLevel::Exclusive).await? {
        Some(current) => current,
        None => {
            create_tx(&mut tx, name).await?;
            get_tx(&mut tx, name, LockLevel::Exclusive)
                .await?
                .ok_or(sqlx::Error::RowNotFound)?
        }
    };
    let interval = i64::try_from(interval_secs).unwrap_or(i64::MAX);
    let duration_secs = i64::try_from(lease_duration.as_secs()).unwrap_or(i64::MAX);
    let lease = if state.expires_at <= now
        && (state.last_completed_at == 0 || state.last_completed_at.saturating_add(interval) <= now)
    {
        state.serial = state
            .serial
            .checked_add(1)
            .ok_or(DatabaseError::SystemSerialExhausted)?;
        state.expires_at = now.saturating_add(duration_secs);
        update_tx(&mut tx, name, &state).await?;
        Some(Lease {
            name,
            serial: state.serial,
            duration_secs,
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

async fn get_tx(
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
            let (mut state, _) = get_tx(&mut tx, job, LockLevel::Exclusive)
                .await
                .unwrap()
                .unwrap();
            let (other, _) = get_tx(&mut tx, "unrelated", LockLevel::Shared)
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
            assert!(new.serial > old.serial);
            let mut tx = first.begin().await.unwrap();
            assert!(!old.check_tx(&mut tx).await.unwrap());
            assert!(new.check_tx(&mut tx).await.unwrap());
            tx.commit().await.unwrap();
            assert!(!old.renew(&first).await.unwrap());
            old.finish(&first, true).await.unwrap();
            assert_eq!(find_last_completed(&second, job).await.unwrap(), 0);
            assert!(new.renew(&second).await.unwrap());
            new.finish(&second, true).await.unwrap();
            assert!(find_last_completed(&first, job).await.unwrap() > 0);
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
