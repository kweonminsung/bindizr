//! Persist named state for operations coordinated across daemon replicas.

use serde::{Deserialize, Serialize};

use crate::error::DatabaseError;
use crate::tx::TransactionKind;
use crate::{Backend, Db, LockLevel, Transaction, mysql, postgres, sqlite};

const LEASE_SECS: i64 = 45;

#[derive(Debug, Deserialize, Serialize)]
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
}

impl Lease {
    fn is_active(self, state: &JobState, now: i64) -> bool {
        state.serial == self.serial && state.expires_at > now
    }

    /// Keep the run current until the caller commits its domain change.
    pub async fn check_tx(self, tx: &mut Transaction<'_>) -> Result<bool, DatabaseError> {
        let (state, now) = get_tx(tx, self.name, LockLevel::Shared).await?;
        Ok(self.is_active(&state, now))
    }

    /// Extend a lease that still belongs to this run.
    pub async fn renew(self, db: &Db) -> Result<bool, DatabaseError> {
        self.update(db, |state, now| state.expires_at = now + LEASE_SECS)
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
        let (mut state, now) = get_tx(&mut tx, self.name, LockLevel::Exclusive).await?;
        let active = self.is_active(&state, now);
        if active {
            apply(&mut state, now);
            update_tx(&mut tx, self.name, &state).await?;
        }
        tx.commit().await?;
        Ok(active)
    }
}

/// Claim a due run under an exclusive lock on its named state row.
pub async fn claim(
    db: &Db,
    name: &'static str,
    interval_secs: u64,
) -> Result<Option<Lease>, DatabaseError> {
    if interval_secs == 0 {
        return Ok(None);
    }
    let mut tx = db.begin().await?;
    let (mut state, now) = get_tx(&mut tx, name, LockLevel::Exclusive).await?;
    let interval = i64::try_from(interval_secs).unwrap_or(i64::MAX);
    let lease = if state.expires_at <= now
        && (state.last_completed_at == 0 || state.last_completed_at.saturating_add(interval) <= now)
    {
        state.serial = state
            .serial
            .checked_add(1)
            .ok_or(DatabaseError::SystemSerialExhausted)?;
        state.expires_at = now + LEASE_SECS;
        update_tx(&mut tx, name, &state).await?;
        Some(Lease {
            name,
            serial: state.serial,
        })
    } else {
        None
    };
    tx.commit().await?;
    Ok(lease)
}

/// Read the last completed timestamp of a named run shared by replicas.
pub async fn find_last_completed(db: &Db, name: &str) -> Result<i64, DatabaseError> {
    let value = match &db.0 {
        Backend::MySql(pool) => mysql::system::get(pool, name).await?,
        Backend::Postgres(pool) => postgres::system::get(pool, name).await?,
        Backend::Sqlite(pool) => sqlite::system::get(pool, name).await?,
    };
    let state: JobState = serde_json::from_str(&value).map_err(DatabaseError::SystemValue)?;
    Ok(state.last_completed_at)
}

async fn get_tx(
    tx: &mut Transaction<'_>,
    name: &str,
    lock: LockLevel,
) -> Result<(JobState, i64), DatabaseError> {
    let (value, now) = match &mut tx.0 {
        TransactionKind::MySql(tx) => (
            mysql::system::get_tx(tx, name, lock).await?,
            mysql::system::now_tx(tx).await?,
        ),
        TransactionKind::Postgres(tx) => (
            postgres::system::get_tx(tx, name, lock).await?,
            postgres::system::now_tx(tx).await?,
        ),
        TransactionKind::Sqlite(tx) => (
            sqlite::system::get_tx(tx, name, lock).await?,
            sqlite::system::now_tx(tx).await?,
        ),
    };
    Ok((
        serde_json::from_str(&value).map_err(DatabaseError::SystemValue)?,
        now,
    ))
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

    async fn assert_handoff(config: &DatabaseConfig) {
        let first = Db::connect(config).await.unwrap();
        let second = Db::connect(config).await.unwrap();

        let dnssec = claim(&first, "dnssec", 1).await.unwrap().unwrap();
        let log = claim(&second, "log", 1).await.unwrap().unwrap();
        dnssec.finish(&first, false).await.unwrap();
        log.finish(&second, false).await.unwrap();

        for job in ["dnssec", "zone_history", "log"] {
            assert!(claim(&first, job, 0).await.unwrap().is_none());
            let (left, right) =
                tokio::join!(claim(&first, job, u64::MAX), claim(&second, job, u64::MAX));
            let left = left.unwrap();
            let right = right.unwrap();
            assert_ne!(left.is_some(), right.is_some());
            let old = left.or(right).unwrap();
            let other_job = if job == "log" {
                "dnssec"
            } else {
                "log"
            };
            // Observe independent state without changing the other job's schedule.
            let mut tx = first.begin().await.unwrap();
            assert!(old.check_tx(&mut tx).await.unwrap());
            let (mut state, _) = get_tx(&mut tx, job, LockLevel::Exclusive).await.unwrap();
            let (other, _) = get_tx(&mut tx, other_job, LockLevel::Shared).await.unwrap();
            assert_eq!(other.expires_at, 0);
            state.expires_at = 0;
            update_tx(&mut tx, job, &state).await.unwrap();
            tx.commit().await.unwrap();

            let new = claim(&second, job, u64::MAX).await.unwrap().unwrap();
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
            assert!(claim(&first, job, u64::MAX).await.unwrap().is_none());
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
