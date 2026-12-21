//! Store named state and read the database clock for replica coordination.

use serde::{Deserialize, Serialize};

use crate::error::DatabaseError;
use crate::tx::TransactionKind;
use crate::{Backend, Db, LockLevel, Transaction, mysql, postgres, sqlite};

/// Persisted scheduling state, including the current lease and latest completion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct JobState {
    pub serial: i64,
    pub started_at: i64,
    pub expires_at: i64,
    pub last_completed_at: i64,
    pub last_completed_serial: i64,
}

impl JobState {
    /// Return whether the stored lease deadline is still in the future.
    pub fn is_running(self, now: i64) -> bool {
        self.expires_at > now
    }

    /// Decode a named system value into a job state.
    pub(crate) fn from_json(value: String) -> Result<Self, DatabaseError> {
        serde_json::from_str(&value).map_err(DatabaseError::SystemValue)
    }

    /// Encode the job state for the system table.
    pub(crate) fn to_json(self) -> Result<String, DatabaseError> {
        serde_json::to_string(&self).map_err(DatabaseError::SystemValue)
    }
}

/// Read the committed state for a named job.
pub async fn get_by_name(db: &Db, name: &str) -> Result<Option<JobState>, DatabaseError> {
    match &db.0 {
        Backend::MySql(pool) => mysql::system::get_by_name(pool, name).await,
        Backend::Postgres(pool) => postgres::system::get_by_name(pool, name).await,
        Backend::Sqlite(pool) => sqlite::system::get_by_name(pool, name).await,
    }
}

/// Read the state for a named job under the requested lock.
pub async fn get_by_name_tx(
    tx: &mut Transaction<'_>,
    name: &str,
    lock_level: LockLevel,
) -> Result<Option<JobState>, DatabaseError> {
    match &mut tx.0 {
        TransactionKind::MySql(tx) => mysql::system::get_by_name_tx(tx, name, lock_level).await,
        TransactionKind::Postgres(tx) => {
            postgres::system::get_by_name_tx(tx, name, lock_level).await
        }
        TransactionKind::Sqlite(tx) => sqlite::system::get_by_name_tx(tx, name, lock_level).await,
    }
}

/// Initialize a named job if no row exists.
pub async fn create_tx(tx: &mut Transaction<'_>, name: &str) -> Result<(), DatabaseError> {
    match &mut tx.0 {
        TransactionKind::MySql(tx) => mysql::system::create_tx(tx, name).await,
        TransactionKind::Postgres(tx) => postgres::system::create_tx(tx, name).await,
        TransactionKind::Sqlite(tx) => sqlite::system::create_tx(tx, name).await,
    }
}

/// Replace the state of a named job whose row the caller locked.
pub async fn update_tx(
    tx: &mut Transaction<'_>,
    name: &str,
    state: &JobState,
) -> Result<(), DatabaseError> {
    match &mut tx.0 {
        TransactionKind::MySql(tx) => mysql::system::update_tx(tx, name, state).await,
        TransactionKind::Postgres(tx) => postgres::system::update_tx(tx, name, state).await,
        TransactionKind::Sqlite(tx) => sqlite::system::update_tx(tx, name, state).await,
    }
}

/// Read the backend's current clock in whole Unix seconds after acquiring any required lock.
pub async fn now_tx(tx: &mut Transaction<'_>) -> Result<i64, DatabaseError> {
    match &mut tx.0 {
        TransactionKind::MySql(tx) => mysql::system::now_tx(tx).await,
        TransactionKind::Postgres(tx) => postgres::system::now_tx(tx).await,
        TransactionKind::Sqlite(tx) => sqlite::system::now_tx(tx).await,
    }
}

#[cfg(test)]
mod tests;
