use sqlx::{MySql, Pool, Transaction};

use crate::LockLevel;
use crate::error::DatabaseError;
use crate::system::JobState;

/// Read a named system value with the caller's transaction lock.
pub(crate) async fn get_by_name_tx(
    tx: &mut Transaction<'_, MySql>,
    name: &str,
    lock_level: LockLevel,
) -> Result<Option<JobState>, DatabaseError> {
    let query = match lock_level {
        LockLevel::Exclusive => "SELECT value FROM `system` WHERE name = ? FOR UPDATE",
        LockLevel::Shared => "SELECT value FROM `system` WHERE name = ? FOR SHARE",
        LockLevel::Unlocked => "SELECT value FROM `system` WHERE name = ?",
    };
    sqlx::query_scalar::<_, String>(query)
        .bind(name)
        .fetch_optional(&mut **tx)
        .await?
        .map(JobState::from_json)
        .transpose()
}

/// Insert the initial state when the name is new.
pub(crate) async fn create_tx(
    tx: &mut Transaction<'_, MySql>,
    name: &str,
) -> Result<(), DatabaseError> {
    sqlx::query(
        "INSERT INTO `system` (name, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE name = name",
    )
    .bind(name)
    .bind(JobState::default().to_json()?)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Read the database clock after taking the state lock.
pub(crate) async fn now_tx(tx: &mut Transaction<'_, MySql>) -> Result<i64, DatabaseError> {
    Ok(sqlx::query_scalar::<_, i64>("SELECT UNIX_TIMESTAMP()")
        .fetch_one(&mut **tx)
        .await?)
}

/// Replace a value whose row the caller already locked.
pub(crate) async fn update_tx(
    tx: &mut Transaction<'_, MySql>,
    name: &str,
    state: &JobState,
) -> Result<(), DatabaseError> {
    sqlx::query("UPDATE `system` SET value = ? WHERE name = ?")
        .bind(state.to_json()?)
        .bind(name)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Read a committed system value for observability.
pub(crate) async fn get_by_name(
    pool: &Pool<MySql>,
    name: &str,
) -> Result<Option<JobState>, DatabaseError> {
    sqlx::query_scalar::<_, String>("SELECT value FROM `system` WHERE name = ?")
        .bind(name)
        .fetch_optional(pool)
        .await?
        .map(JobState::from_json)
        .transpose()
}
