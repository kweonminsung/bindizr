use sqlx::{MySql, Pool, Transaction};

use crate::LockLevel;
use crate::error::DatabaseError;

/// Read a named system value with the caller's transaction lock.
pub(crate) async fn get_tx(
    tx: &mut Transaction<'_, MySql>,
    name: &str,
    lock: LockLevel,
) -> Result<String, DatabaseError> {
    let query = match lock {
        LockLevel::Exclusive => "SELECT value FROM `system` WHERE name = ? FOR UPDATE",
        LockLevel::Shared => "SELECT value FROM `system` WHERE name = ? FOR SHARE",
        LockLevel::Unlocked => "SELECT value FROM `system` WHERE name = ?",
    };
    Ok(sqlx::query_scalar(query)
        .bind(name)
        .fetch_one(&mut **tx)
        .await?)
}

/// Read the database clock after taking the state lock.
pub(crate) async fn now_tx(tx: &mut Transaction<'_, MySql>) -> Result<i64, DatabaseError> {
    Ok(sqlx::query_scalar("SELECT UNIX_TIMESTAMP()")
        .fetch_one(&mut **tx)
        .await?)
}

/// Replace a value whose row the caller already locked.
pub(crate) async fn update_tx(
    tx: &mut Transaction<'_, MySql>,
    name: &str,
    value: &str,
) -> Result<(), DatabaseError> {
    sqlx::query("UPDATE `system` SET value = ? WHERE name = ?")
        .bind(value)
        .bind(name)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Read a committed system value for observability.
pub(crate) async fn get(pool: &Pool<MySql>, name: &str) -> Result<String, DatabaseError> {
    Ok(
        sqlx::query_scalar("SELECT value FROM `system` WHERE name = ?")
            .bind(name)
            .fetch_one(pool)
            .await?,
    )
}
