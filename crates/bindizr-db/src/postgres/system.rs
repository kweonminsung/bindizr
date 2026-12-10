use sqlx::{Pool, Postgres, Transaction};

use crate::LockLevel;
use crate::error::DatabaseError;

/// Read a named system value with the caller's transaction lock.
pub(crate) async fn get_tx(
    tx: &mut Transaction<'_, Postgres>,
    name: &str,
    lock: LockLevel,
) -> Result<String, DatabaseError> {
    let query = match lock {
        LockLevel::Exclusive => "SELECT value FROM system WHERE name = $1 FOR UPDATE",
        LockLevel::Shared => "SELECT value FROM system WHERE name = $1 FOR SHARE",
        LockLevel::Unlocked => "SELECT value FROM system WHERE name = $1",
    };
    Ok(sqlx::query_scalar(query)
        .bind(name)
        .fetch_one(&mut **tx)
        .await?)
}

/// Read the database clock after taking the state lock.
pub(crate) async fn now_tx(tx: &mut Transaction<'_, Postgres>) -> Result<i64, DatabaseError> {
    Ok(
        sqlx::query_scalar("SELECT FLOOR(EXTRACT(EPOCH FROM clock_timestamp()))::BIGINT")
            .fetch_one(&mut **tx)
            .await?,
    )
}

/// Replace a value whose row the caller already locked.
pub(crate) async fn update_tx(
    tx: &mut Transaction<'_, Postgres>,
    name: &str,
    value: &str,
) -> Result<(), DatabaseError> {
    sqlx::query("UPDATE system SET value = $2 WHERE name = $1")
        .bind(name)
        .bind(value)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Read a committed system value for observability.
pub(crate) async fn get(pool: &Pool<Postgres>, name: &str) -> Result<String, DatabaseError> {
    Ok(
        sqlx::query_scalar("SELECT value FROM system WHERE name = $1")
            .bind(name)
            .fetch_one(pool)
            .await?,
    )
}
