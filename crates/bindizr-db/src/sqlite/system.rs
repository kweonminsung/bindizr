use sqlx::{Pool, Sqlite, Transaction};

use crate::LockLevel;
use crate::error::DatabaseError;

/// Read a named system value with the caller's transaction lock.
pub(crate) async fn get_tx(
    tx: &mut Transaction<'_, Sqlite>,
    name: &str,
    _lock: LockLevel,
) -> Result<String, DatabaseError> {
    let query = "SELECT value FROM system WHERE name = ?";
    Ok(sqlx::query_scalar(query)
        .bind(name)
        .fetch_one(&mut **tx)
        .await?)
}

/// Read the database clock after taking the state lock.
pub(crate) async fn now_tx(tx: &mut Transaction<'_, Sqlite>) -> Result<i64, DatabaseError> {
    Ok(sqlx::query_scalar("SELECT unixepoch()")
        .fetch_one(&mut **tx)
        .await?)
}

/// Replace a value whose row the caller already locked.
pub(crate) async fn update_tx(
    tx: &mut Transaction<'_, Sqlite>,
    name: &str,
    value: &str,
) -> Result<(), DatabaseError> {
    sqlx::query("UPDATE system SET value = ? WHERE name = ?")
        .bind(value)
        .bind(name)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Read a committed system value for observability.
pub(crate) async fn get(pool: &Pool<Sqlite>, name: &str) -> Result<String, DatabaseError> {
    Ok(
        sqlx::query_scalar("SELECT value FROM system WHERE name = ?")
            .bind(name)
            .fetch_one(pool)
            .await?,
    )
}
