use sqlx::{Pool, Sqlite, Transaction};

use crate::LockLevel;
use crate::error::DatabaseError;

/// Read a named system value with the caller's transaction lock.
pub(crate) async fn get_tx(
    tx: &mut Transaction<'_, Sqlite>,
    name: &str,
    _lock: LockLevel,
) -> Result<Option<String>, DatabaseError> {
    let query = "SELECT value FROM system WHERE name = ?";
    Ok(sqlx::query_scalar(query)
        .bind(name)
        .fetch_optional(&mut **tx)
        .await?)
}

/// Insert the initial state when the name is new.
pub(crate) async fn create_tx(
    tx: &mut Transaction<'_, Sqlite>,
    name: &str,
    value: &str,
) -> Result<(), DatabaseError> {
    sqlx::query("INSERT INTO system (name, value) VALUES (?, ?) ON CONFLICT (name) DO NOTHING")
        .bind(name)
        .bind(value)
        .execute(&mut **tx)
        .await?;
    Ok(())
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
pub(crate) async fn get(pool: &Pool<Sqlite>, name: &str) -> Result<Option<String>, DatabaseError> {
    Ok(
        sqlx::query_scalar("SELECT value FROM system WHERE name = ?")
            .bind(name)
            .fetch_optional(pool)
            .await?,
    )
}
