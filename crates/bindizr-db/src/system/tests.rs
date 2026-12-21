use std::time::Duration;

use bindizr_core::config::DatabaseConfig;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

use super::*;

/// Verify that initialization preserves an existing state and that clocks are read in the transaction.
#[tokio::test]
async fn system_initialization_preserves_existing_state() {
    let mut config = DatabaseConfig::default();
    config.sqlite.file_path = "sqlite::memory:".to_string();
    let db = Db::connect(&config).await.unwrap();
    let mut tx = db.begin().await.unwrap();

    create_tx(&mut tx, "scan").await.unwrap();
    let mut state = get_by_name_tx(&mut tx, "scan", LockLevel::Exclusive)
        .await
        .unwrap()
        .unwrap();
    state.serial = 7;
    state.started_at = now_tx(&mut tx).await.unwrap();
    update_tx(&mut tx, "scan", &state).await.unwrap();
    create_tx(&mut tx, "scan").await.unwrap();
    tx.commit().await.unwrap();

    let current = get_by_name(&db, "scan").await.unwrap().unwrap();
    assert_eq!(current.serial, 7);
    assert_eq!(current.started_at, state.started_at);
    assert!(get_by_name(&db, "unrelated").await.unwrap().is_none());
}

/// Verify that a contended SQLite transaction reports a busy writer.
#[tokio::test]
async fn sqlite_transaction_reports_writer_contention() {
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

    let writer_tx = first.begin().await.unwrap();
    assert!(second.begin().await.unwrap_err().is_sqlite_busy());
    writer_tx.rollback().await.unwrap();
    second.begin().await.unwrap().rollback().await.unwrap();
}
