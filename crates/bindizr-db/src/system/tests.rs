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
