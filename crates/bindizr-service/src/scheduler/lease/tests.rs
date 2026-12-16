use std::env;
use std::sync::atomic::{AtomicBool, Ordering};

use bindizr_core::config::{DatabaseConfig, DatabaseType};
use tokio::task;

use super::*;

const LEASE_DURATION: Duration = Duration::from_secs(30);

/// Read the last completed run from storage, including the pre-claim case.
async fn last_completed(db: &Db, name: &str) -> i64 {
    bindizr_db::system::get_by_name(db, name)
        .await
        .unwrap()
        .map_or(0, |state| state.last_completed_at)
}

/// Verify that SQLite rejects a run superseded by a new owner.
#[tokio::test]
async fn sqlite_fences_previous_owner() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = DatabaseConfig::default();
    config.sqlite.file_path = dir.path().join("shared.db").to_string_lossy().into_owned();
    let first = Db::connect(&config).await.unwrap();
    let second = Db::connect(&config).await.unwrap();

    let unrelated = Lease::claim(&first, "unrelated", 1, LEASE_DURATION)
        .await
        .unwrap()
        .unwrap();
    unrelated.finish(&first, false).await.unwrap();

    for job in ["scan", "cleanup"] {
        assert_eq!(last_completed(&second, job).await, 0, "job={job}");
        assert!(
            Lease::claim(&first, job, 0, LEASE_DURATION)
                .await
                .unwrap()
                .is_none(),
            "job={job}"
        );
        let (left, right) = tokio::join!(
            Lease::claim(&first, job, u64::MAX, LEASE_DURATION),
            Lease::claim(&second, job, u64::MAX, LEASE_DURATION)
        );
        let left = left.unwrap();
        let right = right.unwrap();
        assert_ne!(left.is_some(), right.is_some(), "job={job}");
        let old = left.or(right).unwrap();
        // Observe independent state without changing the other job's schedule.
        let mut tx = first.begin().await.unwrap();
        assert!(old.check_tx(&mut tx).await.unwrap(), "job={job}");
        let (mut state, _) = find_state_tx(&mut tx, job, LockLevel::Exclusive)
            .await
            .unwrap()
            .unwrap();
        let (other, _) = find_state_tx(&mut tx, "unrelated", LockLevel::Shared)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(other.expires_at, 0, "job={job}");
        state.expires_at = 0;
        bindizr_db::system::update_tx(&mut tx, job, &state)
            .await
            .unwrap();
        tx.commit().await.unwrap();

        let new = Lease::claim(&second, job, u64::MAX, LEASE_DURATION)
            .await
            .unwrap()
            .unwrap();
        assert!(new.state.serial > old.state.serial, "job={job}");
        let mut tx = first.begin().await.unwrap();
        assert!(!old.check_tx(&mut tx).await.unwrap(), "job={job}");
        assert!(new.check_tx(&mut tx).await.unwrap(), "job={job}");
        tx.commit().await.unwrap();

        let stale_run = Run::new(old, CancellationToken::new());
        let mutation = stale_run
            .begin_tx(&first, "failed to fence test write")
            .await
            .unwrap();
        if first.uses_single_writer() {
            assert!(
                mutation.is_none(),
                "job={job}: SQLite rejects a stale run at begin"
            );
        } else {
            let mut mutation = mutation.unwrap();
            bindizr_db::system::create_tx(mutation.transaction(), "stale_write")
                .await
                .unwrap();
            assert_eq!(mutation.finish(Ok(())).await.unwrap(), None, "job={job}");
            assert!(
                bindizr_db::system::get_by_name(&first, "stale_write")
                    .await
                    .unwrap()
                    .is_none(),
                "job={job}"
            );
        }

        assert_eq!(
            old.renew(&first).await.unwrap(),
            LeaseRenewal::Lost,
            "job={job}"
        );
        old.finish(&first, true).await.unwrap();
        assert_eq!(last_completed(&second, job).await, 0, "job={job}");
        assert_eq!(
            new.renew(&second).await.unwrap(),
            LeaseRenewal::Extended,
            "job={job}"
        );
        new.finish(&second, true).await.unwrap();
        assert!(last_completed(&first, job).await > 0, "job={job}");
        let mut tx = first.begin_read().await.unwrap();
        let (completed, now) = find_state_tx(&mut tx, job, LockLevel::Unlocked)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            completed.last_completed_serial, new.state.serial,
            "job={job}"
        );
        assert!(
            completed.last_completed_at >= new.state.started_at,
            "job={job}"
        );
        assert!(!completed.is_running(now), "job={job}");
        tx.commit().await.unwrap();
        assert!(
            Lease::claim(&first, job, u64::MAX, LEASE_DURATION)
                .await
                .unwrap()
                .is_none(),
            "job={job}"
        );
    }
}

/// Verify that SQLite can renew the lease with the commit when the transaction
/// acquired the writer slot before its deadline.
#[tokio::test]
async fn sqlite_writer_renews_after_lease_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = DatabaseConfig::default();
    config.sqlite.file_path = dir.path().join("shared.db").to_string_lossy().into_owned();
    let db = Db::connect(&config).await.unwrap();
    let duration = Duration::from_secs(2);
    let lease = Lease::claim(&db, "scan", 1, duration)
        .await
        .unwrap()
        .unwrap();
    let mut writer_tx = lease.begin_tx(&db).await.unwrap().unwrap();

    time::sleep(duration).await;
    assert!(!lease.check_tx(&mut writer_tx).await.unwrap());
    assert!(lease.prepare_commit(&mut writer_tx).await.unwrap());
    assert!(lease.check_tx(&mut writer_tx).await.unwrap());
    writer_tx.commit().await.unwrap();
    lease.finish(&db, true).await.unwrap();

    let replacement = Lease::claim(&db, "scan", u64::MAX, LEASE_DURATION)
        .await
        .unwrap();
    assert!(replacement.is_none());
    assert!(lease.begin_tx(&db).await.unwrap().is_none());
}

/// Verify that PostgreSQL rejects a run superseded by a new owner.
#[tokio::test]
#[ignore = "requires a fresh disposable PostgreSQL database in BINDIZR_TEST_SYSTEM_DB_URL"]
async fn postgres_fences_previous_owner() {
    let mut config = DatabaseConfig {
        database_type: DatabaseType::Postgres,
        ..Default::default()
    };
    config.postgresql.url = env::var("BINDIZR_TEST_SYSTEM_DB_URL").unwrap();
    let first = Db::connect(&config).await.unwrap();
    let second = Db::connect(&config).await.unwrap();

    let unrelated = Lease::claim(&first, "unrelated", 1, LEASE_DURATION)
        .await
        .unwrap()
        .unwrap();
    unrelated.finish(&first, false).await.unwrap();

    for job in ["scan", "cleanup"] {
        assert_eq!(last_completed(&second, job).await, 0, "job={job}");
        assert!(
            Lease::claim(&first, job, 0, LEASE_DURATION)
                .await
                .unwrap()
                .is_none(),
            "job={job}"
        );
        let (left, right) = tokio::join!(
            Lease::claim(&first, job, u64::MAX, LEASE_DURATION),
            Lease::claim(&second, job, u64::MAX, LEASE_DURATION)
        );
        let left = left.unwrap();
        let right = right.unwrap();
        assert_ne!(left.is_some(), right.is_some(), "job={job}");
        let old = left.or(right).unwrap();
        // Observe independent state without changing the other job's schedule.
        let mut tx = first.begin().await.unwrap();
        assert!(old.check_tx(&mut tx).await.unwrap(), "job={job}");
        let (mut state, _) = find_state_tx(&mut tx, job, LockLevel::Exclusive)
            .await
            .unwrap()
            .unwrap();
        let (other, _) = find_state_tx(&mut tx, "unrelated", LockLevel::Shared)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(other.expires_at, 0, "job={job}");
        state.expires_at = 0;
        bindizr_db::system::update_tx(&mut tx, job, &state)
            .await
            .unwrap();
        tx.commit().await.unwrap();

        let new = Lease::claim(&second, job, u64::MAX, LEASE_DURATION)
            .await
            .unwrap()
            .unwrap();
        assert!(new.state.serial > old.state.serial, "job={job}");
        let mut tx = first.begin().await.unwrap();
        assert!(!old.check_tx(&mut tx).await.unwrap(), "job={job}");
        assert!(new.check_tx(&mut tx).await.unwrap(), "job={job}");
        tx.commit().await.unwrap();

        let stale_run = Run::new(old, CancellationToken::new());
        let mutation = stale_run
            .begin_tx(&first, "failed to fence test write")
            .await
            .unwrap();
        if first.uses_single_writer() {
            assert!(
                mutation.is_none(),
                "job={job}: SQLite rejects a stale run at begin"
            );
        } else {
            let mut mutation = mutation.unwrap();
            bindizr_db::system::create_tx(mutation.transaction(), "stale_write")
                .await
                .unwrap();
            assert_eq!(mutation.finish(Ok(())).await.unwrap(), None, "job={job}");
            assert!(
                bindizr_db::system::get_by_name(&first, "stale_write")
                    .await
                    .unwrap()
                    .is_none(),
                "job={job}"
            );
        }

        assert_eq!(
            old.renew(&first).await.unwrap(),
            LeaseRenewal::Lost,
            "job={job}"
        );
        old.finish(&first, true).await.unwrap();
        assert_eq!(last_completed(&second, job).await, 0, "job={job}");
        assert_eq!(
            new.renew(&second).await.unwrap(),
            LeaseRenewal::Extended,
            "job={job}"
        );
        new.finish(&second, true).await.unwrap();
        assert!(last_completed(&first, job).await > 0, "job={job}");
        let mut tx = first.begin_read().await.unwrap();
        let (completed, now) = find_state_tx(&mut tx, job, LockLevel::Unlocked)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            completed.last_completed_serial, new.state.serial,
            "job={job}"
        );
        assert!(
            completed.last_completed_at >= new.state.started_at,
            "job={job}"
        );
        assert!(!completed.is_running(now), "job={job}");
        tx.commit().await.unwrap();
        assert!(
            Lease::claim(&first, job, u64::MAX, LEASE_DURATION)
                .await
                .unwrap()
                .is_none(),
            "job={job}"
        );
    }
}

/// Verify that MySQL rejects a run superseded by a new owner.
#[tokio::test]
#[ignore = "requires a fresh disposable MySQL database in BINDIZR_TEST_SYSTEM_DB_URL"]
async fn mysql_fences_previous_owner() {
    let mut config = DatabaseConfig {
        database_type: DatabaseType::MySql,
        ..Default::default()
    };
    config.mysql.url = env::var("BINDIZR_TEST_SYSTEM_DB_URL").unwrap();
    let first = Db::connect(&config).await.unwrap();
    let second = Db::connect(&config).await.unwrap();

    let unrelated = Lease::claim(&first, "unrelated", 1, LEASE_DURATION)
        .await
        .unwrap()
        .unwrap();
    unrelated.finish(&first, false).await.unwrap();

    for job in ["scan", "cleanup"] {
        assert_eq!(last_completed(&second, job).await, 0, "job={job}");
        assert!(
            Lease::claim(&first, job, 0, LEASE_DURATION)
                .await
                .unwrap()
                .is_none(),
            "job={job}"
        );
        let (left, right) = tokio::join!(
            Lease::claim(&first, job, u64::MAX, LEASE_DURATION),
            Lease::claim(&second, job, u64::MAX, LEASE_DURATION)
        );
        let left = left.unwrap();
        let right = right.unwrap();
        assert_ne!(left.is_some(), right.is_some(), "job={job}");
        let old = left.or(right).unwrap();
        // Observe independent state without changing the other job's schedule.
        let mut tx = first.begin().await.unwrap();
        assert!(old.check_tx(&mut tx).await.unwrap(), "job={job}");
        let (mut state, _) = find_state_tx(&mut tx, job, LockLevel::Exclusive)
            .await
            .unwrap()
            .unwrap();
        let (other, _) = find_state_tx(&mut tx, "unrelated", LockLevel::Shared)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(other.expires_at, 0, "job={job}");
        state.expires_at = 0;
        bindizr_db::system::update_tx(&mut tx, job, &state)
            .await
            .unwrap();
        tx.commit().await.unwrap();

        let new = Lease::claim(&second, job, u64::MAX, LEASE_DURATION)
            .await
            .unwrap()
            .unwrap();
        assert!(new.state.serial > old.state.serial, "job={job}");
        let mut tx = first.begin().await.unwrap();
        assert!(!old.check_tx(&mut tx).await.unwrap(), "job={job}");
        assert!(new.check_tx(&mut tx).await.unwrap(), "job={job}");
        tx.commit().await.unwrap();

        let stale_run = Run::new(old, CancellationToken::new());
        let mutation = stale_run
            .begin_tx(&first, "failed to fence test write")
            .await
            .unwrap();
        if first.uses_single_writer() {
            assert!(
                mutation.is_none(),
                "job={job}: SQLite rejects a stale run at begin"
            );
        } else {
            let mut mutation = mutation.unwrap();
            bindizr_db::system::create_tx(mutation.transaction(), "stale_write")
                .await
                .unwrap();
            assert_eq!(mutation.finish(Ok(())).await.unwrap(), None, "job={job}");
            assert!(
                bindizr_db::system::get_by_name(&first, "stale_write")
                    .await
                    .unwrap()
                    .is_none(),
                "job={job}"
            );
        }

        assert_eq!(
            old.renew(&first).await.unwrap(),
            LeaseRenewal::Lost,
            "job={job}"
        );
        old.finish(&first, true).await.unwrap();
        assert_eq!(last_completed(&second, job).await, 0, "job={job}");
        assert_eq!(
            new.renew(&second).await.unwrap(),
            LeaseRenewal::Extended,
            "job={job}"
        );
        new.finish(&second, true).await.unwrap();
        assert!(last_completed(&first, job).await > 0, "job={job}");
        let mut tx = first.begin_read().await.unwrap();
        let (completed, now) = find_state_tx(&mut tx, job, LockLevel::Unlocked)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            completed.last_completed_serial, new.state.serial,
            "job={job}"
        );
        assert!(
            completed.last_completed_at >= new.state.started_at,
            "job={job}"
        );
        assert!(!completed.is_running(now), "job={job}");
        tx.commit().await.unwrap();
        assert!(
            Lease::claim(&first, job, u64::MAX, LEASE_DURATION)
                .await
                .unwrap()
                .is_none(),
            "job={job}"
        );
    }
}

/// Verify that losing ownership lets committed work finish its notification.
#[tokio::test]
async fn lease_loss_drains_committed_work() {
    let db = memory_db().await;
    let lease = Lease::claim(&db, "dnssec", 1, LEASE_DURATION)
        .await
        .unwrap()
        .unwrap();
    lease.finish(&db, false).await.unwrap();
    let successor = Lease::claim(&db, "dnssec", 1, LEASE_DURATION)
        .await
        .unwrap()
        .unwrap();
    let stop_work = CancellationToken::new();
    let run = Run::new(lease, stop_work.clone());
    let notified = AtomicBool::new(false);

    time::pause();
    let result = run_leased(&db, &run, async {
        stop_work.cancelled().await;
        task::yield_now().await;
        notified.store(true, Ordering::Relaxed);
        Ok(Some(()))
    })
    .await;

    assert!(result.is_err());
    assert!(notified.load(Ordering::Relaxed));
    assert_eq!(last_completed(&db, "dnssec").await, 0);
    successor.finish(&db, true).await.unwrap();
}

/// Verify that a SQLite heartbeat skips an in-flight mutation and can renew after it.
#[tokio::test]
async fn sqlite_heartbeat_defers_during_its_own_write() {
    let db = memory_db().await;
    let lease = Lease::claim(&db, "dnssec", 1, LEASE_DURATION)
        .await
        .unwrap()
        .unwrap();
    let run = Run::new(lease, CancellationToken::new());
    let tx = run
        .begin_tx(&db, "failed to write test transaction")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        time::timeout(Duration::from_secs(1), run.renew(&db))
            .await
            .unwrap()
            .unwrap(),
        LeaseRenewal::Contended
    );
    let committed = tx.finish(Ok(())).await.unwrap();
    assert_eq!(committed, Some(()));
    assert_eq!(run.renew(&db).await.unwrap(), LeaseRenewal::Extended);
}

/// Create an isolated SQLite database for a single replica.
async fn memory_db() -> Db {
    let mut config = DatabaseConfig::default();
    config.sqlite.file_path = "sqlite::memory:".to_string();
    Db::connect(&config).await.unwrap()
}
