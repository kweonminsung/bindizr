use bindizr_core::config::{DatabaseConfig, DatabaseType};
use bindizr_core::dns::address::AddressTarget;
use bindizr_core::dns::name::ZoneName;
use bindizr_core::dns::{Serial, SoaInterval, Ttl};
use bindizr_core::model::secondary::{Secondary, SecondaryId};
use bindizr_core::model::sync::{SecondaryStatus, SyncNotifyResult, SyncObservation};
use bindizr_core::model::zone::{Zone, ZoneId};
use chrono::{DateTime, TimeDelta};

use crate::{Db, secondary, sync_log, zone};

/// Candidates survive a new DB connection and become visible only after confirmation.
async fn assert_sync_candidate(config: &DatabaseConfig) {
    let first = Db::connect(config).await.unwrap();
    let second = Db::connect(config).await.unwrap();
    let at = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
    let mut tx = first.begin().await.unwrap();
    let zone = zone::create_tx(
        &mut tx,
        Zone {
            id: ZoneId::UNWRITTEN,
            name: ZoneName::parse("candidate.test").unwrap(),
            mname: "ns.candidate.test".into(),
            rname: "ops@candidate.test".into(),
            default_ttl: Ttl::from_secs(300),
            serial: Serial::from(42),
            refresh: SoaInterval::from_secs(300),
            retry: SoaInterval::from_secs(60),
            expire: SoaInterval::from_secs(86_400),
            minimum_ttl: Ttl::from_secs(300),
            dnssec_policy_id: None,
            parent_ns_addrs: None,
            enabled: true,
            description: None,
            created_at: at,
        },
    )
    .await
    .unwrap();
    let secondary = secondary::create_tx(
        &mut tx,
        Secondary {
            id: SecondaryId::UNWRITTEN,
            name: "candidate".into(),
            address: AddressTarget::parse("192.0.2.1", 53),
            enabled: true,
            notify_tsig_key_id: None,
            created_at: at,
        },
    )
    .await
    .unwrap();
    let mut observed = SyncObservation {
        round_serial: 1,
        checked_at: at,
        status: SecondaryStatus::Unreachable,
        expected_serial: zone.serial,
        visible_serial: None,
        error: None,
        first_abnormal_at: Some(at),
        consecutive_failures: 1,
    };
    sync_log::create_tx(
        &mut tx,
        zone.id,
        secondary.id,
        &zone.name,
        at,
        &observed,
        None,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let filter = sync_log::SyncLogFilter::default();
    assert_eq!(
        sync_log::count_by_filter(&second, &filter).await.unwrap(),
        0
    );
    assert_eq!(sync_log::count_open(&second).await.unwrap(), 0);

    let mut tx = second.begin().await.unwrap();
    let candidate = sync_log::get_active_tx(&mut tx, zone.id, secondary.id)
        .await
        .unwrap()
        .unwrap();
    assert!(candidate.opened_at.is_none());
    assert_eq!(candidate.observation, observed);
    assert!(
        !sync_log::update_notify_attempt_tx(&mut tx, candidate.id, at)
            .await
            .unwrap()
    );
    observed.checked_at += TimeDelta::seconds(1);
    observed.round_serial += 1;
    observed.consecutive_failures += 1;
    sync_log::update_tx(&mut tx, candidate.id, &observed, Some(observed.checked_at))
        .await
        .unwrap();
    assert!(
        sync_log::update_notify_attempt_tx(&mut tx, candidate.id, observed.checked_at)
            .await
            .unwrap()
    );
    tx.commit().await.unwrap();

    sync_log::update_notify_result(
        &first,
        candidate.id,
        observed.checked_at,
        SyncNotifyResult::Accepted,
        None,
    )
    .await
    .unwrap();

    let logs = sync_log::list_by_filter_with_secondary(&first, &filter)
        .await
        .unwrap();
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].id, candidate.id);
    assert_eq!(logs[0].notify_result, Some(SyncNotifyResult::Accepted));
    assert_eq!(logs[0].opened_at, observed.checked_at);
    assert_eq!(logs[0].first_observed_at, at);
    assert_eq!(sync_log::count_open(&first).await.unwrap(), 1);

    let mut tx = first.begin().await.unwrap();
    let active = sync_log::get_active_tx(&mut tx, zone.id, secondary.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(active.observation, observed);
    sync_log::update_recovery_tx(&mut tx, candidate.id, observed.checked_at, zone.serial)
        .await
        .unwrap();
    sync_log::create_tx(
        &mut tx,
        zone.id,
        secondary.id,
        &zone.name,
        at,
        &observed,
        None,
    )
    .await
    .unwrap();
    sync_log::update_closure_by_secondary_id_tx(&mut tx, secondary.id, observed.checked_at)
        .await
        .unwrap();
    assert!(
        sync_log::get_active_tx(&mut tx, zone.id, secondary.id)
            .await
            .unwrap()
            .is_none()
    );
    tx.commit().await.unwrap();
    assert_eq!(sync_log::count_by_filter(&first, &filter).await.unwrap(), 1);
    assert_eq!(sync_log::count_open(&first).await.unwrap(), 0);
}

#[tokio::test]
async fn sqlite_persists_confirmed_incidents() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = DatabaseConfig::default();
    config.sqlite.file_path = dir.path().join("shared.db").to_string_lossy().into_owned();
    assert_sync_candidate(&config).await;
}

#[tokio::test]
#[ignore = "requires a fresh disposable PostgreSQL database in BINDIZR_TEST_SYNC_LOG_DB_URL"]
async fn postgres_persists_confirmed_incidents() {
    let mut config = DatabaseConfig {
        database_type: DatabaseType::Postgres,
        ..Default::default()
    };
    config.postgresql.url = std::env::var("BINDIZR_TEST_SYNC_LOG_DB_URL").unwrap();
    assert_sync_candidate(&config).await;
}

#[tokio::test]
#[ignore = "requires a fresh disposable MySQL database in BINDIZR_TEST_SYNC_LOG_DB_URL"]
async fn mysql_persists_confirmed_incidents() {
    let mut config = DatabaseConfig {
        database_type: DatabaseType::MySql,
        ..Default::default()
    };
    config.mysql.url = std::env::var("BINDIZR_TEST_SYNC_LOG_DB_URL").unwrap();
    assert_sync_candidate(&config).await;
}
