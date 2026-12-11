use std::env;

use bindizr_core::config::{DatabaseConfig, DatabaseType};
use bindizr_core::dns::address::AddressTarget;
use bindizr_core::dns::{Serial, SoaInterval, Ttl};
use bindizr_core::model::secondary::Secondary;
use bindizr_core::model::sync::SecondaryStatus;
use bindizr_core::model::zone::Zone;
use chrono::TimeDelta;

use super::*;
use crate::{secondary, zone};

/// Check that a second connection sees the incident only after confirmation.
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
            mname: "ns.candidate.test".to_string(),
            rname: "ops@candidate.test".to_string(),
            default_ttl: Ttl::from_secs(300),
            serial: Serial::from(42),
            refresh: SoaInterval::from_secs(300),
            retry: SoaInterval::from_secs(60),
            expire: SoaInterval::from_secs(86400),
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
            name: "candidate".to_string(),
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
    create_tx(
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
    let filter = SyncLogFilter::default();
    assert_eq!(count_by_filter(&second, &filter).await.unwrap(), 0);
    assert_eq!(count_open(&second).await.unwrap(), 0);

    let mut tx = second.begin().await.unwrap();
    let candidate = get_by_zone_id_and_secondary_id_active_tx(&mut tx, zone.id, secondary.id)
        .await
        .unwrap()
        .unwrap();
    assert!(candidate.opened_at.is_none());
    assert_eq!(candidate.observation, observed);
    assert!(
        !update_notify_attempt_tx(&mut tx, candidate.id, at)
            .await
            .unwrap()
    );
    observed.checked_at += TimeDelta::seconds(1);
    observed.round_serial += 1;
    observed.consecutive_failures += 1;
    update_tx(&mut tx, candidate.id, &observed, Some(observed.checked_at))
        .await
        .unwrap();
    assert!(
        update_notify_attempt_tx(&mut tx, candidate.id, observed.checked_at)
            .await
            .unwrap()
    );
    tx.commit().await.unwrap();

    update_notify_result(
        &first,
        candidate.id,
        observed.checked_at,
        SyncNotifyResult::Accepted,
        None,
    )
    .await
    .unwrap();

    let logs = list_by_filter_with_secondary(&first, &filter)
        .await
        .unwrap();
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].id, candidate.id);
    assert_eq!(logs[0].notify_result, Some(SyncNotifyResult::Accepted));
    assert_eq!(logs[0].opened_at, observed.checked_at);
    assert_eq!(logs[0].first_observed_at, at);
    assert_eq!(count_open(&first).await.unwrap(), 1);

    let mut tx = first.begin().await.unwrap();
    let active = get_by_zone_id_and_secondary_id_active_tx(&mut tx, zone.id, secondary.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(active.observation, observed);
    update_recovery_tx(&mut tx, candidate.id, observed.checked_at, zone.serial)
        .await
        .unwrap();
    create_tx(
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
    delete_many_by_secondary_id_unconfirmed_tx(&mut tx, secondary.id)
        .await
        .unwrap();
    update_closure_by_secondary_id_tx(&mut tx, secondary.id, observed.checked_at)
        .await
        .unwrap();
    assert!(
        get_by_zone_id_and_secondary_id_active_tx(&mut tx, zone.id, secondary.id)
            .await
            .unwrap()
            .is_none()
    );
    tx.commit().await.unwrap();
    assert_eq!(count_by_filter(&first, &filter).await.unwrap(), 1);
    assert_eq!(count_open(&first).await.unwrap(), 0);
}

/// Verify that SQLite persists confirmed synchronization incidents across connections.
#[tokio::test]
async fn sqlite_persists_confirmed_incidents() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = DatabaseConfig::default();
    config.sqlite.file_path = dir.path().join("shared.db").to_string_lossy().into_owned();
    assert_sync_candidate(&config).await;
}

/// Verify that PostgreSQL persists confirmed synchronization incidents across connections.
#[tokio::test]
#[ignore = "requires a fresh disposable PostgreSQL database in BINDIZR_TEST_SYNC_LOG_DB_URL"]
async fn postgres_persists_confirmed_incidents() {
    let mut config = DatabaseConfig {
        database_type: DatabaseType::Postgres,
        ..Default::default()
    };
    config.postgresql.url = env::var("BINDIZR_TEST_SYNC_LOG_DB_URL").unwrap();
    assert_sync_candidate(&config).await;
}

/// Verify that MySQL persists confirmed synchronization incidents across connections.
#[tokio::test]
#[ignore = "requires a fresh disposable MySQL database in BINDIZR_TEST_SYNC_LOG_DB_URL"]
async fn mysql_persists_confirmed_incidents() {
    let mut config = DatabaseConfig {
        database_type: DatabaseType::MySql,
        ..Default::default()
    };
    config.mysql.url = env::var("BINDIZR_TEST_SYNC_LOG_DB_URL").unwrap();
    assert_sync_candidate(&config).await;
}
