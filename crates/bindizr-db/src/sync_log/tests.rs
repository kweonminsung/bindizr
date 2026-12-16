use std::env;

use bindizr_core::config::{DatabaseConfig, DatabaseType};
use bindizr_core::dns::address::AddressTarget;
use bindizr_core::dns::{Serial, SoaInterval, Ttl};
use bindizr_core::model::secondary::Secondary;
use bindizr_core::model::sync::{SecondaryStatus, SyncCloseReason};
use bindizr_core::model::zone::Zone;
use chrono::TimeDelta;

use super::*;
use crate::{secondary, zone};

/// Verify that SQLite persists confirmed synchronization incidents across connections.
#[tokio::test]
async fn sqlite_persists_confirmed_incidents() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = DatabaseConfig::default();
    config.sqlite.file_path = dir.path().join("shared.db").to_string_lossy().into_owned();
    let first = Db::connect(&config).await.unwrap();
    let second = Db::connect(&config).await.unwrap();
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
    let failed = SyncObservation {
        round_serial: 1,
        checked_at: at,
        status: SecondaryStatus::Unreachable,
        expected_serial: zone.serial,
        visible_serial: None,
        error: Some("SOA probe timed out".to_string()),
        first_abnormal_at: Some(at),
        consecutive_failures: 1,
    };
    let check = NewSyncLog {
        zone_id: zone.id,
        secondary_id: secondary.id,
        zone_name: &zone.name,
        address: "192.0.2.1:53",
        observation: &failed,
        active: true,
        confirmed: false,
        incident_id: None,
    };
    create_tx(&mut tx, &check).await.unwrap();
    tx.commit().await.unwrap();

    let filter = SyncLogFilter::default();
    let pending = list_by_filter_with_secondary(&second, &filter)
        .await
        .unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].status, SecondaryStatus::Unreachable);
    assert_eq!(pending[0].incident_id, None);
    assert!(pending[0].active);
    assert_eq!(count_open(&second).await.unwrap(), 0);

    let mut tx = first.begin().await.unwrap();
    let previous = get_by_zone_id_and_secondary_id_active_tx(&mut tx, zone.id, secondary.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(previous.id, pending[0].id);
    assert_eq!(previous.incident_id, None);
    assert_eq!(previous.observation, failed);
    assert!(
        !update_notify_attempt_tx(&mut tx, previous.id, at)
            .await
            .unwrap()
    );

    let confirming = SyncObservation {
        round_serial: 2,
        checked_at: at + TimeDelta::seconds(1),
        consecutive_failures: 2,
        ..failed.clone()
    };
    update_active_tx(&mut tx, previous.id).await.unwrap();
    create_tx(
        &mut tx,
        &NewSyncLog {
            observation: &confirming,
            confirmed: true,
            ..check
        },
    )
    .await
    .unwrap();
    let confirmed = get_by_zone_id_and_secondary_id_active_tx(&mut tx, zone.id, secondary.id)
        .await
        .unwrap()
        .unwrap();
    let incident_id = confirmed.id;
    assert_eq!(confirmed.incident_id, Some(incident_id));
    assert!(
        update_notify_attempt_tx(&mut tx, incident_id, confirming.checked_at)
            .await
            .unwrap()
    );
    tx.commit().await.unwrap();

    let lagging = SyncObservation {
        round_serial: 3,
        checked_at: at + TimeDelta::seconds(2),
        status: SecondaryStatus::Lagging,
        visible_serial: Some(Serial::from(41)),
        error: None,
        first_abnormal_at: Some(at + TimeDelta::seconds(2)),
        consecutive_failures: 0,
        ..failed
    };
    let mut tx = second.begin().await.unwrap();
    update_active_tx(&mut tx, confirmed.id).await.unwrap();
    create_tx(
        &mut tx,
        &NewSyncLog {
            observation: &lagging,
            incident_id: Some(incident_id),
            ..check
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    update_notify_result(
        &first,
        incident_id,
        confirming.checked_at,
        SyncNotifyResult::Accepted,
        None,
    )
    .await
    .unwrap();

    let logs = list_by_filter_with_secondary(&first, &filter)
        .await
        .unwrap();
    assert_eq!(logs.len(), 3);
    assert_eq!(logs[0].status, SecondaryStatus::Lagging);
    assert_eq!(logs[0].checked_at, lagging.checked_at);
    assert!(logs[0].active);
    assert_eq!(logs[0].address, check.address);
    assert_eq!(logs[0].first_observed_at, Some(at));
    assert_eq!(logs[0].opened_at, Some(confirming.checked_at));
    assert_eq!(logs[0].notify_result, Some(SyncNotifyResult::Accepted));
    assert_eq!(logs[0].incident_id, Some(incident_id));
    assert_eq!(logs[1].id, incident_id);
    assert_eq!(logs[1].status, SecondaryStatus::Unreachable);
    assert_eq!(logs[1].checked_at, confirming.checked_at);
    assert!(!logs[1].active);
    assert_eq!(
        logs[2],
        SyncLog {
            active: false,
            ..pending[0].clone()
        }
    );
    assert_eq!(count_open(&first).await.unwrap(), 1);

    let recovered = SyncObservation {
        round_serial: 4,
        checked_at: at + TimeDelta::seconds(3),
        status: SecondaryStatus::InSync,
        visible_serial: Some(zone.serial),
        first_abnormal_at: None,
        ..lagging.clone()
    };
    let mut tx = first.begin().await.unwrap();
    assert_eq!(
        prune_older_than_tx(&mut tx, recovered.checked_at)
            .await
            .unwrap(),
        1
    );
    let active = get_by_zone_id_and_secondary_id_active_tx(&mut tx, zone.id, secondary.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(active.incident_id, Some(incident_id));
    assert_eq!(active.observation, lagging);
    update_active_tx(&mut tx, active.id).await.unwrap();
    update_recovery_tx(&mut tx, incident_id, recovered.checked_at, zone.serial)
        .await
        .unwrap();
    create_tx(
        &mut tx,
        &NewSyncLog {
            observation: &recovered,
            active: false,
            ..check
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let logs = list_by_filter_with_secondary(&second, &filter)
        .await
        .unwrap();
    assert_eq!(logs.len(), 3);
    assert_eq!(logs[0].visible_serial, Some(zone.serial));
    assert_eq!(logs[0].incident_id, None);
    for log in &logs[1..] {
        assert_eq!(log.incident_id, Some(incident_id), "log {:?}", log.id);
        assert_eq!(
            log.closed_at,
            Some(recovered.checked_at),
            "log {:?}",
            log.id
        );
        assert_eq!(
            log.close_reason,
            Some(SyncCloseReason::Recovered),
            "log {:?}",
            log.id
        );
        assert_eq!(log.recovered_serial, Some(zone.serial), "log {:?}", log.id);
    }
    assert_eq!(count_open(&second).await.unwrap(), 0);

    let mut checks = SyncLogFilter {
        zone_name: Some(zone.name.clone()),
        secondary_name: Some(secondary.name.clone()),
        status: Some(SecondaryStatus::InSync),
        since: Some(recovered.checked_at),
        ..Default::default()
    };
    assert_eq!(count_by_filter(&second, &checks).await.unwrap(), 1);
    checks.until = Some(recovered.checked_at);
    assert!(
        list_by_filter_with_secondary(&second, &checks)
            .await
            .unwrap()
            .is_empty()
    );

    let mut tx = first.begin().await.unwrap();
    assert_eq!(
        prune_older_than_tx(&mut tx, recovered.checked_at)
            .await
            .unwrap(),
        1
    );
    tx.commit().await.unwrap();
    let logs = list_by_filter_with_secondary(&second, &filter)
        .await
        .unwrap();
    assert_eq!(logs.len(), 2);
    assert_eq!(logs[1].id, incident_id);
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
    let first = Db::connect(&config).await.unwrap();
    let second = Db::connect(&config).await.unwrap();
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
    let failed = SyncObservation {
        round_serial: 1,
        checked_at: at,
        status: SecondaryStatus::Unreachable,
        expected_serial: zone.serial,
        visible_serial: None,
        error: Some("SOA probe timed out".to_string()),
        first_abnormal_at: Some(at),
        consecutive_failures: 1,
    };
    let check = NewSyncLog {
        zone_id: zone.id,
        secondary_id: secondary.id,
        zone_name: &zone.name,
        address: "192.0.2.1:53",
        observation: &failed,
        active: true,
        confirmed: false,
        incident_id: None,
    };
    create_tx(&mut tx, &check).await.unwrap();
    tx.commit().await.unwrap();

    let filter = SyncLogFilter::default();
    let pending = list_by_filter_with_secondary(&second, &filter)
        .await
        .unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].status, SecondaryStatus::Unreachable);
    assert_eq!(pending[0].incident_id, None);
    assert!(pending[0].active);
    assert_eq!(count_open(&second).await.unwrap(), 0);

    let mut tx = first.begin().await.unwrap();
    let previous = get_by_zone_id_and_secondary_id_active_tx(&mut tx, zone.id, secondary.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(previous.id, pending[0].id);
    assert_eq!(previous.incident_id, None);
    assert_eq!(previous.observation, failed);
    assert!(
        !update_notify_attempt_tx(&mut tx, previous.id, at)
            .await
            .unwrap()
    );

    let confirming = SyncObservation {
        round_serial: 2,
        checked_at: at + TimeDelta::seconds(1),
        consecutive_failures: 2,
        ..failed.clone()
    };
    update_active_tx(&mut tx, previous.id).await.unwrap();
    create_tx(
        &mut tx,
        &NewSyncLog {
            observation: &confirming,
            confirmed: true,
            ..check
        },
    )
    .await
    .unwrap();
    let confirmed = get_by_zone_id_and_secondary_id_active_tx(&mut tx, zone.id, secondary.id)
        .await
        .unwrap()
        .unwrap();
    let incident_id = confirmed.id;
    assert_eq!(confirmed.incident_id, Some(incident_id));
    assert!(
        update_notify_attempt_tx(&mut tx, incident_id, confirming.checked_at)
            .await
            .unwrap()
    );
    tx.commit().await.unwrap();

    let lagging = SyncObservation {
        round_serial: 3,
        checked_at: at + TimeDelta::seconds(2),
        status: SecondaryStatus::Lagging,
        visible_serial: Some(Serial::from(41)),
        error: None,
        first_abnormal_at: Some(at + TimeDelta::seconds(2)),
        consecutive_failures: 0,
        ..failed
    };
    let mut tx = second.begin().await.unwrap();
    update_active_tx(&mut tx, confirmed.id).await.unwrap();
    create_tx(
        &mut tx,
        &NewSyncLog {
            observation: &lagging,
            incident_id: Some(incident_id),
            ..check
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    update_notify_result(
        &first,
        incident_id,
        confirming.checked_at,
        SyncNotifyResult::Accepted,
        None,
    )
    .await
    .unwrap();

    let logs = list_by_filter_with_secondary(&first, &filter)
        .await
        .unwrap();
    assert_eq!(logs.len(), 3);
    assert_eq!(logs[0].status, SecondaryStatus::Lagging);
    assert_eq!(logs[0].checked_at, lagging.checked_at);
    assert!(logs[0].active);
    assert_eq!(logs[0].address, check.address);
    assert_eq!(logs[0].first_observed_at, Some(at));
    assert_eq!(logs[0].opened_at, Some(confirming.checked_at));
    assert_eq!(logs[0].notify_result, Some(SyncNotifyResult::Accepted));
    assert_eq!(logs[0].incident_id, Some(incident_id));
    assert_eq!(logs[1].id, incident_id);
    assert_eq!(logs[1].status, SecondaryStatus::Unreachable);
    assert_eq!(logs[1].checked_at, confirming.checked_at);
    assert!(!logs[1].active);
    assert_eq!(
        logs[2],
        SyncLog {
            active: false,
            ..pending[0].clone()
        }
    );
    assert_eq!(count_open(&first).await.unwrap(), 1);

    let recovered = SyncObservation {
        round_serial: 4,
        checked_at: at + TimeDelta::seconds(3),
        status: SecondaryStatus::InSync,
        visible_serial: Some(zone.serial),
        first_abnormal_at: None,
        ..lagging.clone()
    };
    let mut tx = first.begin().await.unwrap();
    assert_eq!(
        prune_older_than_tx(&mut tx, recovered.checked_at)
            .await
            .unwrap(),
        1
    );
    let active = get_by_zone_id_and_secondary_id_active_tx(&mut tx, zone.id, secondary.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(active.incident_id, Some(incident_id));
    assert_eq!(active.observation, lagging);
    update_active_tx(&mut tx, active.id).await.unwrap();
    update_recovery_tx(&mut tx, incident_id, recovered.checked_at, zone.serial)
        .await
        .unwrap();
    create_tx(
        &mut tx,
        &NewSyncLog {
            observation: &recovered,
            active: false,
            ..check
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let logs = list_by_filter_with_secondary(&second, &filter)
        .await
        .unwrap();
    assert_eq!(logs.len(), 3);
    assert_eq!(logs[0].visible_serial, Some(zone.serial));
    assert_eq!(logs[0].incident_id, None);
    for log in &logs[1..] {
        assert_eq!(log.incident_id, Some(incident_id), "log {:?}", log.id);
        assert_eq!(
            log.closed_at,
            Some(recovered.checked_at),
            "log {:?}",
            log.id
        );
        assert_eq!(
            log.close_reason,
            Some(SyncCloseReason::Recovered),
            "log {:?}",
            log.id
        );
        assert_eq!(log.recovered_serial, Some(zone.serial), "log {:?}", log.id);
    }
    assert_eq!(count_open(&second).await.unwrap(), 0);

    let mut checks = SyncLogFilter {
        zone_name: Some(zone.name.clone()),
        secondary_name: Some(secondary.name.clone()),
        status: Some(SecondaryStatus::InSync),
        since: Some(recovered.checked_at),
        ..Default::default()
    };
    assert_eq!(count_by_filter(&second, &checks).await.unwrap(), 1);
    checks.until = Some(recovered.checked_at);
    assert!(
        list_by_filter_with_secondary(&second, &checks)
            .await
            .unwrap()
            .is_empty()
    );

    let mut tx = first.begin().await.unwrap();
    assert_eq!(
        prune_older_than_tx(&mut tx, recovered.checked_at)
            .await
            .unwrap(),
        1
    );
    tx.commit().await.unwrap();
    let logs = list_by_filter_with_secondary(&second, &filter)
        .await
        .unwrap();
    assert_eq!(logs.len(), 2);
    assert_eq!(logs[1].id, incident_id);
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
    let first = Db::connect(&config).await.unwrap();
    let second = Db::connect(&config).await.unwrap();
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
    let failed = SyncObservation {
        round_serial: 1,
        checked_at: at,
        status: SecondaryStatus::Unreachable,
        expected_serial: zone.serial,
        visible_serial: None,
        error: Some("SOA probe timed out".to_string()),
        first_abnormal_at: Some(at),
        consecutive_failures: 1,
    };
    let check = NewSyncLog {
        zone_id: zone.id,
        secondary_id: secondary.id,
        zone_name: &zone.name,
        address: "192.0.2.1:53",
        observation: &failed,
        active: true,
        confirmed: false,
        incident_id: None,
    };
    create_tx(&mut tx, &check).await.unwrap();
    tx.commit().await.unwrap();

    let filter = SyncLogFilter::default();
    let pending = list_by_filter_with_secondary(&second, &filter)
        .await
        .unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].status, SecondaryStatus::Unreachable);
    assert_eq!(pending[0].incident_id, None);
    assert!(pending[0].active);
    assert_eq!(count_open(&second).await.unwrap(), 0);

    let mut tx = first.begin().await.unwrap();
    let previous = get_by_zone_id_and_secondary_id_active_tx(&mut tx, zone.id, secondary.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(previous.id, pending[0].id);
    assert_eq!(previous.incident_id, None);
    assert_eq!(previous.observation, failed);
    assert!(
        !update_notify_attempt_tx(&mut tx, previous.id, at)
            .await
            .unwrap()
    );

    let confirming = SyncObservation {
        round_serial: 2,
        checked_at: at + TimeDelta::seconds(1),
        consecutive_failures: 2,
        ..failed.clone()
    };
    update_active_tx(&mut tx, previous.id).await.unwrap();
    create_tx(
        &mut tx,
        &NewSyncLog {
            observation: &confirming,
            confirmed: true,
            ..check
        },
    )
    .await
    .unwrap();
    let confirmed = get_by_zone_id_and_secondary_id_active_tx(&mut tx, zone.id, secondary.id)
        .await
        .unwrap()
        .unwrap();
    let incident_id = confirmed.id;
    assert_eq!(confirmed.incident_id, Some(incident_id));
    assert!(
        update_notify_attempt_tx(&mut tx, incident_id, confirming.checked_at)
            .await
            .unwrap()
    );
    tx.commit().await.unwrap();

    let lagging = SyncObservation {
        round_serial: 3,
        checked_at: at + TimeDelta::seconds(2),
        status: SecondaryStatus::Lagging,
        visible_serial: Some(Serial::from(41)),
        error: None,
        first_abnormal_at: Some(at + TimeDelta::seconds(2)),
        consecutive_failures: 0,
        ..failed
    };
    let mut tx = second.begin().await.unwrap();
    update_active_tx(&mut tx, confirmed.id).await.unwrap();
    create_tx(
        &mut tx,
        &NewSyncLog {
            observation: &lagging,
            incident_id: Some(incident_id),
            ..check
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    update_notify_result(
        &first,
        incident_id,
        confirming.checked_at,
        SyncNotifyResult::Accepted,
        None,
    )
    .await
    .unwrap();

    let logs = list_by_filter_with_secondary(&first, &filter)
        .await
        .unwrap();
    assert_eq!(logs.len(), 3);
    assert_eq!(logs[0].status, SecondaryStatus::Lagging);
    assert_eq!(logs[0].checked_at, lagging.checked_at);
    assert!(logs[0].active);
    assert_eq!(logs[0].address, check.address);
    assert_eq!(logs[0].first_observed_at, Some(at));
    assert_eq!(logs[0].opened_at, Some(confirming.checked_at));
    assert_eq!(logs[0].notify_result, Some(SyncNotifyResult::Accepted));
    assert_eq!(logs[0].incident_id, Some(incident_id));
    assert_eq!(logs[1].id, incident_id);
    assert_eq!(logs[1].status, SecondaryStatus::Unreachable);
    assert_eq!(logs[1].checked_at, confirming.checked_at);
    assert!(!logs[1].active);
    assert_eq!(
        logs[2],
        SyncLog {
            active: false,
            ..pending[0].clone()
        }
    );
    assert_eq!(count_open(&first).await.unwrap(), 1);

    let recovered = SyncObservation {
        round_serial: 4,
        checked_at: at + TimeDelta::seconds(3),
        status: SecondaryStatus::InSync,
        visible_serial: Some(zone.serial),
        first_abnormal_at: None,
        ..lagging.clone()
    };
    let mut tx = first.begin().await.unwrap();
    assert_eq!(
        prune_older_than_tx(&mut tx, recovered.checked_at)
            .await
            .unwrap(),
        1
    );
    let active = get_by_zone_id_and_secondary_id_active_tx(&mut tx, zone.id, secondary.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(active.incident_id, Some(incident_id));
    assert_eq!(active.observation, lagging);
    update_active_tx(&mut tx, active.id).await.unwrap();
    update_recovery_tx(&mut tx, incident_id, recovered.checked_at, zone.serial)
        .await
        .unwrap();
    create_tx(
        &mut tx,
        &NewSyncLog {
            observation: &recovered,
            active: false,
            ..check
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let logs = list_by_filter_with_secondary(&second, &filter)
        .await
        .unwrap();
    assert_eq!(logs.len(), 3);
    assert_eq!(logs[0].visible_serial, Some(zone.serial));
    assert_eq!(logs[0].incident_id, None);
    for log in &logs[1..] {
        assert_eq!(log.incident_id, Some(incident_id), "log {:?}", log.id);
        assert_eq!(
            log.closed_at,
            Some(recovered.checked_at),
            "log {:?}",
            log.id
        );
        assert_eq!(
            log.close_reason,
            Some(SyncCloseReason::Recovered),
            "log {:?}",
            log.id
        );
        assert_eq!(log.recovered_serial, Some(zone.serial), "log {:?}", log.id);
    }
    assert_eq!(count_open(&second).await.unwrap(), 0);

    let mut checks = SyncLogFilter {
        zone_name: Some(zone.name.clone()),
        secondary_name: Some(secondary.name.clone()),
        status: Some(SecondaryStatus::InSync),
        since: Some(recovered.checked_at),
        ..Default::default()
    };
    assert_eq!(count_by_filter(&second, &checks).await.unwrap(), 1);
    checks.until = Some(recovered.checked_at);
    assert!(
        list_by_filter_with_secondary(&second, &checks)
            .await
            .unwrap()
            .is_empty()
    );

    let mut tx = first.begin().await.unwrap();
    assert_eq!(
        prune_older_than_tx(&mut tx, recovered.checked_at)
            .await
            .unwrap(),
        1
    );
    tx.commit().await.unwrap();
    let logs = list_by_filter_with_secondary(&second, &filter)
        .await
        .unwrap();
    assert_eq!(logs.len(), 2);
    assert_eq!(logs[1].id, incident_id);
}
