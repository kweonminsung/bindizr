use std::io::ErrorKind;
use std::time::Duration;

use bindizr_core::config::Config;
use bindizr_core::dns::message::{Keepalive, Opcode, OptRcode, ParsedQuery};
use bindizr_core::dns::{CatalogZone, Serial};
use bindizr_core::metrics::Metrics;
use bindizr_core::model::sync::{SecondaryStatus, SyncNotifyResult, SyncObservation};
use bindizr_db::Db;
use bindizr_db::sync_log::NewSyncLog;
use bindizr_db::system::JobState;
use chrono::Utc;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::time;

use super::*;
use crate::error::ErrorCode;
use crate::types::{
    CreateSecondaryRequest, CreateZoneRequest, Run, SyncLogFilter, UpdateZoneRequest,
};
use crate::{secondary, sync, transaction, zone};

/// Set up an isolated database and a short timeout for loopback NOTIFY tests.
async fn create_context() -> Arc<Context> {
    let mut config: Config = serde_json::from_str("{}").unwrap();
    config.database.sqlite.file_path = "sqlite::memory:".to_string();
    config.dns.notify.timeout_secs = 1;
    config.dns.notify.retries = 0;
    let db = Db::connect(&config.database).await.unwrap();
    Arc::new(Context::new(
        config,
        String::new(),
        db,
        Metrics::new().unwrap(),
        mpsc::unbounded_channel().0,
        mpsc::channel(1).0,
        watch::channel(0).0,
    ))
}

/// Create a zone with its apex nameserver.
async fn create_zone(cx: &Context, caller: &Caller, zone_name: &str) -> ZoneName {
    let request = CreateZoneRequest {
        name: zone_name.to_string(),
        mname: format!("ns.{zone_name}"),
        rname: format!("hostmaster@{zone_name}"),
        default_ttl: None,
        serial: None,
        refresh: None,
        retry: None,
        expire: None,
        minimum_ttl: None,
        description: None,
        parent_ns_addrs: None,
        apex_ns: true,
        dry_run: false,
    };
    zone::create(cx, caller, &request).await.unwrap();
    ZoneName::parse(zone_name).unwrap()
}

/// Refresh the catalog from the enabled zones in its own transaction.
async fn refresh_catalog(cx: &Context) -> CatalogZone {
    let mut tx = transaction::begin_tx(cx, "failed to refresh the catalog")
        .await
        .unwrap();

    let refreshed = zone::refresh_catalog_tx(&mut tx, cx).await;

    transaction::finish_tx(tx, refreshed, "failed to refresh the catalog")
        .await
        .unwrap()
        .0
}

/// Verify that targeting a secondary requires the zone of the incident to retry.
#[tokio::test]
async fn targeted_notify_requires_a_named_zone() {
    let cx = create_context().await;
    let error = send(
        &cx,
        &Caller::socket(),
        NotifyTarget {
            zones: NotifyScope::All,
            secondaries: NotifyScope::One("ns2"),
        },
        NotifySerial::Keep,
    )
    .await
    .unwrap_err();

    assert_eq!(error.code(), ErrorCode::InvalidInput);
}

/// Verify that targeted NOTIFY saves the selected secondary's reply and preserves the serial.
#[tokio::test]
async fn targeted_notify_records_the_selected_secondary_reply() {
    let cx = create_context().await;
    let caller = Caller::socket();
    let zone_name = create_zone(&cx, &caller, "targeted.example.test").await;
    let zone = zone::lookup_by_name(&cx, &zone_name).await.unwrap();
    let selected = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for (name, socket) in [("selected", &selected), ("other", &other)] {
        secondary::create(
            &cx,
            &caller,
            &CreateSecondaryRequest {
                name: name.to_string(),
                address: socket.local_addr().unwrap().to_string(),
                notify_tsig_key_name: None,
            },
        )
        .await
        .unwrap();
    }
    let target = NotifyTarget {
        zones: NotifyScope::One(&zone_name),
        secondaries: NotifyScope::One("selected"),
    };
    let error = send(&cx, &caller, target, NotifySerial::Keep)
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidInput);

    let secondary = secondary::lookup_by_name(&cx, "selected").await.unwrap();
    let mut tx = cx.db().begin().await.unwrap();
    bindizr_db::system::create_tx(&mut tx, "sync")
        .await
        .unwrap();
    let completed_at = bindizr_db::system::now_tx(&mut tx).await.unwrap();
    let round = JobState {
        serial: 1,
        started_at: completed_at,
        last_completed_at: completed_at,
        last_completed_serial: 1,
        ..JobState::default()
    };
    bindizr_db::system::update_tx(&mut tx, "sync", &round)
        .await
        .unwrap();
    let checked_at = Utc::now();
    let observation = SyncObservation {
        round_serial: round.serial,
        checked_at,
        status: SecondaryStatus::Lagging,
        expected_serial: zone.serial,
        visible_serial: Some(Serial::from(u32::from(zone.serial).wrapping_sub(1))),
        error: None,
        first_abnormal_at: Some(checked_at),
        consecutive_failures: 0,
    };
    bindizr_db::sync_log::create_tx(
        &mut tx,
        &NewSyncLog {
            zone_id: zone.id,
            secondary_id: secondary.id,
            zone_name: &zone.name,
            address: &secondary.address.to_string(),
            observation: &observation,
            active: true,
            confirmed: true,
            incident_id: None,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    for (rcode, outcome) in [
        (OptRcode::NOERROR, SyncNotifyResult::Accepted),
        (OptRcode::NOTIMP, SyncNotifyResult::Failed),
    ] {
        let receive = async {
            let mut buffer = [0; 4096];
            let (len, peer) = selected.recv_from(&mut buffer).await.unwrap();
            let query = ParsedQuery::parse(&buffer[..len], Keepalive::None).unwrap();
            assert_eq!(
                query.opcode,
                Opcode::NOTIFY,
                "rcode={rcode}: selected secondary must receive the requested NOTIFY"
            );
            assert_eq!(
                query.zone_name,
                zone_name.as_str(),
                "rcode={rcode}: selected secondary must receive the requested NOTIFY"
            );
            let response = query
                .build_signed_error_response(rcode, None, None)
                .unwrap();
            selected.send_to(&response, peer).await.unwrap();
        };
        let (_, sent) = time::timeout(Duration::from_secs(4), async {
            tokio::join!(receive, send(&cx, &caller, target, NotifySerial::Keep))
        })
        .await
        .unwrap();
        let accepted = outcome == SyncNotifyResult::Accepted;
        assert_eq!(sent.is_ok(), accepted, "{rcode}: {sent:?}");
        let logs = sync::list(&cx, &caller, &SyncLogFilter::default())
            .await
            .unwrap();
        let log = &logs.items[0];
        assert_eq!(
            log.secondary_name, "selected",
            "rcode={rcode}: selected secondary must receive the requested NOTIFY"
        );
        assert_eq!(log.notify_result, Some(outcome), "{rcode}: {log:?}");
        assert_eq!(log.notify_error.is_none(), accepted, "{rcode}: {log:?}");
    }
    assert_eq!(
        other.try_recv_from(&mut [0; 4096]).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    assert_eq!(
        zone::lookup_by_name(&cx, &zone_name).await.unwrap().serial,
        zone.serial
    );
}

/// Verify that messages describe completed increments, including requests whose target has
/// none.
#[tokio::test]
async fn notify_reports_only_serials_it_advanced() {
    let cx = create_context().await;
    let caller = Caller::socket();

    let empty = send(&cx, &caller, NotifyTarget::ALL, NotifySerial::Bump)
        .await
        .unwrap();
    assert_eq!(
        empty.message,
        "NOTIFY sent successfully for all enabled zones"
    );

    let catalog_zone = refresh_catalog(&cx).await;
    assert_eq!(u32::from(catalog_zone.serial), 1);
    let response = send(
        &cx,
        &caller,
        NotifyTarget {
            zones: NotifyScope::One(&catalog_zone.name),
            secondaries: NotifyScope::All,
        },
        NotifySerial::Bump,
    )
    .await
    .unwrap();
    assert_eq!(
        response.message,
        format!("NOTIFY sent successfully for zone: {}", catalog_zone.name)
    );
    assert_eq!(refresh_catalog(&cx).await.serial, catalog_zone.serial);

    let zone_name = create_zone(&cx, &caller, "example.test").await;
    let original = zone::get_by_name(&cx, &caller, &zone_name).await.unwrap();

    let target = NotifyTarget {
        zones: NotifyScope::One(&zone_name),
        secondaries: NotifyScope::All,
    };
    let kept = send(&cx, &caller, target, NotifySerial::Keep)
        .await
        .unwrap();
    assert!(!kept.message.contains("serial bumped"));
    assert_eq!(
        zone::get_by_name(&cx, &caller, &zone_name)
            .await
            .unwrap()
            .serial,
        original.serial
    );

    for target in [target, NotifyTarget::ALL] {
        let before = zone::get_by_name(&cx, &caller, &zone_name)
            .await
            .unwrap()
            .serial;
        let response = send(&cx, &caller, target, NotifySerial::Bump)
            .await
            .unwrap();
        assert!(
            response.message.ends_with(" (serial bumped)"),
            "target={target:?}, before={before}, response={response:?}"
        );
        assert!(
            zone::get_by_name(&cx, &caller, &zone_name)
                .await
                .unwrap()
                .serial
                .is_newer_than(before),
            "target={target:?}, before={before}, response={response:?}"
        );
    }

    // A zone selected by an all-zone round can be disabled before the
    // bump takes its lock. Neither its serial nor the round message advances.
    let selected = zone::list_enabled(&cx).await.unwrap().pop().unwrap();
    zone::update(
        &cx,
        &caller,
        &selected.name,
        &UpdateZoneRequest {
            enabled: Some(false),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let disabled = zone::get_by_name(&cx, &caller, &selected.name)
        .await
        .unwrap();
    assert!(
        !zone::bump_serial_for_notify(&cx, &caller, &selected.name)
            .await
            .unwrap()
    );
    let after = zone::get_by_name(&cx, &caller, &selected.name)
        .await
        .unwrap();
    assert_eq!(after.serial, disabled.serial);
    let all = send(&cx, &caller, NotifyTarget::ALL, NotifySerial::Bump)
        .await
        .unwrap();
    assert_eq!(
        all.message,
        "NOTIFY sent successfully for all enabled zones"
    );
    let error = send(
        &cx,
        &caller,
        NotifyTarget {
            zones: NotifyScope::One(&selected.name),
            secondaries: NotifyScope::All,
        },
        NotifySerial::Bump,
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("is disabled"));
}

/// Verify that a later missing zone preserves its error and still announces a committed bump.
#[tokio::test]
async fn serial_bumps_announce_committed_changes_before_returning_later_failure() {
    let cx = create_context().await;
    let caller = Caller::socket();
    let first_zone_name = create_zone(&cx, &caller, "a.example.test").await;
    let removed_zone_name = create_zone(&cx, &caller, "b.example.test").await;
    let selected = zone::list_enabled(&cx).await.unwrap();
    let before = zone::get_by_name(&cx, &caller, &first_zone_name)
        .await
        .unwrap()
        .serial;
    zone::delete(&cx, &caller, &removed_zone_name, Run::Apply)
        .await
        .unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    secondary::create(
        &cx,
        &caller,
        &CreateSecondaryRequest {
            name: "loopback".to_string(),
            address: socket.local_addr().unwrap().to_string(),
            notify_tsig_key_name: None,
        },
    )
    .await
    .unwrap();

    let receive = async {
        let mut buffer = [0; 4096];
        let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
        let query = ParsedQuery::parse(&buffer[..len], Keepalive::None).unwrap();
        assert_eq!(query.opcode, Opcode::NOTIFY);
        assert_eq!(query.zone_name, first_zone_name.as_str());
        let after = zone::get_by_name(&cx, &caller, &first_zone_name)
            .await
            .unwrap()
            .serial;
        assert!(after.is_newer_than(before));
        let response = query
            .build_signed_error_response(OptRcode::NOERROR, None, None)
            .unwrap();
        socket.send_to(&response, peer).await.unwrap();
    };
    let (_, result) = time::timeout(Duration::from_secs(4), async {
        tokio::join!(
            receive,
            bump_zone_serials(&cx, &caller, selected.into_iter().map(|zone| zone.name))
        )
    })
    .await
    .unwrap();
    let error = result.unwrap_err();
    assert_eq!(error.code(), ErrorCode::ZoneNotFound);
    assert!(error.to_string().contains(removed_zone_name.as_str()));
}
