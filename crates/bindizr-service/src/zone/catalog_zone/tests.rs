use std::sync::Arc;
use std::time::Duration;
use std::{env, slice};

use bindizr_core::config::{Config, DatabaseType};
use bindizr_core::metrics::Metrics;
use bindizr_db::Db;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time;

use super::*;
use crate::authorization::Caller;
use crate::types::CreateZoneRequest;
use crate::{transaction, zone};

/// Create a catalog member through the zone service.
async fn create_member(cx: &Context, zone_name: &str, serial: u32) -> ZoneName {
    let request = CreateZoneRequest {
        name: zone_name.to_string(),
        mname: format!("ns.{zone_name}"),
        rname: format!("hostmaster@{zone_name}"),
        default_ttl: None,
        serial: Some(serial.into()),
        refresh: None,
        retry: None,
        expire: None,
        minimum_ttl: None,
        description: None,
        parent_ns_addrs: None,
        apex_ns: true,
        dry_run: false,
    };
    zone::create(cx, &Caller::socket(), &request).await.unwrap();
    ZoneName::parse(zone_name).unwrap()
}

/// Verify that the second refresh reads newly committed membership only
/// after the first refresh releases the newly created catalog row.
#[tokio::test]
#[ignore = "requires a fresh PostgreSQL or MySQL database in BINDIZR_TEST_CATALOG_DB_URL"]
async fn overlapping_first_catalog_refreshes_read_members_under_lock() {
    let mut config: Config = serde_json::from_str("{}").unwrap();
    let url = env::var("BINDIZR_TEST_CATALOG_DB_URL").unwrap();
    if url.starts_with("mysql:") {
        config.database.database_type = DatabaseType::MySql;
        config.database.mysql.url = url;
    } else {
        config.database.database_type = DatabaseType::Postgres;
        config.database.postgresql.url = url;
    }
    let db = Db::connect(&config.database).await.unwrap();
    let cx = Arc::new(Context::new(
        config,
        String::new(),
        db,
        Metrics::new().unwrap(),
        mpsc::unbounded_channel().0,
        mpsc::channel(1).0,
        watch::channel(0).0,
    ));
    let first_member_zone_name = create_member(&cx, "first.example", 42).await;
    let mut first_tx = cx.db().begin().await.unwrap();
    let (first_catalog_zone, first_member_zone_names) =
        refresh_catalog_tx(&mut first_tx, &cx).await.unwrap();
    assert_eq!(first_catalog_zone.serial, Serial::from(42));
    assert_eq!(
        first_member_zone_names,
        slice::from_ref(&first_member_zone_name)
    );

    let (started, ready) = oneshot::channel();
    let mut next_refresh = tokio::spawn({
        let cx = cx.clone();
        async move {
            let mut tx = cx.db().begin().await.unwrap();
            started.send(()).unwrap();
            let result = refresh_catalog_tx(&mut tx, &cx).await;
            transaction::finish_tx(tx, result, "failed to refresh catalog")
                .await
                .unwrap()
        }
    });
    ready.await.unwrap();
    assert!(
        time::timeout(Duration::from_millis(250), &mut next_refresh)
            .await
            .is_err()
    );
    let next_member_zone_name = create_member(&cx, "next.example", 99).await;
    first_tx.commit().await.unwrap();
    let (next_catalog_zone, next_member_zone_names) =
        time::timeout(Duration::from_secs(5), next_refresh)
            .await
            .unwrap()
            .unwrap();
    assert_eq!(next_catalog_zone.serial, Serial::from(43));
    assert_eq!(
        next_member_zone_names,
        [first_member_zone_name, next_member_zone_name]
    );
}

/// Verify that the catalog digest changes when members change and is
/// indifferent to their order.
#[test]
fn catalog_digest_changes_only_with_membership() {
    let parse_zone_names = |zone_names: &[&str]| {
        zone_names
            .iter()
            .map(|zone_name| ZoneName::parse(zone_name).unwrap())
            .collect::<Vec<_>>()
    };

    let original = catalog_digest(&parse_zone_names(&["example.com", "test.com"]));

    assert_ne!(
        original,
        catalog_digest(&parse_zone_names(&["example.com"]))
    );

    // Order is not membership, so it must not read as a change.
    assert_eq!(
        original,
        catalog_digest(&parse_zone_names(&["test.com", "example.com"]))
    );
}
