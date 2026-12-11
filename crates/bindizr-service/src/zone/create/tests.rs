use bindizr_core::config::Config;
use bindizr_core::metrics::Metrics;
use bindizr_db::Db;
use bindizr_db::record::RecordFilter;
use tokio::sync::{mpsc, watch};

use super::*;

/// Verify that the seeded apex NS is stored as any NS is, a trailing-dot
/// FQDN, not the mname's bare zone-name spelling.
#[tokio::test]
async fn create_seeds_the_apex_ns_in_the_ns_row_form() {
    let mut config: Config = serde_json::from_str("{}").unwrap();
    config.database.sqlite.file_path = "sqlite::memory:".to_string();
    let db = Db::connect(&config.database).await.unwrap();
    let cx = Context::new(
        config,
        String::new(),
        db,
        Metrics::new().unwrap(),
        mpsc::unbounded_channel().0,
        mpsc::channel(1).0,
        watch::channel(0).0,
    );

    create(
        &cx,
        &Caller::socket(),
        &CreateZoneRequest {
            name: "example.com".to_string(),
            mname: "NS1.Example.com".to_string(),
            rname: "hostmaster@example.com".to_string(),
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
        },
    )
    .await
    .unwrap();

    let records = bindizr_db::record::list_by_filter_with_zone(cx.db(), &RecordFilter::default())
        .await
        .unwrap();

    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0].record.value, "ns1.example.com.");
}
