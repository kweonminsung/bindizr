use bindizr_core::dns::name::ZoneName;
use bindizr_core::model::transfer::TransferResult;
use sqlx::mysql::{MySqlConnectOptions, MySqlPoolOptions};
use sqlx::{Arguments, Execute};

use super::*;

/// Verify that both queries reject unencodable dates before acquiring a connection.
#[tokio::test]
async fn transfer_log_queries_return_encoding_errors_for_unrepresentable_dates() {
    let pool = MySqlPoolOptions::new().connect_lazy_with(MySqlConnectOptions::new());
    pool.close().await;

    for filter in [
        TransferLogFilter {
            since: Some(DateTime::<Utc>::MIN_UTC),
            ..Default::default()
        },
        TransferLogFilter {
            until: Some(DateTime::<Utc>::MAX_UTC),
            ..Default::default()
        },
    ] {
        let list_result = list_by_filter_with_zone(&pool, &filter).await;
        assert!(
            matches!(
                list_result,
                Err(DatabaseError::QueryFailed(sqlx::Error::Encode(_)))
            ),
            "list with {filter:?} returned {list_result:?}"
        );
        let count_result = count_by_filter(&pool, &filter).await;
        assert!(
            matches!(
                count_result,
                Err(DatabaseError::QueryFailed(sqlx::Error::Encode(_)))
            ),
            "count with {filter:?} returned {count_result:?}"
        );
    }
}

/// Verify that the query binds one argument for each supplied filter.
#[test]
fn query_with_filters_binds_only_supplied_filters() {
    for (filter, expected) in [
        (TransferLogFilter::default(), 0),
        (
            TransferLogFilter {
                since: Some(DateTime::UNIX_EPOCH),
                until: DateTime::from_timestamp(1, 0),
                client_ips: Some(vec!["192.0.2.1".to_string()]),
                ..Default::default()
            },
            3,
        ),
        (
            TransferLogFilter {
                until: DateTime::from_timestamp(1, 0),
                zone_name: Some(ZoneName::parse("example.test").unwrap()),
                result: Some(TransferResult::Ok),
                ..Default::default()
            },
            3,
        ),
    ] {
        let mut query = query_with_filters(
            "SELECT COUNT(*) FROM transfer_log t INNER JOIN zones z ON z.id = t.zone_id WHERE TRUE",
            &filter,
        )
        .unwrap();
        let placeholders = query.sql().as_str().matches('?').count();
        let arguments = query.build().take_arguments().unwrap().unwrap();

        assert_eq!(placeholders, expected, "filter {filter:?}");
        assert_eq!(arguments.len(), expected, "filter {filter:?}");
    }
}
