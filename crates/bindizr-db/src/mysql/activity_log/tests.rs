use sqlx::mysql::{MySqlConnectOptions, MySqlPoolOptions};

use super::*;

/// Verify that both queries return errors for dates the MySQL driver cannot encode.
#[tokio::test]
async fn activity_log_queries_return_encoding_errors_for_unrepresentable_dates() {
    let pool = MySqlPoolOptions::new().connect_lazy_with(MySqlConnectOptions::new());
    pool.close().await;

    for filter in [
        ActivityLogFilter {
            since: Some(DateTime::<Utc>::MIN_UTC),
            ..Default::default()
        },
        ActivityLogFilter {
            until: Some(DateTime::<Utc>::MAX_UTC),
            ..Default::default()
        },
    ] {
        let list_result = list_by_filter(&pool, &filter).await;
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
