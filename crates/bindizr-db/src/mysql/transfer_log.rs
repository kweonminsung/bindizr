use bindizr_core::model::transfer::{TransferLog, TransferLogWithZone};
use chrono::{DateTime, Utc};
use sqlx::mysql::MySqlArguments;
use sqlx::{Arguments, MySql, Pool, QueryBuilder};

use crate::error::DatabaseError;
use crate::transfer_log::TransferLogFilter;

/// Append a transfer log row.
pub(crate) async fn create(pool: &Pool<MySql>, log: TransferLog) -> Result<(), DatabaseError> {
    let mut connection = pool.acquire().await?;

    sqlx::query(
        r#"
        INSERT INTO transfer_log (client_ip, zone_id, kind, result, transport, incremental, serial, created_at, error_code)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        "#,
    )
    .bind(&log.client_ip)
    .bind(log.zone_id)
    .bind(log.kind.as_str())
    .bind(log.result.as_str())
    .bind(log.transport.as_str())
    .bind(log.incremental)
    .bind(log.serial)
    .bind(log.created_at)
    .bind(&log.error_code)
    .execute(&mut *connection)
    .await?;

    Ok(())
}

/// List the rows `filter` selects, in its order, with zone names.
pub(crate) async fn list_by_filter_with_zone(
    pool: &Pool<MySql>,
    filter: &TransferLogFilter,
) -> Result<Vec<TransferLogWithZone>, DatabaseError> {
    let mut query = query_with_filters(
        r#"
        SELECT t.client_ip, t.zone_id, t.kind, t.result, t.transport, t.incremental, t.serial, t.created_at, t.error_code, z.name AS zone_name
        FROM transfer_log t
        INNER JOIN zones z ON z.id = t.zone_id
        WHERE TRUE
        "#,
        filter,
    )?;
    query
        .push(" ")
        .push(filter.sort.order_by_sql(filter.order))
        .push(" LIMIT ")
        .push_bind(filter.limit.map_or(i64::MAX, i64::from))
        .push(" OFFSET ")
        .push_bind(
            filter
                .offset
                .map_or(0, |offset| i64::try_from(offset).unwrap_or(i64::MAX)),
        );

    Ok(query.build_query_as().fetch_all(pool).await?)
}

/// Count the rows `filter` selects, its paging aside.
pub(crate) async fn count_by_filter(
    pool: &Pool<MySql>,
    filter: &TransferLogFilter,
) -> Result<u64, DatabaseError> {
    let mut query = query_with_filters(
        r#"
        SELECT COUNT(*)
        FROM transfer_log t
        INNER JOIN zones z ON z.id = t.zone_id
        WHERE TRUE
        "#,
        filter,
    )?;

    Ok(query.build_query_scalar::<i64>().fetch_one(pool).await? as u64)
}

/// Build a listing or count query with the same transfer filters.
fn query_with_filters(
    select: &str,
    filter: &TransferLogFilter,
) -> Result<QueryBuilder<MySql>, DatabaseError> {
    let mut sql = select.to_owned();
    let mut arguments = MySqlArguments::default();
    // MySQL timestamp encoding can fail, and push_bind would panic on that error.
    for (bound, predicate) in [
        (filter.since, " AND t.created_at >= ?"),
        (filter.until, " AND t.created_at < ?"),
    ] {
        if let Some(bound) = bound {
            arguments.add(bound).map_err(sqlx::Error::Encode)?;
            sql.push_str(predicate);
        }
    }
    let mut query = QueryBuilder::<MySql>::with_arguments(sql, arguments);

    if let Some(zone_name) = &filter.zone_name {
        query.push(" AND z.name = ").push_bind(zone_name);
    }
    if let Some(result) = filter.result {
        query.push(" AND t.result = ").push_bind(result.as_str());
    }

    match filter.client_ips.as_deref() {
        // An empty list explicitly selects no rows.
        Some([]) => {
            query.push(" AND 1 = 0");
        }
        Some(client_ips) => {
            query.push(" AND ");
            push_client_ips(&mut query, client_ips);
        }
        None => {}
    }

    Ok(query)
}

/// Match a nonempty list of client addresses.
fn push_client_ips(query: &mut QueryBuilder<MySql>, client_ips: &[String]) {
    query.push("t.client_ip IN (");
    let mut addresses = query.separated(", ");
    for client_ip in client_ips {
        addresses.push_bind(client_ip);
    }
    query.push(")");
}

/// List the newest row of each zone any of `client_ips` asked for, with
/// zone names: newest by `created_at`, then id, as the listings sort.
pub(crate) async fn list_by_client_ips_with_zone_latest_per_zone(
    pool: &Pool<MySql>,
    client_ips: &[String],
) -> Result<Vec<TransferLogWithZone>, DatabaseError> {
    if client_ips.is_empty() {
        return Ok(Vec::new());
    }

    let mut connection = pool.acquire().await?;
    let mut query = QueryBuilder::<MySql>::new(
        r#"
        SELECT client_ip, zone_id, kind, result, transport, incremental, serial, created_at, error_code, zone_name
        FROM (
            SELECT t.client_ip, t.zone_id, t.kind, t.result, t.transport, t.incremental, t.serial, t.created_at, t.error_code, z.name AS zone_name, t.id,
                ROW_NUMBER() OVER (PARTITION BY t.zone_id ORDER BY t.created_at DESC, t.id DESC) AS recency
            FROM transfer_log t
            INNER JOIN zones z ON z.id = t.zone_id
            WHERE "#,
    );
    push_client_ips(&mut query, client_ips);
    query.push(
        r#"
        ) latest
        WHERE recency = 1
        ORDER BY created_at DESC, id DESC
        "#,
    );

    let logs = query
        .build_query_as::<TransferLogWithZone>()
        .fetch_all(&mut *connection)
        .await?;

    Ok(logs)
}

/// Prune the rows answered before `cutoff`, returning how many. The newest row
/// of each client address and zone stays whatever its age: it is the last
/// transfer the status reports read.
pub(crate) async fn prune_older_than(
    pool: &Pool<MySql>,
    cutoff: DateTime<Utc>,
) -> Result<u64, DatabaseError> {
    let mut connection = pool.acquire().await?;

    // MySQL requires a derived table when DELETE reads its own table; the
    // window keeps it from being merged back into the statement.
    let result = sqlx::query(
        r#"
        DELETE FROM transfer_log
        WHERE created_at < ?
          AND id NOT IN (
              SELECT id FROM (
                  SELECT id, ROW_NUMBER() OVER (
                      PARTITION BY client_ip, zone_id ORDER BY created_at DESC, id DESC
                  ) AS recency
                  FROM transfer_log
              ) AS newest
              WHERE recency = 1
          )
        "#,
    )
    .bind(cutoff)
    .execute(&mut *connection)
    .await?;

    Ok(result.rows_affected())
}

#[cfg(test)]
mod tests {
    use bindizr_core::dns::name::ZoneName;
    use bindizr_core::model::transfer::TransferResult;
    use sqlx::Execute;
    use sqlx::mysql::{MySqlConnectOptions, MySqlPoolOptions};

    use super::*;

    /// Verify that both queries reject unencodable dates before acquiring a connection.
    #[tokio::test]
    async fn transfer_log_queries_return_encoding_errors_for_unrepresentable_dates() {
        let pool = MySqlPoolOptions::new().connect_lazy_with(MySqlConnectOptions::new());
        pool.close().await;

        for filter in [
            TransferLogFilter {
                since: Some(DateTime::<Utc>::MIN_UTC),
                ..TransferLogFilter::default()
            },
            TransferLogFilter {
                until: Some(DateTime::<Utc>::MAX_UTC),
                ..TransferLogFilter::default()
            },
        ] {
            let rows = list_by_filter_with_zone(&pool, &filter).await;
            assert!(
                matches!(
                    rows,
                    Err(DatabaseError::QueryFailed(sqlx::Error::Encode(_)))
                ),
                "list with {filter:?} returned {rows:?}"
            );
            let count = count_by_filter(&pool, &filter).await;
            assert!(
                matches!(
                    count,
                    Err(DatabaseError::QueryFailed(sqlx::Error::Encode(_)))
                ),
                "count with {filter:?} returned {count:?}"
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
                    ..TransferLogFilter::default()
                },
                3,
            ),
            (
                TransferLogFilter {
                    until: DateTime::from_timestamp(1, 0),
                    zone_name: Some(ZoneName::parse("example.test").unwrap()),
                    result: Some(TransferResult::Ok),
                    ..TransferLogFilter::default()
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
}
