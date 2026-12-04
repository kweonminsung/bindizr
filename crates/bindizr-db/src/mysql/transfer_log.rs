use bindizr_core::model::transfer::{TransferLog, TransferLogWithZone, TransferResult};
use chrono::{DateTime, Utc};
use sqlx::{MySql, Pool, QueryBuilder};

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
    let mut connection = pool.acquire().await?;
    let mut query = QueryBuilder::<MySql>::new(
        r#"
        SELECT t.client_ip, t.zone_id, t.kind, t.result, t.transport, t.incremental, t.serial, t.created_at, t.error_code, z.name AS zone_name
        FROM transfer_log t
        INNER JOIN zones z ON z.id = t.zone_id
        "#,
    );
    push_filters(&mut query, filter);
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

    let logs = query
        .build_query_as::<TransferLogWithZone>()
        .fetch_all(&mut *connection)
        .await?;

    Ok(logs)
}

/// Count the rows `filter` selects, its paging aside.
pub(crate) async fn count_by_filter(
    pool: &Pool<MySql>,
    filter: &TransferLogFilter,
) -> Result<u64, DatabaseError> {
    let mut connection = pool.acquire().await?;
    let mut query = QueryBuilder::<MySql>::new(
        r#"
        SELECT COUNT(*)
        FROM transfer_log t
        INNER JOIN zones z ON z.id = t.zone_id
        "#,
    );
    push_filters(&mut query, filter);

    let count = query
        .build_query_scalar::<i64>()
        .fetch_one(&mut *connection)
        .await?;

    Ok(count as u64)
}

/// Add the same predicates to the listing and its count query.
fn push_filters(query: &mut QueryBuilder<MySql>, filter: &TransferLogFilter) {
    let result = filter.result.map(TransferResult::as_str);
    query
        .push(" WHERE (")
        .push_bind(&filter.zone_name)
        .push(" IS NULL OR z.name = ")
        .push_bind(&filter.zone_name)
        .push(") AND (")
        .push_bind(result)
        .push(" IS NULL OR t.result = ")
        .push_bind(result)
        .push(") AND (")
        .push_bind(filter.since)
        .push(" IS NULL OR t.created_at >= ")
        .push_bind(filter.since)
        .push(") AND (")
        .push_bind(filter.until)
        .push(" IS NULL OR t.created_at < ")
        .push_bind(filter.until)
        .push(")");

    match filter.client_ips.as_deref() {
        // An empty list explicitly selects no rows.
        Some([]) => {
            query.push(" AND 1 = 0");
        }
        Some(client_ips) => {
            query.push(" AND ");
            push_client_ips(query, client_ips);
        }
        None => {}
    }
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
