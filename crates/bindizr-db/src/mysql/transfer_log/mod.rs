use bindizr_core::model::transfer::{TransferLog, TransferLogWithZone};
use chrono::{DateTime, Utc};
use sqlx::{MySql, Pool, QueryBuilder, Transaction};

use crate::error::DatabaseError;
use crate::mysql::query;
use crate::sql;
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
        .push_bind(sql::limit(filter.limit))
        .push(" OFFSET ")
        .push_bind(sql::offset(filter.offset));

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

    let count = query.build_query_scalar::<i64>().fetch_one(pool).await?;
    sql::decode_count(count)
}

/// Build a listing or count query with the same transfer filters.
fn query_with_filters(
    select: &str,
    filter: &TransferLogFilter,
) -> Result<QueryBuilder<MySql>, DatabaseError> {
    let mut query = query::with_time_window(select, "t.created_at", filter.since, filter.until)?;

    if let Some(zone_name) = &filter.zone_name {
        query.push(" AND z.name = ").push_bind(zone_name);
    }
    if let Some(result) = filter.result {
        query.push(" AND t.result = ").push_bind(result.as_str());
    }

    if let Some(client_ips) = &filter.client_ips {
        query.push(" AND ");
        sql::push_in(&mut query, "t.client_ip", client_ips);
    }

    Ok(query)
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
    sql::push_in(&mut query, "t.client_ip", client_ips);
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
pub(crate) async fn prune_older_than_tx(
    tx: &mut Transaction<'_, MySql>,
    cutoff: DateTime<Utc>,
) -> Result<u64, DatabaseError> {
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
    .execute(&mut **tx)
    .await?;

    Ok(result.rows_affected())
}

#[cfg(test)]
mod tests;
