use bindizr_core::model::activity_log::ActivityLog;
use bindizr_core::model::change::ChangeActor;
use chrono::{DateTime, Utc};
use sqlx::mysql::MySqlArguments;
use sqlx::{Arguments, MySql, Pool, QueryBuilder, Transaction};

use crate::activity_log::ActivityLogFilter;
use crate::error::DatabaseError;

/// Insert one activity log row, assigning its id in the caller's transaction.
pub(crate) async fn create_tx(
    tx: &mut Transaction<'_, MySql>,
    log: &ActivityLog,
) -> Result<(), DatabaseError> {
    create_many_tx(tx, std::slice::from_ref(log)).await
}

/// Insert the batch in input order.
pub(crate) async fn create_many_tx(
    tx: &mut Transaction<'_, MySql>,
    logs: &[ActivityLog],
) -> Result<(), DatabaseError> {
    // Bound each statement to 6000 parameters.
    const CHUNK: usize = 500;

    for chunk in logs.chunks(CHUNK) {
        let mut builder = QueryBuilder::<MySql>::new(
            r#"
            INSERT INTO activity_log (
                operation, result, target_name, zone_name, record_id,
                record_name, record_type, source, actor_kind, actor_name, created_at, detail
            )
            "#,
        );
        builder.push_values(chunk, |mut row, _| {
            row.push("?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?");
        });

        let mut query = sqlx::query(builder.sql());
        for log in chunk {
            let (actor_kind, actor_name) = log.actor.as_ref().map(ChangeActor::as_columns).unzip();
            query = query
                .bind(log.operation.as_str())
                .bind(log.result.as_str())
                .bind(&log.target.name)
                .bind(&log.target.zone_name)
                .bind(log.target.record_id)
                .bind(&log.target.record_name)
                .bind(&log.target.record_type)
                .bind(log.source.as_str())
                .bind(actor_kind)
                .bind(actor_name)
                .bind(log.created_at)
                .bind(&log.detail);
        }

        query.execute(&mut **tx).await?;
    }

    Ok(())
}

/// List activity rows matching the filter, using the requested order.
pub(crate) async fn list_by_filter(
    pool: &Pool<MySql>,
    filter: &ActivityLogFilter,
) -> Result<Vec<ActivityLog>, DatabaseError> {
    let mut query = query_with_filters(
        r#"
        SELECT id, operation, result, target_name, zone_name, record_id,
               record_name, record_type, source, actor_kind, actor_name,
               created_at, detail
        FROM activity_log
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

/// Count all matches without paging.
pub(crate) async fn count_by_filter(
    pool: &Pool<MySql>,
    filter: &ActivityLogFilter,
) -> Result<u64, DatabaseError> {
    let mut query = query_with_filters("SELECT COUNT(*) FROM activity_log WHERE TRUE", filter)?;
    Ok(query.build_query_scalar::<i64>().fetch_one(pool).await? as u64)
}

/// Build a listing or count query with the same activity filters.
fn query_with_filters(
    select: &str,
    filter: &ActivityLogFilter,
) -> Result<QueryBuilder<MySql>, DatabaseError> {
    let mut sql = select.to_owned();
    let mut arguments = MySqlArguments::default();
    // MySQL timestamp encoding can fail, and push_bind would panic on that error.
    for (bound, predicate) in [
        (filter.since, " AND created_at >= ?"),
        (filter.until, " AND created_at < ?"),
    ] {
        if let Some(bound) = bound {
            arguments.add(bound).map_err(sqlx::Error::Encode)?;
            sql.push_str(predicate);
        }
    }
    let mut query = QueryBuilder::<MySql>::with_arguments(sql, arguments);

    if let Some(entity) = &filter.entity {
        let prefix = format!("{entity}.");
        query
            .push(" AND SUBSTR(operation, 1, ")
            .push_bind(i32::try_from(prefix.len()).unwrap_or(i32::MAX))
            .push(") = ")
            .push_bind(prefix);
    }
    if let Some(operation) = filter.operation {
        query
            .push(" AND operation = ")
            .push_bind(operation.as_str());
    }
    if let Some(result) = filter.result {
        query.push(" AND result = ").push_bind(result.as_str());
    }
    if let Some(name) = &filter.name {
        query
            .push(" AND (target_name = ")
            .push_bind(name)
            .push(" OR zone_name = ")
            .push_bind(name)
            .push(")");
    }
    if let Some(zone_name) = &filter.zone_name {
        query.push(" AND zone_name = ").push_bind(zone_name);
    }
    if let Some(record_name) = &filter.record_name {
        query.push(" AND record_name = ").push_bind(record_name);
    }
    if let Some(record_type) = &filter.record_type {
        query.push(" AND record_type = ").push_bind(record_type);
    }

    Ok(query)
}

/// Prune activity log rows before the cutoff.
pub(crate) async fn prune_older_than(
    pool: &Pool<MySql>,
    cutoff: DateTime<Utc>,
) -> Result<u64, DatabaseError> {
    let result = sqlx::query("DELETE FROM activity_log WHERE created_at < ?")
        .bind(cutoff)
        .execute(pool)
        .await?;

    Ok(result.rows_affected())
}

#[cfg(test)]
mod tests {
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
                ..ActivityLogFilter::default()
            },
            ActivityLogFilter {
                until: Some(DateTime::<Utc>::MAX_UTC),
                ..ActivityLogFilter::default()
            },
        ] {
            let rows = list_by_filter(&pool, &filter).await;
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
}
