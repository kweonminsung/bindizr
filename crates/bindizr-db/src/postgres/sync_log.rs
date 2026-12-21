use bindizr_core::dns::Serial;
use bindizr_core::model::secondary::SecondaryId;
use bindizr_core::model::sync::{SyncLog, SyncLogId, SyncNotifyResult};
use bindizr_core::model::zone::ZoneId;
use chrono::{DateTime, Utc};
use sqlx::{Pool, Postgres, QueryBuilder, Transaction};

use crate::error::DatabaseError;
use crate::sql;
use crate::sync_log::{ActiveObservation, NewSyncLog, SyncLogFilter};

/// Apply the same restrictions to the count and page.
fn build_log_query(select: &'static str, filter: &SyncLogFilter) -> QueryBuilder<Postgres> {
    let mut query = QueryBuilder::new(select);
    if let Some(since) = filter.since {
        query.push(" AND l.checked_at >= ").push_bind(since);
    }
    if let Some(until) = filter.until {
        query.push(" AND l.checked_at < ").push_bind(until);
    }
    if let Some(role_id) = filter.scope_role_id {
        query
            .push(
                " AND EXISTS (
                SELECT 1 FROM role_grants g
                WHERE (g.zone_id IS NULL OR g.zone_id = l.zone_id)
                  AND position(',zone:read,' in ',' || g.actions || ',') > 0
                  AND g.role_id = ",
            )
            .push_bind(role_id)
            .push(")");
    }
    if let Some(zone_name) = &filter.zone_name {
        query.push(" AND l.zone_name = ").push_bind(zone_name);
    }
    if let Some(secondary_name) = &filter.secondary_name {
        query.push(" AND s.name = ").push_bind(secondary_name);
    }
    if let Some(status) = filter.status {
        query.push(" AND l.status = ").push_bind(status.as_str());
    }
    query
}

/// Read the active abnormal check under the target locks.
pub(crate) async fn get_by_zone_id_and_secondary_id_active_tx(
    tx: &mut Transaction<'_, Postgres>,
    zone_id: ZoneId,
    secondary_id: SecondaryId,
) -> Result<Option<ActiveObservation>, DatabaseError> {
    Ok(sqlx::query_as::<_, ActiveObservation>(
        r#"
        SELECT id, COALESCE(incident_id, CASE WHEN confirmed THEN id END) AS incident_id,
            round_serial, checked_at, status, expected_serial, visible_serial, error,
            first_abnormal_at, consecutive_failures
        FROM sync_log
        WHERE zone_id = $1 AND secondary_id = $2 AND active
        FOR UPDATE
        "#,
    )
    .bind(zone_id)
    .bind(secondary_id)
    .fetch_optional(&mut **tx)
    .await?)
}

/// Append one completed check.
pub(crate) async fn create_tx(
    tx: &mut Transaction<'_, Postgres>,
    log: &NewSyncLog<'_>,
) -> Result<(), DatabaseError> {
    sqlx::query(
        r#"
        INSERT INTO sync_log (zone_id, secondary_id, zone_name, address, round_serial, checked_at,
            status, expected_serial, visible_serial, error, first_abnormal_at, consecutive_failures,
            active, confirmed, incident_id)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
        "#,
    )
    .bind(log.zone_id)
    .bind(log.secondary_id)
    .bind(log.zone_name)
    .bind(log.address)
    .bind(log.observation.round_serial)
    .bind(log.observation.checked_at)
    .bind(log.observation.status.as_str())
    .bind(log.observation.expected_serial)
    .bind(log.observation.visible_serial)
    .bind(&log.observation.error)
    .bind(log.observation.first_abnormal_at)
    .bind(log.observation.consecutive_failures)
    .bind(log.active)
    .bind(log.confirmed)
    .bind(log.incident_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Clear the active marker when a later check supersedes this one.
pub(crate) async fn update_active_tx(
    tx: &mut Transaction<'_, Postgres>,
    sync_log_id: SyncLogId,
) -> Result<(), DatabaseError> {
    sqlx::query("UPDATE sync_log SET active = FALSE WHERE id = $1")
        .bind(sync_log_id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Close the incident after a matching authoritative SOA response.
pub(crate) async fn update_recovery_tx(
    tx: &mut Transaction<'_, Postgres>,
    sync_log_id: SyncLogId,
    closed_at: DateTime<Utc>,
    recovered_serial: Serial,
) -> Result<(), DatabaseError> {
    sqlx::query(
        r#"
        UPDATE sync_log
        SET closed_at = $1, close_reason = 'recovered', recovered_serial = $2
        WHERE id = $3 AND confirmed AND closed_at IS NULL
        "#,
    )
    .bind(closed_at)
    .bind(recovered_serial)
    .bind(sync_log_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Withdraw the zone's open incidents and clear its active checks.
pub(crate) async fn update_withdrawal_by_zone_id_tx(
    tx: &mut Transaction<'_, Postgres>,
    zone_id: ZoneId,
    closed_at: DateTime<Utc>,
) -> Result<(), DatabaseError> {
    sqlx::query(
        r#"
        UPDATE sync_log
        SET close_reason = CASE WHEN confirmed AND closed_at IS NULL THEN 'withdrawn' ELSE close_reason END,
            closed_at = CASE WHEN confirmed AND closed_at IS NULL THEN $1 ELSE closed_at END,
            active = FALSE
        WHERE zone_id = $2 AND (active OR (confirmed AND closed_at IS NULL))
        "#,
    )
    .bind(closed_at)
    .bind(zone_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Withdraw the secondary's open incidents and clear its active checks.
pub(crate) async fn update_withdrawal_by_secondary_id_tx(
    tx: &mut Transaction<'_, Postgres>,
    secondary_id: SecondaryId,
    closed_at: DateTime<Utc>,
) -> Result<(), DatabaseError> {
    sqlx::query(
        r#"
        UPDATE sync_log
        SET close_reason = CASE WHEN confirmed AND closed_at IS NULL THEN 'withdrawn' ELSE close_reason END,
            closed_at = CASE WHEN confirmed AND closed_at IS NULL THEN $1 ELSE closed_at END,
            active = FALSE
        WHERE secondary_id = $2 AND (active OR (confirmed AND closed_at IS NULL))
        "#,
    )
    .bind(closed_at)
    .bind(secondary_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Reserve a NOTIFY attempt before sending any packets.
pub(crate) async fn update_notify_attempt_tx(
    tx: &mut Transaction<'_, Postgres>,
    sync_log_id: SyncLogId,
    notified_at: DateTime<Utc>,
) -> Result<bool, DatabaseError> {
    let saved = sqlx::query(
        r#"
        UPDATE sync_log
        SET notified_at = $1, notify_result = 'pending', notify_error = NULL
        WHERE id = $2 AND confirmed AND closed_at IS NULL
        "#,
    )
    .bind(notified_at)
    .bind(sync_log_id)
    .execute(&mut **tx)
    .await?;
    Ok(saved.rows_affected() == 1)
}

/// Record only the result of the most recently reserved attempt.
pub(crate) async fn update_notify_result(
    pool: &Pool<Postgres>,
    sync_log_id: SyncLogId,
    notified_at: DateTime<Utc>,
    notify_result: SyncNotifyResult,
    notify_error: Option<&str>,
) -> Result<(), DatabaseError> {
    sqlx::query(
        r#"UPDATE sync_log SET notify_result = $1, notify_error = $2 WHERE id = $3 AND confirmed AND notified_at = $4"#,
    )
    .bind(notify_result.as_str())
    .bind(notify_error)
    .bind(sync_log_id)
    .bind(notified_at)
    .execute(pool)
    .await?;
    Ok(())
}

/// Remove old checks while retaining active checks and open incidents.
pub(crate) async fn prune_older_than_tx(
    tx: &mut Transaction<'_, Postgres>,
    cutoff: DateTime<Utc>,
) -> Result<u64, DatabaseError> {
    Ok(sqlx::query(
        r#"
        DELETE FROM sync_log
        WHERE NOT active
          AND ((NOT confirmed AND checked_at < $1) OR (confirmed AND closed_at < $1))
        "#,
    )
    .bind(cutoff)
    .execute(&mut **tx)
    .await?
    .rows_affected())
}

/// List the selected page with its secondary names.
pub(crate) async fn list_by_filter_with_secondary(
    pool: &Pool<Postgres>,
    filter: &SyncLogFilter,
) -> Result<Vec<SyncLog>, DatabaseError> {
    let mut query = build_log_query(
        "SELECT l.id, l.zone_name, s.name AS secondary_name, l.address, l.checked_at,
             l.status, l.expected_serial, l.visible_serial, l.error, l.active,
             i.id AS incident_id, i.first_abnormal_at AS first_observed_at, i.checked_at AS opened_at,
             i.notified_at, i.notify_result, i.notify_error, i.closed_at, i.close_reason, i.recovered_serial
         FROM sync_log l
         JOIN secondaries s ON s.id = l.secondary_id
         LEFT JOIN sync_log i
                ON i.id = COALESCE(l.incident_id, CASE WHEN l.confirmed THEN l.id END)
               AND i.confirmed AND i.zone_id = l.zone_id AND i.secondary_id = l.secondary_id
         WHERE TRUE",
        filter,
    );
    query
        .push(" ORDER BY l.checked_at DESC, l.id DESC LIMIT ")
        .push_bind(sql::limit(filter.limit))
        .push(" OFFSET ")
        .push_bind(sql::offset(filter.offset));

    Ok(query.build_query_as().fetch_all(pool).await?)
}

/// Count matching entries within the caller's readable zones.
pub(crate) async fn count_by_filter(
    pool: &Pool<Postgres>,
    filter: &SyncLogFilter,
) -> Result<u64, DatabaseError> {
    let count = build_log_query(
        "SELECT COUNT(*) FROM sync_log l JOIN secondaries s ON s.id = l.secondary_id WHERE TRUE",
        filter,
    )
    .build_query_scalar::<i64>()
    .fetch_one(pool)
    .await?;
    sql::decode_count(count)
}

/// Count ongoing synchronization incidents.
pub(crate) async fn count_open(pool: &Pool<Postgres>) -> Result<i64, DatabaseError> {
    Ok(sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM sync_log WHERE confirmed AND closed_at IS NULL",
    )
    .fetch_one(pool)
    .await?)
}
