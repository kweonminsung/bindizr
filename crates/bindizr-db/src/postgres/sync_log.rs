use bindizr_core::dns::Serial;
use bindizr_core::dns::name::ZoneName;
use bindizr_core::model::secondary::SecondaryId;
use bindizr_core::model::sync::{
    SyncLog, SyncLogId, SyncLogState, SyncNotifyResult, SyncObservation,
};
use bindizr_core::model::zone::ZoneId;
use chrono::{DateTime, Utc};
use sqlx::{Pool, Postgres, QueryBuilder, Transaction};

use crate::error::DatabaseError;
use crate::sql;
use crate::sync_log::{ActiveObservation, SyncLogFilter};

/// Select the same visible logs for both the count and the page.
fn build_log_query(select: &'static str, filter: &SyncLogFilter) -> QueryBuilder<Postgres> {
    let mut query = QueryBuilder::new(select);
    query.push(
        " FROM sync_log l
         JOIN secondaries s ON s.id = l.secondary_id
         WHERE l.opened_at IS NOT NULL",
    );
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
    if let Some(since) = filter.since {
        query.push(" AND l.opened_at >= ").push_bind(since);
    }
    if let Some(until) = filter.until {
        query.push(" AND l.opened_at < ").push_bind(until);
    }
    if let Some(state) = filter.state {
        query.push(match state {
            SyncLogState::Open => " AND l.closed_at IS NULL",
            SyncLogState::Closed => " AND l.closed_at IS NOT NULL",
        });
    }
    query
}

/// Read the pending or confirmed observation under the target locks.
pub(crate) async fn get_by_zone_id_and_secondary_id_active_tx(
    tx: &mut Transaction<'_, Postgres>,
    zone_id: ZoneId,
    secondary_id: SecondaryId,
) -> Result<Option<ActiveObservation>, DatabaseError> {
    Ok(sqlx::query_as::<_, ActiveObservation>(
        r#"
        SELECT id, opened_at, round_serial, checked_at, status, expected_serial, visible_serial,
            error, first_abnormal_at, consecutive_failures
        FROM sync_log
        WHERE zone_id = $1 AND secondary_id = $2 AND closed_at IS NULL
        FOR UPDATE
        "#,
    )
    .bind(zone_id)
    .bind(secondary_id)
    .fetch_optional(&mut **tx)
    .await?)
}

/// Start tracking an abnormal observation, optionally confirming it immediately.
pub(crate) async fn create_tx(
    tx: &mut Transaction<'_, Postgres>,
    zone_id: ZoneId,
    secondary_id: SecondaryId,
    zone_name: &ZoneName,
    first_observed_at: DateTime<Utc>,
    observation: &SyncObservation,
    opened_at: Option<DateTime<Utc>>,
) -> Result<(), DatabaseError> {
    sqlx::query(
        r#"
        INSERT INTO sync_log (zone_id, secondary_id, zone_name, first_observed_at, first_abnormal_at,
            round_serial, checked_at, opened_at, status, expected_serial, visible_serial, error,
            consecutive_failures)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
        "#,
    )
    .bind(zone_id)
    .bind(secondary_id)
    .bind(zone_name)
    .bind(first_observed_at)
    .bind(first_observed_at)
    .bind(observation.round_serial)
    .bind(observation.checked_at)
    .bind(opened_at)
    .bind(observation.status.as_str())
    .bind(observation.expected_serial)
    .bind(observation.visible_serial)
    .bind(&observation.error)
    .bind(observation.consecutive_failures)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Advance an uninterrupted observation, promoting a candidate in place.
pub(crate) async fn update_tx(
    tx: &mut Transaction<'_, Postgres>,
    sync_log_id: SyncLogId,
    observation: &SyncObservation,
    opened_at: Option<DateTime<Utc>>,
) -> Result<(), DatabaseError> {
    sqlx::query(
        r#"
        UPDATE sync_log
        SET first_observed_at = CASE WHEN opened_at IS NULL THEN $1 ELSE first_observed_at END,
            opened_at = COALESCE(opened_at, $2),
            first_abnormal_at = $3, round_serial = $4, checked_at = $5, consecutive_failures = $6,
            status = $7, expected_serial = $8, visible_serial = $9, error = $10
        WHERE id = $11 AND closed_at IS NULL
        "#,
    )
    .bind(observation.first_abnormal_at)
    .bind(opened_at)
    .bind(observation.first_abnormal_at)
    .bind(observation.round_serial)
    .bind(observation.checked_at)
    .bind(observation.consecutive_failures)
    .bind(observation.status.as_str())
    .bind(observation.expected_serial)
    .bind(observation.visible_serial)
    .bind(&observation.error)
    .bind(sync_log_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Discard a candidate when the target recovers before confirmation.
pub(crate) async fn delete_candidate_tx(
    tx: &mut Transaction<'_, Postgres>,
    sync_log_id: SyncLogId,
) -> Result<(), DatabaseError> {
    sqlx::query("DELETE FROM sync_log WHERE id = $1 AND opened_at IS NULL")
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
        WHERE id = $3 AND closed_at IS NULL AND opened_at IS NOT NULL
        "#,
    )
    .bind(closed_at)
    .bind(recovered_serial)
    .bind(sync_log_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Delete unconfirmed observations for the zone.
pub(crate) async fn delete_many_by_zone_id_unconfirmed_tx(
    tx: &mut Transaction<'_, Postgres>,
    zone_id: ZoneId,
) -> Result<(), DatabaseError> {
    sqlx::query("DELETE FROM sync_log WHERE zone_id = $1 AND opened_at IS NULL")
        .bind(zone_id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Mark the zone's open incidents as withdrawn.
pub(crate) async fn update_closure_by_zone_id_tx(
    tx: &mut Transaction<'_, Postgres>,
    zone_id: ZoneId,
    closed_at: DateTime<Utc>,
) -> Result<(), DatabaseError> {
    sqlx::query(
        r#"
        UPDATE sync_log
        SET closed_at = $1, close_reason = 'withdrawn'
        WHERE zone_id = $2 AND closed_at IS NULL AND opened_at IS NOT NULL
        "#,
    )
    .bind(closed_at)
    .bind(zone_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Delete unconfirmed observations for the secondary.
pub(crate) async fn delete_many_by_secondary_id_unconfirmed_tx(
    tx: &mut Transaction<'_, Postgres>,
    secondary_id: SecondaryId,
) -> Result<(), DatabaseError> {
    sqlx::query("DELETE FROM sync_log WHERE secondary_id = $1 AND opened_at IS NULL")
        .bind(secondary_id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Mark the secondary's open incidents as withdrawn.
pub(crate) async fn update_closure_by_secondary_id_tx(
    tx: &mut Transaction<'_, Postgres>,
    secondary_id: SecondaryId,
    closed_at: DateTime<Utc>,
) -> Result<(), DatabaseError> {
    sqlx::query(
        r#"
        UPDATE sync_log
        SET closed_at = $1, close_reason = 'withdrawn'
        WHERE secondary_id = $2 AND closed_at IS NULL AND opened_at IS NOT NULL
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
        WHERE id = $2 AND closed_at IS NULL AND opened_at IS NOT NULL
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
        r#"UPDATE sync_log SET notify_result = $1, notify_error = $2 WHERE id = $3 AND notified_at = $4"#,
    )
    .bind(notify_result.as_str())
    .bind(notify_error)
    .bind(sync_log_id)
    .bind(notified_at)
    .execute(pool)
    .await?;
    Ok(())
}

/// Remove only closed incidents older than the cutoff.
pub(crate) async fn prune_older_than_tx(
    tx: &mut Transaction<'_, Postgres>,
    cutoff: DateTime<Utc>,
) -> Result<u64, DatabaseError> {
    Ok(sqlx::query(r#"DELETE FROM sync_log WHERE closed_at < $1"#)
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
        "SELECT l.id, l.zone_name, s.name AS secondary_name, l.first_observed_at, l.opened_at,
             l.status, l.expected_serial, l.visible_serial, l.error, l.notified_at, l.notify_result, l.notify_error,
             l.closed_at, l.close_reason, l.recovered_serial",
        filter,
    );
    query
        .push(" ORDER BY l.opened_at DESC, l.id DESC LIMIT ")
        .push_bind(sql::limit(filter.limit))
        .push(" OFFSET ")
        .push_bind(sql::offset(filter.offset));

    Ok(query.build_query_as().fetch_all(pool).await?)
}

/// Count matching incidents within the caller’s readable zones.
pub(crate) async fn count_by_filter(
    pool: &Pool<Postgres>,
    filter: &SyncLogFilter,
) -> Result<u64, DatabaseError> {
    let count = build_log_query("SELECT COUNT(*)", filter)
        .build_query_scalar::<i64>()
        .fetch_one(pool)
        .await?;
    Ok(count as u64)
}

/// Count ongoing synchronization incidents.
pub(crate) async fn count_open(pool: &Pool<Postgres>) -> Result<i64, DatabaseError> {
    Ok(sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM sync_log WHERE closed_at IS NULL AND opened_at IS NOT NULL",
    )
    .fetch_one(pool)
    .await?)
}
