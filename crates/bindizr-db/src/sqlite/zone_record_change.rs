use bindizr_core::dns::Serial;
use bindizr_core::model::zone::ZoneId;
use bindizr_core::model::zone_record_change::ZoneRecordChange;
use chrono::{DateTime, Utc};
use sqlx::{AssertSqlSafe, Sqlite, Transaction};

use crate::error::DatabaseError;
use crate::sql;

/// Insert record changes in batches without returning their IDs.
pub(crate) async fn create_many_tx(
    tx: &mut Transaction<'_, Sqlite>,
    changes: &[ZoneRecordChange],
) -> Result<(), DatabaseError> {
    // One change row per record, so size it like the record insert:
    // 11 binds per row, leaving room under SQLite's 32766 bind-variable limit.
    const CHUNK: usize = 400;
    const ROW: &str = "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";

    for chunk_changes in changes.chunks(CHUNK) {
        let mut sql = "INSERT INTO zone_record_changes (zone_id, serial, operation, record_name, record_type, record_value, record_rdata, record_ttl, record_priority, derived, created_at) VALUES ".to_string();

        for i in 0..chunk_changes.len() {
            if i > 0 {
                sql.push(',');
            }
            sql.push_str(ROW);
        }

        let now = Utc::now();
        let mut query = sqlx::query(AssertSqlSafe(sql));

        for change in chunk_changes {
            query = query
                .bind(change.zone_id)
                .bind(change.serial)
                .bind(change.operation)
                .bind(&change.record_name)
                .bind(change.record_type)
                .bind(&change.record_value)
                .bind(&change.record_rdata)
                .bind(change.record_ttl)
                .bind(change.record_priority)
                .bind(change.record_type.is_derived())
                .bind(now);
        }

        query.execute(&mut **tx).await?;
    }

    Ok(())
}

/// Count the rows `list_between_serials_tx` would return, so a caller can weigh
/// the delta before loading it.
pub(crate) async fn count_between_serials_tx(
    tx: &mut Transaction<'_, Sqlite>,
    zone_id: ZoneId,
    from_serial: Serial,
    to_serial: Serial,
) -> Result<u64, DatabaseError> {
    let count = sqlx::query_scalar::<_, i64>(
        r#"
        SELECT COUNT(*)
        FROM zone_record_changes
        WHERE zone_id = ? AND ((serial > ? AND serial <= ?) OR (? > ? AND (serial > ? OR serial <= ?)))
        "#,
    )
    .bind(zone_id)
    .bind(from_serial)
    .bind(to_serial)
    .bind(from_serial)
    .bind(to_serial)
    .bind(from_serial)
    .bind(to_serial)
    .fetch_one(&mut **tx)
    .await?;

    sql::decode_count(count)
}

/// List record changes in `(from_serial, to_serial]` consistently with
/// mutations in the current transaction.
pub(crate) async fn list_between_serials_tx(
    tx: &mut Transaction<'_, Sqlite>,
    zone_id: ZoneId,
    from_serial: Serial,
    to_serial: Serial,
) -> Result<Vec<ZoneRecordChange>, DatabaseError> {
    let changes = sqlx::query_as::<_, ZoneRecordChange>(
        r#"
        SELECT zone_id, serial, operation, record_name, record_type, record_value, record_rdata, record_ttl, record_priority
        FROM zone_record_changes
        WHERE zone_id = ? AND ((serial > ? AND serial <= ?) OR (? > ? AND (serial > ? OR serial <= ?)))
        ORDER BY id
        "#,
    )
    .bind(zone_id)
    .bind(from_serial)
    .bind(to_serial)
    .bind(from_serial)
    .bind(to_serial)
    .bind(from_serial)
    .bind(to_serial)
    .fetch_all(&mut **tx)
    .await?;

    Ok(changes)
}

/// Prune expired whole serials, retaining a contiguous IXFR chain. Older
/// requests use AXFR; return the deleted row count.
pub(crate) async fn prune_by_zone_id_older_than_tx(
    tx: &mut Transaction<'_, Sqlite>,
    zone_id: ZoneId,
    cutoff: DateTime<Utc>,
) -> Result<u64, DatabaseError> {
    // Delete whole serials only, so the remaining IXFR steps stay complete.
    // SQLite sorts sqlx's RFC 3339 timestamp text chronologically.
    let result = sqlx::query(
        r#"
        DELETE FROM zone_record_changes
        WHERE zone_id = ?
          AND serial IN (
              SELECT serial FROM zone_record_changes WHERE zone_id = ?
              GROUP BY serial HAVING MAX(created_at) < ?
          )
        "#,
    )
    .bind(zone_id)
    .bind(zone_id)
    .bind(cutoff)
    .execute(&mut **tx)
    .await?;

    Ok(result.rows_affected())
}

/// Prune history outside the unambiguous RFC 1982 half-range behind the current serial.
pub(crate) async fn prune_by_zone_id_outside_serial_window_tx(
    tx: &mut Transaction<'_, Sqlite>,
    zone_id: ZoneId,
    current: Serial,
) -> Result<u64, DatabaseError> {
    let predicate = sql::zone_history::outside_serial_window_sql("?");
    let result = sqlx::query(AssertSqlSafe(format!(
        "DELETE FROM zone_record_changes WHERE zone_id = ? AND {predicate}"
    )))
    .bind(zone_id)
    .bind(current)
    .execute(&mut **tx)
    .await?;

    Ok(result.rows_affected())
}
