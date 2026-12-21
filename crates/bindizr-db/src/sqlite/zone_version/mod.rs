use bindizr_core::dns::Serial;
use bindizr_core::model::change::ChangeActor;
use bindizr_core::model::zone::ZoneId;
use bindizr_core::model::zone_version::{VersionFilter, ZoneVersion};
use chrono::{DateTime, Utc};
use sqlx::{AssertSqlSafe, Pool, Sqlite, Transaction};

use crate::error::DatabaseError;
use crate::sql;

/// Insert or update a zone version in the current transaction.
pub(crate) async fn upsert_tx(
    tx: &mut Transaction<'_, Sqlite>,
    version: ZoneVersion,
) -> Result<(), DatabaseError> {
    let (actor_kind, actor_name) = version.actor.as_ref().map(ChangeActor::as_columns).unzip();

    sqlx::query(
        r#"
        INSERT INTO zone_versions (zone_id, serial, mname, rname, default_ttl, refresh, retry, expire, minimum_ttl, source, actor_kind, actor_name, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(zone_id, serial)
        DO UPDATE SET
            mname = excluded.mname,
            rname = excluded.rname,
            default_ttl = excluded.default_ttl,
            refresh = excluded.refresh,
            retry = excluded.retry,
            expire = excluded.expire,
            minimum_ttl = excluded.minimum_ttl,
            source = excluded.source,
            actor_kind = excluded.actor_kind,
            actor_name = excluded.actor_name
        "#,
    )
    .bind(version.zone_id)
    .bind(version.serial)
    .bind(&version.mname)
    .bind(&version.rname)
    .bind(version.default_ttl)
    .bind(version.refresh)
    .bind(version.retry)
    .bind(version.expire)
    .bind(version.minimum_ttl)
    .bind(version.source.as_str())
    .bind(actor_kind)
    .bind(actor_name)
    .bind(Utc::now())
    .execute(&mut **tx)
    .await?;

    Ok(())
}

/// List the versions with serial in the closed interval `[from_serial,
/// to_serial]`; IXFR needs both endpoint SOAs. Record changes use the
/// half-open range.
pub(crate) async fn list_in_serial_range_tx(
    tx: &mut Transaction<'_, Sqlite>,
    zone_id: ZoneId,
    from_serial: Serial,
    to_serial: Serial,
) -> Result<Vec<ZoneVersion>, DatabaseError> {
    let versions = sqlx::query_as::<_, ZoneVersion>(
        r#"
        SELECT id, zone_id, serial, mname, rname, default_ttl, refresh, retry, expire, minimum_ttl, source, actor_kind, actor_name, created_at
        FROM zone_versions
        WHERE zone_id = ? AND ((serial >= ? AND serial <= ?) OR (? > ? AND (serial >= ? OR serial <= ?)))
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

    Ok(versions)
}

/// List the versions of a zone that `filter` covers, newest version first,
/// paginated; the current serial is always listed.
pub(crate) async fn list_by_filter(
    pool: &Pool<Sqlite>,
    zone_id: ZoneId,
    filter: VersionFilter,
    limit: Option<u32>,
    offset: Option<u64>,
) -> Result<Vec<ZoneVersion>, DatabaseError> {
    let mut connection = pool.acquire().await?;

    let predicate = sql::zone_history::version_filter_sql(filter);
    let versions = sqlx::query_as::<_, ZoneVersion>(AssertSqlSafe(format!(
        r#"
        SELECT v.id, v.zone_id, v.serial, v.mname, v.rname, v.default_ttl, v.refresh, v.retry,
               v.expire, v.minimum_ttl, v.source, v.actor_kind, v.actor_name, v.created_at
        FROM zone_versions v
        INNER JOIN zones z ON z.id = v.zone_id
        WHERE v.zone_id = ?{predicate}
        ORDER BY v.created_at DESC, v.id DESC
        LIMIT ? OFFSET ?
        "#
    )))
    .bind(zone_id)
    .bind(sql::limit(limit))
    .bind(sql::offset(offset))
    .fetch_all(&mut *connection)
    .await?;

    Ok(versions)
}

/// Count the versions a zone holds, in the current transaction.
pub(crate) async fn count_tx(
    tx: &mut Transaction<'_, Sqlite>,
    zone_id: ZoneId,
) -> Result<u64, DatabaseError> {
    let count =
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM zone_versions WHERE zone_id = ?")
            .bind(zone_id)
            .fetch_one(&mut **tx)
            .await?;

    sql::decode_count(count)
}

/// Count the versions of a zone that `filter` covers.
pub(crate) async fn count_by_filter(
    pool: &Pool<Sqlite>,
    zone_id: ZoneId,
    filter: VersionFilter,
) -> Result<u64, DatabaseError> {
    let mut connection = pool.acquire().await?;

    let predicate = sql::zone_history::version_filter_sql(filter);
    let count = sqlx::query_scalar::<_, i64>(AssertSqlSafe(format!(
        r#"
        SELECT COUNT(*)
        FROM zone_versions v
        INNER JOIN zones z ON z.id = v.zone_id
        WHERE v.zone_id = ?{predicate}
        "#
    )))
    .bind(zone_id)
    .fetch_one(&mut *connection)
    .await?;

    sql::decode_count(count)
}

/// Get a zone version by serial consistently with mutations in the current
/// transaction.
pub(crate) async fn get_by_serial_tx(
    tx: &mut Transaction<'_, Sqlite>,
    zone_id: ZoneId,
    serial: Serial,
) -> Result<Option<ZoneVersion>, DatabaseError> {
    let version = sqlx::query_as::<_, ZoneVersion>(
        r#"
        SELECT id, zone_id, serial, mname, rname, default_ttl, refresh, retry, expire, minimum_ttl, source, actor_kind, actor_name, created_at
        FROM zone_versions
        WHERE zone_id = ? AND serial = ?
        "#,
    )
    .bind(zone_id)
    .bind(serial)
    .fetch_optional(&mut **tx)
    .await?;

    Ok(version)
}

/// Prune one zone's versions older than `cutoff`, always keeping its newest
/// (the IXFR up-to-date response reads it). Returns rows deleted.
pub(crate) async fn prune_by_zone_id_older_than_tx(
    tx: &mut Transaction<'_, Sqlite>,
    zone_id: ZoneId,
    cutoff: DateTime<Utc>,
) -> Result<u64, DatabaseError> {
    // Retain the newest version for up-to-date IXFR responses.
    // SQLite sorts sqlx's RFC 3339 timestamp text chronologically.
    let result = sqlx::query(
        r#"
        DELETE FROM zone_versions
        WHERE zone_id = ? AND created_at < ?
          AND serial != (SELECT serial FROM zones WHERE id = ?)
        "#,
    )
    .bind(zone_id)
    .bind(cutoff)
    .bind(zone_id)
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
        "DELETE FROM zone_versions WHERE zone_id = ? AND {predicate}"
    )))
    .bind(zone_id)
    .bind(current)
    .execute(&mut **tx)
    .await?;

    Ok(result.rows_affected())
}

#[cfg(test)]
mod tests;
