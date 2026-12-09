use bindizr_core::dns::Serial;
use bindizr_core::dns::name::ZoneName;
use bindizr_core::model::role::RoleId;
use bindizr_core::model::secondary::SecondaryId;
use bindizr_core::model::sync::{
    SyncLog, SyncLogId, SyncLogState, SyncNotifyResult, SyncObservation,
};
use bindizr_core::model::zone::ZoneId;
use chrono::{DateTime, Utc};
use sqlx::FromRow;

use crate::error::DatabaseError;
use crate::tx::TransactionKind;
use crate::{Backend, Db, Transaction, mysql, postgres, sqlite};

/// Predicates shared by each listing and its count.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SyncLogFilter {
    pub zone_name: Option<ZoneName>,
    pub secondary_name: Option<String>,
    pub scope_role_id: Option<RoleId>,
    pub state: Option<SyncLogState>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    pub limit: Option<u32>,
    pub offset: Option<u64>,
}

/// A pending or confirmed row holding the latest abnormal observation.
#[derive(Debug, FromRow)]
pub struct ActiveObservation {
    pub id: SyncLogId,
    pub opened_at: Option<DateTime<Utc>>,
    #[sqlx(flatten)]
    pub observation: SyncObservation,
}

/// Read the pending or confirmed observation under the target locks.
pub async fn get_active_tx(
    tx: &mut Transaction<'_>,
    zone_id: ZoneId,
    secondary_id: SecondaryId,
) -> Result<Option<ActiveObservation>, DatabaseError> {
    match &mut tx.0 {
        TransactionKind::MySql(tx) => {
            mysql::sync_log::get_active_tx(tx, zone_id, secondary_id).await
        }
        TransactionKind::Postgres(tx) => {
            postgres::sync_log::get_active_tx(tx, zone_id, secondary_id).await
        }
        TransactionKind::Sqlite(tx) => {
            sqlite::sync_log::get_active_tx(tx, zone_id, secondary_id).await
        }
    }
}

/// Begin tracking an abnormal observation.
pub async fn create_tx(
    tx: &mut Transaction<'_>,
    zone_id: ZoneId,
    secondary_id: SecondaryId,
    zone_name: &ZoneName,
    first: DateTime<Utc>,
    observation: &SyncObservation,
    opened_at: Option<DateTime<Utc>>,
) -> Result<(), DatabaseError> {
    match &mut tx.0 {
        TransactionKind::MySql(tx) => {
            mysql::sync_log::create_tx(
                tx,
                zone_id,
                secondary_id,
                zone_name,
                first,
                observation,
                opened_at,
            )
            .await
        }
        TransactionKind::Postgres(tx) => {
            postgres::sync_log::create_tx(
                tx,
                zone_id,
                secondary_id,
                zone_name,
                first,
                observation,
                opened_at,
            )
            .await
        }
        TransactionKind::Sqlite(tx) => {
            sqlite::sync_log::create_tx(
                tx,
                zone_id,
                secondary_id,
                zone_name,
                first,
                observation,
                opened_at,
            )
            .await
        }
    }
}

/// Update the latest observation and confirm a candidate when due.
pub async fn update_tx(
    tx: &mut Transaction<'_>,
    sync_log_id: SyncLogId,
    observation: &SyncObservation,
    opened_at: Option<DateTime<Utc>>,
) -> Result<(), DatabaseError> {
    match &mut tx.0 {
        TransactionKind::MySql(tx) => {
            mysql::sync_log::update_tx(tx, sync_log_id, observation, opened_at).await
        }
        TransactionKind::Postgres(tx) => {
            postgres::sync_log::update_tx(tx, sync_log_id, observation, opened_at).await
        }
        TransactionKind::Sqlite(tx) => {
            sqlite::sync_log::update_tx(tx, sync_log_id, observation, opened_at).await
        }
    }
}

/// Discard a candidate after recovery.
pub async fn delete_candidate_tx(
    tx: &mut Transaction<'_>,
    sync_log_id: SyncLogId,
) -> Result<(), DatabaseError> {
    match &mut tx.0 {
        TransactionKind::MySql(tx) => mysql::sync_log::delete_candidate_tx(tx, sync_log_id).await,
        TransactionKind::Postgres(tx) => {
            postgres::sync_log::delete_candidate_tx(tx, sync_log_id).await
        }
        TransactionKind::Sqlite(tx) => sqlite::sync_log::delete_candidate_tx(tx, sync_log_id).await,
    }
}

/// Close the incident after a matching authoritative SOA response.
pub async fn update_recovery_tx(
    tx: &mut Transaction<'_>,
    sync_log_id: SyncLogId,
    now: DateTime<Utc>,
    serial: Serial,
) -> Result<(), DatabaseError> {
    match &mut tx.0 {
        TransactionKind::MySql(tx) => {
            mysql::sync_log::update_recovery_tx(tx, sync_log_id, now, serial).await
        }
        TransactionKind::Postgres(tx) => {
            postgres::sync_log::update_recovery_tx(tx, sync_log_id, now, serial).await
        }
        TransactionKind::Sqlite(tx) => {
            sqlite::sync_log::update_recovery_tx(tx, sync_log_id, now, serial).await
        }
    }
}

/// Close ongoing incidents when a monitored target changes.
pub async fn update_closure_by_zone_id_tx(
    tx: &mut Transaction<'_>,
    zone_id: ZoneId,
    now: DateTime<Utc>,
) -> Result<(), DatabaseError> {
    match &mut tx.0 {
        TransactionKind::MySql(tx) => {
            mysql::sync_log::update_closure_by_zone_id_tx(tx, zone_id, now).await
        }
        TransactionKind::Postgres(tx) => {
            postgres::sync_log::update_closure_by_zone_id_tx(tx, zone_id, now).await
        }
        TransactionKind::Sqlite(tx) => {
            sqlite::sync_log::update_closure_by_zone_id_tx(tx, zone_id, now).await
        }
    }
}

/// Close ongoing incidents when a monitored target changes.
pub async fn update_closure_by_secondary_id_tx(
    tx: &mut Transaction<'_>,
    secondary_id: SecondaryId,
    now: DateTime<Utc>,
) -> Result<(), DatabaseError> {
    match &mut tx.0 {
        TransactionKind::MySql(tx) => {
            mysql::sync_log::update_closure_by_secondary_id_tx(tx, secondary_id, now).await
        }
        TransactionKind::Postgres(tx) => {
            postgres::sync_log::update_closure_by_secondary_id_tx(tx, secondary_id, now).await
        }
        TransactionKind::Sqlite(tx) => {
            sqlite::sync_log::update_closure_by_secondary_id_tx(tx, secondary_id, now).await
        }
    }
}

/// Reserve a NOTIFY attempt before sending any packets.
pub async fn update_notify_attempt_tx(
    tx: &mut Transaction<'_>,
    sync_log_id: SyncLogId,
    at: DateTime<Utc>,
) -> Result<bool, DatabaseError> {
    match &mut tx.0 {
        TransactionKind::MySql(tx) => {
            mysql::sync_log::update_notify_attempt_tx(tx, sync_log_id, at).await
        }
        TransactionKind::Postgres(tx) => {
            postgres::sync_log::update_notify_attempt_tx(tx, sync_log_id, at).await
        }
        TransactionKind::Sqlite(tx) => {
            sqlite::sync_log::update_notify_attempt_tx(tx, sync_log_id, at).await
        }
    }
}

/// Record only the result of the most recently reserved attempt.
pub async fn update_notify_result(
    db: &Db,
    sync_log_id: SyncLogId,
    at: DateTime<Utc>,
    result: SyncNotifyResult,
    error: Option<&str>,
) -> Result<(), DatabaseError> {
    match &db.0 {
        Backend::MySql(pool) => {
            mysql::sync_log::update_notify_result(pool, sync_log_id, at, result, error).await
        }
        Backend::Postgres(pool) => {
            postgres::sync_log::update_notify_result(pool, sync_log_id, at, result, error).await
        }
        Backend::Sqlite(pool) => {
            sqlite::sync_log::update_notify_result(pool, sync_log_id, at, result, error).await
        }
    }
}

/// Remove only closed incidents older than the retention cutoff.
pub async fn prune_older_than_tx(
    tx: &mut Transaction<'_>,
    cutoff: DateTime<Utc>,
) -> Result<u64, DatabaseError> {
    match &mut tx.0 {
        TransactionKind::MySql(tx) => mysql::sync_log::prune_older_than_tx(tx, cutoff).await,
        TransactionKind::Postgres(tx) => postgres::sync_log::prune_older_than_tx(tx, cutoff).await,
        TransactionKind::Sqlite(tx) => sqlite::sync_log::prune_older_than_tx(tx, cutoff).await,
    }
}

/// List the selected page with its secondary names.
pub async fn list_by_filter_with_secondary(
    db: &Db,
    filter: &SyncLogFilter,
) -> Result<Vec<SyncLog>, DatabaseError> {
    match &db.0 {
        Backend::MySql(pool) => mysql::sync_log::list_by_filter_with_secondary(pool, filter).await,
        Backend::Postgres(pool) => {
            postgres::sync_log::list_by_filter_with_secondary(pool, filter).await
        }
        Backend::Sqlite(pool) => {
            sqlite::sync_log::list_by_filter_with_secondary(pool, filter).await
        }
    }
}

/// Count matching incidents within the caller’s readable zones.
pub async fn count_by_filter(db: &Db, filter: &SyncLogFilter) -> Result<u64, DatabaseError> {
    match &db.0 {
        Backend::MySql(pool) => mysql::sync_log::count_by_filter(pool, filter).await,
        Backend::Postgres(pool) => postgres::sync_log::count_by_filter(pool, filter).await,
        Backend::Sqlite(pool) => sqlite::sync_log::count_by_filter(pool, filter).await,
    }
}

/// Count ongoing synchronization incidents.
pub async fn count_open(db: &Db) -> Result<i64, DatabaseError> {
    match &db.0 {
        Backend::MySql(pool) => mysql::sync_log::count_open(pool).await,
        Backend::Postgres(pool) => postgres::sync_log::count_open(pool).await,
        Backend::Sqlite(pool) => sqlite::sync_log::count_open(pool).await,
    }
}

#[cfg(test)]
mod tests;
