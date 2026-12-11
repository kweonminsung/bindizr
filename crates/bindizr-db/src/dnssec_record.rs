use bindizr_core::dns::Ttl;
use bindizr_core::dns::name::ZoneName;
use bindizr_core::model::dnssec_record::{
    DnssecRecord, DnssecRecordId, DnssecRecordType, DnssecRecordWithZone,
};
use bindizr_core::model::role::RoleId;
use bindizr_core::model::zone::ZoneId;
use chrono::{DateTime, Utc};

use crate::error::DatabaseError;
use crate::tx::TransactionKind;
use crate::{Backend, Db, RecordSortField, SortOrder, Transaction, mysql, postgres, sqlite};

/// A derived row's rdata is wire bytes and its type a number, so only the
/// name half of a search reaches it, and value and priority not at all.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DnssecRecordFilter {
    /// Matched as in `RecordFilter`.
    pub zone_name: Option<ZoneName>,
    pub name: Option<String>,
    pub record_type: Option<DnssecRecordType>,
    pub ttl: Option<Ttl>,
    pub min_ttl: Option<Ttl>,
    pub max_ttl: Option<Ttl>,
    /// Partial match against the zone name, the owner name, and the FQDN —
    /// the name forms a derived row shares with a user one.
    pub search: Option<String>,
    /// Restrict to what this role's grants reach, joined against
    /// `role_grants` in SQL so the bind count stays fixed; `None` is
    /// unrestricted.
    pub scope_role_id: Option<RoleId>,
    pub sort: RecordSortField,
    pub order: SortOrder,
    pub limit: Option<u32>,
    pub offset: Option<u64>,
}

/// Insert many derived records in one statement (chunked). Ids are not
/// returned.
pub async fn create_many_tx(
    tx: &mut Transaction<'_>,
    records: &[DnssecRecord],
) -> Result<(), DatabaseError> {
    match &mut tx.0 {
        TransactionKind::MySql(tx) => mysql::dnssec_record::create_many_tx(tx, records).await,
        TransactionKind::Postgres(tx) => postgres::dnssec_record::create_many_tx(tx, records).await,
        TransactionKind::Sqlite(tx) => sqlite::dnssec_record::create_many_tx(tx, records).await,
    }
}

/// List apex SOA signatures in the same snapshot as the locked zone row.
pub async fn list_signatures_covering_apex_soa_tx(
    tx: &mut Transaction<'_>,
    zone_id: ZoneId,
) -> Result<Vec<DnssecRecord>, DatabaseError> {
    match &mut tx.0 {
        TransactionKind::MySql(tx) => {
            mysql::dnssec_record::list_signatures_covering_apex_soa_tx(tx, zone_id).await
        }
        TransactionKind::Postgres(tx) => {
            postgres::dnssec_record::list_signatures_covering_apex_soa_tx(tx, zone_id).await
        }
        TransactionKind::Sqlite(tx) => {
            sqlite::dnssec_record::list_signatures_covering_apex_soa_tx(tx, zone_id).await
        }
    }
}

/// List derived DNSSEC records for a zone in the current transaction.
pub async fn list_tx(
    tx: &mut Transaction<'_>,
    zone_id: ZoneId,
) -> Result<Vec<DnssecRecord>, DatabaseError> {
    match &mut tx.0 {
        TransactionKind::MySql(tx) => mysql::dnssec_record::list_tx(tx, zone_id).await,
        TransactionKind::Postgres(tx) => postgres::dnssec_record::list_tx(tx, zone_id).await,
        TransactionKind::Sqlite(tx) => sqlite::dnssec_record::list_tx(tx, zone_id).await,
    }
}

/// Delete many derived records in as few statements as the backend's bind limit
/// allows.
pub async fn delete_many_tx(
    tx: &mut Transaction<'_>,
    record_ids: &[DnssecRecordId],
) -> Result<(), DatabaseError> {
    match &mut tx.0 {
        TransactionKind::MySql(tx) => mysql::dnssec_record::delete_many_tx(tx, record_ids).await,
        TransactionKind::Postgres(tx) => {
            postgres::dnssec_record::delete_many_tx(tx, record_ids).await
        }
        TransactionKind::Sqlite(tx) => sqlite::dnssec_record::delete_many_tx(tx, record_ids).await,
    }
}

/// Delete all derived DNSSEC records for a zone in the current transaction.
pub async fn delete_by_zone_id_tx(
    tx: &mut Transaction<'_>,
    zone_id: ZoneId,
) -> Result<(), DatabaseError> {
    match &mut tx.0 {
        TransactionKind::MySql(tx) => mysql::dnssec_record::delete_by_zone_id_tx(tx, zone_id).await,
        TransactionKind::Postgres(tx) => {
            postgres::dnssec_record::delete_by_zone_id_tx(tx, zone_id).await
        }
        TransactionKind::Sqlite(tx) => {
            sqlite::dnssec_record::delete_by_zone_id_tx(tx, zone_id).await
        }
    }
}

/// Count the zones holding a signed view (any derived row): the signed-zone
/// count.
pub async fn count_zone_ids(db: &Db) -> Result<u64, DatabaseError> {
    match &db.0 {
        Backend::MySql(pool) => mysql::dnssec_record::count_zone_ids(pool).await,
        Backend::Postgres(pool) => postgres::dnssec_record::count_zone_ids(pool).await,
        Backend::Sqlite(pool) => sqlite::dnssec_record::count_zone_ids(pool).await,
    }
}

/// List the zones holding an RRSIG that expires within their policy's re-sign
/// window after `cutoff`: the re-sign work list.
pub async fn list_zone_ids_expiring_within_refresh(
    db: &Db,
    cutoff: DateTime<Utc>,
) -> Result<Vec<ZoneId>, DatabaseError> {
    match &db.0 {
        Backend::MySql(pool) => {
            mysql::dnssec_record::list_zone_ids_expiring_within_refresh(pool, cutoff).await
        }
        Backend::Postgres(pool) => {
            postgres::dnssec_record::list_zone_ids_expiring_within_refresh(pool, cutoff).await
        }
        Backend::Sqlite(pool) => {
            sqlite::dnssec_record::list_zone_ids_expiring_within_refresh(pool, cutoff).await
        }
    }
}

/// Count the rows expiring within their zone's policy's re-sign window after
/// `cutoff`; only RRSIG rows carry `expires_at`.
pub async fn count_expiring_within_refresh(
    db: &Db,
    cutoff: DateTime<Utc>,
) -> Result<u64, DatabaseError> {
    match &db.0 {
        Backend::MySql(pool) => {
            mysql::dnssec_record::count_expiring_within_refresh(pool, cutoff).await
        }
        Backend::Postgres(pool) => {
            postgres::dnssec_record::count_expiring_within_refresh(pool, cutoff).await
        }
        Backend::Sqlite(pool) => {
            sqlite::dnssec_record::count_expiring_within_refresh(pool, cutoff).await
        }
    }
}

/// Count the rows whose expiration has already passed `cutoff`: signatures no
/// resolver will accept any more.
pub async fn count_expired_before(db: &Db, cutoff: DateTime<Utc>) -> Result<u64, DatabaseError> {
    match &db.0 {
        Backend::MySql(pool) => mysql::dnssec_record::count_expired_before(pool, cutoff).await,
        Backend::Postgres(pool) => {
            postgres::dnssec_record::count_expired_before(pool, cutoff).await
        }
        Backend::Sqlite(pool) => sqlite::dnssec_record::count_expired_before(pool, cutoff).await,
    }
}

/// List matching derived DNSSEC records with their zone metadata.
pub async fn list_by_filter_with_zone(
    db: &Db,
    filter: &DnssecRecordFilter,
) -> Result<Vec<DnssecRecordWithZone>, DatabaseError> {
    match &db.0 {
        Backend::MySql(pool) => mysql::dnssec_record::list_by_filter_with_zone(pool, filter).await,
        Backend::Postgres(pool) => {
            postgres::dnssec_record::list_by_filter_with_zone(pool, filter).await
        }
        Backend::Sqlite(pool) => {
            sqlite::dnssec_record::list_by_filter_with_zone(pool, filter).await
        }
    }
}

/// Count the derived DNSSEC records a zone holds, in the current transaction.
pub async fn count_tx(tx: &mut Transaction<'_>, zone_id: ZoneId) -> Result<u64, DatabaseError> {
    match &mut tx.0 {
        TransactionKind::MySql(tx) => mysql::dnssec_record::count_tx(tx, zone_id).await,
        TransactionKind::Postgres(tx) => postgres::dnssec_record::count_tx(tx, zone_id).await,
        TransactionKind::Sqlite(tx) => sqlite::dnssec_record::count_tx(tx, zone_id).await,
    }
}

/// Count derived DNSSEC records matching the filter.
pub async fn count_by_filter(db: &Db, filter: &DnssecRecordFilter) -> Result<u64, DatabaseError> {
    match &db.0 {
        Backend::MySql(pool) => mysql::dnssec_record::count_by_filter(pool, filter).await,
        Backend::Postgres(pool) => postgres::dnssec_record::count_by_filter(pool, filter).await,
        Backend::Sqlite(pool) => sqlite::dnssec_record::count_by_filter(pool, filter).await,
    }
}
