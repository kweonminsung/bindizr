//! Record row mutations in the caller's transaction, with IXFR changes for existing zones.

use bindizr_core::dns::Serial;
use bindizr_core::dns::name::OwnerName;
use bindizr_core::model::record::{Record, RecordId, RecordType};
use bindizr_core::model::zone::Zone;
use bindizr_core::model::zone_record_change::{
    ChangeOperation, ChangeRecordType, ZoneRecordChange,
};
use chrono::Utc;

use crate::Transaction;
use crate::error::ServiceError;

/// Insert the apex NS into a newly created zone's initial snapshot.
pub(crate) async fn seed_apex_ns_tx(
    tx: &mut Transaction<'_>,
    zone: &Zone,
    value: String,
) -> Result<(), ServiceError> {
    let record = Record {
        id: RecordId::UNWRITTEN,
        name: OwnerName::apex(),
        record_type: RecordType::Ns,
        value,
        ttl: zone.default_ttl,
        priority: None,
        zone_id: zone.id,
        created_at: Utc::now(),
    };
    bindizr_db::record::create_many_tx(tx, &[record]).await?;
    Ok(())
}

/// Insert records with their ADD changes for IXFR. The caller has
/// already validated the rows.
pub(crate) async fn create_with_changes_tx(
    tx: &mut Transaction<'_>,
    new_serial: Serial,
    records: &[Record],
) -> Result<Vec<Record>, ServiceError> {
    if records.is_empty() {
        return Ok(Vec::new());
    }

    let created_records = bindizr_db::record::create_many_tx(tx, records).await?;
    let changes: Vec<ZoneRecordChange> = created_records
        .iter()
        .map(|record| ZoneRecordChange {
            zone_id: record.zone_id,
            serial: new_serial,
            operation: ChangeOperation::Add,
            record_name: record.name.clone(),
            record_type: ChangeRecordType::User(record.record_type),
            record_value: Some(record.value.clone()),
            record_rdata: None,
            record_ttl: record.ttl,
            record_priority: record.priority,
        })
        .collect();

    bindizr_db::zone_record_change::create_many_tx(tx, &changes).await?;

    Ok(created_records)
}

/// Update one record with its DEL(old)+ADD(new) changes for IXFR. The
/// caller has already validated the row.
pub(crate) async fn update_with_changes_tx(
    tx: &mut Transaction<'_>,
    new_serial: Serial,
    existing_record: &Record,
    updated_record: Record,
) -> Result<Record, ServiceError> {
    let updated_record = bindizr_db::record::update_tx(tx, updated_record).await?;

    let change = |operation, record: &Record| ZoneRecordChange {
        zone_id: record.zone_id,
        serial: new_serial,
        operation,
        record_name: record.name.clone(),
        record_type: ChangeRecordType::User(record.record_type),
        record_value: Some(record.value.clone()),
        record_rdata: None,
        record_ttl: record.ttl,
        record_priority: record.priority,
    };
    let changes = [
        change(ChangeOperation::Delete, existing_record),
        change(ChangeOperation::Add, &updated_record),
    ];

    bindizr_db::zone_record_change::create_many_tx(tx, &changes).await?;

    Ok(updated_record)
}

/// Delete records with their DEL changes for IXFR.
pub(crate) async fn delete_with_changes_tx(
    tx: &mut Transaction<'_>,
    new_serial: Serial,
    records: &[Record],
) -> Result<(), ServiceError> {
    if records.is_empty() {
        return Ok(());
    }

    let record_ids: Vec<RecordId> = records.iter().map(|record| record.id).collect();

    bindizr_db::record::delete_many_tx(tx, &record_ids).await?;

    let changes: Vec<ZoneRecordChange> = records
        .iter()
        .map(|record| ZoneRecordChange {
            zone_id: record.zone_id,
            serial: new_serial,
            operation: ChangeOperation::Delete,
            record_name: record.name.clone(),
            record_type: ChangeRecordType::User(record.record_type),
            record_value: Some(record.value.clone()),
            record_rdata: None,
            record_ttl: record.ttl,
            record_priority: record.priority,
        })
        .collect();

    bindizr_db::zone_record_change::create_many_tx(tx, &changes).await?;

    Ok(())
}
