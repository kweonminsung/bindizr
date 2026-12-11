//! Rewind a zone's user records to a serial by undoing its record changes newest first.

use std::collections::HashMap;

use bindizr_core::dns::Serial;
use bindizr_core::model::record::{Record, RecordData, RecordKey};
use bindizr_core::model::zone::ZoneId;
use bindizr_core::model::zone_record_change::{
    ChangeOperation, ChangeRecordType, ZoneRecordChange,
};
use bindizr_db::LockLevel;

use crate::Transaction;
use crate::error::ServiceError;

/// Rewind current records through changes in `(target_serial, current_serial]`.
/// Skip SOA rows; `zone_versions` restores SOA state.
pub(crate) async fn rewind_records_to_serial_tx(
    tx: &mut Transaction<'_>,
    zone_id: ZoneId,
    target_serial: Serial,
    current_serial: Serial,
) -> Result<Vec<RecordData>, ServiceError> {
    let records = bindizr_db::record::list_tx(tx, zone_id, LockLevel::Unlocked).await?;
    let changes = bindizr_db::zone_record_change::list_between_serials_tx(
        tx,
        zone_id,
        target_serial,
        current_serial,
    )
    .await?;

    Ok(undo_changes(records, &changes))
}

/// Undo stored record changes over the current records, newest first.
/// Log and skip unexplained changes so inconsistent history cannot block rollback.
fn undo_changes(records: Vec<Record>, changes: &[ZoneRecordChange]) -> Vec<RecordData> {
    let mut state: HashMap<RecordKey, Vec<RecordData>> = HashMap::new();

    for record in records {
        state
            .entry(record.match_key())
            .or_default()
            .push(RecordData::from(record));
    }

    for change in changes.iter().rev() {
        // Rollback re-signs derived DNSSEC data; SOA metadata comes from the version row.
        let ChangeRecordType::User(record_type) = &change.record_type else {
            continue;
        };
        let Some(record_value) = change.record_value.as_deref() else {
            log::warn!(
                "User change for '{}' {} carries no value; skipping during rewind",
                change.record_name,
                change.record_type
            );
            continue;
        };
        let record = RecordData {
            name: change.record_name.clone(),
            record_type: *record_type,
            value: record_value.to_string(),
            ttl: change.record_ttl,
            priority: change.record_priority,
        };
        let key = record.match_key();

        match change.operation {
            ChangeOperation::Add => {
                // Tolerated: history anomalies (e.g. rows removed outside
                // the change log) must not brick the rewind.
                if state.get_mut(&key).and_then(Vec::pop).is_none() {
                    log::warn!(
                        "No matching record to undo ADD of '{}' {} during rewind",
                        change.record_name,
                        change.record_type
                    );
                }
            }
            ChangeOperation::Delete => {
                // The recorded row existed before this serial; restore it.
                state.entry(key).or_default().push(record);
            }
        }
    }

    let mut records: Vec<RecordData> = state.into_values().flatten().collect();
    sort_records(&mut records);

    records
}

/// List the records at `serial`: the live records when it is the current serial,
/// otherwise reconstructed from the record changes.
pub(crate) async fn list_records_at_serial_tx(
    tx: &mut Transaction<'_>,
    zone_id: ZoneId,
    serial: Serial,
    current_serial: Serial,
) -> Result<Vec<RecordData>, ServiceError> {
    if serial == current_serial {
        let mut records: Vec<RecordData> =
            bindizr_db::record::list_tx(tx, zone_id, LockLevel::Unlocked)
                .await?
                .into_iter()
                .map(RecordData::from)
                .collect();
        sort_records(&mut records);

        Ok(records)
    } else {
        rewind_records_to_serial_tx(tx, zone_id, serial, current_serial).await
    }
}

/// Sort records into a deterministic output order (hash-map iteration order
/// is not).
fn sort_records(records: &mut [RecordData]) {
    records.sort_by(|left, right| {
        (&left.name, left.record_type.as_str(), &left.value).cmp(&(
            &right.name,
            right.record_type.as_str(),
            &right.value,
        ))
    });
}

#[cfg(test)]
mod tests;
