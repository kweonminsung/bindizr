//! The update section of RFC 2136, Section 2.5: each operation as decoded,
//! and its application to the locked zone.

use bindizr_core::dns::name::OwnerName;
use bindizr_core::dns::{Serial, Ttl};
use bindizr_core::model::record::{Record, RecordId, RecordType};
use bindizr_core::model::role_grant::Action;
use bindizr_core::model::zone::Zone;
use chrono::Utc;

use crate::authorization::{Caller, RecordAccess};
use crate::nsupdate::NsupdateError;
use crate::record::AddResult;
use crate::{Transaction, record};

/// One update to apply (RFC 2136, Section 2.5). Owner names have passed the zone prescan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RecordOperation {
    /// CLASS IN: add the record.
    AddRecord {
        name: OwnerName,
        record_type: RecordType,
        /// TXT arrives row-encoded; every other type in presentation form.
        value: String,
        ttl: Ttl,
        priority: Option<i32>,
    },
    /// CLASS ANY: delete a record set, or every record set at the owner name when
    /// `record_type` is `None` (wire TYPE ANY).
    DeleteRecordSet {
        name: OwnerName,
        record_type: Option<RecordType>,
    },
    /// CLASS NONE: delete the records carrying exactly this rdata.
    DeleteRecord {
        name: OwnerName,
        record_type: RecordType,
        value: String,
        priority: Option<i32>,
    },
}

impl RecordOperation {
    /// Return the grant action this operation needs: an add creates, both deletes delete.
    pub(crate) fn action(&self) -> Action {
        match self {
            Self::AddRecord { .. } => Action::RecordCreate,
            Self::DeleteRecordSet { .. } | Self::DeleteRecord { .. } => Action::RecordDelete,
        }
    }

    /// Return the owner name targeted by this update operation.
    pub(crate) fn name(&self) -> &OwnerName {
        match self {
            Self::AddRecord { name: owner, .. }
            | Self::DeleteRecordSet { name: owner, .. }
            | Self::DeleteRecord { name: owner, .. } => owner,
        }
    }

    /// Return the type this update touches; `None` for a whole-name delete.
    pub(crate) fn record_type(&self) -> Option<RecordType> {
        match self {
            Self::AddRecord { record_type, .. } | Self::DeleteRecord { record_type, .. } => {
                Some(*record_type)
            }
            Self::DeleteRecordSet { record_type, .. } => *record_type,
        }
    }
}

/// The records an applied update created, retimed, or deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RecordMutation {
    Created(Record),
    Updated(Record),
    Deleted(Record),
}

/// Apply one authorized operation and return its mutations in write order.
pub(crate) async fn apply_record_operation_tx(
    tx: &mut Transaction<'_>,
    caller: &Caller,
    zone: &Zone,
    operation: &RecordOperation,
    new_serial: Serial,
) -> Result<Vec<RecordMutation>, NsupdateError> {
    let deleted = match operation {
        RecordOperation::AddRecord {
            name: owner,
            record_type,
            value,
            ttl,
            priority,
        } => {
            // Row-encode so nsupdate stores the same spelling as the other write
            // paths; TXT arrives already encoded from the wire rdata.
            let value = if *record_type == RecordType::Txt {
                value.clone()
            } else {
                record_type
                    .encoded_value(value, *priority)
                    .map_err(|source| NsupdateError::RecordValue {
                        record_type: *record_type,
                        source,
                    })?
            };

            let records_at_name = bindizr_db::record::list_by_name_tx(tx, zone.id, owner).await?;

            // RFC 2136, Section 3.4.2.2: a CNAME beside other data (the apex
            // holds the SOA) or data beside a CNAME is ignored.
            let adding_cname = *record_type == RecordType::Cname;
            let has_cname = records_at_name
                .iter()
                .any(|record| record.record_type == RecordType::Cname);
            let has_other = records_at_name
                .iter()
                .any(|record| record.record_type != RecordType::Cname);

            if (adding_cname && (owner.is_apex() || has_other)) || (!adding_cname && has_cname) {
                return Ok(Vec::new());
            }

            // RFC 2136, Section 3.4.2.2 and RFC 6672, Section 5.2: a second
            // CNAME or DNAME replaces the first; WKS replaces its address/protocol match.
            let mut replaced = Vec::new();
            let mut retimed = Vec::new();
            for record in records_at_name {
                if record.is_replaced_by(*record_type, &value, *priority) {
                    replaced.push(record);
                } else if record.record_type == *record_type && record.ttl != *ttl {
                    retimed.push(record);
                }
            }
            let mut mutations = Vec::new();

            if !replaced.is_empty() {
                // Replacing deletes what stood there; the create grant alone
                // does not reach it.
                caller.authorize_record_access(
                    zone,
                    &[RecordAccess {
                        action: Action::RecordDelete,
                        relative_name: owner.clone(),
                        record_type: Some(*record_type),
                    }],
                )?;

                record::delete_with_changes_tx(tx, new_serial, &replaced).await?;
                mutations.extend(replaced.into_iter().map(RecordMutation::Deleted));
            }

            // RFC 2136, Section 3.4.2.2 and RFC 2181, Section 5.2:
            // retime the name/type's records through delete and add changes.
            if !retimed.is_empty() {
                // Retiming rewrites the set that stood there: an update.
                caller.authorize_record_access(
                    zone,
                    &[RecordAccess {
                        action: Action::RecordUpdate,
                        relative_name: owner.clone(),
                        record_type: Some(*record_type),
                    }],
                )?;

                record::delete_with_changes_tx(tx, new_serial, &retimed).await?;

                let renewed_records: Vec<Record> = retimed
                    .into_iter()
                    .map(|record| Record {
                        id: RecordId::UNWRITTEN,
                        ttl: *ttl,
                        created_at: Utc::now(),
                        ..record
                    })
                    .collect();

                let updated =
                    record::create_with_changes_tx(tx, new_serial, &renewed_records).await?;
                mutations.extend(updated.into_iter().map(RecordMutation::Updated));
            }

            let outcome =
                record::validate_add_tx(tx, zone, owner, *record_type, &value, *ttl, *priority)
                    .await?;

            // An rdata-identical add changes nothing beyond the TTL above.
            if outcome == AddResult::Duplicate {
                return Ok(mutations);
            }

            let created = record::create_with_changes_tx(
                tx,
                new_serial,
                &[Record {
                    id: RecordId::UNWRITTEN,
                    name: owner.clone(),
                    value,
                    ttl: *ttl,
                    priority: record_type.stored_priority(*priority),
                    record_type: *record_type,
                    zone_id: zone.id,
                    created_at: Utc::now(),
                }],
            )
            .await?;

            mutations.extend(created.into_iter().map(RecordMutation::Created));
            return Ok(mutations);
        }
        RecordOperation::DeleteRecordSet {
            name: owner,
            record_type,
        } => delete_matching_tx(tx, zone, owner, *record_type, None, None, new_serial).await?,
        RecordOperation::DeleteRecord {
            name: owner,
            record_type,
            value,
            priority,
        } => {
            delete_matching_tx(
                tx,
                zone,
                owner,
                Some(*record_type),
                Some(value.as_str()),
                *priority,
                new_serial,
            )
            .await?
        }
    };

    Ok(deleted.into_iter().map(RecordMutation::Deleted).collect())
}

/// Delete every record at `owner` matching the given type and (optionally)
/// rdata. `record_type` is `None` for a whole-name delete.
async fn delete_matching_tx(
    tx: &mut Transaction<'_>,
    zone: &Zone,
    owner: &OwnerName,
    record_type: Option<RecordType>,
    value: Option<&str>,
    priority: Option<i32>,
    new_serial: Serial,
) -> Result<Vec<Record>, NsupdateError> {
    // Only records at the owner name can match, so lock just those.
    let records_at_name = bindizr_db::record::list_by_name_tx(tx, zone.id, owner).await?;

    let ns_total = owner.is_apex().then(|| {
        records_at_name
            .iter()
            .filter(|record| record.record_type == RecordType::Ns)
            .count()
    });
    let mut matched_records: Vec<Record> = records_at_name
        .into_iter()
        .filter(|record| record.matches(record_type, value, priority))
        .collect();

    // RFC 2136, Sections 3.4.2.3 and 3.4.2.4: at the apex the NS set outlives
    // a delete, and one NS goes only while another remains; the SOA is no row.
    if let Some(ns_total) = ns_total {
        match value {
            Some(_) if ns_total <= 1 => {
                matched_records.retain(|record| record.record_type != RecordType::Ns);
            }
            Some(_) => {}
            None => matched_records.retain(|record| record.record_type != RecordType::Ns),
        }
    }

    record::delete_with_changes_tx(tx, new_serial, &matched_records).await?;

    Ok(matched_records)
}
