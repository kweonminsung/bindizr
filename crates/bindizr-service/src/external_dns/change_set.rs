//! Turning an ExternalDNS change set into per-zone record operations: parsing
//! the request, collecting each zone's operations, and computing what each
//! zone must change.

use std::collections::{HashMap, HashSet};

use bindizr_core::dns::Ttl;
use bindizr_core::dns::name::OwnerName;
use bindizr_core::model::record::{Record, RecordId, RecordKey, RecordType};
use bindizr_core::model::zone::Zone;
use chrono::Utc;

use crate::error::ServiceError;
use crate::external_dns::policy;
use crate::record::RecordConstraintIndex;
use crate::types::{ApplyExternalDnsChangesRequest, ExternalDnsRecord};
use crate::{external_dns, ttl};

/// An identified record set with field errors held until its write is authorized.
#[derive(Debug)]
pub(crate) struct RecordSet {
    pub(crate) name: String,
    pub(crate) record_type: RecordType,
    fields: Result<(Option<Ttl>, Vec<String>), ServiceError>,
}

impl RecordSet {
    /// Resolve the fields after the caller has been authorized at `owner`.
    pub(crate) fn into_zone_record_set(
        self,
        owner: OwnerName,
    ) -> Result<ZoneRecordSet, ServiceError> {
        let (ttl, values) = self.fields?;
        Ok(ZoneRecordSet {
            name: owner,
            record_type: self.record_type,
            ttl,
            values,
        })
    }
}

/// An ordered addition or deletion before its authoritative zone is resolved.
#[derive(Debug)]
pub(crate) enum RecordSetOperation {
    Add(RecordSet),
    Delete(RecordSet),
}

/// Desired records whose owner is relative to their resolved zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ZoneRecordSet {
    pub(crate) name: OwnerName,
    pub(crate) record_type: RecordType,
    pub(crate) ttl: Option<Ttl>,
    pub(crate) values: Vec<String>,
}

/// Adds and deletes of one request that resolved to the same zone.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct ZoneOperations {
    pub(crate) adds: Vec<ZoneRecordSet>,
    pub(crate) deletes: Vec<ZoneRecordSet>,
}

impl ZoneOperations {
    /// Add one operation whose name resolved to this zone as `owner`.
    pub(crate) fn push(
        &mut self,
        owner: OwnerName,
        operation: RecordSetOperation,
    ) -> Result<(), ServiceError> {
        let (destination, record_set) = match operation {
            RecordSetOperation::Delete(record_set) => (&mut self.deletes, record_set),
            RecordSetOperation::Add(record_set) => (&mut self.adds, record_set),
        };
        destination.push(record_set.into_zone_record_set(owner)?);
        Ok(())
    }
}

/// The record rows one zone's operations resolve to.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct ZoneChangeSet {
    pub(crate) deletes: Vec<Record>,
    pub(crate) creates: Vec<Record>,
}

impl ZoneChangeSet {
    /// Resolve one zone's operations against its current records; idempotent
    /// operations cancel out, so an effect-free request yields an empty set.
    pub(crate) fn compute(
        zone: &Zone,
        operations: &ZoneOperations,
        existing_records: &[Record],
    ) -> Result<Self, ServiceError> {
        let mut existing_by_key: HashMap<RecordKey, Vec<&Record>> = HashMap::new();

        for record in existing_records {
            existing_by_key
                .entry(record.match_key())
                .or_default()
                .push(record);
        }

        // Keep request order separately from membership, which changes when an add cancels a delete.
        let mut records_to_delete = Vec::new();
        let mut deleted_record_ids = HashSet::new();

        for record_set in &operations.deletes {
            for value in &record_set.values {
                let key = RecordKey::new(&record_set.name, record_set.record_type, value, None);

                for record in existing_by_key.get(&key).into_iter().flatten() {
                    if deleted_record_ids.insert(record.id) {
                        records_to_delete.push(*record);
                    }
                }
            }
        }

        let mut records_to_create: Vec<Record> = Vec::new();
        let mut new_record_keys: HashSet<(RecordKey, Ttl)> = HashSet::new();

        for record_set in &operations.adds {
            let ttl = record_set.ttl.unwrap_or(zone.default_ttl);

            for value in &record_set.values {
                let key = RecordKey::new(&record_set.name, record_set.record_type, value, None);
                let records: &[&Record] = existing_by_key.get(&key).map_or(&[], Vec::as_slice);

                // An unchanged update cancels its own delete instead of rewriting
                // the row. TTL-sensitive, so a TTL-only update is still a change.
                if let Some(record) = records
                    .iter()
                    .find(|record| record.ttl == ttl && deleted_record_ids.contains(&record.id))
                {
                    deleted_record_ids.remove(&record.id);
                    continue;
                }

                // Idempotent create: a surviving row already holds this rdata. TTL
                // is excluded to match the duplicate check behind this one, which
                // would otherwise reject the create as a conflict.
                if records
                    .iter()
                    .any(|record| !deleted_record_ids.contains(&record.id))
                {
                    continue;
                }
                if !new_record_keys.insert((key, ttl)) {
                    continue;
                }

                records_to_create.push(Record {
                    id: RecordId::UNWRITTEN,
                    name: record_set.name.clone(),
                    record_type: record_set.record_type,
                    value: value.clone(),
                    ttl,
                    priority: None,
                    zone_id: zone.id,
                    created_at: Utc::now(),
                });
            }
        }

        // Validate each insert against the post-delete state plus earlier inserts,
        // so CNAME exclusivity and record set TTL rules see the state they will land in.
        let mut constraints = RecordConstraintIndex::new(
            existing_records
                .iter()
                .filter(|record| !deleted_record_ids.contains(&record.id)),
        );

        for record in &records_to_create {
            constraints.validate(
                &record.name,
                record.record_type,
                &record.value,
                record.ttl,
                record.priority,
            )?;
            constraints.insert(record);
        }

        let records_to_delete: Vec<Record> = records_to_delete
            .into_iter()
            .filter(|record| deleted_record_ids.contains(&record.id))
            .cloned()
            .collect();

        Ok(Self {
            deletes: records_to_delete,
            creates: records_to_create,
        })
    }
}

/// Parse a record type the ExternalDNS API manages.
fn parse_supported_record_type(record_type: &str) -> Result<RecordType, ServiceError> {
    record_type
        .parse::<RecordType>()
        .ok()
        .filter(|parsed_record_type| external_dns::RECORD_TYPES.contains(parsed_record_type))
        .ok_or_else(|| {
            ServiceError::invalid_input(format!(
                "record type '{record_type}' is not supported by the ExternalDNS API"
            ))
        })
}

/// Normalize an omitted TTL: ExternalDNS sends TTL 0 for "not configured";
/// both resolve to the zone TTL.
fn normalize_ttl(ttl: Option<i64>) -> Result<Option<Ttl>, ServiceError> {
    match ttl {
        Some(0) | None => Ok(None),
        Some(ttl) => Ok(Some(ttl::validate_record_ttl(ttl)?)),
    }
}

/// Require nonempty values and exactly one value for a CNAME group.
fn validate_record_set_shape(
    record: &ExternalDnsRecord,
    record_type: RecordType,
) -> Result<(), ServiceError> {
    if record.values.is_empty() {
        return Err(ServiceError::invalid_input(format!(
            "record '{}' {record_type} must have at least one value",
            record.name
        )));
    }
    if record_type == RecordType::Cname && record.values.len() > 1 {
        return Err(ServiceError::invalid_record_value(format!(
            "CNAME record '{}' must have exactly one value",
            record.name
        )));
    }

    Ok(())
}

/// Parse the identity and keep field validation separate from its authorization.
pub(crate) fn parse_record_set(record: &ExternalDnsRecord) -> Result<RecordSet, ServiceError> {
    let record_type = parse_supported_record_type(&record.record_type)?;
    let name = policy::normalize_lookup_name(&record.name)?;
    Ok(RecordSet {
        name,
        record_type,
        fields: parse_record_set_fields(record, record_type),
    })
}

/// Validate the requested TTL and encode and deduplicate the record values.
fn parse_record_set_fields(
    record: &ExternalDnsRecord,
    record_type: RecordType,
) -> Result<(Option<Ttl>, Vec<String>), ServiceError> {
    let ttl = normalize_ttl(record.ttl)?;
    validate_record_set_shape(record, record_type)?;

    // Deduplicate values that normalize identically (e.g. IPv6 spellings).
    let mut seen = HashSet::new();
    let mut values: Vec<String> = Vec::new();

    for value in &record.values {
        let encoded = record_type
            .encoded_value(value, None)
            .map_err(ServiceError::invalid_record_value)?;
        if seen.insert(record_type.to_comparison_key(&encoded, None).into_owned()) {
            values.push(encoded);
        }
    }

    Ok((ttl, values))
}

/// Canonicalize a desired record for apply/list, preserving the submitted name.
/// Leave invalid values for apply to report through its normal validation.
pub(crate) fn adjust_record_set(
    record: &ExternalDnsRecord,
) -> Result<ExternalDnsRecord, ServiceError> {
    let record_type = parse_supported_record_type(&record.record_type)?;
    let ttl = normalize_ttl(record.ttl)?;
    validate_record_set_shape(record, record_type)?;

    let mut values: Vec<String> = record
        .values
        .iter()
        .map(|value| match record_type.encoded_value(value, None) {
            Ok(encoded) => record_type.presentation_rdata(&encoded, None),
            Err(_) => value.clone(),
        })
        .collect();

    // The answer is sorted anyway, which puts duplicates side by side.
    values.sort();
    values.dedup();

    Ok(ExternalDnsRecord {
        name: record.name.clone(),
        record_type: record_type.to_string(),
        ttl: ttl.map(i64::from),
        values,
    })
}

/// Flatten the request into ordered operations; an update becomes
/// delete(old) + add(new), with unchanged pairs canceling later.
pub(crate) fn parse_changes_request(
    request: &ApplyExternalDnsChangesRequest,
) -> Result<Vec<RecordSetOperation>, ServiceError> {
    let mut operations = Vec::new();

    for record_set in &request.deletes {
        operations.push(RecordSetOperation::Delete(parse_record_set(record_set)?));
    }

    for update in &request.updates {
        operations.push(RecordSetOperation::Delete(parse_record_set(&update.old)?));
        operations.push(RecordSetOperation::Add(parse_record_set(&update.new)?));
    }

    for record_set in &request.creates {
        operations.push(RecordSetOperation::Add(parse_record_set(record_set)?));
    }

    Ok(operations)
}
