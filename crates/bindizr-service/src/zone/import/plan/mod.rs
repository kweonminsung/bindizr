//! Reconcile imported records into row changes without writing or authorizing them.

use std::collections::{HashMap, HashSet};

use bindizr_core::dns::name::OwnerName;
use bindizr_core::model::record::{Record, RecordData, RecordKey, RecordType};

use crate::types::ImportMode;

/// A record the import wants present, with its owner name already normalized so
/// it can be compared against existing records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DesiredRecord {
    pub(crate) data: RecordData,
    pub(crate) source_name: String,
}

/// What an import will change, decided before anything is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ImportPlan<'a> {
    pub(crate) deletes: Vec<Record>,
    /// Reinserted through `adds`; kept apart so the summary counts them as updates.
    pub(crate) ttl_deletes: Vec<Record>,
    pub(crate) adds: Vec<&'a DesiredRecord>,
    pub(crate) unchanged: usize,
    pub(crate) updated: usize,
}

impl<'a> ImportPlan<'a> {
    /// Reconcile the file against the zone under `mode`, matching records by
    /// identity; TTL is reconciled separately.
    pub(crate) fn compute(
        mode: ImportMode,
        existing_records: &[Record],
        desired: &'a [DesiredRecord],
    ) -> Self {
        let desired_keys: Vec<RecordKey> = desired
            .iter()
            .map(|desired_record| desired_record.data.match_key())
            .collect();
        let mut matches_by_key: HashMap<&RecordKey, Vec<&Record>> =
            desired_keys.iter().map(|key| (key, Vec::new())).collect();

        // Upsert only touches the names and types the file speaks about.
        let desired_set_keys: HashSet<(&OwnerName, RecordType)> = if mode == ImportMode::Upsert {
            desired
                .iter()
                .map(|desired_record| (&desired_record.data.name, desired_record.data.record_type))
                .collect()
        } else {
            HashSet::new()
        };
        let mut deletes = Vec::new();

        for record in existing_records {
            let key = record.match_key();

            if let Some(existing) = matches_by_key.get_mut(&key) {
                existing.push(record);
            } else if mode == ImportMode::Replace
                || desired_set_keys.contains(&(&record.name, record.record_type))
            {
                deletes.push(record.clone());
            }
        }

        // Append leaves what it finds, so a TTL it disagrees with stays.
        let reconcile_ttl = matches!(mode, ImportMode::Upsert | ImportMode::Replace);

        let mut ttl_deletes = Vec::new();
        let mut adds = Vec::new();
        let mut unchanged = 0;
        let mut updated = 0;

        for (desired_record, key) in desired.iter().zip(&desired_keys) {
            let desired_ttl = desired_record.data.ttl;
            let existing = &matches_by_key[key];
            if existing.is_empty() {
                adds.push(desired_record);
                continue;
            }
            let previous_deletes = ttl_deletes.len();

            // Store the old and new TTL as DEL+ADD so IXFR can replay it.
            if reconcile_ttl {
                ttl_deletes.extend(
                    existing
                        .iter()
                        .copied()
                        .filter(|record| record.ttl != desired_ttl)
                        .cloned(),
                );
            }

            if ttl_deletes.len() > previous_deletes {
                updated += 1;
                adds.push(desired_record);
            } else {
                unchanged += 1;
            }
        }

        Self {
            deletes,
            ttl_deletes,
            adds,
            unchanged,
            updated,
        }
    }
}

#[cfg(test)]
mod tests;
