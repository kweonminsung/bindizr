//! Zone serial history: version listing, rewinding the records to a serial,
//! and serial-based rollback.

mod prune;
mod rewind;

use std::collections::{HashMap, HashSet};

use bindizr_core::dns::Serial;
use bindizr_core::dns::name::ZoneName;
use bindizr_core::dns::record::SoaMailbox;
use bindizr_core::model::activity_log::ActivityOperation;
use bindizr_core::model::record::{Record, RecordData, RecordId, RecordKey};
use bindizr_core::model::role_grant::Action;
use bindizr_core::model::zone::Zone;
use bindizr_core::model::zone_version::VersionFilter;
use bindizr_db::LockLevel;
use chrono::Utc;
pub(crate) use prune::prune_by_zone_id_tx;

use crate::authorization::Caller;
use crate::error::ServiceError;
use crate::record::RecordConstraintIndex;
use crate::types::{
    DiffZoneVersionsResponse, GetZoneVersionResponse, PaginatedResponse, RollbackZoneResponse,
    RollbackZoneSummaryResponse, Run, VersionRecordResponse, ZoneVersionResponse,
};
use crate::zone::diff;
use crate::{
    Context, Transaction, activity, notify, pagination, record, serial, transaction, zone,
};

/// Validate that a serial is diffable: only if it is the current serial or has a version.
async fn validate_serial_diffable_tx(
    tx: &mut Transaction<'_>,
    zone: &Zone,
    serial: Serial,
) -> Result<(), ServiceError> {
    if serial == zone.serial {
        return Ok(());
    }

    bindizr_db::zone_version::get_by_serial_tx(tx, zone.id, serial)
        .await?
        .ok_or_else(|| ServiceError::version_not_found(&zone.name, serial))?;

    Ok(())
}

/// List the versions `filter` covers, newest serial first.
pub async fn list_versions(
    cx: &Context,
    caller: &Caller,
    zone_name: &ZoneName,
    limit: Option<u32>,
    offset: Option<u64>,
    filter: VersionFilter,
) -> Result<PaginatedResponse<ZoneVersionResponse>, ServiceError> {
    pagination::validate_page_limit(limit)?;

    let zone = zone::lookup_by_name(cx, zone_name).await?;
    caller.authorize_zone_action(Action::ZoneRead, &zone)?;

    let total = bindizr_db::zone_version::count_by_filter(cx.db(), zone.id, filter).await?;
    let versions =
        bindizr_db::zone_version::list_by_filter(cx.db(), zone.id, filter, limit, offset).await?;
    let items: Vec<_> = versions
        .iter()
        .map(ZoneVersionResponse::try_from)
        .collect::<Result<_, _>>()?;

    Ok(pagination::build_paginated_response(
        items, limit, offset, total,
    ))
}

/// Get the version at `serial` together with the records rewound to it.
pub async fn get_version(
    cx: &Context,
    caller: &Caller,
    zone_name: &ZoneName,
    serial: Serial,
) -> Result<GetZoneVersionResponse, ServiceError> {
    let mut tx = transaction::begin_read_tx(cx, "failed to load version").await?;

    let result: Result<_, ServiceError> = async {
        let zone = zone::lookup_by_name_tx(&mut tx, zone_name, LockLevel::Shared).await?;
        let read = caller
            .reauthenticate_tx(&mut tx)
            .await?
            .authorize_whole_zone_read(&zone)?;
        let version = bindizr_db::zone_version::get_by_serial_tx(&mut tx, zone.id, serial)
            .await?
            .ok_or_else(|| ServiceError::version_not_found(&zone.name, serial))?;

        let records = read.readable_records(
            rewind::list_records_at_serial_tx(&mut tx, zone.id, serial, zone.serial).await?,
        );

        Ok((zone, version, records))
    }
    .await;

    let (zone, version, records) =
        transaction::finish_tx(tx, result, "failed to load version").await?;

    Ok(GetZoneVersionResponse {
        version: ZoneVersionResponse::try_from(&version)?,
        records: records
            .as_slice()
            .iter()
            .map(|record| VersionRecordResponse::from_record(record, &zone.name))
            .collect(),
    })
}

/// Diff two zone serials, each current or saved; `to_serial` defaults to current.
pub async fn diff_versions(
    cx: &Context,
    caller: &Caller,
    zone_name: &ZoneName,
    from_serial: Serial,
    to_serial: Option<Serial>,
) -> Result<DiffZoneVersionsResponse, ServiceError> {
    let mut tx = transaction::begin_read_tx(cx, "failed to diff versions").await?;

    let result: Result<_, ServiceError> = async {
        let zone = zone::lookup_by_name_tx(&mut tx, zone_name, LockLevel::Shared).await?;
        let read = caller
            .reauthenticate_tx(&mut tx)
            .await?
            .authorize_whole_zone_read(&zone)?;

        let to_serial = to_serial.unwrap_or(zone.serial);

        validate_serial_diffable_tx(&mut tx, &zone, from_serial).await?;
        validate_serial_diffable_tx(&mut tx, &zone, to_serial).await?;

        let from_records =
            rewind::list_records_at_serial_tx(&mut tx, zone.id, from_serial, zone.serial).await?;
        let to_records =
            rewind::list_records_at_serial_tx(&mut tx, zone.id, to_serial, zone.serial).await?;

        Ok(DiffZoneVersionsResponse {
            from_serial,
            to_serial,
            diff: diff::build_record_diff(
                &zone,
                &read.readable_records(from_records),
                &read.readable_records(to_records),
            ),
        })
    }
    .await;

    transaction::finish_tx(tx, result, "failed to diff versions").await
}

/// Restore records and SOA metadata at `target_serial`, advancing to a new serial.
/// Versions exclude the zone name, so rollback preserves it.
pub async fn rollback(
    cx: &Context,
    caller: &Caller,
    zone_name: &ZoneName,
    target_serial: Serial,
    run: Run,
) -> Result<RollbackZoneResponse, ServiceError> {
    let mut tx = transaction::begin_tx(cx, "failed to roll back zone").await?;

    let apply_result: Result<_, ServiceError> = async {
        let zone = zone::lookup_by_name_tx(&mut tx, zone_name, LockLevel::Exclusive).await?;
        let caller = &caller.reauthenticate_tx(&mut tx).await?;

        // A rollback rewrites the zone's SOA and its records whole, from the
        // stored version it reads.
        caller.authorize_zone_action(Action::ZoneUpdate, &zone)?;
        caller.authorize_whole_zone(Action::RecordRead, &zone)?;
        caller.authorize_whole_zone(Action::RecordCreate, &zone)?;
        caller.authorize_whole_zone(Action::RecordDelete, &zone)?;

        if !zone.serial.is_newer_than(target_serial) {
            return Err(ServiceError::invalid_input(format!(
                "target serial {target_serial} must be less than the current serial {}",
                zone.serial
            )));
        }

        let version = bindizr_db::zone_version::get_by_serial_tx(&mut tx, zone.id, target_serial)
            .await?
            .ok_or_else(|| ServiceError::version_not_found(&zone.name, target_serial))?;

        let new_serial = serial::generate_serial(Some(zone.serial));

        // SOA metadata comes back from the version; identity and creation
        // time are not part of one and stay.
        let rname = SoaMailbox::from_encoded(&version.rname)
            .to_email()
            .map_err(|error| {
                ServiceError::internal_with_source("failed to decode version rname", error)
            })?;
        let restored_zone = Zone {
            id: zone.id,
            name: zone.name.clone(),
            mname: version.mname.clone(),
            rname,
            default_ttl: version.default_ttl,
            serial: new_serial,
            refresh: version.refresh,
            retry: version.retry,
            expire: version.expire,
            dnssec_policy_id: zone.dnssec_policy_id,
            parent_ns_addrs: zone.parent_ns_addrs.clone(),
            enabled: zone.enabled,
            description: zone.description.clone(),
            minimum_ttl: version.minimum_ttl,
            created_at: zone.created_at,
        };
        let soa_changed = zone.soa_metadata_differs(&restored_zone);

        let current_records =
            bindizr_db::record::list_tx(&mut tx, zone.id, LockLevel::Exclusive).await?;
        let target_records =
            rewind::rewind_records_to_serial_tx(&mut tx, zone.id, target_serial, zone.serial)
                .await?;

        // Diff current vs target, import-Replace style.
        let mut target_by_key: HashMap<RecordKey, Vec<RecordData>> = HashMap::new();

        for record in target_records {
            target_by_key
                .entry(record.match_key())
                .or_default()
                .push(record);
        }

        let mut records_to_delete: Vec<Record> = Vec::new();
        let mut unchanged = 0usize;
        let mut record_data_to_add: Vec<RecordData> = Vec::new();

        for record in &current_records {
            let key = record.match_key();

            match target_by_key.get_mut(&key).and_then(Vec::pop) {
                Some(target_record) => {
                    // A TTL change is a DEL + ADD pair, which RFC 2181,
                    // Section 5.2 requires: one name and type, one TTL.
                    if record.ttl == target_record.ttl {
                        unchanged += 1;
                    } else {
                        records_to_delete.push(record.clone());
                        record_data_to_add.push(target_record);
                    }
                }
                None => records_to_delete.push(record.clone()),
            }
        }

        record_data_to_add.extend(target_by_key.into_values().flatten());

        let deleted_record_ids: HashSet<RecordId> =
            records_to_delete.iter().map(|record| record.id).collect();

        // Validate the post-delete state and extend it only with accepted additions.
        let mut constraints = RecordConstraintIndex::new(
            current_records
                .iter()
                .filter(|record| !deleted_record_ids.contains(&record.id)),
        );

        let mut records_to_create: Vec<Record> = Vec::with_capacity(record_data_to_add.len());

        for target_record in &record_data_to_add {
            // The history predates the zone's current name, which may no
            // longer fit the names it restores.
            record::validate_record_name_in_zone(&target_record.name, &zone.name)?;
            constraints.validate(
                &target_record.name,
                target_record.record_type,
                &target_record.value,
                target_record.ttl,
                target_record.priority,
            )?;
            let record = Record {
                id: RecordId::UNWRITTEN,
                name: target_record.name.clone(),
                record_type: target_record.record_type,
                value: target_record.value.clone(),
                ttl: target_record.ttl,
                priority: target_record.priority,
                zone_id: zone.id,
                created_at: Utc::now(),
            };
            constraints.insert(&record);
            records_to_create.push(record);
        }

        zone::validate_record_changes_tx(
            &mut tx,
            &restored_zone,
            &records_to_delete,
            &records_to_create,
        )
        .await?;

        let summary = RollbackZoneSummaryResponse {
            added: records_to_create.len() as u64,
            deleted: records_to_delete.len() as u64,
            unchanged: unchanged as u64,
            soa_changed,
        };

        // A preview stops after the rewind and validation, before restoring rows.
        if run.is_dry_run() {
            return Ok((
                RollbackZoneResponse {
                    applied: false,
                    dry_run: true,
                    target_serial,
                    new_serial,
                    summary,
                },
                zone.name.clone(),
                false,
            ));
        }

        // Restore metadata and records as a new version in this transaction.
        let restored_zone = zone::update_tx(&mut tx, restored_zone).await?;

        // Store the SOA pair with the other changes so every serial has a step.
        // Without a change row at that serial, IXFR treats it as a gap and must
        // fall back to AXFR.
        zone::save_soa_replacement_changes_tx(&mut tx, &zone, &restored_zone).await?;

        record::delete_with_changes_tx(&mut tx, new_serial, &records_to_delete).await?;
        record::create_with_changes_tx(&mut tx, new_serial, &records_to_create).await?;

        // The restored user plane gets fresh signatures; old RRSIGs are
        // never restored (derived changes are skipped on rewind).
        zone::sign_and_save_version_tx(&mut tx, &restored_zone, caller.change_origin()).await?;

        activity::save_tx(
            &mut tx,
            ActivityOperation::ZoneRollback,
            zone::build_activity_target(&restored_zone.name),
            caller.change_origin(),
        )
        .await?;

        Ok((
            RollbackZoneResponse {
                applied: true,
                dry_run: false,
                target_serial,
                new_serial,
                summary,
            },
            zone.name.clone(),
            true,
        ))
    }
    .await;

    let (response, zone_name, applied) =
        transaction::finish_tx(tx, apply_result, "failed to roll back zone").await?;

    // Announce only an applied rollback after its new version has committed.
    if applied {
        cx.metrics().track_serial_bumps(1);
        log::info!(
            "event=zone_rollback zone={zone_name} target_serial={} new_serial={} added={} deleted={}",
            response.target_serial,
            response.new_serial,
            response.summary.added,
            response.summary.deleted
        );

        notify::send_after_commit(cx, &zone_name).await;
    }

    Ok(response)
}
