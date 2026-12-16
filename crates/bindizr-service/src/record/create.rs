use std::slice;

use bindizr_core::model::activity_log::ActivityOperation;
use bindizr_core::model::record::{Record, RecordData, RecordId};
use bindizr_core::model::role_grant::Action;
use bindizr_db::LockLevel;
use chrono::Utc;

use crate::authorization::{Caller, RecordAccess};
use crate::error::ServiceError;
use crate::record::ParsedRecord;
use crate::types::{CreateRecordRequest, RecordDiffResponse, RecordResponse, WriteRecordResponse};
use crate::zone::diff;
use crate::{Context, activity, dnssec, notify, record, serial, transaction, zone};

/// Create a record, bumping the zone serial and recording an ADD change
/// for IXFR. `caller` is authorized against the zone this tx locked.
pub async fn create(
    cx: &Context,
    caller: &Caller,
    request: &CreateRecordRequest,
) -> Result<WriteRecordResponse, ServiceError> {
    let (record_type, fields) = record::parse_record_fields(
        &request.record_type,
        &request.value,
        request.ttl,
        request.priority,
    );

    let zone_name = zone::normalize_name(&request.zone_name)?;
    let owner = record::normalize_record_owner_name(&request.name, &zone_name);

    let mut tx = transaction::begin_tx(cx, "failed to create record").await?;

    let apply_result: Result<_, ServiceError> = async {
        let zone = zone::lookup_by_name_tx(&mut tx, &zone_name, LockLevel::Exclusive).await?;
        let caller = &caller.reauthenticate_tx(&mut tx).await?;

        let write = owner
            .as_ref()
            .ok()
            .zip(record_type)
            .map(|(owner, record_type)| RecordAccess {
                action: Action::RecordCreate,
                relative_name: owner.clone(),
                record_type: Some(record_type),
            });
        caller.authorize_record_access(&zone, write.as_slice())?;

        let ParsedRecord {
            record_type,
            value: record_value,
            priority,
            ttl,
        } = fields?;
        let owner = owner?;

        // Only records sharing the owner name can conflict, so load just
        // those instead of the whole zone.
        let records_at_name = bindizr_db::record::list_by_name_tx(&mut tx, zone.id, &owner)
            .await
            .map_err(|error| {
                ServiceError::internal_with_source("failed to create record", error)
            })?;

        // Fixed at write time: a later zone TTL change will not move it.
        let ttl = ttl.unwrap_or(zone.default_ttl);

        record::validate_record_constraints(
            &records_at_name,
            &owner,
            record_type,
            &record_value,
            ttl,
            priority,
            None,
        )?;

        let candidate = Record {
            id: RecordId::UNWRITTEN,
            name: owner,
            record_type,
            value: record_value,
            ttl,
            priority,
            zone_id: zone.id,
            created_at: Utc::now(),
        };

        zone::validate_record_changes_tx(&mut tx, &zone, &[], slice::from_ref(&candidate)).await?;

        let new_serial = serial::generate_serial(Some(zone.serial));
        let actions = caller.record_actions(zone.id, &candidate.name, candidate.record_type);

        // The record is validated and authorized, so a dry run stops here
        // with its preview; the owner's rows frame the diff.
        if request.dry_run {
            let existing = caller
                .readable_records(records_at_name.into_iter().map(|record| (zone.id, record)));
            let diff = diff::build_record_preview(
                &zone,
                existing,
                &[],
                [RecordData::from(candidate.clone())],
            );

            return Ok((candidate, zone.name, diff, actions));
        }

        // Persist the validated record, its signed view, and their changes under one serial.
        let created_record =
            record::create_with_changes_tx(&mut tx, new_serial, slice::from_ref(&candidate))
                .await?
                .pop()
                .ok_or_else(|| ServiceError::internal("record insert returned no row"))?;

        dnssec::sign_zone_tx(&mut tx, &zone, new_serial).await?;

        // Advance the serial once so IXFR consumers detect the change
        zone::advance_serial_tx(&mut tx, &zone, new_serial, caller.change_origin()).await?;

        activity::save_tx(
            &mut tx,
            ActivityOperation::RecordCreate,
            record::build_activity_target(&zone.name, &created_record),
            caller.change_origin(),
        )
        .await?;

        // Only a preview carries the diff.
        Ok((
            created_record,
            zone.name,
            RecordDiffResponse::default(),
            actions,
        ))
    }
    .await;

    let (created_record, zone_name, diff, actions) =
        transaction::finish_tx(tx, apply_result, "failed to create record").await?;

    log::info!(
        "event=record_create dry_run={} zone={zone_name} name={} type={} ttl={} priority={} record_id={}",
        request.dry_run,
        created_record.name,
        created_record.record_type,
        created_record.ttl,
        created_record
            .priority
            .map_or("null".to_string(), |value| value.to_string()),
        created_record.id
    );

    // Request secondary transfers only after the new record is committed.
    if !request.dry_run {
        cx.metrics().track_serial_bumps(1);
        notify::send_after_commit(cx, &zone_name).await;
    }

    Ok(WriteRecordResponse {
        applied: !request.dry_run,
        dry_run: request.dry_run,
        record: RecordResponse::from_record(&created_record, &zone_name, actions),
        diff,
    })
}
