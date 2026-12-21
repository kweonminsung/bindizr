use std::time::Instant;

use bindizr_core::dns::name::OwnerName;
use bindizr_core::model::activity_log::ActivityOperation;
use bindizr_core::model::record::{Record, RecordData, RecordId};
use bindizr_core::model::role_grant::Action;
use bindizr_db::LockLevel;
use chrono::Utc;

use crate::authorization::{Caller, RecordAccess};
use crate::error::ServiceError;
use crate::record::RecordConstraintIndex;
use crate::types::{
    CreateBulkRecordsRequest, CreateBulkRecordsResponse, RecordDiffResponse, RecordResponse,
};
use crate::zone::diff;
use crate::{Context, activity, dnssec, notify, record, serial, time, transaction, zone};

/// Per-stage timings, emitted as one debug summary after commit + NOTIFY.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
struct BulkTimings {
    load_zone_ms: f64,
    load_existing_ms: f64,
    build_index_ms: f64,
    build_records_ms: f64,
    db_write_ms: f64,
    serial_ms: f64,
}

/// Insert records atomically after locking and authorizing the zone, with one serial,
/// version, and post-commit NOTIFY; a dry run validates and returns the proposed rows.
pub async fn create_bulk(
    cx: &Context,
    caller: &Caller,
    request: &CreateBulkRecordsRequest,
) -> Result<CreateBulkRecordsResponse, ServiceError> {
    let zone_name = zone::normalize_name(&request.zone_name)?;
    let records = &request.records;

    let total_started = Instant::now();

    // Parse outside the lock, keeping target types apart from field errors
    // so the authorization gate can run before a malformed value is reported.
    let started = Instant::now();
    let prepared: Vec<_> = records
        .iter()
        .map(|record| {
            record::parse_record_fields(
                &record.record_type,
                &record.value,
                record.ttl,
                record.priority,
            )
        })
        .collect();
    let owners: Vec<_> = records
        .iter()
        .map(|record| record::normalize_record_owner_name(&record.name, &zone_name))
        .collect();
    let prepare_ms = time::elapsed_ms(started);

    let mut timings = BulkTimings::default();

    let mut tx = transaction::begin_tx(cx, "failed to create records").await?;

    let apply_result: Result<_, ServiceError> = async {
        let started = Instant::now();

        let zone = zone::lookup_by_name_tx(&mut tx, &zone_name, LockLevel::Exclusive).await?;
        let caller = &caller.reauthenticate_tx(&mut tx).await?;

        timings.load_zone_ms = time::elapsed_ms(started);

        // Authorize before loading existing record rows so an ungranted caller
        // gets 404 instead of constraint details; dry runs included.
        // An unparseable owner or type does not identify a write.
        let writes: Vec<RecordAccess> = prepared
            .iter()
            .zip(&owners)
            .filter_map(|((record_type, _), owner)| {
                record_type
                    .zip(owner.as_ref().ok())
                    .map(|(record_type, owner)| RecordAccess {
                        action: Action::RecordCreate,
                        relative_name: owner.clone(),
                        record_type: Some(record_type),
                    })
            })
            .collect();
        caller.authorize_record_access(&zone, &writes)?;

        if records.is_empty() {
            return Err(ServiceError::invalid_input(
                "no records provided for bulk insert",
            ));
        }
        let prepared: Vec<_> = prepared
            .into_iter()
            .map(|(_, fields)| fields)
            .collect::<Result<_, _>>()?;

        // Only records whose owner name appears in the batch can conflict, so
        // load just those instead of the whole zone.
        let started = Instant::now();
        let mut batch_owners: Vec<OwnerName> = writes
            .iter()
            .map(|write| write.relative_name.clone())
            .collect();
        batch_owners.sort();
        batch_owners.dedup();

        let existing_records = bindizr_db::record::list_by_names_tx(
            &mut tx,
            zone.id,
            &batch_owners,
            LockLevel::Exclusive,
        )
        .await
        .map_err(|error| ServiceError::internal_with_source("failed to create records", error))?;

        timings.load_existing_ms = time::elapsed_ms(started);

        let new_serial = serial::generate_serial(Some(zone.serial));

        // Index existing identities once; accepted candidates extend the same state.
        let started = Instant::now();
        let mut constraints = RecordConstraintIndex::new(existing_records.iter());

        timings.build_index_ms = time::elapsed_ms(started);

        let started = Instant::now();
        let mut records_to_create = Vec::with_capacity(prepared.len());

        for (prepared_record, owner) in prepared.iter().zip(owners) {
            let owner = owner?;

            // Fixed at write time: a later zone TTL change will not move it.
            let ttl = prepared_record.ttl.unwrap_or(zone.default_ttl);

            constraints.validate(
                &owner,
                prepared_record.record_type,
                &prepared_record.value,
                ttl,
                prepared_record.priority,
            )?;

            let record = Record {
                id: RecordId::UNWRITTEN,
                name: owner,
                record_type: prepared_record.record_type,
                value: prepared_record.value.clone(),
                ttl,
                priority: prepared_record.priority,
                zone_id: zone.id,
                created_at: Utc::now(),
            };
            constraints.insert(&record);
            records_to_create.push(record);
        }

        timings.build_records_ms = time::elapsed_ms(started);

        zone::validate_record_changes_tx(&mut tx, &zone, &[], &records_to_create).await?;

        let (created_records, diff) = if request.dry_run {
            // `after` = existing plus the inserts, so an insert into an
            // existing record set reads as `changed`, not a bare `added`.
            let existing = caller
                .readable_records(existing_records.into_iter().map(|record| (zone.id, record)));
            let diff = diff::build_record_preview(
                &zone,
                existing,
                &[],
                records_to_create.iter().cloned().map(RecordData::from),
            );

            (records_to_create, diff)
        } else {
            let started = Instant::now();

            let created_records =
                record::create_with_changes_tx(&mut tx, new_serial, &records_to_create).await?;

            timings.db_write_ms = time::elapsed_ms(started);

            let started = Instant::now();

            dnssec::sign_zone_tx(&mut tx, &zone, new_serial).await?;

            // Advance the serial once so IXFR consumers detect the batch.
            zone::advance_serial_tx(&mut tx, &zone, new_serial, caller.change_origin()).await?;

            timings.serial_ms = time::elapsed_ms(started);

            activity::save_many_tx(
                &mut tx,
                ActivityOperation::RecordBulkCreate,
                created_records
                    .iter()
                    .map(|record| record::build_activity_target(&zone.name, record))
                    .collect(),
                caller.change_origin(),
            )
            .await?;

            (created_records, RecordDiffResponse::default())
        };

        // Carry grants out of the locked snapshot; render values after commit.
        let records: Vec<_> = created_records
            .into_iter()
            .map(|record| {
                let actions =
                    caller.record_actions(record.zone_id, &record.name, record.record_type);
                (record, actions)
            })
            .collect();

        Ok((records, zone.name, diff))
    }
    .await;

    let (created_records, zone_name, diff) =
        transaction::finish_tx(tx, apply_result, "failed to create records").await?;

    log::info!(
        "event=record_bulk_create zone={zone_name} count={} dry_run={}",
        created_records.len(),
        request.dry_run
    );

    let started = Instant::now();

    if !request.dry_run {
        cx.metrics().track_serial_bumps(1);
        notify::send_after_commit(cx, &zone_name).await;
    }

    let notify_ms = time::elapsed_ms(started);

    // Per-stage breakdown for profiling; debug-gated so it stays out of
    // normal (info-level) runs. NOTIFY is inline only in sync apply mode.
    log::debug!(
        "event=record_bulk_create_timing zone={zone_name} count={} prepare_ms={prepare_ms:.1} load_zone_ms={:.1} \
         load_existing_ms={:.1} build_index_ms={:.1} build_records_ms={:.1} \
         db_write_ms={:.1} serial_ms={:.1} notify_ms={notify_ms:.1} total_ms={:.1}",
        created_records.len(),
        timings.load_zone_ms,
        timings.load_existing_ms,
        timings.build_index_ms,
        timings.build_records_ms,
        timings.db_write_ms,
        timings.serial_ms,
        time::elapsed_ms(total_started)
    );

    let records: Vec<_> = created_records
        .into_iter()
        .map(|(record, actions)| RecordResponse::from_record(&record, &zone_name, actions))
        .collect();

    Ok(CreateBulkRecordsResponse {
        applied: !request.dry_run,
        dry_run: request.dry_run,
        added: if request.dry_run {
            0
        } else {
            records.len() as u64
        },
        records,
        diff,
    })
}
