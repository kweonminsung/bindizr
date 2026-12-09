use bindizr_core::dns::Serial;
use bindizr_core::dns::name::{OwnerName, ZoneName};
use bindizr_core::model::activity_log::ActivityOperation;
use bindizr_core::model::role_grant::Action;
use bindizr_core::model::zone::Zone;
use bindizr_core::model::zone_change::{ChangeOperation, ChangeRecordType, ZoneChange};
use bindizr_db::LockLevel;
use chrono::Utc;

use crate::authorization::Caller;
use crate::error::ServiceError;
use crate::types::{UpdateZoneRequest, WriteZoneResponse, ZoneResponse};
use crate::{Context, activity, dnssec, notify, record, serial, text, transaction, ttl, zone};

/// Outcome of the transactional part of a zone update.
#[derive(Debug, Clone, PartialEq, Eq)]
struct UpdateZoneResult {
    zone: Zone,
    /// Whether the update changed what the catalog publishes: its members are
    /// the enabled zones, listed by name.
    catalog_changed: bool,
}

/// Build the DEL(old)+ADD(new) apex SOA changes for an in-place zone row
/// update, so IXFR consumers replay the SOA transition.
pub(crate) fn soa_replacement_changes(
    old_zone: &Zone,
    new_zone: &Zone,
    new_serial: Serial,
) -> Result<Vec<ZoneChange>, ServiceError> {
    let change = |operation: ChangeOperation, zone: &Zone| -> Result<ZoneChange, ServiceError> {
        Ok(ZoneChange {
            zone_id: old_zone.id,
            serial: new_serial,
            operation,
            record_name: OwnerName::apex(),
            record_type: ChangeRecordType::Soa,
            // The rname was validated where it entered, so a failure is the row's.
            record_value: Some(zone.soa_presentation_rdata().map_err(|error| {
                ServiceError::internal_with_source("failed to encode the SOA mailbox", error)
            })?),
            record_rdata: None,
            record_ttl: zone.default_ttl,
            record_priority: None,
        })
    };

    Ok(vec![
        change(ChangeOperation::Delete, old_zone)?,
        change(ChangeOperation::Add, new_zone)?,
    ])
}

/// Update a zone: omitted fields keep the stored zone's value, and the merge
/// runs inside the transaction, against the locked row.
pub async fn update(
    cx: &Context,
    caller: &Caller,
    zone_name: &ZoneName,
    request: &UpdateZoneRequest,
) -> Result<WriteZoneResponse, ServiceError> {
    // Keep input errors until the locked zone has been authorized.
    let new_zone_name = request
        .name
        .as_deref()
        .map(|new_zone_name| {
            let new_zone_name = zone::normalize_name(new_zone_name)?;
            zone::reject_catalog_zone_name(cx, &new_zone_name)?;
            Ok::<_, ServiceError>(new_zone_name)
        })
        .transpose();
    let mname = request
        .mname
        .as_deref()
        .map(zone::normalize_mname)
        .transpose();
    let rname = request
        .rname
        .as_deref()
        .map(zone::normalize_rname)
        .transpose();
    let default_ttl = request
        .default_ttl
        .map(ttl::validate_default_ttl)
        .transpose();
    let description = request
        .description
        .as_deref()
        .map(|description| {
            text::normalize_description(Some(description), ServiceError::invalid_zone_field)
        })
        .transpose();
    let refresh = request
        .refresh
        .map(|value| ttl::validate_soa_interval(value, "refresh"))
        .transpose();
    let retry = request
        .retry
        .map(|value| ttl::validate_soa_interval(value, "retry"))
        .transpose();
    let expire = request
        .expire
        .map(|value| ttl::validate_soa_interval(value, "expire"))
        .transpose();
    let minimum_ttl = request
        .minimum_ttl
        .map(ttl::validate_minimum_ttl)
        .transpose();

    let mut tx = transaction::begin_tx(cx, "failed to update zone").await?;

    let apply_result: Result<_, ServiceError> = async {
        // Lock the zone row so the serial computed below stays ahead of
        // concurrent record mutations and nsupdate on the same zone.
        let existing_zone =
            zone::lookup_by_name_tx(&mut tx, zone_name, LockLevel::Exclusive).await?;
        let caller = &caller.reauthenticate_tx(&mut tx).await?;
        caller.authorize_zone_action(Action::ZoneUpdate, &existing_zone)?;
        let zone_id = existing_zone.id;

        let candidate = Zone {
            name: new_zone_name?.unwrap_or_else(|| existing_zone.name.clone()),
            mname: mname?.unwrap_or_else(|| existing_zone.mname.clone()),
            rname: rname?.unwrap_or_else(|| existing_zone.rname.clone()),
            default_ttl: default_ttl?.unwrap_or(existing_zone.default_ttl),
            description: description?.unwrap_or_else(|| existing_zone.description.clone()),
            refresh: refresh?.unwrap_or(existing_zone.refresh),
            retry: retry?.unwrap_or(existing_zone.retry),
            expire: expire?.unwrap_or(existing_zone.expire),
            minimum_ttl: minimum_ttl?.unwrap_or(existing_zone.minimum_ttl),
            serial: serial::generate_serial(Some(existing_zone.serial)),
            enabled: request.enabled.unwrap_or(existing_zone.enabled),
            ..existing_zone.clone()
        };

        // A new name is `zone:create`'s to give, and its all-zones grant sees
        // all zones, so the conflict below reveals nothing.
        if candidate.name != existing_zone.name {
            caller.authorize_action(Action::ZoneCreate)?;
        }

        // A longer zone name lengthens every record's wire name, so the
        // records must still fit under it or the zone stops transferring.
        if candidate.name != existing_zone.name {
            let records =
                bindizr_db::record::list_tx(&mut tx, zone_id, LockLevel::Unlocked).await?;

            for record in &records {
                record::validate_record_name_in_zone(&record.name, &candidate.name).map_err(
                    |error| {
                        if caller.sees_record(zone_id, &record.name, Some(record.record_type)) {
                            error
                        } else {
                            ServiceError::invalid_record_name(format!(
                                "a record of the zone would not fit under zone '{}'",
                                candidate.name
                            ))
                        }
                    },
                )?;
            }
        }

        // Check rename conflicts without locks to avoid ordering deadlocks.
        // UNIQUE(name) catches races and maps to the same conflict.
        if candidate.name != existing_zone.name {
            match bindizr_db::zone::get_by_name_tx(&mut tx, &candidate.name, LockLevel::Unlocked)
                .await
            {
                Ok(Some(zone)) if zone.id != zone_id => {
                    return Err(ServiceError::zone_conflict(format!(
                        "zone with name '{}' already exists",
                        candidate.name
                    )));
                }
                Ok(_) => {}
                Err(error) => {
                    return Err(ServiceError::internal_with_source(
                        "failed to update zone",
                        error,
                    ));
                }
            }
        }

        let new_serial = candidate.serial;

        zone::validate_record_changes_tx(&mut tx, &candidate, &[], &[]).await?;

        // The change is validated, so a dry run stops here.
        if request.dry_run {
            return Ok(UpdateZoneResult {
                zone: candidate,
                catalog_changed: false,
            });
        }

        let new_zone_name = candidate.name.clone();

        if !candidate.enabled || candidate.name != existing_zone.name {
            bindizr_db::sync_log::update_closure_by_zone_id_tx(&mut tx, zone_id, Utc::now())
                .await?;
        }
        let updated_zone = bindizr_db::zone::update_tx(&mut tx, candidate)
            .await
            .map_err(|error| {
                // A rename that raced past the pre-check above trips
                // UNIQUE(name); the backstop reads as the same conflict.
                if error.is_unique_violation() {
                    ServiceError::zone_conflict(format!(
                        "zone with name '{new_zone_name}' already exists"
                    ))
                } else {
                    ServiceError::internal_with_source("failed to update zone", error)
                }
            })?;

        // Store the SOA and signature changes under the zone update's serial,
        // then save the version that future IXFR and rollback reads will use.
        let changes = soa_replacement_changes(&existing_zone, &updated_zone, new_serial)?;

        bindizr_db::zone_change::create_many_tx(&mut tx, &changes)
            .await
            .map_err(|error| {
                ServiceError::internal_with_source("failed to create zone change", error)
            })?;

        dnssec::sign_zone_tx(&mut tx, &updated_zone, new_serial).await?;
        zone::save_version_tx(&mut tx, &updated_zone, new_serial, caller.change_origin()).await?;

        activity::save_tx(
            &mut tx,
            ActivityOperation::ZoneUpdate,
            zone::activity_target(&updated_zone.name),
            caller.change_origin(),
        )
        .await?;

        Ok(UpdateZoneResult {
            catalog_changed: existing_zone.name != updated_zone.name
                || existing_zone.enabled != updated_zone.enabled,
            zone: updated_zone,
        })
    }
    .await;

    let UpdateZoneResult {
        zone: updated_zone,
        catalog_changed,
    } = transaction::finish_tx(tx, apply_result, "failed to update zone").await?;

    log::info!(
        "event=zone_update zone={} previous_name={zone_name} new_serial={} zone_id={} dry_run={}",
        updated_zone.name,
        updated_zone.serial,
        updated_zone.id,
        request.dry_run
    );

    // Announce the zone's new serial after its data and version have committed.
    if !request.dry_run {
        cx.metrics().track_serial_bumps(1);
        notify::notify_after_update(cx, &updated_zone.name).await;
    }

    // Renaming or toggling a zone also changes the catalog seen by secondaries.
    let config = cx.config();

    if !request.dry_run && catalog_changed {
        notify::notify_after_update(cx, &config.dns.catalog_zone_name).await;
    }

    Ok(WriteZoneResponse {
        applied: !request.dry_run,
        dry_run: request.dry_run,
        zone: ZoneResponse::from(&updated_zone),
    })
}
