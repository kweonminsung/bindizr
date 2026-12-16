use bindizr_core::dns::name::ZoneName;
use bindizr_core::model::activity_log::{ActivityOperation, ActivityResult};
use bindizr_core::model::role_grant::Action;
use bindizr_core::model::zone::Zone;
use bindizr_db::LockLevel;

use crate::authorization::Caller;
use crate::error::ServiceError;
use crate::types::{UpdateZoneRequest, WriteZoneResponse, ZoneResponse};
use crate::zone::parent_ns_addrs;
use crate::{
    Context, Transaction, activity, notify, record, serial, sync, text, transaction, ttl, zone,
};

/// Outcome of the transactional part of a zone update.
#[derive(Debug, Clone, PartialEq, Eq)]
struct UpdateZoneResult {
    zone: Zone,
    /// Whether the update changed what the catalog publishes: its members are
    /// the enabled zones, listed by name.
    catalog_changed: bool,
}

/// Store the validated zone snapshot, including the unique-name backstop for renames.
pub(crate) async fn update_tx(tx: &mut Transaction<'_>, zone: Zone) -> Result<Zone, ServiceError> {
    let zone_name = zone.name.clone();
    bindizr_db::zone::update_tx(tx, zone)
        .await
        .map_err(|error| {
            if error.is_unique_violation() {
                ServiceError::zone_conflict(format!("zone with name '{zone_name}' already exists"))
            } else {
                ServiceError::internal_with_source("failed to update zone", error)
            }
        })
}

/// Update a zone: omitted fields keep the stored zone's value, and the merge
/// runs inside the transaction, against the locked row.
pub async fn update(
    cx: &Context,
    caller: &Caller,
    zone_name: &ZoneName,
    request: &UpdateZoneRequest,
) -> Result<WriteZoneResponse, ServiceError> {
    let updates_zone = !request.updates_only_parent_ns_addrs();
    let parent_ns_addrs = request
        .parent_ns_addrs
        .as_deref()
        .map(parent_ns_addrs::normalize)
        .transpose();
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
        if updates_zone {
            caller.authorize_zone_action(Action::ZoneUpdate, &existing_zone)?;
        }
        if request.parent_ns_addrs.is_some() {
            caller.authorize_zone_action(Action::DnssecManage, &existing_zone)?;
        }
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
            serial: if updates_zone {
                serial::generate_serial(Some(existing_zone.serial))
            } else {
                existing_zone.serial
            },
            enabled: request.enabled.unwrap_or(existing_zone.enabled),
            parent_ns_addrs: parent_ns_addrs?.or_else(|| existing_zone.parent_ns_addrs.clone()),
            ..existing_zone.clone()
        };

        if candidate.name != existing_zone.name {
            // A new name is `zone:create`'s to give, and its all-zones grant sees
            // all zones, so the conflict below reveals nothing.
            caller.authorize_action(Action::ZoneCreate)?;

            // A longer zone name lengthens every record's wire name, so the
            // records must still fit under it or the zone stops transferring.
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

            // Check rename conflicts without locks to avoid ordering deadlocks.
            // UNIQUE(name) catches races and maps to the same conflict.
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

        if updates_zone {
            zone::validate_record_changes_tx(&mut tx, &candidate, &[], &[]).await?;
        }

        // The change is validated, so a dry run stops here.
        if request.dry_run {
            return Ok(UpdateZoneResult {
                zone: candidate,
                catalog_changed: false,
            });
        }

        if updates_zone {
            sync::withdraw_on_zone_update_tx(&mut tx, &existing_zone, &candidate).await?;
        }
        let updated_zone = update_tx(&mut tx, candidate).await?;
        if updates_zone {
            zone::save_soa_replacement_changes_tx(&mut tx, &existing_zone, &updated_zone).await?;
            zone::sign_and_save_version_tx(&mut tx, &updated_zone, caller.change_origin()).await?;
        }

        let detail = activity::changed(
            "parent_ns_addrs",
            existing_zone.parent_ns_addrs.as_deref().unwrap_or("none"),
            updated_zone.parent_ns_addrs.as_deref().unwrap_or("none"),
        );
        let result = if updates_zone {
            ActivityResult::Changed
        } else {
            activity::update_result(detail.as_deref())
        };
        activity::save_detail_tx(
            &mut tx,
            ActivityOperation::ZoneUpdate,
            result,
            zone::build_activity_target(&updated_zone.name),
            detail,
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
    if !request.dry_run && updates_zone {
        cx.metrics().track_serial_bumps(1);
        notify::send_after_commit(cx, &updated_zone.name).await;
    }

    // Renaming or toggling a zone also changes the catalog seen by secondaries.
    let config = cx.config();

    if !request.dry_run && catalog_changed {
        notify::send_after_commit(cx, &config.dns.catalog_zone_name).await;
    }

    Ok(WriteZoneResponse {
        applied: !request.dry_run,
        dry_run: request.dry_run,
        zone: ZoneResponse::from(&updated_zone),
    })
}
