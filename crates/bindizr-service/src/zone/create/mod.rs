use bindizr_core::model::activity_log::ActivityOperation;
use bindizr_core::model::record::RecordType;
use bindizr_core::model::role_grant::Action;
use bindizr_core::model::zone::{Zone, ZoneId};
use chrono::Utc;

use crate::authorization::Caller;
use crate::error::ServiceError;
use crate::types::{CreateZoneRequest, WriteZoneResponse, ZoneResponse};
use crate::zone::parent_ns_addrs;
use crate::{Context, Transaction, activity, notify, record, serial, text, transaction, ttl, zone};

/// Create a zone and NOTIFY the catalog; add an ordinary apex NS naming MNAME
/// unless opted out. Additional NS records are caller-managed.
pub async fn create(
    cx: &Context,
    caller: &Caller,
    request: &CreateZoneRequest,
) -> Result<WriteZoneResponse, ServiceError> {
    caller.authorize_action(Action::ZoneCreate)?;
    if request.parent_ns_addrs.is_some() {
        caller.authorize_action(Action::DnssecManage)?;
    }

    // Parent/child zones are allowed; only the same normalized zone name is rejected.
    // Names are stored normalized, so an exact lookup is enough to detect a collision.
    let candidate = prepare_create(cx, request)?;
    let zone_name = &candidate.name;

    if bindizr_db::zone::get_by_name(cx.db(), zone_name)
        .await
        .map_err(|error| ServiceError::internal_with_source("failed to create zone", error))?
        .is_some()
    {
        return Err(ServiceError::zone_conflict(format!(
            "zone with name '{zone_name}' already exists"
        )));
    }

    let mut tx = transaction::begin_tx(cx, "failed to create zone").await?;

    let apply_result: Result<_, ServiceError> = async {
        let caller = &caller.reauthenticate_tx(&mut tx).await?;
        caller.authorize_action(Action::ZoneCreate)?;
        if request.parent_ns_addrs.is_some() {
            caller.authorize_action(Action::DnssecManage)?;
        }

        // The NS type owns its row form, so the seeded value is encoded as any NS is.
        let apex_ns_value = request
            .apex_ns
            .then(|| RecordType::Ns.encoded_value(&candidate.mname, None))
            .transpose()
            .map_err(ServiceError::invalid_record_value)?;

        if request.dry_run {
            return Ok(candidate);
        }

        let created_zone = create_tx(&mut tx, candidate).await?;

        if let Some(apex_ns_value) = apex_ns_value {
            record::seed_apex_ns_tx(&mut tx, &created_zone, apex_ns_value).await?;
        }

        zone::save_version_tx(
            &mut tx,
            &created_zone,
            created_zone.serial,
            caller.change_origin(),
        )
        .await?;

        activity::save_tx(
            &mut tx,
            ActivityOperation::ZoneCreate,
            zone::build_activity_target(&created_zone.name),
            caller.change_origin(),
        )
        .await?;

        Ok(created_zone)
    }
    .await;

    let created_zone = transaction::finish_tx(tx, apply_result, "failed to create zone").await?;

    log::info!(
        "event=zone_create zone={} mname={} serial={} zone_id={} dry_run={}",
        created_zone.name,
        created_zone.mname,
        created_zone.serial,
        created_zone.id,
        request.dry_run
    );

    // Send catalog NOTIFY so secondaries pick up the new zone
    let config = cx.config();

    if !request.dry_run {
        cx.metrics().track_serial_bumps(1);
        if created_zone.enabled {
            notify::send_after_commit(cx, &config.dns.catalog_zone_name).await;
        }
    }

    Ok(WriteZoneResponse {
        applied: !request.dry_run,
        dry_run: request.dry_run,
        zone: ZoneResponse::from(&created_zone),
    })
}

/// Resolve creation defaults once, before opening the transaction.
fn prepare_create(cx: &Context, request: &CreateZoneRequest) -> Result<Zone, ServiceError> {
    let zone_name = zone::normalize_name(&request.name)?;
    zone::reject_catalog_zone_name(cx, &zone_name)?;
    let defaults = &cx.config().dns.zone_defaults;
    let mname = zone::normalize_mname(&request.mname)?;
    let rname = zone::normalize_rname(&request.rname)?;
    let default_ttl = ttl::validate_default_ttl(
        request
            .default_ttl
            .unwrap_or(i64::from(defaults.default_ttl)),
    )?;

    Ok(Zone {
        id: ZoneId::UNWRITTEN,
        name: zone_name,
        mname,
        rname,
        dnssec_policy_id: None,
        parent_ns_addrs: request
            .parent_ns_addrs
            .as_deref()
            .map(parent_ns_addrs::normalize)
            .transpose()?,
        enabled: request.apex_ns,
        description: text::normalize_description(
            request.description.as_deref(),
            ServiceError::invalid_zone_field,
        )?,
        default_ttl,
        serial: request
            .serial
            .unwrap_or_else(|| serial::generate_serial(None)),
        refresh: ttl::normalize_soa_interval(request.refresh, defaults.refresh, "refresh")?,
        retry: ttl::normalize_soa_interval(request.retry, defaults.retry, "retry")?,
        expire: ttl::normalize_soa_interval(request.expire, defaults.expire, "expire")?,
        minimum_ttl: ttl::normalize_minimum_ttl(request.minimum_ttl, defaults.minimum_ttl)?,
        created_at: Utc::now(),
    })
}

/// Insert a prepared zone; the caller owns authorization, records and versioning.
pub(crate) async fn create_tx(tx: &mut Transaction<'_>, zone: Zone) -> Result<Zone, ServiceError> {
    let zone_name = zone.name.clone();
    bindizr_db::zone::create_tx(tx, zone)
        .await
        .map_err(|error| {
            if error.is_unique_violation() {
                ServiceError::zone_conflict(format!("zone with name '{zone_name}' already exists"))
            } else {
                ServiceError::internal_with_source("failed to create zone", error)
            }
        })
}

#[cfg(test)]
mod tests;
