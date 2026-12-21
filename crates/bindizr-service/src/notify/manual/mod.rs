//! Manual NOTIFY requests after authorization and optional zone serial increments.

use std::sync::Arc;

use bindizr_core::dns::name::ZoneName;
use bindizr_core::model::activity_log::{ActivityOperation, ActivityResult, ActivityTarget};
use bindizr_core::model::role_grant::Action;
use bindizr_core::model::secondary::Secondary;
use bindizr_db::LockLevel;

use crate::authorization::Caller;
use crate::error::ServiceError;
use crate::notify::delivery::{NotifyReplyRequirement, SendZoneError};
use crate::notify::{self, NotifyScope, NotifyTarget, SendError, Zones, delivery};
use crate::sync::NotifyAttempt;
use crate::types::{MessageResponse, NotifySerial};
use crate::{Context, activity, secondary, sync, transaction, zone};

/// Send a manual NOTIFY to the requested destination and audit success.
pub async fn send(
    cx: &Arc<Context>,
    caller: &Caller,
    target: NotifyTarget<'_>,
    serial: NotifySerial,
) -> Result<MessageResponse, ServiceError> {
    let (serial_bumped, message) = match (target.zones, target.secondaries) {
        (NotifyScope::One(zone_name), NotifyScope::One(secondary_name)) => {
            if serial == NotifySerial::Bump {
                return Err(ServiceError::invalid_input(
                    "a targeted re-notification preserves the zone serial",
                ));
            }
            (
                false,
                send_targeted(cx, caller, zone_name, secondary_name).await?,
            )
        }
        (NotifyScope::One(zone_name), NotifyScope::All) => {
            let serial_bumped = prepare_zone_send(cx, caller, zone_name, serial).await?;
            notify::dispatch(cx, Zones::One(zone_name)).await?;
            (
                serial_bumped,
                format!("NOTIFY sent successfully for zone: {zone_name}"),
            )
        }
        (NotifyScope::All, NotifyScope::All) => {
            caller.authorize_action(Action::ZoneUpdate)?;
            let zone_names: Vec<_> = zone::list_enabled(cx)
                .await?
                .into_iter()
                .map(|zone| zone.name)
                .collect();
            let serial_bumped = if serial == NotifySerial::Bump {
                bump_zone_serials(cx, caller, zone_names.iter().cloned()).await?
            } else {
                false
            };
            notify::dispatch(cx, Zones::Many(zone_names)).await?;
            (
                serial_bumped,
                "NOTIFY sent successfully for all enabled zones".to_string(),
            )
        }
        (NotifyScope::All, NotifyScope::One(_)) => {
            return Err(ServiceError::invalid_input(
                "select a zone when notifying a specific secondary",
            ));
        }
    };

    if !serial_bumped {
        activity::save_result(
            cx,
            ActivityOperation::ZoneNotify,
            ActivityResult::Succeeded,
            match target.zones {
                NotifyScope::One(zone_name) => zone::build_activity_target(zone_name),
                NotifyScope::All => ActivityTarget::default(),
            },
            caller.change_origin(),
        )
        .await;
    }

    let suffix = if serial_bumped {
        " (serial bumped)"
    } else {
        ""
    };
    Ok(MessageResponse {
        message: format!("{message}{suffix}"),
    })
}

/// Retry one incident, require acceptance, and record the result for the reserved attempt.
async fn send_targeted(
    cx: &Context,
    caller: &Caller,
    zone_name: &ZoneName,
    secondary_name: &str,
) -> Result<String, ServiceError> {
    let (secondary, attempt) = prepare_targeted_send(cx, caller, zone_name, secondary_name).await?;
    let message = format!("NOTIFY accepted for {zone_name} by {}", secondary.name);
    let result = delivery::send_to(
        cx,
        zone_name,
        [secondary],
        NotifyReplyRequirement::Acceptance,
    )
    .await;
    let outcome = match &result {
        Ok(()) => Ok(()),
        Err(SendZoneError::Service(_)) => {
            Err("Bindizr could not prepare the NOTIFY request".to_string())
        }
        Err(error) => Err(error.to_string()),
    };
    attempt.save_result(cx, outcome).await?;
    result.map_err(SendError::from)?;
    Ok(message)
}

/// Lock and authorize the requested zone and secondary for an incident retry.
async fn prepare_targeted_send(
    cx: &Context,
    caller: &Caller,
    zone_name: &ZoneName,
    secondary_name: &str,
) -> Result<(Secondary, NotifyAttempt), ServiceError> {
    let secondary_name = secondary::normalize_name(secondary_name)?;
    let mut tx = transaction::begin_tx(cx, "failed to reserve sync notification").await?;

    let apply_result: Result<_, ServiceError> = async {
        let zone = zone::lookup_by_name_tx(&mut tx, zone_name, LockLevel::Shared).await?;
        caller
            .reauthenticate_tx(&mut tx)
            .await?
            .authorize_zone_action(Action::ZoneUpdate, &zone)?;

        let secondary = bindizr_db::secondary::get_by_name_tx(&mut tx, &secondary_name)
            .await?
            .ok_or_else(|| ServiceError::secondary_not_found(&secondary_name))?;
        let attempt = sync::reserve_notify_attempt_tx(&mut tx, cx, &zone, &secondary).await?;
        Ok((secondary, attempt))
    }
    .await;

    transaction::finish_tx(tx, apply_result, "failed to reserve sync notification").await
}

/// Authorize the zone-wide request and optionally advance its served serial.
async fn prepare_zone_send(
    cx: &Context,
    caller: &Caller,
    zone_name: &ZoneName,
    serial: NotifySerial,
) -> Result<bool, ServiceError> {
    // The virtual catalog lists all zones and has no ordinary zone row to bump.
    if zone_name == &cx.config().dns.catalog_zone_name {
        caller.authorize_action(Action::ZoneUpdate)?;
        if serial == NotifySerial::Bump {
            log::info!("Skipping forced serial increment for virtual catalog zone");
        }
        return Ok(false);
    }

    let zone = zone::lookup_by_name(cx, zone_name).await?;
    caller.authorize_zone_action(Action::ZoneUpdate, &zone)?;
    let disabled_zone = || {
        ServiceError::invalid_input(format!(
            "zone '{zone_name}' is disabled, so the DNS plane does not serve it; enable it to send NOTIFY"
        ))
    };
    if !zone.enabled {
        return Err(disabled_zone());
    }
    if serial == NotifySerial::Bump {
        if !zone::bump_serial_for_notify(cx, caller, zone_name).await? {
            return Err(disabled_zone());
        }
        return Ok(true);
    }
    Ok(false)
}

/// Bump the selected zones in order. If a later bump fails, announce the
/// committed changes before returning that failure.
async fn bump_zone_serials(
    cx: &Arc<Context>,
    caller: &Caller,
    zone_names: impl IntoIterator<Item = ZoneName>,
) -> Result<bool, ServiceError> {
    let mut bumped_zone_names = Vec::new();
    for zone_name in zone_names {
        match zone::bump_serial_for_notify(cx, caller, &zone_name).await {
            Ok(true) => bumped_zone_names.push(zone_name),
            Ok(false) => {}
            Err(error) => {
                if let Err(notify_error) =
                    notify::dispatch(cx, Zones::Many(bumped_zone_names)).await
                {
                    log::warn!(
                        "Failed to send NOTIFY for committed zones after a serial bump failed: {notify_error:?}"
                    );
                }
                return Err(error);
            }
        }
    }

    Ok(!bumped_zone_names.is_empty())
}

#[cfg(test)]
mod tests;
