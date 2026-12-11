//! Manual NOTIFY requests after authorization and optional zone serial increments.

use std::sync::Arc;

use bindizr_core::dns::name::ZoneName;
use bindizr_core::model::activity_log::{ActivityOperation, ActivityResult};
use bindizr_core::model::role_grant::Action;
use bindizr_core::model::secondary::Secondary;
use bindizr_db::LockLevel;

use crate::authorization::Caller;
use crate::dns_client::notify::NotifyReplyRequirement;
use crate::error::ServiceError;
use crate::notify::delivery::SendZoneError;
use crate::notify::{self, NotifyScope, NotifyTarget, SendError, Zones};
use crate::types::{MessageResponse, NotifySerial};
use crate::{Context, activity, secondary, sync, transaction, zone};

/// A validated manual request and the state needed to report its outcome.
struct PreparedSend<'a> {
    zones: Zones<'a>,
    secondaries: NotifyScope<Secondary>,
    requirement: NotifyReplyRequirement,
    attempt: Option<sync::NotifyAttempt>,
    serial_bumped: bool,
    message: String,
}

/// Send a manual NOTIFY to the requested destination and audit success.
pub async fn send(
    cx: &Arc<Context>,
    caller: &Caller,
    target: NotifyTarget<'_>,
    serial: NotifySerial,
) -> Result<MessageResponse, ServiceError> {
    let prepared = prepare_send(cx, caller, target, serial).await?;
    let result = notify::dispatch(
        cx,
        prepared.zones,
        prepared.secondaries,
        prepared.requirement,
    )
    .await;
    if let Some(attempt) = prepared.attempt {
        let outcome = match &result {
            Ok(()) => Ok(()),
            Err(SendError::Zone(SendZoneError::Service(_))) => {
                Err("Bindizr could not prepare the NOTIFY request".to_string())
            }
            Err(error) => Err(error.to_string()),
        };
        attempt.save_result(cx, outcome).await?;
    }
    result?;

    if !prepared.serial_bumped {
        activity::save_result(
            cx,
            ActivityOperation::ZoneNotify,
            ActivityResult::Succeeded,
            match target.zones {
                NotifyScope::One(zone_name) => zone::activity_target(zone_name),
                NotifyScope::All => Default::default(),
            },
            caller.change_origin(),
        )
        .await;
    }

    let suffix = if prepared.serial_bumped {
        " (serial bumped)"
    } else {
        ""
    };
    Ok(MessageResponse {
        message: format!("{}{suffix}", prepared.message),
    })
}

/// Authorize and prepare the selected zone and secondary scopes before sending.
async fn prepare_send<'a>(
    cx: &Arc<Context>,
    caller: &Caller,
    target: NotifyTarget<'a>,
    serial: NotifySerial,
) -> Result<PreparedSend<'a>, ServiceError> {
    let prepared = match (target.zones, target.secondaries) {
        (NotifyScope::One(zone_name), NotifyScope::One(secondary_name)) => {
            if serial == NotifySerial::Bump {
                return Err(ServiceError::invalid_input(
                    "a targeted re-notification preserves the zone serial",
                ));
            }
            let (secondary, attempt) =
                prepare_targeted_send(cx, caller, zone_name, secondary_name).await?;
            let message = format!("NOTIFY accepted for {zone_name} by {}", secondary.name);
            PreparedSend {
                zones: Zones::One(zone_name),
                secondaries: NotifyScope::One(secondary),
                requirement: NotifyReplyRequirement::Acceptance,
                attempt: Some(attempt),
                serial_bumped: false,
                message,
            }
        }
        (NotifyScope::One(zone_name), NotifyScope::All) => PreparedSend {
            zones: Zones::One(zone_name),
            secondaries: NotifyScope::All,
            requirement: NotifyReplyRequirement::Completion,
            attempt: None,
            serial_bumped: prepare_zone_send(cx, caller, zone_name, serial).await?,
            message: format!("NOTIFY sent successfully for zone: {zone_name}"),
        },
        (NotifyScope::All, NotifyScope::All) => {
            caller.authorize_action(Action::ZoneUpdate)?;
            let serial_bumped = if serial == NotifySerial::Bump {
                let zones = zone::list_enabled(cx).await?;
                bump_zone_serials(cx, caller, zones.into_iter().map(|zone| zone.name)).await?
            } else {
                false
            };
            let zone_names = zone::list_enabled(cx)
                .await?
                .into_iter()
                .map(|zone| zone.name)
                .collect();
            PreparedSend {
                zones: Zones::Many(zone_names),
                secondaries: NotifyScope::All,
                requirement: NotifyReplyRequirement::Completion,
                attempt: None,
                serial_bumped,
                message: "NOTIFY sent successfully for all enabled zones".to_string(),
            }
        }
        (NotifyScope::All, NotifyScope::One(_)) => {
            return Err(ServiceError::invalid_input(
                "select a zone when notifying a specific secondary",
            ));
        }
    };
    Ok(prepared)
}

/// Lock and authorize the requested zone and secondary for an incident retry.
async fn prepare_targeted_send(
    cx: &Context,
    caller: &Caller,
    zone_name: &ZoneName,
    secondary_name: &str,
) -> Result<(Secondary, sync::NotifyAttempt), ServiceError> {
    let secondary_name = secondary::normalize_name(secondary_name)?;
    let mut tx = transaction::begin_tx(cx, "failed to reserve sync notification").await?;
    let apply_result = async {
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
    let mut bumped = Vec::new();
    for zone_name in zone_names {
        match zone::bump_serial_for_notify(cx, caller, &zone_name).await {
            Ok(true) => bumped.push(zone_name),
            Ok(false) => {}
            Err(error) => {
                if let Err(notify_error) = notify::dispatch(
                    cx,
                    Zones::Many(bumped),
                    NotifyScope::All,
                    NotifyReplyRequirement::Completion,
                )
                .await
                {
                    log::warn!(
                        "Failed to send NOTIFY for committed zones after a serial bump failed: {notify_error:?}"
                    );
                }
                return Err(error);
            }
        }
    }

    Ok(!bumped.is_empty())
}

#[cfg(test)]
mod tests;
