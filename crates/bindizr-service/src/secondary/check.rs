//! Diagnose a named secondary, including disabled ones, or the enabled secondary group.
//! Each request reuses its selected rows and resolved addresses through NOTIFY;
//! the next request selects and resolves again.

use std::iter;
use std::net::SocketAddr;

use bindizr_core::dns::name::ZoneName;
use bindizr_core::dns::{Serial, address};
use bindizr_core::model::activity_log::{ActivityOperation, ActivityResult, ActivityTarget};
use bindizr_core::model::role_grant::Action;

use crate::authorization::Caller;
use crate::dns_client::notify::NotifyReplyRequirement;
use crate::error::ServiceError;
use crate::secondary::SecondaryTarget;
use crate::types::{
    CheckNotifyResponse, CheckSecondariesResponse, CheckSecondaryResponse, SecondaryStatusResponse,
    SecondaryTransferSummaryResponse,
};
use crate::{Context, activity, dns_client, notify, probe, secondary};

/// Check one secondary, enabled or not: resolve it, compare its catalog serial
/// with Bindizr's listener, and send catalog NOTIFY.
pub async fn check(
    cx: &Context,
    caller: &Caller,
    name: &str,
) -> Result<CheckSecondaryResponse, ServiceError> {
    caller.authorize_action(Action::SecondaryManage)?;

    let secondary = secondary::lookup_by_name(cx, name).await?;

    let config = cx.config();
    let catalog_zone_name = config.dns.catalog_zone_name.clone();
    let timeout = config.dns.notify.timeout();

    // The listener's serial is the reference: it reflects the catalog's
    // current membership, which a stored serial would not.
    let dns_addr = SocketAddr::new(
        address::loopback_if_unspecified(config.dns.listen_addr),
        config.dns.listen_port,
    );

    let (catalog_serial, listener_error) =
        match dns_client::soa::probe_server(&catalog_zone_name, dns_addr, timeout).await {
            Ok(serial) => (Some(serial), None),
            Err(error) => (None, Some(format!("{dns_addr}: {error}"))),
        };

    let target = SecondaryTarget::resolve(secondary, timeout).await;
    let (addresses, resolve_error) = match &target.addresses {
        Ok(addrs) => (addrs.iter().map(ToString::to_string).collect(), None),
        Err(error) => (Vec::new(), Some(error.to_string())),
    };
    let catalog = probe::probe_target(cx, &catalog_zone_name, &target, catalog_serial).await?;
    let transfers = secondary::summarize_transfers_by_clients(cx, &target.client_ips()).await?;
    let secondary_response = secondary::lookup_response(cx, &target.secondary).await?;

    // Last, once every read has succeeded: a failed report must not follow a NOTIFY it hides.
    let notifies = check_notifies(cx, &catalog_zone_name, iter::once(&target)).await?;

    let response = CheckSecondaryResponse {
        secondary: secondary_response,
        addresses,
        resolve_error,
        catalog_zone_name: catalog_zone_name.to_string(),
        catalog_serial,
        listener_error,
        catalog,
        notifies,
        transfers,
    };
    let result = if response.is_healthy() {
        ActivityResult::Succeeded
    } else {
        ActivityResult::Failed
    };
    activity::save_result(
        cx,
        ActivityOperation::SecondaryCheck,
        result,
        ActivityTarget {
            name: Some(response.secondary.name.clone()),
            ..Default::default()
        },
        caller.change_origin(),
    )
    .await;

    Ok(response)
}

/// Diagnose enabled secondaries against the listener's observed catalog serial.
/// Capture SOA status and transfer summaries before NOTIFY can trigger a catalog transfer.
pub async fn check_enabled(
    cx: &Context,
    caller: &Caller,
    catalog_serial: Option<Serial>,
) -> Result<CheckSecondariesResponse, ServiceError> {
    caller.authorize_action(Action::SecondaryManage)?;

    let config = cx.config();
    let catalog_zone_name = &config.dns.catalog_zone_name;

    let targets = secondary::resolve_enabled(cx).await?;
    let secondaries = probe::probe_targets(cx, catalog_zone_name, &targets, catalog_serial).await?;
    let mut transfers = Vec::new();
    for target in &targets {
        transfers.push(SecondaryTransferSummaryResponse {
            summary: secondary::summarize_transfers_by_clients(cx, &target.client_ips()).await?,
            secondary_name: target.secondary.name.clone(),
            address: target.secondary.address.to_string(),
        });
    }
    // Last, once every read has succeeded: a failed report must not follow a NOTIFY it hides.
    let notifies = check_notifies(cx, catalog_zone_name, &targets).await?;

    let result = if secondaries.iter().all(SecondaryStatusResponse::is_in_sync)
        && notifies.iter().all(|notify| notify.error.is_none())
    {
        ActivityResult::Succeeded
    } else {
        ActivityResult::Failed
    };
    activity::save_result(
        cx,
        ActivityOperation::SecondaryCheckEnabled,
        result,
        ActivityTarget::default(),
        caller.change_origin(),
    )
    .await;

    Ok(CheckSecondariesResponse {
        secondaries,
        notifies,
        transfers,
    })
}

/// Report whether each resolved target completed the diagnostic exchange.
async fn check_notifies<'a>(
    cx: &Context,
    zone_name: &ZoneName,
    targets: impl IntoIterator<Item = &'a SecondaryTarget>,
) -> Result<Vec<CheckNotifyResponse>, ServiceError> {
    let outcomes =
        notify::send_for_check(cx, zone_name, targets, NotifyReplyRequirement::Completion).await?;
    Ok(outcomes
        .into_iter()
        .map(|(address, result)| CheckNotifyResponse {
            address,
            error: result.err().map(|error| error.to_string()),
        })
        .collect())
}
