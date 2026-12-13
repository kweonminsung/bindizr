//! Secondary SOA status and the latest transfer log row.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

use bindizr_core::dns::Serial;
use bindizr_core::dns::name::ZoneName;
use bindizr_core::model::secondary::Secondary;
use bindizr_core::model::sync::SecondaryStatus;
use tokio::task::JoinSet;

use crate::dns_client::soa::{ProbeSoaError, SoaProbe};
use crate::error::ServiceError;
use crate::secondary::SecondaryTarget;
use crate::types::{SecondaryStatusResponse, TransferLogResponse};
use crate::{Context, dns_client, secondary, transfer};

/// Classify a completed SOA probe against the serial served by Bindizr.
pub(crate) fn classify_soa(expected: Option<Serial>, visible: Option<Serial>) -> SecondaryStatus {
    match (expected, visible) {
        (_, None) => SecondaryStatus::Unreachable,
        (Some(expected), Some(visible)) if visible == expected => SecondaryStatus::InSync,
        (Some(expected), Some(visible)) if visible.is_newer_than(expected) => {
            SecondaryStatus::Ahead
        }
        (Some(expected), Some(visible)) if expected.is_newer_than(visible) => {
            SecondaryStatus::Lagging
        }
        // RFC 1982, Section 3.2 leaves half-range distances unordered.
        (_, Some(_)) => SecondaryStatus::Reachable,
    }
}

/// Assemble the status report from a completed probe.
fn build_secondary_status(
    address: String,
    expected_serial: Option<Serial>,
    result: Result<Serial, ProbeSoaError>,
) -> SecondaryStatusResponse {
    let visible_serial = result.as_ref().ok().copied();
    SecondaryStatusResponse {
        address,
        status: classify_soa(expected_serial, visible_serial),
        visible_serial,
        error: result.err().map(|error| error.to_string()),
        last_transfer: None,
    }
}

/// Probe enabled secondaries in parallel and attach their latest transfer log rows.
pub async fn probe_secondaries(
    cx: &Context,
    zone_name: &ZoneName,
    expected_serial: Option<Serial>,
) -> Result<Vec<SecondaryStatusResponse>, ServiceError> {
    let targets = secondary::resolve_enabled(cx).await?;
    probe_targets(cx, zone_name, &targets, expected_serial).await
}

/// Probe targets resolved by the owning diagnostic request, preserving their order.
pub(crate) async fn probe_targets(
    cx: &Context,
    zone_name: &ZoneName,
    targets: &[SecondaryTarget],
    expected_serial: Option<Serial>,
) -> Result<Vec<SecondaryStatusResponse>, ServiceError> {
    if targets.is_empty() {
        return Ok(Vec::new());
    }

    let timeout = cx.config().dns.notify.timeout();

    let mut tasks = JoinSet::new();
    let mut target_indices = HashMap::new();

    for (index, target) in targets.iter().cloned().enumerate() {
        let zone_name = zone_name.clone();
        let task = tasks.spawn(async move { probe_resolved(&zone_name, &target, timeout).await });
        target_indices.insert(task.id(), index);
    }

    let mut statuses = Vec::new();

    // The set owns every exchange, including when this request is cancelled.
    while let Some(result) = tasks.join_next_with_id().await {
        let id = match &result {
            Ok((id, _)) => *id,
            Err(error) => error.id(),
        };
        // Every id belongs to this set and was registered before joining.
        let index = target_indices[&id];
        let target = &targets[index];
        let status = match result {
            Ok((_, probe)) => {
                let probe = probe?;
                let status = build_secondary_status(probe.address, expected_serial, probe.serial);
                attach_last_transfer(cx, zone_name, status, &target.client_ips()).await?
            }
            Err(error) => SecondaryStatusResponse {
                address: target.secondary.address.to_string(),
                status: SecondaryStatus::Unreachable,
                visible_serial: None,
                error: Some(format!("probe task failed: {error}")),
                last_transfer: None,
            },
        };
        statuses.push((index, status));
    }

    statuses.sort_unstable_by_key(|(index, _)| *index);
    Ok(statuses.into_iter().map(|(_, status)| status).collect())
}

/// Probe one secondary and attach its serial status and latest transfer log row.
pub async fn probe_secondary(
    cx: &Context,
    zone_name: &ZoneName,
    secondary: &Secondary,
    expected_serial: Option<Serial>,
) -> Result<SecondaryStatusResponse, ServiceError> {
    let target =
        SecondaryTarget::resolve(secondary.clone(), cx.config().dns.notify.timeout()).await;
    probe_target(cx, zone_name, &target, expected_serial).await
}

/// Probe one request-owned target and attach history for the same resolved IPs.
pub(crate) async fn probe_target(
    cx: &Context,
    zone_name: &ZoneName,
    target: &SecondaryTarget,
    expected_serial: Option<Serial>,
) -> Result<SecondaryStatusResponse, ServiceError> {
    let probe = probe_resolved(zone_name, target, cx.config().dns.notify.timeout()).await?;
    let status = build_secondary_status(probe.address, expected_serial, probe.serial);
    attach_last_transfer(cx, zone_name, status, &target.client_ips()).await
}

/// Probe the request's addresses or report its original resolution failure.
pub(crate) async fn probe_resolved(
    zone_name: &ZoneName,
    target: &SecondaryTarget,
    timeout: Duration,
) -> Result<SoaProbe, ServiceError> {
    match &target.addresses {
        Ok(addrs) => {
            dns_client::soa::probe_addresses(zone_name, &target.secondary.address, addrs, timeout)
                .await
                .map_err(|error| {
                    ServiceError::internal_with_source("the SOA probe could not start", error)
                })
        }
        Err(error) => Ok(SoaProbe {
            address: target.secondary.address.to_string(),
            serial: Err(ProbeSoaError::Resolve(error.clone().into())),
        }),
    }
}

/// Attach the latest zone transfer matching the probe's resolved IPs. The
/// catalog has none: it is virtual, with no zone row a log row could name.
async fn attach_last_transfer(
    cx: &Context,
    zone_name: &ZoneName,
    mut status: SecondaryStatusResponse,
    client_ips: &[IpAddr],
) -> Result<SecondaryStatusResponse, ServiceError> {
    if client_ips.is_empty() || zone_name == &cx.config().dns.catalog_zone_name {
        return Ok(status);
    }

    status.last_transfer = transfer::find_by_client_ips_and_zone_name(cx, client_ips, zone_name)
        .await?
        .as_ref()
        .map(TransferLogResponse::from);

    Ok(status)
}

#[cfg(test)]
mod tests;
