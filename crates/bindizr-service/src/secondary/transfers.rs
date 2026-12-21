//! Summarize the transfer log rows matching a secondary's current addresses.

use std::net::IpAddr;

use bindizr_core::model::transfer::{TransferKind, TransferLogWithZone, TransferResult};

use crate::error::ServiceError;
use crate::types::TransferSummaryResponse;
use crate::{Context, transfer};

/// Summarize transfers using the same client IPs a diagnostic request already resolved.
pub(crate) async fn summarize_transfers_by_client_ips(
    cx: &Context,
    client_ips: &[IpAddr],
) -> Result<TransferSummaryResponse, ServiceError> {
    let latest = transfer::list_latest_by_client_ips(cx, client_ips).await?;
    Ok(build_transfer_summary(&latest))
}

/// Count each zone by its latest transfer, one row per zone in `latest`.
fn build_transfer_summary(latest: &[TransferLogWithZone]) -> TransferSummaryResponse {
    let mut summary = TransferSummaryResponse {
        zones: latest.len() as u64,
        axfr: 0,
        ixfr_full: 0,
        ixfr_delta: 0,
        refused: 0,
        failed: 0,
    };

    for TransferLogWithZone { log, .. } in latest {
        match (log.result, log.kind, log.incremental) {
            (TransferResult::Refused, _, _) => summary.refused += 1,
            (TransferResult::Failed, _, _) => summary.failed += 1,
            (TransferResult::Ok, TransferKind::Axfr, _) => summary.axfr += 1,
            (TransferResult::Ok, TransferKind::Ixfr, true) => summary.ixfr_delta += 1,
            (TransferResult::Ok, TransferKind::Ixfr, false) => summary.ixfr_full += 1,
        }
    }

    summary
}
