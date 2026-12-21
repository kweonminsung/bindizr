//! Manual and post-commit NOTIFY requests and their DNS delivery.

mod delivery;
mod manual;
mod queue;

use std::sync::Arc;

use bindizr_core::dns::name::ZoneName;
pub(crate) use delivery::send_for_check;
pub use manual::send;
pub use queue::{NotifyJob, NotifyWorker, spawn};
use thiserror::Error;
use tokio::task::JoinSet;

use crate::error::ServiceError;
use crate::notify::delivery::{NotifyReplyRequirement, SendZoneError};
use crate::{Context, secondary, zone};

/// Bound key/address preparation without occupying slots while waiting for ACKs.
pub(crate) const CONCURRENT_PREPARATIONS: usize = 16;

/// Select every enabled resource or one named resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotifyScope<T> {
    All,
    One(T),
}

/// The zone and secondary scopes of a manual NOTIFY request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotifyTarget<'a> {
    pub zones: NotifyScope<&'a ZoneName>,
    pub secondaries: NotifyScope<&'a str>,
}

impl NotifyTarget<'_> {
    /// All enabled zones and all enabled secondaries.
    pub const ALL: Self = Self {
        zones: NotifyScope::All,
        secondaries: NotifyScope::All,
    };
}

/// The zone names selected by a single-zone request or a batch.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Zones<'a> {
    One(&'a ZoneName),
    Many(Vec<ZoneName>),
}

/// Why a NOTIFY round did not reach every secondary.
#[derive(Debug, Error)]
enum SendError {
    #[error(transparent)]
    Service(#[from] ServiceError),
    #[error(transparent)]
    Zone(#[from] SendZoneError),
    /// All zones whose NOTIFY failed, when all were sent.
    #[error("NOTIFY failed for {}", failures.iter().map(|(zone_name, error)| format!("{zone_name}: {error}")).collect::<Vec<_>>().join("; "))]
    Zones {
        failures: Vec<(String, SendZoneError)>,
    },
}

impl From<SendError> for ServiceError {
    /// Report a post-commit NOTIFY failure as an internal error, keeping it as
    /// source; the requester cannot repair secondaries.
    fn from(error: SendError) -> Self {
        match error {
            SendError::Service(error) => error,
            other => Self::internal_with_source(other.to_string(), other),
        }
    }
}

/// Announce each selected zone to all enabled secondaries.
async fn dispatch(cx: &Arc<Context>, zones: Zones<'_>) -> Result<(), SendError> {
    let zone_names = match zones {
        Zones::One(zone_name) => return Ok(send_zone(cx, zone_name).await?),
        Zones::Many(zone_names) => zone_names,
    };
    let mut failures = Vec::new();
    let mut tasks = JoinSet::new();

    for zone_name in zone_names {
        let cx = cx.clone();
        tasks.spawn(async move {
            let result = send_zone(&cx, &zone_name).await;
            (zone_name.to_string(), result)
        });
    }

    while let Some(result) = tasks.join_next().await {
        let (zone_name, result) = result
            .map_err(|error| ServiceError::internal_with_source("NOTIFY task failed", error))?;
        // Returned whole to the boundary, which logs it once.
        if let Err(error) = result {
            failures.push((zone_name, error));
        }
    }

    if failures.is_empty() {
        Ok(())
    } else {
        Err(SendError::Zones { failures })
    }
}

/// Send a served zone's announcement and wait for the enabled secondaries to reply.
async fn send_zone(cx: &Context, zone_name: &ZoneName) -> Result<(), SendZoneError> {
    // The virtual catalog is always served.
    if zone_name != &cx.config().dns.catalog_zone_name
        && zone::find_served_by_name(cx, zone_name).await?.is_none()
    {
        log::info!("Skipping NOTIFY for zone {zone_name}: not served");
        return Ok(());
    }
    log::info!("Sending NOTIFY for zone: {zone_name}");
    let secondaries = secondary::list_enabled(cx).await?;
    delivery::send_to(
        cx,
        zone_name,
        secondaries,
        NotifyReplyRequirement::Completion,
    )
    .await
}

/// Send NOTIFY after commit, queued when batching is enabled and inline otherwise.
/// Log failures without failing the committed write.
pub(crate) async fn send_after_commit(cx: &Context, zone_name: &ZoneName) {
    if cx.config().dns.notify.batch_ms > 0 && cx.enqueue_notify(zone_name) {
        return;
    }

    if let Err(error) = send_zone(cx, zone_name).await {
        if error.is_server_fault() {
            log::error!("Failed to send NOTIFY for zone {zone_name}: {error:?}");
        } else {
            log::warn!("Failed to send NOTIFY for zone {zone_name}: {error:?}");
        }
    }
}
