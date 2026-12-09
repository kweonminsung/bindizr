//! Manual and post-commit NOTIFY requests and their DNS delivery.

mod delivery;
mod manual;
mod queue;

use std::sync::Arc;

use bindizr_core::dns::name::ZoneName;
use bindizr_core::model::secondary::Secondary;
use delivery::SendZoneError;
pub(crate) use delivery::send_for_check;
pub use manual::send;
pub use queue::{NotifyJob, NotifyWorker, spawn};
use thiserror::Error;
use tokio::task::JoinSet;

use crate::Context;
use crate::error::ServiceError;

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

/// Send the selected zones to the selected secondaries.
async fn dispatch(
    cx: &Arc<Context>,
    zones: Zones<'_>,
    secondaries: NotifyScope<Secondary>,
) -> Result<(), SendError> {
    let zone_names = match zones {
        Zones::One(zone_name) => return Ok(delivery::send_to(cx, zone_name, secondaries).await?),
        Zones::Many(zone_names) => zone_names,
    };
    let mut failures = Vec::new();
    let mut tasks = JoinSet::new();

    for zone_name in zone_names {
        let cx = cx.clone();
        let secondaries = secondaries.clone();
        tasks.spawn(async move {
            let result = delivery::send_to(&cx, &zone_name, secondaries).await;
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

/// Send NOTIFY after commit, queued when batching is enabled and inline otherwise.
/// Log failures without failing the committed write.
pub(crate) async fn send_after_commit(cx: &Context, zone_name: &ZoneName) {
    if cx.config().dns.notify.batch_ms > 0 && cx.enqueue_notify(zone_name) {
        return;
    }

    if let Err(error) = delivery::send_to(cx, zone_name, NotifyScope::All).await {
        if error.is_server_fault() {
            log::error!("Failed to send NOTIFY for zone {zone_name}: {error:?}");
        } else {
            log::warn!("Failed to send NOTIFY for zone {zone_name}: {error:?}");
        }
    }
}
