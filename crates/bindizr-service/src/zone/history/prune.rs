//! Prune zone history atomically under the zone lock.

use bindizr_core::model::zone::ZoneId;
use bindizr_db::LockLevel;
use chrono::{DateTime, Utc};

use crate::Transaction;
use crate::error::ServiceError;

/// Rows one prune removed from a zone's history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PruneSummary {
    pub(crate) record_change_rows: u64,
    pub(crate) version_rows: u64,
}

/// Prune a zone's record changes and versions before `cutoff` under the zone lock.
/// Delete record changes by whole serial and keep the current SOA version.
pub(crate) async fn prune_by_zone_id_tx(
    tx: &mut Transaction<'_>,
    zone_id: ZoneId,
    cutoff: DateTime<Utc>,
) -> Result<PruneSummary, ServiceError> {
    if bindizr_db::zone::get_tx(tx, zone_id, LockLevel::Exclusive)
        .await?
        .is_none()
    {
        return Ok(PruneSummary {
            record_change_rows: 0,
            version_rows: 0,
        });
    }

    let record_change_rows =
        bindizr_db::zone_record_change::prune_by_zone_id_older_than_tx(tx, zone_id, cutoff).await?;
    let version_rows =
        bindizr_db::zone_version::prune_by_zone_id_older_than_tx(tx, zone_id, cutoff).await?;

    Ok(PruneSummary {
        record_change_rows,
        version_rows,
    })
}
