use bindizr_core::dns::Serial;
use bindizr_core::dns::name::OwnerName;
use bindizr_core::model::zone::Zone;
use bindizr_core::model::zone_record_change::{
    ChangeOperation, ChangeRecordType, ZoneRecordChange,
};
use bindizr_core::model::zone_version::{ZoneVersion, ZoneVersionId};
use chrono::Utc;

use crate::change::ChangeOrigin;
use crate::error::ServiceError;
use crate::{Transaction, dnssec};

/// Save the previous and replacement apex SOAs as an IXFR step.
pub(crate) async fn save_soa_replacement_changes_tx(
    tx: &mut Transaction<'_>,
    old_zone: &Zone,
    new_zone: &Zone,
) -> Result<(), ServiceError> {
    let change =
        |operation: ChangeOperation, zone: &Zone| -> Result<ZoneRecordChange, ServiceError> {
            Ok(ZoneRecordChange {
                zone_id: old_zone.id,
                serial: new_zone.serial,
                operation,
                record_name: OwnerName::apex(),
                record_type: ChangeRecordType::Soa,
                // The rname was validated where it entered, so a failure is the row's.
                record_value: Some(zone.soa_presentation_rdata().map_err(|error| {
                    ServiceError::internal_with_source("failed to encode the SOA mailbox", error)
                })?),
                record_rdata: None,
                record_ttl: zone.default_ttl,
                record_priority: None,
            })
        };
    let changes = [
        change(ChangeOperation::Delete, old_zone)?,
        change(ChangeOperation::Add, new_zone)?,
    ];
    bindizr_db::zone_record_change::create_many_tx(tx, &changes)
        .await
        .map_err(|error| {
            ServiceError::internal_with_source("failed to record the SOA replacement", error)
        })?;
    Ok(())
}

/// Sign the current records and save the version for the serial already written by the caller.
pub(crate) async fn sign_and_save_version_tx(
    tx: &mut Transaction<'_>,
    zone: &Zone,
    origin: &ChangeOrigin,
) -> Result<(), ServiceError> {
    dnssec::sign_zone_tx(tx, zone, zone.serial).await?;
    save_version_tx(tx, zone, zone.serial, origin).await
}

/// Advance the zone serial so IXFR consumers detect the change, and
/// version it in the same transaction.
pub(crate) async fn advance_serial_tx(
    tx: &mut Transaction<'_>,
    zone: &Zone,
    new_serial: Serial,
    origin: &ChangeOrigin,
) -> Result<(), ServiceError> {
    bindizr_db::zone::update_serial_tx(tx, zone.id, new_serial)
        .await
        .map_err(|error| {
            ServiceError::internal_with_source("failed to update zone serial", error)
        })?;

    save_version_tx(tx, zone, new_serial, origin).await
}

/// Save a version of the zone's SOA data for historical tracking.
pub(crate) async fn save_version_tx(
    tx: &mut Transaction<'_>,
    zone: &Zone,
    serial: Serial,
    origin: &ChangeOrigin,
) -> Result<(), ServiceError> {
    // Retire ambiguous history before serial values can be reused after wrapping.
    bindizr_db::zone_record_change::prune_by_zone_id_outside_serial_window_tx(tx, zone.id, serial)
        .await?;
    bindizr_db::zone_version::prune_by_zone_id_outside_serial_window_tx(tx, zone.id, serial)
        .await?;
    bindizr_db::zone_version::upsert_tx(
        tx,
        ZoneVersion {
            id: ZoneVersionId::UNWRITTEN,
            zone_id: zone.id,
            serial,
            mname: zone.mname.clone(),
            // The rname was validated where it entered; failing here means a
            // damaged stored row, not a bad request.
            rname: zone
                .soa_mailbox()
                .map_err(|error| {
                    ServiceError::internal_with_source("failed to encode the SOA mailbox", error)
                })?
                .into_encoded(),
            default_ttl: zone.default_ttl,
            refresh: zone.refresh,
            retry: zone.retry,
            expire: zone.expire,
            minimum_ttl: zone.minimum_ttl,
            source: origin.source,
            actor: origin.actor.clone(),
            created_at: Utc::now(),
        },
    )
    .await
    .map_err(|error| ServiceError::internal_with_source("failed to save SOA version", error))?;

    Ok(())
}
