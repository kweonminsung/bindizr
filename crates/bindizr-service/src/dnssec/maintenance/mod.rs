//! Select due DNSSEC work and apply the key and signing changes to each zone.

use std::mem;

use bindizr_core::dns::dnssec::SigningPass;
use bindizr_core::dns::name::ZoneName;
use bindizr_core::model::activity_log::ActivityOperation;
use bindizr_core::model::dnssec_key::{DnssecKey, DnssecKeyId, DnssecKeyRole, DnssecKeyState};
use bindizr_core::model::zone::ZoneId;
use bindizr_db::LockLevel;
use chrono::{DateTime, Utc};

use crate::change::ChangeOrigin;
use crate::error::{ErrorCode, ServiceError};
use crate::types::Holddown;
use crate::{Context, Transaction, activity, dnssec, zone};

/// A due DNSSEC change to revalidate under the zone lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ZoneMaintenance {
    Resign,
    StartZskRollover,
    PromoteZsks,
    PromoteSepKeys,
    PruneRetiredKeys,
}

/// List zones whose signatures have entered their refresh window.
pub(crate) async fn list_due_resign(cx: &Context) -> Result<Vec<ZoneId>, ServiceError> {
    Ok(
        bindizr_db::dnssec_record::list_zone_ids_expiring_within_refresh(cx.db(), Utc::now())
            .await?,
    )
}

/// List zones whose active ZSK has reached the configured lifetime.
pub(crate) async fn list_due_zsk_rollover(cx: &Context) -> Result<Vec<ZoneId>, ServiceError> {
    Ok(
        bindizr_db::dnssec_key::list_zone_ids_by_role_and_state_entered_beyond_zsk_lifetime(
            cx.db(),
            DnssecKeyRole::Zsk,
            DnssecKeyState::Active,
            Utc::now(),
        )
        .await?,
    )
}

/// List zones with published ZSKs or SEP keys past their publish hold-down.
pub(crate) async fn list_due_promotions(
    cx: &Context,
) -> Result<(Vec<ZoneId>, Vec<ZoneId>), ServiceError> {
    let keys = bindizr_db::dnssec_key::list_by_state_eligible_before(
        cx.db(),
        DnssecKeyState::Published,
        Utc::now(),
    )
    .await?;
    let mut zsks = Vec::new();
    let mut sep_keys = Vec::new();
    for key in keys {
        if key.role == DnssecKeyRole::Zsk {
            zsks.push(key.zone_id);
        } else if key.role.is_sep() {
            sep_keys.push(key.zone_id);
        }
    }
    // The query orders by zone ID.
    zsks.dedup();
    sep_keys.dedup();
    Ok((zsks, sep_keys))
}

/// List zones whose retired keys have reached the end of hold-down.
pub(crate) async fn list_due_retirements(cx: &Context) -> Result<Vec<ZoneId>, ServiceError> {
    let keys = bindizr_db::dnssec_key::list_by_state_eligible_before(
        cx.db(),
        DnssecKeyState::Retired,
        Utc::now(),
    )
    .await?;
    let mut zone_ids: Vec<_> = keys.into_iter().map(|key| key.zone_id).collect();
    zone_ids.dedup();
    Ok(zone_ids)
}

/// Apply the selected change to a zone in the caller's transaction.
pub(crate) async fn apply_tx(
    tx: &mut Transaction<'_>,
    cx: &Context,
    zone_id: ZoneId,
    action: ZoneMaintenance,
) -> Result<Option<ZoneName>, ServiceError> {
    match action {
        ZoneMaintenance::Resign => resign_zone_by_zone_id_tx(tx, zone_id).await,
        ZoneMaintenance::StartZskRollover => start_zsk_rollover_by_zone_id_tx(tx, zone_id).await,
        ZoneMaintenance::PromoteZsks => promote_zsks_by_zone_id_tx(tx, zone_id).await,
        ZoneMaintenance::PromoteSepKeys => promote_sep_keys_by_zone_id_tx(tx, cx, zone_id).await,
        ZoneMaintenance::PruneRetiredKeys => prune_retired_keys_by_zone_id_tx(tx, zone_id).await,
    }
}

/// Re-sign a zone transactionally, advancing its serial only for changed signatures.
/// Return `None` if the zone is gone, unsigned, or needs no new signatures.
async fn resign_zone_by_zone_id_tx(
    tx: &mut Transaction<'_>,
    zone_id: ZoneId,
) -> Result<Option<ZoneName>, ServiceError> {
    let Some(signed) = dnssec::find_signed_zone_by_id_tx(tx, zone_id, LockLevel::Exclusive).await?
    else {
        return Ok(None);
    };

    let origin = ChangeOrigin::system();
    let serial = dnssec::resign_zone_tx(tx, &signed, SigningPass::Refresh, &origin).await?;

    if serial.is_some() {
        activity::save_tx(
            tx,
            ActivityOperation::DnssecSign,
            zone::activity_target(&signed.zone.name),
            &origin,
        )
        .await?;
    }

    Ok(serial.map(|_| signed.zone.name.clone()))
}

/// Pre-publish a replacement for a zone's lifetime-expired ZSK in its own
/// transaction. `None` when the state moved on concurrently.
async fn start_zsk_rollover_by_zone_id_tx(
    tx: &mut Transaction<'_>,
    zone_id: ZoneId,
) -> Result<Option<ZoneName>, ServiceError> {
    let Some(mut signed) =
        dnssec::find_signed_zone_by_id_tx(tx, zone_id, LockLevel::Exclusive).await?
    else {
        return Ok(None);
    };

    if signed.policy.zsk_lifetime_days.as_days() == 0 {
        return Ok(None);
    }

    let cutoff = Utc::now() - signed.policy.zsk_lifetime_days.to_duration();

    if signed
        .keys
        .iter()
        .any(|key| key.state != DnssecKeyState::Active)
    {
        return Ok(None);
    }

    let Some(template) = signed
        .keys
        .iter()
        .find(|key| key.role == DnssecKeyRole::Zsk && key.state_changed_at < cutoff)
    else {
        return Ok(None);
    };

    let new_key =
        dnssec::publish_replacement_key_tx(tx, &signed.zone, template, template.algorithm).await?;
    signed.keys.push(new_key);

    let origin = ChangeOrigin::system();
    let serial = dnssec::resign_zone_tx(tx, &signed, SigningPass::Refresh, &origin).await?;

    activity::save_tx(
        tx,
        ActivityOperation::DnssecStartRollover,
        zone::activity_target(&signed.zone.name),
        &origin,
    )
    .await?;

    Ok(serial.map(|_| signed.zone.name.clone()))
}

/// Promote a zone's hold-down-expired pre-published ZSKs in its own
/// transaction. `None` when the state moved on concurrently.
async fn promote_zsks_by_zone_id_tx(
    tx: &mut Transaction<'_>,
    zone_id: ZoneId,
) -> Result<Option<ZoneName>, ServiceError> {
    let Some(mut signed) =
        dnssec::find_signed_zone_by_id_tx(tx, zone_id, LockLevel::Exclusive).await?
    else {
        return Ok(None);
    };

    let now = Utc::now();
    let due_key_ids: Vec<DnssecKeyId> = signed
        .keys
        .iter()
        .filter(|key| {
            key.role == DnssecKeyRole::Zsk
                && key.state == DnssecKeyState::Published
                && key.eligible_at <= now
        })
        .map(|key| key.id)
        .collect();

    if due_key_ids.is_empty() {
        return Ok(None);
    }

    // ZSKs carry no DS at the parent, so nothing outside the zone gates them.
    signed.keys =
        dnssec::promote_published_keys_tx(tx, &signed.zone, signed.keys, &due_key_ids, None)
            .await?;

    let origin = ChangeOrigin::system();
    let serial = dnssec::resign_zone_tx(tx, &signed, SigningPass::Refresh, &origin).await?;

    activity::save_tx(
        tx,
        ActivityOperation::DnssecMaintain,
        zone::activity_target(&signed.zone.name),
        &origin,
    )
    .await?;

    Ok(serial.map(|_| signed.zone.name.clone()))
}

/// Advance KSK/CSK rollover after parent-DS confirmation.
/// Return `None` while the DS is absent or the parent is unreachable.
async fn promote_sep_keys_by_zone_id_tx(
    tx: &mut Transaction<'_>,
    cx: &Context,
    zone_id: ZoneId,
) -> Result<Option<ZoneName>, ServiceError> {
    let Some(mut signed) =
        dnssec::find_signed_zone_by_id_tx(tx, zone_id, LockLevel::Exclusive).await?
    else {
        return Ok(None);
    };

    // The same rule `advance` applies, minus the errors it reports.
    let Ok(awaiting) = dnssec::promotable_sep_key_ids(&signed, Holddown::Wait) else {
        return Ok(None);
    };

    let delegation = match dnssec::probe_delegation(cx, &signed).await {
        Ok(delegation) => delegation,
        Err(error) => {
            log::warn!(
                "Parent of zone {} could not be asked for its DS, so the rollover waits: {error}",
                signed.zone.name
            );
            return Ok(None);
        }
    };

    let parent_ds_ttl = match delegation.confirm_rollover(&signed.zone.name, &awaiting) {
        Ok(ttl) => ttl,
        Err(error) => {
            if error.code() == ErrorCode::DnssecDsUnverified {
                log::warn!(
                    "Parent of zone {} answers only in a DS digest bindizr cannot compute, so \
                     the rollover waits",
                    signed.zone.name
                );
            }
            return Ok(None);
        }
    };

    signed.keys =
        dnssec::promote_published_keys_tx(tx, &signed.zone, signed.keys, &awaiting, parent_ds_ttl)
            .await?;
    let origin = ChangeOrigin::system();
    let serial = dnssec::resign_zone_tx(tx, &signed, SigningPass::Refresh, &origin).await?;

    activity::save_tx(
        tx,
        ActivityOperation::DnssecAdvanceRollover,
        zone::activity_target(&signed.zone.name),
        &origin,
    )
    .await?;

    Ok(serial.map(|_| signed.zone.name.clone()))
}

/// Select retired keys past hold-down, retaining a signer per algorithm unless all leave together.
/// RFC 6840, Section 5.11 keeps an algorithm's DNSKEYs and signatures together.
fn removable_key_ids(keys: &[DnssecKey], now: DateTime<Utc>) -> Vec<DnssecKeyId> {
    keys.iter()
        .filter(|key| {
            if key.state != DnssecKeyState::Retired || key.eligible_at > now {
                return false;
            }

            // An active key signs zone data exactly when its role is CSK or ZSK.
            let another_key_signs_data = keys.iter().any(|other| {
                other.algorithm == key.algorithm
                    && other.state == DnssecKeyState::Active
                    && other.signs_zone_data(keys)
            });

            another_key_signs_data
                || keys
                    .iter()
                    .filter(|other| other.algorithm == key.algorithm)
                    .all(|other| other.state == DnssecKeyState::Retired && other.eligible_at <= now)
        })
        .map(|key| key.id)
        .collect()
}

/// Prune a zone's hold-down-expired retired keys in the current transaction.
/// `None` when nothing was removable, or when removing would leave no key.
async fn prune_retired_keys_by_zone_id_tx(
    tx: &mut Transaction<'_>,
    zone_id: ZoneId,
) -> Result<Option<ZoneName>, ServiceError> {
    let Some(mut signed) =
        dnssec::find_signed_zone_by_id_tx(tx, zone_id, LockLevel::Exclusive).await?
    else {
        return Ok(None);
    };

    let removable = removable_key_ids(&signed.keys, Utc::now());

    // Decided before any row goes: taking every key would leave the signed
    // records with no DNSKEY to validate them.
    if removable.is_empty() || removable.len() == signed.keys.len() {
        return Ok(None);
    }

    let mut remaining = Vec::with_capacity(signed.keys.len());

    for key in mem::take(&mut signed.keys) {
        if removable.contains(&key.id) {
            bindizr_db::dnssec_key::delete_tx(tx, key.id).await?;
        } else {
            remaining.push(key);
        }
    }

    signed.keys = remaining;

    let origin = ChangeOrigin::system();
    let serial = dnssec::resign_zone_tx(tx, &signed, SigningPass::Refresh, &origin).await?;

    activity::save_tx(
        tx,
        ActivityOperation::DnssecMaintain,
        zone::activity_target(&signed.zone.name),
        &origin,
    )
    .await?;

    Ok(serial.map(|_| signed.zone.name.clone()))
}

#[cfg(test)]
mod tests;
