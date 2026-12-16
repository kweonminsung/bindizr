//! The DS withdrawal (RFC 8078, Section 4): publishing the delete CDS/CDNSKEY
//! pair that asks a CDS-consuming parent to drop the zone's DS, and taking it back.

use bindizr_core::dns::dnssec::SigningPass;
use bindizr_core::dns::name::ZoneName;
use bindizr_core::model::activity_log::ActivityOperation;
use bindizr_core::model::role_grant::Action;
use bindizr_db::LockLevel;

use crate::authorization::Caller;
use crate::error::ServiceError;
use crate::types::DnssecStatusResponse;
use crate::{Context, activity, dnssec, notify, transaction, zone};

/// Publish the delete CDS/CDNSKEY pair (RFC 8078, Section 4), asking a
/// CDS-consuming parent to drop the zone's DS: the first step of going insecure.
pub async fn withdraw(
    cx: &Context,
    caller: &Caller,
    zone_name: &ZoneName,
) -> Result<DnssecStatusResponse, ServiceError> {
    let mut tx = transaction::begin_tx(cx, "failed to withdraw the parent DS").await?;

    let apply_result: Result<_, ServiceError> = async {
        let signed = dnssec::get_signed_zone_tx(
            &mut tx,
            caller,
            Action::DnssecManage,
            zone_name,
            LockLevel::Exclusive,
        )
        .await?;

        if bindizr_db::dnssec_withdrawal::get_tx(&mut tx, signed.zone.id)
            .await?
            .is_some()
        {
            return Err(ServiceError::invalid_input(
                "the DS withdrawal is already published",
            ));
        }

        bindizr_db::dnssec_withdrawal::create_tx(&mut tx, signed.zone.id).await?;

        let new_serial = dnssec::resign_zone_tx(
            &mut tx,
            &signed,
            SigningPass::Refresh,
            caller.change_origin(),
        )
        .await?
        .unwrap_or(signed.zone.serial);

        let response = dnssec::lookup_status_tx(
            &mut tx,
            &signed.zone,
            Some(&signed.policy),
            &signed.keys,
            new_serial,
        )
        .await?;

        activity::save_tx(
            &mut tx,
            ActivityOperation::DnssecWithdraw,
            zone::build_activity_target(&signed.zone.name),
            caller.change_origin(),
        )
        .await?;

        Ok((response, new_serial != signed.zone.serial))
    }
    .await;

    let (response, changed) =
        transaction::finish_tx(tx, apply_result, "failed to withdraw the parent DS").await?;

    if changed {
        cx.metrics().track_serial_bumps(1);
    }

    log::info!("event=dnssec_withdraw zone={}", response.zone_name);

    if changed {
        notify::send_after_commit(cx, zone_name).await;
    }

    Ok(response)
}

/// Take back a published DS withdrawal: the per-key CDS/CDNSKEY set
/// returns on the next signing pass.
pub async fn cancel_withdrawal(
    cx: &Context,
    caller: &Caller,
    zone_name: &ZoneName,
) -> Result<DnssecStatusResponse, ServiceError> {
    let mut tx = transaction::begin_tx(cx, "failed to cancel the DS withdrawal").await?;

    let apply_result: Result<_, ServiceError> = async {
        let signed = dnssec::get_signed_zone_tx(
            &mut tx,
            caller,
            Action::DnssecManage,
            zone_name,
            LockLevel::Exclusive,
        )
        .await?;

        if bindizr_db::dnssec_withdrawal::get_tx(&mut tx, signed.zone.id)
            .await?
            .is_none()
        {
            return Err(ServiceError::invalid_input("no DS withdrawal is published"));
        }

        bindizr_db::dnssec_withdrawal::delete_tx(&mut tx, signed.zone.id).await?;

        let new_serial = dnssec::resign_zone_tx(
            &mut tx,
            &signed,
            SigningPass::Refresh,
            caller.change_origin(),
        )
        .await?
        .unwrap_or(signed.zone.serial);

        let response = dnssec::lookup_status_tx(
            &mut tx,
            &signed.zone,
            Some(&signed.policy),
            &signed.keys,
            new_serial,
        )
        .await?;

        activity::save_tx(
            &mut tx,
            ActivityOperation::DnssecCancelWithdrawal,
            zone::build_activity_target(&signed.zone.name),
            caller.change_origin(),
        )
        .await?;

        Ok((response, new_serial != signed.zone.serial))
    }
    .await;

    let (response, changed) =
        transaction::finish_tx(tx, apply_result, "failed to cancel the DS withdrawal").await?;

    if changed {
        cx.metrics().track_serial_bumps(1);
    }

    log::info!("event=dnssec_withdraw_cancel zone={}", response.zone_name);

    if changed {
        notify::send_after_commit(cx, zone_name).await;
    }

    Ok(response)
}
