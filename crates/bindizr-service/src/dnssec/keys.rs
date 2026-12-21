//! Importing and exporting raw key material in BIND key-file form. Reached
//! only over the daemon socket: private keys never transit the HTTP API.

use bindizr_core::dns::dnssec::SigningPass;
use bindizr_core::dns::name::ZoneName;
use bindizr_core::model::activity_log::ActivityOperation;
use bindizr_core::model::dnssec_key::{DnssecKey, DnssecKeyRole, DnssecKeyState};
use bindizr_core::model::dnssec_policy::{DEFAULT_DNSSEC_POLICY_NAME, DnssecKeyLayout};
use bindizr_core::model::role_grant::Action;
use bindizr_core::model::zone::Zone;
use bindizr_db::LockLevel;
use chrono::Utc;

use crate::authorization::Caller;
use crate::dnssec::SignedZone;
use crate::error::ServiceError;
use crate::types::{
    DnssecKeyMaterialResponse, DnssecStatusResponse, ExportDnssecKeysResponse,
    ImportDnssecKeysRequest,
};
use crate::{Context, activity, dnssec, dnssec_policy, notify, transaction, zone};

/// Export the zone's keys as BIND file contents (`K*.key` / `K*.private`).
pub async fn export_keys(
    cx: &Context,
    caller: &Caller,
    zone_name: &ZoneName,
) -> Result<ExportDnssecKeysResponse, ServiceError> {
    // One locked transaction: a rename cannot split the rendered name
    // from the keys.
    let mut tx = transaction::begin_read_tx(cx, "failed to export DNSSEC keys").await?;

    let result: Result<_, ServiceError> = async {
        let SignedZone { zone, keys, .. } = dnssec::get_signed_zone_tx(
            &mut tx,
            caller,
            Action::DnssecManage,
            zone_name,
            LockLevel::Shared,
        )
        .await?;

        Ok(ExportDnssecKeysResponse {
            zone_name: zone.name.to_string(),
            keys: keys
                .iter()
                .map(|key| DnssecKeyMaterialResponse {
                    role: key.role,
                    algorithm: key.algorithm.as_u8(),
                    key_tag: key.key_tag,
                    dnskey_record: format!(
                        "{}. IN DNSKEY {}",
                        zone.name,
                        key.to_dnskey_presentation()
                    ),
                    private_key: key.to_bind_private_file(),
                })
                .collect(),
        })
    }
    .await;

    transaction::finish_tx(tx, result, "failed to export DNSSEC keys").await
}

/// Import BIND key pairs into an unsigned zone and sign under the chosen policy.
/// Require an active CSK or active KSK/ZSK pair; published/retired keys may accompany them.
pub async fn import_keys(
    cx: &Context,
    caller: &Caller,
    zone_name: &ZoneName,
    request: &ImportDnssecKeysRequest,
) -> Result<DnssecStatusResponse, ServiceError> {
    let policy_name = dnssec_policy::normalize_name(
        request
            .policy_name
            .as_deref()
            .unwrap_or(DEFAULT_DNSSEC_POLICY_NAME),
    );

    let mut tx = transaction::begin_tx(cx, "failed to import DNSSEC keys").await?;

    let apply_result: Result<_, ServiceError> = async {
        let zone = zone::lookup_by_name_tx(&mut tx, zone_name, LockLevel::Exclusive).await?;
        let caller = &caller.reauthenticate_tx(&mut tx).await?;
        caller.authorize_zone_action(Action::DnssecManage, &zone)?;

        if request.keys.is_empty() {
            return Err(ServiceError::invalid_input("no key pair to import"));
        }
        let policy_name = policy_name?;

        if !bindizr_db::dnssec_key::list_tx(&mut tx, zone.id)
            .await?
            .is_empty()
        {
            return Err(ServiceError::dnssec_already_enabled(&zone.name));
        }

        let policy =
            bindizr_db::dnssec_policy::get_by_name_tx(&mut tx, &policy_name, LockLevel::Shared)
                .await?
                .ok_or_else(|| ServiceError::dnssec_policy_not_found(&policy_name))?;

        let now = Utc::now();
        let mut keys: Vec<DnssecKey> = Vec::with_capacity(request.keys.len());

        for pair in &request.keys {
            let key = DnssecKey::import(
                &zone,
                policy.key_layout,
                &pair.dnskey,
                &pair.private_key,
                now,
            )
            .map_err(ServiceError::invalid_input)?;

            if key.algorithm != policy.algorithm {
                return Err(ServiceError::invalid_input(format!(
                    "key algorithm {} does not match policy '{}' ({}); import it under a \
                     policy of that algorithm",
                    key.algorithm, policy.name, policy.algorithm
                )));
            }

            // Distinct keys may share a tag (RFC 4034, Appendix B); only
            // a byte-identical public key is a duplicate.
            if keys.iter().any(|other| other.public_key == key.public_key) {
                return Err(ServiceError::invalid_input(format!(
                    "key tag {} is given twice",
                    key.key_tag
                )));
            }

            keys.push(key);
        }

        // The timing placed each key in its rollover; every role the
        // layout names still needs the active key that signs for it.
        let has_active = |role: DnssecKeyRole| {
            keys.iter()
                .any(|key| key.role == role && key.state == DnssecKeyState::Active)
        };
        let signed = if policy.key_layout == DnssecKeyLayout::Split {
            has_active(DnssecKeyRole::Ksk) && has_active(DnssecKeyRole::Zsk)
        } else {
            has_active(DnssecKeyRole::Csk)
        };

        if !signed {
            return Err(ServiceError::invalid_input(format!(
                "key set does not match policy '{}' ({}); import an active pair for \
                 every role it names, together with any published or retired pairs the \
                 rollover still holds",
                policy.name, policy.key_layout
            )));
        }

        // Store the validated key set and its first signed view together.
        bindizr_db::zone::update_dnssec_policy_id_tx(&mut tx, zone.id, Some(policy.id)).await?;

        let mut stored = Vec::with_capacity(keys.len());

        for key in keys {
            stored.push(bindizr_db::dnssec_key::create_tx(&mut tx, key).await?);
        }

        let signed = SignedZone {
            zone: Zone {
                dnssec_policy_id: Some(policy.id),
                ..zone
            },
            policy,
            keys: stored,
        };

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
            ActivityOperation::DnssecImportKeys,
            zone::build_activity_target(&signed.zone.name),
            caller.change_origin(),
        )
        .await?;

        Ok((response, new_serial != signed.zone.serial))
    }
    .await;

    let (response, changed) =
        transaction::finish_tx(tx, apply_result, "failed to import DNSSEC keys").await?;

    if changed {
        cx.metrics().track_serial_bumps(1);
    }

    log::info!("event=dnssec_import_keys zone={}", response.zone_name);

    // Announce the imported keys only after their signed records are committed.
    if changed {
        notify::send_after_commit(cx, zone_name).await;
    }

    Ok(response)
}
