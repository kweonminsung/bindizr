//! Apply a partial secondary update against its locked row.

use bindizr_core::model::activity_log::ActivityOperation;
use bindizr_core::model::role_grant::Action;
use bindizr_core::model::secondary::Secondary;
use bindizr_core::model::tsig_key::TsigKey;
use bindizr_db::LockLevel;

use crate::authorization::Caller;
use crate::error::ServiceError;
use crate::types::{SecondaryResponse, UpdateSecondaryRequest};
use crate::{Context, activity, secondary, sync, transaction, tsig_key};

/// Change a secondary's address, enabled flag, or NOTIFY key; an empty
/// key name sends NOTIFY unsigned again.
pub async fn update(
    cx: &Context,
    caller: &Caller,
    name: &str,
    request: &UpdateSecondaryRequest,
) -> Result<SecondaryResponse, ServiceError> {
    caller.authorize_action(Action::SecondaryManage)?;

    let name = secondary::normalize_name(name)?;
    let address = request
        .address
        .as_deref()
        .map(secondary::normalize_address)
        .transpose()?;

    if address.is_none() && request.enabled.is_none() && request.notify_tsig_key_name.is_none() {
        return Err(ServiceError::invalid_input(
            "nothing to update: give an address, enabled, or notify_tsig_key_name",
        ));
    }

    // Unlocked read to learn the FK target; the constraint backstops.
    let notify_tsig_key: Option<Option<TsigKey>> = match request.notify_tsig_key_name.as_deref() {
        Some("") => Some(None),
        Some(notify_tsig_key_name) => Some(Some(
            tsig_key::lookup_by_name(cx, notify_tsig_key_name).await?,
        )),
        None => None,
    };

    // Friendly pre-check; the UNIQUE(address) backstop covers the race.
    if let Some(address) = &address
        && let Some(other_secondary) =
            bindizr_db::secondary::get_by_address(cx.db(), address).await?
        && other_secondary.name != name
    {
        return Err(ServiceError::secondary_conflict(format!(
            "secondary with address '{address}' already exists (name '{}')",
            other_secondary.name
        )));
    }

    // Read and write under the row lock, or two partial updates would
    // each restore the field the other changed.
    let mut tx = transaction::begin_tx(cx, "failed to update secondary").await?;

    let apply_result: Result<_, ServiceError> = async {
        caller
            .reauthenticate_tx(&mut tx)
            .await?
            .authorize_action(Action::SecondaryManage)?;
        let secondary = bindizr_db::secondary::get_by_name_tx(&mut tx, &name)
            .await?
            .ok_or_else(|| ServiceError::secondary_not_found(&name))?;

        let address = address.unwrap_or_else(|| secondary.address.clone());
        let enabled = request.enabled.unwrap_or(secondary.enabled);

        // The detail names keys, so the replaced one is read by id; gone
        // meanwhile, it reads as the id.
        let notify_tsig_key_change = match &notify_tsig_key {
            Some(next_tsig_key) => {
                let previous = match secondary.notify_tsig_key_id {
                    Some(tsig_key_id) => {
                        bindizr_db::tsig_key::get_tx(&mut tx, tsig_key_id, LockLevel::Unlocked)
                            .await?
                            .map_or_else(|| format!("key {tsig_key_id}"), |tsig_key| tsig_key.name)
                    }
                    None => "none".to_string(),
                };

                activity::changed(
                    "notify_tsig_key_name",
                    previous,
                    next_tsig_key
                        .as_ref()
                        .map_or("none".to_string(), |tsig_key| tsig_key.name.clone()),
                )
            }
            None => None,
        };
        let detail = activity::join_changes([
            activity::changed("address", &secondary.address, &address),
            activity::changed("enabled", secondary.enabled, enabled),
            notify_tsig_key_change,
        ]);

        let updated_secondary = Secondary {
            address: address.clone(),
            enabled,
            notify_tsig_key_id: match &notify_tsig_key {
                Some(tsig_key) => tsig_key.as_ref().map(|tsig_key| tsig_key.id),
                None => secondary.notify_tsig_key_id,
            },
            ..secondary.clone()
        };

        sync::withdraw_on_secondary_update_tx(&mut tx, &secondary, &updated_secondary).await?;
        let secondary = bindizr_db::secondary::update_tx(&mut tx, updated_secondary)
            .await
            .map_err(|error| {
                // The UNIQUE(address) backstop for the pre-check above.
                if error.is_unique_violation() {
                    ServiceError::secondary_conflict(format!(
                        "secondary with address '{address}' already exists"
                    ))
                } else if error.is_foreign_key_violation()
                    && let Some(Some(tsig_key)) = &notify_tsig_key
                {
                    // The NOTIFY key went between its lookup and this update.
                    ServiceError::tsig_key_not_found(&tsig_key.name)
                } else {
                    error.into()
                }
            })?;

        // The response names the key on the row this transaction writes.
        let notify_tsig_key_name = match (notify_tsig_key, secondary.notify_tsig_key_id) {
            (Some(tsig_key), _) => tsig_key.map(|tsig_key| tsig_key.name),
            (None, Some(tsig_key_id)) => Some(
                bindizr_db::tsig_key::get_tx(&mut tx, tsig_key_id, LockLevel::Unlocked)
                    .await?
                    .ok_or_else(|| {
                        ServiceError::internal(format!("TSIG key {tsig_key_id} is missing"))
                    })?
                    .name,
            ),
            (None, None) => None,
        };

        activity::save_detail_tx(
            &mut tx,
            ActivityOperation::SecondaryUpdate,
            activity::update_result(detail.as_deref()),
            activity::build_named_target(&secondary.name),
            detail,
            caller.change_origin(),
        )
        .await?;

        Ok(SecondaryResponse::from_secondary(
            &secondary,
            notify_tsig_key_name.as_deref(),
        ))
    }
    .await;

    transaction::finish_tx(tx, apply_result, "failed to update secondary").await
}
