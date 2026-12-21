//! Register a secondary and save the activity log row.

use bindizr_core::model::activity_log::{ActivityOperation, ActivityResult};
use bindizr_core::model::role_grant::Action;
use bindizr_core::model::secondary::{Secondary, SecondaryId};
use chrono::Utc;

use crate::authorization::Caller;
use crate::error::ServiceError;
use crate::types::{CreateSecondaryRequest, SecondaryResponse};
use crate::{Context, activity, secondary, transaction, tsig_key};

/// Register a secondary by name and `host[:port]` address; with
/// `notify_tsig_key_name`, NOTIFY to it is signed with that TSIG key.
pub async fn create(
    cx: &Context,
    caller: &Caller,
    request: &CreateSecondaryRequest,
) -> Result<SecondaryResponse, ServiceError> {
    caller.authorize_action(Action::SecondaryManage)?;

    let name = secondary::normalize_name(&request.name)?;
    let address = secondary::normalize_address(&request.address)?;

    // Unlocked read to learn the FK target; the constraint backstops.
    let notify_tsig_key = match request.notify_tsig_key_name.as_deref() {
        Some(notify_tsig_key_name) => {
            Some(tsig_key::lookup_by_name(cx, notify_tsig_key_name).await?)
        }
        None => None,
    };

    // Friendly pre-checks; the UNIQUE backstops cover the race.
    if bindizr_db::secondary::get_by_name(cx.db(), &name)
        .await?
        .is_some()
    {
        return Err(ServiceError::secondary_conflict(format!(
            "secondary with name '{name}' already exists"
        )));
    }
    if let Some(other_secondary) = bindizr_db::secondary::get_by_address(cx.db(), &address).await? {
        return Err(ServiceError::secondary_conflict(format!(
            "secondary with address '{address}' already exists (name '{}')",
            other_secondary.name
        )));
    }

    let mut tx = transaction::begin_tx(cx, "failed to create secondary").await?;

    let apply_result: Result<_, ServiceError> = async {
        caller
            .reauthenticate_tx(&mut tx)
            .await?
            .authorize_action(Action::SecondaryManage)?;
        let secondary = bindizr_db::secondary::create_tx(
            &mut tx,
            Secondary {
                id: SecondaryId::UNWRITTEN,
                name: name.clone(),
                address: address.clone(),
                enabled: true,
                notify_tsig_key_id: notify_tsig_key.as_ref().map(|tsig_key| tsig_key.id),
                created_at: Utc::now(),
            },
        )
        .await
        .map_err(|error| {
            // The UNIQUE(name) / UNIQUE(address) backstop for the pre-checks above.
            if error.is_unique_violation() {
                ServiceError::secondary_conflict(format!(
                    "secondary with name '{name}' or address '{address}' already exists"
                ))
            } else if error.is_foreign_key_violation()
                && let Some(tsig_key) = &notify_tsig_key
            {
                // The NOTIFY key went between its lookup and this insert.
                ServiceError::tsig_key_not_found(&tsig_key.name)
            } else {
                error.into()
            }
        })?;
        activity::save_detail_tx(
            &mut tx,
            ActivityOperation::SecondaryCreate,
            ActivityResult::Changed,
            activity::build_named_target(&secondary.name),
            Some(format!(
                "address {}, notify_tsig_key_name {}",
                secondary.address,
                notify_tsig_key
                    .as_ref()
                    .map_or("none", |tsig_key| tsig_key.name.as_str())
            )),
            caller.change_origin(),
        )
        .await?;

        Ok(secondary)
    }
    .await;

    let secondary = transaction::finish_tx(tx, apply_result, "failed to create secondary").await?;

    Ok(SecondaryResponse::from_secondary(
        &secondary,
        notify_tsig_key
            .as_ref()
            .map(|tsig_key| tsig_key.name.as_str()),
    ))
}
