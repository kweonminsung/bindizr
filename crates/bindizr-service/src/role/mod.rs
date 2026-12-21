//! Creates, lists, and deletes roles, which API tokens and TSIG keys authenticate into.

pub mod grant;

use bindizr_core::model::activity_log::{ActivityOperation, ActivityResult};
use bindizr_core::model::role::{Role, RoleId};
use bindizr_core::model::role_grant::Action;
use chrono::Utc;

use crate::authorization::Caller;
use crate::error::ServiceError;
use crate::text::MAX_COLUMN_TEXT_LEN;
use crate::types::{
    CreateRoleRequest, MessageResponse, PageRequest, PaginatedResponse, RoleResponse,
};
use crate::{Context, activity, pagination, text, transaction};

/// Create a role holding no grants yet.
pub async fn create(
    cx: &Context,
    caller: &Caller,
    request: &CreateRoleRequest,
) -> Result<RoleResponse, ServiceError> {
    caller.authorize_action(Action::AccessManage)?;

    let name = normalize_name(&request.name)?;
    let description =
        text::normalize_description(request.description.as_deref(), ServiceError::invalid_input)?;

    // Friendly pre-check; the UNIQUE(name) backstop covers the race.
    if bindizr_db::role::get_by_name(cx.db(), &name)
        .await?
        .is_some()
    {
        return Err(ServiceError::role_conflict(&name));
    }

    let mut tx = transaction::begin_tx(cx, "failed to create role").await?;

    let apply_result: Result<_, ServiceError> = async {
        caller
            .reauthenticate_tx(&mut tx)
            .await?
            .authorize_action(Action::AccessManage)?;
        let role = bindizr_db::role::create_tx(
            &mut tx,
            Role {
                id: RoleId::UNWRITTEN,
                name: name.clone(),
                description,
                created_at: Utc::now(),
            },
        )
        .await
        .map_err(|error| {
            // A create that raced past the pre-check trips UNIQUE(name); the
            // backstop reads as the same conflict.
            if error.is_unique_violation() {
                ServiceError::role_conflict(&name)
            } else {
                error.into()
            }
        })?;
        activity::save_detail_tx(
            &mut tx,
            ActivityOperation::RoleCreate,
            ActivityResult::Changed,
            activity::build_named_target(&role.name),
            role.description
                .as_ref()
                .map(|description| format!("description {description}")),
            caller.change_origin(),
        )
        .await?;

        Ok(role)
    }
    .await;

    let role = transaction::finish_tx(tx, apply_result, "failed to create role").await?;

    Ok(RoleResponse {
        id: role.id,
        builtin: role.is_builtin(),
        name: role.name,
        description: role.description,
        grant_count: 0,
        token_count: 0,
        tsig_key_count: 0,
        created_at: role.created_at,
    })
}

/// List all roles, each with how many grants, tokens, and keys it has.
pub async fn list(
    cx: &Context,
    caller: &Caller,
    page: PageRequest,
) -> Result<PaginatedResponse<RoleResponse>, ServiceError> {
    caller.authorize_action(Action::AccessManage)?;
    pagination::validate_page_limit(page.limit)?;

    let total = bindizr_db::role::count_all(cx.db()).await?;
    let roles = bindizr_db::role::list_all_with_counts(cx.db(), page.limit, page.offset).await?;

    Ok(pagination::build_paginated_response(
        roles.iter().map(RoleResponse::from).collect(),
        page.limit,
        page.offset,
        total,
    ))
}

/// Get one role by name, with how many grants, tokens, and keys it has.
pub async fn get_by_name(
    cx: &Context,
    caller: &Caller,
    name: &str,
) -> Result<RoleResponse, ServiceError> {
    caller.authorize_action(Action::AccessManage)?;
    let name = normalize_name(name)?;

    let role = bindizr_db::role::get_by_name_with_counts(cx.db(), &name)
        .await?
        .ok_or_else(|| ServiceError::role_not_found(&name))?;

    Ok(RoleResponse::from(&role))
}

/// Delete a role and its grants; refused for the built-in role and while a credential holds it.
pub async fn delete(
    cx: &Context,
    caller: &Caller,
    name: &str,
) -> Result<MessageResponse, ServiceError> {
    caller.authorize_action(Action::AccessManage)?;

    let role = lookup_by_name(cx, name).await?;
    refuse_builtin(&role)?;

    // Named, so the refusal says which credentials to move or delete first.
    let token_names: Vec<String> = bindizr_db::api_token::list_by_role_id(cx.db(), role.id)
        .await?
        .into_iter()
        .map(|token| token.name)
        .collect();
    let tsig_key_names: Vec<String> = bindizr_db::tsig_key::list_by_role_id(cx.db(), role.id)
        .await?
        .into_iter()
        .map(|tsig_key| tsig_key.name)
        .collect();

    if !token_names.is_empty() || !tsig_key_names.is_empty() {
        return Err(ServiceError::role_in_use(
            &role.name,
            &token_names,
            &tsig_key_names,
        ));
    }

    let mut tx = transaction::begin_tx(cx, "failed to delete role").await?;

    let apply_result: Result<_, ServiceError> = async {
        caller
            .reauthenticate_tx(&mut tx)
            .await?
            .authorize_action(Action::AccessManage)?;
        let deleted = bindizr_db::role::delete_tx(&mut tx, role.id)
            .await
            .map_err(|error| {
                // A credential that took the role between the counts above and
                // this delete trips the FK: the same in-use conflict.
                if error.is_foreign_key_violation() {
                    ServiceError::RoleInUse {
                        message: format!(
                            "role '{}' is still held by an API token or TSIG key",
                            role.name
                        ),
                    }
                } else {
                    error.into()
                }
            })?;

        // A concurrent removal makes this deletion report not found.
        if !deleted {
            return Err(ServiceError::role_not_found(&role.name));
        }

        // Its grants go with it, under the one row.
        activity::save_detail_tx(
            &mut tx,
            ActivityOperation::RoleDelete,
            ActivityResult::Changed,
            activity::build_named_target(&role.name),
            None,
            caller.change_origin(),
        )
        .await
    }
    .await;

    transaction::finish_tx(tx, apply_result, "failed to delete role").await?;

    Ok(MessageResponse {
        message: format!("Role '{}' deleted successfully", role.name),
    })
}

/// Look up a role by name or return a not-found error.
pub(crate) async fn lookup_by_name(cx: &Context, name: &str) -> Result<Role, ServiceError> {
    bindizr_db::role::get_by_name(cx.db(), &normalize_name(name)?)
        .await?
        .ok_or_else(|| ServiceError::role_not_found(name))
}

/// Look up the role a credential names by its id, or return a not-found error
/// naming that id.
pub(crate) async fn lookup(cx: &Context, role_id: RoleId) -> Result<Role, ServiceError> {
    bindizr_db::role::get(cx.db(), role_id)
        .await?
        .ok_or_else(|| ServiceError::RoleNotFound {
            message: format!("role with id '{role_id}' not found"),
        })
}

/// Refuse a change to the built-in role.
fn refuse_builtin(role: &Role) -> Result<(), ServiceError> {
    if role.is_builtin() {
        return Err(ServiceError::invalid_input(format!(
            "role '{}' is built in and cannot be changed or deleted",
            role.name
        )));
    }

    Ok(())
}

/// Normalize a role name: lowercased so one name means one role on every
/// backend, and kept to one URL path segment for `/roles/{name}`.
pub(crate) fn normalize_name(value: &str) -> Result<String, ServiceError> {
    text::normalize_identifier(value, "role name", MAX_COLUMN_TEXT_LEN)
}
