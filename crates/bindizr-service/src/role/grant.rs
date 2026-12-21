//! A role's grants: actions in one zone or all zones.

use bindizr_core::model::activity_log::{ActivityOperation, ActivityResult, ActivityTarget};
use bindizr_core::model::api_token::ApiToken;
use bindizr_core::model::grant_pattern::MATCH_ANY;
use bindizr_core::model::role::Role;
use bindizr_core::model::role_grant::{Action, ActionSet, RoleGrant, RoleGrantId, RoleZoneScope};
use bindizr_db::LockLevel;
use chrono::Utc;

use crate::authorization::Caller;
use crate::error::ServiceError;
use crate::types::{
    CreateRoleGrantRequest, MessageResponse, PageRequest, PaginatedResponse, RoleGrantResponse,
};
use crate::{Context, activity, grant_pattern, pagination, role, transaction, zone};

/// Grant `role_name` the request's actions in its zone, or in all zones
/// when it names none.
pub async fn create(
    cx: &Context,
    caller: &Caller,
    role_name: &str,
    request: &CreateRoleGrantRequest,
) -> Result<RoleGrantResponse, ServiceError> {
    caller.authorize_action(Action::AccessManage)?;

    let role = role::lookup_by_name(cx, role_name).await?;
    role::refuse_builtin(&role)?;

    let actions = request
        .actions
        .iter()
        .map(|action| action.trim().parse::<Action>())
        .collect::<Result<ActionSet, _>>()
        .map_err(ServiceError::invalid_input)?;

    if actions.is_empty() {
        return Err(ServiceError::invalid_input(
            "a grant needs at least one action",
        ));
    }

    let record_name_pattern =
        grant_pattern::normalize_pattern(request.record_name_pattern.as_deref())?;
    let record_types = grant_pattern::normalize_types(request.record_types.as_deref())?;
    let constrained = record_name_pattern != MATCH_ANY || record_types != MATCH_ANY;

    if constrained && !actions.iter().any(Action::is_record_action) {
        return Err(ServiceError::invalid_input(
            "record_name_pattern and record_types constrain record actions, and the grant has none",
        ));
    }

    let zone = match request.zone_name.as_deref() {
        Some(zone_name) => {
            if let Some(action) = actions.iter().find(|action| action.needs_all_zones()) {
                return Err(ServiceError::invalid_input(format!(
                    "'{action}' acts on no zone, so its grant must cover all zones: omit zone_name"
                )));
            }

            Some(zone::lookup_by_name(cx, &zone::normalize_name(zone_name)?).await?)
        }
        None => None,
    };

    let mut tx = transaction::begin_tx(cx, "failed to create role grant").await?;

    let apply_result: Result<_, ServiceError> = async {
        caller
            .reauthenticate_tx(&mut tx)
            .await?
            .authorize_action(Action::AccessManage)?;
        let grant = bindizr_db::role_grant::create_tx(
            &mut tx,
            RoleGrant {
                id: RoleGrantId::UNWRITTEN,
                role_id: role.id,
                zone_scope: zone
                    .as_ref()
                    .map_or(RoleZoneScope::All, |zone| RoleZoneScope::Zone(zone.id)),
                actions,
                record_name_pattern,
                record_types,
                created_at: Utc::now(),
            },
        )
        .await
        .map_err(|error| {
            // The zone or role can go between the lookups above and this insert;
            // the FK reports it. An all-zones grant names no zone, so only the
            // role can be gone.
            if !error.is_foreign_key_violation() {
                error.into()
            } else if zone.is_some() {
                ServiceError::ZoneNotFound {
                    message: "zone or role no longer exists".to_string(),
                }
            } else {
                ServiceError::role_not_found(&role.name)
            }
        })?;
        activity::save_detail_tx(
            &mut tx,
            ActivityOperation::RoleGrantCreate,
            ActivityResult::Changed,
            ActivityTarget {
                zone_name: zone.as_ref().map(|zone| zone.name.to_string()),
                ..activity::build_named_target(&role.name)
            },
            Some(describe_grant(
                &grant,
                zone.as_ref().map(|zone| zone.name.as_str()),
            )),
            caller.change_origin(),
        )
        .await?;

        Ok(grant)
    }
    .await;

    let grant = transaction::finish_tx(tx, apply_result, "failed to create role grant").await?;

    Ok(RoleGrantResponse::from_grant(
        &grant,
        &role.name,
        zone.as_ref().map(|zone| &zone.name),
    ))
}

/// List every grant of `role_name`, with the zone each covers.
pub async fn list(
    cx: &Context,
    caller: &Caller,
    role_name: &str,
    page: PageRequest,
) -> Result<PaginatedResponse<RoleGrantResponse>, ServiceError> {
    caller.authorize_action(Action::AccessManage)?;
    pagination::validate_page_limit(page.limit)?;

    let role = role::lookup_by_name(cx, role_name).await?;
    list_by_role(cx, &role, page).await
}

/// List the grants of `token`'s role; any token may read its own.
pub async fn list_self(
    cx: &Context,
    token: &ApiToken,
    page: PageRequest,
) -> Result<PaginatedResponse<RoleGrantResponse>, ServiceError> {
    pagination::validate_page_limit(page.limit)?;

    let role = role::lookup(cx, token.role_id).await?;
    list_by_role(cx, &role, page).await
}

/// Revoke one of `role_name`'s grants by id. An id that belongs to another
/// role reads as not found.
pub async fn revoke(
    cx: &Context,
    caller: &Caller,
    role_name: &str,
    grant_id: RoleGrantId,
) -> Result<MessageResponse, ServiceError> {
    caller.authorize_action(Action::AccessManage)?;

    let role = role::lookup_by_name(cx, role_name).await?;
    role::refuse_builtin(&role)?;

    let grant = bindizr_db::role_grant::get(cx.db(), grant_id)
        .await?
        .filter(|grant| grant.role_id == role.id)
        .ok_or_else(|| ServiceError::role_grant_not_found(grant_id))?;

    let mut tx = transaction::begin_tx(cx, "failed to revoke role grant").await?;

    let apply_result: Result<_, ServiceError> = async {
        caller
            .reauthenticate_tx(&mut tx)
            .await?
            .authorize_action(Action::AccessManage)?;

        let zone = match grant.zone_scope.zone_id() {
            Some(zone_id) => {
                bindizr_db::zone::get_tx(&mut tx, zone_id, LockLevel::Unlocked).await?
            }
            None => None,
        };
        let zone_name = zone.as_ref().map(|zone| zone.name.to_string());
        let detail_zone_name = zone_name.clone().or_else(|| {
            grant
                .zone_scope
                .zone_id()
                .map(|zone_id| format!("zone {zone_id}"))
        });

        // A concurrent deletion already recorded the change.

        if !bindizr_db::role_grant::delete_tx(&mut tx, grant.id).await? {
            return Err(ServiceError::role_grant_not_found(grant.id));
        }

        activity::save_detail_tx(
            &mut tx,
            ActivityOperation::RoleGrantDelete,
            ActivityResult::Changed,
            ActivityTarget {
                zone_name,
                ..activity::build_named_target(&role.name)
            },
            Some(describe_grant(&grant, detail_zone_name.as_deref())),
            caller.change_origin(),
        )
        .await
    }
    .await;

    transaction::finish_tx(tx, apply_result, "failed to revoke role grant").await?;

    Ok(MessageResponse {
        message: format!(
            "Grant {} of role '{}' revoked successfully",
            grant.id, role.name
        ),
    })
}

/// Describe a grant for its activity detail, in the request's field names.
fn describe_grant(grant: &RoleGrant, zone_name: Option<&str>) -> String {
    format!(
        "zone_name {}, actions {}, record_name_pattern {}, record_types {}",
        zone_name.unwrap_or("all zones"),
        grant.actions,
        grant.record_name_pattern,
        grant.record_types
    )
}

/// List a role's grants as responses, each with the name of the zone it covers.
async fn list_by_role(
    cx: &Context,
    role: &Role,
    page: PageRequest,
) -> Result<PaginatedResponse<RoleGrantResponse>, ServiceError> {
    let total = bindizr_db::role_grant::count_by_role_id(cx.db(), role.id).await?;
    let grants = bindizr_db::role_grant::list_by_role_id_with_zone(
        cx.db(),
        role.id,
        page.limit,
        page.offset,
    )
    .await?;
    Ok(pagination::build_paginated_response(
        grants
            .iter()
            .map(|grant| {
                RoleGrantResponse::from_grant(&grant.grant, &role.name, grant.zone_name.as_ref())
            })
            .collect(),
        page.limit,
        page.offset,
        total,
    ))
}
