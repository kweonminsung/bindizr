//! DNSSEC policies: the named signing-parameter bundles zones sign under.
//! Partial updates lock the policy row; creates and deletes rely on constraints.
//! Zone signing consumes these policies in `dnssec`.

use bindizr_core::model::activity_log::{ActivityOperation, ActivityResult};
use bindizr_core::model::dnssec_key::DnssecAlgorithm;
use bindizr_core::model::dnssec_policy::{
    DEFAULT_DNSSEC_POLICY_NAME, Days, DnssecDenial, DnssecPolicy, PolicyId,
};
use bindizr_core::model::role_grant::Action;
use bindizr_db::LockLevel;
use chrono::Utc;

use crate::authorization::Caller;
use crate::error::ServiceError;
use crate::types::{
    CreateDnssecPolicyRequest, DnssecPolicyResponse, MessageResponse, PageRequest,
    PaginatedResponse, UpdateDnssecPolicyRequest,
};
use crate::{Context, activity, pagination, text, transaction};

/// RFC 1982 serial arithmetic is only unambiguous while expiration -
/// inception stays under 2^31 seconds (RFC 4034, Section 3.1.5).
const MAX_SIGNATURE_VALIDITY_DAYS: u32 = 24855;

/// Cap on scheduled-roll lifetimes: a typo must not park a ZSK for decades.
const MAX_ZSK_LIFETIME_DAYS: u32 = 3650;

/// Longest policy name, in characters.
const MAX_POLICY_NAME_LEN: usize = 64;

/// Create a policy; omitted fields take the built-in defaults.
pub async fn create(
    cx: &Context,
    caller: &Caller,
    request: &CreateDnssecPolicyRequest,
) -> Result<DnssecPolicyResponse, ServiceError> {
    caller.authorize_action(Action::DnssecManage)?;

    let name = normalize_name(&request.name)?;
    let algorithm = match request.algorithm.as_deref() {
        Some(raw) => raw
            .parse::<DnssecAlgorithm>()
            .map_err(ServiceError::invalid_input)?,
        None => DnssecAlgorithm::EcdsaP256Sha256,
    };
    let denial = match request.denial.as_deref() {
        Some(raw) => raw
            .parse::<DnssecDenial>()
            .map_err(ServiceError::invalid_input)?,
        // RFC 9276, Section 3.1 prefers NSEC, but NSEC leaves the zone
        // walkable; a policy that did not choose is not opted into that.
        None => DnssecDenial::Nsec3,
    };
    let key_layout = request
        .key_layout
        .parse()
        .map_err(ServiceError::invalid_input)?;
    let signature_validity_days = request.signature_validity_days.unwrap_or(14);
    let signature_refresh_days = request.signature_refresh_days.unwrap_or(5);
    let zsk_lifetime_days = request.zsk_lifetime_days.unwrap_or(0);
    let timings = validate_timings(
        signature_validity_days,
        signature_refresh_days,
        zsk_lifetime_days,
    )?;

    // Friendly pre-check; the UNIQUE(name) backstop covers the race.
    if bindizr_db::dnssec_policy::get_by_name(cx.db(), &name)
        .await?
        .is_some()
    {
        return Err(ServiceError::dnssec_policy_conflict(&name));
    }

    let mut tx = transaction::begin_tx(cx, "failed to create DNSSEC policy").await?;

    let apply_result: Result<_, ServiceError> = async {
        caller
            .reauthenticate_tx(&mut tx)
            .await?
            .authorize_action(Action::DnssecManage)?;
        let policy = bindizr_db::dnssec_policy::create_tx(
            &mut tx,
            DnssecPolicy {
                id: PolicyId::UNWRITTEN,
                name: name.clone(),
                algorithm,
                denial,
                key_layout,
                signature_validity_days: timings.signature_validity_days,
                signature_refresh_days: timings.signature_refresh_days,
                zsk_lifetime_days: timings.zsk_lifetime_days,
                created_at: Utc::now(),
            },
        )
        .await
        .map_err(|error| {
            // A create that raced past the pre-check trips UNIQUE(name); the
            // backstop reads as the same conflict.
            if error.is_unique_violation() {
                ServiceError::dnssec_policy_conflict(&name)
            } else {
                error.into()
            }
        })?;
        activity::save_detail_tx(
            &mut tx,
            ActivityOperation::DnssecPolicyCreate,
            ActivityResult::Changed,
            activity::named_target(&policy.name),
            Some(format!(
                "algorithm {}, denial {}, key_layout {}, signature_validity_days {}, signature_refresh_days {}, zsk_lifetime_days {}",
                policy.algorithm,
                policy.denial,
                policy.key_layout.as_str(),
                policy.signature_validity_days,
                policy.signature_refresh_days,
                policy.zsk_lifetime_days
            )),
            caller.change_origin(),
        )
        .await?;

        Ok(policy)
    }
    .await;

    let policy = transaction::finish_tx(tx, apply_result, "failed to create DNSSEC policy").await?;

    Ok(DnssecPolicyResponse::from(&policy))
}

/// List DNSSEC policies visible to an authorized caller.
pub async fn list(
    cx: &Context,
    caller: &Caller,
    page: PageRequest,
) -> Result<PaginatedResponse<DnssecPolicyResponse>, ServiceError> {
    caller.authorize_action(Action::DnssecRead)?;
    pagination::validate_page_limit(page.limit)?;

    let total = bindizr_db::dnssec_policy::count_all(cx.db()).await?;
    let policies = bindizr_db::dnssec_policy::list_all(cx.db(), page.limit, page.offset).await?;

    Ok(pagination::build_paginated_response(
        policies.iter().map(DnssecPolicyResponse::from).collect(),
        page.limit,
        page.offset,
        total,
    ))
}

/// Get a named DNSSEC policy for an authorized caller.
pub async fn get_by_name(
    cx: &Context,
    caller: &Caller,
    name: &str,
) -> Result<DnssecPolicyResponse, ServiceError> {
    caller.authorize_action(Action::DnssecRead)?;

    let policy = lookup_by_name(cx, name).await?;
    Ok(DnssecPolicyResponse::from(&policy))
}

/// Look up one policy by name. This is the unchecked lookup for
/// service-internal use; front ends go through [`get_by_name`].
pub(crate) async fn lookup_by_name(cx: &Context, name: &str) -> Result<DnssecPolicy, ServiceError> {
    let name = normalize_name(name)?;
    bindizr_db::dnssec_policy::get_by_name(cx.db(), &name)
        .await?
        .ok_or_else(|| ServiceError::dnssec_policy_not_found(&name))
}

/// Update policy timings for the next signing pass or scheduler scan.
/// Key layout, algorithm, and denial mode stay fixed.
pub async fn update(
    cx: &Context,
    caller: &Caller,
    name: &str,
    request: &UpdateDnssecPolicyRequest,
) -> Result<DnssecPolicyResponse, ServiceError> {
    caller.authorize_action(Action::DnssecManage)?;
    let name = normalize_name(name)?;

    // Read and write under the row lock, or two partial updates would
    // each restore the fields the other changed.
    let mut tx = transaction::begin_tx(cx, "failed to update DNSSEC policy").await?;

    let apply_result: Result<_, ServiceError> = async {
        caller
            .reauthenticate_tx(&mut tx)
            .await?
            .authorize_action(Action::DnssecManage)?;
        let policy =
            bindizr_db::dnssec_policy::get_by_name_tx(&mut tx, &name, LockLevel::Exclusive)
                .await?
                .ok_or_else(|| ServiceError::dnssec_policy_not_found(&name))?;
        let signature_validity_days = request
            .signature_validity_days
            .unwrap_or(policy.signature_validity_days.as_days());
        let signature_refresh_days = request
            .signature_refresh_days
            .unwrap_or(policy.signature_refresh_days.as_days());
        let zsk_lifetime_days = request
            .zsk_lifetime_days
            .unwrap_or(policy.zsk_lifetime_days.as_days());
        let timings = validate_timings(
            signature_validity_days,
            signature_refresh_days,
            zsk_lifetime_days,
        )?;

        let detail = activity::join_changes([
            activity::changed(
                "signature_validity_days",
                policy.signature_validity_days,
                timings.signature_validity_days,
            ),
            activity::changed(
                "signature_refresh_days",
                policy.signature_refresh_days,
                timings.signature_refresh_days,
            ),
            activity::changed(
                "zsk_lifetime_days",
                policy.zsk_lifetime_days,
                timings.zsk_lifetime_days,
            ),
        ]);

        let policy = bindizr_db::dnssec_policy::update_tx(
            &mut tx,
            DnssecPolicy {
                signature_validity_days: timings.signature_validity_days,
                signature_refresh_days: timings.signature_refresh_days,
                zsk_lifetime_days: timings.zsk_lifetime_days,
                ..policy
            },
        )
        .await?;
        activity::save_detail_tx(
            &mut tx,
            ActivityOperation::DnssecPolicyUpdate,
            activity::update_result(detail.as_deref()),
            activity::named_target(&policy.name),
            detail,
            caller.change_origin(),
        )
        .await?;

        Ok(policy)
    }
    .await;

    let policy = transaction::finish_tx(tx, apply_result, "failed to update DNSSEC policy").await?;

    Ok(DnssecPolicyResponse::from(&policy))
}

/// Delete a policy by name; refused for the built-in `default` and while
/// any zone signs under it.
pub async fn delete(
    cx: &Context,
    caller: &Caller,
    name: &str,
) -> Result<MessageResponse, ServiceError> {
    caller.authorize_action(Action::DnssecManage)?;

    let policy = lookup_by_name(cx, name).await?;

    // `enable` and `keys import` fall back to it by name.
    if policy.is_builtin() {
        return Err(ServiceError::invalid_input(format!(
            "the built-in '{DEFAULT_DNSSEC_POLICY_NAME}' policy cannot be deleted; edit it instead"
        )));
    }

    let zone_count = bindizr_db::zone::count_by_dnssec_policy_id(cx.db(), policy.id).await?;

    if zone_count > 0 {
        return Err(ServiceError::dnssec_policy_in_use(&policy.name, zone_count));
    }

    let mut tx = transaction::begin_tx(cx, "failed to delete DNSSEC policy").await?;

    let apply_result: Result<_, ServiceError> = async {
        caller
            .reauthenticate_tx(&mut tx)
            .await?
            .authorize_action(Action::DnssecManage)?;
        let deleted = bindizr_db::dnssec_policy::delete_tx(&mut tx, policy.id)
            .await
            .map_err(|error| {
                // A zone enabled between the count above and this delete trips
                // the FK; it reads as the in-use conflict.
                if error.is_foreign_key_violation() {
                    ServiceError::DnssecPolicyInUse {
                        message: "DNSSEC policy is still used by signed zones".to_string(),
                    }
                } else {
                    error.into()
                }
            })?;

        // A concurrent removal makes this deletion report not found.
        if !deleted {
            return Err(ServiceError::dnssec_policy_not_found(&policy.name));
        }

        activity::save_detail_tx(
            &mut tx,
            ActivityOperation::DnssecPolicyDelete,
            ActivityResult::Changed,
            activity::named_target(&policy.name),
            None,
            caller.change_origin(),
        )
        .await
    }
    .await;

    transaction::finish_tx(tx, apply_result, "failed to delete DNSSEC policy").await?;

    Ok(MessageResponse {
        message: format!("DNSSEC policy '{}' deleted successfully", policy.name),
    })
}

/// Normalize a policy name: lowercased so one name means one policy on every
/// backend (MySQL compares case-insensitively); a plain identifier, since it
/// travels in URL paths.
pub(crate) fn normalize_name(value: &str) -> Result<String, ServiceError> {
    text::normalize_identifier(value, "DNSSEC policy name", MAX_POLICY_NAME_LEN)
}

/// A policy's validated timers, in the columns they are stored as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SigningTimings {
    signature_validity_days: Days,
    signature_refresh_days: Days,
    zsk_lifetime_days: Days,
}

/// Validate signing timings, requiring refresh below validity so the scheduler
/// does not re-sign on every pass.
fn validate_timings(
    signature_validity_days: u32,
    signature_refresh_days: u32,
    zsk_lifetime_days: u32,
) -> Result<SigningTimings, ServiceError> {
    if signature_validity_days == 0 {
        return Err(ServiceError::invalid_input(
            "signature_validity_days must be greater than 0",
        ));
    }
    if signature_validity_days > MAX_SIGNATURE_VALIDITY_DAYS {
        return Err(ServiceError::invalid_input(format!(
            "signature_validity_days must be at most {MAX_SIGNATURE_VALIDITY_DAYS} (2^31 seconds)"
        )));
    }
    if signature_refresh_days == 0 {
        return Err(ServiceError::invalid_input(
            "signature_refresh_days must be greater than 0",
        ));
    }
    if signature_refresh_days >= signature_validity_days {
        return Err(ServiceError::invalid_input(format!(
            "signature_refresh_days ({signature_refresh_days}) must be less than signature_validity_days ({signature_validity_days})"
        )));
    }
    if zsk_lifetime_days > MAX_ZSK_LIFETIME_DAYS {
        return Err(ServiceError::invalid_input(format!(
            "zsk_lifetime_days must be at most {MAX_ZSK_LIFETIME_DAYS}"
        )));
    }

    let days = |value: u32| Days::try_from(value).map_err(ServiceError::invalid_input);

    Ok(SigningTimings {
        signature_validity_days: days(signature_validity_days)?,
        signature_refresh_days: days(signature_refresh_days)?,
        zsk_lifetime_days: days(zsk_lifetime_days)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verify that `normalize_name` lowercases and trims.
    #[test]
    fn normalize_name_lowercases_and_trims() {
        assert_eq!(normalize_name("  Strict-1 ").unwrap(), "strict-1");
    }

    /// Verify that `normalize_name` rejects empty and odd characters.
    #[test]
    fn normalize_name_rejects_empty_and_odd_characters() {
        assert!(normalize_name("   ").is_err());
        assert!(normalize_name("a b").is_err());
        assert!(normalize_name("a/b").is_err());
        assert!(normalize_name(&"x".repeat(65)).is_err());
    }

    /// Verify that `validate_timings` requires refresh below validity.
    #[test]
    fn validate_timings_requires_refresh_below_validity() {
        assert!(validate_timings(14, 5, 0).is_ok());
        assert!(validate_timings(5, 5, 0).is_err());
        assert!(validate_timings(0, 1, 0).is_err());
        assert!(validate_timings(14, 0, 0).is_err());

        // RFC 4034, Section 3.1.5: serial arithmetic wraps at 2^31 seconds.
        assert!(validate_timings(24856, 5, 0).is_err());
        assert!(validate_timings(24855, 5, 0).is_ok());
        assert!(validate_timings(14, 5, 3651).is_err());
    }
}
