//! The parent side of a signed zone: asking its nameservers for the DS.

use bindizr_core::dns::Ttl;
use bindizr_core::dns::dnssec::{DsDigestType, KeyTag};
use bindizr_core::dns::name::ZoneName;
use bindizr_core::dns::query::DsRecordSet;
use bindizr_core::dns::record::Rdata;
use bindizr_core::model::activity_log::{ActivityOperation, ActivityResult};
use bindizr_core::model::dnssec_key::{DnssecKey, DnssecKeyId, DnssecKeyState};
use bindizr_core::model::role_grant::Action;
use bindizr_core::model::zone::Zone;
use bindizr_db::LockLevel;
use chrono::{DateTime, Utc};
use thiserror::Error;

use crate::authorization::Caller;
use crate::dns_client::ds;
use crate::dns_client::ds::ParentDsAnswer;
use crate::dnssec::SignedZone;
use crate::error::ServiceError;
use crate::types::{
    DnssecDelegationKeyResponse, DnssecDelegationResponse, DnssecStatusResponse, DsState,
};
use crate::{Context, activity, dnssec, transaction, zone};

/// Why the zone's configuration prevents a delegation check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
enum ProbeDelegationError {
    #[error("the zone names no parent nameservers")]
    NoParentNameservers,
}

/// The parent servers' DS observations for one signed zone snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Delegation<'a> {
    parent_ns_addrs: Vec<String>,
    has_ds: bool,
    ds_key_tags: Vec<KeyTag>,
    ds_ttl: Option<Ttl>,
    keys: Vec<KeyDelegation<'a>>,
    checked_at: DateTime<Utc>,
}

/// One SEP key and the parent observations used to decide its transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct KeyDelegation<'a> {
    key: &'a DnssecKey,
    published: bool,
    digest_unsupported: bool,
}

impl Delegation<'_> {
    /// Return the DS key tags seen across the parents.
    pub(crate) fn ds_key_tags(&self) -> &[KeyTag] {
        &self.ds_key_tags
    }

    /// Require confirmation of every selected key and return the parent DS cache TTL.
    pub(crate) fn confirm_rollover(
        &self,
        zone_name: &ZoneName,
        awaiting_key_ids: &[DnssecKeyId],
    ) -> Result<Option<Ttl>, ServiceError> {
        let (unsupported, missing): (Vec<&KeyDelegation<'_>>, Vec<_>) = self
            .keys
            .iter()
            .filter(|entry| awaiting_key_ids.contains(&entry.key.id) && !entry.published)
            .partition(|entry| entry.digest_unsupported);
        if !unsupported.is_empty() {
            let key_tags: Vec<_> = unsupported.iter().map(|entry| entry.key.key_tag).collect();
            return Err(ServiceError::dnssec_ds_digest_unsupported(
                zone_name, &key_tags,
            ));
        }
        if !missing.is_empty() {
            let key_tags: Vec<_> = missing.iter().map(|entry| entry.key.key_tag).collect();
            return Err(ServiceError::dnssec_ds_not_published(zone_name, &key_tags));
        }
        Ok(self.ds_ttl)
    }

    /// Render the parent observations for the management report.
    fn into_response(self) -> DnssecDelegationResponse {
        DnssecDelegationResponse {
            parent_ns_addrs: self.parent_ns_addrs,
            ds_state: if self.has_ds {
                DsState::Published
            } else {
                DsState::Hidden
            },
            keys: self
                .keys
                .into_iter()
                .map(|entry| DnssecDelegationKeyResponse {
                    id: entry.key.id,
                    key_tag: entry.key.key_tag,
                    role: entry.key.role,
                    state: entry.key.state,
                    ds_published: entry.published,
                    ds_digest_unsupported: entry.digest_unsupported,
                    eligible_at: (entry.key.state == DnssecKeyState::Published)
                        .then_some(entry.key.eligible_at),
                })
                .collect(),
            ds_key_tags: self.ds_key_tags,
            ds_ttl: self.ds_ttl,
            checked_at: self.checked_at,
        }
    }
}

/// Ask the zone's parent whether it serves the zone's DS, reporting the
/// answer with the zone's status.
pub async fn check_ds(
    cx: &Context,
    caller: &Caller,
    zone_name: &ZoneName,
) -> Result<DnssecStatusResponse, ServiceError> {
    let mut tx = transaction::begin_read_tx(cx, "failed to check the parent DS").await?;

    let result: Result<_, ServiceError> = async {
        let signed = dnssec::get_signed_zone_tx(
            &mut tx,
            caller,
            Action::DnssecRead,
            zone_name,
            LockLevel::Shared,
        )
        .await?;
        let status = dnssec::lookup_status_tx(
            &mut tx,
            &signed.zone,
            Some(&signed.policy),
            &signed.keys,
            signed.zone.serial,
        )
        .await?;

        Ok((signed, status))
    }
    .await;

    let (signed, mut status) =
        transaction::finish_tx(tx, result, "failed to check the parent DS").await?;

    // Read-only, so the wait stays outside the transaction; the keys are
    // the ones the status describes.
    status.delegation = Some(probe_delegation(cx, &signed).await?.into_response());
    activity::save_result(
        cx,
        ActivityOperation::DnssecCheckDs,
        ActivityResult::Succeeded,
        zone::build_activity_target(zone_name),
        caller.change_origin(),
    )
    .await;

    Ok(status)
}

/// Probe the parent for the zone's DS, matched against the zone's SEP keys,
/// or return the unverified error a refusal reports.
pub(crate) async fn probe_delegation<'a>(
    cx: &Context,
    signed: &'a SignedZone,
) -> Result<Delegation<'a>, ServiceError> {
    let parent_ns_addrs = signed.zone.parent_ns_addrs.as_deref().ok_or_else(|| {
        ServiceError::dnssec_ds_unverified(
            &signed.zone.name,
            ProbeDelegationError::NoParentNameservers,
        )
    })?;
    let timeout = cx.config().dns.notify.timeout();

    let parent = ds::probe_parent_ds(&signed.zone.name, parent_ns_addrs, timeout)
        .await
        .map_err(|error| ServiceError::dnssec_ds_unverified(&signed.zone.name, error))?;

    evaluate_delegation(&signed.zone, &signed.keys, parent)
}

/// Match parent answers against SEP keys: any DS blocks disabling, all servers must confirm promotion.
/// This keeps both transitions safe while parent changes propagate.
fn evaluate_delegation<'a>(
    zone: &Zone,
    keys: &'a [DnssecKey],
    answers: Vec<ParentDsAnswer>,
) -> Result<Delegation<'a>, ServiceError> {
    let served_record_sets: Vec<&DsRecordSet> = answers
        .iter()
        .filter_map(|answer| answer.records.as_ref())
        .collect();
    let mut ds_key_tags: Vec<KeyTag> = served_record_sets
        .iter()
        .flat_map(|record_set| record_set.key_tags())
        .collect();
    ds_key_tags.sort_unstable();
    ds_key_tags.dedup();

    let apex = zone
        .name
        .to_wire_name()
        .map_err(|error| ServiceError::internal_with_source("invalid zone apex", error))?;

    let mut delegation_keys = Vec::new();

    for key in keys.iter().filter(|key| key.role.is_sep()) {
        // Compare full RDATA to avoid key-tag collisions, using the parent's digest types.
        // Require every server to agree before promoting a key.
        let mut digest_types: Vec<DsDigestType> = served_record_sets
            .iter()
            .flat_map(|record_set| record_set.records.iter())
            .filter(|record| record.key_tag == key.key_tag)
            .filter_map(|record| DsDigestType::try_from(record.digest_type).ok())
            .collect();
        digest_types.sort_unstable();
        digest_types.dedup();

        // A digest bindizr cannot compute leaves the match undecided, not
        // absent. Per server, so one computable answer cannot mask another.
        let ds_digest_unsupported = served_record_sets.iter().any(|record_set| {
            let mut records_for_key = record_set
                .records
                .iter()
                .filter(|record| record.key_tag == key.key_tag)
                .peekable();
            records_for_key.peek().is_some()
                && !records_for_key.any(|record| DsDigestType::try_from(record.digest_type).is_ok())
        });

        let ds_rdata_variants: Vec<Vec<u8>> = digest_types
            .iter()
            .map(|digest_type| {
                key.ds_rdata(&apex, *digest_type)
                    .map(Rdata::into_bytes)
                    .map_err(ServiceError::dnssec_signing_failed)
            })
            .collect::<Result<_, ServiceError>>()?;

        let ds_published = !answers.is_empty()
            && served_record_sets.len() == answers.len()
            && served_record_sets.iter().all(|record_set| {
                record_set
                    .records
                    .iter()
                    .any(|record| ds_rdata_variants.contains(&record.rdata))
            });

        delegation_keys.push(KeyDelegation {
            key,
            published: ds_published,
            digest_unsupported: ds_digest_unsupported,
        });
    }

    let has_ds = !served_record_sets.is_empty();
    let ds_ttl = served_record_sets
        .iter()
        .map(|record_set| record_set.ttl)
        .max();
    Ok(Delegation {
        parent_ns_addrs: answers.into_iter().map(|answer| answer.server).collect(),
        has_ds,
        keys: delegation_keys,
        ds_key_tags,
        ds_ttl,
        checked_at: Utc::now(),
    })
}

#[cfg(test)]
mod tests;
