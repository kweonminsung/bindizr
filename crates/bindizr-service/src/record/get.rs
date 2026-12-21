use bindizr_core::dns::name;
use bindizr_core::dns::name::{OwnerName, ZoneName};
use bindizr_core::model::dnssec_record::DnssecRecordType;
use bindizr_core::model::record::{RecordId, RecordType};
use bindizr_db::dnssec_record::DnssecRecordFilter;
use bindizr_db::{RecordSortField, SortOrder};

use crate::authorization::Caller;
use crate::error::ServiceError;
use crate::record::ServedRecord;
use crate::types::{PaginatedResponse, RecordFilter, RecordResponse, ZoneView};
use crate::{Context, pagination, record, ttl, zone};

/// Which plane a `type` filter names: a user record type, or a derived
/// DNSSEC type when the signed view is requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TypeFilter {
    Any,
    User(RecordType),
    Derived(DnssecRecordType),
}

/// Resolve a `type` filter to its plane.
fn parse_type_filter(value: Option<&str>, view: ZoneView) -> Result<TypeFilter, ServiceError> {
    let Some(value) = value else {
        return Ok(TypeFilter::Any);
    };

    match record::parse_record_type(value) {
        Ok(record_type) => Ok(TypeFilter::User(record_type)),
        Err(error) => {
            if view == ZoneView::Signed
                && let Ok(record_type) = value.parse::<DnssecRecordType>()
            {
                return Ok(TypeFilter::Derived(record_type));
            }
            Err(error)
        }
    }
}

/// Count every record, for the unauthenticated metrics endpoint.
pub async fn count_all(cx: &Context) -> Result<u64, ServiceError> {
    Ok(
        bindizr_db::record::count_by_filter(cx.db(), &bindizr_db::record::RecordFilter::default())
            .await?,
    )
}

/// List records with zone names, applying caller grants and pagination in SQL.
/// Signed records follow user records, support name search, and reject value filters.
/// Priority filters omit signed records; unknown or invisible zones yield empty pages for
/// scoped callers.
pub async fn list_by_filter_with_zone(
    cx: &Context,
    caller: &Caller,
    filter: &RecordFilter,
) -> Result<PaginatedResponse<RecordResponse>, ServiceError> {
    let ttl = filter.ttl.map(ttl::validate_record_ttl).transpose()?;
    let min_ttl = filter.min_ttl.map(ttl::validate_record_ttl).transpose()?;
    let max_ttl = filter.max_ttl.map(ttl::validate_record_ttl).transpose()?;

    let scope_role_id = caller.scope_role_id();
    let zone_name = filter
        .zone_name
        .as_deref()
        .map(zone::normalize_name)
        .transpose()?;
    pagination::validate_page_limit(filter.limit)?;
    let limit = filter.limit;
    let offset = filter.offset;
    let view = ZoneView::from_include_dnssec(filter.include_dnssec.unwrap_or(false));

    // Scoped callers read unknown and invisible zones alike as empty
    // pages, so skip the 404 probe.
    if let Some(zone_name) = zone_name.as_ref()
        && scope_role_id.is_none()
    {
        zone::lookup_by_name(cx, zone_name).await?;
    }

    let name = build_record_name_filter(filter.name.as_deref(), zone_name.as_ref());
    let type_filter = parse_type_filter(filter.record_type.as_deref(), view)?;

    // A derived row's rdata is wire bytes, so no `LIKE` reaches it; asking
    // for both would answer a narrower question than the one put.
    if view == ZoneView::Signed && filter.value.is_some() {
        return Err(ServiceError::invalid_input(
            "value cannot narrow the derived DNSSEC records; drop value, or drop include_dnssec",
        ));
    }

    let user_plane = !matches!(type_filter, TypeFilter::Derived(_));

    // A derived row carries no priority, so a priority filter answers
    // "none of them" — which is what leaving the plane out returns.
    let derived_plane = view == ZoneView::Signed
        && !matches!(type_filter, TypeFilter::User(_))
        && filter.priority.is_none()
        && filter.min_priority.is_none()
        && filter.max_priority.is_none();

    let record_filter = bindizr_db::record::RecordFilter {
        zone_name: zone_name.clone(),
        name: name.clone(),
        record_type: match &type_filter {
            TypeFilter::User(record_type) => Some(*record_type),
            _ => None,
        },
        value: filter.value.clone(),
        ttl,
        min_ttl,
        max_ttl,
        priority: filter.priority,
        min_priority: filter.min_priority,
        max_priority: filter.max_priority,
        search: filter.search.clone(),
        scope_role_id,
        sort: pagination::parse_setting(filter.sort.as_deref(), RecordSortField::default())?,
        order: pagination::parse_setting(filter.order.as_deref(), SortOrder::default())?,
        limit,
        offset,
    };
    let derived_filter = DnssecRecordFilter {
        zone_name,
        name,
        record_type: match type_filter {
            TypeFilter::Derived(record_type) => Some(record_type),
            _ => None,
        },
        ttl,
        min_ttl,
        max_ttl,
        search: filter.search.clone(),
        scope_role_id,
        sort: record_filter.sort,
        order: record_filter.order,
        limit: None,
        offset: None,
    };

    let user_total = if user_plane {
        bindizr_db::record::count_by_filter(cx.db(), &record_filter).await?
    } else {
        0
    };
    let derived_total = if derived_plane {
        bindizr_db::dnssec_record::count_by_filter(cx.db(), &derived_filter).await?
    } else {
        0
    };

    let start = offset.unwrap_or(0);
    let mut records: Vec<ServedRecord> = Vec::new();

    if user_plane && start < user_total {
        records.extend(
            bindizr_db::record::list_by_filter_with_zone(cx.db(), &record_filter)
                .await?
                .into_iter()
                .map(ServedRecord::User),
        );
    }

    // The derived plane pages after the user plane: it starts where the
    // window passed the user rows and fills what the limit still holds.
    let remaining =
        limit.map(|limit| limit.saturating_sub(u32::try_from(records.len()).unwrap_or(u32::MAX)));

    if derived_plane && remaining != Some(0) {
        records.extend(
            bindizr_db::dnssec_record::list_by_filter_with_zone(
                cx.db(),
                &DnssecRecordFilter {
                    limit: remaining,
                    offset: Some(start.saturating_sub(user_total)),
                    ..derived_filter
                },
            )
            .await?
            .into_iter()
            .map(ServedRecord::Derived),
        );
    }

    // SQL still owns grant-aware paging; the response also carries the
    // caller's proof for each zone and for both record planes.
    let records =
        caller.readable_records(records.into_iter().map(|record| (record.zone_id(), record)));

    Ok(pagination::build_paginated_response(
        record::build_record_responses(caller, &records),
        limit,
        offset,
        user_total + derived_total,
    ))
}

/// Get a record by id with the caller's actions on it. A record the
/// caller cannot read reads as `NotFound`, so ids cannot be probed.
pub async fn get(
    cx: &Context,
    caller: &Caller,
    record_id: RecordId,
) -> Result<RecordResponse, ServiceError> {
    let record = bindizr_db::record::get_with_zone(cx.db(), record_id)
        .await
        .map_err(|error| ServiceError::internal_with_source("failed to fetch record", error))?
        .ok_or_else(|| ServiceError::record_not_found(record_id))?;

    let records = caller.readable_records([(record.record.zone_id, ServedRecord::User(record))]);
    record::build_record_responses(caller, &records)
        .pop()
        .ok_or_else(|| ServiceError::record_not_found(record_id))
}

/// Normalize a name filter for stored-owner and FQDN comparisons.
fn build_record_name_filter(name: Option<&str>, zone_name: Option<&ZoneName>) -> Option<String> {
    name.and_then(|name| {
        let trimmed = name::trim_presentation_name(name);

        // An empty value is no filter. Left to fall through it would spell the
        // apex, which rows hold as the empty string, and match every apex row.
        if trimmed.is_empty() {
            return None;
        }

        let Some(zone_name) = zone_name else {
            // No zone to build an FQDN against, so the apex can only be matched
            // by the sentinel rows hold it as.
            if trimmed == OwnerName::APEX {
                return Some(OwnerName::apex().to_stored());
            }

            // Rendered as rows hold it: a relative name against the owner, an
            // absolute one against the FQDN the query builds.
            return Some(match name::decode_name_labels(trimmed) {
                Ok((labels, absolute)) => {
                    let rendered = name::labels_to_presentation(&labels);
                    if absolute {
                        format!("{rendered}.")
                    } else {
                        rendered
                    }
                }
                Err(_) => trimmed.to_string(),
            });
        };

        // Use stored owner spelling for SQL owner/FQDN matching; pass non-names through literally.
        if let Ok(owner) = OwnerName::parse_absolute_in_zone(trimmed, zone_name) {
            return Some(owner.to_fqdn(zone_name));
        }

        Some(match OwnerName::parse_in_zone(trimmed, zone_name) {
            Ok(owner) => owner.to_stored(),
            Err(_) => trimmed.to_string(),
        })
    })
}
