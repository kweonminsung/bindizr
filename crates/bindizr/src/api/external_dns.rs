use std::sync::Arc;

use axum::Json;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use bindizr_service::types::{
    AdjustExternalDnsRecordsRequest, AdjustExternalDnsRecordsResponse,
    ApplyExternalDnsChangesRequest, ApplyExternalDnsChangesResponse, ErrorResponse,
    ListExternalDnsDomainsResponse, ListExternalDnsRecordsResponse,
};
use bindizr_service::{Context, external_dns};
use utoipa_axum::router::{OpenApiRouter, UtoipaMethodRouterExt as _};
use utoipa_axum::routes;

use crate::api::error::ApiError;
use crate::api::extract::{JsonBody, MAX_UPLOAD_BODY_BYTES, RequestCaller};

/// Build ExternalDNS routes, registered only when `api.external_dns_enabled` is set.
pub(crate) fn build_router() -> OpenApiRouter<Arc<Context>> {
    OpenApiRouter::default()
        .routes(routes!(list_external_dns_domains))
        .routes(routes!(list_external_dns_records))
        // A whole plan or desired set gets the same upload cap as bulk insert.
        .routes(
            routes!(apply_external_dns_changes).layer(DefaultBodyLimit::max(MAX_UPLOAD_BODY_BYTES)),
        )
        .routes(
            routes!(adjust_external_dns_records)
                .layer(DefaultBodyLimit::max(MAX_UPLOAD_BODY_BYTES)),
        )
}

/// List the names the ExternalDNS caller may manage.
#[utoipa::path(
        get,
        path = "/external-dns/domains",
        tag = "ExternalDNS",
        summary = "List the names ExternalDNS may manage",
        description = "Returns every existing zone name when authentication is disabled. Otherwise, includes zones or subtrees where the role's grants together permit `record:read`, `record:create`, and `record:delete` for at least one common supported record type (A, AAAA, CNAME, or TXT). Entries are deduplicated. Each entry includes its descendants, so record-type and exact-name restrictions still need to be enforced when changes are applied.",
        responses(
            (status = 200, description = "Manageable names", body = ListExternalDnsDomainsResponse),
            (status = 401, description = "Unauthorized", body = ErrorResponse),
            (status = 500, description = "Internal server error", body = ErrorResponse)
        )
)]
pub(crate) async fn list_external_dns_domains(
    State(cx): State<Arc<Context>>,
    RequestCaller(caller): RequestCaller,
) -> Result<Response, ApiError> {
    let response = external_dns::list_managed_domains(&cx, &caller).await?;
    let response = ListExternalDnsDomainsResponse { domains: response };
    Ok((StatusCode::OK, Json(response)).into_response())
}

/// List the records of the supported types the ExternalDNS caller may read.
#[utoipa::path(
        get,
        path = "/external-dns/records",
        tag = "ExternalDNS",
        summary = "List the records ExternalDNS may read",
        description = "Records the calling token may read, restricted to the supported record types (A, AAAA, CNAME, TXT): one record per name and type, with absolute owner names and sorted presentation-form values.",
        responses(
            (status = 200, description = "Records the token may read", body = ListExternalDnsRecordsResponse),
            (status = 401, description = "Unauthorized", body = ErrorResponse),
            (status = 500, description = "Internal server error", body = ErrorResponse)
        )
)]
pub(crate) async fn list_external_dns_records(
    State(cx): State<Arc<Context>>,
    RequestCaller(caller): RequestCaller,
) -> Result<Response, ApiError> {
    let response = external_dns::list_records(&cx, &caller).await?;
    let response = ListExternalDnsRecordsResponse { records: response };
    Ok((StatusCode::OK, Json(response)).into_response())
}

/// Canonicalize desired records for the ExternalDNS adapter's adjust step.
#[utoipa::path(
        post,
        path = "/external-dns/adjust",
        tag = "ExternalDNS",
        summary = "Canonicalize desired records without applying them",
        description = "Backs the adapter's AdjustEndpoints step: returns each desired record in the canonical form applying it would store (uppercase type, sorted deduplicated presentation values), so external-dns compares desired state against the exact spelling GET /external-dns/records returns.",
        request_body = AdjustExternalDnsRecordsRequest,
        responses(
            (status = 200, description = "Canonicalized records, in request order", body = AdjustExternalDnsRecordsResponse),
            (status = 400, description = "Bad request, invalid input", body = ErrorResponse),
            (status = 401, description = "Unauthorized", body = ErrorResponse),
            (status = 413, description = "Request body exceeds the route's limit", body = ErrorResponse),
            (status = 415, description = "Unsupported media type, expected JSON request body", body = ErrorResponse),
            (status = 500, description = "Internal server error", body = ErrorResponse)
        )
)]
pub(crate) async fn adjust_external_dns_records(
    RequestCaller(_caller): RequestCaller,
    JsonBody(body): JsonBody<AdjustExternalDnsRecordsRequest>,
) -> Result<Response, ApiError> {
    let response = external_dns::adjust_records(&body)?;
    Ok((StatusCode::OK, Json(response)).into_response())
}

/// Apply an ExternalDNS change set atomically across its target zones.
#[utoipa::path(
        post,
        path = "/external-dns/changes",
        tag = "ExternalDNS",
        summary = "Apply an ExternalDNS change set atomically",
        description = "Applies creates, updates, and deletes in one transaction. Idempotent operations resolve to no change; only zones with a remaining delta advance their serial (once per request) and record IXFR history.",
        request_body = ApplyExternalDnsChangesRequest,
        responses(
            (status = 200, description = "Change set applied (or resolved to a no-op)", body = ApplyExternalDnsChangesResponse),
            (status = 400, description = "Bad request, invalid input", body = ErrorResponse),
            (status = 401, description = "Unauthorized", body = ErrorResponse),
            (status = 403, description = "The token is not allowed to manage a target record", body = ErrorResponse),
            (status = 404, description = "No authoritative zone for a record name, or the token cannot see it", body = ErrorResponse),
            (status = 409, description = "Record conflict", body = ErrorResponse),
            (status = 413, description = "Request body exceeds the route's limit", body = ErrorResponse),
            (status = 415, description = "Unsupported media type, expected JSON request body", body = ErrorResponse),
            (status = 500, description = "Internal server error", body = ErrorResponse)
        )
)]
pub(crate) async fn apply_external_dns_changes(
    State(cx): State<Arc<Context>>,
    RequestCaller(caller): RequestCaller,
    JsonBody(body): JsonBody<ApplyExternalDnsChangesRequest>,
) -> Result<Response, ApiError> {
    let response = external_dns::apply_changes(&cx, &caller, &body).await?;
    Ok((StatusCode::OK, Json(response)).into_response())
}
