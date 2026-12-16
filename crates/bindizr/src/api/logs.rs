//! The log endpoints: what Bindizr changed, served, and answered, read back
//! under `log:read`.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use bindizr_core::model::activity_log::ActivityOperation;
use bindizr_service::types::{
    AccessLogFilter, AccessLogResponse, ActivityLogFilter, ActivityLogResponse, ErrorResponse,
    PaginatedResponse, SyncLogFilter, SyncLogResponse, TransferLogFilter, TransferLogResponse,
};
use bindizr_service::{Context, access, activity, sync, transfer};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::api::error::ApiError;
use crate::api::extract::{Query, RequestCaller};
use crate::api::query::DEFAULT_PAGE_LIMIT;

/// Build the log routes.
pub(crate) fn build_router() -> OpenApiRouter<Arc<Context>> {
    OpenApiRouter::default()
        .routes(routes!(list_activity_logs))
        .routes(routes!(list_access_logs))
        .routes(routes!(list_transfer_logs))
        .routes(routes!(list_sync_logs))
}

/// List the activity log rows selected by the filters.
#[utoipa::path(
    get,
    path = "/logs/activity",
    tag = "Log",
    summary = "List the activity log",
    description = "Changes confirmed by Bindizr and recorded operation results, with the canonical operation names for filtering. Filter changed results to inspect committed changes. Rows expire according to activity_log.max_days. Requires log:read in all zones.",
    params(ActivityLogFilter),
    responses(
        (status = 200, description = "The activity rows selected", body = ActivityLogResponse),
        (status = 400, description = "Invalid query parameters", body = ErrorResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
        (status = 403, description = "The caller's role does not permit this", body = ErrorResponse),
        (status = 500, description = "Internal server error", body = ErrorResponse)
    )
)]
pub(crate) async fn list_activity_logs(
    State(cx): State<Arc<Context>>,
    RequestCaller(caller): RequestCaller,
    Query(mut filter): Query<ActivityLogFilter>,
) -> Result<Response, ApiError> {
    filter.limit = filter.limit.or(Some(DEFAULT_PAGE_LIMIT));
    let PaginatedResponse { items, pagination } = activity::list(&cx, &caller, &filter).await?;
    let response = ActivityLogResponse {
        items,
        pagination,
        operations: ActivityOperation::ALL.to_vec(),
    };
    Ok((StatusCode::OK, Json(response)).into_response())
}

/// List the access log.
#[utoipa::path(
        get,
        path = "/logs/access",
        tag = "Log",
        summary = "List the access log",
        description = "The management API requests and nsupdates Bindizr answered, newest first: the method and path or the zone, the client address, the token or TSIG key that verified, the status or RCODE, and the error. `denied` is HTTP 401 or 403, or an nsupdate whose TSIG was rejected or that was REFUSED; a zone the caller may not see answers 404 and is `failed`. No query string, body, token or secret is kept. `/health`, `/metrics`, the OpenAPI document and the daemon socket are not logged. Kept for `access_log.max_days`; `access_log.save = \"denied\"` keeps denials alone and `\"none\"` nothing. Needs `log:read` in all zones.",
        params(AccessLogFilter),
        responses(
            (status = 200, description = "The rows selected", body = PaginatedResponse<AccessLogResponse>),
            (status = 400, description = "Invalid query parameters", body = ErrorResponse),
            (status = 401, description = "Unauthorized", body = ErrorResponse),
            (status = 403, description = "The caller's role does not permit this", body = ErrorResponse),
            (status = 500, description = "Internal server error", body = ErrorResponse)
        )
)]
pub(crate) async fn list_access_logs(
    State(cx): State<Arc<Context>>,
    RequestCaller(caller): RequestCaller,
    Query(mut filter): Query<AccessLogFilter>,
) -> Result<Response, ApiError> {
    filter.limit = filter.limit.or(Some(DEFAULT_PAGE_LIMIT));
    let response = access::list(&cx, &caller, &filter).await?;
    Ok((StatusCode::OK, Json(response)).into_response())
}

/// List the transfer log.
#[utoipa::path(
        get,
        path = "/logs/transfer",
        tag = "Log",
        summary = "List the transfer log",
        description = "The zone transfers Bindizr answered, refused, or failed, newest first, by client address and zone: AXFR, IXFR as a delta or as the whole zone, or why it was refused. A transfer of a zone Bindizr does not have leaves no row. `secondary_name` selects the addresses a secondary resolves to now. Kept for `transfer_log.max_days`, and each client's last transfer of each zone beyond that; `transfer_log.save = \"unserved\"` keeps refusals and failures alone and `\"none\"` nothing. Needs `log:read` in all zones.",
        params(TransferLogFilter),
        responses(
            (status = 200, description = "The rows selected", body = PaginatedResponse<TransferLogResponse>),
            (status = 400, description = "Invalid query parameters", body = ErrorResponse),
            (status = 401, description = "Unauthorized", body = ErrorResponse),
            (status = 403, description = "The caller's role does not permit this", body = ErrorResponse),
            (status = 404, description = "Secondary not found", body = ErrorResponse),
            (status = 500, description = "Internal server error", body = ErrorResponse)
        )
)]
pub(crate) async fn list_transfer_logs(
    State(cx): State<Arc<Context>>,
    RequestCaller(caller): RequestCaller,
    Query(mut filter): Query<TransferLogFilter>,
) -> Result<Response, ApiError> {
    filter.limit = filter.limit.or(Some(DEFAULT_PAGE_LIMIT));
    let response = transfer::list(&cx, &caller, &filter).await?;
    Ok((StatusCode::OK, Json(response)).into_response())
}

/// List scheduled SOA checks.
#[utoipa::path(
    get,
    path = "/logs/sync",
    tag = "Log",
    summary = "List the synchronization log",
    description = "Returns one row per completed scheduled SOA check. Checks from a confirmed incident include its confirmation, recovery, and latest NOTIFY details. Requires log:read and filters by zone:read.",
    params(SyncLogFilter),
    responses(
        (status = 200, description = "The selected SOA checks", body = PaginatedResponse<SyncLogResponse>),
        (status = 400, description = "Invalid filter", body = ErrorResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 500, description = "Database failure", body = ErrorResponse)
    )
)]
pub(crate) async fn list_sync_logs(
    State(cx): State<Arc<Context>>,
    RequestCaller(caller): RequestCaller,
    Query(filter): Query<SyncLogFilter>,
) -> Result<Response, ApiError> {
    Ok(Json(sync::list(&cx, &caller, &filter).await?).into_response())
}
