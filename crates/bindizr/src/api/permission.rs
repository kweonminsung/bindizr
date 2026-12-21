use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use bindizr_service::types::{ErrorResponse, PermissionsResponse};
use bindizr_service::{Context, permission};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::api::error::ApiError;
use crate::api::extract::RequestCaller;

/// Build the permission API routes.
pub(crate) fn build_router() -> OpenApiRouter<Arc<Context>> {
    OpenApiRouter::default().routes(routes!(get_permissions))
}

/// Report what the request's caller may do.
#[utoipa::path(
        get,
        path = "/permissions",
        tag = "Role",
        summary = "Get the caller's permissions",
        description = "What the calling token's role permits, computed from its grants: the actions held in all zones, including zones created later, and per zone where a zone-scoped grant adds to them. `whole_zone` lists the record actions held with no name or type limit, as export, versions, diffs, import and rollback need. With authentication disabled every action is permitted in all zones.",
        responses(
            (status = 200, description = "The caller's permissions", body = PermissionsResponse),
            (status = 401, description = "Unauthorized", body = ErrorResponse),
            (status = 500, description = "Internal server error", body = ErrorResponse)
        )
)]
pub(crate) async fn get_permissions(
    State(cx): State<Arc<Context>>,
    RequestCaller(caller): RequestCaller,
) -> Result<Response, ApiError> {
    let response = permission::get(&cx, &caller).await?;
    Ok((StatusCode::OK, Json(response)).into_response())
}
