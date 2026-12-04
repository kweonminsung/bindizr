use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use bindizr_service::notify::NotifyTarget;
use bindizr_service::types::{ErrorResponse, MessageResponse, NotifySerial};
use bindizr_service::{Context, zone};
use serde::Deserialize;
use utoipa::IntoParams;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::api::error::ApiError;
use crate::api::extract::{Path, Query, RequestCaller};
use crate::api::params::NameParams;

/// Build the notify API routes.
pub(crate) fn routes() -> OpenApiRouter<Arc<Context>> {
    OpenApiRouter::default()
        .routes(routes!(notify_all_zones))
        .routes(routes!(notify_zone))
}

/// The serial switch of a NOTIFY request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(deny_unknown_fields)]
pub(crate) struct NotifyQuery {
    /// Bump the SOA serial before sending NOTIFY.
    bump_serial: Option<bool>,
}

/// Send DNS NOTIFY messages for all enabled zones.
#[utoipa::path(
        post,
        path = "/notify",
        tag = "Notify",
        summary = "Send DNS NOTIFY messages for all enabled zones",
        params(NotifyQuery),
        responses(
            (status = 200, description = "DNS NOTIFY sent successfully", body = MessageResponse),
            (status = 400, description = "Bad request, invalid input", body = ErrorResponse),
            (status = 401, description = "Unauthorized", body = ErrorResponse),
            (status = 403, description = "The caller's role does not permit this", body = ErrorResponse),
            (status = 500, description = "Internal server error", body = ErrorResponse)
        )
)]
pub(crate) async fn notify_all_zones(
    State(cx): State<Arc<Context>>,
    RequestCaller(caller): RequestCaller,
    Query(query): Query<NotifyQuery>,
) -> Result<Response, ApiError> {
    let serial = NotifySerial::from_bump_serial(query.bump_serial.unwrap_or(false));
    let response = zone::notify(&cx, &caller, NotifyTarget::All, serial).await?;
    Ok((StatusCode::OK, Json(response)).into_response())
}

/// Send DNS NOTIFY messages for one zone.
#[utoipa::path(
        post,
        path = "/zones/{name}/notify",
        tag = "Notify",
        summary = "Send DNS NOTIFY messages for a zone",
        params(
            ("name" = String, Path, description = "The name of the DNS zone to notify secondaries about."),
            NotifyQuery
        ),
        responses(
            (status = 200, description = "DNS NOTIFY sent successfully", body = MessageResponse),
            (status = 400, description = "Bad request, invalid input", body = ErrorResponse),
            (status = 401, description = "Unauthorized", body = ErrorResponse),
            (status = 403, description = "The caller's role does not permit 'zone:update' there; notifying the catalog zone or every enabled zone needs it in all zones", body = ErrorResponse),
            (status = 404, description = "Zone not found", body = ErrorResponse),
            (status = 500, description = "Internal server error", body = ErrorResponse)
        )
)]
pub(crate) async fn notify_zone(
    State(cx): State<Arc<Context>>,
    RequestCaller(caller): RequestCaller,
    Path(params): Path<NameParams>,
    Query(query): Query<NotifyQuery>,
) -> Result<Response, ApiError> {
    let serial = NotifySerial::from_bump_serial(query.bump_serial.unwrap_or(false));
    let target = NotifyTarget::Zone(&zone::normalize_name(&params.name)?);

    let response = zone::notify(&cx, &caller, target, serial).await?;

    Ok((StatusCode::OK, Json(response)).into_response())
}
