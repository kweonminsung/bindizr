use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use bindizr_service::notify::{self, NotifyScope, NotifyTarget};
use bindizr_service::types::{ErrorResponse, MessageResponse, NotifySerial};
use bindizr_service::{Context, zone};
use serde::Deserialize;
use utoipa::IntoParams;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::api::error::ApiError;
use crate::api::extract::{Query, RequestCaller};

/// Build the notify API routes.
pub(crate) fn build_router() -> OpenApiRouter<Arc<Context>> {
    OpenApiRouter::default().routes(routes!(send_notify))
}

/// Zone scope, secondary scope, and optional SOA serial advancement.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(deny_unknown_fields)]
pub(crate) struct NotifyQuery {
    /// Zone to announce. Omit to select all enabled zones.
    zone_name: Option<String>,
    /// Secondary to notify. Omit to select all enabled secondaries. With a name, supply a zone with a current lagging incident for that secondary.
    secondary_name: Option<String>,
    /// Bump the selected zones' SOA serials before sending to all enabled secondaries. Defaults to false.
    bump_serial: Option<bool>,
}

/// Send DNS NOTIFY messages for the selected zones and secondaries.
#[utoipa::path(
        post,
        path = "/notify",
        tag = "Notify",
        summary = "Send DNS NOTIFY messages",
        params(NotifyQuery),
        responses(
            (status = 200, description = "DNS NOTIFY sent successfully", body = MessageResponse),
            (status = 400, description = "Bad request, invalid input", body = ErrorResponse),
            (status = 401, description = "Unauthorized", body = ErrorResponse),
            (status = 403, description = "The caller's role does not permit 'zone:update' there; notifying the catalog zone or every enabled zone needs it in all zones", body = ErrorResponse),
            (status = 404, description = "Zone or secondary not found", body = ErrorResponse),
            (status = 500, description = "Internal server error", body = ErrorResponse)
        )
)]
pub(crate) async fn send_notify(
    State(cx): State<Arc<Context>>,
    RequestCaller(caller): RequestCaller,
    Query(query): Query<NotifyQuery>,
) -> Result<Response, ApiError> {
    let serial = NotifySerial::from_bump_serial(query.bump_serial.unwrap_or(false));
    let zone_name = query
        .zone_name
        .as_deref()
        .map(zone::normalize_name)
        .transpose()?;
    let target = NotifyTarget {
        zones: zone_name
            .as_ref()
            .map_or(NotifyScope::All, NotifyScope::One),
        secondaries: query
            .secondary_name
            .as_deref()
            .map_or(NotifyScope::All, NotifyScope::One),
    };
    let response = notify::send(&cx, &caller, target, serial).await?;

    Ok((StatusCode::OK, Json(response)).into_response())
}
