use std::sync::Arc;

use axum::http::StatusCode;
use axum::http::header::CONTENT_TYPE;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use bindizr_service::error::ServiceError;
use utoipa::openapi::Components;
use utoipa::openapi::security::{Http, HttpAuthScheme, SecurityScheme};
use utoipa::{Modify, OpenApi};

use crate::api::error::ApiError;

/// Metadata for the OpenAPI document populated by the HTTP router.
#[derive(Debug, Clone, Copy, PartialEq, Eq, OpenApi)]
#[openapi(
    // Global requirement; /health opts out with an empty per-path security.
    security(
        ("bearer_auth" = [])
    ),
    modifiers(&SecurityAddon),
    tags(
        (name = "Health", description = "Service health probe for load balancers and orchestrators."),
        (name = "Zone", description = "Manage DNS zones including creation, update, deletion, and retrieval."),
        (name = "Record", description = "Manage DNS records including creation, update, deletion, and retrieval."),
        (name = "Notify", description = "Send DNS NOTIFY messages to secondary servers."),
        (name = "Secondary", description = "The secondary servers: each receives NOTIFY, may pull zones unsigned from its address, and is probed for the serial it serves."),
        (name = "TSIG", description = "Manage TSIG keys, each authenticating nsupdate and transfers into a role."),
        (name = "Token", description = "API tokens, each authenticating into a role."),
        (name = "Role", description = "Roles and their grants: the actions API tokens and TSIG keys holding a role may perform."),
        (name = "Log", description = "Activity results, access requests, and zone transfers. Requires `log:read`."),
        (name = "Activity", description = "Operations and their permission actions used by the activity log."),
        (name = "DNSSEC", description = "DNSSEC policies (the signing-parameter bundles zones sign under) and per-zone signing: enable, disable, status, DS records for the parent zone and the parent's check of them, key rollover, and re-signing."),
        (name = "ExternalDNS", description = "Provider endpoints for the ExternalDNS webhook adapter; registered only when api.external_dns_enabled is set.")
    ),
    info(
        title = "Bindizr HTTP API",
        version = env!("CARGO_PKG_VERSION"),
        description = "This is the API documentation for Bindizr",
        contact(email = "kevin136583@gmail.com"),
        license(name = "Apache 2.0", url = "http://www.apache.org/licenses/LICENSE-2.0.html")
    )
)]
pub(super) struct ApiDoc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SecurityAddon;

impl Modify for SecurityAddon {
    /// Add bearer-token authentication to the OpenAPI document.
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        openapi
            .components
            .get_or_insert_with(Components::new)
            .add_security_scheme(
                "bearer_auth",
                SecurityScheme::Http(Http::new(HttpAuthScheme::Bearer)),
            );
    }
}

/// Return the OpenAPI document as JSON.
pub(crate) async fn handle_openapi_json(
    Extension(document): Extension<Arc<utoipa::openapi::OpenApi>>,
) -> Response {
    (StatusCode::OK, Json(document)).into_response()
}

/// Return the OpenAPI document as YAML.
pub(crate) async fn handle_openapi_yaml(
    Extension(document): Extension<Arc<utoipa::openapi::OpenApi>>,
) -> Response {
    match serde_norway::to_string(document.as_ref()) {
        Ok(openapi_yaml) => (
            StatusCode::OK,
            [(CONTENT_TYPE, "application/yaml; charset=utf-8")],
            openapi_yaml,
        )
            .into_response(),
        Err(error) => ApiError::from(ServiceError::internal_with_source(
            "failed to generate OpenAPI YAML",
            error,
        ))
        .into_response(),
    }
}

/// Return the API error for the OpenAPI document while it is not served.
pub(crate) async fn handle_openapi_disabled() -> Response {
    ApiError::from(ServiceError::EndpointNotFound {
        message: "the OpenAPI document is not served; set api.openapi_enabled = true to serve it"
            .to_string(),
    })
    .into_response()
}
