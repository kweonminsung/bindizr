//! Zone HTTP routes; each operation group owns its extractors and response mapping.

mod crud;
mod export;
mod history;
mod import;
mod status;

use std::sync::Arc;

use axum::extract::DefaultBodyLimit;
use bindizr_service::Context;
use utoipa_axum::router::{OpenApiRouter, UtoipaMethodRouterExt as _};
use utoipa_axum::routes;

use crate::api::extract::MAX_UPLOAD_BODY_BYTES;

/// Build the zone API routes.
pub(crate) fn build_router() -> OpenApiRouter<Arc<Context>> {
    OpenApiRouter::default()
        .routes(routes!(crud::list_zones, crud::create_zone))
        .routes(routes!(
            crud::get_zone,
            crud::update_zone,
            crud::delete_zone
        ))
        .routes(routes!(import::import_zone).layer(DefaultBodyLimit::max(MAX_UPLOAD_BODY_BYTES)))
        .routes(routes!(import::import_zones).layer(DefaultBodyLimit::max(MAX_UPLOAD_BODY_BYTES)))
        .routes(routes!(export::export_zone))
        .routes(routes!(history::list_zone_versions))
        .routes(routes!(history::diff_zone_versions))
        .routes(routes!(history::get_zone_version))
        .routes(routes!(history::rollback_zone))
        .routes(routes!(status::get_zone_status))
}
