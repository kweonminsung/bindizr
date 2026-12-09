use std::sync::Arc;

use bindizr_service::authorization::Caller;
use bindizr_service::error::ServiceError;
use bindizr_service::notify::{self, NotifyScope, NotifyTarget};
use bindizr_service::types::{MessageResponse, NotifySerial};
use bindizr_service::{Context, zone};

use crate::socket::types::DaemonResponse;

/// Send NOTIFY for the selected zones and secondaries.
pub(crate) async fn send_notify(
    cx: &Arc<Context>,
    zone_name: Option<&str>,
    secondary_name: Option<&str>,
    serial: NotifySerial,
) -> Result<DaemonResponse<MessageResponse>, ServiceError> {
    let zone_name = zone_name.map(zone::normalize_name).transpose()?;
    let target = NotifyTarget {
        zones: zone_name
            .as_ref()
            .map_or(NotifyScope::All, NotifyScope::One),
        secondaries: secondary_name.map_or(NotifyScope::All, NotifyScope::One),
    };
    let response = notify::send(cx, &Caller::socket(), target, serial).await?;
    Ok(response.into())
}
