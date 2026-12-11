use std::net::SocketAddr;
use std::process;
use std::sync::Arc;

use bindizr_core::config::Config;
use bindizr_service::error::ServiceError;
use bindizr_service::{Context, secondary, zone};
use tokio::time;

use crate::daemon::db_probe::DB_PROBE_TIMEOUT;
use crate::socket::types::{DaemonResponse, DaemonStatusResponse};

/// Get the daemon's current status as JSON.
pub(crate) async fn get_daemon_status(
    cx: &Context,
) -> Result<DaemonResponse<DaemonStatusResponse>, ServiceError> {
    let config = cx.config();

    let counts = async {
        let zones = zone::count_all(cx).await?;
        let secondaries = secondary::list_enabled(cx).await?.len() as u64;
        Ok::<_, ServiceError>((zones, secondaries))
    };
    let (zones, secondaries, database_error) = match time::timeout(DB_PROBE_TIMEOUT, counts).await {
        Ok(Ok((zones, secondaries))) => (Some(zones), Some(secondaries), None),
        Ok(Err(error)) => {
            // Reported as text, not returned, so the fault is logged here.
            if error.code().is_internal() {
                log::error!("Daemon status could not read the database: {error:?}");
            }

            (None, None, Some(error.to_string()))
        }
        Err(_) => (
            None,
            None,
            Some(format!(
                "timed out after {} seconds",
                DB_PROBE_TIMEOUT.as_secs()
            )),
        ),
    };

    let scheme = if config.api.tls.tls_files().is_some() {
        "https"
    } else {
        "http"
    };
    let response = DaemonStatusResponse {
        pid: process::id(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        started_at_ms: started_at_ms(cx),
        api_url: format!(
            "{scheme}://{}",
            SocketAddr::new(config.api.listen_addr, config.api.listen_port)
        ),
        api_authentication_required: config.api.authentication_required,
        dns_addr: SocketAddr::new(config.dns.listen_addr, config.dns.listen_port).to_string(),
        dns_tls_addr: config.dns.tls.tls_files().map(|_| {
            SocketAddr::new(config.dns.listen_addr, config.dns.tls.listen_port).to_string()
        }),
        database_type: config.database.database_type.to_string(),
        secondaries,
        zones,
        database_error,
    };

    Ok(DaemonResponse {
        message: "Status retrieved successfully".to_string(),
        data: response,
    })
}

/// Read the readiness timestamp used by the daemon's status and restart acknowledgement.
pub(crate) fn started_at_ms(cx: &Context) -> Option<u64> {
    cx.started_at()
        .and_then(|at| u64::try_from(at.timestamp_millis()).ok())
}

/// Get the daemon's effective configuration.
pub(crate) fn get_config(cx: &Context) -> DaemonResponse<Arc<Config>> {
    DaemonResponse {
        message: "Configuration retrieved successfully".to_string(),
        data: cx.config(),
    }
}
