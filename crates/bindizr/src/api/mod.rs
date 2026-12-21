//! HTTP API: the route modules, and the listener that serves them over HTTP
//! or HTTPS.

mod dnssec;
mod dnssec_policy;
mod error;
mod external_dns;
mod extract;
mod health;
mod logs;
mod metrics;
mod middleware;
mod notify;
mod openapi;
mod params;
mod permission;
mod query;
mod record;
mod role;
mod router;
mod secondary;
mod token;
mod tsig_key;
mod zone;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum_server::Handle;
use axum_server::tls_rustls::RustlsConfig;
use bindizr_service::Context;
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs;
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::shutdown::Shutdown;
use crate::tls::TlsCertificate;

/// How long a TLS shutdown waits for in-flight requests before dropping the
/// connections; the plain-HTTP path waits without a deadline, as axum does.
const TLS_SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

/// Why the HTTP API could not come up.
#[derive(Debug, Error)]
pub(crate) enum StartApiError {
    #[error("failed to configure HTTPS: {0}")]
    Tls(#[source] rustls::Error),
    #[error("failed to bind the HTTP API to {addr}: {source}")]
    Bind {
        addr: SocketAddr,
        #[source]
        source: io::Error,
    },
    #[error("failed to hand the HTTP API listener to the TLS server: {0}")]
    IntoStd(#[source] io::Error),
    #[error("failed to start the HTTPS API server on {addr}: {source}")]
    Serve {
        addr: SocketAddr,
        #[source]
        source: io::Error,
    },
}

/// Bind the HTTP API listener and spawn the server in the background, over TLS
/// when `api.tls` named a certificate and key. The returned
/// handle finishes once `shutdown` fires and in-flight requests are answered.
pub(crate) async fn start(
    cx: Arc<Context>,
    shutdown: &Shutdown,
    certificate: Option<Arc<TlsCertificate>>,
) -> Result<JoinHandle<io::Result<()>>, StartApiError> {
    let config = cx.config();
    let addr = SocketAddr::from((config.api.listen_addr, config.api.listen_port));

    // Bound here rather than inside the server so a taken port fails startup
    // instead of surfacing in a background task.
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|source| StartApiError::Bind { addr, source })?;

    let Some(certificate) = certificate else {
        log::info!("HTTP API server listening on http://{addr}");
        let stop = shutdown.waiter();

        return Ok(tokio::spawn(async move {
            // The access log reads each request's peer from its connect info.
            let service =
                router::build_router(cx).into_make_service_with_connect_info::<SocketAddr>();

            axum::serve(listener, service)
                .with_graceful_shutdown(stop)
                .await
        }));
    };

    // The protocols axum-server's own loader offers.
    let mut server_config =
        ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(StartApiError::Tls)?
            .with_no_client_auth()
            .with_cert_resolver(certificate);
    server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let tls = RustlsConfig::from_config(Arc::new(server_config));
    let listener = listener.into_std().map_err(StartApiError::IntoStd)?;
    let server = axum_server::from_tcp_rustls(listener, tls)
        .map_err(|source| StartApiError::Serve { addr, source })?;

    log::info!("HTTP API server listening on https://{addr}");

    let handle = Handle::new();
    let stop = shutdown.waiter();

    Ok(tokio::spawn(async move {
        let service = router::build_router(cx).into_make_service_with_connect_info::<SocketAddr>();
        let serving = server.handle(handle.clone()).serve(service);
        tokio::pin!(serving);
        tokio::select! {
            result = &mut serving => result,
            () = stop => {
                handle.graceful_shutdown(Some(TLS_SHUTDOWN_GRACE));
                serving.await
            }
        }
    }))
}
