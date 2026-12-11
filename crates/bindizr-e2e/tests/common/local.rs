//! Local daemon startup with a temporary database and optional TLS, for the
//! API or the XoT listener, under one certificate generated for the run.

use std::fs;
use std::net::{TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use reqwest::{Certificate, Client, StatusCode};
use rustls::pki_types::CertificateDer;
use tokio::time;

use crate::common;
use crate::common::{TestApp, TestAppOptions, TestRuntime};

/// The config file a local daemon is started from, in its temp directory.
const CONFIG_FILE_NAME: &str = "bindizr.conf.toml";

impl TestApp {
    /// Start with non-default config; always the local runtime, because the
    /// compose stack's config is fixed.
    pub(crate) async fn start_with_options(options: TestAppOptions) -> Self {
        common::install_crypto_provider();
        let temp_dir = tempfile::tempdir().expect("failed to create temp dir");
        let db_path = temp_dir.path().join("bindizr.sqlite");
        let config_path = temp_dir.path().join(CONFIG_FILE_NAME);

        // One certificate serves both TLS listeners; none is written otherwise.
        let tls_cert =
            (options.tls || options.dns_tls).then(|| write_test_certificate(temp_dir.path()));
        let (scheme, client) = match (&tls_cert, options.tls) {
            (Some(cert), true) => ("https", tls_client(cert)),
            _ => ("http", Client::new()),
        };

        // A reserved port is released before the daemon binds it, so another
        // socket can take it in between; fresh ports and a retry cover that.
        let mut failures = Vec::new();

        for _ in 0..3 {
            let api_port = common::reserve_tcp_port();
            let dns_port = reserve_dns_port();
            let dns_tls_port = options.dns_tls.then(common::reserve_tcp_port);
            write_config(
                &config_path,
                api_port,
                dns_port,
                dns_tls_port,
                &db_path,
                &options,
            );

            let mut child = Command::new(env!("CARGO_BIN_EXE_bindizr-e2e-server"))
                .arg("start")
                .arg("-c")
                .arg(&config_path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .expect("failed to start bindizr binary");

            let base_url = format!("{scheme}://127.0.0.1:{api_port}");

            match wait_for_api(&client, &base_url, &mut child).await {
                Ok(()) => {
                    return Self {
                        runtime: TestRuntime::Local { temp_dir, child },
                        client,
                        base_url,
                        dns_port: Some(dns_port),
                        dns_tls_port,
                        tls_cert: tls_cert.clone(),
                        dns_secondary_ports: Vec::new(),
                        namespace: common::test_namespace(),
                        auth_token: None,
                    };
                }
                Err(failure) => failures.push(failure),
            }
        }

        panic!("bindizr did not start:\n{}", failures.join("\n---\n"));
    }
}

/// Find a local port available for both TCP and UDP DNS.
fn reserve_dns_port() -> u16 {
    for _ in 0..10 {
        let listener =
            TcpListener::bind(("127.0.0.1", 0)).expect("failed to bind ephemeral DNS TCP port");
        let port = listener
            .local_addr()
            .expect("failed to read ephemeral DNS TCP port")
            .port();

        if UdpSocket::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }

    panic!("failed to reserve a DNS port available for both TCP and UDP");
}

/// Write a self-signed certificate for `127.0.0.1` beside the config as
/// `tls.crt`/`tls.key` and return the certificate a client must trust to reach it.
fn write_test_certificate(dir: &Path) -> CertificateDer<'static> {
    let certified = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()])
        .expect("generate a test certificate");
    fs::write(dir.join("tls.crt"), certified.cert.pem()).expect("write tls.crt");
    fs::write(dir.join("tls.key"), certified.signing_key.serialize_pem()).expect("write tls.key");
    certified.cert.der().clone()
}

/// Build an HTTP client that trusts the test TLS certificate.
fn tls_client(cert: &CertificateDer<'static>) -> Client {
    Client::builder()
        .add_root_certificate(Certificate::from_der(cert).expect("parse the test certificate"))
        .build()
        .expect("build the TLS client")
}

/// Write a daemon configuration for the local test application.
fn write_config(
    config_path: &Path,
    api_port: u16,
    dns_port: u16,
    dns_tls_port: Option<u16>,
    db_path: &Path,
    options: &TestAppOptions,
) {
    // The certificate pair sits beside the config file.
    let dir = config_path
        .parent()
        .expect("config has a directory")
        .display();
    let config = format!(
        r#"
[api]
listen_addr = "127.0.0.1"
listen_port = {api_port}
authentication_required = {authentication_required}
external_dns_enabled = {external_dns_enabled}
openapi_enabled = {openapi_enabled}
{tls}

[database]
type = "sqlite"

[database.mysql]
url = ""

[database.sqlite]
file_path = "{}"

[database.postgresql]
url = ""

[dns]
listen_addr = "127.0.0.1"
listen_port = {dns_port}
catalog_zone_name = {catalog_zone_name}
{dns_tls}
{dns_transfer}

[sync_log]
interval_secs = {sync_interval_secs}
lag_grace_secs = {sync_lag_grace_secs}

[dns.notify]
batch_ms = {notify_batch_ms}
retries = 0
timeout_secs = {notify_timeout_secs}

[dns.nsupdate]
tsig_required = {nsupdate_tsig_required}

[logging]
level = "error"
"#,
        db_path.display(),
        sync_interval_secs = options.sync_interval_secs,
        sync_lag_grace_secs = options.sync_lag_grace_secs,
        notify_batch_ms = options.notify_batch_ms,
        notify_timeout_secs = options.notify_timeout_secs,
        authentication_required = options.authentication_required,
        external_dns_enabled = options.external_dns_enabled,
        nsupdate_tsig_required = options.nsupdate_tsig_required,
        openapi_enabled = options.openapi_enabled,
        catalog_zone_name = serde_json::to_string(&options.catalog_zone_name)
            .expect("catalog zone name serializes as a quoted string"),
        tls = if options.tls {
            format!("\n[api.tls]\ncert_file = \"{dir}/tls.crt\"\nkey_file = \"{dir}/tls.key\"\n")
        } else {
            String::new()
        },
        dns_tls = match dns_tls_port {
            Some(port) => format!(
                "\n[dns.tls]\nlisten_port = {port}\ncert_file = \"{dir}/tls.crt\"\nkey_file = \"{dir}/tls.key\"\n"
            ),
            None => String::new(),
        },
        dns_transfer = if options.dns_transfer_tls_required {
            "\n[dns.transfer]\ntls_required = true\n"
        } else {
            ""
        }
    );

    fs::write(config_path, config).expect("failed to write bindizr config");
}

/// Poll `/health` until the daemon answers; a failure carries the daemon's
/// stderr, the only place a daemon that dies before listening says why.
async fn wait_for_api(client: &Client, base_url: &str, child: &mut Child) -> Result<(), String> {
    use std::io::Read;

    // /health sits outside the auth layer, so readiness ignores
    // authentication_required.
    let health_url = format!("{base_url}/health");
    let mut attempts = 0;

    let failure = loop {
        if let Some(status) = child.try_wait().expect("failed to check child status") {
            break format!("bindizr exited before API was ready: {status}");
        }

        if let Ok(response) = client.get(&health_url).send().await
            && response.status() == StatusCode::OK
        {
            return Ok(());
        }

        attempts += 1;

        if attempts == 100 {
            let _ = child.kill();
            let _ = child.wait();
            break "bindizr API did not become ready".to_string();
        }

        time::sleep(Duration::from_millis(100)).await;
    };

    let mut stderr = String::new();

    if let Some(mut pipe) = child.stderr.take() {
        let _ = pipe.read_to_string(&mut stderr);
    }

    Err(format!("{failure}\n{stderr}"))
}

impl TestApp {
    /// Return the config file the local daemon was started from, for tests
    /// that rewrite it and reload.
    pub(crate) fn config_path(&self) -> PathBuf {
        let TestRuntime::Local { temp_dir, .. } = &self.runtime else {
            panic!("only the local runtime owns its config file");
        };

        temp_dir.path().join(CONFIG_FILE_NAME)
    }
}

impl TestApp {
    /// Replace the run's certificate pair on disk, as a renewal does; returns
    /// the certificate a client trusts after `config reload`.
    pub(crate) fn renew_test_certificate(&self) -> CertificateDer<'static> {
        let TestRuntime::Local { temp_dir, .. } = &self.runtime else {
            panic!("the compose stack's certificate is fixed");
        };
        write_test_certificate(temp_dir.path())
    }
}

impl TestApp {
    /// Overwrite the run's private key with text no key parser reads, as a
    /// broken renewal does.
    pub(crate) fn corrupt_test_certificate(&self) {
        let TestRuntime::Local { temp_dir, .. } = &self.runtime else {
            panic!("the compose stack's certificate is fixed");
        };
        fs::write(temp_dir.path().join("tls.key"), "not a key").expect("write tls.key");
    }
}
