mod assertions;
mod compose;
pub(crate) mod dns;
mod local;
mod process;
mod verify;

use std::env::VarError;
use std::net::TcpListener;
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::{env, fmt};

pub(crate) use assertions::{assert_cli_failure_contains, assert_cli_success};
pub(crate) use process::TestProcess;
use reqwest::{Client, ClientBuilder, Method, StatusCode};
use rustls::pki_types::CertificateDer;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::time;

use crate::common::compose::ComposeStack;

/// The most a listing returns in one call; the HTTP API refuses more.
const PAGE_LIMIT: u32 = 1000;

/// The switch that runs the suite against the Docker Compose DNS stack.
const DNS_VERIFICATION_ENV: &str = "BINDIZR_E2E_VERIFY_DNS";

/// The published DNS listener ports for the Compose BIND9 secondaries.
const COMPOSE_SECONDARY_PORTS: [u16; 2] = [1053, 1054];

/// The next test's sequence number within this run.
static TEST_SEQUENCE: AtomicUsize = AtomicUsize::new(0);

/// This run's identifier, shared by every test namespace it generates.
static RUN_ID: OnceLock<String> = OnceLock::new();

/// Build a client for the test harness's loopback HTTP and HTTPS listeners.
pub(crate) fn loopback_client() -> Client {
    build_loopback_client()
        .build()
        .expect("build the loopback HTTP client")
}

/// Build a client builder for direct loopback connections, bypassing HTTP proxies.
pub(crate) fn build_loopback_client() -> ClientBuilder {
    Client::builder().no_proxy()
}

/// One bindizr under test, reached over its HTTP API and CLI, plus the DNS ports it serves.
pub(crate) struct TestApp {
    runtime: TestRuntime,
    client: Client,
    base_url: String,
    dns_port: Option<u16>,
    /// The XoT listener's port, when the daemon was started with `dns_tls`.
    dns_tls_port: Option<u16>,
    /// The self-signed certificate this run's TLS listeners present.
    tls_cert: Option<CertificateDer<'static>>,
    namespace: String,
    auth_token: Option<String>,
}

impl fmt::Debug for TestApp {
    /// Format fixture state without revealing the bearer token.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TestApp")
            .field("runtime", &self.runtime)
            .field("client", &self.client)
            .field("base_url", &self.base_url)
            .field("dns_port", &self.dns_port)
            .field("dns_tls_port", &self.dns_tls_port)
            .field("tls_cert", &self.tls_cert)
            .field("namespace", &self.namespace)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Config knobs for a locally spawned bindizr; `start()` uses the defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TestAppOptions {
    pub(crate) sync_interval_secs: u32,
    pub(crate) sync_lag_grace_secs: u32,
    pub(crate) notify_batch_ms: u64,
    pub(crate) notify_timeout_secs: u64,
    pub(crate) authentication_required: bool,
    pub(crate) external_dns_enabled: bool,
    /// `false` accepts unsigned nsupdate requests.
    pub(crate) nsupdate_tsig_required: bool,
    pub(crate) openapi_enabled: bool,
    pub(crate) catalog_zone_name: String,
    /// Serve the API over HTTPS with a certificate generated for this run.
    pub(crate) tls: bool,
    /// Serve zone transfers over TLS on a second port with that same certificate.
    pub(crate) dns_tls: bool,
    /// Refuse transfers on the plain listeners, so only `dns_tls` serves them.
    pub(crate) dns_transfer_tls_required: bool,
}

impl Default for TestAppOptions {
    /// Build the options `start()` uses: authentication off for convenience,
    /// and the daemon's own answer for everything else.
    fn default() -> Self {
        Self {
            sync_interval_secs: 60,
            sync_lag_grace_secs: 300,
            notify_batch_ms: 0,
            notify_timeout_secs: 1,
            authentication_required: false,
            external_dns_enabled: false,
            nsupdate_tsig_required: true,
            openapi_enabled: false,
            catalog_zone_name: "catalog.bindizr".to_string(),
            tls: false,
            dns_tls: false,
            dns_transfer_tls_required: false,
        }
    }
}

/// Where the daemon under test runs: a process this test spawned, or the shared Compose stack.
#[derive(Debug)]
enum TestRuntime {
    Local {
        _process: TestProcess,
        temp_dir: TempDir,
    },
    Compose(&'static ComposeStack),
}

impl TestApp {
    /// Start the configured end-to-end test application.
    pub(crate) async fn start() -> Self {
        if read_env_flag(DNS_VERIFICATION_ENV) {
            Self::start_compose().await
        } else {
            Self::start_with_options(TestAppOptions::default()).await
        }
    }

    /// Start a locally spawned daemon with the default config, even in compose
    /// mode — for tests bound to this host's filesystem or default config.
    pub(crate) async fn start_local() -> Self {
        Self::start_with_options(TestAppOptions::default()).await
    }

    /// Return the test API's base URL.
    pub(crate) fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Return the port bindizr's own DNS listener is bound to; only the local runtime
    /// picks one, the compose stack fixes it.
    pub(crate) fn dns_port(&self) -> u16 {
        self.dns_port.expect("local runtime binds a DNS port")
    }

    /// Return the port of bindizr's XoT listener; only a local daemon started with
    /// `dns_tls` has one.
    pub(crate) fn dns_tls_port(&self) -> u16 {
        self.dns_tls_port
            .expect("the daemon was started with dns_tls")
    }

    /// Return the certificate this run's TLS listeners present, for a client to trust.
    pub(crate) fn tls_cert(&self) -> &CertificateDer<'static> {
        self.tls_cert
            .as_ref()
            .expect("the daemon was started with TLS")
    }

    /// Set the bearer token attached to every subsequent HTTP request.
    pub(crate) fn set_auth_token(&mut self, token: String) {
        self.auth_token = Some(token);
    }

    /// Create an API token in the built-in `admin` role over the daemon socket
    /// (which needs no HTTP auth) and return its `(name, plaintext token)`.
    pub(crate) async fn create_api_token(&self) -> (String, String) {
        let name = format!("{}-admin", self.namespace);
        self.create_token_with(&["token", "create", &name, "--role", "admin"])
            .await
    }

    /// Create a role without grants and a token in it, both named alike, and
    /// return the `(name, plaintext token)`; grant the role with `role grant`.
    pub(crate) async fn create_scoped_api_token(&self) -> (String, String) {
        self.create_named_scoped_api_token(&format!("{}-scoped", self.namespace))
            .await
    }

    /// Create role `name` without grants and a token of the same name in it,
    /// returning the `(name, plaintext token)`.
    pub(crate) async fn create_named_scoped_api_token(&self, name: &str) -> (String, String) {
        self.run_cli_success(&["role", "create", name], None).await;
        self.create_token_with(&["token", "create", name, "--role", name])
            .await
    }

    /// Create a test API token using the supplied CLI options.
    async fn create_token_with(&self, args: &[&str]) -> (String, String) {
        let args = [args, &["--output", "json"]].concat();

        let stdout = self.run_cli_success(&args, None).await;
        let created: Value =
            serde_json::from_str(&stdout).expect("token create did not print JSON");
        let field = |value: &Value, what: &str| {
            value
                .as_str()
                .unwrap_or_else(|| panic!("token create output did not contain the {what}"))
                .to_string()
        };

        (
            field(&created["token"]["name"], "name"),
            field(&created["secret"], "secret"),
        )
    }

    /// Qualify a zone name with this test's namespace.
    pub(crate) fn zone_name(&self, base: &str) -> String {
        format!("{}.{}", self.namespace, base.trim_end_matches('.'))
    }

    /// Return this test's isolation namespace.
    pub(crate) fn namespace(&self) -> &str {
        &self.namespace
    }

    /// Return whether this test application includes DNS secondaries.
    pub(crate) fn has_dns_secondaries(&self) -> bool {
        !self.dns_secondary_ports().is_empty()
    }

    /// Return the ports of the compose stack's BIND9 secondaries; empty in local mode.
    pub(crate) fn dns_secondary_ports(&self) -> &[u16] {
        match &self.runtime {
            TestRuntime::Compose(_) => &COMPOSE_SECONDARY_PORTS,
            TestRuntime::Local { .. } => &[],
        }
    }

    /// Poll `/logs/access?{query}` until a row `matches`, returning it. The
    /// writer saves a row after its request is answered, so a read right away
    /// may miss it.
    pub(crate) async fn wait_for_access_log(
        &self,
        query: &str,
        matches: impl Fn(&Value) -> bool,
    ) -> Value {
        let deadline = Instant::now() + Duration::from_secs(5);

        loop {
            let (status, body) = self
                .send_request(Method::GET, &format!("/logs/access?{query}"), None)
                .await;

            assert_eq!(status, StatusCode::OK, "{body}");

            if let Some(log) = body["items"]
                .as_array()
                .and_then(|logs| logs.iter().find(|log| matches(log)))
            {
                return log.clone();
            }

            assert!(
                Instant::now() < deadline,
                "no access log row of {query} matched: {body}"
            );
            time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Send one API request; in compose mode every mutating call also asserts
    /// the DNS secondaries match the API.
    pub(crate) async fn send_request(
        &self,
        method: Method,
        path: &str,
        request: Option<Value>,
    ) -> (StatusCode, Value) {
        let should_verify_dns = method != Method::GET;

        let previous_record_key =
            if matches!(method, Method::PUT | Method::DELETE) && path.starts_with("/records/") {
                self.read_previous_record_key(path).await
            } else {
                None
            };

        let (status, body) = self.send_http(method, path, request).await;

        if should_verify_dns && status.is_success() {
            self.assert_dns_matches_api(previous_record_key).await;
        }

        (status, body)
    }

    /// Send an authenticated API request and decode its JSON response.
    async fn send_http(
        &self,
        method: Method,
        path: &str,
        request: Option<Value>,
    ) -> (StatusCode, Value) {
        let url = format!("{}{path}", self.base_url);
        let mut builder = self.client.request(method, url);

        if let Some(token) = &self.auth_token {
            builder = builder.bearer_auth(token);
        }
        if let Some(request) = request {
            builder = builder.json(&request);
        }

        let response = builder.send().await.expect("failed to send HTTP request");
        let status = response.status();

        let bytes = response
            .bytes()
            .await
            .expect("failed to read HTTP response body");

        let body = if bytes.is_empty() {
            json!(null)
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| json!(String::from_utf8_lossy(&bytes)))
        };

        (status, body)
    }

    /// Fetch all API record pages for a zone.
    pub(crate) async fn list_records(&self, zone_name: &str) -> Vec<Value> {
        self.list_all_items(&format!("/records?zone_name={zone_name}"))
            .await
    }

    /// Collect every page of an already filtered API listing.
    async fn list_all_items(&self, path: &str) -> Vec<Value> {
        let mut items = Vec::new();
        let mut offset = 0u64;

        loop {
            let (status, body) = self
                .send_http(
                    Method::GET,
                    &format!("{path}&limit={PAGE_LIMIT}&offset={offset}"),
                    None,
                )
                .await;

            assert_eq!(status, StatusCode::OK, "listing {path}: {body}");
            let page = body["items"]
                .as_array()
                .unwrap_or_else(|| panic!("listing {path} did not return items: {body}"));
            let total = body["pagination"]["total"]
                .as_u64()
                .unwrap_or_else(|| panic!("listing {path} did not return a total: {body}"));

            items.extend(page.iter().cloned());
            offset += page.len() as u64;

            if offset >= total {
                break;
            }
            assert!(
                !page.is_empty(),
                "listing {path} stopped at {offset} of {total}: {body}"
            );
        }

        items
    }

    /// Read one series of a counter from `/metrics`, picked by its labels.
    pub(crate) async fn read_counter(&self, name: &str, labels: &[&str]) -> f64 {
        let (status, body) = self.send_request(Method::GET, "/metrics", None).await;

        assert_eq!(status, StatusCode::OK, "{body}");
        let text = body.as_str().expect("metrics response is text");

        text.lines()
            .filter(|line| line.starts_with(&format!("{name}{{")))
            .find(|line| labels.iter().all(|label| line.contains(label)))
            .and_then(|line| line.rsplit(' ').next()?.parse::<f64>().ok())
            .unwrap_or_else(|| panic!("{name} {labels:?} missing from the scrape"))
    }

    /// Read the zone's current serial through the API.
    pub(crate) async fn read_zone_serial(&self, zone_name: &str) -> i64 {
        let (status, body) = self
            .send_request(Method::GET, &format!("/zones/{zone_name}"), None)
            .await;

        assert_eq!(status, StatusCode::OK, "{body}");

        body["zone"]["serial"]
            .as_i64()
            .expect("zone carries a serial")
    }

    /// Register a secondary; the transfer ACL admits it and NOTIFY reaches it
    /// from the next change on.
    pub(crate) async fn create_secondary(&self, name: &str, address: &str) -> Value {
        let (status, body) = self
            .send_http(
                Method::POST,
                "/secondaries",
                Some(json!({ "name": name, "address": address })),
            )
            .await;

        assert_eq!(status, StatusCode::CREATED, "{body}");

        body
    }

    /// Create a default zone in this test's namespace.
    pub(crate) async fn create_test_zone(&self) -> Value {
        let zone_name = self.zone_name("example.com");
        let request = json!({
            "name": zone_name,
            "mname": format!("ns1.{zone_name}"),
            "rname": "admin@example.com",
            "default_ttl": 3600,
            "serial": 10,
            "refresh": 7200,
            "retry": 3600,
            "expire": 604_800,
            "minimum_ttl": 86400
        });

        // The zone starts with its apex NS record naming ns1.
        let (status, body) = self
            .send_request(Method::POST, "/zones", Some(request))
            .await;

        assert_eq!(status, StatusCode::CREATED, "{body}");

        body["zone"].clone()
    }

    /// Configure the parent nameservers before a test enables signing.
    pub(crate) async fn configure_parent_nameservers(&self, zone_name: &str, addresses: &[&str]) {
        let (status, body) = self
            .send_request(
                Method::PUT,
                &format!("/zones/{zone_name}"),
                Some(json!({ "parent_ns_addrs": addresses })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// Create a zone via `zone create` and return the CLI output, as the CLI-side
    /// twin of `create_test_zone`.
    pub(crate) async fn create_zone_cli(&self, zone_name: &str, default_ttl: &str) -> String {
        let mname = format!("ns1.{zone_name}");
        let rname = format!("hostmaster@{zone_name}");

        self.run_cli_success(
            &[
                "zone",
                "create",
                zone_name,
                "--mname",
                &mname,
                "--rname",
                &rname,
                "--default-ttl",
                default_ttl,
            ],
            None,
        )
        .await
    }

    /// Run the CLI with optional stdin; after selected zone/record writes,
    /// wait for configured secondaries to match the API.
    pub(crate) async fn run_cli(&self, args: &[&str], input: Option<&str>) -> Output {
        use std::io::Write;

        // Remember the old record set for record writes addressed by ID.
        let previous_record_key = match args {
            ["record", "update" | "delete", "--id", record_id, ..] => {
                self.read_previous_record_key(&format!("/records/{record_id}"))
                    .await
            }
            _ => None,
        };

        let mut command = match &self.runtime {
            TestRuntime::Local { .. } => Command::new(env!("CARGO_BIN_EXE_bindizr-e2e-server")),
            TestRuntime::Compose(stack) => stack.cli_command(),
        };
        command.args(args);

        let output = match input {
            Some(input) => {
                let mut child = command
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .expect("failed to start bindizr CLI");
                child
                    .stdin
                    .take()
                    .expect("missing CLI stdin")
                    .write_all(input.as_bytes())
                    .expect("failed to write to CLI stdin");

                child.wait_with_output().expect("failed to run bindizr CLI")
            }
            None => command
                .stdin(Stdio::null())
                .output()
                .expect("failed to run bindizr CLI"),
        };

        // Verify propagation after successful commands that can change secondary state.
        if output.status.success()
            && matches!(
                args,
                [
                    "zone" | "record",
                    "create" | "bulk-create" | "update" | "delete" | "import" | "notify",
                    ..
                ] | ["zone", "version", "rollback", ..]
            )
        {
            self.assert_dns_matches_api(previous_record_key).await;
        }

        output
    }

    /// Run a CLI command and return stdout after asserting success.
    pub(crate) async fn run_cli_success(&self, args: &[&str], input: Option<&str>) -> String {
        let output = self.run_cli(args, input).await;
        assert_cli_success(args, &output);
        String::from_utf8_lossy(&output.stdout).into_owned()
    }
}

/// Generate an isolated namespace for a test application.
fn test_namespace() -> String {
    let run_id = RUN_ID.get_or_init(|| {
        let elapsed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock is before the Unix epoch");
        format!("e2e-{}-{}", elapsed.as_millis(), std::process::id())
    });
    let sequence = TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);

    format!("{run_id}-{sequence}")
}

/// Read a boolean test setting from the environment.
fn read_env_flag(name: &str) -> bool {
    match env::var(name) {
        Err(VarError::NotPresent) => false,
        Err(error) => panic!("failed to read {name}: {error}"),
        Ok(value) => match value.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => true,
            "0" | "false" | "no" | "off" => false,
            _ => panic!("invalid {name} value '{value}'; use true/false or 1/0"),
        },
    }
}

/// Find an available local TCP port for a test listener.
pub(crate) fn reserve_tcp_port() -> u16 {
    TcpListener::bind(("127.0.0.1", 0))
        .expect("failed to bind ephemeral TCP port")
        .local_addr()
        .expect("failed to read ephemeral TCP port")
        .port()
}

#[cfg(test)]
mod tests;
