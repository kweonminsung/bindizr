//! Lifecycle of the shared BIND9 Compose stack.

use std::fs::{File, OpenOptions};
use std::net::IpAddr;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use std::{env, io, thread};

use reqwest::{Client, StatusCode, Url};
use serde_json::{Value, json};
use tokio::sync::OnceCell;
use tokio::time;

use crate::common;
use crate::common::{TestApp, TestRuntime};

/// The compose file that defines the DNS stack.
const COMPOSE_FILE: &str = "docker-compose.yml";

/// The override compose file for ARM hosts.
const ARM_COMPOSE_FILE: &str = "docker-compose.arm.yml";

/// The disposable Compose project reset by the test harness.
const COMPOSE_PROJECT_NAME: &str = "bindizr-e2e-dns-tests";

/// The compose bindizr's HTTP API as the host reaches it.
const COMPOSE_API_BASE_URL: &str = "http://127.0.0.1:8000";

/// The switch that adds the ARM override compose file.
const ARM_STACK_ENV: &str = "BINDIZR_E2E_ARM";

/// The host ports of the BIND9 secondaries' DNS listeners.
const SECONDARY_PORTS: [u16; 2] = [1053, 1054];

/// The BIND9 services of the compose file, by the names the daemon reaches them at.
const COMPOSE_SECONDARY_SERVICES: [&str; 2] = ["bind9-1", "bind9-2"];

/// The longest a `docker compose` command may run.
const COMPOSE_COMMAND_TIMEOUT: Duration = Duration::from_secs(600);

/// The TSIG key bind9-1 pulls over TLS with, as its named.conf spells it.
const COMPOSE_XOT_KEY: &str = "xot-key";

/// The secret of `COMPOSE_XOT_KEY`, as bind9-1's named.conf spells it.
const COMPOSE_XOT_SECRET: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

/// The initialized stack shared by every test of this run.
static COMPOSE_STACK: OnceCell<ComposeStack> = OnceCell::const_new();

impl TestApp {
    /// Start a test application using the Docker Compose services.
    pub(crate) async fn start_compose() -> Self {
        common::install_crypto_provider();
        let client = common::loopback_client();
        let compose_stack = COMPOSE_STACK
            .get_or_init(|| async {
                let stack = ComposeStack::start();
                wait_for_compose_api(&client).await;
                register_compose_secondaries(&client).await;
                stack
            })
            .await;

        Self {
            runtime: TestRuntime::Compose(compose_stack),
            client,
            base_url: COMPOSE_API_BASE_URL.to_string(),
            dns_port: None,
            dns_tls_port: None,
            tls_cert: None,
            dns_secondary_ports: SECONDARY_PORTS.to_vec(),
            namespace: common::test_namespace(),
            auth_token: None,
        }
    }
}

/// Register the BIND9 secondaries and their transfer key in the fresh database.
async fn register_compose_secondaries(client: &Client) {
    for name in COMPOSE_SECONDARY_SERVICES {
        post(
            client,
            "/secondaries",
            json!({ "name": name, "address": format!("{name}:53") }),
        )
        .await;
    }

    // RFC 9103, Section 7.5: the key signs XoT transfers in a role covering all zones.
    post(client, "/roles", json!({ "name": "secondaries" })).await;
    post(
        client,
        "/roles/secondaries/grants",
        json!({ "actions": ["zone:transfer"] }),
    )
    .await;
    post(
        client,
        "/tsig-keys",
        json!({
            "name": COMPOSE_XOT_KEY,
            "secret": COMPOSE_XOT_SECRET,
            "role_name": "secondaries",
        }),
    )
    .await;
}

/// Create a resource in the fixture API.
async fn post(client: &Client, path: &str, request: Value) {
    let response = client
        .post(format!("{COMPOSE_API_BASE_URL}{path}"))
        .json(&request)
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .unwrap_or_else(|error| panic!("POST {path}: {error}"));
    assert_eq!(response.status(), StatusCode::CREATED, "POST {path}");
}

/// The Docker Compose project hosting bindizr and its BIND9 secondaries for
/// the DNS-verified run.
#[derive(Debug)]
pub(crate) struct ComposeStack {
    docker_context: String,
    _run_lock: File,
}

impl ComposeStack {
    /// Start from empty volumes in the project reserved for these tests.
    fn start() -> Self {
        let stack = Self {
            docker_context: loopback_context(),
            _run_lock: lock_compose_run().expect("could not lock the Compose DNS test project"),
        };

        stack.run_compose(&["down", "--volumes"]);
        stack.run_compose(&[
            "up",
            "-d",
            "--build",
            "bindizr",
            COMPOSE_SECONDARY_SERVICES[0],
            COMPOSE_SECONDARY_SERVICES[1],
        ]);

        stack
    }

    /// Build a CLI command that runs inside the Compose daemon container.
    pub(crate) fn cli_command(&self) -> Command {
        let mut command = self.compose_command();
        command.args(["exec", "-T", "bindizr", "bindizr"]);
        command
    }

    /// Build a Docker Compose command for the test project.
    fn compose_command(&self) -> Command {
        let mut command = Command::new("docker");
        command.env("DOCKER_CONTEXT", &self.docker_context);
        command.args(["compose", "-p", COMPOSE_PROJECT_NAME]);

        for file in compose_files() {
            command.arg("-f").arg(file);
        }

        command.current_dir(env!("CARGO_MANIFEST_DIR"));

        command
    }

    /// Run a Compose command and assert that it succeeds.
    fn run_compose(&self, args: &[&str]) {
        eprintln!(
            "Running: docker compose -p {COMPOSE_PROJECT_NAME} -f {} {}",
            compose_files().join(" -f "),
            args.join(" ")
        );

        let mut command = self.compose_command();
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        let mut child = command.spawn().expect("failed to run docker compose");

        let started = Instant::now();
        let status = loop {
            if let Some(status) = child
                .try_wait()
                .expect("failed to check docker compose status")
            {
                break status;
            }

            if started.elapsed() > COMPOSE_COMMAND_TIMEOUT {
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "docker compose {} timed out after {} seconds",
                    args.join(" "),
                    COMPOSE_COMMAND_TIMEOUT.as_secs()
                );
            }

            thread::sleep(Duration::from_secs(1));
        };

        assert!(
            status.success(),
            "docker compose {} failed with status {status}",
            args.join(" ")
        );
    }
}

/// Hold the project lock until the test process exits.
fn lock_compose_run() -> io::Result<File> {
    let path = env::temp_dir().join(format!("{COMPOSE_PROJECT_NAME}.lock"));
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    lock.try_lock()?;
    Ok(lock)
}

/// Pin the local Docker context for the lifetime of the fixture.
fn loopback_context() -> String {
    let current = Command::new("docker")
        .args(["context", "show"])
        .stdin(Stdio::null())
        .output()
        .expect("failed to read the Docker context");
    assert!(
        current.status.success(),
        "could not read the Docker context"
    );
    let context = String::from_utf8(current.stdout).expect("Docker context name is not UTF-8");
    let context = context.trim();
    assert!(!context.is_empty(), "Docker context name is empty");

    let endpoint = Command::new("docker")
        .env("DOCKER_CONTEXT", context)
        .args([
            "context",
            "inspect",
            "--format",
            "{{.Endpoints.docker.Host}}",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("failed to inspect the Docker context");
    assert!(
        endpoint.status.success(),
        "could not inspect the Docker context"
    );
    let address = String::from_utf8_lossy(&endpoint.stdout);
    assert!(
        is_loopback_engine(address.trim()),
        "BIND9 E2E uses loopback ports. Select a local Docker engine."
    );
    context.to_string()
}

/// A local Unix socket or a TCP endpoint on the loopback interface.
fn is_loopback_engine(address: &str) -> bool {
    address.starts_with("unix:///")
        || Url::parse(address).is_ok_and(|url| {
            url.scheme() == "tcp"
                && url.host_str().is_some_and(|host| {
                    host.eq_ignore_ascii_case("localhost")
                        || host
                            .trim_matches(['[', ']'])
                            .parse::<IpAddr>()
                            .is_ok_and(|ip| ip.is_loopback())
                })
        })
}

/// List the compose files; the ARM override swaps the amd64-only ISC bind9
/// image for a multi-arch one.
fn compose_files() -> Vec<&'static str> {
    if common::read_env_flag(ARM_STACK_ENV) {
        vec![COMPOSE_FILE, ARM_COMPOSE_FILE]
    } else {
        vec![COMPOSE_FILE]
    }
}

/// Wait until the Compose API is ready for requests.
async fn wait_for_compose_api(client: &Client) {
    eprintln!("Waiting for bindizr API at {COMPOSE_API_BASE_URL}...");

    let ready = async {
        loop {
            // The probe route sits outside authentication and the access log.
            if let Ok(response) = client
                .get(format!("{COMPOSE_API_BASE_URL}/health"))
                .timeout(Duration::from_secs(5))
                .send()
                .await
                && response.status() == StatusCode::OK
            {
                return;
            }
            time::sleep(Duration::from_secs(1)).await;
        }
    };
    time::timeout(Duration::from_secs(120), ready)
        .await
        .unwrap_or_else(|_| panic!("bindizr API did not become ready at {COMPOSE_API_BASE_URL}"));
    eprintln!("bindizr API is ready.");
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fixed endpoints belong to the engine that publishes host loopback ports.
    #[test]
    fn compose_requires_a_local_engine() {
        for endpoint in [
            "unix:///var/run/docker.sock",
            "tcp://127.0.0.1:2375",
            "tcp://[::1]:2375",
            "tcp://localhost:2375",
        ] {
            assert!(is_loopback_engine(endpoint), "{endpoint}");
        }
        for endpoint in ["tcp://192.0.2.4:2375", "ssh://host.example", ""] {
            assert!(!is_loopback_engine(endpoint), "{endpoint}");
        }
    }
}
