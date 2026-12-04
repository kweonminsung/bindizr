use std::collections::HashSet;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use reqwest::{Client, Method, StatusCode, header};
use serde_json::{Value, json};
use tokio::time;

use crate::api::common::RECORD_ACTIONS;
use crate::common;
use crate::common::{TestApp, TestAppOptions};

/// The ExternalDNS webhook media type, versioned.
const MEDIA_TYPE: &str = "application/external.dns.webhook+json;version=1";

/// A spawned bindizr-external-dns adapter process, killed on drop.
#[derive(Debug)]
struct ExternalDnsAdapter {
    child: Child,
    pub(crate) base_url: String,
    /// The second listener, which serves `/healthz` and `/metrics`.
    pub(crate) health_url: String,
}

impl ExternalDnsAdapter {
    /// Spawn the adapter binary against `bindizr_url` on ephemeral localhost
    /// ports and wait until its webhook listener answers.
    async fn spawn(bindizr_url: &str, token: &str) -> Self {
        let webhook_port = common::reserve_tcp_port();
        let health_port = common::reserve_tcp_port();

        let mut command = Command::new(env!("CARGO_BIN_EXE_bindizr-e2e-external-dns"));
        command
            .arg("--bindizr-url")
            .arg(bindizr_url)
            .arg("--listen-addr")
            .arg(format!("127.0.0.1:{webhook_port}"))
            .arg("--health-listen-addr")
            .arg(format!("127.0.0.1:{health_port}"))
            .arg("--log-level")
            .arg("error")
            .arg("--token")
            .arg(token);

        let mut child = command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();

        let base_url = format!("http://127.0.0.1:{webhook_port}");
        let health_url = format!("http://127.0.0.1:{health_port}");
        let client = Client::new();

        for _ in 0..100 {
            if let Some(status) = child.try_wait().unwrap() {
                panic!("bindizr-external-dns exited before it was ready: {status}");
            }

            // Any HTTP response means the webhook listener is up.
            if client.get(&base_url).send().await.is_ok() {
                return Self {
                    child,
                    base_url,
                    health_url,
                };
            }

            time::sleep(Duration::from_millis(100)).await;
        }

        panic!("bindizr-external-dns did not become ready");
    }
}

impl Drop for ExternalDnsAdapter {
    /// Stop the external-dns adapter process when the test fixture is dropped.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Grant the test token access to a zone.
async fn grant_zone(app: &TestApp, zone_name: &str, role_name: &str) {
    app.run_cli_success(
        &[
            "role",
            "grant",
            role_name,
            "--zone",
            zone_name,
            "--actions",
            RECORD_ACTIONS,
        ],
        None,
    )
    .await;
}

/// Collect values matching an owner and type from an API response.
fn record_values(body: &Value, name: &str, record_type: &str) -> Vec<String> {
    body["records"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|record| record["name"] == name && record["type"] == record_type)
        .flat_map(|record| record["values"].as_array().unwrap().iter())
        .map(|value| value.as_str().unwrap().to_string())
        .collect()
}

/// Verify that external DNS routes are not registered when disabled.
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn external_dns_omits_routes_when_disabled() {
    let app = TestApp::start_local().await;

    let (status, _) = app
        .send_request(Method::GET, "/external-dns/domains", None)
        .await;

    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, _) = app
        .send_request(Method::POST, "/external-dns/changes", Some(json!({})))
        .await;

    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// Verify that external DNS domain listing reflects role grants.
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn external_dns_domain_listing_reflects_role_grants() {
    let mut app = TestApp::start_with_options(TestAppOptions {
        authentication_required: true,
        external_dns_enabled: true,
        ..Default::default()
    })
    .await;
    let (_, admin_token) = app.create_api_token().await;
    app.set_auth_token(admin_token);

    let granted_zone_name = app.zone_name("granted.com");
    let other_zone_name = app.zone_name("other.com");

    app.create_named_zone(&granted_zone_name).await;
    app.create_named_zone(&other_zone_name).await;

    let (scoped_name, scoped_token) = app.create_scoped_api_token().await;
    grant_zone(&app, &granted_zone_name, &scoped_name).await;

    // The built-in role sees all zones.
    let (status, body) = app
        .send_request(Method::GET, "/external-dns/domains", None)
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    let domains = body["domains"].as_array().unwrap();

    assert!(domains.contains(&json!(granted_zone_name)));
    assert!(domains.contains(&json!(other_zone_name)));

    // A scoped token sees only its grants (this feeds the DomainFilter).
    app.set_auth_token(scoped_token);

    let (status, body) = app
        .send_request(Method::GET, "/external-dns/domains", None)
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["domains"], json!([granted_zone_name]));
}

/// Verify that the domain filter unions a role's grants, so sync actions split
/// across grants still qualify a name while a missing one keeps it out.
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn external_dns_domain_listing_unions_split_grants() {
    let mut app = TestApp::start_with_options(TestAppOptions {
        authentication_required: true,
        external_dns_enabled: true,
        ..Default::default()
    })
    .await;
    let (_, admin_token) = app.create_api_token().await;
    app.set_auth_token(admin_token);

    let split_zone_name = app.zone_name("split.com");
    let partial_zone_name = app.zone_name("partial.com");

    app.create_named_zone(&split_zone_name).await;
    app.create_named_zone(&partial_zone_name).await;

    let (scoped_name, scoped_token) = app.create_scoped_api_token().await;
    let grant = |zone_name: String, actions: &'static str, pattern: &'static str| {
        let role_name = scoped_name.clone();
        let app = &app;

        async move {
            app.run_cli_success(
                &[
                    "role",
                    "grant",
                    &role_name,
                    "--zone",
                    &zone_name,
                    "--actions",
                    actions,
                    "--pattern",
                    pattern,
                ],
                None,
            )
            .await;
        }
    };

    // Reading in all zones and writing in a subtree syncs that subtree.
    grant(split_zone_name.clone(), "record:read", "*").await;
    grant(
        split_zone_name.clone(),
        "record:create,record:delete",
        "*.k8s",
    )
    .await;

    // Without record:delete no sync can finish, so the zone stays out.
    grant(partial_zone_name.clone(), "record:read", "*").await;
    grant(partial_zone_name.clone(), "record:create", "*").await;

    app.set_auth_token(scoped_token);

    let (status, body) = app
        .send_request(Method::GET, "/external-dns/domains", None)
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["domains"],
        json!([format!("k8s.{split_zone_name}")]),
        "{body}"
    );
}

/// Verify that a grant narrowed to a subtree narrows the domain filter.
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn external_dns_domain_filter_respects_subtree_grant() {
    let mut app = TestApp::start_with_options(TestAppOptions {
        authentication_required: true,
        external_dns_enabled: true,
        ..Default::default()
    })
    .await;
    let (_, admin_token) = app.create_api_token().await;
    app.set_auth_token(admin_token);

    let zone_name = app.zone_name("narrowed.com");

    app.create_named_zone(&zone_name).await;
    let (scoped_name, scoped_token) = app.create_scoped_api_token().await;
    app.run_cli_success(
        &[
            "role",
            "grant",
            &scoped_name,
            "--zone",
            &zone_name,
            "--actions",
            RECORD_ACTIONS,
            "--pattern",
            "*.k8s",
        ],
        None,
    )
    .await;

    // The filter carries the granted subtree, not the zone: ExternalDNS plans
    // inside what the apply accepts instead of failing the whole sync on the
    // first record outside the grant.
    app.set_auth_token(scoped_token);

    let (status, body) = app
        .send_request(Method::GET, "/external-dns/domains", None)
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["domains"],
        json!([format!("k8s.{zone_name}")]),
        "{body}"
    );

    // A grant missing any sync action stays out of the filter.
    for (actions, pattern) in [
        ("record:read", "*.readonly"),
        ("record:create,record:delete", "*.blind"),
        ("record:read,record:create", "*.append"),
    ] {
        app.run_cli_success(
            &[
                "role",
                "grant",
                &scoped_name,
                "--zone",
                &zone_name,
                "--actions",
                actions,
                "--pattern",
                pattern,
            ],
            None,
        )
        .await;
    }

    // So does one holding them only for a type the provider never writes.
    app.run_cli_success(
        &[
            "role",
            "grant",
            &scoped_name,
            "--zone",
            &zone_name,
            "--actions",
            RECORD_ACTIONS,
            "--pattern",
            "*.mail",
            "--types",
            "MX",
        ],
        None,
    )
    .await;

    let (status, body) = app
        .send_request(Method::GET, "/external-dns/domains", None)
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["domains"],
        json!([format!("k8s.{zone_name}")]),
        "{body}"
    );
}

/// Verify that external DNS changes apply and stay idempotent.
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn external_dns_changes_apply_and_stay_idempotent() {
    let app = TestApp::start_with_options(TestAppOptions {
        external_dns_enabled: true,
        ..Default::default()
    })
    .await;
    let zone_name = app.zone_name("example.com");

    app.create_named_zone(&zone_name).await;
    let base_serial = app.read_zone_serial(&zone_name).await;

    let request = json!({
        "creates": [
            { "name": format!("app.{zone_name}"), "type": "A", "ttl": 300,
              "values": ["192.0.2.2", "192.0.2.1"] },
            { "name": format!("app.{zone_name}"), "type": "TXT",
              "values": ["\"heritage=external-dns,external-dns/owner=default\""] }
        ]
    });

    let (status, body) = app
        .send_request(Method::POST, "/external-dns/changes", Some(request.clone()))
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["changed_zones"], json!([zone_name]));
    assert_eq!(body["added"], 3);
    assert_eq!(app.read_zone_serial(&zone_name).await, base_serial + 1);

    // Same create again: no-op, no serial bump.
    let (status, body) = app
        .send_request(Method::POST, "/external-dns/changes", Some(request))
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["changed_zones"], json!([]));
    assert_eq!(app.read_zone_serial(&zone_name).await, base_serial + 1);

    let (status, activity) = app.send_request(Method::GET, "/logs/activity", None).await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let changes: Vec<&Value> = activity["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|log| {
            log["target"]["zone_name"] == zone_name && log["operation"] == "record.create"
        })
        .collect();
    assert_eq!(changes.len(), 3, "{activity}");
    assert!(
        changes.iter().all(|log| {
            log["result"] == "changed"
                && log["source"] == "api"
                && log["target"]["record_name"] == "app"
                && log["target"]["record_id"]
                    .as_i64()
                    .is_some_and(|record_id| record_id > 0)
        }),
        "{activity}"
    );
    assert!(
        !activity.to_string().contains("heritage=external-dns"),
        "{activity}"
    );
    assert_eq!(
        activity["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|log| log["operation"] == "external_dns.apply")
            .count(),
        1,
        "{activity}"
    );

    let (status, body) = app
        .send_request(Method::GET, "/external-dns/records", None)
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    let app_fqdn = format!("app.{zone_name}");

    assert_eq!(
        record_values(&body, &app_fqdn, "A"),
        ["192.0.2.1", "192.0.2.2"]
    );

    // Ownership TXT round-trips in its quoted presentation form.
    assert_eq!(
        record_values(&body, &app_fqdn, "TXT"),
        ["\"heritage=external-dns,external-dns/owner=default\""]
    );

    // Update replacing one target: one more serial bump.
    let (status, body) = app
        .send_request(
            Method::POST,
            "/external-dns/changes",
            Some(json!({
                "updates": [{
                    "old": { "name": app_fqdn, "type": "A", "ttl": 300,
                              "values": ["192.0.2.1", "192.0.2.2"] },
                    "new": { "name": app_fqdn, "type": "A", "ttl": 300,
                              "values": ["192.0.2.1", "192.0.2.3"] }
                }]
            })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["added"], 1);
    assert_eq!(body["deleted"], 1);
    assert_eq!(app.read_zone_serial(&zone_name).await, base_serial + 2);

    // Delete, then delete again as a no-op.
    let request = json!({
        "deletes": [{ "name": app_fqdn, "type": "A",
                      "values": ["192.0.2.1", "192.0.2.3"] }]
    });

    let (status, body) = app
        .send_request(Method::POST, "/external-dns/changes", Some(request.clone()))
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["deleted"], 2);
    assert_eq!(app.read_zone_serial(&zone_name).await, base_serial + 3);

    let (status, body) = app
        .send_request(Method::POST, "/external-dns/changes", Some(request))
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["changed_zones"], json!([]));
    assert_eq!(app.read_zone_serial(&zone_name).await, base_serial + 3);
}

/// Verify that external DNS changes reject ungranted zones atomically.
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn external_dns_changes_reject_ungranted_zones_atomically() {
    let mut app = TestApp::start_with_options(TestAppOptions {
        authentication_required: true,
        external_dns_enabled: true,
        ..Default::default()
    })
    .await;
    let (_, admin_token) = app.create_api_token().await;
    app.set_auth_token(admin_token.clone());

    let granted_zone_name = app.zone_name("granted.com");
    let ungranted_zone_name = app.zone_name("blocked.com");

    app.create_named_zone(&granted_zone_name).await;
    app.create_named_zone(&ungranted_zone_name).await;
    let base_serial = app.read_zone_serial(&granted_zone_name).await;

    let (scoped_name, scoped_token) = app.create_scoped_api_token().await;
    grant_zone(&app, &granted_zone_name, &scoped_name).await;

    app.set_auth_token(scoped_token);

    let (status, body) = app
        .send_request(
            Method::POST,
            "/external-dns/changes",
            Some(json!({
                "creates": [
                    { "name": format!("a.{granted_zone_name}"), "type": "A", "values": ["192.0.2.1"] },
                    { "name": format!("b.{ungranted_zone_name}"), "type": "A", "values": ["192.0.2.2"] }
                ]
            })),
        )
        .await;

    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["code"], "ZONE_NOT_FOUND");

    // Worded as for a name no zone covers, so the hidden zone stays hidden.
    assert_eq!(
        body["error"],
        format!("no zone is authoritative for 'b.{ungranted_zone_name}'")
    );

    // Nothing was applied for the granted zone either.
    app.set_auth_token(admin_token);

    assert_eq!(app.read_zone_serial(&granted_zone_name).await, base_serial);

    let (_, body) = app
        .send_request(Method::GET, "/external-dns/records", None)
        .await;

    assert!(record_values(&body, &format!("a.{granted_zone_name}"), "A").is_empty());
}

/// Verify that external DNS never falls back from ungranted subzone to granted parent.
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn external_dns_rejects_ungranted_subzone_without_parent_fallback() {
    let mut app = TestApp::start_with_options(TestAppOptions {
        authentication_required: true,
        external_dns_enabled: true,
        ..Default::default()
    })
    .await;
    let (_, admin_token) = app.create_api_token().await;
    app.set_auth_token(admin_token);

    let parent_zone_name = app.zone_name("example.com");
    let child_zone_name = format!("internal.{parent_zone_name}");

    app.create_named_zone(&parent_zone_name).await;
    app.create_named_zone(&child_zone_name).await;

    let (scoped_name, scoped_token) = app.create_scoped_api_token().await;
    grant_zone(&app, &parent_zone_name, &scoped_name).await;

    // The name resolves to the (ungranted) child zone, never the parent.
    app.set_auth_token(scoped_token);

    let (status, body) = app
        .send_request(
            Method::POST,
            "/external-dns/changes",
            Some(json!({
                "creates": [{ "name": format!("api.{child_zone_name}"), "type": "A",
                              "values": ["192.0.2.1"] }]
            })),
        )
        .await;

    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains(child_zone_name.as_str())
    );

    // A name with no authoritative zone is rejected, not auto-created.
    let (status, body) = app
        .send_request(
            Method::POST,
            "/external-dns/changes",
            Some(json!({
                "creates": [{ "name": "app.unmanaged-zone.org", "type": "A",
                              "values": ["192.0.2.1"] }]
            })),
        )
        .await;

    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["code"], "ZONE_NOT_FOUND");
}

/// Verify that external DNS changes enforce record validation.
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn external_dns_changes_enforce_record_validation() {
    let app = TestApp::start_with_options(TestAppOptions {
        external_dns_enabled: true,
        ..Default::default()
    })
    .await;
    let zone_name = app.zone_name("example.com");

    app.create_named_zone(&zone_name).await;

    let (status, _) = app
        .send_request(
            Method::POST,
            "/external-dns/changes",
            Some(json!({
                "creates": [{ "name": format!("www.{zone_name}"), "type": "A",
                              "values": ["192.0.2.1"] }]
            })),
        )
        .await;

    assert_eq!(status, StatusCode::OK);

    // CNAME exclusivity against the existing A record.
    let (status, body) = app
        .send_request(
            Method::POST,
            "/external-dns/changes",
            Some(json!({
                "creates": [{ "name": format!("www.{zone_name}"), "type": "CNAME",
                              "values": ["cdn.example.net"] }]
            })),
        )
        .await;

    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "RECORD_CONFLICT");

    // Unsupported record types are rejected explicitly.
    let (status, _) = app
        .send_request(
            Method::POST,
            "/external-dns/changes",
            Some(json!({
                "creates": [{ "name": format!("mail.{zone_name}"), "type": "MX",
                              "values": ["10 mail.example.com."] }]
            })),
        )
        .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// Verify that adapter serves webhook protocol with scoped token.
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn adapter_serves_webhook_protocol_with_scoped_token() {
    let mut app = TestApp::start_with_options(TestAppOptions {
        authentication_required: true,
        external_dns_enabled: true,
        ..Default::default()
    })
    .await;
    let (_, admin_token) = app.create_api_token().await;
    app.set_auth_token(admin_token);

    let zone_name = app.zone_name("example.com");

    app.create_named_zone(&zone_name).await;

    // The adapter runs with a scoped token granted exactly this zone.
    let (scoped_name, scoped_token) = app.create_scoped_api_token().await;
    grant_zone(&app, &zone_name, &scoped_name).await;

    // Without a token, the provider API itself rejects the request.
    let unauthenticated = Client::new()
        .get(format!("{}/external-dns/domains", app.base_url()))
        .send()
        .await
        .unwrap();

    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

    let adapter = ExternalDnsAdapter::spawn(app.base_url(), &scoped_token).await;

    let client = Client::new();

    // Negotiation: exact media type and the granted zones as DomainFilter.
    let response = client
        .get(&adapter.base_url)
        .header(header::ACCEPT, MEDIA_TYPE)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some(MEDIA_TYPE)
    );

    let filter: Value = response.json().await.unwrap();

    assert_eq!(filter["include"], json!([zone_name]));

    // ApplyChanges through the adapter: one webhook call, 204 on success.
    let response = client
        .post(format!("{}/records", adapter.base_url))
        .header(header::CONTENT_TYPE, MEDIA_TYPE)
        .body(
            json!({
                "create": [{ "dnsName": format!("app.{zone_name}"), "targets": ["192.0.2.1"],
                             "recordType": "A", "recordTTL": 300 }]
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    // Records through the adapter come back as grouped endpoints.
    let response = client
        .get(format!("{}/records", adapter.base_url))
        .header(header::ACCEPT, MEDIA_TYPE)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let endpoints: Value = response.json().await.unwrap();
    let endpoint = endpoints
        .as_array()
        .unwrap()
        .iter()
        .find(|endpoint| {
            endpoint["dnsName"] == format!("app.{zone_name}") && endpoint["recordType"] == "A"
        })
        .unwrap();

    assert_eq!(endpoint["targets"], json!(["192.0.2.1"]));
    assert_eq!(endpoint["recordTTL"], 300);

    // AdjustEndpoints canonicalizes on the server: type case, address
    // spelling, and equivalent duplicates resolve to the stored form.
    let response = client
        .post(format!("{}/adjustendpoints", adapter.base_url))
        .header(header::CONTENT_TYPE, MEDIA_TYPE)
        .body(
            json!([{ "dnsName": format!("v6.{zone_name}"), "recordType": "aaaa",
                     "targets": ["2001:0DB8::1", "2001:db8:0:0:0:0:0:1"], "recordTTL": 300 }])
            .to_string(),
        )
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let adjusted: Value = response.json().await.unwrap();

    assert_eq!(
        adjusted,
        json!([{ "dnsName": format!("v6.{zone_name}"), "recordType": "AAAA",
                 "targets": ["2001:db8::1"], "recordTTL": 300 }])
    );

    // A wrong token answers 503, not the upstream 401: external-dns retries
    // only 5xx, and granting or replacing the token is meant to heal the sync
    // rather than leave the change set dropped as permanently bad.
    let bad_adapter = ExternalDnsAdapter::spawn(app.base_url(), "not-a-real-token").await;
    let response = client
        .get(format!("{}/records", bad_adapter.base_url))
        .header(header::ACCEPT, MEDIA_TYPE)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

    // The same token failure turns the adapter unready, instead of leaving it
    // green on bindizr's unauthenticated health endpoint.
    let health = client
        .get(format!("{}/healthz", bad_adapter.health_url))
        .send()
        .await
        .unwrap();

    assert_eq!(health.status(), StatusCode::SERVICE_UNAVAILABLE);
}

/// Verify that external DNS record listing spans read pages.
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn external_dns_record_listing_spans_read_pages() {
    // Past the read page, so the listing has to tile without dropping a row.
    const RECORDS: usize = 5100;

    let app = TestApp::start_with_options(TestAppOptions {
        external_dns_enabled: true,
        ..Default::default()
    })
    .await;
    let zone_name = app.zone_name("paged.com");

    app.create_named_zone(&zone_name).await;

    let zone_file: String = (0..RECORDS)
        .map(|i| {
            format!(
                "r{i} 3600 IN A 10.{}.{}.{}\n",
                i / 65536,
                (i / 256) % 256,
                i % 256
            )
        })
        .collect();

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({ "content": zone_file, "mode": "upsert" })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["applied"], true, "{body}");

    let (status, body) = app
        .send_request(Method::GET, "/external-dns/records", None)
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");

    let listed = body["records"].as_array().unwrap();
    let a_records = listed.iter().filter(|record| record["type"] == "A").count();

    assert_eq!(a_records, RECORDS, "{}", listed.len());

    let names: HashSet<&str> = listed
        .iter()
        .filter_map(|record| record["name"].as_str())
        .collect();

    assert_eq!(names.len(), listed.len(), "a row was listed twice");
}
