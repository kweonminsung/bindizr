use reqwest::{Method, StatusCode};
use serde_json::json;

use crate::api::common::{FakeSecondary, ReceivedNotify, SERVED_SERIAL};
use crate::common;
use crate::common::TestApp;
use crate::common::dns::tsig;
use crate::common::dns::tsig::KeyRole;

/// Verify that secondaries can be registered, retrieved, updated, and deleted.
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn secondary_supports_create_read_update_and_delete() {
    let app = TestApp::start().await;
    let name = format!("{}-ns2", app.namespace());

    // The address is stored with its port spelled out and lowercased, so one
    // server has one row whichever way it is written.
    let (status, body) = app
        .send_request(
            Method::POST,
            "/secondaries",
            Some(json!({ "name": name, "address": "NS2.Example.net" })),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["secondary"]["name"], name);
    assert_eq!(body["secondary"]["address"], "ns2.example.net:53");
    assert_eq!(body["secondary"]["enabled"], true);

    let (status, body) = app
        .send_request(
            Method::POST,
            "/secondaries",
            Some(json!({ "name": name, "address": "192.0.2.7" })),
        )
        .await;

    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "SECONDARY_CONFLICT");

    let (status, body) = app
        .send_request(
            Method::POST,
            "/secondaries",
            Some(json!({ "name": format!("{name}-again"), "address": "ns2.example.net.:0053" })),
        )
        .await;

    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "SECONDARY_CONFLICT");

    let (status, body) = app
        .send_request(Method::GET, &format!("/secondaries/{name}"), None)
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["secondary"]["address"], "ns2.example.net:53");

    let (status, body) = app.send_request(Method::GET, "/secondaries", None).await;

    assert_eq!(status, StatusCode::OK, "{body}");
    let listed = body["items"].as_array().unwrap();

    assert!(
        listed.iter().any(|secondary| secondary["name"] == name),
        "{body}"
    );

    // A partial update keeps the fields it leaves out.
    let (status, body) = app
        .send_request(
            Method::PUT,
            &format!("/secondaries/{name}"),
            Some(json!({ "enabled": false })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["secondary"]["enabled"], false);
    assert_eq!(body["secondary"]["address"], "ns2.example.net:53");

    let (status, body) = app
        .send_request(
            Method::PUT,
            &format!("/secondaries/{name}"),
            Some(json!({ "address": "[2001:db8::7]:5300" })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["secondary"]["address"], "[2001:db8::7]:5300");
    assert_eq!(body["secondary"]["enabled"], false);

    let (status, body) = app
        .send_request(
            Method::PUT,
            &format!("/secondaries/{name}"),
            Some(json!({})),
        )
        .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "INVALID_INPUT");

    let (status, body) = app
        .send_request(
            Method::PUT,
            &format!("/secondaries/{name}"),
            Some(json!({ "address": "not a host" })),
        )
        .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "INVALID_INPUT");

    let (status, _) = app
        .send_request(Method::DELETE, &format!("/secondaries/{name}"), None)
        .await;

    assert_eq!(status, StatusCode::OK);

    let (status, body) = app
        .send_request(Method::GET, &format!("/secondaries/{name}"), None)
        .await;

    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["code"], "SECONDARY_NOT_FOUND");
}

/// Verify that a secondary name must be a plain identifier and its address a host[:port].
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn secondary_rejects_a_bad_name_or_address() {
    let app = TestApp::start().await;

    for (name, address) in [
        ("ns 2", "192.0.2.7"),
        ("ns2/eu", "192.0.2.7"),
        ("ns2", ""),
        ("ns2", "192.0.2.7:port"),
        ("ns2", "192.0.2.7:0"),
    ] {
        let (status, body) = app
            .send_request(
                Method::POST,
                "/secondaries",
                Some(json!({ "name": format!("{}-{name}", app.namespace()), "address": address })),
            )
            .await;

        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{name:?} {address:?}: {body}"
        );
        assert_eq!(body["code"], "INVALID_INPUT");
    }
}

/// Verify that NOTIFY uses the configured key, accepts its signed reply and rejects another key.
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn notify_signs_requests_when_secondary_has_key() {
    let app = TestApp::start_local().await;
    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().unwrap();

    // `domain` renders a name without its root dot.
    let expected_zone_name = zone_name.to_string();

    let key = tsig::create_tsig_key(&app, "notify-key", KeyRole::Own).await;
    let signed_receiver = FakeSecondary::start(Some(&key));
    let plain_receiver = FakeSecondary::start(None);

    let (status, body) = app
        .send_request(
            Method::POST,
            "/secondaries",
            Some(json!({ "name": "signed", "address": signed_receiver.addr(), "notify_tsig_key_name": key.name })),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["secondary"]["notify_tsig_key_name"], key.name);

    let plain = app.create_secondary("plain", &plain_receiver.addr()).await;

    assert!(
        plain["secondary"]["notify_tsig_key_name"].is_null(),
        "{plain}"
    );

    // NOTIFY is sent before the request is answered (no batching window).
    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/notify?zone_name={zone_name}"),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        signed_receiver.received(),
        [ReceivedNotify {
            zone_name: expected_zone_name.clone(),
            signed: true,
            verified: true,
        }]
    );
    assert_eq!(
        plain_receiver.received(),
        [ReceivedNotify {
            zone_name: expected_zone_name.clone(),
            signed: false,
            verified: false,
        }]
    );

    // The key is in use while a secondary signs with it.
    let (status, body) = app
        .send_request(Method::DELETE, "/tsig-keys/notify-key", None)
        .await;

    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "TSIG_KEY_IN_USE");

    // Ignore unsigned BADKEY until timeout (RFC 8945, Section 5.4).
    let other = tsig::create_tsig_key(&app, "other-key", KeyRole::Own).await;
    let wrong_receiver = FakeSecondary::start(Some(&other));

    let (status, body) = app
        .send_request(
            Method::PUT,
            "/secondaries/signed",
            Some(json!({ "address": wrong_receiver.addr() })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/notify?zone_name={zone_name}"),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("NOTIFY response timeout"),
        "{body}"
    );
    assert_eq!(
        wrong_receiver.received(),
        [ReceivedNotify {
            zone_name: expected_zone_name,
            signed: true,
            verified: false,
        }]
    );

    // An empty key name sends NOTIFY unsigned again and frees the key.
    let (status, body) = app
        .send_request(
            Method::PUT,
            "/secondaries/signed",
            Some(json!({ "notify_tsig_key_name": "" })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body["secondary"]["notify_tsig_key_name"].is_null(),
        "{body}"
    );

    let (status, _) = app
        .send_request(Method::DELETE, "/tsig-keys/notify-key", None)
        .await;

    assert_eq!(status, StatusCode::OK);
}

/// Verify that resolved addresses, catalog serial and NOTIFY are reported, including the CLI failure exit status.
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn secondary_check_reports_resolution_catalog_and_notify() {
    let app = TestApp::start_local().await;

    // With no member zone the catalog serial is 1, the serial the fake serves.
    let receiver = FakeSecondary::start(None);

    app.create_secondary("fake", &receiver.addr()).await;

    // Nothing listens on port 1, so this one resolves but never answers.
    app.create_secondary("dead", "127.0.0.1:1").await;

    let (status, body) = app
        .send_request(Method::POST, "/secondaries/fake/check", None)
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["addresses"], json!([receiver.addr()]));
    assert_eq!(body["catalog_zone_name"], "catalog.bindizr");
    assert_eq!(body["catalog"]["status"], "in_sync");
    assert_eq!(body["catalog"]["visible_serial"], SERVED_SERIAL);
    assert_eq!(body["catalog_serial"], SERVED_SERIAL);
    assert!(body["notifies"][0]["error"].is_null(), "{body}");
    assert_eq!(receiver.received().len(), 1);

    let (status, body) = app
        .send_request(Method::POST, "/secondaries/dead/check", None)
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["addresses"], json!(["127.0.0.1:1"]));
    assert_eq!(body["catalog"]["status"], "unreachable");
    assert!(!body["notifies"][0]["error"].is_null(), "{body}");

    let checked = app
        .run_cli_success(&["secondary", "check", "fake"], None)
        .await;

    assert!(
        checked.contains("in sync at serial 1") && checked.contains("accepted"),
        "{checked}"
    );

    let args = ["secondary", "check", "dead"];

    let failed = app.run_cli(&args, None).await;
    common::assert_cli_failure_contains(&args, &failed, "secondary 'dead' failed the check");

    let (status, feed) = app
        .send_request(
            Method::GET,
            "/logs/activity?operation=secondary.check&order=asc",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{feed}");
    let checks: Vec<_> = feed["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["operation"] == "secondary.check")
        .map(|event| {
            (
                event["source"].as_str().unwrap(),
                event["target"]["name"].as_str().unwrap(),
                event["result"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        checks,
        [
            ("api", "fake", "succeeded"),
            ("api", "dead", "failed"),
            ("socket", "fake", "succeeded"),
            ("socket", "dead", "failed"),
        ]
    );
}
