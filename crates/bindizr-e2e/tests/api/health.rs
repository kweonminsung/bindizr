use std::time::Duration;

use reqwest::tls::Certificate;
use reqwest::{Method, StatusCode};

use crate::common::{TestApp, TestAppOptions, loopback_client, loopback_client_builder};

/// Verify that health reports healthy with database available.
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn health_reports_healthy_with_database_available() {
    let app = TestApp::start().await;

    let (status, body) = app.send_request(Method::GET, "/health", None).await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "healthy");
}

/// Verify that home reports running message.
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn home_reports_running_message() {
    let app = TestApp::start().await;

    let (status, body) = app.send_request(Method::GET, "/", None).await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["message"], "bindizr API running");
}

/// Verify that the API serves over TLS and nothing over plain HTTP.
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn api_tls_accepts_https_and_rejects_plain_http() {
    let app = TestApp::start_with_options(TestAppOptions {
        authentication_required: true,
        tls: true,
        ..Default::default()
    })
    .await;

    // The harness reached the daemon over https to get here, certificate
    // verified against the pair generated for this run.
    let (status, body) = app.send_request(Method::GET, "/health", None).await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "healthy", "{body}");

    // A bearer token must not have a plaintext path to the same port.
    let plain = loopback_client()
        .get(format!(
            "{}/health",
            app.base_url().replace("https://", "http://")
        ))
        .timeout(Duration::from_secs(5))
        .send()
        .await;

    assert!(plain.is_err(), "plain HTTP answered: {plain:?}");

    // An untrusted client is refused rather than downgraded.
    let untrusted = loopback_client()
        .get(format!("{}/health", app.base_url()))
        .timeout(Duration::from_secs(5))
        .send()
        .await;

    assert!(
        untrusted.is_err(),
        "untrusted client accepted: {untrusted:?}"
    );
}

/// Verify that `config reload` re-reads the API certificate pair, so a
/// renewed certificate serves without a restart.
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn config_reload_replaces_api_certificate() {
    let app = TestApp::start_with_options(TestAppOptions {
        tls: true,
        ..Default::default()
    })
    .await;

    let trusting = |cert: &Certificate| {
        loopback_client_builder()
            .add_root_certificate(cert.clone())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap()
    };
    let started_with = Certificate::from_der(app.tls_cert()).unwrap();

    let renewed = app.renew_test_certificate();

    let reloaded = app.run_cli_success(&["config", "reload"], None).await;

    assert!(reloaded.contains("api.tls certificate"), "{reloaded}");

    let renewed = Certificate::from_der(&renewed).unwrap();

    let response = trusting(&renewed)
        .get(format!("{}/health", app.base_url()))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    // The certificate the run started with is no longer presented.
    let stale = trusting(&started_with)
        .get(format!("{}/health", app.base_url()))
        .send()
        .await;

    assert!(
        stale.is_err(),
        "the old certificate still served: {stale:?}"
    );
}
