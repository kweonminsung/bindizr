use serde_json::Value;

use crate::common::{TestApp, assert_cli_failure_contains};

/// Verify that the CLI notifies all enabled zones or one named zone.
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn notify_supports_all_zones_and_one_zone() {
    let app = TestApp::start().await;
    let zone_name = app.zone_name("cli-notify.example");

    app.create_zone_cli(&zone_name, "3600").await;

    // No zone name means all enabled zones.
    let all = app.run_cli_success(&["notify"], None).await;

    assert!(
        all.contains("NOTIFY sent successfully for all enabled zones"),
        "{all}"
    );

    let one = app
        .run_cli_success(&["notify", "--zone", &zone_name, "--bump-serial"], None)
        .await;

    assert!(
        one.contains(&format!(
            "NOTIFY sent successfully for zone: {zone_name} (serial bumped)"
        )),
        "{one}"
    );

    let notified = app
        .run_cli_success(
            &[
                "notify",
                "--zone",
                "catalog.bindizr",
                "--bump-serial",
                "--output",
                "json",
            ],
            None,
        )
        .await;
    let notified: Value = serde_json::from_str(&notified).expect("CLI did not return valid JSON");

    assert_eq!(
        notified["message"],
        "NOTIFY sent successfully for zone: catalog.bindizr"
    );
}

/// Verify that targeted NOTIFY requires a zone and preserves its serial.
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn notify_validates_secondary_selection() {
    let app = TestApp::start_local().await;
    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().unwrap();
    app.create_secondary("ns2", "192.0.2.11").await;

    for (args, diagnostic) in [
        (vec!["notify", "--secondary", "ns2"], "--zone <ZONE_NAME>"),
        (
            vec![
                "notify",
                "--zone",
                zone_name,
                "--secondary",
                "ns2",
                "--bump-serial",
            ],
            "cannot be used with",
        ),
    ] {
        let output = app.run_cli(&args, None).await;
        assert_cli_failure_contains(&args, &output, diagnostic);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
    }

    let args = ["notify", "--zone", zone_name, "--secondary", "ns2"];
    let output = app.run_cli(&args, None).await;
    assert_cli_failure_contains(&args, &output, "no open synchronization incident");
}
