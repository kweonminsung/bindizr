use crate::common;
use crate::common::TestApp;

/// Verify that the CLI rolls DNSSEC keys over with NSEC3.
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn zone_dnssec_rolls_nsec3_keys() {
    let app = TestApp::start().await;
    let zone_name = app.zone_name("dnssec-roll-cli.example");

    app.create_zone_cli(&zone_name, "3600").await;

    let policy_name = format!("{}-nsec3", app.namespace());

    app.run_cli_success(
        &[
            "dnssec",
            "policy",
            "create",
            &policy_name,
            "--denial",
            "nsec3",
        ],
        None,
    )
    .await;
    app.run_cli_success(
        &[
            "zone",
            "update",
            &zone_name,
            "--parent-ns-addrs",
            "127.0.0.1:9",
        ],
        None,
    )
    .await;

    let enabled = app
        .run_cli_success(
            &["dnssec", "enable", &zone_name, "--policy", &policy_name],
            None,
        )
        .await;

    assert!(enabled.contains("NSEC3 denial"), "{enabled}");

    let started = app
        .run_cli_success(&["dnssec", "rollover", "start", &zone_name], None)
        .await;

    // The pre-published replacement key joins the key table.
    assert!(started.contains("published"), "{started}");

    let status = app
        .run_cli_success(&["dnssec", "status", &zone_name], None)
        .await;

    assert!(status.contains("NSEC3 denial"));
    assert!(status.contains("published"), "{status}");
    assert!(status.contains("active"), "{status}");

    // The API test covers the far side of the hold-down wait;
    // `--skip-ds-check` skips only the parent check, never the hold-down.
    let refused = app
        .run_cli(&["dnssec", "rollover", "advance", &zone_name], None)
        .await;

    assert!(!refused.status.success());

    let args = [
        "dnssec",
        "rollover",
        "advance",
        &zone_name,
        "--skip-ds-check",
    ];

    let refused = app.run_cli(&args, None).await;
    common::assert_cli_failure_contains(&args, &refused, "must stay published");

    // No parent stands in, so both skips promote at once.
    let promoted = app
        .run_cli_success(
            &[
                "dnssec",
                "rollover",
                "advance",
                &zone_name,
                "--skip-ds-check",
                "--skip-holddown",
            ],
            None,
        )
        .await;

    assert!(promoted.contains("retired"), "{promoted}");
    assert!(!promoted.contains("published"), "{promoted}");
}
