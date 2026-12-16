use super::*;

/// Verify that direct, alternate and nested test-app Debug output redacts bearer tokens.
#[test]
fn test_app_redacts_bearer_token_in_direct_and_nested_debug() {
    let process = TestProcess::spawn(Command::new("/bin/sh").args(["-c", "exit 0"])).unwrap();
    let mut app = TestApp {
        runtime: TestRuntime::Local {
            _process: process,
            temp_dir: tempfile::tempdir().unwrap(),
        },
        client: loopback_client(),
        base_url: "http://127.0.0.1:3000".to_string(),
        dns_port: Some(5300),
        dns_tls_port: None,
        tls_cert: None,
        namespace: "debug-fixture".to_string(),
        auth_token: None,
    };
    assert!(format!("{app:?}").contains("auth_token: None"));
    app.set_auth_token("dummy-api-token-for-debug".to_string());

    for (label, output) in [
        ("direct", format!("{app:?}")),
        ("alternate", format!("{app:#?}")),
        ("nested", format!("{:?}", Some(&app))),
        ("nested alternate", format!("{:#?}", Some(&app))),
    ] {
        assert!(output.contains("debug-fixture"), "{label}: {output}");
        assert!(output.contains("[REDACTED]"), "{label}: {output}");
        assert!(
            !output.contains("dummy-api-token-for-debug"),
            "{label}: {output}"
        );
    }
}
