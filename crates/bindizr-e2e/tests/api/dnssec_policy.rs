use reqwest::{Method, StatusCode};
use serde_json::json;

use crate::common::TestApp;

/// Verify that DNSSEC policies can be created, retrieved, updated, and deleted.
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn dnssec_policy_supports_create_read_update_and_delete() {
    let app = TestApp::start().await;
    let policy_name = format!("{}-strict", app.namespace());
    for field in ["algorithm", "denial", "key_layout"] {
        let (status, body) = app
            .send_request(
                Method::POST,
                "/dnssec-policies",
                Some(json!({ "name": policy_name, (field): "unknown" })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{field}: {body}");
        assert_eq!(body["code"], "INVALID_INPUT", "{field}: {body}");
    }

    let (status, body) = app
        .send_request(
            Method::POST,
            "/dnssec-policies",
            Some(json!({
                "name": policy_name,
                "algorithm": "ed25519",
                "denial": "nsec3",
                "key_layout": "split",
                "signature_validity_days": 21,
                "signature_refresh_days": 7,
                "zsk_lifetime_days": 90
            })),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED, "{body}");
    let policy = &body["dnssec_policy"];

    assert_eq!(policy["name"], policy_name);
    assert_eq!(policy["builtin"], false);
    assert_eq!(policy["algorithm"], "ed25519");
    assert_eq!(policy["denial"], "nsec3");
    assert_eq!(policy["key_layout"], "split");
    assert_eq!(policy["signature_validity_days"], 21);
    assert_eq!(policy["signature_refresh_days"], 7);
    assert_eq!(policy["zsk_lifetime_days"], 90);

    let (status, body) = app
        .send_request(
            Method::POST,
            "/dnssec-policies",
            Some(json!({ "name": policy_name })),
        )
        .await;

    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "DNSSEC_POLICY_CONFLICT");

    let (status, body) = app
        .send_request(
            Method::GET,
            &format!("/dnssec-policies/{policy_name}"),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["dnssec_policy"]["algorithm"], "ed25519");

    // The seeded `default` policy is always listed alongside.
    let (status, body) = app
        .send_request(Method::GET, "/dnssec-policies", None)
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    let names: Vec<&str> = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|policy| policy["name"].as_str().unwrap())
        .collect();

    assert!(names.contains(&"default"), "{names:?}");
    assert!(names.contains(&policy_name.as_str()), "{names:?}");

    let (status, body) = app
        .send_request(
            Method::PUT,
            &format!("/dnssec-policies/{policy_name}"),
            Some(json!({ "signature_validity_days": 30 })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    let policy = &body["dnssec_policy"];

    assert_eq!(policy["signature_validity_days"], 30);
    assert_eq!(policy["signature_refresh_days"], 7);
    assert_eq!(policy["algorithm"], "ed25519");
    assert_eq!(policy["zsk_lifetime_days"], 90);

    // A refresh window at least as long as the validity would re-sign on
    // every scheduler pass.
    let (status, body) = app
        .send_request(
            Method::PUT,
            &format!("/dnssec-policies/{policy_name}"),
            Some(json!({ "signature_refresh_days": 30 })),
        )
        .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "INVALID_INPUT");

    let (status, _) = app
        .send_request(
            Method::DELETE,
            &format!("/dnssec-policies/{policy_name}"),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::OK);

    let (status, body) = app
        .send_request(
            Method::GET,
            &format!("/dnssec-policies/{policy_name}"),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["code"], "DNSSEC_POLICY_NOT_FOUND");

    // `default` is the by-name fallback of enable and import: editable, never deleted.
    let (status, body) = app
        .send_request(Method::DELETE, "/dnssec-policies/default", None)
        .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "INVALID_INPUT");

    let (status, body) = app
        .send_request(
            Method::PUT,
            "/dnssec-policies/default",
            Some(json!({ "signature_validity_days": 14 })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["dnssec_policy"]["name"], "default");
    assert_eq!(body["dnssec_policy"]["builtin"], true);
}

/// Verify that API policy writes reject a positive ZSK lifetime for CSK policies.
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn dnssec_policy_writes_reject_positive_zsk_lifetime_for_csk() {
    let app = TestApp::start().await;
    let name = format!("{}-combined", app.namespace());
    let policies = "/dnssec-policies";
    let path = format!("{policies}/{name}");
    let (status, body) = app
        .send_request(
            Method::POST,
            policies,
            Some(json!({ "name": name, "zsk_lifetime_days": 30 })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "INVALID_INPUT");

    let (status, body) = app
        .send_request(
            Method::POST,
            policies,
            Some(json!({ "name": name, "zsk_lifetime_days": 0 })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["dnssec_policy"]["key_layout"], "csk");
    assert_eq!(body["dnssec_policy"]["zsk_lifetime_days"], 0);

    let (status, body) = app
        .send_request(
            Method::PUT,
            &path,
            Some(json!({ "zsk_lifetime_days": 30, "signature_validity_days": 21 })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "INVALID_INPUT");

    let (status, body) = app
        .send_request(Method::PUT, &path, Some(json!({ "zsk_lifetime_days": 0 })))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["dnssec_policy"]["signature_validity_days"], 14);
    assert_eq!(body["dnssec_policy"]["zsk_lifetime_days"], 0);
}

/// Verify that an assigned DNSSEC policy becomes deletable after DNSSEC is disabled.
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn dnssec_policy_rejects_deletion_when_in_use() {
    let app = TestApp::start().await;
    let policy_name = format!("{}-in-use", app.namespace());

    let (status, _) = app
        .send_request(
            Method::POST,
            "/dnssec-policies",
            Some(json!({ "name": policy_name })),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED);

    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().unwrap();
    app.configure_parent_nameservers(zone_name, &["127.0.0.1:9"])
        .await;

    // A missing policy cannot establish the zone's signing configuration.
    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/dnssec"),
            Some(json!({ "policy_name": format!("{}-missing", app.namespace()) })),
        )
        .await;

    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["code"], "DNSSEC_POLICY_NOT_FOUND");

    // Once the zone uses the policy, deletion must respect that reference.
    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/dnssec"),
            Some(json!({ "policy_name": policy_name })),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["policy"]["name"], policy_name);

    let (status, body) = app
        .send_request(
            Method::DELETE,
            &format!("/dnssec-policies/{policy_name}"),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "DNSSEC_POLICY_IN_USE");

    // Release the zone's policy reference by disabling DNSSEC, then delete the policy.
    let (status, _) = app
        .send_request(
            Method::DELETE,
            &format!("/zones/{zone_name}/dnssec?skip_ds_check=true"),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::OK);

    let (status, _) = app
        .send_request(
            Method::DELETE,
            &format!("/dnssec-policies/{policy_name}"),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::OK);
}

/// Verify that zone moves between policies and rolls algorithm.
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn zone_moves_between_policies_and_rolls_algorithm() {
    let app = TestApp::start().await;
    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().unwrap();

    app.configure_parent_nameservers(zone_name, &["127.0.0.1:9"])
        .await;

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/dnssec"),
            Some(json!({})),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED, "{body}");
    let base_serial = body["serial"].as_i64().unwrap();

    // A policy differing only in algorithm: the move double-signs the zone
    // through an algorithm rollover (RFC 6840, Section 5.11).
    let ed25519_policy_name = format!("{}-ed25519", app.namespace());

    let (status, _) = app
        .send_request(
            Method::POST,
            "/dnssec-policies",
            Some(json!({ "name": ed25519_policy_name, "algorithm": "ed25519" })),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED);

    let (status, body) = app
        .send_request(
            Method::PUT,
            &format!("/zones/{zone_name}/dnssec"),
            Some(json!({ "policy_name": ed25519_policy_name })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    let dnssec = &body;

    assert_eq!(dnssec["policy"]["name"], ed25519_policy_name);
    let keys = dnssec["keys"].as_array().unwrap();

    assert_eq!(keys.len(), 2);
    let published = keys.iter().find(|key| key["state"] == "published").unwrap();

    assert_eq!(published["algorithm"], "ed25519");
    let active = keys.iter().find(|key| key["state"] == "active").unwrap();

    assert_eq!(active["algorithm"], "ecdsap256sha256");
    assert_eq!(dnssec["serial"], base_serial + 1);

    // Moving to the same policy is a no-op that reports the current state.
    let (status, body) = app
        .send_request(
            Method::PUT,
            &format!("/zones/{zone_name}/dnssec"),
            Some(json!({ "policy_name": ed25519_policy_name })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["serial"], base_serial + 1);
}

/// Verify that zone moves between denial chains without going insecure.
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn zone_moves_between_denial_chains_without_going_insecure() {
    let app = TestApp::start().await;
    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().unwrap();

    let nsec_policy_name = format!("{}-nsec", app.namespace());

    let (status, _) = app
        .send_request(
            Method::POST,
            "/dnssec-policies",
            Some(json!({ "name": nsec_policy_name, "denial": "nsec" })),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED);

    app.configure_parent_nameservers(zone_name, &["127.0.0.1:9"])
        .await;

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/dnssec"),
            Some(json!({ "policy_name": nsec_policy_name })),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED, "{body}");
    let mut serial = body["serial"].as_i64().unwrap();

    let denial_types = async |app: &TestApp| -> Vec<String> {
        let (status, body) = app
            .send_request(
                Method::GET,
                &format!("/records?zone_name={zone_name}&include_dnssec=true&limit=1000"),
                None,
            )
            .await;

        assert_eq!(status, StatusCode::OK, "{body}");
        let mut types: Vec<String> = body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|record| record["type"].as_str().unwrap().to_string())
            .filter(|record_type| record_type.starts_with("NSEC"))
            .collect();
        types.sort();
        types.dedup();

        types
    };

    assert_eq!(denial_types(&app).await, ["NSEC"]);

    // The zone signs with ECDSA P-256, which is NSEC3-capable (RFC 5155,
    // Section 2), so the chain is replaced under one serial with no key roll.
    let nsec3_policy_name = format!("{}-nsec3", app.namespace());

    let (status, _) = app
        .send_request(
            Method::POST,
            "/dnssec-policies",
            Some(json!({ "name": nsec3_policy_name, "denial": "nsec3" })),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED);

    let (status, body) = app
        .send_request(
            Method::PUT,
            &format!("/zones/{zone_name}/dnssec"),
            Some(json!({ "policy_name": nsec3_policy_name })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["keys"].as_array().unwrap().len(), 1);
    assert_eq!(body["serial"], serial + 1);
    serial += 1;

    assert_eq!(denial_types(&app).await, ["NSEC3", "NSEC3PARAM"]);

    // And back: neither direction needs a key roll.
    let (status, body) = app
        .send_request(
            Method::PUT,
            &format!("/zones/{zone_name}/dnssec"),
            Some(json!({ "policy_name": nsec_policy_name })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["serial"], serial + 1);
    assert_eq!(denial_types(&app).await, ["NSEC"]);
}
