//! Parent DS checks gate DNSSEC disable and key promotion.

use std::net::UdpSocket;

use domain::base::iana::{Class, OptRcode};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

use crate::common::TestApp;
use crate::common::dns::{DsRecord, FakeParent};

/// Return a `host:port` nothing listens on, standing in for an unreachable parent.
fn closed_parent_addr() -> String {
    let socket = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    socket.local_addr().unwrap().to_string()
}

/// Verify that invalid parent response codes or classes cannot remove DNSSEC state.
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn dnssec_disable_rejects_invalid_parent_responses_without_changes() {
    let app = TestApp::start_local().await;
    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().unwrap();
    let parent = FakeParent::start();

    app.configure_parent_nameservers(zone_name, &[&parent.addr()])
        .await;

    let (status, _) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/dnssec"),
            Some(json!({})),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED);

    let (_, before) = app
        .send_request(Method::GET, &format!("/zones/{zone_name}/dnssec"), None)
        .await;
    let (_, versions_before) = app
        .send_request(Method::GET, &format!("/zones/{zone_name}/versions"), None)
        .await;
    let base_serial = app.read_zone_serial(zone_name).await;

    for (rcode, class) in [
        (OptRcode::BADVERS, Class::IN),
        (OptRcode::NOERROR, Class::CH),
    ] {
        parent.set_response(rcode, class);

        for method in [Method::POST, Method::DELETE] {
            let path = if method == Method::POST {
                format!("/zones/{zone_name}/dnssec/check-ds")
            } else {
                format!("/zones/{zone_name}/dnssec")
            };

            let (status, body) = app.send_request(method, &path, None).await;

            assert_eq!(status, StatusCode::CONFLICT, "{rcode}/{class}: {body}");
            assert_eq!(body["code"], "DNSSEC_DS_UNVERIFIED", "{body}");
        }

        let (_, after) = app
            .send_request(Method::GET, &format!("/zones/{zone_name}/dnssec"), None)
            .await;

        assert_eq!(after, before);
        assert_eq!(app.read_zone_serial(zone_name).await, base_serial);

        let (_, versions_after) = app
            .send_request(Method::GET, &format!("/zones/{zone_name}/versions"), None)
            .await;

        assert_eq!(versions_after, versions_before);
    }

    // A matching digest still belongs to its record class.
    let key_tag = u16::try_from(before["keys"][0]["key_tag"].as_u64().unwrap()).unwrap();
    parent.set_ds(vec![DsRecord::from_status(&before, key_tag, 300)]);

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/dnssec/check-ds"),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "DNSSEC_DS_UNVERIFIED");

    parent.set_ds(Vec::new());
    parent.set_response(OptRcode::NOERROR, Class::IN);

    let (status, _) = app
        .send_request(Method::DELETE, &format!("/zones/{zone_name}/dnssec"), None)
        .await;

    assert_eq!(status, StatusCode::OK);
}

/// Verify that skipping holddown still requires a parent DS check.
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn dnssec_rollover_advance_checks_the_parent_even_when_the_holddown_is_skipped() {
    let app = TestApp::start_local().await;

    let parent = FakeParent::start();

    // A short TTL lets the test reach rollover promotion.
    let zone_name = app.zone_name("advance.example");

    let (status, _) = app
        .send_request(
            Method::POST,
            "/zones",
            Some(json!({
                "name": zone_name,
                "mname": format!("ns1.{zone_name}"),
                "rname": "admin@example.com",
                "default_ttl": 60
            })),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED);
    let zone_name = zone_name.as_str();

    app.configure_parent_nameservers(zone_name, &[&parent.addr()])
        .await;

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/dnssec"),
            Some(json!({})),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED, "{body}");
    let old_key_tag = u16::try_from(body["keys"][0]["key_tag"].as_u64().unwrap()).unwrap();
    parent.set_ds(vec![DsRecord::from_status(&body, old_key_tag, 60)]);

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/dnssec/rollover"),
            Some(json!({})),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    let new_key_tag = u16::try_from(
        body["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|key| key["state"] == "published")
            .unwrap()["key_tag"]
            .as_u64()
            .unwrap(),
    )
    .unwrap();

    // The parent still serves only the old DS: the new key must not sign yet.
    let (status, _) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/dnssec/rollover/advance"),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/dnssec/rollover/advance?skip_holddown=true"),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "DNSSEC_DS_NOT_PUBLISHED");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains(&new_key_tag.to_string()),
        "{body}"
    );

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/dnssec/check-ds"),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    let delegation_keys = body["delegation"]["keys"].as_array().unwrap();
    let delegation_key = |tag: u16| {
        delegation_keys
            .iter()
            .find(|key| key["key_tag"] == tag)
            .unwrap_or_else(|| panic!("no key tag {tag} in {delegation_keys:?}"))
    };

    assert_eq!(delegation_key(old_key_tag)["ds_published"], true);
    assert_eq!(delegation_key(new_key_tag)["ds_published"], false);
    assert!(
        delegation_key(new_key_tag)["eligible_at"].is_string(),
        "{body}"
    );

    parent.set_ds(vec![
        DsRecord::from_status(&body, old_key_tag, 60),
        DsRecord::from_status(&body, new_key_tag, 60),
    ]);

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/dnssec/rollover/advance?skip_holddown=true"),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    let keys = body["keys"].as_array().unwrap();
    let key_by_tag = |tag: u16| {
        keys.iter()
            .find(|key| key["key_tag"] == tag)
            .unwrap_or_else(|| panic!("no key tag {tag} in {keys:?}"))
    };

    assert_eq!(key_by_tag(new_key_tag)["state"], "active");
    assert_eq!(key_by_tag(old_key_tag)["state"], "retired");
}

/// Verify that DNSSEC disable waits for the parent to drop the DS.
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn dnssec_disable_waits_for_the_parent_to_drop_the_ds() {
    let app = TestApp::start_local().await;

    let parent = FakeParent::start();

    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().unwrap();

    app.configure_parent_nameservers(zone_name, &[&parent.addr()])
        .await;

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/dnssec"),
            Some(json!({})),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["parent_ns_addrs"], json!([parent.addr()]));
    assert!(body["delegation"].is_null(), "{body}");
    let key_tag = u16::try_from(body["keys"][0]["key_tag"].as_u64().unwrap()).unwrap();
    parent.set_ds(vec![DsRecord::from_status(&body, key_tag, 3600)]);

    // Removing signatures while the parent has DS would make the zone bogus.
    let (status, body) = app
        .send_request(Method::DELETE, &format!("/zones/{zone_name}/dnssec"), None)
        .await;

    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "DNSSEC_DS_PUBLISHED");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains(&key_tag.to_string()),
        "{body}"
    );

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/dnssec/check-ds"),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    let delegation = &body["delegation"];

    assert_eq!(delegation["ds_state"], "published");
    assert_eq!(delegation["ds_key_tags"], json!([key_tag]));
    assert_eq!(delegation["ds_ttl"], 3600);
    assert_eq!(delegation["parent_ns_addrs"], json!([parent.addr()]));
    let key_id = body["keys"][0]["id"].clone();

    assert_eq!(
        delegation["keys"],
        json!([{ "id": key_id, "key_tag": key_tag, "role": "csk", "state": "active", "ds_published": true, "ds_digest_unsupported": false, "eligible_at": null }])
    );

    // A status read asks no one; only the check does.
    let (status, body) = app
        .send_request(Method::GET, &format!("/zones/{zone_name}/dnssec"), None)
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["delegation"].is_null(), "{body}");

    parent.set_ds(Vec::new());

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/dnssec/check-ds"),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["delegation"]["ds_state"], "hidden");
    assert_eq!(body["delegation"]["ds_key_tags"], json!([]));
    assert!(body["delegation"]["ds_ttl"].is_null(), "{body}");
    assert_eq!(body["delegation"]["keys"][0]["ds_published"], false);

    let (status, activity) = app
        .send_request(
            Method::GET,
            &format!("/logs/activity?operation=dnssec.check_ds&zone_name={zone_name}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    assert_eq!(activity["pagination"]["total"], 2, "{activity}");
    assert_eq!(activity["items"][0]["result"], "succeeded", "{activity}");

    let (status, _) = app
        .send_request(Method::DELETE, &format!("/zones/{zone_name}/dnssec"), None)
        .await;

    assert_eq!(status, StatusCode::OK);

    let (status, body) = app
        .send_request(Method::GET, &format!("/zones/{zone_name}/dnssec"), None)
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["enabled"], false);
}

/// Verify that DNSSEC disable is refused until the parent can be asked.
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn dnssec_disable_rejects_unreachable_parent() {
    let app = TestApp::start_local().await;
    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().unwrap();

    app.configure_parent_nameservers(zone_name, &[&closed_parent_addr()])
        .await;

    let (status, _) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/dnssec"),
            Some(json!({})),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED);

    // A parent that does not answer may still serve the DS.
    let (status, body) = app
        .send_request(Method::DELETE, &format!("/zones/{zone_name}/dnssec"), None)
        .await;

    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "DNSSEC_DS_UNVERIFIED");

    // Policy updates require a policy name.
    let (status, body) = app
        .send_request(
            Method::PUT,
            &format!("/zones/{zone_name}/dnssec"),
            Some(json!({})),
        )
        .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "INVALID_JSON_BODY");

    let parent = FakeParent::start();
    let serial = app.read_zone_serial(zone_name).await;

    let (status, body) = app
        .send_request(
            Method::PUT,
            &format!("/zones/{zone_name}"),
            // Entries are trimmed and empty ones dropped.
            Some(json!({ "parent_ns_addrs": [format!(" {} ", parent.addr()), ""] })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["zone"]["serial"], serial);
    let (status, body) = app
        .send_request(Method::GET, &format!("/zones/{zone_name}/dnssec"), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["parent_ns_addrs"], json!([parent.addr()]));

    // An empty list would leave no server to ask.
    let (status, body) = app
        .send_request(
            Method::PUT,
            &format!("/zones/{zone_name}"),
            Some(json!({ "parent_ns_addrs": [] })),
        )
        .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "INVALID_INPUT");

    let (status, _) = app
        .send_request(Method::DELETE, &format!("/zones/{zone_name}/dnssec"), None)
        .await;

    assert_eq!(status, StatusCode::OK);

    let zone_name = app.zone_name("dnssec-skip.example");

    app.create_named_zone(&zone_name).await;

    app.configure_parent_nameservers(&zone_name, &[&closed_parent_addr()])
        .await;

    let (status, _) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/dnssec"),
            Some(json!({})),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED);

    let (status, _) = app
        .send_request(
            Method::DELETE,
            &format!("/zones/{zone_name}/dnssec?skip_ds_check=true"),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::OK);
}

/// Verify that every parent must serve the exact DS before key promotion.
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn dnssec_rollover_advance_requires_the_exact_ds_on_every_parent_server() {
    let app = TestApp::start_local().await;

    let first_parent = FakeParent::start();
    let second_parent = FakeParent::start();
    let zone_name = app.zone_name("advance-servers.example");

    let (status, _) = app
        .send_request(
            Method::POST,
            "/zones",
            Some(json!({
                "name": zone_name,
                "mname": format!("ns1.{zone_name}"),
                "rname": "admin@example.com",
                "default_ttl": 60
            })),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED);
    let zone_name = zone_name.as_str();

    let parent_ns_addrs = [first_parent.addr(), second_parent.addr()];

    app.configure_parent_nameservers(zone_name, &[&parent_ns_addrs[0], &parent_ns_addrs[1]])
        .await;

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/dnssec"),
            Some(json!({})),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED, "{body}");
    let old_key_tag = u16::try_from(body["keys"][0]["key_tag"].as_u64().unwrap()).unwrap();
    let old_ds = DsRecord::from_status(&body, old_key_tag, 60);
    first_parent.set_ds(vec![old_ds.clone()]);
    second_parent.set_ds(vec![old_ds.clone()]);

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/dnssec/rollover"),
            Some(json!({})),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    let new_key_tag = u16::try_from(
        body["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|key| key["state"] == "published")
            .unwrap()["key_tag"]
            .as_u64()
            .unwrap(),
    )
    .unwrap();
    let new_ds = DsRecord::from_status(&body, new_key_tag, 60);

    let advance_path = format!("/zones/{zone_name}/dnssec/rollover/advance?skip_holddown=true");
    let new_key_published = |body: &Value| {
        body["delegation"]["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|key| key["key_tag"] == new_key_tag)
            .unwrap()["ds_published"]
            .clone()
    };

    // A DS with the new key's tag but another digest is another key's DS.
    first_parent.set_ds(vec![old_ds.clone(), new_ds.clone().with_wrong_digest()]);
    second_parent.set_ds(vec![old_ds.clone(), new_ds.clone().with_wrong_digest()]);

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/dnssec/check-ds"),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(new_key_published(&body), false, "{body}");

    let (status, body) = app.send_request(Method::POST, &advance_path, None).await;

    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "DNSSEC_DS_NOT_PUBLISHED");

    // One parent server lagging behind the other still blocks promotion.
    first_parent.set_ds(vec![old_ds.clone(), new_ds.clone()]);
    second_parent.set_ds(vec![old_ds.clone()]);

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/dnssec/check-ds"),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["delegation"]["ds_state"], "published");
    assert_eq!(new_key_published(&body), false, "{body}");

    let (status, body) = app.send_request(Method::POST, &advance_path, None).await;

    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "DNSSEC_DS_NOT_PUBLISHED");

    second_parent.set_ds(vec![old_ds, new_ds]);

    let (status, body) = app.send_request(Method::POST, &advance_path, None).await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body["keys"]
            .as_array()
            .unwrap()
            .iter()
            .any(|key| key["key_tag"] == new_key_tag && key["state"] == "active"),
        "{body}"
    );
}

/// Verify that SHA-1 DS records computed by a parent are accepted.
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn dnssec_rollover_advance_accepts_the_sha1_ds_a_parent_computed_itself() {
    let app = TestApp::start_local().await;

    let parent = FakeParent::start();
    let zone_name = app.zone_name("advance-sha1.example");

    let (status, _) = app
        .send_request(
            Method::POST,
            "/zones",
            Some(json!({
                "name": zone_name,
                "mname": format!("ns1.{zone_name}"),
                "rname": "admin@example.com",
                "default_ttl": 60
            })),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED);
    let zone_name = zone_name.as_str();

    app.configure_parent_nameservers(zone_name, &[&parent.addr()])
        .await;

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/dnssec"),
            Some(json!({})),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED, "{body}");
    let old_key_tag = u16::try_from(body["keys"][0]["key_tag"].as_u64().unwrap()).unwrap();
    let old_ds = DsRecord::from_status(&body, old_key_tag, 60);
    parent.set_ds(vec![old_ds.clone()]);

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/dnssec/rollover"),
            Some(json!({})),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    let new_key_tag = u16::try_from(
        body["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|key| key["state"] == "published")
            .unwrap()["key_tag"]
            .as_u64()
            .unwrap(),
    )
    .unwrap();

    // Serve a parent-computed SHA-1 DS, which status never renders.
    let new_ds = DsRecord::sha1_from_status(&body, zone_name, new_key_tag, 60);
    parent.set_ds(vec![old_ds, new_ds]);

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/dnssec/check-ds"),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["delegation"]["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|key| key["key_tag"] == new_key_tag)
            .unwrap()["ds_published"],
        true,
        "{body}"
    );

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/dnssec/rollover/advance?skip_holddown=true"),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body["keys"]
            .as_array()
            .unwrap()
            .iter()
            .any(|key| key["key_tag"] == new_key_tag && key["state"] == "active"),
        "{body}"
    );
}

/// Verify that unsupported parent digests remain distinct from missing DS.
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn dnssec_rollover_advance_separates_an_unverifiable_digest_type_from_a_missing_ds() {
    let app = TestApp::start_local().await;

    let parent = FakeParent::start();
    let zone_name = app.zone_name("advance-digest.example");

    let (status, _) = app
        .send_request(
            Method::POST,
            "/zones",
            Some(json!({
                "name": zone_name,
                "mname": format!("ns1.{zone_name}"),
                "rname": "admin@example.com",
                "default_ttl": 60
            })),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED);
    let zone_name = zone_name.as_str();

    app.configure_parent_nameservers(zone_name, &[&parent.addr()])
        .await;

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/dnssec"),
            Some(json!({})),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED, "{body}");
    let old_key_tag = u16::try_from(body["keys"][0]["key_tag"].as_u64().unwrap()).unwrap();
    let old_ds = DsRecord::from_status(&body, old_key_tag, 60);
    parent.set_ds(vec![old_ds.clone()]);

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/dnssec/rollover"),
            Some(json!({})),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    let new_key_tag = u16::try_from(
        body["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|key| key["state"] == "published")
            .unwrap()["key_tag"]
            .as_u64()
            .unwrap(),
    )
    .unwrap();

    // Digest type 3 is GOST R 34.11-94; bindizr cannot verify a match.
    let new_ds = DsRecord::from_status(&body, new_key_tag, 60).with_digest_type(3);
    parent.set_ds(vec![old_ds, new_ds]);

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/dnssec/check-ds"),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    let key = body["delegation"]["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|key| key["key_tag"] == new_key_tag)
        .unwrap()
        .clone();

    assert_eq!(key["ds_published"], false, "{body}");
    assert_eq!(key["ds_digest_unsupported"], true, "{body}");

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/dnssec/rollover/advance?skip_holddown=true"),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "DNSSEC_DS_UNVERIFIED", "{body}");
}

/// Verify that one unverifiable parent digest makes the DS check fail.
#[tokio::test]
#[serial_test::serial(bindizr_e2e)]
async fn dnssec_check_ds_reports_an_unverifiable_digest_at_any_one_parent_server() {
    let app = TestApp::start_local().await;

    let first_parent = FakeParent::start();
    let second_parent = FakeParent::start();
    let zone_name = app.zone_name("ds-digest-servers.example");

    let (status, _) = app
        .send_request(
            Method::POST,
            "/zones",
            Some(json!({
                "name": zone_name,
                "mname": format!("ns1.{zone_name}"),
                "rname": "admin@example.com",
                "default_ttl": 60
            })),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED);
    let zone_name = zone_name.as_str();

    let parent_ns_addrs = [first_parent.addr(), second_parent.addr()];

    app.configure_parent_nameservers(zone_name, &[&parent_ns_addrs[0], &parent_ns_addrs[1]])
        .await;

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/dnssec"),
            Some(json!({})),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED, "{body}");
    let key_tag = u16::try_from(body["keys"][0]["key_tag"].as_u64().unwrap()).unwrap();
    let ds = DsRecord::from_status(&body, key_tag, 60);

    // Keep each parent's result so a verifiable digest cannot mask an unsupported one.
    first_parent.set_ds(vec![ds.clone()]);
    second_parent.set_ds(vec![ds.with_digest_type(3)]);

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/dnssec/check-ds"),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    let key = body["delegation"]["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|key| key["key_tag"] == key_tag)
        .unwrap()
        .clone();

    assert_eq!(key["ds_published"], false, "{body}");
    assert_eq!(key["ds_digest_unsupported"], true, "{body}");
}
