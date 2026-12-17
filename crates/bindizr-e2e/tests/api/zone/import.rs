use std::net::{Ipv4Addr, TcpListener};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use std::{io, iter, thread};

use domain::base::iana::Rtype;
use domain::base::{Message, MessageBuilder, Serial, Ttl};
use domain::rdata::{A, Cname, Dname, Ns, Ptr, Soa, Txt};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use tokio::net::UdpSocket;
use tokio::time;

use crate::api::zone;
use crate::common;
use crate::common::{TestApp, TestAppOptions, dns};

/// Populate a zone with records before testing an import.
async fn seed_records(app: &TestApp, zone_name: &str, records: Value) {
    let (status, _) = app
        .send_request(
            Method::POST,
            "/records/bulk",
            Some(json!({ "zone_name": zone_name, "records": records })),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED);
}

/// Verify that root targets import and malformed replacements are rejected atomically.
#[tokio::test]
async fn zone_import_preserves_root_targets_and_rejects_malformed_names_atomically() {
    let app = TestApp::start_local().await;
    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().unwrap();
    let content = "ns IN NS .\ncname IN CNAME .\nptr IN PTR .\ndname IN DNAME .\n";

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({ "content": content })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["summary"]["added"], 4);

    let sets = dns::fetch_exported_record_sets(&app, zone_name).await;

    for (owner, rtype) in [
        ("ns", Rtype::NS),
        ("cname", Rtype::CNAME),
        ("ptr", Rtype::PTR),
        ("dname", Rtype::DNAME),
    ] {
        assert_eq!(
            sets[&(format!("{owner}.{zone_name}."), rtype)],
            [vec![0]],
            "owner={owner}, rtype={rtype}"
        );
    }

    let before = app.list_records(zone_name).await;
    let base_serial = app.read_zone_serial(zone_name).await;
    let (status, versions) = app
        .send_request(
            Method::GET,
            &format!("/zones/{zone_name}/versions?include_signer_only_versions=true"),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{versions}");

    for record_type in ["NS", "CNAME", "PTR", "DNAME"] {
        for dry_run in [true, false] {
            let content = format!("valid IN A 192.0.2.1\nbad IN {record_type} ..\n");

            let (status, body) = app
                .send_request(
                    Method::POST,
                    &format!("/zones/{zone_name}/import"),
                    Some(json!({ "content": content, "mode": "replace", "dry_run": dry_run })),
                )
                .await;

            assert_eq!(
                status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "record_type={record_type}, dry_run={dry_run}: {body}"
            );
            assert_eq!(
                body["applied"], false,
                "record_type={record_type}, dry_run={dry_run}: {body}"
            );
            assert!(
                !body["errors"].as_array().unwrap().is_empty(),
                "record_type={record_type}, dry_run={dry_run}: {body}"
            );
            assert_eq!(
                app.list_records(zone_name).await,
                before,
                "record_type={record_type}, dry_run={dry_run}: {body}"
            );
            assert_eq!(
                app.read_zone_serial(zone_name).await,
                base_serial,
                "record_type={record_type}, dry_run={dry_run}: {body}"
            );
        }
    }

    let (status, after) = app
        .send_request(
            Method::GET,
            &format!("/zones/{zone_name}/versions?include_signer_only_versions=true"),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{after}");
    assert_eq!(after, versions);
}

/// Verify that an import counts TTL replacements separately from deletions in preview and apply.
#[tokio::test]
async fn zone_import_separates_ttl_updates_from_deletes() {
    let app = TestApp::start_local().await;
    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().unwrap();
    seed_records(
        &app,
        zone_name,
        json!([
            { "name": "www", "type": "A", "value": "192.0.2.1", "ttl": 300 },
            { "name": "obsolete", "type": "A", "value": "192.0.2.2", "ttl": 300 }
        ]),
    )
    .await;
    let serial = app.read_zone_serial(zone_name).await;
    let content = format!("@ IN NS ns1.{zone_name}.\nwww 600 IN A 192.0.2.1\n");

    for dry_run in [true, false] {
        let (status, body) = app
            .send_request(
                Method::POST,
                &format!("/zones/{zone_name}/import"),
                Some(json!({ "content": content, "mode": "replace", "dry_run": dry_run })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "dry_run={dry_run}: {body}");
        assert_eq!(body["applied"], !dry_run, "dry_run={dry_run}: {body}");
        assert_eq!(body["summary"]["added"], 0, "dry_run={dry_run}: {body}");
        assert_eq!(
            body["summary"]["deleted"], 1,
            "dry_run={dry_run}: TTL replacement is an update, not a second deletion: {body}"
        );
        assert_eq!(body["summary"]["updated"], 1, "dry_run={dry_run}: {body}");
        assert_eq!(body["summary"]["unchanged"], 1, "dry_run={dry_run}: {body}");
        assert_eq!(
            app.read_zone_serial(zone_name).await,
            if dry_run {
                serial
            } else {
                serial + 1
            },
            "dry_run={dry_run}: {body}"
        );
        if dry_run {
            assert_eq!(
                body["diff"]["summary"],
                json!({ "added": 0, "removed": 1, "changed": 1 }),
                "{body}"
            );
        }
    }

    let (status, body) = app
        .send_request(
            Method::GET,
            &format!("/records?zone_name={zone_name}&type=A"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let records = body["items"].as_array().unwrap();
    assert_eq!(records.len(), 1, "{body}");
    assert_eq!(records[0]["name"], format!("www.{zone_name}."));
    assert_eq!(records[0]["ttl"], 600);
}

/// Verify that zone-file import previews match the applied changes.
#[tokio::test]
async fn zone_import_previews_zone_file_before_apply() {
    let app = TestApp::start().await;
    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().unwrap();

    let content = "www IN A 192.0.2.10\nmail IN A 192.0.2.11\nftp IN CNAME www\n";

    // Dry run: reports the plan without applying it.
    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({ "content": content, "dry_run": true })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["applied"], false);
    assert_eq!(body["dry_run"], true);
    assert_eq!(body["summary"]["added"], 3);
    assert!(body["errors"].as_array().unwrap().is_empty());

    // Nothing applied yet.
    let (_, body) = app
        .send_request(
            Method::GET,
            &format!("/records?zone_name={zone_name}"),
            None,
        )
        .await;
    let before = body["items"].as_array().unwrap().len();

    // Real apply.
    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({ "content": content })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["applied"], true);
    assert_eq!(body["summary"]["added"], 3);

    let (_, body) = app
        .send_request(
            Method::GET,
            &format!("/records?zone_name={zone_name}"),
            None,
        )
        .await;

    assert_eq!(body["items"].as_array().unwrap().len(), before + 3);

    // Re-applying in append mode is idempotent: everything is unchanged.
    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({ "content": content })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["applied"], true);
    assert_eq!(body["summary"]["added"], 0);
    assert_eq!(body["summary"]["unchanged"], 3);
}

/// Verify that replace imports reconcile all records in the zone.
#[tokio::test]
async fn zone_import_replace_removes_records_absent_from_file() {
    let app = TestApp::start().await;
    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().unwrap();

    seed_records(
        &app,
        zone_name,
        json!([
            { "name": "keep", "type": "A", "value": "192.0.2.1" },
            { "name": "drop", "type": "A", "value": "192.0.2.2" }
        ]),
    )
    .await;

    // Replace retains the apex NS while removing the absent address.
    let content = format!("@ IN NS ns1.{zone_name}.\nkeep IN A 192.0.2.1\nadd IN A 192.0.2.3\n");

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({ "content": content, "mode": "replace" })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["applied"], true);
    assert_eq!(body["summary"]["added"], 1);
    assert_eq!(body["summary"]["deleted"], 1);
    assert_eq!(body["summary"]["unchanged"], 2);

    let (_, body) = app
        .send_request(
            Method::GET,
            &format!("/records?zone_name={zone_name}&name=drop"),
            None,
        )
        .await;

    assert!(body["items"].as_array().unwrap().is_empty());

    let (_, body) = app
        .send_request(
            Method::GET,
            &format!("/records?zone_name={zone_name}&name=add"),
            None,
        )
        .await;

    assert_eq!(body["items"].as_array().unwrap().len(), 1);
}

/// Verify that zone import zone file upsert mode replaces records by name and type only.
#[tokio::test]
async fn zone_import_upsert_replaces_records_by_name_and_type_only() {
    let app = TestApp::start().await;
    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().unwrap();

    // The three ways upsert must differ from replace, which would drop all of
    // these: a multi-record set, another type on that owner, another owner.
    seed_records(
        &app,
        zone_name,
        json!([
            { "name": "www", "type": "A", "value": "192.0.2.1" },
            { "name": "www", "type": "A", "value": "192.0.2.2" },
            { "name": "www", "type": "TXT", "value": "keep me" },
            { "name": "other", "type": "A", "value": "192.0.2.9" }
        ]),
    )
    .await;

    // Only the `www` A record set appears in the file, so only it is replaced.
    let content = "www IN A 192.0.2.3\n";

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({ "content": content, "mode": "upsert" })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["applied"], true);
    assert_eq!(body["summary"]["added"], 1);
    assert_eq!(body["summary"]["deleted"], 2);

    let values = |body: &Value| -> Vec<String> {
        let mut values: Vec<String> = body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|record| record["value"].as_str().unwrap().to_string())
            .collect();
        values.sort();

        values
    };

    let (_, body) = app
        .send_request(
            Method::GET,
            &format!("/records?zone_name={zone_name}&name=www&type=A"),
            None,
        )
        .await;

    assert_eq!(values(&body), ["192.0.2.3"]);

    // Same owner, different type: untouched.
    let (_, body) = app
        .send_request(
            Method::GET,
            &format!("/records?zone_name={zone_name}&name=www&type=TXT"),
            None,
        )
        .await;

    assert_eq!(values(&body), ["keep me"]);

    // Different owner entirely: untouched.
    let (_, body) = app
        .send_request(
            Method::GET,
            &format!("/records?zone_name={zone_name}&name=other"),
            None,
        )
        .await;

    assert_eq!(values(&body), ["192.0.2.9"]);
}

/// Verify that zone import zone file reconciles TTL.
#[tokio::test]
async fn zone_import_reconciles_ttl() {
    let app = TestApp::start().await;
    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().unwrap();

    seed_records(
        &app,
        zone_name,
        json!([
            { "name": "www", "type": "A", "value": "192.0.2.1", "ttl": 300 }
        ]),
    )
    .await;

    let ttl_of = |body: &Value| -> i64 {
        body["items"].as_array().unwrap()[0]["ttl"]
            .as_i64()
            .unwrap()
    };

    // A TTL-only upsert is reported as an update and must change the stored TTL.
    let content = "www 600 IN A 192.0.2.1\n";

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({ "content": content, "mode": "upsert" })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["applied"], true);
    assert_eq!(body["summary"]["added"], 0);
    assert_eq!(body["summary"]["deleted"], 0);
    assert_eq!(body["summary"]["updated"], 1);
    assert_eq!(body["summary"]["unchanged"], 0);

    let (_, body) = app
        .send_request(
            Method::GET,
            &format!("/records?zone_name={zone_name}&name=www"),
            None,
        )
        .await;

    assert_eq!(body["items"].as_array().unwrap().len(), 1);
    assert_eq!(ttl_of(&body), 600);

    // Re-importing the same TTL is idempotent: nothing to reconcile.
    let (_, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({ "content": content, "mode": "upsert" })),
        )
        .await;

    assert_eq!(body["summary"]["updated"], 0);
    assert_eq!(body["summary"]["unchanged"], 1);

    // Append never modifies already-present records, TTL included.
    let (_, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({ "content": "www 900 IN A 192.0.2.1\n", "mode": "append" })),
        )
        .await;

    assert_eq!(body["summary"]["updated"], 0);
    assert_eq!(body["summary"]["unchanged"], 1);

    let (_, body) = app
        .send_request(
            Method::GET,
            &format!("/records?zone_name={zone_name}&name=www"),
            None,
        )
        .await;

    assert_eq!(ttl_of(&body), 600);
}

/// Verify that a zone can be imported from another DNS server through the API.
#[tokio::test]
async fn zone_import_fetches_server_records() {
    // The transfer ACL must admit the test's own loopback AXFR.
    let app = TestApp::start_local().await;
    app.create_secondary("loopback", "127.0.0.1").await;
    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().unwrap();

    let (status, _) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({ "content": "www IN A 192.0.2.30\nmail 300 IN MX 10 mx.example.com.\n" })),
        )
        .await;

    assert_eq!(status, StatusCode::OK);

    // A transfer of the zone's own content replaces it with itself.
    let address = format!("127.0.0.1:{}", app.dns_port());

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({ "from_server": address, "mode": "replace" })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["applied"], true);
    assert_eq!(body["summary"]["parsed"], 3);
    assert_eq!(body["summary"]["unchanged"], 3);
    assert_eq!(body["summary"]["added"], 0);

    // Exactly one source, and that source one server.
    for request in [
        json!({}),
        json!({ "content": "www IN A 192.0.2.1\n", "from_server": address }),
        json!({ "from_server": "127.0.0.1:1,127.0.0.1:2", "mode": "replace" }),
    ] {
        let (status, _) = app
            .send_request(
                Method::POST,
                &format!("/zones/{zone_name}/import"),
                Some(request.clone()),
            )
            .await;

        assert_eq!(status, StatusCode::BAD_REQUEST, "{request}");
    }
}

/// Verify that `create` builds the zone from the file's SOA, and that a dry
/// run of the same import leaves no zone behind.
#[tokio::test]
async fn zone_import_creates_the_zone_from_the_files_soa() {
    let app = TestApp::start().await;
    let zone_name = app.zone_name("import-create.example");

    // A migrated zone's serial has to carry over, or a secondary holding the
    // old primary's higher serial ignores the transfer.
    let content = format!(
        "@ IN SOA ns1.old.example. hostmaster.{zone_name}. (2026091601 7200 1800 1209600 300)\n\
         @ IN NS ns1.old.example.\n\
         www IN A 192.0.2.10\n"
    );

    // A dry run plans the new zone and records without inserting either.
    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({ "content": content, "create": true, "dry_run": true })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["applied"], false);

    // The zone is created empty, so the file's NS and A are both adds.
    assert_eq!(body["summary"]["added"], 2);

    let (status, _) = app
        .send_request(Method::GET, &format!("/zones/{zone_name}"), None)
        .await;

    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({ "content": content, "create": true })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["applied"], true);

    let (status, body) = app
        .send_request(Method::GET, &format!("/zones/{zone_name}"), None)
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    let zone = &body["zone"];

    assert_eq!(zone["mname"], "ns1.old.example");
    assert_eq!(zone["rname"], format!("hostmaster@{zone_name}"));
    assert_eq!(zone["refresh"], 7200);
    assert_eq!(zone["retry"], 1800);
    assert_eq!(zone["expire"], 1_209_600);
    assert_eq!(zone["minimum_ttl"], 300);

    // The import advanced it once for the records it added.
    assert_eq!(zone["serial"], 2026091602);
    let default_ttl = zone["default_ttl"].clone();

    let (status, body) = app
        .send_request(
            Method::GET,
            &format!("/records?zone_name={zone_name}&name=www"),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["items"][0]["ttl"], default_ttl);
}

/// Verify that the supported boundary serials are preserved and the source SOA is ignored on an existing zone.
#[tokio::test]
async fn zone_import_preserves_supported_initial_serials() {
    let app = TestApp::start().await;

    for serial in [0u32, 1, 2_137_483_647, 2_147_483_648, u32::MAX] {
        let zone_name = app.zone_name(&format!("import-serial-{serial}.example"));

        // The increment passes over zero (RFC 2136, Section 7.11).
        let next_serial = if serial == u32::MAX {
            1
        } else {
            serial + 1
        };
        let content = format!(
            "@ IN SOA ns.old.example. hostmaster.{zone_name}. ({serial} 7200 1800 1209600 300)\n\
             @ IN NS ns.old.example.\n\
             www IN A 192.0.2.10\n"
        );

        for dry_run in [true, false] {
            let (status, body) = app
                .send_request(
                    Method::POST,
                    &format!("/zones/{zone_name}/import"),
                    Some(json!({ "content": content, "create": true, "dry_run": dry_run })),
                )
                .await;

            assert_eq!(
                status,
                StatusCode::OK,
                "serial={serial}, dry_run={dry_run}: {body}"
            );
            assert_eq!(
                body["applied"], !dry_run,
                "serial={serial}, dry_run={dry_run}: {body}"
            );

            let (status, body) = app
                .send_request(Method::GET, &format!("/zones/{zone_name}"), None)
                .await;

            if dry_run {
                assert_eq!(
                    status,
                    StatusCode::NOT_FOUND,
                    "serial={serial}, dry_run={dry_run}: {body}"
                );
            } else {
                assert_eq!(
                    status,
                    StatusCode::OK,
                    "serial={serial}, dry_run={dry_run}: {body}"
                );
                assert_eq!(
                    body["zone"]["serial"], next_serial,
                    "serial={serial}, dry_run={dry_run}: {body}"
                );
            }
        }

        // An existing zone keeps its own SOA; the source serial is not a new seed.
        let (status, body) = app
            .send_request(
                Method::POST,
                &format!("/zones/{zone_name}/import"),
                Some(json!({ "content": content.replace(&format!("({serial} "), "(2140000000 "), "create": true })),
            )
            .await;

        assert_eq!(status, StatusCode::OK, "serial={serial}: {body}");
        assert_eq!(body["summary"]["added"], 0, "serial={serial}: {body}");
        assert_eq!(
            app.read_zone_serial(&zone_name).await,
            i64::from(next_serial),
            "serial={serial}: {body}"
        );
    }
}

/// Verify that a missing zone is an error unless `create` says otherwise.
#[tokio::test]
async fn zone_import_rejects_a_missing_zone_without_create() {
    let app = TestApp::start().await;
    let zone_name = app.zone_name("import-nocreate.example");

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({ "content": "www IN A 192.0.2.10\n" })),
        )
        .await;

    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["code"], "ZONE_NOT_FOUND");

    // `create` needs an SOA to build the zone from.
    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({ "content": "www IN A 192.0.2.10\n", "create": true })),
        )
        .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body["error"].as_str().unwrap().contains("no SOA"), "{body}");
}

/// Verify that a rejected import leaves behind no zone it created to apply into.
#[tokio::test]
async fn zone_import_leaves_no_zone_when_creation_is_rejected() {
    let app = TestApp::start().await;
    let zone_name = app.zone_name("import-create-reject.example");

    // The SOA is enough to create the zone from, but the CNAME collides with
    // the A record at the same name, so validation rejects the whole file.
    let content = format!(
        "@ IN SOA ns1.old.example. hostmaster.{zone_name}. (2026091601 7200 1800 1209600 300)\n\
         @ IN NS ns1.old.example.\n\
         www IN A 192.0.2.10\n\
         www IN CNAME target.example.\n"
    );

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({ "content": content, "create": true })),
        )
        .await;

    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["applied"], false);
    assert!(!body["errors"].as_array().unwrap().is_empty(), "{body}");

    // The zone was created inside the transaction the rejection discarded.
    let (status, _) = app
        .send_request(Method::GET, &format!("/zones/{zone_name}"), None)
        .await;

    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// Verify that native WKS zone file values survive export and re-import as the supported type.
#[tokio::test]
async fn zone_import_preserves_native_wks_values() {
    let app = TestApp::start_local().await;
    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().unwrap();

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({ "content": "services IN WKS 192.0.2.1 TCP ( 443 22\n 80 22 )\n" })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");

    let records = app.list_records(zone_name).await;
    let wks = records
        .iter()
        .find(|record| record["type"] == "WKS")
        .unwrap();

    assert_eq!(wks["value"], "192.0.2.1 6 22 80 443");

    let (_, export) = app
        .send_request(Method::GET, &format!("/zones/{zone_name}/export"), None)
        .await;
    let base_serial = app.read_zone_serial(zone_name).await;

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({ "content": export, "mode": "replace" })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(app.list_records(zone_name).await, records);
    assert_eq!(app.read_zone_serial(zone_name).await, base_serial);
}

/// Verify that unsupported types reject the whole import without changing data or serial.
#[tokio::test]
async fn zone_import_rejects_unsupported_types_atomically() {
    let app = TestApp::start_local().await;
    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().unwrap();

    let before = app.list_records(zone_name).await;
    let base_serial = app.read_zone_serial(zone_name).await;

    for record_type in ["TYPE128", "HINFO", "TYPE65280"] {
        for dry_run in [false, true] {
            let content = format!("www IN A 192.0.2.1\nbox IN {record_type} \\# 2 0000\n");

            let (status, body) = app
                .send_request(
                    Method::POST,
                    &format!("/zones/{zone_name}/import"),
                    Some(json!({ "content": content, "dry_run": dry_run })),
                )
                .await;

            assert_eq!(
                status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "record_type={record_type}, dry_run={dry_run}: {body}"
            );
            assert_eq!(
                body["applied"], false,
                "record_type={record_type}, dry_run={dry_run}: {body}"
            );
            assert!(
                !body["errors"].as_array().unwrap().is_empty(),
                "record_type={record_type}, dry_run={dry_run}: {body}"
            );
            assert_eq!(
                app.list_records(zone_name).await,
                before,
                "record_type={record_type}, dry_run={dry_run}: {body}"
            );
            assert_eq!(
                app.read_zone_serial(zone_name).await,
                base_serial,
                "record_type={record_type}, dry_run={dry_run}: {body}"
            );
        }
    }
}

/// Verify that zone import zone file reports validation errors.
#[tokio::test]
async fn zone_import_reports_validation_errors() {
    let app = TestApp::start().await;
    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().unwrap();

    // A CNAME cannot coexist with another record of the same name.
    let content = "dup IN A 192.0.2.1\ndup IN CNAME www\n";

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({ "content": content })),
        )
        .await;

    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["applied"], false);
    assert!(!body["errors"].as_array().unwrap().is_empty());

    // Nothing applied because of the validation error.
    let (_, body) = app
        .send_request(
            Method::GET,
            &format!("/records?zone_name={zone_name}&name=dup"),
            None,
        )
        .await;

    assert!(body["items"].as_array().unwrap().is_empty());
}

/// Verify that zone import preview shows empty diff on validation error.
#[tokio::test]
async fn zone_import_preview_shows_empty_diff_on_validation_error() {
    let app = TestApp::start().await;
    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().unwrap();

    // A CNAME that can't coexist with the A fails the whole import, so the dry-run
    // preview must report the error with an empty diff, not a never-applied add.
    let content = "dup IN A 192.0.2.1\ndup IN CNAME www\n";

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({ "content": content, "dry_run": true })),
        )
        .await;

    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["applied"], false);
    assert_eq!(body["dry_run"], true);
    assert!(!body["errors"].as_array().unwrap().is_empty());
    assert!(
        body["diff"]["entries"].as_array().unwrap().is_empty(),
        "preview diff should be empty when the import has errors: {}",
        body["diff"]
    );
    assert_eq!(body["diff"]["summary"]["added"], 0);
}

/// Verify that zone import append rejects CNAME over existing db record.
#[tokio::test]
async fn zone_import_append_rejects_cname_over_existing_record() {
    let app = TestApp::start().await;
    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().unwrap();

    // Seed through the API so append must find a row absent from the file.
    seed_records(
        &app,
        zone_name,
        json!([
            { "name": "www", "type": "A", "value": "192.0.2.1" }
        ]),
    )
    .await;

    // Append a CNAME for the same owner in a different case: the scoped load must
    // match the existing A case-insensitively, so CNAME exclusivity rejects it.
    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({ "content": "WWW IN CNAME target\n", "mode": "append" })),
        )
        .await;

    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["applied"], false);
    assert!(!body["errors"].as_array().unwrap().is_empty());

    // The original A is untouched and no CNAME was added.
    let (_, body) = app
        .send_request(
            Method::GET,
            &format!("/records?zone_name={zone_name}&name=www"),
            None,
        )
        .await;
    let records = body["items"].as_array().unwrap();

    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["type"], "A");
    assert_eq!(records[0]["value"], "192.0.2.1");
}

/// Verify that zone import append rejects record over existing CNAME.
#[tokio::test]
async fn zone_import_append_rejects_record_over_existing_cname() {
    let app = TestApp::start().await;
    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().unwrap();

    seed_records(
        &app,
        zone_name,
        json!([
            { "name": "alias", "type": "CNAME", "value": "target.example.com." }
        ]),
    )
    .await;

    // Append an A for the same owner: CNAME exclusivity must reject it.
    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({ "content": "alias IN A 192.0.2.9\n", "mode": "append" })),
        )
        .await;

    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["applied"], false);
    assert!(!body["errors"].as_array().unwrap().is_empty());

    let (_, body) = app
        .send_request(
            Method::GET,
            &format!("/records?zone_name={zone_name}&name=alias"),
            None,
        )
        .await;
    let records = body["items"].as_array().unwrap();

    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["type"], "CNAME");
}

/// Verify that zone import append dedups against existing db record.
#[tokio::test]
async fn zone_import_append_dedups_against_existing_record() {
    let app = TestApp::start().await;
    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().unwrap();

    seed_records(
        &app,
        zone_name,
        json!([
            { "name": "www", "type": "A", "value": "192.0.2.1" }
        ]),
    )
    .await;

    // Appending a record already present in the DB is a no-op, not a duplicate.
    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({ "content": "www IN A 192.0.2.1\n", "mode": "append" })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["applied"], true);
    assert_eq!(body["summary"]["added"], 0);
    assert_eq!(body["summary"]["unchanged"], 1);

    let (_, body) = app
        .send_request(
            Method::GET,
            &format!("/records?zone_name={zone_name}&name=www"),
            None,
        )
        .await;

    assert_eq!(body["items"].as_array().unwrap().len(), 1);
}

/// Verify that zone import append into populated zone isolates names.
#[tokio::test]
async fn zone_import_append_into_populated_zone_isolates_names() {
    let app = TestApp::start().await;
    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().unwrap();

    seed_records(
        &app,
        zone_name,
        json!([
            { "name": "a1", "type": "A", "value": "192.0.2.1" },
            { "name": "b1", "type": "A", "value": "192.0.2.2" }
        ]),
    )
    .await;

    // Appending a brand-new name adds only it; the existing names are untouched.
    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({ "content": "c1 IN A 192.0.2.3\n", "mode": "append" })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["applied"], true);
    assert_eq!(body["summary"]["added"], 1);
    assert_eq!(body["summary"]["unchanged"], 0);

    for name in ["a1", "b1", "c1"] {
        let (_, body) = app
            .send_request(
                Method::GET,
                &format!("/records?zone_name={zone_name}&name={name}"),
                None,
            )
            .await;

        assert_eq!(
            body["items"].as_array().unwrap().len(),
            1,
            "expected exactly one record for {name}"
        );
    }
}

/// Verify that delegation DS, CAA, SSHFP and TLSA import and round-trip through export.
#[tokio::test]
async fn zone_import_round_trips_ds_caa_sshfp_and_tlsa() {
    let app = TestApp::start().await;
    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().unwrap();

    // The DS line precedes its delegation NS on purpose: exports sort DS
    // before NS at one owner, so import must not validate in file order.
    let content = concat!(
        "sub IN DS 12345 13 2 abababababababababababababababababababababababababababababababab\n",
        "sub IN NS ns1.example.net.\n",
        "@ IN CAA 0 issue \"letsencrypt.org\"\n",
        "ssh IN SSHFP 4 2 abababababababababababababababababababababababababababababababab\n",
        "_443._tcp IN TLSA 3 1 1 abababababababababababababababababababababababababababababababab\n"
    );

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({ "content": content })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["summary"]["added"], 5);
    assert!(body["errors"].as_array().unwrap().is_empty(), "{body}");

    let (_, body) = app
        .send_request(
            Method::GET,
            &format!("/records?zone_name={zone_name}&type=SSHFP"),
            None,
        )
        .await;

    assert_eq!(
        body["items"][0]["value"],
        format!(
            "4 2 {}",
            "abababababababababababababababababababababababababababababababab".to_ascii_uppercase()
        )
    );

    // The unsigned export must re-import as all-unchanged.
    let (status, body) = app
        .send_request(Method::GET, &format!("/zones/{zone_name}/export"), None)
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    let exported = body.as_str().unwrap().to_string();

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({ "content": exported })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["summary"]["added"], 0, "{body}");
    assert!(body["errors"].as_array().unwrap().is_empty(), "{body}");

    // The delegation NS cannot go while its DS survives; DS first, then NS.
    let record_id = |listing: &Value| listing["items"][0]["id"].as_i64().unwrap();

    let (_, ns_listing) = app
        .send_request(
            Method::GET,
            &format!("/records?zone_name={zone_name}&type=NS&name=sub"),
            None,
        )
        .await;
    let (status, body) = app
        .send_request(
            Method::DELETE,
            &format!("/records/{}", record_id(&ns_listing)),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    let (_, ds_listing) = app
        .send_request(
            Method::GET,
            &format!("/records?zone_name={zone_name}&type=DS&name=sub"),
            None,
        )
        .await;

    for listing in [ds_listing, ns_listing] {
        let (status, _) = app
            .send_request(
                Method::DELETE,
                &format!("/records/{}", record_id(&listing)),
                None,
            )
            .await;

        assert_eq!(status, StatusCode::OK, "{listing}");
    }
}

/// Verify that an import containing invalid NAPTR flags is rejected.
#[tokio::test]
async fn zone_import_rejects_invalid_naptr_flags_atomically() {
    let app = TestApp::start_local().await;
    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().unwrap();

    let before = app.list_records(zone_name).await;
    let base_serial = app.read_zone_serial(zone_name).await;

    for flags in ["!", r"\000", r"\195\169"] {
        for dry_run in [true, false] {
            let content = format!(
                "must-not-exist IN A 192.0.2.18\nbad IN NAPTR 10 10 \"{flags}\" \"app\" \"\" .\n"
            );

            let (status, body) = app
                .send_request(
                    Method::POST,
                    &format!("/zones/{zone_name}/import"),
                    Some(json!({ "content": content, "dry_run": dry_run })),
                )
                .await;

            assert_eq!(
                status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "flags={flags:?}, dry_run={dry_run}: {body}"
            );
            assert_eq!(
                body["applied"], false,
                "flags={flags:?}, dry_run={dry_run}: {body}"
            );
            assert!(
                body["errors"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|error| error.as_str().unwrap().contains("NAPTR flags")),
                "flags={flags:?}, dry_run={dry_run}: {body}"
            );
            assert_eq!(
                app.list_records(zone_name).await,
                before,
                "flags={flags:?}, dry_run={dry_run}: {body}"
            );
            assert_eq!(
                app.read_zone_serial(zone_name).await,
                base_serial,
                "flags={flags:?}, dry_run={dry_run}: {body}"
            );
        }
    }
}

/// Verify that DNAME and NAPTR survive an import and export round trip.
#[tokio::test]
async fn zone_import_export_preserves_dname_and_naptr() {
    let app = TestApp::start().await;
    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().unwrap();

    let content = concat!(
        "tel IN NAPTR 200 20 \"u\" \"E2U+tel\" \"!^.*$!tel:+1!\" .\n",
        "sip IN NAPTR 100 10 \"S\" \"SIP+D2U\" \"\" _sip._udp.example.com.\n",
        "next IN NAPTR 100 10 \"\" \"app\" \"\" next.example.com.\n",
        "future IN NAPTR 100 10 \"z9\" \"app\" \"\" next.example.com.\n",
        "alias IN DNAME target.example.com.\n"
    );

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({ "content": content })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["applied"], true, "{body}");
    assert_eq!(body["summary"]["added"], 5, "{body}");

    let (status, body) = app
        .send_request(Method::GET, &format!("/zones/{zone_name}/export"), None)
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");

    // The rdata comes back as written, the root replacement included.
    let exported = body.as_str().unwrap();

    assert!(
        exported.contains("200 20 \"u\" \"E2U+tel\" \"!^.*$!tel:+1!\" ."),
        "{exported}"
    );
    assert!(
        exported.contains("100 10 \"S\" \"SIP+D2U\" \"\" _sip._udp.example.com."),
        "{exported}"
    );
    assert!(
        exported.contains("DNAME\ttarget.example.com."),
        "{exported}"
    );
    assert!(
        exported.contains(r#"100 10 "" "app" "" next.example.com."#),
        "{exported}"
    );
    assert!(
        exported.contains(r#"100 10 "z9" "app" "" next.example.com."#),
        "{exported}"
    );
}

/// Verify that escaped labels and values survive an import and export round trip.
#[tokio::test]
async fn zone_import_export_preserves_escaped_labels_and_values() {
    let app = TestApp::start().await;
    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().unwrap();

    let content = concat!(
        "0/25 IN NS    ns.example.com.\n",
        "1    IN CNAME 1.0/25.2.0.192.in-addr.arpa.\n",
        "@    IN CAA   0 issue \"a\\\"b\\\\c\"\n"
    );

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({ "content": content })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["applied"], true, "{body}");
    assert_eq!(body["summary"]["added"], 3, "{body}");

    let (status, body) = app
        .send_request(Method::GET, &format!("/zones/{zone_name}/export"), None)
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");

    // RFC 2317, Section 4 delegates through a label carrying a slash, and the
    // CAA value keeps the escapes it was written with.
    let exported = body.as_str().unwrap();

    assert!(
        exported.contains("1.0/25.2.0.192.in-addr.arpa."),
        "{exported}"
    );
    assert!(exported.contains(r#"0 issue "a\"b\\c""#), "{exported}");
}

/// Verify that unknown import modes are input errors, not malformed JSON bodies.
#[tokio::test]
async fn zone_import_rejects_unknown_mode_in_service() {
    let app = TestApp::start().await;
    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().unwrap();

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({ "content": "www IN A 192.0.2.10", "mode": "unknown" })),
        )
        .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "INVALID_INPUT");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("invalid import mode")
    );
}

/// Verify that `POST /import` imports the zones named or the catalog lists,
/// answers each zone's outcome, and refuses a malformed request whole.
#[tokio::test]
async fn import_zones_reports_each_zone_outcome() {
    // The transfer ACL must admit the test's own loopback AXFRs.
    let app = TestApp::start_local().await;
    app.create_secondary("loopback", "127.0.0.1").await;
    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().unwrap().to_string();
    let missing_zone_name = app.zone_name("bulk-missing.example");

    let (status, single) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({ "content": "www IN A 192.0.2.30\n" })),
        )
        .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(single["changed"], true, "{single}");
    let address = format!("127.0.0.1:{}", app.dns_port());

    let (status, body) = app
        .send_request(
            Method::POST,
            "/import",
            Some(json!({
                "from_server": address,
                "zone_names": [zone_name, missing_zone_name],
                "mode": "replace"
            })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["summary"],
        json!({ "zones": 2, "ok": 1, "rejected": 0, "failed": 1 }),
        "{body}"
    );
    assert_eq!(body["zones"][0]["zone_name"], zone_name);
    assert_eq!(body["zones"][0]["result"], "ok");
    assert_eq!(body["zones"][0]["import"]["applied"], true);
    assert_eq!(body["zones"][0]["import"]["changed"], false);
    assert_eq!(body["zones"][0]["import"]["summary"]["unchanged"], 2);
    assert!(body["zones"][0]["error"].is_null(), "{body}");
    assert_eq!(body["zones"][1]["zone_name"], missing_zone_name);
    assert_eq!(body["zones"][1]["result"], "failed");
    assert!(body["zones"][1]["import"].is_null(), "{body}");
    assert_eq!(body["zones"][1]["error"]["code"], "ZONE_NOT_FOUND");

    let (status, activity) = app
        .send_request(
            Method::GET,
            &format!("/logs/activity?operation=zone.import&zone_name={zone_name}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    assert_eq!(activity["pagination"]["total"], 1, "{activity}");
    assert_eq!(activity["items"][0]["result"], "changed", "{activity}");

    let (status, body) = app
        .send_request(
            Method::POST,
            "/import",
            Some(json!({
                "from_server": address,
                "from_catalog": "catalog.bindizr",
                "mode": "replace",
                "dry_run": true
            })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["dry_run"], true);
    assert_eq!(body["summary"]["zones"], 1, "{body}");
    assert_eq!(body["zones"][0]["zone_name"], zone_name);
    assert_eq!(body["zones"][0]["import"]["dry_run"], true);

    // Exactly one zone selector, a server, a mode, and a readable catalog.
    for request in [
        json!({ "zone_names": [zone_name] }),
        json!({ "from_server": address }),
        json!({ "from_server": address, "zone_names": [] }),
        json!({ "from_server": address, "zone_names": [zone_name], "from_catalog": "catalog.bindizr" }),
        json!({ "from_server": address, "zone_names": [zone_name], "mode": "merge" }),
        json!({ "from_server": address, "from_catalog": "no-such.catalog" }),
    ] {
        let (status, body) = app
            .send_request(Method::POST, "/import", Some(request.clone()))
            .await;

        assert_eq!(status, StatusCode::BAD_REQUEST, "{request}: {body}");
    }
}

/// Verify that `create` and a catalog are authorized before any transfer,
/// while a zone the caller cannot reach fails on its own.
#[tokio::test]
async fn import_zones_authorizes_create_and_catalog_before_transferring() {
    let mut app = TestApp::start_with_options(TestAppOptions {
        authentication_required: true,
        ..Default::default()
    })
    .await;
    let (_, admin_token) = app.create_api_token().await;
    app.set_auth_token(admin_token);

    let (_, scoped_token) = app.create_scoped_api_token().await;
    app.set_auth_token(scoped_token);
    let zone_name = app.zone_name("bulk-scoped.example");

    // Port 1 answers no transfer, so a 403 proves the check came first.
    let (status, body) = app
        .send_request(
            Method::POST,
            "/import",
            Some(json!({
                "from_server": "127.0.0.1:1",
                "zone_names": [zone_name],
                "create": true
            })),
        )
        .await;

    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    let (status, body) = app
        .send_request(
            Method::POST,
            "/import",
            Some(json!({ "from_server": "127.0.0.1:1", "from_catalog": "catalog.bindizr" })),
        )
        .await;

    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    let (status, body) = app
        .send_request(
            Method::POST,
            "/import",
            Some(json!({ "from_server": "127.0.0.1:1", "zone_names": [zone_name] })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["zones"][0]["result"], "failed");
    assert_eq!(body["zones"][0]["error"]["code"], "ZONE_NOT_FOUND");
}

/// Serve a case-varied AXFR with TC set, AA clear, and optional trailing data.
fn serve_import_transfer(zone_name: String, trailing: bool) -> (String, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let query_data = dns::read_frame(&mut stream).unwrap().unwrap();
        let query = Message::from_octets(query_data).unwrap();
        let owner = dns::parse_name(&zone_name).unwrap();
        let primary = dns::parse_name(&format!("NS1.{zone_name}.")).unwrap();
        let mailbox = dns::parse_name(&format!("Hostmaster.{zone_name}.")).unwrap();
        let soa = Soa::new(
            primary.clone(),
            mailbox,
            Serial::from(42),
            Ttl::from_secs(7200),
            Ttl::from_secs(3600),
            Ttl::from_secs(604_800),
            Ttl::from_secs(300),
        );
        let closing = Soa::new(
            dns::parse_name(&format!("ns1.{zone_name}.")).unwrap(),
            dns::parse_name(&format!("hostmaster.{zone_name}.")).unwrap(),
            Serial::from(42),
            Ttl::from_secs(7200),
            Ttl::from_secs(3600),
            Ttl::from_secs(604_800),
            Ttl::from_secs(300),
        );
        let mut builder = MessageBuilder::new_vec();
        builder.header_mut().set_id(query.header().id());
        builder.header_mut().set_qr(true);
        builder.header_mut().set_tc(true);
        let mut question = builder.question();
        question.push((&owner, Rtype::AXFR)).unwrap();
        let mut answer = question.answer();
        answer.push((&owner, Ttl::from_secs(300), soa)).unwrap();
        answer
            .push((&owner, Ttl::from_secs(300), Ns::new(primary)))
            .unwrap();
        answer
            .push((
                &dns::parse_name(&format!("www.{zone_name}.")).unwrap(),
                Ttl::from_secs(u32::MAX),
                A::new("192.0.2.50".parse::<Ipv4Addr>().unwrap()),
            ))
            .unwrap();
        let root = dns::parse_name(".").unwrap();
        answer
            .push((
                &dns::parse_name(&format!("rootns.{zone_name}.")).unwrap(),
                Ttl::from_secs(300),
                Ns::new(root.clone()),
            ))
            .unwrap();
        answer
            .push((
                &dns::parse_name(&format!("cname.{zone_name}.")).unwrap(),
                Ttl::from_secs(300),
                Cname::new(root.clone()),
            ))
            .unwrap();
        answer
            .push((
                &dns::parse_name(&format!("ptr.{zone_name}.")).unwrap(),
                Ttl::from_secs(300),
                Ptr::new(root.clone()),
            ))
            .unwrap();
        answer
            .push((
                &dns::parse_name(&format!("dname.{zone_name}.")).unwrap(),
                Ttl::from_secs(300),
                Dname::new(root),
            ))
            .unwrap();
        answer.push((&owner, Ttl::from_secs(300), closing)).unwrap();

        if trailing {
            answer
                .push((
                    &owner,
                    Ttl::from_secs(300),
                    A::new("192.0.2.51".parse::<Ipv4Addr>().unwrap()),
                ))
                .unwrap();
        }

        dns::write_frame(&mut stream, &answer.finish()).unwrap();
    });

    (address, server)
}

/// Serve repeated catalog records and the expected member transfers, recording requests.
fn serve_catalog(
    member_zone_names: Vec<String>,
    split: bool,
    apex_ns: bool,
    member_transfers: usize,
) -> (String, JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let server = thread::spawn(move || {
        let mut queried_zone_names = Vec::new();

        for (index, zone_name) in iter::once("catalog.example".to_string())
            .chain(member_zone_names.iter().cloned())
            .take(1 + member_transfers)
            .enumerate()
        {
            let is_catalog = index == 0;
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let query_data = dns::read_frame(&mut stream).unwrap().unwrap();
            let query = Message::from_octets(query_data).unwrap();
            queried_zone_names.push(query.sole_question().unwrap().qname().to_string());
            let owner = dns::parse_name(&zone_name).unwrap();
            let primary = dns::parse_name(&format!("ns1.{zone_name}.")).unwrap();
            let soa = Soa::new(
                primary.clone(),
                dns::parse_name(&format!("hostmaster.{zone_name}.")).unwrap(),
                Serial::from(42),
                Ttl::from_secs(7200),
                Ttl::from_secs(3600),
                Ttl::from_secs(604_800),
                Ttl::from_secs(300),
            );
            let mut builder = MessageBuilder::new_vec();
            builder.header_mut().set_id(query.header().id());
            builder.header_mut().set_qr(true);
            let mut question = builder.question();
            question.push((&owner, Rtype::AXFR)).unwrap();
            let mut answer = question.answer();
            answer
                .push((&owner, Ttl::from_secs(300), soa.clone()))
                .unwrap();

            if !is_catalog || apex_ns {
                answer
                    .push((&owner, Ttl::from_secs(300), Ns::new(primary)))
                    .unwrap();
            }

            if is_catalog {
                answer
                    .push((
                        &dns::parse_name("version.catalog.example").unwrap(),
                        Ttl::from_secs(0),
                        Txt::from_octets(vec![1, b'2']).unwrap(),
                    ))
                    .unwrap();

                for (index, member_zone_name) in member_zone_names.iter().enumerate() {
                    answer
                        .push((
                            &dns::parse_name(&format!("member-{index}.zones.catalog.example"))
                                .unwrap(),
                            Ttl::from_secs(0),
                            Ptr::new(dns::parse_name(member_zone_name).unwrap()),
                        ))
                        .unwrap();
                }

                if split {
                    dns::write_frame(&mut stream, &answer.finish()).unwrap();
                    let mut builder = MessageBuilder::new_vec();
                    builder.header_mut().set_id(query.header().id());
                    builder.header_mut().set_qr(true);
                    answer = builder.answer();
                }

                answer
                    .push((
                        &dns::parse_name("VERSION.CATALOG.example").unwrap(),
                        Ttl::from_secs(120),
                        Txt::from_octets(vec![1, b'2']).unwrap(),
                    ))
                    .unwrap();

                for (index, member_zone_name) in member_zone_names.iter().enumerate() {
                    answer
                        .push((
                            &dns::parse_name(&format!("MEMBER-{index}.ZONES.CATALOG.example"))
                                .unwrap(),
                            Ttl::from_secs(120),
                            Ptr::new(
                                dns::parse_name(&member_zone_name.to_ascii_uppercase()).unwrap(),
                            ),
                        ))
                        .unwrap();
                }
            } else {
                answer
                    .push((
                        &dns::parse_name(&format!("www.{zone_name}")).unwrap(),
                        Ttl::from_secs(300),
                        A::new("192.0.2.50".parse::<Ipv4Addr>().unwrap()),
                    ))
                    .unwrap();
            }

            answer.push((&owner, Ttl::from_secs(300), soa)).unwrap();
            dns::write_frame(&mut stream, &answer.finish()).unwrap();
        }

        if member_transfers == 0 {
            // Keep listening after a rejected catalog: no member AXFR may follow.
            listener.set_nonblocking(true).unwrap();
            let until = Instant::now() + Duration::from_millis(150);

            while Instant::now() < until {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream
                            .set_read_timeout(Some(Duration::from_secs(1)))
                            .unwrap();

                        if let Some(query_data) = dns::read_frame(&mut stream).unwrap() {
                            queried_zone_names.push(
                                Message::from_octets(query_data)
                                    .unwrap()
                                    .sole_question()
                                    .unwrap()
                                    .qname()
                                    .to_string(),
                            );
                        }

                        break;
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("{error}"),
                }
            }
        }

        queried_zone_names
    });

    (address, server)
}

/// Verify that HTTP and CLI ignore repeated catalog records within and across AXFR messages.
#[tokio::test]
async fn catalog_import_ignores_repeated_records() {
    let app = TestApp::start_local().await;

    for cli in [false, true] {
        for split in [false, true] {
            let member_zone_name = app.zone_name(&format!("member-{cli}-{split}.example"));

            app.create_zone_cli(&member_zone_name, "3600").await;

            let (address, server) = serve_catalog(vec![member_zone_name.clone()], split, true, 1);

            let body: Value = if cli {
                let imported = app
                    .run_cli_success(
                        &[
                            "zone",
                            "import",
                            "--from-server",
                            &address,
                            "--from-catalog",
                            "catalog.example",
                            "--output",
                            "json",
                        ],
                        None,
                    )
                    .await;

                serde_json::from_str(&imported).unwrap()
            } else {
                let (status, body) = app
                    .send_request(
                        Method::POST,
                        "/import",
                        Some(json!({ "from_server": address, "from_catalog": "catalog.example" })),
                    )
                    .await;

                assert_eq!(status, StatusCode::OK, "cli={cli}, split={split}: {body}");

                body
            };

            server.join().unwrap();

            assert_eq!(body["summary"]["ok"], 1, "cli={cli}, split={split}: {body}");
            assert_eq!(
                body["summary"]["zones"], 1,
                "cli={cli}, split={split}: {body}"
            );
            assert_eq!(
                body["zones"][0]["import"]["applied"], true,
                "cli={cli}, split={split}: {body}"
            );
            assert_eq!(
                body["zones"][0]["import"]["changed"], true,
                "cli={cli}, split={split}: {body}"
            );

            let (status, activity) = app
                .send_request(
                    Method::GET,
                    &format!("/logs/activity?operation=zone.import&zone_name={member_zone_name}"),
                    None,
                )
                .await;
            assert_eq!(
                status,
                StatusCode::OK,
                "cli={cli}, split={split}: {activity}"
            );
            assert_eq!(
                activity["pagination"]["total"], 1,
                "cli={cli}, split={split}: {activity}"
            );
            assert_eq!(
                activity["items"][0]["result"], "changed",
                "cli={cli}, split={split}: {activity}"
            );

            let (status, body) = app
                .send_request(
                    Method::GET,
                    &format!("/records?zone_name={member_zone_name}&type=A"),
                    None,
                )
                .await;

            assert_eq!(status, StatusCode::OK, "cli={cli}, split={split}: {body}");
            assert_eq!(
                body["items"][0]["value"], "192.0.2.50",
                "cli={cli}, split={split}: {body}"
            );
        }
    }
}

/// Verify that AXFR case/flag variations are accepted over HTTP/CLI and trailing records are rejected atomically.
#[tokio::test]
async fn zone_import_accepts_case_varied_soa_and_rejects_trailing_answers() {
    let app = TestApp::start_local().await;
    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().unwrap();

    for cli in [false, true] {
        let (address, server) = serve_import_transfer(zone_name.to_string(), false);

        if cli {
            app.run_cli_success(
                &[
                    "zone",
                    "import",
                    zone_name,
                    "--from-server",
                    &address,
                    "--mode",
                    "replace",
                ],
                None,
            )
            .await;
        } else {
            let (status, body) = app
                .send_request(
                    Method::POST,
                    &format!("/zones/{zone_name}/import"),
                    Some(json!({ "from_server": address, "mode": "replace" })),
                )
                .await;

            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["errors"], json!([]));
        }

        server.join().unwrap();

        let sets = dns::fetch_exported_record_sets(&app, zone_name).await;

        for (owner, rtype) in [
            ("rootns", Rtype::NS),
            ("cname", Rtype::CNAME),
            ("ptr", Rtype::PTR),
            ("dname", Rtype::DNAME),
        ] {
            assert_eq!(
                sets[&(format!("{owner}.{zone_name}."), rtype)],
                [vec![0]],
                "cli={cli}, owner={owner}, rtype={rtype}"
            );
        }

        assert!(
            app.list_records(zone_name)
                .await
                .iter()
                .any(|record| record["type"] == "A" && record["ttl"] == u32::MAX),
            "cli={cli}: imported A record must retain u32::MAX TTL"
        );
    }

    let before = app.list_records(zone_name).await;
    let base_serial = app.read_zone_serial(zone_name).await;

    let (address, server) = serve_import_transfer(zone_name.to_string(), true);

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({ "from_server": address, "mode": "replace" })),
        )
        .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("after the closing SOA"),
        "{body}"
    );
    server.join().unwrap();

    assert_eq!(app.list_records(zone_name).await, before);
    assert_eq!(app.read_zone_serial(zone_name).await, base_serial);
}

/// Verify that an invalid catalog structure fails before member reads or changes, including previews.
#[tokio::test]
async fn catalog_import_requires_apex_ns_before_fetching_members() {
    let app = TestApp::start_local().await;

    for cli in [false, true] {
        for dry_run in [false, true] {
            for existing in [false, true] {
                let member_zone_name =
                    app.zone_name(&format!("member-{cli}-{dry_run}-{existing}.example"));

                if existing {
                    app.create_zone_cli(&member_zone_name, "3600").await;
                }

                let before = app
                    .send_request(Method::GET, &format!("/zones/{member_zone_name}"), None)
                    .await;
                let before_records = if existing {
                    app.list_records(&member_zone_name).await
                } else {
                    Vec::new()
                };

                let (address, server) =
                    serve_catalog(vec![member_zone_name.clone()], false, false, 0);

                if cli {
                    let mut args = vec![
                        "zone",
                        "import",
                        "--from-server",
                        &address,
                        "--from-catalog",
                        "catalog.example",
                        "--create",
                        "--output",
                        "json",
                    ];

                    if dry_run {
                        args.push("--dry-run");
                    }

                    let refused = app.run_cli(&args, None).await;
                    common::assert_cli_failure_contains(&args, &refused, "no apex NS");
                } else {
                    let (status, body) = app
                        .send_request(
                            Method::POST,
                            "/import",
                            Some(json!({
                                "from_server": address,
                                "from_catalog": "catalog.example",
                                "create": true,
                                "dry_run": dry_run
                            })),
                        )
                        .await;

                    assert_eq!(
                        status,
                        StatusCode::BAD_REQUEST,
                        "cli={cli}, dry_run={dry_run}, existing={existing}: {body}"
                    );
                    assert_eq!(
                        body["code"], "INVALID_INPUT",
                        "cli={cli}, dry_run={dry_run}, existing={existing}: {body}"
                    );
                    assert!(
                        body["error"].as_str().unwrap().contains("no apex NS"),
                        "cli={cli}, dry_run={dry_run}, existing={existing}: {body}"
                    );
                }

                assert_eq!(
                    server.join().unwrap(),
                    ["catalog.example"],
                    "cli={cli}, dry_run={dry_run}, existing={existing}"
                );

                let after = app
                    .send_request(Method::GET, &format!("/zones/{member_zone_name}"), None)
                    .await;

                assert_eq!(
                    after, before,
                    "cli={cli}, dry_run={dry_run}, existing={existing}"
                );

                if existing {
                    assert_eq!(
                        app.list_records(&member_zone_name).await,
                        before_records,
                        "cli={cli}, dry_run={dry_run}, existing={existing}"
                    );
                }
            }
        }
    }
}

/// Verify that wildcard members are rejected before member AXFR or any writes, serial changes or NOTIFY.
#[tokio::test]
async fn catalog_import_rejects_wildcard_members_before_fetching_or_writing() {
    let app = TestApp::start_local().await;

    // This valid name sorts before '*', so checking members only as they are imported fails.
    let first_zone_name = format!("!.{}", app.zone_name("first-member.example"));

    app.create_zone_cli(&first_zone_name, "3600").await;
    let records = app.list_records(&first_zone_name).await;
    let zones = app.send_request(Method::GET, "/zones", None).await;
    let versions_path =
        format!("/zones/{first_zone_name}/versions?include_signer_only_versions=true");

    let versions = app.send_request(Method::GET, &versions_path, None).await;

    let catalog_serial = || {
        let response =
            dns::exchange_dns_query(app.dns_port(), "catalog.bindizr", Rtype::SOA.to_int())
                .unwrap();

        response
            .answer()
            .unwrap()
            .limit_to::<Soa<_>>()
            .next()
            .unwrap()
            .unwrap()
            .data()
            .serial()
            .into_int()
    };
    let base_serial = catalog_serial();

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    app.create_secondary("notify", &socket.local_addr().unwrap().to_string())
        .await;

    for cli in [false, true] {
        for dry_run in [false, true] {
            for wildcard in ["*", r"\*", r"\042"] {
                let member_zone_name = format!("{wildcard}.{}", app.zone_name("invalid.example"));
                let (address, server) = serve_catalog(
                    vec![first_zone_name.clone(), member_zone_name],
                    false,
                    true,
                    0,
                );

                if cli {
                    let mut args = vec![
                        "zone",
                        "import",
                        "--from-server",
                        &address,
                        "--from-catalog",
                        "catalog.example",
                        "--create",
                        "--mode",
                        "replace",
                        "--output",
                        "json",
                    ];

                    if dry_run {
                        args.push("--dry-run");
                    }

                    let refused = app.run_cli(&args, None).await;

                    assert_eq!(
                        server.join().unwrap(),
                        ["catalog.example"],
                        "cli={cli}, dry_run={dry_run}, wildcard={wildcard:?}"
                    );
                    common::assert_cli_failure_contains(&args, &refused, "wildcard");
                } else {
                    let (status, body) = app
                        .send_request(
                            Method::POST,
                            "/import",
                            Some(json!({
                                "from_server": address,
                                "from_catalog": "catalog.example",
                                "create": true,
                                "mode": "replace",
                                "dry_run": dry_run
                            })),
                        )
                        .await;

                    let queried_zone_names = server.join().unwrap();

                    assert_eq!(
                        status,
                        StatusCode::BAD_REQUEST,
                        "cli={cli}, dry_run={dry_run}, wildcard={wildcard:?}: {body}"
                    );
                    assert_eq!(
                        body["code"], "INVALID_ZONE_FIELD",
                        "cli={cli}, dry_run={dry_run}, wildcard={wildcard:?}: {body}"
                    );
                    assert!(
                        body["error"].as_str().unwrap().contains("wildcard"),
                        "cli={cli}, dry_run={dry_run}, wildcard={wildcard:?}: {body}"
                    );
                    assert_eq!(
                        queried_zone_names,
                        ["catalog.example"],
                        "cli={cli}, dry_run={dry_run}, wildcard={wildcard:?}"
                    );
                }

                assert_eq!(
                    app.send_request(Method::GET, "/zones", None).await,
                    zones,
                    "cli={cli}, dry_run={dry_run}, wildcard={wildcard:?}"
                );
                assert_eq!(
                    app.list_records(&first_zone_name).await,
                    records,
                    "cli={cli}, dry_run={dry_run}, wildcard={wildcard:?}"
                );
                assert_eq!(
                    app.send_request(Method::GET, &versions_path, None).await,
                    versions,
                    "cli={cli}, dry_run={dry_run}, wildcard={wildcard:?}"
                );
                assert_eq!(
                    catalog_serial(),
                    base_serial,
                    "cli={cli}, dry_run={dry_run}, wildcard={wildcard:?}"
                );
            }
        }
    }

    assert!(
        time::timeout(Duration::from_millis(150), socket.recv_from(&mut [0; 4096]))
            .await
            .is_err(),
        "rejected catalog imports must not send NOTIFY"
    );
}

/// Verify that ordinary and escaped-octet catalog members stay importable through HTTP and CLI.
#[tokio::test]
async fn catalog_import_preserves_valid_members_and_escaped_octets() {
    let app = TestApp::start_local().await;

    for cli in [false, true] {
        for dry_run in [false, true] {
            let member_zone_names = vec![
                app.zone_name(&format!("ordinary-{cli}-{dry_run}.example")),
                format!(
                    r"{}.\032",
                    app.zone_name(&format!("space-{cli}-{dry_run}.example"))
                ),
            ];
            let (address, server) = serve_catalog(
                member_zone_names.clone(),
                false,
                true,
                member_zone_names.len(),
            );

            let body: Value = if cli {
                let mut args = vec![
                    "zone",
                    "import",
                    "--from-server",
                    &address,
                    "--from-catalog",
                    "catalog.example",
                    "--create",
                    "--output",
                    "json",
                ];

                if dry_run {
                    args.push("--dry-run");
                }

                serde_json::from_str(&app.run_cli_success(&args, None).await).unwrap()
            } else {
                let (status, body) = app
                    .send_request(
                        Method::POST,
                        "/import",
                        Some(json!({
                            "from_server": address,
                            "from_catalog": "catalog.example",
                            "create": true,
                            "dry_run": dry_run
                        })),
                    )
                    .await;

                assert_eq!(
                    status,
                    StatusCode::OK,
                    "cli={cli}, dry_run={dry_run}: {body}"
                );

                body
            };

            let queried_zone_names = server.join().unwrap();

            assert_eq!(
                queried_zone_names.len(),
                3,
                "cli={cli}, dry_run={dry_run}: {body}"
            );
            assert_eq!(
                queried_zone_names[0], "catalog.example",
                "cli={cli}, dry_run={dry_run}: {body}"
            );
            assert_eq!(
                body["summary"]["zones"], 2,
                "cli={cli}, dry_run={dry_run}: {body}"
            );
            assert_eq!(
                body["summary"]["ok"], 2,
                "cli={cli}, dry_run={dry_run}: {body}"
            );

            for (index, member_zone_name) in member_zone_names.iter().enumerate() {
                assert_eq!(
                    dns::parse_name(&queried_zone_names[index + 1]).unwrap(),
                    dns::parse_name(member_zone_name).unwrap(),
                    "cli={cli}, dry_run={dry_run}, member_zone_name={member_zone_name}"
                );
                assert_eq!(
                    body["zones"][index]["import"]["applied"], !dry_run,
                    "cli={cli}, dry_run={dry_run}, member_zone_name={member_zone_name}"
                );

                let (status, fetched) = app
                    .send_request(Method::GET, &zone::zone_path(member_zone_name), None)
                    .await;

                if dry_run {
                    assert_eq!(
                        status,
                        StatusCode::NOT_FOUND,
                        "cli={cli}, dry_run={dry_run}, member_zone_name={member_zone_name}: {fetched}"
                    );
                } else {
                    assert_eq!(
                        status,
                        StatusCode::OK,
                        "cli={cli}, dry_run={dry_run}, member_zone_name={member_zone_name}: {fetched}"
                    );
                    assert_eq!(
                        fetched["zone"]["name"], *member_zone_name,
                        "cli={cli}, dry_run={dry_run}, member_zone_name={member_zone_name}: {fetched}"
                    );

                    let records = app.list_records(member_zone_name).await;

                    assert!(
                        records.iter().any(|record| record["value"] == "192.0.2.50"),
                        "cli={cli}, dry_run={dry_run}, member_zone_name={member_zone_name}: {records:?}"
                    );
                }
            }
        }
    }
}
