mod bulk;

use domain::base::iana::Rtype;
use serde_json::{Value, json};

use crate::common;
use crate::common::TestApp;

/// Verify that root targets round-trip through CLI writes and listing.
#[tokio::test]
async fn root_record_targets_round_trip() {
    let app = TestApp::start_local().await;
    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().expect("zone has a name");

    for record_type in ["NS", "CNAME", "PTR", "DNAME"] {
        let owner = record_type.to_ascii_lowercase();

        let created = app
            .run_cli_success(
                &[
                    "record",
                    "create",
                    zone_name,
                    &owner,
                    "--type",
                    record_type,
                    "--value",
                    ".",
                    "--output",
                    "json",
                ],
                None,
            )
            .await;
        let created: Value = serde_json::from_str(&created).expect("CLI did not return valid JSON");

        assert_eq!(
            created["record"]["value"], ".",
            "record_type={record_type}: {created}"
        );
        let record_id = created["record"]["id"]
            .as_i64()
            .expect("created record did not contain an ID")
            .to_string();

        app.run_cli_success(
            &[
                "record",
                "update",
                "--id",
                &record_id,
                "--value",
                "target.example.net.",
            ],
            None,
        )
        .await;
        app.run_cli_success(
            &["record", "update", "--id", &record_id, "--value", "."],
            None,
        )
        .await;
    }

    let listed = app
        .run_cli_success(&["record", "list", zone_name, "--output", "json"], None)
        .await;
    let listed: Value = serde_json::from_str(&listed).expect("CLI did not return valid JSON");

    for record_type in ["NS", "CNAME", "PTR", "DNAME"] {
        assert!(
            listed["items"]
                .as_array()
                .expect("items")
                .iter()
                .any(|record| record["type"] == record_type && record["value"] == "."),
            "record_type={record_type}: {listed}"
        );
    }
}

/// Verify that name escapes in CLI arguments are preserved across the daemon socket and record listing.
#[tokio::test]
async fn escaped_record_targets_round_trip() {
    let app = TestApp::start_local().await;
    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().expect("zone has a name");

    for (record_type, prefix) in [
        ("CNAME", ""),
        ("DNAME", ""),
        ("NS", ""),
        ("PTR", ""),
        ("MX", ""),
        ("SRV", "0 443 "),
        ("NAPTR", "10 10 \"S\" \"SIP+D2U\" \"\" "),
    ] {
        let input = format!("{prefix}tail\\ ");
        let expected = format!(r"{prefix}tail\032.");
        let owner = record_type.to_ascii_lowercase();

        let created = app
            .run_cli_success(
                &[
                    "record",
                    "create",
                    zone_name,
                    &owner,
                    "--type",
                    record_type,
                    "--value",
                    &input,
                    "--output",
                    "json",
                ],
                None,
            )
            .await;
        let created: Value = serde_json::from_str(&created).expect("CLI did not return valid JSON");

        assert_eq!(
            created["record"]["value"], expected,
            "record_type={record_type}: {created}"
        );

        let listed = app
            .run_cli_success(&["record", "list", zone_name, "--output", "json"], None)
            .await;
        let listed: Value = serde_json::from_str(&listed).expect("CLI did not return valid JSON");
        let record = listed["items"]
            .as_array()
            .expect("items")
            .iter()
            .find(|record| {
                record["type"] == record_type && record["name"] == format!("{owner}.{zone_name}.")
            })
            .expect("CLI did not return the created record");

        assert_eq!(
            record["value"], expected,
            "record_type={record_type}: {record}"
        );
    }
}

/// Verify that records are created, retrieved, and deleted.
#[tokio::test]
async fn record_supports_create_read_and_delete() {
    let app = TestApp::start().await;
    let zone_name = app.zone_name("cli.example");

    let created_zone = app.create_zone_cli(&zone_name, "3600").await;

    assert!(created_zone.contains(&zone_name), "{created_zone}");

    let created_record = app
        .run_cli_success(
            &[
                "record",
                "create",
                &zone_name,
                "www",
                "--type",
                "A",
                "--value",
                "192.0.2.10",
                "--ttl",
                "300",
            ],
            None,
        )
        .await;

    assert!(
        created_record.contains(&format!("www.{zone_name}."))
            && created_record.contains("192.0.2.10"),
        "{created_record}"
    );

    let listed = app
        .run_cli_success(&["record", "list", &zone_name, "--output", "json"], None)
        .await;
    let listed: Value = serde_json::from_str(&listed).expect("CLI did not return valid JSON");
    let record = listed
        .get("items")
        .and_then(Value::as_array)
        .and_then(|records| records.iter().find(|record| record["type"] == "A"))
        .expect("CLI did not return the created record");

    assert_eq!(record["name"], format!("www.{zone_name}."));
    assert_eq!(record["value"], "192.0.2.10");
    let record_id = record["id"]
        .as_i64()
        .expect("created record did not contain an ID")
        .to_string();

    let deleted_record = app
        .run_cli_success(&["record", "delete", "--id", &record_id], None)
        .await;

    assert!(deleted_record.contains("deleted successfully"));

    let deleted_zone = app
        .run_cli_success(&["zone", "delete", &zone_name], None)
        .await;

    assert!(deleted_zone.contains("deleted successfully"));
}

/// Verify that record update changes only passed fields via CLI.
#[tokio::test]
async fn record_update_changes_only_passed_fields() {
    let app = TestApp::start().await;
    let zone_name = app.zone_name("cli-record-update.example");

    app.create_zone_cli(&zone_name, "3600").await;

    app.run_cli_success(
        &[
            "record",
            "create",
            &zone_name,
            "www",
            "--type",
            "A",
            "--value",
            "192.0.2.10",
            "--ttl",
            "300",
        ],
        None,
    )
    .await;

    let listed = app
        .run_cli_success(&["record", "list", &zone_name, "--output", "json"], None)
        .await;
    let listed: Value = serde_json::from_str(&listed).expect("CLI did not return valid JSON");
    let record_id = listed["items"]
        .as_array()
        .and_then(|records| records.iter().find(|record| record["type"] == "A"))
        .and_then(|record| record["id"].as_i64())
        .expect("created record did not contain an ID")
        .to_string();

    let updated = app
        .run_cli_success(
            &[
                "record",
                "update",
                "--id",
                &record_id,
                "--value",
                "127.0.0.1",
                "--output",
                "json",
            ],
            None,
        )
        .await;
    let updated: Value = serde_json::from_str(&updated).expect("CLI did not return valid JSON");
    let updated = &updated["record"];

    assert_eq!(updated["value"], "127.0.0.1");
    assert_eq!(updated["ttl"], 300);
    assert_eq!(updated["type"], "A");
    assert_eq!(updated["name"], format!("www.{zone_name}."));
}

/// Verify that record update retype clears incompatible priority via CLI.
#[tokio::test]
async fn record_update_retype_clears_incompatible_priority() {
    let app = TestApp::start().await;
    let zone_name = app.zone_name("cli-retype.example");

    app.create_zone_cli(&zone_name, "3600").await;

    app.run_cli_success(
        &[
            "record",
            "create",
            &zone_name,
            "svc",
            "--type",
            "MX",
            "--value",
            "mail.example.com",
            "--priority",
            "10",
        ],
        None,
    )
    .await;
    let listed = app
        .run_cli_success(&["record", "list", &zone_name, "--output", "json"], None)
        .await;
    let listed: Value = serde_json::from_str(&listed).expect("CLI did not return valid JSON");
    let record_id = listed["items"]
        .as_array()
        .and_then(|records| records.iter().find(|record| record["type"] == "MX"))
        .and_then(|record| record["id"].as_i64())
        .expect("created MX record did not contain an ID")
        .to_string();

    // Retyping to A must succeed even though --priority is not passed: the stale
    // MX priority is cleared rather than rejected.
    let updated = app
        .run_cli_success(
            &[
                "record",
                "update",
                "--id",
                &record_id,
                "--type",
                "A",
                "--value",
                "192.0.2.1",
                "--output",
                "json",
            ],
            None,
        )
        .await;
    let updated: Value = serde_json::from_str(&updated).expect("CLI did not return valid JSON");
    let updated = &updated["record"];

    assert_eq!(updated["type"], "A");
    assert_eq!(updated["value"], "192.0.2.1");
    assert!(
        updated["priority"].is_null(),
        "priority was: {}",
        updated["priority"]
    );
}

/// Verify that repeated CLI value options create TXT segments.
#[tokio::test]
async fn record_create_builds_txt_segments_from_repeated_values() {
    let app = TestApp::start().await;
    let zone_name = app.zone_name("cli-txt.example");

    app.create_zone_cli(&zone_name, "3600").await;

    let created = app
        .run_cli_success(
            &[
                "record", "create", &zone_name, "spf", "--type", "TXT", "--value", "v=spf1",
                "--value", "~all", "--output", "json",
            ],
            None,
        )
        .await;
    let created: Value = serde_json::from_str(&created).expect("CLI did not return valid JSON");

    assert_eq!(created["record"]["value"], json!(["v=spf1", "~all"]));
    let record_id = created["record"]["id"]
        .as_i64()
        .expect("created record did not contain an ID")
        .to_string();

    // A single --value is the plain value again.
    let updated = app
        .run_cli_success(
            &[
                "record",
                "update",
                "--id",
                &record_id,
                "--value",
                "v=spf1 ~all",
                "--output",
                "json",
            ],
            None,
        )
        .await;
    let updated: Value = serde_json::from_str(&updated).expect("CLI did not return valid JSON");

    assert_eq!(updated["record"]["value"], "v=spf1 ~all");
}

/// Verify that `record delete` takes a name instead of an ID, narrowing by type.
#[tokio::test]
async fn record_delete_by_name_narrows_by_type() {
    let app = TestApp::start().await;
    let zone_name = app.zone_name("delete-by-name.example");

    app.create_zone_cli(&zone_name, "3600").await;

    for (record_type, value) in [("A", "192.0.2.1"), ("TXT", "hello")] {
        app.run_cli_success(
            &[
                "record",
                "create",
                &zone_name,
                "www",
                "--type",
                record_type,
                "--value",
                value,
            ],
            None,
        )
        .await;
    }

    // A dry run reports the count and leaves both records in place.
    let preview = app
        .run_cli_success(&["record", "delete", &zone_name, "www", "--dry-run"], None)
        .await;

    assert!(preview.contains("would be deleted"), "{preview}");

    // Narrowed to one type, so the TXT record stays.
    let deleted = app
        .run_cli_success(
            &["record", "delete", &zone_name, "www", "--type", "A"],
            None,
        )
        .await;

    assert!(deleted.contains("1 record(s) deleted"), "{deleted}");

    let listed = app
        .run_cli_success(&["record", "list", &zone_name, "--output", "json"], None)
        .await;
    let listed: Value = serde_json::from_str(&listed).expect("record list did not print JSON");
    let record_types: Vec<&str> = listed["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|record| record["type"].as_str().expect("type"))
        .collect();

    assert!(record_types.contains(&"TXT"), "{record_types:?}");
    assert!(!record_types.contains(&"A"), "{record_types:?}");

    let owner_name = format!("www.{zone_name}.");
    for port in app.dns_secondary_ports() {
        common::dns::wait_for_dns_records(*port, &owner_name, Rtype::A.to_int(), &[]).await;
    }
}

/// Verify that a TXT record is deleted by the value it was created with.
#[tokio::test]
async fn record_delete_by_name_takes_a_txt_value_as_it_was_created() {
    let app = TestApp::start().await;
    let zone_name = app.zone_name("delete-txt-value.example");

    app.create_zone_cli(&zone_name, "3600").await;

    for value in ["hello world", "keep me"] {
        app.run_cli_success(
            &[
                "record", "create", &zone_name, "txt", "--type", "TXT", "--value", value,
            ],
            None,
        )
        .await;
    }

    // The row holds presentation text; comparing its bytes with the original
    // input would report a successful no-op instead of deleting the record.
    let deleted = app
        .run_cli_success(
            &[
                "record",
                "delete",
                &zone_name,
                "txt",
                "--type",
                "TXT",
                "--value",
                "hello world",
            ],
            None,
        )
        .await;

    assert!(deleted.contains("1 record(s) deleted"), "{deleted}");

    let listed = app
        .run_cli_success(
            &[
                "record", "list", &zone_name, "--type", "TXT", "--output", "json",
            ],
            None,
        )
        .await;
    let listed: Value = serde_json::from_str(&listed).expect("record list did not print JSON");
    let values: Vec<&str> = listed["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter_map(|record| record["value"].as_str())
        .collect();

    assert_eq!(values, ["keep me"], "{listed}");
}

/// Verify that `record get` takes an owner name and lists every record there.
#[tokio::test]
async fn record_get_by_name_lists_every_record_at_the_name() {
    let app = TestApp::start().await;
    let zone_name = app.zone_name("get-by-name.example");

    app.create_zone_cli(&zone_name, "3600").await;

    for (record_type, value) in [("A", "192.0.2.1"), ("TXT", "hello")] {
        app.run_cli_success(
            &[
                "record",
                "create",
                &zone_name,
                "www",
                "--type",
                record_type,
                "--value",
                value,
            ],
            None,
        )
        .await;
    }

    // The owner holds records of both types, so the name form returns them
    // together instead of treating the name as a unique record identity.
    let absolute_name = format!("WWW.{zone_name}.");
    for (owner_name, expected_record_types) in [
        ("www", &["A", "TXT"][..]),
        (absolute_name.as_str(), &["A", "TXT"][..]),
        ("@", &["NS"][..]),
    ] {
        let response = app
            .run_cli_success(
                &["record", "get", &zone_name, owner_name, "--output", "json"],
                None,
            )
            .await;
        let response: Value =
            serde_json::from_str(&response).expect("record get did not print JSON");
        let mut record_types: Vec<&str> = response["items"]
            .as_array()
            .expect("record get items")
            .iter()
            .map(|record| record["type"].as_str().expect("record type"))
            .collect();
        record_types.sort_unstable();

        assert_eq!(
            record_types, expected_record_types,
            "{owner_name}: {response}"
        );
    }

    for owner_name in ["", " ", "a..b", "outside.example."] {
        let args = ["record", "get", &zone_name, owner_name, "--output", "json"];
        let refused = app.run_cli(&args, None).await;
        common::assert_cli_failure_contains(&args, &refused, "invalid record name");
        assert!(
            refused.stdout.is_empty(),
            "owner_name={owner_name:?}: {}",
            String::from_utf8_lossy(&refused.stdout)
        );
    }
}

/// Verify that table output identifies a preview and keeps the proposed record.
#[tokio::test]
async fn record_writes_mark_table_previews() {
    let app = TestApp::start_local().await;
    let zone_name = app.zone_name("record-preview.example");
    app.create_zone_cli(&zone_name, "3600").await;

    let create = [
        "record",
        "create",
        &zone_name,
        "www",
        "--type",
        "A",
        "--value",
        "192.0.2.1",
    ];
    let mut preview = create.to_vec();
    preview.push("--dry-run");
    let response = app.run_cli_success(&preview, None).await;
    assert!(response.contains("Record would be created"), "{response}");
    assert!(response.contains("192.0.2.1"), "{response}");

    let response = app.run_cli_success(&create, None).await;
    assert!(!response.contains("would be created"), "{response}");

    let record = app
        .run_cli_success(
            &["record", "get", &zone_name, "www", "--output", "json"],
            None,
        )
        .await;
    let record: Value = serde_json::from_str(&record).expect("record get did not print JSON");
    let record_id = record["items"][0]["id"]
        .as_i64()
        .expect("record ID")
        .to_string();

    for selector in [["--id", record_id.as_str()], [zone_name.as_str(), "www"]] {
        let response = app
            .run_cli_success(
                &[
                    "record",
                    "update",
                    selector[0],
                    selector[1],
                    "--value",
                    "192.0.2.2",
                    "--dry-run",
                ],
                None,
            )
            .await;
        assert!(
            response.contains("Record would be updated"),
            "selector={selector:?}: {response}"
        );
        assert!(
            response.contains("192.0.2.2"),
            "selector={selector:?}: {response}"
        );
    }
}

/// Verify that `record update` takes an owner name when the name holds one record.
#[tokio::test]
async fn record_update_by_name_changes_the_one_record_at_the_name() {
    let app = TestApp::start().await;
    let zone_name = app.zone_name("update-by-name.example");

    app.create_zone_cli(&zone_name, "3600").await;
    app.run_cli_success(
        &[
            "record",
            "create",
            &zone_name,
            "www",
            "--type",
            "A",
            "--value",
            "192.0.2.1",
        ],
        None,
    )
    .await;

    let updated = app
        .run_cli_success(
            &[
                "record",
                "update",
                &zone_name,
                "www",
                "--value",
                "192.0.2.2",
                "--output",
                "json",
            ],
            None,
        )
        .await;
    let updated: Value = serde_json::from_str(&updated).expect("record update did not print JSON");

    assert_eq!(updated["record"]["value"], "192.0.2.2", "{updated}");
}

/// Verify that `record update` rejects an owner name holding several records.
#[tokio::test]
async fn record_update_by_name_rejects_a_name_holding_several_records() {
    let app = TestApp::start().await;
    let zone_name = app.zone_name("update-ambiguous.example");

    app.create_zone_cli(&zone_name, "3600").await;

    for (record_type, value) in [("A", "192.0.2.1"), ("TXT", "hello")] {
        app.run_cli_success(
            &[
                "record",
                "create",
                &zone_name,
                "www",
                "--type",
                record_type,
                "--value",
                value,
            ],
            None,
        )
        .await;
    }

    // An update must address one record, so picking one of the two on the
    // caller's behalf would change a record they did not name.
    let args = [
        "record", "update", &zone_name, "www", "--ttl", "300", "--output", "json",
    ];

    let refused = app.run_cli(&args, None).await;
    common::assert_cli_failure_contains(&args, &refused, "address one by its id");
}

/// Verify that the CLI filters records by zone and type.
#[tokio::test]
async fn record_listing_filters_by_zone_and_type() {
    let app = TestApp::start().await;
    let first_zone_name = app.zone_name("one.example");
    let second_zone_name = app.zone_name("two.example");

    for zone_name in [&first_zone_name, &second_zone_name] {
        app.create_zone_cli(zone_name, "3600").await;
    }

    for (name, record_type, value, zone_name) in [
        ("www", "A", "192.0.2.1", first_zone_name.as_str()),
        (
            "alias",
            "CNAME",
            "www.one.example",
            first_zone_name.as_str(),
        ),
        ("www", "A", "192.0.2.2", second_zone_name.as_str()),
    ] {
        app.run_cli_success(
            &[
                "record",
                "create",
                zone_name,
                name,
                "--type",
                record_type,
                "--value",
                value,
                "--ttl",
                "300",
            ],
            None,
        )
        .await;
    }

    let listed = app
        .run_cli_success(
            &[
                "record",
                "list",
                &first_zone_name,
                "--type",
                "A",
                "--output",
                "json",
            ],
            None,
        )
        .await;
    let listed: Value = serde_json::from_str(&listed).expect("CLI did not return valid JSON");
    let records = listed["items"].as_array().expect("missing record items");

    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["name"], format!("www.{first_zone_name}."));
    assert_eq!(records[0]["value"], "192.0.2.1");
}

/// Verify that invalid record values are rejected.
#[tokio::test]
async fn record_rejects_invalid_values() {
    let app = TestApp::start().await;
    let zone_name = app.zone_name("validation.example");

    app.create_zone_cli(&zone_name, "3600").await;

    for (record_type, value, expected_error) in [
        ("A", "not-an-ip", "valid IPv4"),
        ("CNAME", "bad target.example", "must not contain whitespace"),
    ] {
        let args = [
            "record",
            "create",
            &zone_name,
            "invalid",
            "--type",
            record_type,
            "--value",
            value,
            "--ttl",
            "300",
        ];

        let refused = app.run_cli(&args, None).await;
        common::assert_cli_failure_contains(&args, &refused, expected_error);
    }
}

/// Verify that record update retype without value is rejected via CLI.
#[tokio::test]
async fn record_update_rejects_retype_without_value() {
    let app = TestApp::start().await;
    let zone_name = app.zone_name("cli-retype-noval.example");

    app.create_zone_cli(&zone_name, "3600").await;

    app.run_cli_success(
        &[
            "record",
            "create",
            &zone_name,
            "www",
            "--type",
            "A",
            "--value",
            "192.0.2.1",
        ],
        None,
    )
    .await;
    let listed = app
        .run_cli_success(&["record", "list", &zone_name, "--output", "json"], None)
        .await;
    let listed: Value = serde_json::from_str(&listed).expect("CLI did not return valid JSON");
    let record_id = listed["items"]
        .as_array()
        .and_then(|records| records.iter().find(|record| record["type"] == "A"))
        .and_then(|record| record["id"].as_i64())
        .expect("created A record did not contain an ID")
        .to_string();

    // A record's stored value is encoded for its type, so a value carried over from
    // the old type is invalid for the new one — retyping must supply a fresh value.
    let args = ["record", "update", "--id", &record_id, "--type", "TXT"];

    let refused = app.run_cli(&args, None).await;
    common::assert_cli_failure_contains(&args, &refused, "value is required when changing");
}
