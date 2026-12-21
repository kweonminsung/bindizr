mod history;
mod import;
mod status;

use std::slice;

use domain::base::iana::{Rcode, Rtype};
use domain::base::{Message, MessageBuilder, UnknownRecordData};
use domain::rdata::Soa;
use reqwest::{Method, StatusCode};
use serde_json::json;

use crate::common::{TestApp, dns};

/// Encode one zone name as a URL path segment without changing its spelling.
fn zone_path(zone_name: &str) -> String {
    format!(
        "/zones/{}",
        zone_name
            .bytes()
            .map(|byte| format!("%{byte:02X}"))
            .collect::<String>()
    )
}

/// Verify that equivalent escaped names are preserved across creation, lookup, duplicate detection and rename.
#[tokio::test]
async fn escaped_zone_names_round_trip_through_management() {
    let app = TestApp::start_local().await;

    for byte in [9u8, 10, 11, 12, 13, 32] {
        let base_zone_name = app.zone_name(&format!("escaped-{byte}"));
        let simple_zone_name = format!("{base_zone_name}\\{}", char::from(byte));
        let canonical_zone_name = format!("{base_zone_name}\\{byte:03}");
        let request =
            json!({ "name": simple_zone_name, "mname": "ns.example", "rname": "admin@example" });

        let (status, body) = app
            .send_request(Method::POST, "/zones", Some(request))
            .await;

        assert_eq!(status, StatusCode::CREATED, "{simple_zone_name:?}: {body}");
        assert_eq!(body["zone"]["name"], canonical_zone_name);

        for zone_name in [&simple_zone_name, &canonical_zone_name] {
            let (status, body) = app
                .send_request(Method::GET, &zone_path(zone_name), None)
                .await;

            assert_eq!(status, StatusCode::OK, "{zone_name:?}: {body}");
            assert_eq!(body["zone"]["name"], canonical_zone_name);
        }

        let request =
            json!({ "name": canonical_zone_name, "mname": "ns.example", "rname": "admin@example" });

        let (status, body) = app
            .send_request(Method::POST, "/zones", Some(request))
            .await;

        assert_eq!(status, StatusCode::CONFLICT, "byte={byte}: {body}");

        let renamed_zone_name = format!("renamed-{simple_zone_name}");

        let (status, body) = app
            .send_request(
                Method::PUT,
                &zone_path(&simple_zone_name),
                Some(json!({ "name": renamed_zone_name })),
            )
            .await;

        assert_eq!(status, StatusCode::OK, "byte={byte}: {body}");
        let renamed_canonical_zone_name = body["zone"]["name"].as_str().unwrap();

        assert_eq!(
            renamed_canonical_zone_name,
            format!("renamed-{canonical_zone_name}")
        );

        let (status, body) = app
            .send_request(Method::GET, &zone_path(renamed_canonical_zone_name), None)
            .await;

        assert_eq!(status, StatusCode::OK, "byte={byte}: {body}");
    }
}

/// Verify that wildcard spellings are rejected in both creation and rename without changing a stored zone.
#[tokio::test]
async fn zone_rejects_escaped_wildcard_names_atomically() {
    let app = TestApp::start_local().await;
    let original = app.create_test_zone().await;
    let zone_name = original["name"].as_str().unwrap();

    for label in ["*", r"\*", r"\042"] {
        let wildcard_zone_name = format!("{label}.{zone_name}");

        let (status, body) = app
            .send_request(
                Method::POST,
                "/zones",
                Some(json!({
                    "name": wildcard_zone_name, "mname": "ns.example", "rname": "admin@example"
                })),
            )
            .await;

        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "wildcard_zone_name={wildcard_zone_name:?}: {body}"
        );
        assert_eq!(
            body["code"], "INVALID_ZONE_FIELD",
            "wildcard_zone_name={wildcard_zone_name:?}: {body}"
        );

        let (status, body) = app
            .send_request(
                Method::PUT,
                &zone_path(zone_name),
                Some(json!({ "name": wildcard_zone_name })),
            )
            .await;

        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "wildcard_zone_name={wildcard_zone_name:?}: {body}"
        );
        assert_eq!(
            body["code"], "INVALID_ZONE_FIELD",
            "wildcard_zone_name={wildcard_zone_name:?}: {body}"
        );
    }

    let (status, body) = app
        .send_request(Method::GET, &zone_path(zone_name), None)
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["zone"], original);
}

/// Verify that SOA timers and the minimum TTL accept zero (RFC 1035, Section
/// 3.3.13 sets no floor) and refuse a negative value.
#[tokio::test]
async fn zone_accepts_zero_soa_timers() {
    let app = TestApp::start().await;
    let zone_name = app.zone_name("zero-timers.example");

    let (status, body) = app
        .send_request(
            Method::POST,
            "/zones",
            Some(json!({
                "name": zone_name,
                "mname": format!("ns1.{zone_name}"),
                "rname": "admin@example.com",
                "refresh": 0,
                "retry": 0,
                "expire": 0,
                "minimum_ttl": 0
            })),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED, "{body}");

    for field in ["refresh", "retry", "expire", "minimum_ttl"] {
        assert_eq!(body["zone"][field], 0, "{field}: {body}");
    }

    let (status, body) = app
        .send_request(
            Method::POST,
            "/zones",
            Some(json!({
                "name": app.zone_name("negative-timer.example"),
                "mname": "ns1.example.com",
                "rname": "admin@example.com",
                "retry": -1
            })),
        )
        .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

/// Verify that zones can be created, retrieved, updated, and deleted.
#[tokio::test]
async fn zone_supports_create_read_update_and_delete() {
    let app = TestApp::start().await;
    let zone_name = app.zone_name("test.com");
    let updated_zone_name = app.zone_name("updated-test.com");

    let request = json!({
        "name": zone_name,
        "mname": format!("ns1.{zone_name}"),
        "rname": "admin@test.com",
        "default_ttl": 3600,
        "refresh": 7200,
        "retry": 3600,
        "expire": 604_800,
        "minimum_ttl": 86400
    });

    let (status, body) = app
        .send_request(Method::POST, "/zones", Some(request))
        .await;

    assert_eq!(status, StatusCode::CREATED, "{body}");

    let created_zone_name = body["zone"]["name"].as_str().unwrap();

    assert_eq!(created_zone_name, zone_name);

    let (status, body) = app
        .send_request(Method::GET, &format!("/zones/{created_zone_name}"), None)
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["zone"]["name"], zone_name);

    // Rename the zone and replace its SOA settings through the original name.
    let request = json!({
        "name": updated_zone_name,
        "mname": "ns2.external-dns.net",
        "rname": "admin@updated-test.com",
        "default_ttl": 7200,
        "refresh": 14400,
        "retry": 7200,
        "expire": 1_209_600,
        "minimum_ttl": 172_800
    });

    let (status, body) = app
        .send_request(
            Method::PUT,
            &format!("/zones/{created_zone_name}"),
            Some(request),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    let actual_updated_zone_name = body["zone"]["name"].as_str().unwrap();

    assert_eq!(actual_updated_zone_name, updated_zone_name);

    // Address the renamed zone and change only TTL; omitted settings must survive.
    let (status, body) = app
        .send_request(
            Method::PUT,
            &format!("/zones/{actual_updated_zone_name}"),
            Some(json!({ "default_ttl": 300 })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["zone"]["default_ttl"], 300);
    assert_eq!(body["zone"]["mname"], "ns2.external-dns.net");
    assert_eq!(body["zone"]["rname"], "admin@updated-test.com");
    assert_eq!(body["zone"]["refresh"], 14400);

    // Delete using the new identity and verify that it no longer resolves through the API.
    let (status, _) = app
        .send_request(
            Method::DELETE,
            &format!("/zones/{actual_updated_zone_name}"),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::OK);

    let (status, _) = app
        .send_request(
            Method::GET,
            &format!("/zones/{actual_updated_zone_name}"),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// Verify that serials are initialized and out-of-range serials are rejected.
#[tokio::test]
async fn zone_create_accepts_seed_serial_and_rejects_out_of_range() {
    let app = TestApp::start().await;
    let zone_name = app.zone_name("seeded-serial.example.com");

    // Secondaries compare serials per RFC 1982, Section 3.2, so a takeover has to continue
    // from the previous primary's serial instead of restarting at 1.
    let request = json!({
        "name": zone_name,
        "mname": format!("ns1.{zone_name}"),
        "rname": "hostmaster@example.com",
        "default_ttl": 3600,
        "serial": 2026072501i64
    });

    let (status, body) = app
        .send_request(Method::POST, "/zones", Some(request))
        .await;

    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["zone"]["serial"], 2026072501i64);

    let request = json!({
        "name": zone_name,
        "mname": format!("ns1.{zone_name}"),
        "rname": "hostmaster@example.com",
        "default_ttl": 7200
    });

    let (status, body) = app
        .send_request(Method::PUT, &format!("/zones/{zone_name}"), Some(request))
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["zone"]["serial"], 2026072502i64);

    // Serials span the complete unsigned 32-bit range (RFC 1982, Section 2).
    for out_of_range_serial in [-1i64, i64::from(u32::MAX) + 1] {
        let request = json!({
            "name": app.zone_name("out-of-range-serial.example.com"),
            "mname": "ns1.example.com",
            "rname": "hostmaster@example.com",
            "default_ttl": 3600,
            "serial": out_of_range_serial
        });

        let (status, _) = app
            .send_request(Method::POST, "/zones", Some(request))
            .await;

        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "serial={out_of_range_serial}"
        );
    }
}

/// Verify that zone updates advance the serial even if the body supplies one.
#[tokio::test]
async fn zone_serial_defaults_to_one_and_ignores_explicit_update() {
    let app = TestApp::start().await;
    let zone_name = app.zone_name("counter.example");

    let request = json!({
        "name": zone_name,
        "mname": format!("ns1.{zone_name}"),
        "rname": "hostmaster@counter.example",
        "default_ttl": 3600
    });

    let (status, body) = app
        .send_request(Method::POST, "/zones", Some(request))
        .await;

    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["zone"]["serial"], 1);

    let request = json!({
        "name": "www", "type": "A", "value": "192.0.2.70",
        "ttl": 300, "zone_name": zone_name
    });

    let (status, _) = app
        .send_request(Method::POST, "/records", Some(request))
        .await;

    assert_eq!(status, StatusCode::CREATED);

    assert_eq!(app.read_zone_serial(&zone_name).await, 2);

    let request = json!({
        "name": zone_name,
        "mname": format!("ns1.{zone_name}"),
        "rname": "hostmaster@counter.example",
        "default_ttl": 3600,
        "serial": 99
    });

    let (status, body) = app
        .send_request(Method::PUT, &format!("/zones/{zone_name}"), Some(request))
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["zone"]["serial"], 3);
}

/// Verify that version responses and record updates translate the apex's empty stored
/// owner: versions render it as the zone's absolute name, updates accept `@` or the zone name.
#[tokio::test]
async fn apex_rows_render_and_update_through_their_presentation_name() {
    let app = TestApp::start().await;
    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().unwrap();

    let serial = zone["serial"].as_i64().unwrap();
    let (status, body) = app
        .send_request(
            Method::GET,
            &format!("/zones/{zone_name}/versions/{serial}"),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    let record_names: Vec<&str> = body["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|record| record["name"].as_str().unwrap_or_default())
        .collect();

    assert_eq!(
        record_names,
        [format!("{zone_name}.")],
        "apex row did not render as the zone's absolute name"
    );

    let records = app.list_records(zone_name).await;
    let ns_record = records
        .iter()
        .find(|record| record["type"] == "NS")
        .unwrap();

    for spelling in ["@", zone_name] {
        let (status, body) = app
            .send_request(
                Method::PUT,
                &format!("/records/{}", ns_record["id"].as_i64().unwrap()),
                Some(json!({
                    "name": spelling,
                    "type": "NS",
                    "value": ns_record["value"],
                    "ttl": 1200
                })),
            )
            .await;

        assert_eq!(status, StatusCode::OK, "{spelling}: {body}");
    }
}

/// Verify that zone listings filter and paginate.
#[tokio::test]
async fn zone_listing_filters_and_paginates() {
    let app = TestApp::start().await;
    app.create_test_zone().await;

    let filtered_zone_name = app.zone_name("filtered.net");

    let request = json!({
        "name": filtered_zone_name,
        "mname": format!("ns1.{filtered_zone_name}"),
        "rname": "admin@filtered.net",
        "default_ttl": 7200,
        "refresh": 7200,
        "retry": 3600,
        "expire": 604_800,
        "minimum_ttl": 86400
    });

    let (status, _) = app
        .send_request(Method::POST, "/zones", Some(request))
        .await;

    assert_eq!(status, StatusCode::CREATED);

    let (status, body) = app
        .send_request(
            Method::GET,
            &format!(
                "/zones?search={}&min_default_ttl=7000&max_default_ttl=8000",
                app.namespace()
            ),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    let zones = body["items"].as_array().unwrap();

    assert_eq!(zones.len(), 1);
    assert_eq!(zones[0]["name"], filtered_zone_name);

    let (status, body) = app
        .send_request(
            Method::GET,
            &format!("/zones?search={}&limit=1&offset=1", app.namespace()),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    let zones = body["items"].as_array().unwrap();

    assert_eq!(zones.len(), 1);
    assert_eq!(zones[0]["name"], filtered_zone_name);
    assert_eq!(body["pagination"]["total"], 2);
    assert_eq!(body["pagination"]["limit"], 1);
    assert_eq!(body["pagination"]["offset"], 1);

    let (status, body) = app
        .send_request(
            Method::GET,
            &format!("/zones?name={filtered_zone_name}&search=caf%C3%A9"),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["items"].as_array().unwrap().is_empty(), "{body}");
    assert_eq!(body["pagination"]["total"], 0);

    let (status, _) = app.send_request(Method::GET, "/zones?limit=-1", None).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);

    // The name filter is a zone name: any spelling of it finds the zone, as
    // the record listing's does, and one no zone can carry is refused.
    let spelling = format!("{}.", filtered_zone_name.to_uppercase());
    let (status, body) = app
        .send_request(Method::GET, &format!("/zones?name={spelling}"), None)
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["items"][0]["name"], filtered_zone_name, "{body}");

    let (status, body) = app
        .send_request(Method::GET, "/zones?name=*.example.com", None)
        .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "INVALID_ZONE_FIELD", "{body}");
}

/// Verify that zone listing sorts and filters on more than the name.
#[tokio::test]
async fn zone_listing_sorts_and_filters_on_more_than_the_name() {
    let app = TestApp::start().await;
    let prefix = app.namespace().to_string();

    let mut zone_names = Vec::new();

    for (label, serial) in [("a-sort", 30), ("b-sort", 10), ("c-sort", 20)] {
        let zone_name = app.zone_name(label);

        let (status, body) = app
            .send_request(
                Method::POST,
                "/zones",
                Some(json!({
                    "name": zone_name,
                    "mname": format!("ns1.{zone_name}"),
                    "rname": "admin@example.com",
                    "default_ttl": 3600,
                    "serial": serial
                })),
            )
            .await;

        assert_eq!(status, StatusCode::CREATED, "{body}");
        zone_names.push(zone_name);
    }

    let listed = async |app: &TestApp, query: &str| -> Vec<String> {
        let (status, body) = app
            .send_request(
                Method::GET,
                &format!("/zones?search={prefix}&limit=1000&{query}"),
                None,
            )
            .await;

        assert_eq!(status, StatusCode::OK, "{body}");

        body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|zone| zone["name"].as_str().unwrap().to_string())
            .collect()
    };

    // Creation order is a, b, c; serial order is b, c, a.
    assert_eq!(
        listed(&app, "sort=serial").await,
        [
            zone_names[1].clone(),
            zone_names[2].clone(),
            zone_names[0].clone()
        ]
    );
    assert_eq!(
        listed(&app, "sort=serial&order=desc").await,
        [
            zone_names[0].clone(),
            zone_names[2].clone(),
            zone_names[1].clone()
        ]
    );

    // Omitted, a listing still sorts by name.
    assert_eq!(listed(&app, "").await, zone_names);

    assert_eq!(
        listed(&app, "min_serial=20").await,
        [zone_names[0].clone(), zone_names[2].clone()]
    );
    assert_eq!(listed(&app, "max_serial=10").await, [zone_names[1].clone()]);

    // None of these is signed, so the DNSSEC filter splits them all one way.
    assert!(listed(&app, "dnssec_enabled=true").await.is_empty());
    assert_eq!(listed(&app, "dnssec_enabled=false").await.len(), 3);

    let first_zone_name = &zone_names[0];
    let (status, body) = app
        .send_request(Method::GET, &zone_path(first_zone_name), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let first_created_at = body["zone"]["created_at"]
        .as_str()
        .unwrap()
        .replace('+', "%2B");
    assert_eq!(
        listed(
            &app,
            &format!("name={first_zone_name}&since={first_created_at}")
        )
        .await,
        slice::from_ref(first_zone_name)
    );
    assert!(
        listed(
            &app,
            &format!("name={first_zone_name}&until={first_created_at}")
        )
        .await
        .is_empty()
    );

    let (status, body) = app
        .send_request(Method::GET, "/zones?sort=nope", None)
        .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("unknown sort field"),
        "{body}"
    );
}

/// Verify that a rename keeps every record inside the wire limit.
#[tokio::test]
async fn zone_rename_enforces_record_wire_length_limit() {
    let app = TestApp::start().await;
    let (status, _) = app
        .send_request(
            Method::POST,
            "/zones",
            Some(json!({
                "name": "a.co",
                "mname": "ns.a.co",
                "rname": "admin@a.co",
                "default_ttl": 3600
            })),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED);

    // 249 wire octets under `a.co`, six short of the limit; the seventeen
    // more of `rename-length.example` make it 266.
    let owner = [
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(50),
    ]
    .join(".");

    let (status, body) = app
        .send_request(
            Method::POST,
            "/records",
            Some(json!({
                "name": owner,
                "type": "A",
                "value": "192.0.2.1",
                "zone_name": "a.co"
            })),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED, "{body}");

    // The record was validated under `a.co`; the rename must re-check it, or
    // the zone would commit a name its transfers cannot encode.
    let (status, body) = app
        .send_request(
            Method::PUT,
            "/zones/a.co",
            Some(json!({ "name": "rename-length.example" })),
        )
        .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"].as_str().unwrap().contains("bytes or fewer"),
        "{body}"
    );

    let (status, _) = app.send_request(Method::GET, "/zones/a.co", None).await;

    assert_eq!(status, StatusCode::OK);

    let (status, body) = app
        .send_request(Method::PUT, "/zones/a.co", Some(json!({ "name": "b.co" })))
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Verify that a zone cannot take the catalog zone's name, however spelled.
#[tokio::test]
async fn zone_rejects_catalog_zone_name() {
    let app = TestApp::start().await;

    for zone_name in ["catalog.bindizr", "Catalog.Bindizr", " catalog.bindizr. "] {
        let (status, body) = app
            .send_request(
                Method::POST,
                "/zones",
                Some(json!({
                    "name": zone_name,
                    "mname": "ns1.catalog.bindizr",
                    "rname": "hostmaster@catalog.bindizr",
                    "default_ttl": 3600
                })),
            )
            .await;

        assert_eq!(status, StatusCode::BAD_REQUEST, "{zone_name}: {body}");
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("catalog zone name"),
            "{zone_name}: {body}"
        );
    }
}

/// Verify that zone fields are validated and normalized.
#[tokio::test]
async fn zone_normalizes_names_and_validates_soa() {
    let app = TestApp::start().await;
    let zone_name = app.zone_name("test.example.com");
    let second_zone_name = app.zone_name("second.example.com");

    // The second entry is already in SOA-mailbox form: the API accepts email
    // addresses only and must not pass a mailbox through untranslated.
    for request in [
        json!({
            "name": "invalid-rname.com",
            "mname": "ns1.invalid-rname.com",
            "rname": "admin@@example.com",
            "default_ttl": 3600
        }),
        json!({
            "name": "soa-mailbox.com",
            "mname": "ns1.soa-mailbox.com",
            "rname": "hostmaster.soa-mailbox.com.",
            "default_ttl": 3600
        }),
    ] {
        let (status, _) = app
            .send_request(Method::POST, "/zones", Some(request.clone()))
            .await;

        assert_eq!(status, StatusCode::BAD_REQUEST, "{request}");
    }

    let request = json!({
        "name": format!(" {}. ", zone_name.to_ascii_uppercase()),
        "mname": format!("NS1.{}.", zone_name.to_ascii_uppercase()),
        "rname": "Host.Master@Example.Com.",
        "default_ttl": 3600
    });

    let (status, body) = app
        .send_request(Method::POST, "/zones", Some(request))
        .await;

    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["zone"]["name"], zone_name);
    assert_eq!(body["zone"]["mname"], format!("ns1.{zone_name}"));

    // Only the domain part of the email is case-normalized; the local part is
    // case-significant and must be preserved.
    assert_eq!(body["zone"]["rname"], "Host.Master@example.com");

    let request = json!({
        "name": format!("{zone_name}."),
        "mname": format!("ns2.{zone_name}"),
        "rname": "hostmaster@example.com",
        "default_ttl": 3600
    });

    let (status, _) = app
        .send_request(Method::POST, "/zones", Some(request))
        .await;

    assert_eq!(status, StatusCode::CONFLICT);

    let request = json!({
        "name": second_zone_name,
        "mname": format!("ns1.{second_zone_name}"),
        "rname": "hostmaster@example.com",
        "default_ttl": 3600
    });

    let (status, _) = app
        .send_request(Method::POST, "/zones", Some(request))
        .await;

    assert_eq!(status, StatusCode::CREATED);

    let request = json!({
        "name": format!(" {}. ", zone_name.to_ascii_uppercase()),
        "mname": format!("NS1.{}.", zone_name.to_ascii_uppercase()),
        "rname": "Host.Master@Example.Com.",
        "default_ttl": 7200
    });

    let (status, body) = app
        .send_request(Method::PUT, &format!("/zones/{zone_name}"), Some(request))
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["zone"]["name"], zone_name);
    assert_eq!(body["zone"]["mname"], format!("ns1.{zone_name}"));
    assert_eq!(body["zone"]["rname"], "Host.Master@example.com");

    let request = json!({
        "name": format!("{}.", second_zone_name.to_ascii_uppercase()),
        "mname": format!("ns1.{zone_name}"),
        "rname": "hostmaster@example.com",
        "default_ttl": 3600
    });

    let (status, _) = app
        .send_request(Method::PUT, &format!("/zones/{zone_name}"), Some(request))
        .await;

    assert_eq!(status, StatusCode::CONFLICT);

    for request in [
        json!({
            "name": format!("{}..example.com", app.namespace()),
            "mname": format!("ns1.{zone_name}"),
            "rname": "hostmaster@example.com",
            "default_ttl": 3600
        }),
        json!({
            "name": zone_name,
            "mname": format!("ns1.{zone_name}"),
            "rname": "hostmaster@example.com",
            "default_ttl": 0
        }),
    ] {
        let (status, _) = app
            .send_request(
                Method::PUT,
                &format!("/zones/{zone_name}"),
                Some(request.clone()),
            )
            .await;

        assert_eq!(status, StatusCode::BAD_REQUEST, "{request}");
    }
}

/// Verify that invalid zone names and TTLs are rejected.
#[tokio::test]
async fn zone_rejects_invalid_name_and_ttl() {
    let app = TestApp::start().await;

    for request in [
        json!({
            "name": "*.example.com",
            "mname": "ns1.example.com",
            "rname": "hostmaster@example.com",
            "default_ttl": 3600
        }),
        json!({
            "name": ".",
            "mname": "ns.example.com",
            "rname": "hostmaster@example.com",
            "default_ttl": 3600
        }),
        json!({
            "name": "bad..example.com",
            "mname": "ns._tcp.example.com",
            "rname": "hostmaster@example.com",
            "default_ttl": 3600
        }),
        json!({
            "name": "test..example.com",
            "mname": "ns.test.example.com",
            "rname": "hostmaster@example.com",
            "default_ttl": 3600
        }),
        json!({
            "name": "bad..example.com",
            "mname": "ns.-test.example.com",
            "rname": "hostmaster@example.com",
            "default_ttl": 3600
        }),
        json!({
            "name": "low-ttl.example.com",
            "mname": "ns.low-ttl.example.com",
            "rname": "hostmaster@example.com",
            "default_ttl": 0
        }),
        json!({
            "name": "high-ttl.example.com",
            "mname": "ns.high-ttl.example.com",
            "rname": "hostmaster@example.com",
            "default_ttl": 604_801
        }),
    ] {
        let (status, _) = app
            .send_request(Method::POST, "/zones", Some(request.clone()))
            .await;

        assert_eq!(status, StatusCode::BAD_REQUEST, "{request}");
    }

    // These look suspicious but are legal: an mname outside the zone
    // (out-of-bailiwick) and an NS name unrelated to the zone.
    for request in [
        json!({
            "name": app.zone_name("bailiwick.example.com"),
            "mname": "ns.example.com",
            "rname": "hostmaster@example.com",
            "default_ttl": 3600
        }),
        json!({
            "name": app.zone_name("bad-ns.example.com"),
            "mname": "badtest.example.com",
            "rname": "hostmaster@example.com",
            "default_ttl": 3600
        }),
    ] {
        let (status, _) = app
            .send_request(Method::POST, "/zones", Some(request.clone()))
            .await;

        assert_eq!(status, StatusCode::CREATED, "{request}");
    }
}

/// Verify that a disabled zone stops answering DNS while remaining editable through the API.
#[tokio::test]
async fn disabled_zone_remains_editable_and_leaves_dns_plane() {
    // The transfer ACL must admit the test's own loopback AXFR.
    let app = TestApp::start_local().await;
    app.create_secondary("loopback", "127.0.0.1").await;
    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().unwrap();
    let address = format!("127.0.0.1:{}", app.dns_port());

    assert_eq!(
        dns::probe_zone_soa(app.dns_port(), zone_name),
        Ok(Rcode::NOERROR),
        "a served zone answers its SOA"
    );

    let (status, body) = app
        .send_request(
            Method::PUT,
            &format!("/zones/{zone_name}"),
            Some(json!({ "enabled": false, "description": "paused for migration" })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["zone"]["enabled"], false, "{body}");
    assert_eq!(
        body["zone"]["description"], "paused for migration",
        "{body}"
    );

    // Unknown to the DNS plane, so a secondary drops the zone instead of
    // serving a copy nothing refreshes.
    assert_eq!(
        dns::probe_zone_soa(app.dns_port(), zone_name),
        Ok(Rcode::NOTAUTH),
        "a disabled zone must not answer its SOA"
    );

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({ "from_server": address, "mode": "replace" })),
        )
        .await;

    assert_ne!(
        status,
        StatusCode::OK,
        "a disabled zone must refuse the transfer: {body}"
    );

    // The management plane still holds it: listable under the filter, and
    // editable.
    let (status, body) = app
        .send_request(
            Method::GET,
            &format!("/zones?enabled=false&search={zone_name}"),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    let zone_names: Vec<&str> = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|zone| zone["name"].as_str().unwrap())
        .collect();

    assert_eq!(zone_names, [zone_name], "{body}");

    let (status, body) = app
        .send_request(
            Method::POST,
            "/records",
            Some(json!({
                "name": "www", "type": "A", "value": "192.0.2.31",
                "zone_name": zone_name
            })),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED, "{body}");

    let (status, body) = app
        .send_request(
            Method::PUT,
            &format!("/zones/{zone_name}"),
            Some(json!({ "enabled": true, "description": "" })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["zone"]["description"].is_null(), "{body}");
    assert_eq!(
        dns::probe_zone_soa(app.dns_port(), zone_name),
        Ok(Rcode::NOERROR),
        "re-enabling serves the zone again"
    );
}

/// Verify that an apex NS is kept while the zone is enabled.
#[tokio::test]
async fn zone_preserves_last_apex_ns_while_enabled() {
    let app = TestApp::start().await;
    let zone = app.create_test_zone().await;
    let zone_name = zone["name"].as_str().unwrap();

    let records = app.list_records(zone_name).await;

    assert_eq!(records.len(), 1, "{records:?}");
    let ns_record = &records[0];

    assert_eq!(ns_record["type"], "NS");
    assert_eq!(
        ns_record["value"].as_str().unwrap().trim_end_matches('.'),
        format!("ns1.{zone_name}")
    );

    // The record belongs to the zone's first version, so the serial stayed.
    assert_eq!(zone["serial"], 10);

    let (status, body) = app
        .send_request(
            Method::DELETE,
            &format!("/records/{}", ns_record["id"].as_i64().unwrap()),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    for path in [
        format!(
            "/records/{}?dry_run=true",
            ns_record["id"].as_i64().unwrap()
        ),
        format!("/records?zone_name={zone_name}&name=@&type=NS"),
    ] {
        let (status, body) = app.send_request(Method::DELETE, &path, None).await;

        assert_eq!(status, StatusCode::CONFLICT, "{path}: {body}");
    }

    for dry_run in [true, false] {
        let (status, body) = app
            .send_request(
                Method::POST,
                &format!("/zones/{zone_name}/import"),
                Some(
                    json!({ "content": "www IN A 192.0.2.1", "mode": "replace", "dry_run": dry_run }),
                ),
            )
            .await;

        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "dry_run={dry_run}: {body}"
        );
    }

    assert_eq!(app.list_records(zone_name).await, records);
    assert_eq!(app.read_zone_serial(zone_name).await, 10);

    let (status, body) = app
        .send_request(
            Method::POST,
            &format!("/zones/{zone_name}/import"),
            Some(json!({
                "content": "@ IN NS replacement.example.net.\n", "mode": "replace"
            })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");

    let records = app.list_records(zone_name).await;

    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["value"], "replacement.example.net.");
}

/// Verify that an apex NS is required before explicitly enabling a preparation zone.
#[tokio::test]
async fn zone_create_omits_records_when_apex_ns_is_disabled() {
    let app = TestApp::start_local().await;
    let zone_name = app.zone_name("bare.example.com");

    let (status, body) = app
        .send_request(
            Method::POST,
            "/zones",
            Some(json!({
                "name": zone_name,
                "mname": format!("ns1.{zone_name}"),
                "rname": "admin@example.com",
                "apex_ns": false
            })),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(app.list_records(&zone_name).await.is_empty());
    assert_eq!(body["zone"]["enabled"], false, "{body}");

    let base_serial = app.read_zone_serial(&zone_name).await;

    assert_eq!(
        dns::probe_zone_soa(app.dns_port(), &zone_name),
        Ok(Rcode::NOTAUTH)
    );
    let path = format!("/zones/{zone_name}");

    let (status, body) = app
        .send_request(Method::PUT, &path, Some(json!({ "enabled": true })))
        .await;

    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(app.read_zone_serial(&zone_name).await, base_serial);

    let (status, body) = app
        .send_request(
            Method::POST,
            "/records",
            Some(json!({ "zone_name": zone_name, "name": "@", "type": "NS", "value": format!("ns1.{zone_name}") })),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED, "{body}");

    let (status, body) = app
        .send_request(Method::PUT, &path, Some(json!({ "enabled": true })))
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        dns::probe_zone_soa(app.dns_port(), &zone_name),
        Ok(Rcode::NOERROR)
    );

    // Rolling back to the initial empty version cannot remove the active zone's NS.
    for suffix in ["?dry_run=true", ""] {
        let (status, body) = app
            .send_request(
                Method::POST,
                &format!("/zones/{zone_name}/versions/{base_serial}/rollback{suffix}"),
                None,
            )
            .await;

        assert_eq!(status, StatusCode::CONFLICT, "suffix={suffix:?}: {body}");
    }
}

/// Verify that accepted domain octets are preserved when importing an export and restoring a stored version.
#[tokio::test]
async fn mailbox_domain_octets_survive_import_and_rollback() {
    let app = TestApp::start_local().await;

    for (index, domain) in [
        r"\255.example.com",
        r"\000.example.com",
        r"dot\046label.example",
        r"back\\slash.example",
        r"last\046",
        r"last\\",
    ]
    .into_iter()
    .enumerate()
    {
        let zone_name = app.zone_name(&format!("mailbox-{index}.example"));
        let rname = format!("first.last@{domain}");

        let (status, body) = app
            .send_request(
                Method::POST,
                "/zones",
                Some(json!({
                    "name": zone_name, "mname": "ns.example.com", "rname": rname, "serial": 1
                })),
            )
            .await;

        assert_eq!(status, StatusCode::CREATED, "rname={rname:?}: {body}");
        assert_eq!(body["zone"]["rname"], rname);

        let (status, body) = app
            .send_request(
                Method::POST,
                "/records",
                Some(json!({
                    "zone_name": zone_name, "name": "www", "type": "A", "value": "192.0.2.1"
                })),
            )
            .await;

        assert_eq!(status, StatusCode::CREATED, "rname={rname:?}: {body}");
        assert_eq!(
            app.read_zone_serial(&zone_name).await,
            2,
            "rname={rname:?}: {body}"
        );

        let (status, body) = app
            .send_request(Method::GET, &format!("/zones/{zone_name}/export"), None)
            .await;

        assert_eq!(status, StatusCode::OK, "rname={rname:?}: {body}");
        let imported_zone_name = app.zone_name(&format!("imported-{index}.example"));
        let content = body
            .as_str()
            .unwrap()
            .replace(&format!("{zone_name}."), &format!("{imported_zone_name}."));

        let (status, body) = app
            .send_request(
                Method::POST,
                &format!("/zones/{imported_zone_name}/import"),
                Some(json!({ "content": content, "create": true })),
            )
            .await;

        assert_eq!(status, StatusCode::OK, "{rname}: {body}");

        let (status, body) = app
            .send_request(Method::GET, &format!("/zones/{imported_zone_name}"), None)
            .await;

        assert_eq!(status, StatusCode::OK, "rname={rname:?}: {body}");
        assert_eq!(body["zone"]["rname"], rname);

        for dry_run in [true, false] {
            let (status, body) = app
                .send_request(
                    Method::POST,
                    &format!("/zones/{zone_name}/versions/1/rollback?dry_run={dry_run}"),
                    None,
                )
                .await;

            assert_eq!(
                status,
                StatusCode::OK,
                "rname={rname:?}, dry_run={dry_run}: {body}"
            );
            assert_eq!(
                app.read_zone_serial(&zone_name).await,
                if dry_run {
                    2
                } else {
                    3
                },
                "rname={rname:?}, dry_run={dry_run}: {body}"
            );
        }

        let (status, body) = app
            .send_request(Method::GET, &format!("/zones/{zone_name}"), None)
            .await;

        assert_eq!(status, StatusCode::OK, "rname={rname:?}: {body}");
        assert_eq!(body["zone"]["rname"], rname);
        assert!(
            app.list_records(&zone_name)
                .await
                .iter()
                .all(|record| record["type"] != "A"),
            "rname={rname:?}: rollback must remove the added A record"
        );
    }
}

/// Verify that a root MNAME survives creation, preview, update, history and wire/export encoding.
#[tokio::test]
async fn root_primary_name_round_trips_through_management_and_dns() {
    let app = TestApp::start_local().await;
    app.create_secondary("loopback", "127.0.0.1").await;

    let zone_name = app.zone_name("root-primary.example");

    for dry_run in [true, false] {
        let (status, body) = app
            .send_request(
                Method::POST,
                "/zones",
                Some(json!({
                    "name": zone_name, "mname": ".", "rname": "admin@example.net", "dry_run": dry_run
                })),
            )
            .await;

        assert_eq!(
            status,
            if dry_run {
                StatusCode::OK
            } else {
                StatusCode::CREATED
            },
            "dry_run={dry_run}: {body}"
        );
        assert_eq!(body["zone"]["mname"], ".", "dry_run={dry_run}: {body}");
    }

    let sets = dns::fetch_exported_record_sets(&app, &zone_name).await;

    assert_eq!(sets[&(format!("{zone_name}."), Rtype::NS)], [vec![0]]);
    assert_eq!(sets[&(format!("{zone_name}."), Rtype::SOA)][0][0], 0);

    for rtype in [Rtype::SOA, Rtype::AXFR] {
        let mut question = MessageBuilder::new_vec().question();
        question
            .push((dns::parse_name(&zone_name).unwrap(), rtype))
            .unwrap();
        let query_data = question.finish();
        let response = dns::exchange_tcp(app.dns_port(), &query_data).unwrap();
        let response = Message::from_octets(response).unwrap();
        let soa = response
            .answer()
            .unwrap()
            .limit_to::<Soa<_>>()
            .next()
            .unwrap()
            .unwrap();

        assert!(
            soa.data().mname().is_root(),
            "rtype={rtype}: MNAME={}",
            soa.data().mname()
        );

        if rtype == Rtype::AXFR {
            let ns_record = response
                .answer()
                .unwrap()
                .map(Result::unwrap)
                .find(|record| record.rtype() == Rtype::NS)
                .unwrap();

            assert_eq!(
                ns_record
                    .to_record::<UnknownRecordData<_>>()
                    .unwrap()
                    .unwrap()
                    .data()
                    .data(),
                &[0]
            );
        }
    }

    let target_serial = app.read_zone_serial(&zone_name).await;

    let path = format!("/zones/{zone_name}");

    let (status, body) = app
        .send_request(
            Method::PUT,
            &path,
            Some(json!({ "mname": "ns.example.net" })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");

    let base_serial = app.read_zone_serial(&zone_name).await;

    let (status, body) = app
        .send_request(
            Method::PUT,
            &path,
            Some(json!({ "mname": ".", "dry_run": true })),
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(app.read_zone_serial(&zone_name).await, base_serial);

    for dry_run in [true, false] {
        let (status, body) = app
            .send_request(
                Method::POST,
                &format!("{path}/versions/{target_serial}/rollback?dry_run={dry_run}"),
                None,
            )
            .await;

        assert_eq!(status, StatusCode::OK, "dry_run={dry_run}: {body}");
        assert_eq!(body["applied"], !dry_run, "dry_run={dry_run}: {body}");
    }

    let (status, body) = app.send_request(Method::GET, &path, None).await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["zone"]["mname"], ".");

    for invalid in ["", ".."] {
        let (status, body) = app
            .send_request(Method::PUT, &path, Some(json!({ "mname": invalid })))
            .await;

        assert_eq!(status, StatusCode::BAD_REQUEST, "mname={invalid:?}: {body}");
    }
}

/// Verify that a root primary does not enable a preparation zone or permit managing the root zone.
#[tokio::test]
async fn root_primary_name_preserves_zone_policy_and_import_creation() {
    let app = TestApp::start_local().await;
    let zone_name = app.zone_name("root-preparation.example");

    let (status, body) = app
        .send_request(
            Method::POST,
            "/zones",
            Some(json!({
                "name": zone_name, "mname": ".", "rname": "admin@example.net", "apex_ns": false
            })),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["zone"]["enabled"], false);
    assert!(app.list_records(&zone_name).await.is_empty());

    let (status, body) = app
        .send_request(
            Method::POST,
            "/zones",
            Some(json!({
                "name": ".", "mname": ".", "rname": "admin@example.net"
            })),
        )
        .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    let zone_name = app.zone_name("root-import.example");
    let content = "@ IN SOA . admin.example.net. 1 3600 3600 604800 60\n@ IN NS .\n";

    for dry_run in [true, false] {
        let (status, body) = app
            .send_request(
                Method::POST,
                &format!("/zones/{zone_name}/import"),
                Some(json!({
                    "content": content, "create": true, "dry_run": dry_run
                })),
            )
            .await;

        assert_eq!(status, StatusCode::OK, "dry_run={dry_run}: {body}");
        assert_eq!(body["applied"], !dry_run, "dry_run={dry_run}: {body}");
    }

    let (status, body) = app
        .send_request(Method::GET, &format!("/zones/{zone_name}"), None)
        .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["zone"]["mname"], ".");
}
