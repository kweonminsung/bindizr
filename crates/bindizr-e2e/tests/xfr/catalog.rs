//! Catalog queries across equivalent presentations and generated-owner boundaries.

use domain::base::Message;
use domain::base::iana::{Rcode, Rtype};
use domain::rdata::Soa;

use crate::common::dns::tsig;
use crate::common::dns::tsig::KeyRole;
use crate::common::{TestApp, TestAppOptions, dns};
use crate::xfr::common;

/// Verify that equivalent catalog names resolve through SOA, AXFR and IXFR without changing
/// the question.
#[tokio::test]
async fn catalog_queries_match_equivalent_dns_escapes() {
    use domain::base::ToName;

    for (catalog_zone_name, qname) in [
        (r"cat\046alog.example", r"CAT\.ALOG.EXAMPLE"),
        (r"cat\092alog.example", r"CAT\\ALOG.EXAMPLE"),
        (r"cat\255alog.example", r"CAT\255ALOG.EXAMPLE"),
        (r"cat\000alog.example", r"CAT\000ALOG.EXAMPLE"),
    ] {
        let app = TestApp::start_with_options(TestAppOptions {
            catalog_zone_name: catalog_zone_name.to_string(),
            ..Default::default()
        })
        .await;
        app.create_secondary("loopback", "127.0.0.1").await;
        app.create_test_zone().await;
        let key = tsig::create_tsig_key(&app, "catalog-key", KeyRole::Admin).await;

        for key in [None, Some(&key)] {
            for qtype in [Rtype::SOA, Rtype::IXFR] {
                let query = if qtype == Rtype::IXFR {
                    dns::build_ixfr_query(qname, 1)
                } else {
                    common::build_edns_query(qname, qtype, &[(0, false)])
                };
                let response = dns::exchange_request(query, key, |query_data| {
                    dns::exchange_udp(app.dns_port(), query_data)
                })
                .unwrap();

                assert_eq!(
                    response.header().rcode(),
                    Rcode::NOERROR,
                    "catalog={catalog_zone_name:?}, qtype={qtype}, signed={}, transport=udp",
                    key.is_some()
                );
                assert_eq!(
                    response
                        .sole_question()
                        .unwrap()
                        .qname()
                        .to_name::<Vec<u8>>()
                        .as_slice(),
                    dns::parse_name(qname).unwrap().as_slice(),
                    "catalog={catalog_zone_name:?}, qtype={qtype}, signed={}, transport=udp",
                    key.is_some()
                );
                assert_eq!(
                    response.header_counts().ancount(),
                    1,
                    "catalog={catalog_zone_name:?}, qtype={qtype}, signed={}, transport=udp",
                    key.is_some()
                );

                let query = if qtype == Rtype::IXFR {
                    dns::build_ixfr_query(qname, 1)
                } else {
                    common::build_edns_query(qname, qtype, &[(0, false)])
                };
                let response = dns::exchange_request(query, key, |query_data| {
                    dns::exchange_tcp(app.dns_port(), query_data)
                })
                .unwrap();

                assert_eq!(
                    response.header().rcode(),
                    Rcode::NOERROR,
                    "catalog={catalog_zone_name:?}, qtype={qtype}, signed={}, transport=tcp",
                    key.is_some()
                );
                let echoed = response
                    .sole_question()
                    .unwrap()
                    .qname()
                    .to_name::<Vec<u8>>();

                assert_eq!(
                    echoed.as_slice(),
                    dns::parse_name(qname).unwrap().as_slice(),
                    "catalog={catalog_zone_name:?}, qtype={qtype}, signed={}, transport=tcp",
                    key.is_some()
                );
                assert!(
                    response.header_counts().ancount() >= 1,
                    "catalog={catalog_zone_name:?}, qtype={qtype}, signed={}, transport=tcp",
                    key.is_some()
                );
            }

            assert_eq!(
                dns::fetch_axfr_tcp(app.dns_port(), qname, key)
                    .unwrap()
                    .records(),
                5,
                "catalog={catalog_zone_name:?}, signed={}",
                key.is_some()
            );
        }
    }
}

/// Verify that every generated catalog owner is served at the longest accepted catalog name.
#[tokio::test]
async fn catalog_member_owners_fit_at_the_wire_length_boundary() {
    let catalog_zone_name = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(22)
    );

    assert_eq!(
        dns::parse_name(&catalog_zone_name)
            .unwrap()
            .as_slice()
            .len(),
        216
    );

    let app = TestApp::start_with_options(TestAppOptions {
        catalog_zone_name: catalog_zone_name.clone(),
        ..Default::default()
    })
    .await;
    app.create_secondary("loopback", "127.0.0.1").await;

    assert_eq!(
        dns::fetch_axfr_tcp(app.dns_port(), &catalog_zone_name, None)
            .unwrap()
            .records(),
        4
    );

    app.create_test_zone().await;

    assert_eq!(
        dns::fetch_axfr_tcp(app.dns_port(), &catalog_zone_name, None)
            .unwrap()
            .records(),
        5
    );

    let query_data = common::build_edns_query(&catalog_zone_name, Rtype::SOA, &[]).finish();
    let response = dns::exchange_tcp(app.dns_port(), &query_data).unwrap();
    let response = Message::from_octets(response).unwrap();

    assert_eq!(response.header().rcode(), Rcode::NOERROR);
    assert!(
        response
            .answer()
            .unwrap()
            .limit_to::<Soa<_>>()
            .next()
            .unwrap()
            .is_ok()
    );
}
