use std::error::Error;
use std::sync::Arc;

use bindizr_core::config::Config;
use bindizr_core::dns::message::{Keepalive, OptRcode, ParsedQuery};
use bindizr_core::dns::query::ParseResponseError;
use bindizr_core::metrics::Metrics;
use bindizr_db::Db;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};

use super::*;
use crate::authorization::Caller;
use crate::notify::{self, NotifyScope};
use crate::types::{CreateSecondaryRequest, CreateZoneRequest};
use crate::zone;

/// Verify that a failed ACK remains typed for propagation while reports render the same
/// error text.
#[tokio::test]
async fn zone_notify_preserves_failure_causes_and_completes_other_requests() {
    let mut config: Config = serde_json::from_str("{}").unwrap();
    config.database.sqlite.file_path = "sqlite::memory:".to_string();
    config.dns.notify.timeout_secs = 1;
    config.dns.notify.retries = 0;

    let db = Db::connect(&config.database).await.unwrap();
    let cx = Context::new(
        config,
        String::new(),
        db,
        Metrics::new().unwrap(),
        mpsc::unbounded_channel().0,
        mpsc::channel(1).0,
        watch::channel(0).0,
    );
    // Only a served zone is announced; created first, so no secondary hears its creation.
    zone::create(
        &cx,
        &Caller::socket(),
        &CreateZoneRequest {
            name: "example.com".to_string(),
            mname: "ns.example.com".to_string(),
            rname: "hostmaster@example.com".to_string(),
            default_ttl: None,
            serial: None,
            refresh: None,
            retry: None,
            expire: None,
            minimum_ttl: None,
            description: None,
            apex_ns: true,
            dry_run: false,
        },
    )
    .await
    .unwrap();
    let mut servers = Vec::new();
    let mut failed_address = String::new();

    for (name, rcode) in [
        ("failed", OptRcode::SERVFAIL),
        ("accepted", OptRcode::NOERROR),
    ] {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap().to_string();

        if name == "failed" {
            failed_address = address.clone();
        }

        secondary::create(
            &cx,
            &Caller::socket(),
            &CreateSecondaryRequest {
                name: name.to_string(),
                address,
                notify_tsig_key_name: None,
            },
        )
        .await
        .unwrap();
        servers.push(tokio::spawn(async move {
            for _ in 0..2 {
                let mut buffer = [0; 4096];

                let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
                let query = ParsedQuery::parse(&buffer[..len], Keepalive::None).unwrap();
                let response = query
                    .build_signed_error_response(rcode, None, None)
                    .unwrap();

                socket.send_to(&response, peer).await.unwrap();
            }
        }));
    }

    let zone_name = ZoneName::parse("example.com").unwrap();

    let error = notify::send_to_scope(
        &cx,
        &zone_name,
        NotifyScope::All,
        NotifyReplyRequirement::Completion,
    )
    .await
    .unwrap_err();
    let SendZoneError::TargetsFailed { failures } = &error else {
        panic!("unexpected NOTIFY failure: {error}");
    };

    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].0, failed_address);
    assert!(matches!(
        &failures[0].1,
        SendTargetError::Send(dns_client::notify::SendNotifyError::Response(
            ParseResponseError::Rcode {
                rcode: OptRcode::SERVFAIL
            }
        ))
    ));
    assert!(matches!(
        failures[0]
            .1
            .source()
            .unwrap()
            .downcast_ref::<dns_client::notify::SendNotifyError>(),
        Some(dns_client::notify::SendNotifyError::Response(
            ParseResponseError::Rcode {
                rcode: OptRcode::SERVFAIL
            }
        ))
    ));
    let expected_message = failures[0].1.to_string();

    assert_eq!(
        error.to_string(),
        format!("NOTIFY failed: {failed_address}: {expected_message}")
    );

    let targets = secondary::resolve_enabled(&cx).await.unwrap();
    let reports = send_for_check(
        &cx,
        &zone_name,
        &targets,
        NotifyReplyRequirement::Completion,
    )
    .await
    .unwrap();

    assert_eq!(reports.len(), 2);
    assert_eq!(
        reports.iter().filter(|(_, result)| result.is_ok()).count(),
        1
    );
    assert_eq!(
        reports
            .iter()
            .find(|(address, _)| *address == failed_address)
            .unwrap()
            .1
            .as_ref()
            .unwrap_err()
            .to_string(),
        expected_message
    );

    for server in servers {
        server.await.unwrap();
    }
}

/// Verify that sharing a failed resolution retains the resolver's type in the error chain.
#[test]
fn notify_resolution_error_exposes_original_cause() {
    let error =
        SendTargetError::Resolve(Arc::new(dns_client::ResolveAddressError::NoAddresses).into());
    assert!(
        error
            .source()
            .unwrap()
            .is::<dns_client::ResolveAddressError>()
    );
}
