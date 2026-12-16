use std::error::Error;
use std::str::FromStr;

use bindizr_core::dns::message::{Opcode, OptRcode, ParsedQuery, Rtype};
use bindizr_core::dns::name::WireName;

use super::*;

/// Verify that a UDP exchange ignores over-advertisement replies without resetting the
/// deadline or sending again.
#[tokio::test]
async fn udp_exchange_ignores_oversized_matching_responses() {
    for (advertised, limit) in [(None, 512), (Some(1232), 1232)] {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let (_, query) = query::build_question(
            Opcode::QUERY,
            false,
            false,
            &WireName::from_str("example.com").unwrap(),
            Rtype::SOA,
            advertised,
        );
        let query_data = query.finish();

        let mut exchange = tokio::spawn(async move {
            exchange_over_udp(addr, Duration::from_secs(1), &query_data, "test").await
        });

        let mut buffer = [0; 1232];

        let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
        let query = ParsedQuery::parse(&buffer[..len], Keepalive::None).unwrap();
        let valid_response = query
            .build_signed_error_response(OptRcode::NOERROR, None, None)
            .unwrap();

        for size in [limit + 1, 4096] {
            let mut oversized_response = valid_response.clone();
            oversized_response.resize(size, 0);

            socket.send_to(&oversized_response, peer).await.unwrap();

            assert!(
                time::timeout(Duration::from_millis(20), &mut exchange)
                    .await
                    .is_err(),
                "advertised={advertised:?}, limit={limit}, size={size}"
            );
        }

        socket.send_to(&valid_response, peer).await.unwrap();
        let (len, response) = exchange.await.unwrap().unwrap();

        assert_eq!(
            &response[..len],
            valid_response,
            "advertised={advertised:?}, limit={limit}"
        );
    }
}

/// Verify that a silent UDP server yields the original Tokio timeout cause.
#[tokio::test]
async fn udp_response_timeout_preserves_its_source() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (_, query) = query::build_question(
        Opcode::QUERY,
        false,
        false,
        &WireName::from_str("example.com").unwrap(),
        Rtype::SOA,
        None,
    );
    let error = exchange_over_udp(
        server.local_addr().unwrap(),
        Duration::from_millis(100),
        &query.finish(),
        "test",
    )
    .await
    .unwrap_err();

    assert!(matches!(
        error,
        ExchangeMessageError::ResponseTimedOut { .. }
    ));
    assert!(error.source().unwrap().is::<Elapsed>());
}
