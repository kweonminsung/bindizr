use bindizr_core::dns::message::Class;
use bindizr_core::dns::name::WireName;
use bindizr_core::dns::record::{Rdata, SoaRecordValue};
use bindizr_core::dns::{Serial, Ttl};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

use super::*;

/// Verify that an outstanding transfer finishes and zero and expired keepalive timeouts
/// are then honored.
#[tokio::test]
async fn fetch_zone_honors_keepalive_timeouts() {
    for (timeout, final_timeout, idle, expected_reuse) in [
        (None, None, 0, true),
        (Some(20u16), None, 0, true),
        (Some(1), None, 150, false),
        (Some(0), None, 0, false),
        (Some(0), Some(20), 0, false),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (idle_closed, idle_observed) = oneshot::channel();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();

            let mut reused = false;
            let mut idle_closed = Some(idle_closed);

            for transfer in 0..2 {
                let query_data = if transfer == 0 {
                    dns_client::read_tcp_message(&mut stream).await.unwrap()
                } else if idle != 0 {
                    assert!(
                        time::timeout(
                            Duration::from_secs(1),
                            dns_client::read_tcp_message(&mut stream)
                        )
                        .await
                        .unwrap()
                        .is_err(),
                        "timeout={timeout:?}, final_timeout={final_timeout:?}, idle={idle}"
                    );
                    idle_closed.take().unwrap().send(()).unwrap();

                    stream = listener.accept().await.unwrap().0;

                    dns_client::read_tcp_message(&mut stream).await.unwrap()
                } else {
                    tokio::select! {
                        query_data = dns_client::read_tcp_message(&mut stream) => match query_data {
                            Ok(query_data) => {
                                reused = true;
                                query_data
                            },
                            Err(_) => {
                                let (next, _) = listener.accept().await.unwrap();
                                stream = next;
                                dns_client::read_tcp_message(&mut stream)
                                    .await
                                    .unwrap()
                            }
                        },

                        accepted = listener.accept() => {
                            stream = accepted.unwrap().0;
                            dns_client::read_tcp_message(&mut stream)
                                .await
                                .unwrap()
                        }
                    }
                };

                let question_end = 12 + name::encode_name("example.com.").unwrap().len() + 4;
                let soa = SoaRecordValue {
                    mname: "ns.example.com.",
                    rname: "admin.example.com.",
                    serial: Serial::from(1),
                    refresh: 1,
                    retry: 1,
                    expire: 1,
                    minimum: Ttl::from_secs(1),
                }
                .to_rdata()
                .unwrap();

                for keepalive in [timeout, final_timeout] {
                    let mut response = query_data[..question_end].to_vec();
                    response[2..4].copy_from_slice(&0x8400u16.to_be_bytes());
                    response[6..8].copy_from_slice(&1u16.to_be_bytes());
                    response[10..12].copy_from_slice(&1u16.to_be_bytes());
                    response.extend_from_slice(&name::encode_name("example.com.").unwrap());
                    response.extend_from_slice(&[0, 6, 0, 1, 0, 0, 1, 44]);
                    response.extend_from_slice(
                        &u16::try_from(soa.as_bytes().len()).unwrap().to_be_bytes(),
                    );
                    response.extend_from_slice(soa.as_bytes());
                    response.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0]);
                    response.extend_from_slice(
                        &(if keepalive.is_some() {
                            6u16
                        } else {
                            0
                        })
                        .to_be_bytes(),
                    );

                    if let Some(timeout) = keepalive {
                        response.extend_from_slice(&[0, 11, 0, 2]);
                        response.extend_from_slice(&timeout.to_be_bytes());
                    }

                    stream
                        .write_all(&message::encode_tcp_message(&response).unwrap())
                        .await
                        .unwrap();
                }
            }

            reused
        });

        let mut client = AxfrClient::new(&addr.to_string());
        let zone_name = ZoneName::parse("example.com").unwrap();

        assert_eq!(
            client
                .fetch_zone(&zone_name, &ImportConfig::default())
                .await
                .unwrap()
                .len(),
            1,
            "timeout={timeout:?}, final_timeout={final_timeout:?}, idle={idle}"
        );

        if idle != 0 {
            idle_observed.await.unwrap();
        }

        assert_eq!(
            client
                .fetch_zone(&zone_name, &ImportConfig::default())
                .await
                .unwrap()
                .len(),
            1,
            "timeout={timeout:?}, final_timeout={final_timeout:?}, idle={idle}"
        );

        let reused = time::timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(
            reused, expected_reuse,
            "timeout={timeout:?}, final={final_timeout:?}, idle={idle}"
        );
    }
}

/// Fetch a test transfer with independently chosen opening and closing SOAs.
async fn fetch_transfer(
    opening: Rdata,
    closing: Rdata,
    closing_ttl: Ttl,
) -> Result<Vec<TransferRecord>, FetchZoneError> {
    use std::str::FromStr;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let query_data = dns_client::read_tcp_message(&mut stream).await.unwrap();

        // The query carries an OPT; the reply copies its question alone:
        // the header, the name, then QTYPE and QCLASS.
        let question_end = 12 + name::encode_name("example.com.").unwrap().len() + 4;

        for (index, rdata) in [opening, closing].iter().enumerate() {
            let mut response = if index == 0 {
                query_data[..question_end].to_vec()
            } else {
                let mut header = query_data[..12].to_vec();
                header[4..6].copy_from_slice(&0u16.to_be_bytes());
                header
            };
            response[10..12].copy_from_slice(&0u16.to_be_bytes());
            response[2..4].copy_from_slice(&0x8400u16.to_be_bytes());
            response[6..8].copy_from_slice(&1u16.to_be_bytes());
            response.extend_from_slice(&name::encode_name("example.com.").unwrap());
            response.extend_from_slice(&Rtype::SOA.to_int().to_be_bytes());
            response.extend_from_slice(&Class::IN.to_int().to_be_bytes());
            let ttl = if index == 0 {
                Ttl::from_secs(300)
            } else {
                closing_ttl
            };
            response.extend_from_slice(&ttl.as_secs().to_be_bytes());
            response
                .extend_from_slice(&u16::try_from(rdata.as_bytes().len()).unwrap().to_be_bytes());
            response.extend_from_slice(rdata.as_bytes());

            stream
                .write_all(&message::encode_tcp_message(&response).unwrap())
                .await
                .unwrap();
        }
    });

    let qname = WireName::from_str("example.com.").unwrap();

    let mut stream = TcpStream::connect(addr).await.unwrap();
    let result = time::timeout(
        Duration::from_secs(5),
        fetch_zone_on_stream(&mut stream, &qname, 2),
    )
    .await
    .unwrap();
    server.await.unwrap();

    result.map(|(records, _)| records)
}

/// Verify that equivalent closing SOA names are accepted while received RDATA case is
/// preserved.
#[tokio::test]
async fn fetch_zone_accepts_case_varied_closing_soa_and_preserves_rdata() {
    let opening = SoaRecordValue {
        mname: "NS1.Example.COM.",
        rname: "Hostmaster.Example.COM.",
        serial: Serial::from(42),
        refresh: 7200,
        retry: 3600,
        expire: 604_800,
        minimum: Ttl::from_secs(300),
    };

    for (mname, rname) in [
        ("ns1.example.com.", opening.rname),
        (opening.mname, "hostmaster.example.com."),
        ("ns1.example.com.", "hostmaster.example.com."),
    ] {
        let opening_rdata = opening.to_rdata().unwrap();
        let closing_rdata = SoaRecordValue {
            mname,
            rname,
            ..opening
        }
        .to_rdata()
        .unwrap();

        let records = fetch_transfer(opening_rdata.clone(), closing_rdata, Ttl::from_secs(300))
            .await
            .unwrap();

        assert_eq!(records.len(), 1, "mname={mname}, rname={rname}");
        assert_eq!(
            records[0].rdata, opening_rdata,
            "mname={mname}, rname={rname}"
        );
    }
}

/// Verify that a closing SOA whose data differs from the opening SOA is rejected.
#[tokio::test]
async fn fetch_zone_rejects_changed_closing_soa() {
    let opening = SoaRecordValue {
        mname: "ns1.example.com.",
        rname: "hostmaster.example.com.",
        serial: Serial::from(42),
        refresh: 7200,
        retry: 3600,
        expire: 604_800,
        minimum: Ttl::from_secs(300),
    };

    for closing in [
        SoaRecordValue {
            mname: "ns2.example.com.",
            ..opening
        },
        SoaRecordValue {
            rname: "other.example.com.",
            ..opening
        },
        SoaRecordValue {
            serial: Serial::from(43),
            ..opening
        },
        SoaRecordValue {
            refresh: 7201,
            ..opening
        },
        SoaRecordValue {
            retry: 3601,
            ..opening
        },
        SoaRecordValue {
            expire: 604_801,
            ..opening
        },
        SoaRecordValue {
            minimum: Ttl::from_secs(301),
            ..opening
        },
    ] {
        let result = fetch_transfer(
            opening.to_rdata().unwrap(),
            closing.to_rdata().unwrap(),
            Ttl::from_secs(300),
        )
        .await;
        assert!(
            matches!(result, Err(FetchZoneError::ForeignClosingSoa)),
            "{closing:?}: {result:?}"
        );
    }
}

/// Verify that an otherwise identical closing SOA must carry the same TTL.
#[tokio::test]
async fn fetch_zone_rejects_changed_closing_soa_ttl() {
    let soa = SoaRecordValue {
        mname: "ns.example.com.",
        rname: "hostmaster.example.com.",
        serial: Serial::from(42),
        refresh: 7200,
        retry: 3600,
        expire: 604_800,
        minimum: Ttl::from_secs(300),
    }
    .to_rdata()
    .unwrap();
    let result = fetch_transfer(soa.clone(), soa, Ttl::from_secs(301)).await;

    assert!(matches!(result, Err(FetchZoneError::ForeignClosingSoa)));
}
