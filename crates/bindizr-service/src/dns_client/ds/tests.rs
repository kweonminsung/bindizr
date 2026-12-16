use std::io;
use std::sync::Arc;

use bindizr_core::dns::Ttl;
use bindizr_core::dns::dnssec::KeyTag;
use bindizr_core::dns::message::Class;
use bindizr_core::dns::query::DsRecord;
use tokio::net::{TcpListener, UdpSocket};
use tokio::time;

use super::*;

/// Deadline for each test exchange.
const TIMEOUT: Duration = Duration::from_secs(2);

/// Header flag bit for an authoritative answer.
const FLAG_AA: u16 = 0x0400;

/// Header flag bit for a truncated response.
const FLAG_TC: u16 = 0x0200;

/// Header RCODE value for NXDOMAIN.
const RCODE_NXDOMAIN: u16 = 3;

/// Verify that canceling a DS fan-out prevents its child from starting TCP after a late TC
/// reply.
#[tokio::test]
async fn query_ds_cancels_child_exchanges_with_the_request() {
    let (socket, listener) = loop {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        match TcpListener::bind(socket.local_addr().unwrap()).await {
            Ok(listener) => break (socket, listener),
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => continue,
            Err(error) => panic!("binding TCP listener failed: {error}"),
        }
    };
    let addr = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
        query_ds(
            &ZoneName::parse("example.test").unwrap(),
            &[(addr.to_string(), vec![addr])],
            TIMEOUT,
        )
        .await
    });
    let mut buffer = [0; 4096];
    let (len, peer) = time::timeout(TIMEOUT, socket.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();

    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    let response = build_response(&buffer[..len], FLAG_TC, 0, &[], &[]);
    socket.send_to(&response, peer).await.unwrap();
    assert!(
        time::timeout(Duration::from_millis(150), listener.accept())
            .await
            .is_err()
    );
}

/// What a fake server answers to every question: DS records at the qname,
/// the same but truncated over UDP so only TCP carries them, NXDOMAIN, or
/// nothing at all.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ServerBehavior {
    Ds { aa: bool, records: Vec<(u16, u32)> },
    DsTruncatedOverUdp { records: Vec<(u16, u32)> },
    Nxdomain,
    Silence,
}

/// Write `name` in wire form; the other client test modules borrow it.
pub(crate) fn encode_name(name: &str, buffer: &mut Vec<u8>) {
    for label in name.split('.').filter(|label| !label.is_empty()) {
        buffer.push(u8::try_from(label.len()).unwrap());
        buffer.extend_from_slice(label.as_bytes());
    }
    buffer.push(0);
}

/// Decode the question's name in presentation form and the offset just past the
/// question section (the EDNS OPT record follows it in our queries).
fn decode_question(query_data: &[u8]) -> (String, usize) {
    let mut pos = 12;
    let mut labels = Vec::new();

    loop {
        let len = usize::from(query_data[pos]);
        pos += 1;

        if len == 0 {
            break;
        }

        labels.push(String::from_utf8_lossy(&query_data[pos..pos + len]).into_owned());
        pos += len;
    }

    (labels.join("."), pos + 4)
}

/// Build a response echoing the query ID and question, with QR set and
/// the supplied flags, RCODE, answers, and authority records.
fn build_response(
    query_data: &[u8],
    flags: u16,
    rcode: u16,
    answers: &[Vec<u8>],
    authority: &[Vec<u8>],
) -> Vec<u8> {
    let (_, question_end) = decode_question(query_data);
    let mut buffer = Vec::new();
    buffer.extend_from_slice(&query_data[0..2]);
    buffer.extend_from_slice(&(0x8000 | flags | rcode).to_be_bytes());
    buffer.extend_from_slice(&1u16.to_be_bytes());
    buffer.extend_from_slice(&u16::try_from(answers.len()).unwrap().to_be_bytes());
    buffer.extend_from_slice(&u16::try_from(authority.len()).unwrap().to_be_bytes());
    buffer.extend_from_slice(&0u16.to_be_bytes());
    buffer.extend_from_slice(&query_data[12..question_end]);

    for record in answers.iter().chain(authority) {
        buffer.extend_from_slice(record);
    }

    buffer
}

/// Build the SOA of the queried name's parent zone, as a negative response's
/// authority section carries it.
fn build_parent_soa_record(query_data: &[u8]) -> Vec<u8> {
    let (qname, _) = decode_question(query_data);
    let parent = qname.split_once('.').map_or("", |(_, rest)| rest);
    let mut record = Vec::new();
    encode_name(parent, &mut record);
    record.extend_from_slice(&Rtype::SOA.to_int().to_be_bytes());
    record.extend_from_slice(&Class::IN.to_int().to_be_bytes());
    record.extend_from_slice(&3600u32.to_be_bytes());
    let mut rdata = Vec::new();
    encode_name("ns.parent.example", &mut rdata);
    encode_name("hostmaster.parent.example", &mut rdata);

    for field in [1u32, 3600, 600, 86400, 300] {
        rdata.extend_from_slice(&field.to_be_bytes());
    }

    record.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
    record.extend_from_slice(&rdata);

    record
}

/// Build one answer record owned by the question name (a pointer to offset 12).
fn build_record(rtype: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
    let mut buffer = vec![0xc0, 0x0c];
    buffer.extend_from_slice(&rtype.to_be_bytes());
    buffer.extend_from_slice(&Class::IN.to_int().to_be_bytes());
    buffer.extend_from_slice(&ttl.to_be_bytes());
    buffer.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
    buffer.extend_from_slice(rdata);

    buffer
}

/// Encode a DS record fixture with the requested key tag and TTL.
fn build_ds_record(key_tag: u16, ttl: u32) -> Vec<u8> {
    let mut rdata = key_tag.to_be_bytes().to_vec();
    rdata.extend_from_slice(&[13, 2]);
    rdata.extend_from_slice(&[0xab; 32]);
    build_record(Rtype::DS.to_int(), ttl, &rdata)
}

/// Return the record `build_ds_record` serves for `key_tag`, as the probe parses it.
fn parsed_ds_record(key_tag: u16) -> DsRecord {
    let mut rdata = key_tag.to_be_bytes().to_vec();
    rdata.extend_from_slice(&[13, 2]);
    rdata.extend_from_slice(&[0xab; 32]);

    DsRecord {
        key_tag: KeyTag::from(key_tag),
        digest_type: 2,
        rdata,
    }
}

/// Build the complete response selected by the fake server behavior.
fn build_full_response(query_data: &[u8], behavior: &ServerBehavior) -> Option<Vec<u8>> {
    let authority = [build_parent_soa_record(query_data)];

    match behavior {
        ServerBehavior::Silence => None,
        ServerBehavior::Nxdomain => Some(build_response(
            query_data,
            FLAG_AA,
            RCODE_NXDOMAIN,
            &[],
            &authority,
        )),
        ServerBehavior::Ds { aa, records } => {
            let answers: Vec<Vec<u8>> = records
                .iter()
                .map(|(key_tag, ttl)| build_ds_record(*key_tag, *ttl))
                .collect();
            Some(build_response(
                query_data,
                if *aa {
                    FLAG_AA
                } else {
                    0
                },
                0,
                &answers,
                &authority,
            ))
        }
        ServerBehavior::DsTruncatedOverUdp { records } => {
            let answers: Vec<Vec<u8>> = records
                .iter()
                .map(|(key_tag, ttl)| build_ds_record(*key_tag, *ttl))
                .collect();
            Some(build_response(query_data, FLAG_AA, 0, &answers, &authority))
        }
    }
}

/// Start a fake UDP/TCP server on one port for the test runtime lifetime.
async fn spawn_fake_server(behavior: ServerBehavior) -> SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // A port the kernel hands out for UDP may be taken for TCP, so the pair
    // is retried until both sides bind.
    let (socket, listener) = loop {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        match TcpListener::bind(socket.local_addr().unwrap()).await {
            Ok(listener) => break (Arc::new(socket), listener),
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => continue,
            Err(error) => panic!("failed to bind the fake server's TCP side: {error}"),
        }
    };
    let addr = socket.local_addr().unwrap();
    let udp_behavior = behavior.clone();

    tokio::spawn(async move {
        let mut buffer = [0; 4096];

        loop {
            let Ok((len, peer)) = socket.recv_from(&mut buffer).await else {
                return;
            };
            let query_data = &buffer[..len];
            let response = match &udp_behavior {
                ServerBehavior::DsTruncatedOverUdp { .. } => {
                    Some(build_response(query_data, FLAG_AA | FLAG_TC, 0, &[], &[]))
                }
                other => build_full_response(query_data, other),
            };
            let Some(response) = response else {
                continue;
            };

            let _ = socket.send_to(&response, peer).await;
        }
    });
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };

            let mut prefix = [0; 2];

            if stream.read_exact(&mut prefix).await.is_err() {
                continue;
            }

            let mut query_data = vec![0; usize::from(u16::from_be_bytes(prefix))];

            if stream.read_exact(&mut query_data).await.is_err() {
                continue;
            }

            let Some(response) = build_full_response(&query_data, &behavior) else {
                continue;
            };
            let mut frame = u16::try_from(response.len())
                .unwrap()
                .to_be_bytes()
                .to_vec();
            frame.extend_from_slice(&response);

            let _ = stream.write_all(&frame).await;
        }
    });

    addr
}

/// Build a validated zone name for the test.
fn zone_name(value: &str) -> ZoneName {
    ZoneName::parse(value).unwrap()
}

/// Build parent-server targets from the supplied test listener addresses.
fn build_servers(addrs: &[SocketAddr]) -> Vec<(String, Vec<SocketAddr>)> {
    addrs
        .iter()
        .map(|addr| (addr.to_string(), vec![*addr]))
        .collect()
}

/// Verify that the explicit targets retain their order and separate DS answers.
#[tokio::test]
async fn probe_parent_ds_reports_each_server_apart() {
    let first_addr = spawn_fake_server(ServerBehavior::Ds {
        aa: true,
        records: vec![(34217, 3600)],
    })
    .await;
    let second_addr = spawn_fake_server(ServerBehavior::Ds {
        aa: true,
        records: vec![(34217, 3600), (2371, 86400)],
    })
    .await;

    let parent = probe_parent_ds(
        &zone_name("example.com"),
        &format!("{first_addr}, {second_addr}"),
        TIMEOUT,
    )
    .await
    .unwrap();

    assert_eq!(
        parent,
        [
            ParentDsAnswer {
                server: first_addr.to_string(),
                records: Some(DsRecordSet {
                    records: vec![parsed_ds_record(34217)],
                    ttl: Ttl::from_secs(3600),
                }),
            },
            ParentDsAnswer {
                server: second_addr.to_string(),
                records: Some(DsRecordSet {
                    records: vec![parsed_ds_record(2371), parsed_ds_record(34217)],
                    ttl: Ttl::from_secs(3600),
                }),
            },
        ]
    );
}

/// Verify that an empty target list cannot establish that the parent serves no DS.
#[tokio::test]
async fn probe_parent_ds_rejects_an_empty_target_list() {
    assert!(matches!(
        probe_parent_ds(&zone_name("example.com"), " , ", TIMEOUT).await,
        Err(ProbeParentDsError::NoServers)
    ));
}

/// Verify that query DS retries a truncated response over TCP.
#[tokio::test]
async fn query_ds_retries_a_truncated_response_over_tcp() {
    let server_addr = spawn_fake_server(ServerBehavior::DsTruncatedOverUdp {
        records: vec![(34217, 3600)],
    })
    .await;

    let answers = query_ds(
        &zone_name("example.com"),
        &build_servers(&[server_addr]),
        TIMEOUT,
    )
    .await
    .unwrap();

    assert_eq!(
        answers,
        [ParentDsAnswer {
            server: server_addr.to_string(),
            records: Some(DsRecordSet {
                records: vec![parsed_ds_record(34217)],
                ttl: Ttl::from_secs(3600),
            }),
        }]
    );
}

/// Verify that `query_ds` reports absence per server.
#[tokio::test]
async fn query_ds_reports_absence_per_server() {
    let absent_addr = spawn_fake_server(ServerBehavior::Ds {
        aa: true,
        records: Vec::new(),
    })
    .await;
    let nxdomain_addr = spawn_fake_server(ServerBehavior::Nxdomain).await;
    let present_addr = spawn_fake_server(ServerBehavior::Ds {
        aa: true,
        records: vec![(1, 300)],
    })
    .await;

    let answers = query_ds(
        &zone_name("example.com"),
        &build_servers(&[absent_addr, nxdomain_addr]),
        TIMEOUT,
    )
    .await
    .unwrap();

    assert!(answers.iter().all(|answer| answer.records.is_none()));
    assert_eq!(answers.len(), 2);

    // A lagging server still serving the DS stays visible to the caller.
    let answers = query_ds(
        &zone_name("example.com"),
        &build_servers(&[absent_addr, present_addr]),
        TIMEOUT,
    )
    .await
    .unwrap();

    assert_eq!(
        answers
            .iter()
            .map(|answer| answer.records.as_ref().map(DsRecordSet::key_tags))
            .collect::<Vec<_>>(),
        vec![None, Some(vec![KeyTag::from(1)])]
    );
}

/// Verify that query DS fails when a server is silent or not authoritative.
#[tokio::test]
async fn query_ds_fails_when_a_server_is_silent_or_not_authoritative() {
    let absent_addr = spawn_fake_server(ServerBehavior::Ds {
        aa: true,
        records: Vec::new(),
    })
    .await;
    let silent_addr = spawn_fake_server(ServerBehavior::Silence).await;
    let error = query_ds(
        &zone_name("example.com"),
        &build_servers(&[absent_addr, silent_addr]),
        Duration::from_millis(200),
    )
    .await
    .unwrap_err();

    assert!(
        error.to_string().contains(&silent_addr.to_string()),
        "{error}"
    );
    assert!(error.to_string().contains("timeout"), "{error}");

    let cache_addr = spawn_fake_server(ServerBehavior::Ds {
        aa: false,
        records: Vec::new(),
    })
    .await;
    let error = query_ds(
        &zone_name("example.com"),
        &build_servers(&[cache_addr]),
        TIMEOUT,
    )
    .await
    .unwrap_err();

    assert!(error.to_string().contains("not authoritative"), "{error}");
}

/// Verify that `query_ds` falls through to the next address of a server.
#[tokio::test]
async fn query_ds_falls_through_to_the_next_address_of_a_server() {
    let silent_addr = spawn_fake_server(ServerBehavior::Silence).await;
    let present_addr = spawn_fake_server(ServerBehavior::Ds {
        aa: true,
        records: vec![(7, 60)],
    })
    .await;
    let servers = vec![(
        "ns1.parent.example".to_string(),
        vec![silent_addr, present_addr],
    )];

    let answers = query_ds(
        &zone_name("example.com"),
        &servers,
        Duration::from_millis(200),
    )
    .await
    .unwrap();

    assert_eq!(
        answers
            .iter()
            .map(|answer| answer.records.as_ref().map(DsRecordSet::key_tags))
            .collect::<Vec<_>>(),
        vec![Some(vec![KeyTag::from(7)])]
    );
}

/// Verify that `resolve_parent_ns_addrs` rejects an unresolvable entry.
#[tokio::test]
async fn resolve_parent_ns_addrs_rejects_an_unresolvable_entry() {
    let error = resolve_parent_ns_addrs("127.0.0.1:5353,nx.invalid", TIMEOUT)
        .await
        .unwrap_err();

    assert!(error.to_string().contains("nx.invalid"), "{error}");

    let servers = resolve_parent_ns_addrs("127.0.0.1:5353, 192.0.2.1", TIMEOUT)
        .await
        .unwrap();

    assert_eq!(servers.len(), 2);
    assert_eq!(servers[1].0, "192.0.2.1");
    assert_eq!(
        servers[1].1,
        ["192.0.2.1:53".parse::<SocketAddr>().unwrap()]
    );
}
