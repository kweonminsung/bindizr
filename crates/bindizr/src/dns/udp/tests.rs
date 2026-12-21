use std::time::Duration;

use bindizr_core::dns::message::EncodeMessageError;
use tokio::{net, time};

use super::*;

/// Exchange datagrams through connected clients, which accept replies only
/// from the address and port they queried.
async fn exchange(bind_ip: IpAddr, destination_ips: &[IpAddr]) {
    let socket = net::UdpSocket::bind((bind_ip, 0)).await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let socket = Arc::new(UdpSocket::new(socket).unwrap());
    let mut clients = Vec::new();

    for (index, destination_ip) in destination_ips.iter().enumerate() {
        let client_ip = if destination_ip.is_ipv4() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        };

        let client = net::UdpSocket::bind((client_ip, 0)).await.unwrap();
        client.connect((*destination_ip, port)).await.unwrap();
        client.send(&[u8::try_from(index).unwrap()]).await.unwrap();

        clients.push(client);
    }

    let mut received = Vec::new();

    for _ in destination_ips {
        let mut buffer = [0; 128];

        let (len, target) = time::timeout(Duration::from_secs(2), socket.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();

        let index = usize::from(buffer[0]);

        assert_eq!(
            target.local_ip.to_canonical(),
            destination_ips[index],
            "index={index}, target={target:?}"
        );
        assert_eq!(
            target.client_addr.ip(),
            clients[index].local_addr().unwrap().ip(),
            "index={index}, target={target:?}"
        );
        received.push((target, buffer[..len].to_vec()));
    }

    // Responses retain their own destination even after other packets arrive.
    let mut replies = JoinSet::new();

    for (target, response) in received.into_iter().rev() {
        let socket = socket.clone();

        replies.spawn(async move {
            socket
                .send_to(&response, target, ResponseLimit::UDP)
                .await
                .unwrap()
        });
    }

    while let Some(result) = replies.join_next().await {
        assert_eq!(result.unwrap(), 1);
    }

    for (index, client) in clients.into_iter().enumerate() {
        let mut buffer = [0; 128];

        let (len, peer) = time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();

        assert_eq!(
            peer,
            SocketAddr::new(destination_ips[index], port),
            "index={index}"
        );
        assert_eq!(&buffer[..len], &[u8::try_from(index).unwrap()]);
    }
}

/// Verify that specific IPv4 and IPv6 listeners preserve their configured address.
#[tokio::test]
async fn udp_replies_from_bound_address() {
    for ip in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ] {
        exchange(ip, &[ip]).await;
    }
}

/// Verify that IPv4 wildcard listeners reply using the packet's destination address.
#[tokio::test]
async fn udp_preserves_destination_when_bound_to_ipv4_wildcard() {
    exchange(Ipv4Addr::UNSPECIFIED.into(), &[Ipv4Addr::LOCALHOST.into()]).await;
}

/// Verify that IPv6 wildcard listeners also handle IPv4-mapped requests on the same socket.
#[tokio::test]
async fn udp_preserves_both_address_families_when_bound_to_ipv6_wildcard() {
    exchange(
        Ipv6Addr::UNSPECIFIED.into(),
        &[
            Ipv6Addr::LOCALHOST.into(),
            Ipv4Addr::LOCALHOST.into(),
            Ipv6Addr::LOCALHOST.into(),
        ],
    )
    .await;
}

/// Verify that Linux routes distinct 127/8 destinations locally without interface aliases.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn udp_preserves_destination_across_interleaved_requests() {
    let destination_ips = [
        Ipv4Addr::new(127, 0, 0, 2).into(),
        Ipv4Addr::LOCALHOST.into(),
        Ipv4Addr::new(127, 0, 0, 3).into(),
        Ipv4Addr::new(127, 0, 0, 2).into(),
    ];

    exchange(Ipv4Addr::UNSPECIFIED.into(), &destination_ips).await;
    exchange(Ipv6Addr::UNSPECIFIED.into(), &destination_ips).await;
}

/// Verify that a truncated datagram is rejected before it can be parsed or answered.
#[tokio::test]
async fn recv_from_rejects_truncated_datagram() {
    let socket = net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let socket = UdpSocket::new(socket).unwrap();

    let client = net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(&[0; 32], addr).await.unwrap();
    let result = time::timeout(Duration::from_secs(2), socket.recv_from(&mut [0; 4]))
        .await
        .unwrap();

    assert!(matches!(result, Err(UdpError::Truncated)));
}

/// Verify that missing packet information never falls back to an OS-selected source address.
#[tokio::test]
async fn recv_from_rejects_missing_destination() {
    let socket = net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let socket = UdpSocket { socket };

    let client = net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client
        .send_to(&[0; 32], (Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    let result = time::timeout(Duration::from_secs(2), socket.recv_from(&mut [0; 128]))
        .await
        .unwrap();

    assert!(matches!(result, Err(UdpError::MissingDestination)));
}

/// Verify that the final UDP guard rejects overflow before I/O and allows the exact boundary.
#[tokio::test]
async fn udp_send_enforces_the_response_budget() {
    let socket = net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let socket = UdpSocket::new(socket).unwrap();

    let client = net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client
        .connect(socket.socket.local_addr().unwrap())
        .await
        .unwrap();
    client.send(&[0]).await.unwrap();
    let (_, target) = socket.recv_from(&mut [0; 1]).await.unwrap();

    assert!(matches!(
        socket.send_to(&[0; 513], target, ResponseLimit::UDP).await,
        Err(DnsError::Protocol(EncodeMessageError::TooLarge {
            len: 513,
            max_len: 512
        }))
    ));
    assert!(
        matches!(client.try_recv(&mut [0; 1024]), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
    );
    assert_eq!(
        socket
            .send_to(&[1; 512], target, ResponseLimit::UDP)
            .await
            .unwrap(),
        512
    );
    let mut buffer = [0; 1024];

    assert_eq!(
        time::timeout(Duration::from_secs(1), client.recv(&mut buffer))
            .await
            .unwrap()
            .unwrap(),
        512
    );
}
