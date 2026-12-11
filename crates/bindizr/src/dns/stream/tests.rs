use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::time;

use super::*;

/// Verify that a known failure suppresses queued frames and wakes connection waiters.
#[tokio::test]
async fn failed_connection_suppresses_queued_responses() {
    use tokio::io::AsyncReadExt as _;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (client, accepted) = tokio::join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    );
    let mut client = client.unwrap();
    let (_, writer) = DnsStream::Tcp(accepted.unwrap().0).into_split();
    let writer = Arc::new(writer);

    let guard = writer.writer.lock().await;
    let pending: Vec<_> = (0..3)
        .map(|_| {
            let writer = writer.clone();
            tokio::spawn(async move { writer.write_message(b"response").await })
        })
        .collect();

    writer.fail();

    time::timeout(Duration::from_secs(1), writer.failed())
        .await
        .unwrap();

    drop(guard);

    for task in pending {
        assert!(matches!(task.await.unwrap(), Err(DnsError::PeerClosed)));
    }

    writer.shutdown().await.unwrap();

    drop(writer);
    let mut received = Vec::new();

    time::timeout(Duration::from_secs(1), client.read_to_end(&mut received))
        .await
        .unwrap()
        .unwrap();

    assert!(received.is_empty());
}
