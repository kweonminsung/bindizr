use bindizr_service::error::ErrorCode;

use super::*;

/// Verify that the daemon acknowledges exactly the one transition it accepted.
#[tokio::test]
async fn control_channel_accepts_one_transition() {
    let (sender, mut receiver) = build_channel();
    let (result, ()) = tokio::join!(sender.send(DaemonControl::Restart), async {
        let request = receiver.recv().await.unwrap();
        assert_eq!(request.accept(), DaemonControl::Restart);
    });
    result.unwrap();
    sender.send(DaemonControl::Restart).await.unwrap();
    let error = sender.send(DaemonControl::Shutdown).await.unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidInput);

    assert!(receiver.try_recv().is_err());

    drop(receiver);
    assert!(sender.send(DaemonControl::Restart).await.is_err());
}

/// Verify that a queued request fails if the daemon stops before accepting it.
#[tokio::test]
async fn control_channel_rejects_unaccepted_request_when_receiver_exits() {
    let (sender, mut receiver) = build_channel();
    let (result, ()) = tokio::join!(sender.send(DaemonControl::Shutdown), async move {
        assert!(receiver.recv().await.is_some());
    });
    let error = result.unwrap_err();
    assert_eq!(error.code(), ErrorCode::Internal);
}
