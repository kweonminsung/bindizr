use bindizr_service::error::ErrorCode;

use super::*;

/// Verify that the daemon acknowledges exactly the one transition it accepted.
#[tokio::test]
async fn control_channel_accepts_one_transition() {
    let (sender, mut receiver) = channel();
    sender.send(DaemonControl::Restart).await.unwrap();
    sender.send(DaemonControl::Restart).await.unwrap();
    let error = sender.send(DaemonControl::Shutdown).await.unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidInput);

    assert_eq!(receiver.recv().await, Some(DaemonControl::Restart));
    sender.send(DaemonControl::Restart).await.unwrap();
    assert!(receiver.try_recv().is_err());
    assert!(sender.send(DaemonControl::Shutdown).await.is_err());

    drop(receiver);
    assert!(sender.send(DaemonControl::Restart).await.is_err());
}
