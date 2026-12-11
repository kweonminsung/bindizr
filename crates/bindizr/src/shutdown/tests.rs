use std::time::Duration;

use tokio::time;

use super::*;

/// Verify that a trigger remains visible even when the first subscriber arrives afterward.
#[tokio::test]
async fn waiter_observes_triggers_before_and_after_subscription() {
    let late = Shutdown::new();
    late.trigger();

    time::timeout(Duration::from_secs(1), late.waiter())
        .await
        .unwrap();

    let early = Shutdown::new();
    let waiter = early.waiter();
    early.trigger();

    time::timeout(Duration::from_secs(1), waiter).await.unwrap();
}

/// Verify that the waiter observes the last signal owner's drop and does not own the signal.
#[tokio::test(start_paused = true)]
async fn waiter_finishes_when_the_last_signal_owner_drops() {
    let shutdown = Shutdown::new();
    let other = shutdown.clone();
    let waiter = shutdown.waiter();
    tokio::pin!(waiter);

    drop(shutdown);
    assert!(
        time::timeout(Duration::from_secs(1), &mut waiter)
            .await
            .is_err()
    );

    drop(other);
    time::timeout(Duration::from_secs(1), waiter).await.unwrap();
}
