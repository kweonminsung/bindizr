//! The signal every front end stops on.

use std::future::Future;
use std::sync::Arc;

use tokio_util::sync::{CancellationToken, DropGuard};

/// A shutdown signal that also fires when its last owner drops it.
#[derive(Debug, Clone)]
pub(crate) struct Shutdown {
    signal: Arc<DropGuard>,
}

impl Default for Shutdown {
    /// Create a shutdown signal that has not been triggered.
    fn default() -> Self {
        Self::new()
    }
}

impl Shutdown {
    /// Create a shared shutdown signal.
    pub(crate) fn new() -> Self {
        Self {
            signal: Arc::new(CancellationToken::new().drop_guard()),
        }
    }

    /// Signal all listeners to begin shutdown.
    pub(crate) fn trigger(&self) {
        self.signal.token().cancel();
    }

    /// Resolve once [`Shutdown::trigger`] has been called, before or after.
    pub(crate) fn waiter(&self) -> impl Future<Output = ()> + Send + 'static {
        self.signal.token().clone().cancelled_owned()
    }
}

#[cfg(test)]
mod tests {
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
}
