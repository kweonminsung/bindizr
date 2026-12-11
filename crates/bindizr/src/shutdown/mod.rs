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
mod tests;
