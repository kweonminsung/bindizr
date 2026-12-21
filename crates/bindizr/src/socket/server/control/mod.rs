use std::process;

use bindizr_service::error::ServiceError;
use bindizr_service::types::MessageResponse;
use tokio::sync::mpsc::{Receiver, Sender};
use tokio::sync::{Mutex, mpsc, oneshot};

use crate::socket::server::{SocketContext, status};
use crate::socket::types::{DaemonResponse, DaemonRestartResponse};

/// Daemon lifecycle transitions requestable over the control socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DaemonControl {
    Shutdown,
    Restart,
}

/// A requested transition and the socket command waiting for the daemon's decision.
#[derive(Debug)]
pub(crate) struct DaemonControlRequest {
    control: DaemonControl,
    accepted: oneshot::Sender<()>,
}

impl DaemonControlRequest {
    /// Acknowledge the transition selected by the daemon's lifecycle loop.
    pub(crate) fn accept(self) -> DaemonControl {
        let _ = self.accepted.send(());
        self.control
    }
}

/// Acknowledges the one transition this daemon can take.
#[derive(Debug)]
pub(crate) struct DaemonControlSender {
    sender: Sender<DaemonControlRequest>,
    accepted: Mutex<Option<DaemonControl>>,
}

impl DaemonControlSender {
    /// Wait for the daemon to accept the transition and acknowledge repeats while it listens.
    async fn send(&self, control: DaemonControl) -> Result<(), ServiceError> {
        let mut accepted = self.accepted.lock().await;

        if self.sender.is_closed() {
            return Err(ServiceError::internal("daemon control channel is closed"));
        }

        match *accepted {
            Some(previous) if previous == control => return Ok(()),
            Some(_) => {
                return Err(ServiceError::invalid_input(
                    "the daemon already accepted a different control transition",
                ));
            }
            None => {}
        }

        let (accepted_tx, accepted_rx) = oneshot::channel();
        self.sender
            .try_send(DaemonControlRequest {
                control,
                accepted: accepted_tx,
            })
            .map_err(|error| {
                ServiceError::internal_with_source(
                    "failed to queue the daemon control transition",
                    error,
                )
            })?;
        accepted_rx.await.map_err(|error| {
            ServiceError::internal_with_source("the daemon did not accept the transition", error)
        })?;
        *accepted = Some(control);
        Ok(())
    }
}

/// Build the control channel: the sender lives in the socket server, the daemon's
/// lifecycle loop awaits the receiver.
pub(crate) fn build_channel() -> (DaemonControlSender, Receiver<DaemonControlRequest>) {
    let (sender, receiver) = mpsc::channel(1);
    let sender = DaemonControlSender {
        sender,
        accepted: Mutex::new(None),
    };
    (sender, receiver)
}

/// Request daemon shutdown and acknowledge the control request.
pub(crate) async fn shutdown(
    socket_cx: &SocketContext,
) -> Result<DaemonResponse<MessageResponse>, ServiceError> {
    socket_cx.control().send(DaemonControl::Shutdown).await?;
    let message = "Bindizr is shutting down".to_string();
    Ok(MessageResponse { message }.into())
}

/// Request restart and identify the daemon instance that accepted it.
pub(crate) async fn restart(
    socket_cx: &SocketContext,
) -> Result<DaemonResponse<DaemonRestartResponse>, ServiceError> {
    socket_cx.control().send(DaemonControl::Restart).await?;
    Ok(DaemonResponse {
        message: "Bindizr is restarting".to_string(),
        data: DaemonRestartResponse {
            pid: process::id(),
            started_at_ms: status::started_at_ms(socket_cx.daemon()),
        },
    })
}

/// Reload the daemon configuration and return the result.
pub(crate) fn reload_config(
    socket_cx: &SocketContext,
) -> Result<DaemonResponse<MessageResponse>, ServiceError> {
    let changed = socket_cx.reloader().reload(socket_cx.daemon())?;

    let message = if changed.is_empty() {
        "Configuration reloaded; nothing changed".to_string()
    } else {
        format!("Configuration reloaded: {} changed", changed.join(", "))
    };

    Ok(MessageResponse { message }.into())
}

#[cfg(test)]
mod tests;
