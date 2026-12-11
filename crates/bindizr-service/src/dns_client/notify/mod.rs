//! Outbound NOTIFY: one connected socket per active target multiplexes its
//! transactions, and the errors an acknowledgement can end in.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Weak};
use std::time::Duration;
use std::{future, io};

use bindizr_core::dns::message::{Keepalive, OptRcode, QueryMetadata, ResponseLimit};
use bindizr_core::dns::name::WireName;
use bindizr_core::dns::query::ParseResponseError;
use bindizr_core::dns::tsig::{
    ResponseVerifier, SignRequestError, TsigSigningKey, VerifyResponseError,
};
use bindizr_core::dns::{message, query, tsig};
use thiserror::Error;
use tokio::net::UdpSocket;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use tokio::sync::oneshot::{Receiver, Sender};
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::time;
use tokio::time::Instant;

use crate::dns_client::{ExchangeMessageError, UDP_RESPONSE_BUFFER_LEN};

/// Why one NOTIFY to one address was not acknowledged.
#[derive(Debug, Error)]
pub(crate) enum SendNotifyError {
    /// A socket failure shared by its pending requests.
    #[error("{0}")]
    Io(#[source] Arc<io::Error>),
    #[error(transparent)]
    Sign(#[from] SignRequestError),
    #[error(transparent)]
    Exchange(#[from] ExchangeMessageError),
    #[error(transparent)]
    Verify(#[from] VerifyResponseError),
    #[error(transparent)]
    Response(#[from] ParseResponseError),
    #[error("NOTIFY socket worker stopped")]
    WorkerStopped(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// A daemon's active NOTIFY target sockets; idle sockets have no strong owner.
#[derive(Debug)]
pub(crate) struct NotifyClient {
    targets: Mutex<HashMap<SocketAddr, Weak<TargetSocket>>>,
}

impl Default for NotifyClient {
    /// Create an empty target socket pool.
    fn default() -> Self {
        Self {
            targets: Mutex::new(HashMap::new()),
        }
    }
}

/// The sender keeps its socket task alive until its last transaction completes.
#[derive(Debug)]
struct TargetSocket {
    jobs: UnboundedSender<PendingNotify>,
    ids: Mutex<HashSet<u16>>,
}

impl TargetSocket {
    /// Reserve an unpredictable ID, never reusing one on this socket.
    async fn reserve_id(&self) -> Option<u16> {
        let mut ids = self.ids.lock().await;

        if ids.len() > usize::from(u16::MAX) {
            return None;
        }

        loop {
            let id = rand::random();
            if ids.insert(id) {
                return Some(id);
            }
        }
    }
}

/// One immutable datagram, its verifier, and the timer for its current attempt.
#[derive(Debug)]
struct PendingNotify {
    /// The ID reserved on the target socket, which keys the request.
    id: u16,
    request: Vec<u8>,
    limit: ResponseLimit,
    verifier: Option<ResponseVerifier>,
    timeout: Duration,
    retries_left: u32,
    deadline: Instant,
    waiting: bool,
    sent: bool,
    qname: WireName,
    reply: Sender<Result<(), SendNotifyError>>,
}

impl NotifyClient {
    /// Get a target socket and reserve an ID before the request is signed.
    async fn reserve(
        &self,
        server_addr: SocketAddr,
    ) -> Result<(Arc<TargetSocket>, u16), ExchangeMessageError> {
        let mut targets = self.targets.lock().await;
        targets.retain(|_, target| target.strong_count() != 0);

        if let Some(target) = targets.get(&server_addr).and_then(Weak::upgrade)
            && !target.jobs.is_closed()
            && let Some(id) = target.reserve_id().await
        {
            return Ok((target, id));
        }

        // A fresh socket avoids reusing IDs that late replies could still carry.
        let socket = UdpSocket::bind(if server_addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })
        .await?;
        socket.connect(server_addr).await?;

        let (jobs_tx, jobs) = mpsc::unbounded_channel();
        let target = Arc::new(TargetSocket {
            jobs: jobs_tx,
            ids: Mutex::new(HashSet::new()),
        });

        let id = target
            .reserve_id()
            .await
            .expect("a new socket has unused IDs");

        targets.insert(server_addr, Arc::downgrade(&target));
        tokio::spawn(serve(server_addr, socket, jobs));

        Ok((target, id))
    }

    /// Send a NOTIFY request, retrying the same bytes/socket only on silence.
    pub(crate) async fn send(
        &self,
        qname: &WireName,
        server_addr: SocketAddr,
        timeout: Duration,
        retries: u32,
        key: Option<&TsigSigningKey>,
    ) -> Result<NotifyHandle, SendNotifyError> {
        let (target, id) = self.reserve(server_addr).await?;

        let mut builder = query::build_notify_query(id, qname, key);
        let verifier = key
            .map(|key| tsig::sign_request(&mut builder, key.clone()))
            .transpose()?;
        let query = builder.finish();
        let limit = QueryMetadata::parse(&query, Keepalive::None)
            .map_err(ExchangeMessageError::from)?
            .response_limit();
        let (reply, response) = oneshot::channel();
        let request = PendingNotify {
            id,
            request: query,
            limit,
            verifier,
            timeout,
            retries_left: retries,
            qname: qname.clone(),
            deadline: Instant::now() + timeout,
            waiting: false,
            sent: false,
            reply,
        };

        // The worker starts I/O before the caller waits on the handle.
        target
            .jobs
            .send(request)
            .map_err(|source| SendNotifyError::WorkerStopped(Box::new(source)))?;

        Ok(NotifyHandle { target, response })
    }
}

/// A handle keeps its shared socket alive until its caller finishes or cancels.
#[derive(Debug)]
pub(crate) struct NotifyHandle {
    target: Arc<TargetSocket>,
    response: Receiver<Result<(), SendNotifyError>>,
}

/// Whether the caller requires a positive acknowledgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotifyReplyRequirement {
    /// Treat an authenticated NOTIMP as a completed send.
    Completion,
    /// Require NOERROR to record acceptance by the secondary.
    Acceptance,
}

impl NotifyHandle {
    /// Wait for the matching authenticated reply or the final transport error.
    pub(crate) async fn wait(
        self,
        requirement: NotifyReplyRequirement,
    ) -> Result<(), SendNotifyError> {
        let result = self
            .response
            .await
            .map_err(|source| SendNotifyError::WorkerStopped(Box::new(source)))?;

        drop(self.target);

        match (requirement, result) {
            (
                NotifyReplyRequirement::Completion,
                Err(SendNotifyError::Response(ParseResponseError::Rcode {
                    rcode: OptRcode::NOTIMP,
                })),
            ) => Ok(()),
            (_, result) => result,
        }
    }
}

/// Run all outstanding transactions for a connected peer without per-zone tasks.
async fn serve(
    server_addr: SocketAddr,
    socket: UdpSocket,
    mut jobs: UnboundedReceiver<PendingNotify>,
) {
    let mut requests: HashMap<u16, PendingNotify> = HashMap::new();

    // Each request has one timer for either sending or waiting for its reply.
    let mut timers = BTreeSet::new();
    let mut ready = VecDeque::new();
    let mut accepting = true;
    let mut buffer = [0; UDP_RESPONSE_BUFFER_LEN];

    loop {
        // A cancelled caller no longer needs retries.
        requests.retain(|id, request| {
            if request.reply.is_closed() {
                timers.remove(&(request.deadline, *id));
                false
            } else {
                true
            }
        });

        while ready.front().is_some_and(|id| !requests.contains_key(id)) {
            ready.pop_front();
        }

        if !accepting && requests.is_empty() {
            break;
        }

        let deadline = timers.first().map(|(time, _)| *time);

        tokio::select! {
            job = jobs.recv(), if accepting => match job {
                Some(request) => {
                    let id = request.id;
                    timers.insert((request.deadline, id));
                    requests.insert(id, request);
                    ready.push_back(id);
                }
                None => accepting = false,
            },

            () = async {
                match deadline {
                    Some(deadline) => time::sleep_until(deadline).await,
                    None => future::pending().await
                }
            } => {
                let (_, id) = timers.pop_first().expect("a timer woke this branch");
                let request = requests
                    .get_mut(&id)
                    .expect("timers belong to live requests");

                if request.waiting && request.retries_left > 0 {
                    request.retries_left -= 1;

                    // Keep `sent` true so a late reply can finish a queued retry.
                    request.waiting = false;
                    request.deadline = Instant::now() + request.timeout;
                    timers.insert((request.deadline, id));
                    ready.push_back(id);
                    log::info!(
                        "Retransmitting NOTIFY to {server_addr} after {:?} of silence",
                        request.timeout
                    );
                } else {
                    let request = requests
                        .remove(&id)
                        .expect("timers belong to live requests");
                    // A shared worker's timer ended. No timeout future returned an error.
                    let error = if request.waiting {
                        ExchangeMessageError::ResponseTimedOut {
                            what: "NOTIFY",
                            addr: server_addr,
                            source: None,
                        }
                    } else {
                        ExchangeMessageError::SendTimedOut { what: "NOTIFY", source: None }
                    };
                    let _ = request.reply.send(Err(error.into()));
                }
            },

            result = socket.writable(), if !ready.is_empty() => {
                if let Err(error) = result {
                    fail_requests(&mut requests, error);
                    break;
                }

                let id = *ready.front().expect("this branch runs only with a ready request");
                let request = requests
                    .get_mut(&id)
                    .expect("ready IDs belong to live requests");

                // Readiness can become stale before the actual send attempt.
                match socket.try_send(&request.request) {
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {},
                    Err(error) => {
                        fail_requests(&mut requests, error);
                        break;
                    }
                    Ok(sent) => {
                        ready.pop_front();
                        timers.remove(&(request.deadline, id));

                        if sent == request.request.len() {
                            request.waiting = true;
                            request.sent = true;
                            request.deadline = Instant::now() + request.timeout;
                            timers.insert((request.deadline, id));
                        } else {
                            let request = requests
                                .remove(&id)
                                .expect("the sent request is live");
                            let _ = request
                                .reply
                                .send(Err(ExchangeMessageError::IncompleteSend {
                                    what: "NOTIFY",
                                    addr: server_addr,
                                    sent,
                                    len: request.request.len(),
                                }
                                .into()));
                        }
                    }
                }
            },

            result = socket.recv(&mut buffer), if !requests.is_empty() => {
                let received = match result {
                    Ok(len) => len,
                    Err(error) => {
                        fail_requests(&mut requests, error);
                        break;
                    }
                };
                let response = &buffer[..received];

                let Some(id) = message::extract_id(response) else {
                    continue;
                };
                let Some(request) = requests.get(&id) else {
                    continue;
                };

                // Unrelated replies must neither consume the request nor extend its deadline.
                if request.limit.validate_len(received).is_err()
                    || !request.sent
                    || !query::matches_response_to_request(&request.request, response)
                {
                    continue;
                }

                let verified = request
                    .verifier
                    .as_ref()
                    .map(|verifier| tsig::verify_response(verifier, response))
                    .transpose();

                if let Err(error) = &verified
                    && !error.is_authenticated()
                {
                    log::warn!(
                        "Ignoring an unauthenticated NOTIFY response from {server_addr}: {error}"
                    );
                    continue;
                }

                // A matching reply or an authenticated error completes this request.
                let request = requests
                    .remove(&id)
                    .expect("the matched request is live");
                timers.remove(&(request.deadline, id));

                let result = verified.map_err(SendNotifyError::Verify).and_then(|_| {
                    let result = query::validate_notify_response(id, &request.qname, response);
                    // RFC 1996, Section 3.12: a validated NOTIMP completes the transaction.
                    if matches!(result, Err(ParseResponseError::Rcode { rcode: OptRcode::NOTIMP })) {
                        log::warn!(
                            "Server {server_addr} does not support NOTIFY; transaction complete"
                        );
                    }
                    result.map_err(SendNotifyError::Response)
                });

                let _ = request.reply.send(result);
            },
        }
    }
}

/// End every outstanding request to a peer on a connected-socket ICMP/I/O error.
fn fail_requests(requests: &mut HashMap<u16, PendingNotify>, error: io::Error) {
    let error = Arc::new(error);
    for (_, request) in requests.drain() {
        let _ = request.reply.send(Err(SendNotifyError::Io(error.clone())));
    }
}

#[cfg(test)]
mod tests;
