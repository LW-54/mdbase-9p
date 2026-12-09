use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use mdbn_wire::Wire;
use mdbn_wire::cbor::Cbor;
use mdbn_wire::client::{ClientFrame, ClientPush, ClientRequest, FileChunk, HelloResult, Problem};
use mdbn_wire::common::B16;
use tokio::sync::{Mutex, RwLock, broadcast, mpsc, oneshot};

use crate::carrier::FrameChannel;
use crate::error::{MdbaseError, Result};
use crate::types::{cbor_opt, cbor_req, cbor_struct_map};

/// Default per-RPC timeout.
pub const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_secs(30);

/// Result of establishing a single handshaken session over any transport.
pub struct ConnectedSession {
    pub channel: FrameChannel,
    pub hello: HelloResult,
    pub transport_label: String,
}

/// Abstract reconnect factory for re-establishing a replica session after disconnects
/// (e.g. Cloudflare Durable Object `1012 rehandshake`, relay idle/token-expiry close, or daemon restart).
#[async_trait]
pub trait SessionConnector: Send + Sync {
    /// Open a fresh handshaken session.
    ///
    /// # Errors
    /// Returns an error if token refresh, route lookup, transport I/O, or `hello` fails.
    async fn connect(&self) -> Result<ConnectedSession>;
}

#[derive(Debug)]
pub(crate) enum StreamEvent {
    Chunk(FileChunk),
    Failed(Problem),
}

#[derive(Default)]
struct FileStreamRouter {
    active: HashMap<u64, mpsc::UnboundedSender<StreamEvent>>,
    early: HashMap<u64, Vec<StreamEvent>>,
}

impl FileStreamRouter {
    fn push(&mut self, stream: u64, event: StreamEvent) {
        let is_terminal = match &event {
            StreamEvent::Chunk(c) => c.last,
            StreamEvent::Failed(_) => true,
        };
        if let Some(tx) = self.active.get(&stream) {
            let _ = tx.send(event);
            if is_terminal {
                self.active.remove(&stream);
            }
        } else {
            self.early.entry(stream).or_default().push(event);
        }
    }

    fn claim(&mut self, stream: u64) -> mpsc::UnboundedReceiver<StreamEvent> {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut finished = false;
        if let Some(buffered) = self.early.remove(&stream) {
            for ev in buffered {
                if matches!(ev, StreamEvent::Chunk(ref c) if c.last)
                    || matches!(ev, StreamEvent::Failed(_))
                {
                    finished = true;
                }
                let _ = tx.send(ev);
            }
        }
        if !finished {
            self.active.insert(stream, tx);
        }
        rx
    }

    fn release(&mut self, stream: u64) {
        self.active.remove(&stream);
        self.early.remove(&stream);
    }

    fn fail_all_with_closed(&mut self) {
        self.active.clear();
        self.early.clear();
    }
}

struct LiveSession {
    hello: HelloResult,
    transport_label: String,
    outbound_tx: mpsc::Sender<ClientFrame>,
    pending: Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Cbor>>>>>,
    streams: Arc<Mutex<FileStreamRouter>>,
    closed: Arc<AtomicBool>,
}

impl LiveSession {
    fn spawn(connected: ConnectedSession, push_tx: broadcast::Sender<ClientPush>) -> Arc<Self> {
        let pending: Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Cbor>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let streams = Arc::new(Mutex::new(FileStreamRouter::default()));
        let closed = Arc::new(AtomicBool::new(false));

        let session = Arc::new(Self {
            hello: connected.hello,
            transport_label: connected.transport_label,
            outbound_tx: connected.channel.outbound_tx,
            pending: pending.clone(),
            streams: streams.clone(),
            closed: closed.clone(),
        });

        let mut inbound_rx = connected.channel.inbound_rx;
        tokio::spawn(async move {
            let mut saw_closed_push = false;
            while let Some(frame) = inbound_rx.recv().await {
                match frame {
                    ClientFrame::Response(resp) => {
                        let tx = pending.lock().await.remove(&resp.id);
                        if let Some(tx) = tx {
                            let res = if let Some(problem) = resp.problem {
                                Err(MdbaseError::from_problem(problem))
                            } else {
                                Ok(resp.result.unwrap_or(Cbor::Null))
                            };
                            let _ = tx.send(res);
                        }
                    }
                    ClientFrame::Push(push) => match push.kind.as_str() {
                        "file_chunk" => match FileChunk::from_cbor(&push.payload) {
                            Ok(chunk) => {
                                streams
                                    .lock()
                                    .await
                                    .push(chunk.stream, StreamEvent::Chunk(chunk));
                            }
                            Err(e) => {
                                tracing::warn!(error = %e, "invalid file_chunk push payload");
                            }
                        },
                        "file_stream_failed" => {
                            if let Ok(m) = cbor_struct_map(&push.payload, "file_stream_failed")
                                && let (Ok(stream_c), Ok(prob_c)) =
                                    (cbor_req(m, 0, "stream"), cbor_req(m, 1, "problem"))
                                && let (Ok(stream_id), Ok(prob)) =
                                    (u64::from_cbor(stream_c), Problem::from_cbor(prob_c))
                            {
                                streams
                                    .lock()
                                    .await
                                    .push(stream_id, StreamEvent::Failed(prob));
                            }
                        }
                        "closed" => {
                            saw_closed_push = true;
                            if let Ok(prob) = Problem::from_cbor(&push.payload) {
                                tracing::info!(
                                    code = %prob.code,
                                    message = %prob.message,
                                    "replica closed session"
                                );
                            }
                            let _ = push_tx.send(push);
                            break;
                        }
                        _ => {
                            let _ = push_tx.send(push);
                        }
                    },
                    ClientFrame::Request(_) => {
                        // Server callbacks (e.g. fence) are not negotiated by default.
                    }
                }
            }

            closed.store(true, Ordering::Release);
            let drained: Vec<_> = pending.lock().await.drain().map(|(_, tx)| tx).collect();
            for tx in drained {
                let _ = tx.send(Err(MdbaseError::Closed));
            }
            streams.lock().await.fail_all_with_closed();
            if !saw_closed_push {
                let _ = push_tx.send(ClientPush {
                    kind: "disconnected".to_owned(),
                    payload: Cbor::Null,
                });
            }
        });

        session
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.outbound_tx.is_closed()
    }
}

/// Multiplexed client session over a connected `FrameChannel`, with optional transparent reconnect.
pub struct CollectionClient {
    initial_hello: HelloResult,
    live: RwLock<Arc<LiveSession>>,
    connector: Option<Arc<dyn SessionConnector>>,
    reconnect_lock: Mutex<()>,
    reconnect_count: AtomicU64,
    next_id: AtomicU64,
    push_tx: broadcast::Sender<ClientPush>,
}

impl CollectionClient {
    /// Wrap an already handshaken `(FrameChannel, HelloResult)` (non-reconnectable).
    #[must_use]
    pub fn from_channel(channel: FrameChannel, hello: HelloResult) -> Arc<Self> {
        Self::from_channel_labeled(channel, hello, "channel".to_owned())
    }

    /// Wrap an already handshaken `(FrameChannel, HelloResult)` with a transport label.
    #[must_use]
    pub fn from_channel_labeled(
        channel: FrameChannel,
        hello: HelloResult,
        transport_label: String,
    ) -> Arc<Self> {
        let (push_tx, _) = broadcast::channel(256);
        let initial_hello = hello.clone();
        let live = LiveSession::spawn(
            ConnectedSession {
                channel,
                hello,
                transport_label,
            },
            push_tx.clone(),
        );
        Arc::new(Self {
            initial_hello,
            live: RwLock::new(live),
            connector: None,
            reconnect_lock: Mutex::new(()),
            reconnect_count: AtomicU64::new(0),
            next_id: AtomicU64::new(2),
            push_tx,
        })
    }

    /// Connect via `connector` and keep it for transparent auto-reconnect on disconnect.
    ///
    /// # Errors
    /// Returns an error if the initial connection fails.
    pub async fn connect_with_connector(connector: Arc<dyn SessionConnector>) -> Result<Arc<Self>> {
        let connected = connector.connect().await?;
        let (push_tx, _) = broadcast::channel(256);
        let initial_hello = connected.hello.clone();
        let live = LiveSession::spawn(connected, push_tx.clone());
        Ok(Arc::new(Self {
            initial_hello,
            live: RwLock::new(live),
            connector: Some(connector),
            reconnect_lock: Mutex::new(()),
            reconnect_count: AtomicU64::new(0),
            next_id: AtomicU64::new(2),
            push_tx,
        }))
    }

    #[must_use]
    pub const fn hello(&self) -> &HelloResult {
        &self.initial_hello
    }

    pub async fn current_hello(&self) -> HelloResult {
        self.live.read().await.hello.clone()
    }

    pub async fn transport_label(&self) -> String {
        self.live.read().await.transport_label.clone()
    }

    #[must_use]
    pub fn reconnect_count(&self) -> u64 {
        self.reconnect_count.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn can_reconnect(&self) -> bool {
        self.connector.is_some()
    }

    #[must_use]
    pub const fn collection_id(&self) -> B16 {
        self.initial_hello.collection
    }

    #[must_use]
    pub fn has_capability(&self, cap: &str) -> bool {
        self.initial_hello
            .grant
            .capabilities
            .iter()
            .any(|c| c == cap)
    }

    pub async fn is_closed(&self) -> bool {
        self.live.read().await.is_closed()
    }

    #[must_use]
    pub fn subscribe_pushes(&self) -> broadcast::Receiver<ClientPush> {
        self.push_tx.subscribe()
    }

    /// Ensure the underlying session is open, reconnecting via the configured `SessionConnector` if closed.
    ///
    /// Returns `Ok(true)` if a new session was established, or `Ok(false)` if already connected.
    ///
    /// # Errors
    /// Returns `MdbaseError::Closed` if no connector is configured, or the connector error if reconnecting fails.
    pub async fn ensure_connected(&self) -> Result<bool> {
        let current = self.live.read().await.clone();
        if !current.is_closed() {
            return Ok(false);
        }
        self.reconnect_if_needed(&current).await
    }

    async fn reconnect_if_needed(&self, failed_session: &Arc<LiveSession>) -> Result<bool> {
        let Some(connector) = self.connector.as_ref() else {
            return Err(MdbaseError::Closed);
        };
        let _guard = self.reconnect_lock.lock().await;
        let current = self.live.read().await.clone();
        if !Arc::ptr_eq(&current, failed_session) && !current.is_closed() {
            return Ok(true);
        }
        tracing::info!("reconnecting to mdbase collection session");
        let connected = connector.connect().await?;
        let label = connected.transport_label.clone();
        let fresh = LiveSession::spawn(connected, self.push_tx.clone());
        *self.live.write().await = fresh;
        let count = self
            .reconnect_count
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        tracing::info!(transport = %label, reconnects = count, "reconnected to mdbase collection");
        let _ = self.push_tx.send(ClientPush {
            kind: "reconnected".to_owned(),
            payload: Cbor::Null,
        });
        Ok(true)
    }

    /// Call an RPC method using `DEFAULT_CALL_TIMEOUT`.
    ///
    /// # Errors
    /// Returns an error if the session closes, times out, or the replica returns a `Problem`.
    pub async fn call_raw(&self, method: &str, params: Cbor) -> Result<Cbor> {
        self.call_raw_with_timeout(method, params, DEFAULT_CALL_TIMEOUT)
            .await
    }

    /// Call an RPC method with a custom timeout.
    ///
    /// If a `SessionConnector` is configured and the transport closed (for example, after
    /// Cloudflare Durable Object hibernation or relay idle/token-expiry close), this reconnects
    /// transparently and retries once.
    ///
    /// # Errors
    /// Returns an error if the session closes, times out, or the replica returns a `Problem`.
    pub async fn call_raw_with_timeout(
        &self,
        method: &str,
        params: Cbor,
        timeout: Duration,
    ) -> Result<Cbor> {
        let mut session = self.live.read().await.clone();
        if session.is_closed() && self.connector.is_some() {
            self.reconnect_if_needed(&session).await?;
            session = self.live.read().await.clone();
        }

        match self
            .call_on_session(&session, method, params.clone(), timeout)
            .await
        {
            Err(MdbaseError::Closed) if self.connector.is_some() => {
                tracing::debug!(
                    method,
                    "session closed during RPC; reconnecting and retrying"
                );
                self.reconnect_if_needed(&session).await?;
                let fresh = self.live.read().await.clone();
                self.call_on_session(&fresh, method, params, timeout).await
            }
            other => other,
        }
    }

    async fn call_on_session(
        &self,
        session: &LiveSession,
        method: &str,
        params: Cbor,
        timeout: Duration,
    ) -> Result<Cbor> {
        if session.is_closed() {
            return Err(MdbaseError::Closed);
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        session.pending.lock().await.insert(id, tx);

        let frame = ClientFrame::Request(ClientRequest {
            id,
            method: method.to_owned(),
            params,
        });
        if session.outbound_tx.send(frame).await.is_err() {
            session.pending.lock().await.remove(&id);
            return Err(MdbaseError::Closed);
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(MdbaseError::Closed),
            Err(_) => {
                session.pending.lock().await.remove(&id);
                self.send_best_effort_cancel(session, id);
                Err(MdbaseError::Timeout)
            }
        }
    }

    fn send_best_effort_cancel(&self, session: &LiveSession, target_id: u64) {
        let cancel_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req = ClientFrame::Request(ClientRequest {
            id: cancel_id,
            method: "cancel".to_owned(),
            params: Cbor::Map(vec![(Cbor::Uint(0), Cbor::Uint(target_id))]),
        });
        let _ = session.outbound_tx.try_send(req);
    }

    pub(crate) async fn claim_file_stream(
        &self,
        stream_id: u64,
    ) -> mpsc::UnboundedReceiver<StreamEvent> {
        let session = self.live.read().await.clone();
        session.streams.lock().await.claim(stream_id)
    }

    pub(crate) async fn release_file_stream(&self, stream_id: u64) {
        let session = self.live.read().await.clone();
        session.streams.lock().await.release(stream_id);
    }

    /// Decode `(stream, file_view)` from a `read_file` response.
    ///
    /// # Errors
    /// Returns an error if the CBOR payload does not match the `read_file` schema.
    pub fn parse_stream_id_and_file_view(c: &Cbor) -> Result<(u64, crate::types::FileView)> {
        let m = cbor_struct_map(c, "read_file-result")?;
        let stream_id = u64::from_cbor(cbor_req(m, 0, "read_file.stream")?)
            .map_err(|e| MdbaseError::Wire(e.to_string()))?;
        let view = crate::types::FileView::from_cbor(cbor_req(m, 1, "read_file.file")?)
            .map_err(|e| MdbaseError::Wire(e.to_string()))?;
        Ok((stream_id, view))
    }

    /// Decode received chunk count from an `upload_chunk` response.
    ///
    /// # Errors
    /// Returns an error if the CBOR payload does not match the `upload_chunk` schema.
    pub fn parse_upload_chunk_count(c: &Cbor) -> Result<u64> {
        let m = cbor_struct_map(c, "upload_chunk-result")?;
        u64::from_cbor(cbor_req(m, 0, "upload_chunk.received")?)
            .map_err(|e| MdbaseError::Wire(e.to_string()))
    }

    /// Decode an optional cursor string field from a CBOR struct map.
    ///
    /// # Errors
    /// Returns an error if the field is present and not valid CBOR text.
    pub fn parse_opt_cursor_string(m: &[(Cbor, Cbor)], key: u64) -> Result<Option<String>> {
        cbor_opt(m, key)
            .map(String::from_cbor)
            .transpose()
            .map_err(|e| MdbaseError::Wire(e.to_string()))
    }
}
