use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use mdbn_wire::Wire;
use mdbn_wire::cbor::Cbor;
use mdbn_wire::client::{ClientFrame, ClientPush, ClientRequest, FileChunk, HelloResult, Problem};
use mdbn_wire::common::B16;
use tokio::sync::{Mutex, broadcast, mpsc, oneshot};

use crate::carrier::FrameChannel;
use crate::error::{MdbaseError, Result};
use crate::types::{cbor_opt, cbor_req, cbor_struct_map};

/// Default per-RPC timeout.
pub const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_secs(30);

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

/// Multiplexed client session over a connected `FrameChannel`.
pub struct CollectionClient {
    hello: HelloResult,
    outbound_tx: mpsc::Sender<ClientFrame>,
    next_id: AtomicU64,
    pending: Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Cbor>>>>>,
    streams: Arc<Mutex<FileStreamRouter>>,
    push_tx: broadcast::Sender<ClientPush>,
    closed: Arc<AtomicBool>,
}

impl CollectionClient {
    /// Wrap an already handshaken `(FrameChannel, HelloResult)`.
    #[must_use]
    pub fn from_channel(channel: FrameChannel, hello: HelloResult) -> Arc<Self> {
        let (push_tx, _) = broadcast::channel(256);
        let pending: Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Cbor>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let streams = Arc::new(Mutex::new(FileStreamRouter::default()));
        let closed = Arc::new(AtomicBool::new(false));

        let client = Arc::new(Self {
            hello,
            outbound_tx: channel.outbound_tx,
            next_id: AtomicU64::new(2),
            pending: pending.clone(),
            streams: streams.clone(),
            push_tx: push_tx.clone(),
            closed: closed.clone(),
        });

        let mut inbound_rx = channel.inbound_rx;
        tokio::spawn(async move {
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
        });

        client
    }

    #[must_use]
    pub const fn hello(&self) -> &HelloResult {
        &self.hello
    }

    #[must_use]
    pub const fn collection_id(&self) -> B16 {
        self.hello.collection
    }

    #[must_use]
    pub fn has_capability(&self, cap: &str) -> bool {
        self.hello.grant.capabilities.iter().any(|c| c == cap)
    }

    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.outbound_tx.is_closed()
    }

    #[must_use]
    pub fn subscribe_pushes(&self) -> broadcast::Receiver<ClientPush> {
        self.push_tx.subscribe()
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
    /// # Errors
    /// Returns an error if the session closes, times out, or the replica returns a `Problem`.
    pub async fn call_raw_with_timeout(
        &self,
        method: &str,
        params: Cbor,
        timeout: Duration,
    ) -> Result<Cbor> {
        if self.is_closed() {
            return Err(MdbaseError::Closed);
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().await.insert(id, tx);

        let frame = ClientFrame::Request(ClientRequest {
            id,
            method: method.to_owned(),
            params,
        });
        if self.outbound_tx.send(frame).await.is_err() {
            self.pending.lock().await.remove(&id);
            return Err(MdbaseError::Closed);
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(MdbaseError::Closed),
            Err(_) => {
                self.pending.lock().await.remove(&id);
                self.send_best_effort_cancel(id);
                Err(MdbaseError::Timeout)
            }
        }
    }

    fn send_best_effort_cancel(&self, target_id: u64) {
        let cancel_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let tx = self.outbound_tx.clone();
        let req = ClientFrame::Request(ClientRequest {
            id: cancel_id,
            method: "cancel".to_owned(),
            params: Cbor::Map(vec![(Cbor::Uint(0), Cbor::Uint(target_id))]),
        });
        let _ = tx.try_send(req);
    }

    pub(crate) async fn claim_file_stream(
        &self,
        stream_id: u64,
    ) -> mpsc::UnboundedReceiver<StreamEvent> {
        self.streams.lock().await.claim(stream_id)
    }

    pub(crate) async fn release_file_stream(&self, stream_id: u64) {
        self.streams.lock().await.release(stream_id);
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
