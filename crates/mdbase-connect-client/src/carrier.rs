use async_trait::async_trait;
use mdbn_noise::{Initiator, MAX_PLAINTEXT, MAX_SESSION_MESSAGES};
use mdbn_wire::Wire;
use mdbn_wire::cbor;
use mdbn_wire::client::{ClientFrame, ClientRequest, ClientResponse, HelloParams, HelloResult};
use rand_core::{OsRng, RngCore};
use tokio::sync::mpsc;

use crate::error::{MdbaseError, Result};
use crate::types::default_api_versions;

/// Fixed 16-byte prefix of the 64-byte Noise prologue (`replica-client-api.md` §12.3).
pub const PROLOGUE_MAGIC: &[u8; 16] = b"mdbase/v1/client";
pub const PROLOGUE_LEN: usize = 64;
/// Maximum `mdb-cbor/1` frame size in a session (`replica-client-api.md` §12.2).
pub const MAX_CLIENT_FRAME: usize = 16 << 20;

/// 64-byte Noise IK prologue binding collection, grant, and target device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prologue {
    pub collection: [u8; 16],
    /// Grant UUID; all-zero only when authenticating as the local Host.
    pub grant: [u8; 16],
    pub target_device: [u8; 16],
}

impl Prologue {
    #[must_use]
    pub fn to_bytes(&self) -> [u8; PROLOGUE_LEN] {
        let mut out = [0u8; PROLOGUE_LEN];
        out[..16].copy_from_slice(PROLOGUE_MAGIC);
        out[16..32].copy_from_slice(&self.collection);
        out[32..48].copy_from_slice(&self.grant);
        out[48..64].copy_from_slice(&self.target_device);
        out
    }
}

/// Abstract message-oriented carrier moving whole Noise messages (or whole frames).
///
/// Portable across Unix IPC (`u16be`-framed stream), `WebSockets`, `WebTransport`, or in-memory test pipes.
#[async_trait]
pub trait MessageCarrier: Send + Sync {
    async fn send(&mut self, message: &[u8]) -> Result<()>;
    async fn recv(&mut self) -> Result<Option<Vec<u8>>>;
    async fn close(&mut self);
}

/// Unified channel of decoded `ClientFrame`s used identically by Noise sessions,
/// direct WSS sessions, and in-memory mock replicas.
pub struct FrameChannel {
    pub outbound_tx: mpsc::Sender<ClientFrame>,
    pub inbound_rx: mpsc::Receiver<ClientFrame>,
}

/// Client metadata sent in the `hello` handshake.
#[derive(Debug, Clone)]
pub struct ClientInfo {
    pub name: String,
    pub version: String,
    pub features: Vec<String>,
    pub timezone: Option<String>,
}

impl Default for ClientInfo {
    fn default() -> Self {
        Self {
            name: "mdbase-9p".to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            features: vec!["validate-page-v1".to_owned()],
            timezone: None,
        }
    }
}

impl ClientInfo {
    #[must_use]
    pub fn to_hello_params(&self) -> HelloParams {
        HelloParams {
            versions: default_api_versions(),
            client_name: self.name.clone(),
            client_version: self.version.clone(),
            features: if self.features.is_empty() {
                None
            } else {
                Some(self.features.clone())
            },
            timezone: self.timezone.clone(),
        }
    }
}

/// Performs the `Noise_IK_25519_ChaChaPoly_SHA256` handshake carrying `hello` in M1/M2
/// and spawns the transport stream pump (`u32be(len) || mdb-cbor/1` chunks over Noise).
pub struct NoiseClientSession;

impl NoiseClientSession {
    /// Complete a Noise IK handshake over `carrier` and spawn the multiplexed transport task.
    ///
    /// # Errors
    /// Returns an error if the Noise handshake, carrier I/O, or `hello` exchange fails.
    pub async fn handshake(
        mut carrier: Box<dyn MessageCarrier>,
        static_secret: &[u8; 32],
        remote_static: &[u8; 32],
        prologue: Prologue,
        send_preamble: bool,
        client_info: &ClientInfo,
    ) -> Result<(FrameChannel, HelloResult)> {
        let mut ephemeral = [0u8; 32];
        OsRng.fill_bytes(&mut ephemeral);
        Self::handshake_with_ephemeral(
            carrier.as_mut(),
            static_secret,
            &ephemeral,
            remote_static,
            prologue,
            send_preamble,
            client_info,
        )
        .await
        .map(|(transport, hello)| (Self::spawn_pump(carrier, transport), hello))
    }

    /// Complete a Noise IK handshake with a caller-supplied ephemeral secret (useful for deterministic tests).
    ///
    /// # Errors
    /// Returns an error if Noise encryption/decryption, carrier I/O, or `hello` decoding fails.
    pub async fn handshake_with_ephemeral(
        carrier: &mut dyn MessageCarrier,
        static_secret: &[u8; 32],
        ephemeral_secret: &[u8; 32],
        remote_static: &[u8; 32],
        prologue: Prologue,
        send_preamble: bool,
        client_info: &ClientInfo,
    ) -> Result<(mdbn_noise::Transport, HelloResult)> {
        let prologue_bytes = prologue.to_bytes();
        if send_preamble {
            carrier.send(&prologue_bytes).await?;
        }

        let hello_req = ClientFrame::Request(ClientRequest {
            id: 1,
            method: "hello".to_owned(),
            params: client_info.to_hello_params().to_cbor(),
        });
        let hello_bytes = hello_req
            .to_bytes()
            .map_err(|e| MdbaseError::Wire(format!("encode hello: {e}")))?;

        let mut initiator = Initiator::new(static_secret, remote_static, &prologue_bytes);
        let m1 = initiator.write_message_1(ephemeral_secret, &hello_bytes)?;
        carrier.send(&m1).await?;

        let m2 = carrier
            .recv()
            .await?
            .ok_or_else(|| MdbaseError::Transport("peer closed during Noise handshake".into()))?;
        let (m2_payload, transport) = initiator.read_message_2(&m2)?;

        let cbor_val = cbor::decode(&m2_payload)
            .map_err(|e| MdbaseError::Wire(format!("decode hello response cbor: {e}")))?;
        let frame = ClientFrame::from_cbor(&cbor_val)
            .map_err(|e| MdbaseError::Wire(format!("decode hello response frame: {e}")))?;
        let resp = match frame {
            ClientFrame::Response(r) => r,
            other => {
                return Err(MdbaseError::Wire(format!(
                    "expected ClientResponse for hello, got {other:?}"
                )));
            }
        };
        let hello = decode_hello_response(resp)?;
        Ok((transport, hello))
    }

    fn spawn_pump(
        mut carrier: Box<dyn MessageCarrier>,
        mut transport: mdbn_noise::Transport,
    ) -> FrameChannel {
        let (out_tx, mut out_rx) = mpsc::channel::<ClientFrame>(64);
        let (in_tx, in_rx) = mpsc::channel::<ClientFrame>(128);

        tokio::spawn(async move {
            let mut rx_buf: Vec<u8> = Vec::new();
            let mut sent_msgs: u64 = 0;
            loop {
                tokio::select! {
                    maybe_frame = out_rx.recv() => {
                        let Some(frame) = maybe_frame else {
                            carrier.close().await;
                            break;
                        };
                        let encoded = match frame.to_bytes() {
                            Ok(b) => b,
                            Err(e) => {
                                tracing::warn!(error = %e, "failed to encode ClientFrame");
                                continue;
                            }
                        };
                        let Ok(frame_len) = u32::try_from(encoded.len()) else {
                            tracing::warn!(len = encoded.len(), "outgoing frame exceeds u32::MAX");
                            continue;
                        };
                        if encoded.len() > MAX_CLIENT_FRAME {
                            tracing::warn!(len = encoded.len(), "outgoing frame exceeds 16 MiB cap");
                            continue;
                        }
                        let mut stream_bytes = Vec::with_capacity(encoded.len().saturating_add(4));
                        stream_bytes.extend_from_slice(&frame_len.to_be_bytes());
                        stream_bytes.extend_from_slice(&encoded);

                        let mut failed = false;
                        for chunk in stream_bytes.chunks(MAX_PLAINTEXT) {
                            if sent_msgs >= MAX_SESSION_MESSAGES {
                                tracing::warn!("Noise session message limit reached");
                                failed = true;
                                break;
                            }
                            match transport.seal(chunk) {
                                Ok(msg) => {
                                    sent_msgs = sent_msgs.saturating_add(1);
                                    if let Err(e) = carrier.send(&msg).await {
                                        tracing::debug!(error = %e, "Noise carrier send failed");
                                        failed = true;
                                        break;
                                    }
                                }
                                Err(e) => {
                                    tracing::warn!(error = %e, "Noise seal failed");
                                    failed = true;
                                    break;
                                }
                            }
                        }
                        if failed {
                            carrier.close().await;
                            break;
                        }
                    }
                    incoming = carrier.recv() => {
                        match incoming {
                            Ok(Some(msg)) => {
                                let plain = match transport.open(&msg) {
                                    Ok(p) => p,
                                    Err(e) => {
                                        tracing::warn!(error = %e, "Noise decrypt failed");
                                        carrier.close().await;
                                        break;
                                    }
                                };
                                rx_buf.extend_from_slice(&plain);
                                if !drain_length_prefixed_frames(&mut rx_buf, &in_tx).await {
                                    carrier.close().await;
                                    break;
                                }
                            }
                            Ok(None) => {
                                tracing::info!("Noise carrier closed by peer");
                                break;
                            }
                            Err(e) => {
                                tracing::info!(error = %e, "Noise carrier recv error");
                                break;
                            }
                        }
                    }
                }
            }
        });

        FrameChannel {
            outbound_tx: out_tx,
            inbound_rx: in_rx,
        }
    }
}

/// Decode a replica `hello` response into `HelloResult`.
///
/// # Errors
/// Returns an error if the replica returned a `Problem` or invalid CBOR payload.
pub fn decode_hello_response(resp: ClientResponse) -> Result<HelloResult> {
    if let Some(problem) = resp.problem {
        return Err(MdbaseError::from_problem(problem));
    }
    let val = resp
        .result
        .ok_or_else(|| MdbaseError::Wire("hello response missing result".into()))?;
    HelloResult::from_cbor(&val).map_err(|e| MdbaseError::Wire(format!("decode HelloResult: {e}")))
}

/// Extract `u32be(len) || mdb-cbor` frames from `buf` and send to `in_tx`.
/// Returns `false` if framing is invalid or receiver dropped.
pub async fn drain_length_prefixed_frames(
    buf: &mut Vec<u8>,
    in_tx: &mpsc::Sender<ClientFrame>,
) -> bool {
    loop {
        let Some(head) = buf.get(..4) else {
            return true;
        };
        let Ok(head_arr): std::result::Result<[u8; 4], _> = head.try_into() else {
            return true;
        };
        let Ok(len) = usize::try_from(u32::from_be_bytes(head_arr)) else {
            return false;
        };
        if len > MAX_CLIENT_FRAME {
            tracing::warn!(len, "incoming frame exceeds 16 MiB limit");
            return false;
        }
        let Some(end) = 4usize.checked_add(len) else {
            return false;
        };
        let Some(payload_slice) = buf.get(4..end) else {
            return true;
        };
        let payload = payload_slice.to_vec();
        buf.drain(..end);
        let cbor_val = match cbor::decode(&payload) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "invalid mdb-cbor/1 frame");
                return false;
            }
        };
        let frame = match ClientFrame::from_cbor(&cbor_val) {
            Ok(f) => f,
            Err(e) => {
                tracing::warn!(error = %e, "invalid ClientFrame");
                return false;
            }
        };
        if in_tx.send(frame).await.is_err() {
            return false;
        }
    }
}

/// Framed `u16be(len) || message` Noise carrier helper over any Tokio `AsyncRead + AsyncWrite`.
///
/// Feature-independent helper usable when `tokio/io-util` is enabled, or wrapped by native IPC.
#[cfg(any(feature = "native-ipc", test))]
pub struct LengthPrefixedU16Carrier<S> {
    rd: tokio::io::ReadHalf<S>,
    wr: tokio::io::WriteHalf<S>,
    rx_buf: Vec<u8>,
}

#[cfg(any(feature = "native-ipc", test))]
impl<S> LengthPrefixedU16Carrier<S>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    pub fn new(stream: S) -> Self {
        let (rd, wr) = tokio::io::split(stream);
        Self {
            rd,
            wr,
            rx_buf: Vec::new(),
        }
    }

    fn try_take_message(&mut self) -> Option<Vec<u8>> {
        let head = self.rx_buf.get(..2)?;
        let len_arr: [u8; 2] = head.try_into().ok()?;
        let len = usize::from(u16::from_be_bytes(len_arr));
        let end = 2usize.checked_add(len)?;
        let payload = self.rx_buf.get(2..end)?.to_vec();
        self.rx_buf.drain(..end);
        Some(payload)
    }
}

#[cfg(any(feature = "native-ipc", test))]
#[async_trait]
impl<S> MessageCarrier for LengthPrefixedU16Carrier<S>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync,
{
    async fn send(&mut self, message: &[u8]) -> Result<()> {
        use tokio::io::AsyncWriteExt as _;
        let msg_len = u16::try_from(message.len()).map_err(|_| {
            MdbaseError::Transport(format!(
                "Noise message length {} exceeds u16::MAX",
                message.len()
            ))
        })?;
        let len = msg_len.to_be_bytes();
        self.wr
            .write_all(&len)
            .await
            .map_err(|e| MdbaseError::Transport(e.to_string()))?;
        self.wr
            .write_all(message)
            .await
            .map_err(|e| MdbaseError::Transport(e.to_string()))?;
        self.wr
            .flush()
            .await
            .map_err(|e| MdbaseError::Transport(e.to_string()))?;
        Ok(())
    }

    async fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        use tokio::io::AsyncReadExt as _;
        let mut tmp = [0u8; 4096];
        loop {
            if let Some(msg) = self.try_take_message() {
                return Ok(Some(msg));
            }
            let n = self
                .rd
                .read(&mut tmp)
                .await
                .map_err(|e| MdbaseError::Transport(e.to_string()))?;
            if n == 0 {
                return Ok(None);
            }
            if let Some(chunk) = tmp.get(..n) {
                self.rx_buf.extend_from_slice(chunk);
            }
        }
    }

    async fn close(&mut self) {
        use tokio::io::AsyncWriteExt as _;
        let _ = self.wr.shutdown().await;
    }
}
