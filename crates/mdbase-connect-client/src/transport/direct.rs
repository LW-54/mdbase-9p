use std::sync::Arc;

use futures_util::{SinkExt as _, StreamExt as _};
use mdbn_wire::Wire;
use mdbn_wire::cbor;
use mdbn_wire::client::{ClientFrame, ClientRequest};
use tokio::sync::mpsc;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::handshake::client::Request as WsRequest;
use tokio_tungstenite::tungstenite::http::header::{HeaderValue, ORIGIN};

use crate::carrier::{ClientInfo, FrameChannel, MAX_CLIENT_FRAME, decode_hello_response};
use crate::error::{MdbaseError, Result};
use crate::session::{CollectionClient, ConnectedSession};

/// Normalize a HTTP(S)/WS(S) server base URL into a WebSocket base without trailing slash.
#[must_use]
pub fn normalize_ws_base(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    trimmed.strip_prefix("https://").map_or_else(
        || {
            trimmed
                .strip_prefix("http://")
                .map_or_else(|| trimmed.to_owned(), |rest| format!("ws://{rest}"))
        },
        |rest| format!("wss://{rest}"),
    )
}

/// Construct a WebSocket upgrade request carrying the `Origin` header required by `mdbase self-host`.
///
/// # Errors
/// Returns an error if `url` is not a valid WebSocket URI or `origin` is not a valid HTTP header value.
pub fn build_direct_ws_request(url: &str, origin: &str) -> Result<WsRequest> {
    let mut req = url
        .into_client_request()
        .map_err(|e| MdbaseError::InvalidArgument(format!("invalid direct WS URL '{url}': {e}")))?;
    let clean_origin = origin.trim().trim_end_matches('/');
    let origin_val = HeaderValue::from_str(clean_origin).map_err(|e| {
        MdbaseError::InvalidArgument(format!("invalid Origin header '{clean_origin}': {e}"))
    })?;
    req.headers_mut().insert(ORIGIN, origin_val);
    Ok(req)
}

/// Redeem an 8-digit pairing code against `mdbase pair-app` / `mdbase self-host` (`/_mdbase/pair`).
///
/// # Errors
/// Returns an error if the WebSocket handshake fails, sending fails, or pairing closes without a token.
pub async fn pair_direct(server_ws_base: &str, code: &str, origin: &str) -> Result<String> {
    let base = normalize_ws_base(server_ws_base);
    let url = format!("{base}/_mdbase/pair");
    let req = build_direct_ws_request(&url, origin)?;
    let (mut ws, _) = connect_async(req)
        .await
        .map_err(|e| MdbaseError::Transport(format!("connect {url}: {e}")))?;
    ws.send(Message::Text(code.trim().to_owned().into()))
        .await
        .map_err(|e| MdbaseError::Transport(format!("send pair code: {e}")))?;

    while let Some(item) = ws.next().await {
        let msg = item.map_err(|e| MdbaseError::Transport(format!("pair recv: {e}")))?;
        match msg {
            Message::Text(secret) => {
                let s = secret.trim().to_owned();
                if s.starts_with("WTP1.") {
                    let mut parts = s.split('.');
                    let _ = parts.next();
                    if let Some(token) = parts.next() {
                        return Ok(token.to_owned());
                    }
                }
                return Ok(s);
            }
            Message::Close(f) => {
                return Err(MdbaseError::Auth(format!(
                    "pairing closed without secret: {f:?}"
                )));
            }
            Message::Ping(p) => {
                let _ = ws.send(Message::Pong(p)).await;
            }
            _ => {}
        }
    }
    Err(MdbaseError::Auth(
        "pairing closed before returning secret".into(),
    ))
}

/// Connect to a direct self-hosted `mdbase` replica (`/_mdbase/replica`) and return a [`ConnectedSession`].
///
/// # Errors
/// Returns an error if WebSocket connection, secret verification, or the `hello` exchange fails.
pub async fn connect_direct_session(
    server_ws_base: &str,
    secret_hex: &str,
    origin: &str,
    client_info: &ClientInfo,
) -> Result<ConnectedSession> {
    let base = normalize_ws_base(server_ws_base);
    let url = format!("{base}/_mdbase/replica");
    let req = build_direct_ws_request(&url, origin)?;
    let (mut ws, _) = connect_async(req)
        .await
        .map_err(|e| MdbaseError::Transport(format!("connect {url}: {e}")))?;

    ws.send(Message::Text(secret_hex.trim().to_owned().into()))
        .await
        .map_err(|e| MdbaseError::Transport(format!("send direct secret: {e}")))?;

    let hello_req = ClientFrame::Request(ClientRequest {
        id: 1,
        method: "hello".to_owned(),
        params: client_info.to_hello_params().to_cbor(),
    })
    .to_bytes()
    .map_err(|e| MdbaseError::Wire(e.to_string()))?;

    ws.send(Message::Binary(prefix_u32be(&hello_req)?.into()))
        .await
        .map_err(|e| MdbaseError::Transport(format!("send direct hello: {e}")))?;

    let hello = loop {
        let Some(item) = ws.next().await else {
            return Err(MdbaseError::Transport(
                "direct replica closed during hello".into(),
            ));
        };
        let msg = item.map_err(|e| MdbaseError::Transport(format!("direct recv: {e}")))?;
        match msg {
            Message::Binary(b) => {
                let frame = decode_u32be_frame(&b)?;
                match frame {
                    ClientFrame::Response(r) => break decode_hello_response(r)?,
                    other => {
                        return Err(MdbaseError::Wire(format!(
                            "expected hello response, got {other:?}"
                        )));
                    }
                }
            }
            Message::Ping(p) => {
                let _ = ws.send(Message::Pong(p)).await;
            }
            Message::Close(f) => {
                return Err(MdbaseError::Auth(format!(
                    "direct replica refused session: {f:?}"
                )));
            }
            _ => {}
        }
    };

    let channel = spawn_direct_pump(ws);

    Ok(ConnectedSession {
        channel,
        hello,
        transport_label: format!("direct:{url}"),
    })
}

fn spawn_direct_pump(
    mut ws: tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
) -> FrameChannel {
    let (out_tx, mut out_rx) = mpsc::channel::<ClientFrame>(64);
    let (in_tx, in_rx) = mpsc::channel::<ClientFrame>(128);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                maybe_frame = out_rx.recv() => {
                    let Some(frame) = maybe_frame else {
                        let _ = ws.close(None).await;
                        break;
                    };
                    let Ok(bytes) = frame.to_bytes() else { continue; };
                    let Ok(prefixed) = prefix_u32be(&bytes) else { continue; };
                    if ws.send(Message::Binary(prefixed.into())).await.is_err() {
                        break;
                    }
                }
                incoming = ws.next() => {
                    match incoming {
                        Some(Ok(Message::Binary(b))) => {
                            match decode_u32be_frame(&b) {
                                Ok(frame) => {
                                    if in_tx.send(frame).await.is_err() {
                                        break;
                                    }
                                }
                                Err(e) => {
                                    tracing::warn!(error = %e, "invalid direct frame");
                                    break;
                                }
                            }
                        }
                        Some(Ok(Message::Ping(p))) => {
                            let _ = ws.send(Message::Pong(p)).await;
                        }
                        Some(Ok(Message::Close(frame))) => {
                            tracing::info!(?frame, "direct replica WebSocket closed");
                            break;
                        }
                        Some(Err(e)) => {
                            tracing::info!(error = %e, "direct replica WebSocket error");
                            break;
                        }
                        None => break,
                        Some(Ok(_)) => {}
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

/// Connect to a direct self-hosted `mdbase` replica (`/_mdbase/replica`).
///
/// # Errors
/// Returns an error if WebSocket connection, secret verification, or the `hello` exchange fails.
pub async fn connect_direct(
    server_ws_base: &str,
    secret_hex: &str,
    origin: &str,
    client_info: &ClientInfo,
) -> Result<Arc<CollectionClient>> {
    let session = connect_direct_session(server_ws_base, secret_hex, origin, client_info).await?;
    Ok(CollectionClient::from_channel_labeled(
        session.channel,
        session.hello,
        session.transport_label,
    ))
}

fn prefix_u32be(payload: &[u8]) -> Result<Vec<u8>> {
    let len = u32::try_from(payload.len())
        .map_err(|_| MdbaseError::Wire("direct frame length exceeds u32::MAX".into()))?;
    let mut out = Vec::with_capacity(payload.len().saturating_add(4));
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

fn decode_u32be_frame(bytes: &[u8]) -> Result<ClientFrame> {
    let (head, rest) = bytes
        .split_first_chunk::<4>()
        .ok_or_else(|| MdbaseError::Wire("direct frame shorter than 4 bytes".into()))?;
    let len = usize::try_from(u32::from_be_bytes(*head))
        .map_err(|_| MdbaseError::Wire("direct frame length exceeds usize".into()))?;
    if len > MAX_CLIENT_FRAME || rest.len() != len {
        return Err(MdbaseError::Wire("direct frame length mismatch".into()));
    }
    let val =
        cbor::decode(rest).map_err(|e| MdbaseError::Wire(format!("decode direct cbor: {e}")))?;
    ClientFrame::from_cbor(&val).map_err(|e| MdbaseError::Wire(format!("decode direct frame: {e}")))
}
