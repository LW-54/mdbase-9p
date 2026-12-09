use std::io;
use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use false9::Service;
use futures_util::stream::SplitSink;
use futures_util::{SinkExt as _, StreamExt as _};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
#[cfg(unix)]
use tokio::net::UnixListener;
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

use crate::session::{FrameWriter, Session};

struct AsyncStreamWriter<W> {
    writer: W,
}

#[async_trait]
impl<W: AsyncWrite + Unpin + Send + Sync + 'static> FrameWriter for AsyncStreamWriter<W> {
    async fn send_frame(&mut self, frame: Bytes) -> io::Result<()> {
        self.writer.write_all(&frame).await?;
        self.writer.flush().await
    }
}

struct WsFrameWriter {
    sink: SplitSink<WebSocketStream<TcpStream>, Message>,
}

#[async_trait]
impl FrameWriter for WsFrameWriter {
    async fn send_frame(&mut self, frame: Bytes) -> io::Result<()> {
        self.sink
            .send(Message::Binary(frame))
            .await
            .map_err(io::Error::other)
    }

    async fn close_unsupported(&mut self, reason: &str) -> io::Result<()> {
        let frame = CloseFrame {
            code: CloseCode::Unsupported,
            reason: reason.into(),
        };
        let _ = self.sink.send(Message::Close(Some(frame))).await;
        self.sink.close().await.map_err(io::Error::other)
    }
}

/// Run a 9P session over any byte-stream transport (`AsyncRead` + `AsyncWrite`).
///
/// # Errors
/// Returns I/O errors encountered on fatal transport failure.
pub async fn serve_stream<R, W>(
    mut reader: R,
    writer: W,
    service: Arc<dyn Service>,
    default_aname: Option<String>,
) -> io::Result<()>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send + Sync + 'static,
{
    let session = Session::new(
        service,
        Box::new(AsyncStreamWriter { writer }),
        default_aname,
    );
    loop {
        let mut len_buf = [0_u8; 4];
        match reader.read_exact(&mut len_buf).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => {
                session.shutdown().await;
                return Err(e);
            }
        }
        let frame_len = usize::try_from(u32::from_le_bytes(len_buf))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame size overflow"))?;
        let max_len = session.max_frame_size().await;
        if frame_len < 7 || frame_len > max_len {
            session.shutdown().await;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid 9P frame size {frame_len}"),
            ));
        }

        let mut buf = BytesMut::zeroed(frame_len);
        for (dst, src) in buf.iter_mut().zip(len_buf) {
            *dst = src;
        }
        let Some(payload) = buf.get_mut(4..) else {
            break;
        };
        if let Err(e) = reader.read_exact(payload).await {
            session.shutdown().await;
            return Err(e);
        }
        if !session.dispatch_frame(buf.freeze()).await? {
            break;
        }
    }
    session.shutdown().await;
    Ok(())
}

/// Serve 9P over stdin/stdout (single session, logs belong on stderr).
///
/// # Errors
/// Returns I/O errors from stdin/stdout.
pub async fn serve_stdio(service: Arc<dyn Service>) -> io::Result<()> {
    serve_stdio_with_aname(service, None).await
}

/// Serve 9P over stdin/stdout with a fallback attach `aname`.
///
/// # Errors
/// Returns I/O errors from stdin/stdout.
pub async fn serve_stdio_with_aname(
    service: Arc<dyn Service>,
    default_aname: Option<String>,
) -> io::Result<()> {
    serve_stream(
        tokio::io::stdin(),
        tokio::io::stdout(),
        service,
        default_aname,
    )
    .await
}

/// Bind a TCP socket on `addr` and serve concurrent 9P connections.
///
/// # Errors
/// Returns I/O errors from binding or accepting TCP sockets.
pub async fn serve_tcp(addr: &str, service: Arc<dyn Service>) -> io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    serve_tcp_with_listener(listener, service, None).await
}

/// Accept 9P TCP connections from an already-bound `TcpListener`.
///
/// # Errors
/// Returns I/O errors from accepting connections.
pub async fn serve_tcp_with_listener(
    listener: TcpListener,
    service: Arc<dyn Service>,
    default_aname: Option<String>,
) -> io::Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let svc = Arc::clone(&service);
        let aname = default_aname.clone();
        tokio::spawn(async move {
            let (reader, writer) = stream.into_split();
            if let Err(e) = serve_stream(reader, writer, svc, aname).await {
                tracing::debug!(%peer, error = %e, "9P TCP connection ended");
            }
        });
    }
}

/// Bind a Unix domain socket at `path` (removing any stale socket) and serve concurrent 9P connections.
///
/// # Errors
/// Returns I/O errors from removing, binding, or accepting on the socket.
#[cfg(unix)]
pub async fn serve_unix(path: &Path, service: Arc<dyn Service>) -> io::Result<()> {
    if path.exists() {
        std::fs::remove_file(path)?;
    }
    let listener = UnixListener::bind(path)?;
    loop {
        let (stream, _) = listener.accept().await?;
        let svc = Arc::clone(&service);
        tokio::spawn(async move {
            let (reader, writer) = stream.into_split();
            if let Err(e) = serve_stream(reader, writer, svc, None).await {
                tracing::debug!(error = %e, "9P Unix connection ended");
            }
        });
    }
}

/// Bind a TCP socket and serve binary WebSocket 9P connections (for Wanix, browsers, and `hyper9`).
///
/// # Errors
/// Returns I/O errors from binding or accepting connections.
pub async fn serve_ws(addr: &str, service: Arc<dyn Service>) -> io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    serve_ws_with_listener(listener, service, None).await
}

/// Serve binary WebSocket 9P connections from an existing `TcpListener`.
///
/// Supports optional `?aname=<scope>` query override in the upgrade URL and rejects WebSocket
/// Text frames with close code `1003` (`CloseCode::Unsupported`).
///
/// # Errors
/// Returns I/O errors from accepting connections.
pub async fn serve_ws_with_listener(
    listener: TcpListener,
    service: Arc<dyn Service>,
    default_aname: Option<String>,
) -> io::Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let svc = Arc::clone(&service);
        let base_aname = default_aname.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_ws_conn(stream, svc, base_aname).await {
                tracing::debug!(%peer, error = %e, "9P WebSocket connection ended");
            }
        });
    }
}

async fn handle_ws_conn(
    stream: TcpStream,
    service: Arc<dyn Service>,
    default_aname: Option<String>,
) -> io::Result<()> {
    let mut query_aname: Option<String> = None;

    let ws_stream = accept_hdr_async(
        stream,
        |req: &Request, mut resp: Response| -> Result<Response, ErrorResponse> {
            if let Some(q) = req.uri().query() {
                for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
                    if k == "aname" && !v.is_empty() {
                        query_aname = Some(v.into_owned());
                    }
                }
            }
            if let Some(proto_hdr) = req.headers().get("Sec-WebSocket-Protocol")
                && let Ok(proto_str) = proto_hdr.to_str()
            {
                for candidate in proto_str.split(',').map(str::trim) {
                    let is_9p = candidate.eq_ignore_ascii_case("9p")
                        || candidate.eq_ignore_ascii_case("9p2000.l")
                        || candidate.eq_ignore_ascii_case("9p2000");
                    if is_9p && let Ok(val) = candidate.parse() {
                        resp.headers_mut().insert("Sec-WebSocket-Protocol", val);
                        break;
                    }
                }
            }
            Ok(resp)
        },
    )
    .await
    .map_err(io::Error::other)?;

    let (sink, mut stream_rx) = ws_stream.split();
    let effective_aname = query_aname.or(default_aname);
    let session = Session::new(service, Box::new(WsFrameWriter { sink }), effective_aname);
    let mut acc = BytesMut::new();

    while let Some(msg_res) = stream_rx.next().await {
        let msg = match msg_res {
            Ok(m) => m,
            Err(e) => {
                session.shutdown().await;
                return Err(io::Error::other(e));
            }
        };
        match msg {
            Message::Binary(bin) => {
                acc.extend_from_slice(&bin);
                while acc.len() >= 4 {
                    let len_bytes = [
                        *acc.first().unwrap_or(&0),
                        *acc.get(1).unwrap_or(&0),
                        *acc.get(2).unwrap_or(&0),
                        *acc.get(3).unwrap_or(&0),
                    ];
                    let frame_len = usize::try_from(u32::from_le_bytes(len_bytes))
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame size"))?;
                    let max_len = session.max_frame_size().await.max(65_536);
                    if frame_len < 7 || frame_len > max_len {
                        session.shutdown().await;
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid 9P WebSocket frame length {frame_len}"),
                        ));
                    }
                    if acc.len() < frame_len {
                        break;
                    }
                    let frame = acc.split_to(frame_len).freeze();
                    if !session.dispatch_frame(frame).await? {
                        session.shutdown().await;
                        return Ok(());
                    }
                }
            }
            Message::Text(_) => {
                session.close_unsupported("binary 9P frames required").await;
                return Ok(());
            }
            Message::Close(_) => break,
            Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {}
        }
    }
    session.shutdown().await;
    Ok(())
}
