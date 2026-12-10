use std::collections::VecDeque;
use std::sync::Arc;

use async_trait::async_trait;
use futures_util::{SinkExt as _, StreamExt as _};
use serde_json::json;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;

use crate::auth::ConnectGrant;
use crate::auth::crypto::b64u_decode;
use crate::auth::oauth::{ControlRouteResponse, RouteTarget};
use crate::carrier::{ClientInfo, MessageCarrier, NoiseClientSession, Prologue};
use crate::error::{MdbaseError, Result};
use crate::session::{CollectionClient, ConnectedSession};
use crate::types::{hex_decode, hex_encode, parse_uuid_b16};

type WsStream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Carrier for Connect's `/v1/next/relay/client` WebSocket Noise pipe.
pub struct RelayPipeCarrier {
    ws: WsStream,
    buf: Vec<u8>,
    ready_msgs: VecDeque<Vec<u8>>,
}

impl RelayPipeCarrier {
    /// Open and authenticate a Connect `/v1/next/relay/client` WebSocket pipe.
    ///
    /// # Errors
    /// Returns an error if the WebSocket connection, `pipe_auth` send, or server confirmation fails.
    pub async fn connect(
        url: &str,
        access_token: &str,
        relay_collection: &str,
        grant_id: &str,
        device_id: &str,
        device_noise_pk: &[u8; 32],
    ) -> Result<Self> {
        let (mut ws, _) = connect_async(url)
            .await
            .map_err(|e| MdbaseError::Transport(format!("connect relay {url}: {e}")))?;

        let auth_msg = json!({
            "type": "pipe_auth",
            "access_token": access_token,
            "collection": relay_collection,
            "grant": grant_id,
            "device": device_id,
            "device_noise_pk": hex_encode(device_noise_pk),
        });
        ws.send(Message::Text(auth_msg.to_string().into()))
            .await
            .map_err(|e| MdbaseError::Transport(format!("send pipe_auth: {e}")))?;

        while let Some(item) = ws.next().await {
            let msg = item.map_err(|e| MdbaseError::Transport(format!("relay handshake: {e}")))?;
            match msg {
                Message::Text(text) => {
                    let parsed: serde_json::Value = serde_json::from_str(&text)
                        .map_err(|e| MdbaseError::Wire(format!("invalid relay JSON: {e}")))?;
                    match parsed.get("type").and_then(|v| v.as_str()) {
                        Some("pipe_opened") => {
                            return Ok(Self {
                                ws,
                                buf: Vec::new(),
                                ready_msgs: VecDeque::new(),
                            });
                        }
                        Some("pipe_close") => {
                            let reason = parsed
                                .get("reason")
                                .and_then(|v| v.as_str())
                                .unwrap_or("pipe_closed");
                            return Err(MdbaseError::Transport(format!(
                                "relay refused pipe: {reason}"
                            )));
                        }
                        _ => {}
                    }
                }
                Message::Close(frame) => {
                    return Err(MdbaseError::Transport(format!(
                        "relay closed during pipe setup: {frame:?}"
                    )));
                }
                Message::Ping(p) => {
                    let _ = ws.send(Message::Pong(p)).await;
                }
                _ => {}
            }
        }

        Err(MdbaseError::Transport(
            "relay closed before pipe_opened".into(),
        ))
    }
}

#[async_trait]
impl MessageCarrier for RelayPipeCarrier {
    async fn send(&mut self, message: &[u8]) -> Result<()> {
        let msg_len = u16::try_from(message.len())
            .map_err(|_| MdbaseError::Wire("Noise message over 65535 bytes".into()))?;
        let mut framed = Vec::with_capacity(message.len().saturating_add(4));
        framed.extend_from_slice(&u32::from(msg_len).to_be_bytes());
        framed.extend_from_slice(message);
        self.ws
            .send(Message::Binary(framed.into()))
            .await
            .map_err(|e| MdbaseError::Transport(format!("relay send: {e}")))
    }

    async fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        loop {
            if let Some(msg) = self.ready_msgs.pop_front() {
                return Ok(Some(msg));
            }
            let Some(item) = self.ws.next().await else {
                return Ok(None);
            };
            let msg = item.map_err(|e| MdbaseError::Transport(format!("relay recv: {e}")))?;
            match msg {
                Message::Binary(bytes) => {
                    self.buf.extend_from_slice(&bytes);
                    while let Some(head) = self.buf.get(..4) {
                        let Ok(head_arr): std::result::Result<[u8; 4], _> = head.try_into() else {
                            break;
                        };
                        let len = usize::try_from(u32::from_be_bytes(head_arr))
                            .map_err(|_| MdbaseError::Wire("relay sent invalid length".into()))?;
                        if len > 65_535 {
                            return Err(MdbaseError::Wire(
                                "relay sent oversized Noise message".into(),
                            ));
                        }
                        let Some(end) = 4usize.checked_add(len) else {
                            return Err(MdbaseError::Wire("relay frame length overflow".into()));
                        };
                        let Some(payload_slice) = self.buf.get(4..end) else {
                            break;
                        };
                        let payload = payload_slice.to_vec();
                        self.buf.drain(..end);
                        self.ready_msgs.push_back(payload);
                    }
                }
                Message::Text(text) => {
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text)
                        && v.get("type").and_then(|t| t.as_str()) == Some("pipe_close")
                    {
                        let reason = v
                            .get("reason")
                            .and_then(|r| r.as_str())
                            .unwrap_or("pipe_closed");
                        tracing::info!(reason, "relay pipe closed by server");
                        return Err(MdbaseError::Transport(format!(
                            "relay pipe closed: {reason}"
                        )));
                    }
                }
                Message::Ping(p) => {
                    let _ = self.ws.send(Message::Pong(p)).await;
                }
                Message::Close(frame) => {
                    tracing::info!(?frame, "relay WebSocket closed by server");
                    return Ok(None);
                }
                Message::Pong(_) | Message::Frame(_) => {}
            }
        }
    }

    async fn close(&mut self) {
        let _ = self.ws.close(None).await;
    }
}

/// Carrier for direct WebSocket Noise connections (e.g. Cloud copy hosted Worker).
pub struct HostedWsCarrier {
    ws: WsStream,
}

impl HostedWsCarrier {
    /// Connect to a hosted Worker WebSocket URL.
    ///
    /// # Errors
    /// Returns an error if the WebSocket handshake fails.
    pub async fn connect(url: &str) -> Result<Self> {
        let (ws, _) = connect_async(url)
            .await
            .map_err(|e| MdbaseError::Transport(format!("connect hosted {url}: {e}")))?;
        Ok(Self { ws })
    }
}

#[async_trait]
impl MessageCarrier for HostedWsCarrier {
    async fn send(&mut self, message: &[u8]) -> Result<()> {
        self.ws
            .send(Message::Binary(message.to_vec().into()))
            .await
            .map_err(|e| MdbaseError::Transport(format!("ws send: {e}")))
    }

    async fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        loop {
            let Some(item) = self.ws.next().await else {
                return Ok(None);
            };
            let msg = item.map_err(|e| MdbaseError::Transport(format!("ws recv: {e}")))?;
            match msg {
                Message::Binary(b) => return Ok(Some(b.to_vec())),
                Message::Ping(p) => {
                    let _ = self.ws.send(Message::Pong(p)).await;
                }
                Message::Close(frame) => {
                    tracing::info!(?frame, "hosted WebSocket closed by server");
                    return Ok(None);
                }
                Message::Text(_) | Message::Pong(_) | Message::Frame(_) => {}
            }
        }
    }

    async fn close(&mut self) {
        let _ = self.ws.close(None).await;
    }
}

/// Order resolved targets so hosted endpoints and `online: true` relay targets come first.
#[must_use]
pub fn ordered_route_targets(targets: &[RouteTarget]) -> Vec<&RouteTarget> {
    let mut indexed: Vec<(u8, usize, &RouteTarget)> = targets
        .iter()
        .enumerate()
        .map(|(idx, t)| {
            let tier = if t.relay_collection.is_none() && t.kind == "hosted" {
                0
            } else if t.online == Some(true) {
                1
            } else if t.online.is_none() {
                2
            } else {
                3
            };
            (tier, idx, t)
        })
        .collect();
    indexed.sort_by_key(|&(tier, idx, _)| (tier, idx));
    indexed.into_iter().map(|(_, _, t)| t).collect()
}

/// Inspect `route.availability` and return an actionable error message if `state == "unavailable"`.
#[must_use]
pub fn route_unavailable_message(route: &ControlRouteResponse) -> Option<String> {
    let avail = route.availability.as_ref()?;
    let state = avail.get("state").and_then(|v| v.as_str())?;
    if state != "unavailable" {
        return None;
    }
    let reason = avail
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or("unavailable");
    let detail = match reason {
        "approval_required" => {
            "collection unavailable (approval_required): approve `mdbase-9p` in the mdbase desktop app and retry"
        }
        "device_offline" => {
            "collection unavailable (device_offline): start the mdbase desktop app or `mdbn-daemon` on a device holding this collection"
        }
        "device_not_serving" => {
            "collection unavailable (device_not_serving): your online device is not currently serving this collection over the relay"
        }
        "no_device_registered" => {
            "collection unavailable (no_device_registered): no mdbase device is registered for this collection"
        }
        "desktop_update_required" | "old_connector_running" => {
            "collection unavailable: update the mdbase desktop app or daemon on your host device"
        }
        "sync_required" => {
            "collection unavailable (sync_required): sync or re-authorize the collection via `mdbase-9p connect`"
        }
        "access_removed" => {
            "collection unavailable (access_removed): access to this collection was removed; re-authorize via `mdbase-9p connect`"
        }
        "collection_not_yet_migrated" => {
            "collection unavailable (collection_not_yet_migrated): finish migrating this collection in mdbase first"
        }
        other => {
            return Some(format!("collection unavailable ({other})"));
        }
    };
    Some(detail.to_owned())
}

/// Connect over a resolved Connect route (trying targets in order) and return a [`ConnectedSession`].
///
/// # Errors
/// Returns an error if keys are invalid, the route reports unavailability, or none of the targets in `route` succeed.
pub async fn connect_remote_route_session(
    route: &ControlRouteResponse,
    access_token: &str,
    grant: &ConnectGrant,
    client_info: &ClientInfo,
) -> Result<ConnectedSession> {
    if let Some(msg) = route_unavailable_message(route) {
        return Err(MdbaseError::Transport(msg));
    }

    let route_grant_b16 = parse_uuid_b16(&route.grant)?;
    let sk_vec = b64u_decode(&grant.noise_sk_b64)?;
    let client_noise_sk: [u8; 32] = sk_vec
        .try_into()
        .map_err(|_| MdbaseError::Auth("stored noise_sk must be 32 bytes".into()))?;

    let mut last_err: Option<MdbaseError> = None;
    tracing::info!(
        targets = route.targets.len(),
        grant = %route.grant,
        "resolved Connect route targets"
    );
    for target in ordered_route_targets(&route.targets) {
        match connect_one_target_session(
            target,
            access_token,
            &route.collection,
            route_grant_b16.0,
            &route.grant,
            &client_noise_sk,
            client_info,
        )
        .await
        {
            Ok(session) => return Ok(session),
            Err(e) => {
                tracing::warn!(
                    device = %target.device,
                    kind = %target.kind,
                    error = %e,
                    "replica target attempt failed"
                );
                last_err = Some(e);
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        let reason = route.reason.as_deref().unwrap_or("no_device_online");
        MdbaseError::Transport(format!("no replica target available ({reason})"))
    }))
}

/// Connect over a resolved Connect route (trying targets in order).
///
/// # Errors
/// Returns an error if keys are invalid, the route reports unavailability, or none of the targets in `route` succeed.
pub async fn connect_remote_route(
    route: &ControlRouteResponse,
    access_token: &str,
    grant: &ConnectGrant,
    client_info: &ClientInfo,
) -> Result<Arc<CollectionClient>> {
    let session = connect_remote_route_session(route, access_token, grant, client_info).await?;
    Ok(CollectionClient::from_channel_labeled(
        session.channel,
        session.hello,
        session.transport_label,
    ))
}

async fn connect_one_target_session(
    target: &RouteTarget,
    access_token: &str,
    route_collection: &str,
    route_grant_id: [u8; 16],
    route_grant_str: &str,
    client_noise_sk: &[u8; 32],
    client_info: &ClientInfo,
) -> Result<ConnectedSession> {
    let dev_b16 = parse_uuid_b16(&target.device)?;
    let pk_vec = hex_decode(&target.noise_pk)?;
    let remote_pk: [u8; 32] = pk_vec
        .try_into()
        .map_err(|_| MdbaseError::Wire("target noise_pk must be 32 bytes".into()))?;

    let prologue_col_str = target
        .relay_collection
        .as_deref()
        .unwrap_or(route_collection);
    let prologue_col_b16 = parse_uuid_b16(prologue_col_str)?;

    let prologue = Prologue {
        collection: prologue_col_b16.0,
        grant: route_grant_id,
        target_device: dev_b16.0,
    };

    tracing::info!(
        kind = %target.kind,
        device = %target.device,
        online = ?target.online,
        "connecting to replica target"
    );

    if let Some(relay_col) = &target.relay_collection {
        return connect_relay_target(
            target,
            access_token,
            relay_col,
            route_grant_str,
            client_noise_sk,
            &remote_pk,
            prologue,
            client_info,
        )
        .await;
    }

    connect_direct_or_hosted_target(target, client_noise_sk, &remote_pk, prologue, client_info)
        .await
}

#[allow(clippy::too_many_arguments)]
async fn connect_relay_target(
    target: &RouteTarget,
    access_token: &str,
    relay_col: &str,
    route_grant_str: &str,
    client_noise_sk: &[u8; 32],
    remote_pk: &[u8; 32],
    prologue: Prologue,
    client_info: &ClientInfo,
) -> Result<ConnectedSession> {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let carrier = RelayPipeCarrier::connect(
            &target.url,
            access_token,
            relay_col,
            route_grant_str,
            &target.device,
            remote_pk,
        )
        .await?;
        let (channel, hello) = NoiseClientSession::handshake(
            Box::new(carrier),
            client_noise_sk,
            remote_pk,
            prologue,
            false,
            client_info,
        )
        .await?;
        Ok(ConnectedSession {
            channel,
            hello,
            transport_label: format!("relay:{}", target.device),
        })
    })
    .await
    .unwrap_or_else(|_| {
        Err(MdbaseError::Transport(format!(
            "timed out connecting to relay target {}",
            target.device
        )))
    })
}

async fn connect_direct_or_hosted_target(
    target: &RouteTarget,
    client_noise_sk: &[u8; 32],
    remote_pk: &[u8; 32],
    prologue: Prologue,
    client_info: &ClientInfo,
) -> Result<ConnectedSession> {
    let send_preamble = target.kind == "hosted";
    let retry_delays_secs: &[u64] = if send_preamble { &[1, 2, 3] } else { &[] };
    for attempt in 0..=retry_delays_secs.len() {
        let res = tokio::time::timeout(std::time::Duration::from_secs(12), async {
            let carrier = HostedWsCarrier::connect(&target.url).await?;
            let (channel, hello) = NoiseClientSession::handshake(
                Box::new(carrier),
                client_noise_sk,
                remote_pk,
                prologue,
                send_preamble,
                client_info,
            )
            .await?;
            Ok(ConnectedSession {
                channel,
                hello,
                transport_label: format!("{}:{}", target.kind, target.device),
            })
        })
        .await
        .unwrap_or_else(|_| {
            Err(MdbaseError::Transport(format!(
                "timed out connecting to {} target {}",
                target.kind, target.device
            )))
        });

        match res {
            Ok(session) => return Ok(session),
            Err(MdbaseError::Transport(msg)) => {
                let Some(&delay_secs) = retry_delays_secs.get(attempt) else {
                    return Err(MdbaseError::Transport(msg));
                };
                tracing::info!(
                    device = %target.device,
                    attempt = attempt.saturating_add(1),
                    delay_secs,
                    error = %msg,
                    "hosted handshake closed during catch-up; retrying"
                );
                tokio::time::sleep(std::time::Duration::from_secs(delay_secs)).await;
            }
            Err(e) => return Err(e),
        }
    }

    Err(MdbaseError::Transport(
        "hosted connection retry loop exhausted".into(),
    ))
}
