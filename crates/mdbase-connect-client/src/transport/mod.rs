#[cfg(feature = "ws-relay")]
pub mod direct;
#[cfg(all(unix, feature = "native-ipc"))]
pub mod local_ipc;
#[cfg(feature = "ws-relay")]
pub mod ws_relay;

#[cfg(all(feature = "native-oauth", feature = "ws-relay"))]
use std::sync::Arc;

#[cfg(all(feature = "native-oauth", feature = "ws-relay"))]
use async_trait::async_trait;

#[cfg(all(feature = "native-oauth", feature = "ws-relay"))]
use crate::auth::{GrantStore, StoredGrant};
#[cfg(all(feature = "native-oauth", feature = "ws-relay"))]
use crate::carrier::ClientInfo;
#[cfg(all(feature = "native-oauth", feature = "ws-relay"))]
use crate::error::{MdbaseError, Result};
#[cfg(all(feature = "native-oauth", feature = "ws-relay"))]
use crate::session::{CollectionClient, ConnectedSession, SessionConnector};

/// Transport selection strategy when opening a stored grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConnectMode {
    /// Prefer local `mdbn-daemon` IPC when available, falling back to Connect relay/hosted route.
    #[default]
    Auto,
    /// Only connect via local `mdbn-daemon` IPC.
    LocalOnly,
    /// Only connect via remote Connect relay/hosted route.
    RemoteOnly,
}

/// Reconnectable [`SessionConnector`] backed by a [`GrantStore`] and stored collection grant.
///
/// On each connection attempt it reloads the latest stored grant (preserving refreshed tokens
/// and learned `log_grant_id`s) and selects the best available transport according to [`ConnectMode`].
#[cfg(all(feature = "native-oauth", feature = "ws-relay"))]
pub struct StoredGrantConnector {
    store: Arc<dyn GrantStore>,
    grant_key: String,
    fallback_grant: StoredGrant,
    mode: ConnectMode,
    client_info: ClientInfo,
}

#[cfg(all(feature = "native-oauth", feature = "ws-relay"))]
impl StoredGrantConnector {
    #[must_use]
    pub fn new(
        store: Arc<dyn GrantStore>,
        grant: StoredGrant,
        mode: ConnectMode,
        client_info: ClientInfo,
    ) -> Self {
        let grant_key = grant.key().to_owned();
        Self {
            store,
            grant_key,
            fallback_grant: grant,
            mode,
            client_info,
        }
    }
}

#[cfg(all(feature = "native-oauth", feature = "ws-relay"))]
#[async_trait]
impl SessionConnector for StoredGrantConnector {
    async fn connect(&self) -> Result<ConnectedSession> {
        let grant = self
            .store
            .find_grant(&self.grant_key)
            .await
            .ok()
            .flatten()
            .unwrap_or_else(|| self.fallback_grant.clone());
        connect_stored_grant_session(self.store.as_ref(), &grant, self.mode, &self.client_info)
            .await
    }
}

/// Connect to a stored grant and return a reconnect-capable [`CollectionClient`].
///
/// # Errors
/// Returns an error if the initial local daemon discovery, token refresh, route lookup, or handshake fails.
#[cfg(all(feature = "native-oauth", feature = "ws-relay"))]
pub async fn connect_stored_grant_reconnectable(
    store: Arc<dyn GrantStore>,
    grant: StoredGrant,
    mode: ConnectMode,
    client_info: ClientInfo,
) -> Result<Arc<CollectionClient>> {
    let connector: Arc<dyn SessionConnector> =
        Arc::new(StoredGrantConnector::new(store, grant, mode, client_info));
    CollectionClient::connect_with_connector(connector).await
}

/// Connect to a stored grant using the requested transport strategy (single session).
///
/// # Errors
/// Returns an error if local daemon discovery, token refresh, route lookup, or handshake fails.
#[cfg(all(feature = "native-oauth", feature = "ws-relay"))]
pub async fn connect_stored_grant(
    store: &dyn GrantStore,
    grant: &StoredGrant,
    mode: ConnectMode,
    client_info: &ClientInfo,
) -> Result<Arc<CollectionClient>> {
    let session = connect_stored_grant_session(store, grant, mode, client_info).await?;
    Ok(CollectionClient::from_channel_labeled(
        session.channel,
        session.hello,
        session.transport_label,
    ))
}

#[cfg(all(feature = "native-oauth", feature = "ws-relay"))]
async fn connect_stored_grant_session(
    store: &dyn GrantStore,
    grant: &StoredGrant,
    mode: ConnectMode,
    client_info: &ClientInfo,
) -> Result<ConnectedSession> {
    match grant {
        StoredGrant::Direct(direct_grant) => {
            if mode == ConnectMode::LocalOnly {
                return Err(MdbaseError::InvalidArgument(
                    "direct grant cannot be opened in --local-only mode".into(),
                ));
            }
            direct::connect_direct_session(
                &direct_grant.server_url,
                &direct_grant.secret_hex,
                &direct_grant.origin,
                client_info,
            )
            .await
        }
        StoredGrant::Connect(cgrant) => {
            let attempted_local_grant = cgrant
                .log_grant_id
                .as_deref()
                .unwrap_or(&cgrant.grant_id)
                .to_owned();

            #[cfg(all(unix, feature = "native-ipc"))]
            if mode != ConnectMode::RemoteOnly {
                match try_local_daemon_session(cgrant, client_info).await {
                    Ok(session) => return Ok(session),
                    Err(e) => {
                        if mode == ConnectMode::LocalOnly {
                            return Err(e);
                        }
                        tracing::debug!(error = %e, "local daemon unavailable, trying remote route");
                    }
                }
            }
            #[cfg(not(all(unix, feature = "native-ipc")))]
            if mode == ConnectMode::LocalOnly {
                return Err(MdbaseError::Transport(
                    "local IPC is not enabled on this platform".into(),
                ));
            }

            let auth = crate::auth::oauth::ConnectAuthClient::new(&cgrant.server)?;
            let (route, token, mut updated_grant) = auth.resolve_route(store, cgrant).await?;
            if updated_grant.log_grant_id.as_deref() == Some(route.grant.as_str()) {
                let _ = attempted_local_grant;
            } else {
                updated_grant.log_grant_id = Some(route.grant.clone());
                let _ = store
                    .save_grant(StoredGrant::Connect(Box::new(updated_grant.clone())))
                    .await;
                #[cfg(all(unix, feature = "native-ipc"))]
                if mode == ConnectMode::Auto
                    && route.grant != attempted_local_grant
                    && let Ok(session) = try_local_daemon_session(&updated_grant, client_info).await
                {
                    return Ok(session);
                }
            }
            ws_relay::connect_remote_route_session(&route, &token, &updated_grant, client_info)
                .await
        }
    }
}

#[cfg(all(unix, feature = "native-ipc"))]
async fn try_local_daemon_session(
    grant: &crate::auth::ConnectGrant,
    client_info: &ClientInfo,
) -> Result<ConnectedSession> {
    let state_dir = local_ipc::default_daemon_state_dir()?;
    let daemon = local_ipc::read_daemon_identity(&state_dir)?;
    let sock = local_ipc::default_replica_socket()?;
    let col = crate::types::parse_uuid_b16(&grant.collection_id)?;
    let active_grant = grant.log_grant_id.as_deref().unwrap_or(&grant.grant_id);
    let gid = crate::types::parse_uuid_b16(active_grant)?;
    let sk_vec = crate::auth::crypto::b64u_decode(&grant.noise_sk_b64)?;
    let noise_sk: [u8; 32] = sk_vec
        .try_into()
        .map_err(|_| MdbaseError::Auth("stored noise_sk must be 32 bytes".into()))?;
    local_ipc::connect_local_ipc_session(&sock, &daemon, col.0, gid.0, &noise_sk, client_info).await
}
