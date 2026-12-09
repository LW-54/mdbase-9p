#[cfg(feature = "ws-relay")]
pub mod direct;
#[cfg(all(unix, feature = "native-ipc"))]
pub mod local_ipc;
#[cfg(feature = "ws-relay")]
pub mod ws_relay;

#[cfg(all(feature = "native-oauth", feature = "ws-relay"))]
use std::sync::Arc;

#[cfg(all(feature = "native-oauth", feature = "ws-relay"))]
use crate::auth::{GrantStore, StoredGrant};
#[cfg(all(feature = "native-oauth", feature = "ws-relay"))]
use crate::carrier::ClientInfo;
#[cfg(all(feature = "native-oauth", feature = "ws-relay"))]
use crate::error::{MdbaseError, Result};
#[cfg(all(feature = "native-oauth", feature = "ws-relay"))]
use crate::session::CollectionClient;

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

/// Connect to a stored grant using the requested transport strategy.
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
    match grant {
        StoredGrant::Direct(direct_grant) => {
            if mode == ConnectMode::LocalOnly {
                return Err(MdbaseError::InvalidArgument(
                    "direct grant cannot be opened in --local-only mode".into(),
                ));
            }
            direct::connect_direct(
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
                match try_local_daemon(cgrant, client_info).await {
                    Ok(client) => return Ok(client),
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
                    && let Ok(client) = try_local_daemon(&updated_grant, client_info).await
                {
                    return Ok(client);
                }
            }
            ws_relay::connect_remote_route(&route, &token, &updated_grant, client_info).await
        }
    }
}

#[cfg(all(unix, feature = "native-ipc"))]
async fn try_local_daemon(
    grant: &crate::auth::ConnectGrant,
    client_info: &ClientInfo,
) -> Result<Arc<CollectionClient>> {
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
    local_ipc::connect_local_ipc(&sock, &daemon, col.0, gid.0, &noise_sk, client_info).await
}
