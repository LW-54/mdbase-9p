use std::path::{Path, PathBuf};

use serde::Deserialize;
use tokio::net::UnixStream;

use crate::carrier::{ClientInfo, LengthPrefixedU16Carrier, NoiseClientSession, Prologue};
use crate::error::{MdbaseError, Result};
use crate::session::{CollectionClient, ConnectedSession};
use crate::types::hex_decode;

#[derive(Debug, Clone)]
pub struct DaemonIdentity {
    pub device_id: [u8; 16],
    pub noise_pk: [u8; 32],
}

#[derive(Deserialize)]
struct DaemonJson {
    device: String,
    noise_pk: String,
}

/// Resolve `mdbn-daemon` state directory given optional `MDBASE_HOME` and `HOME` overrides.
///
/// # Errors
/// Returns an error if `MDBASE_HOME` is unset/empty and `HOME` is not set.
pub fn daemon_state_dir_with(mdbase_home: Option<&Path>, home: Option<&Path>) -> Result<PathBuf> {
    if let Some(dir) = mdbase_home.filter(|p| !p.as_os_str().is_empty()) {
        return Ok(dir.to_path_buf());
    }
    let home = home.ok_or_else(|| MdbaseError::Auth("HOME is not set".into()))?;
    #[cfg(target_os = "macos")]
    {
        Ok(home
            .join("Library")
            .join("Application Support")
            .join("mdbase"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(home.join(".local").join("state").join("mdbase"))
    }
}

/// Resolve `mdbn-daemon` replica socket path given optional `MDBASE_HOME`, `XDG_RUNTIME_DIR`, and `HOME`.
///
/// # Errors
/// Returns an error if `HOME` is required for the fallback path and is not set.
pub fn replica_socket_with(
    mdbase_home: Option<&Path>,
    xdg_runtime_dir: Option<&Path>,
    home: Option<&Path>,
) -> Result<PathBuf> {
    if let Some(dir) = mdbase_home.filter(|p| !p.as_os_str().is_empty()) {
        #[cfg(target_os = "macos")]
        {
            return Ok(dir.join("replica.sock"));
        }
        #[cfg(not(target_os = "macos"))]
        {
            return Ok(dir.join("run").join("replica.sock"));
        }
    }

    #[cfg(target_os = "macos")]
    {
        let _ = xdg_runtime_dir;
        Ok(daemon_state_dir_with(None, home)?.join("replica.sock"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        if let Some(run) = xdg_runtime_dir.filter(|p| !p.as_os_str().is_empty()) {
            Ok(run.join("mdbase").join("replica.sock"))
        } else {
            Ok(daemon_state_dir_with(None, home)?
                .join("run")
                .join("replica.sock"))
        }
    }
}

/// Default `mdbn-daemon` state directory matching `mdbase-connect` (`paths.rs`).
///
/// # Errors
/// Returns an error if `MDBASE_HOME` and `HOME` are unset.
pub fn default_daemon_state_dir() -> Result<PathBuf> {
    let mdbase_home = std::env::var_os("MDBASE_HOME").map(PathBuf::from);
    let home = std::env::var_os("HOME").map(PathBuf::from);
    daemon_state_dir_with(mdbase_home.as_deref(), home.as_deref())
}

/// Default `mdbn-daemon` replica socket path matching `mdbase-connect` (`replica-client-api.md` §12.2).
///
/// # Errors
/// Returns an error if `HOME` is required for the fallback path and is not set.
pub fn default_replica_socket() -> Result<PathBuf> {
    let mdbase_home = std::env::var_os("MDBASE_HOME").map(PathBuf::from);
    let xdg_runtime_dir = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    let home = std::env::var_os("HOME").map(PathBuf::from);
    replica_socket_with(
        mdbase_home.as_deref(),
        xdg_runtime_dir.as_deref(),
        home.as_deref(),
    )
}

/// Read and verify owner-only `daemon.json` (`{"device": "<uuid>", "noise_pk": "<64 hex>"}`).
///
/// # Errors
/// Returns an error if the directory or `daemon.json` fails symlink/permission validation, I/O, or JSON parsing.
pub fn read_daemon_identity(state_dir: &Path) -> Result<DaemonIdentity> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let dir_meta = std::fs::symlink_metadata(state_dir).map_err(|e| {
        MdbaseError::Transport(format!(
            "stat daemon state dir {}: {e}",
            state_dir.display()
        ))
    })?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(MdbaseError::Auth(format!(
            "refusing daemon state dir {}: must be a real directory",
            state_dir.display()
        )));
    }
    let json_path = state_dir.join("daemon.json");
    let link_meta = std::fs::symlink_metadata(&json_path).map_err(|e| {
        MdbaseError::Transport(format!(
            "daemon.json not found ({}): {e}",
            json_path.display()
        ))
    })?;
    if link_meta.file_type().is_symlink() {
        return Err(MdbaseError::Auth(
            "refusing daemon.json: is a symlink".into(),
        ));
    }
    let file = std::fs::File::open(&json_path).map_err(|e| {
        MdbaseError::Transport(format!("open daemon.json ({}): {e}", json_path.display()))
    })?;
    let meta = file
        .metadata()
        .map_err(|e| MdbaseError::Transport(format!("stat daemon.json: {e}")))?;
    if !meta.is_file() || meta.uid() != dir_meta.uid() || (meta.permissions().mode() & 0o022) != 0 {
        return Err(MdbaseError::Auth(
            "refusing daemon.json: invalid ownership or group/world writable permissions".into(),
        ));
    }

    let parsed: DaemonJson = serde_json::from_reader(file)
        .map_err(|e| MdbaseError::Auth(format!("parse daemon.json: {e}")))?;
    let dev_uuid = uuid::Uuid::parse_str(parsed.device.trim())
        .map_err(|e| MdbaseError::Auth(format!("invalid daemon device UUID: {e}")))?;
    let pk_bytes = hex_decode(&parsed.noise_pk)?;
    let noise_pk: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| MdbaseError::Auth("daemon noise_pk must be 32 bytes".into()))?;

    Ok(DaemonIdentity {
        device_id: *dev_uuid.as_bytes(),
        noise_pk,
    })
}

/// Connect to a local `mdbn-daemon` replica socket and return a raw [`ConnectedSession`].
///
/// # Errors
/// Returns an error if connecting to the Unix socket or completing the Noise IK handshake fails.
pub async fn connect_local_ipc_session(
    socket_path: &Path,
    daemon: &DaemonIdentity,
    collection_id: [u8; 16],
    grant_id: [u8; 16],
    client_noise_secret: &[u8; 32],
    client_info: &ClientInfo,
) -> Result<ConnectedSession> {
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let stream = UnixStream::connect(socket_path).await.map_err(|e| {
            MdbaseError::Transport(format!(
                "connect local replica socket {}: {e}",
                socket_path.display()
            ))
        })?;
        let carrier = LengthPrefixedU16Carrier::new(stream);
        let prologue = Prologue {
            collection: collection_id,
            grant: grant_id,
            target_device: daemon.device_id,
        };
        let (channel, hello) = NoiseClientSession::handshake(
            Box::new(carrier),
            client_noise_secret,
            &daemon.noise_pk,
            prologue,
            true,
            client_info,
        )
        .await?;
        Ok(ConnectedSession {
            channel,
            hello,
            transport_label: format!("local_ipc:{}", socket_path.display()),
        })
    })
    .await
    .map_err(|_| MdbaseError::Timeout)?
}

/// Connect to a local `mdbn-daemon` replica socket using Noise IK over `u16be` framing.
///
/// # Errors
/// Returns an error if connecting to the Unix socket or completing the Noise IK handshake fails.
pub async fn connect_local_ipc(
    socket_path: &Path,
    daemon: &DaemonIdentity,
    collection_id: [u8; 16],
    grant_id: [u8; 16],
    client_noise_secret: &[u8; 32],
    client_info: &ClientInfo,
) -> Result<std::sync::Arc<CollectionClient>> {
    let session = connect_local_ipc_session(
        socket_path,
        daemon,
        collection_id,
        grant_id,
        client_noise_secret,
        client_info,
    )
    .await?;
    Ok(CollectionClient::from_channel_labeled(
        session.channel,
        session.hello,
        session.transport_label,
    ))
}
