use std::path::{Path, PathBuf};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::auth::crypto::{application_installation_id_from_public_key, generate_p256_signing_key};
use crate::auth::{GrantStore, StoredGrant, StoredIdentity};
use crate::error::{MdbaseError, Result};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct GrantFileData {
    version: u32,
    identity: Option<StoredIdentity>,
    grants: Vec<StoredGrant>,
}

/// Owner-only JSON credential store (`0700` dir, `0600` file, atomic temp rename).
pub struct FileGrantStore {
    path: PathBuf,
    lock: Mutex<()>,
}

impl FileGrantStore {
    /// Open the default per-user credential store path.
    ///
    /// # Errors
    /// Returns an error if neither `XDG_CONFIG_HOME` nor `HOME` is set.
    pub fn open_default() -> Result<Self> {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
            .ok_or_else(|| MdbaseError::Auth("neither XDG_CONFIG_HOME nor HOME is set".into()))?;
        Ok(Self::new(base.join("mdbase-9p").join("grants.json")))
    }

    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            lock: Mutex::new(()),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn load_sync(&self) -> Result<GrantFileData> {
        if !self.path.exists() {
            return Ok(GrantFileData {
                version: 1,
                identity: None,
                grants: Vec::new(),
            });
        }
        let bytes = std::fs::read(&self.path).map_err(|e| {
            MdbaseError::Auth(format!("read grant store {}: {e}", self.path.display()))
        })?;
        let mut data: GrantFileData = serde_json::from_slice(&bytes)
            .map_err(|e| MdbaseError::Auth(format!("parse grant store: {e}")))?;
        if data.version == 0 {
            data.version = 1;
        }
        Ok(data)
    }

    fn save_sync(&self, data: &GrantFileData) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                MdbaseError::Auth(format!("create config dir {}: {e}", parent.display()))
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
        let tmp = self.path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(data)
            .map_err(|e| MdbaseError::Auth(format!("serialize grant store: {e}")))?;
        std::fs::write(&tmp, &bytes)
            .map_err(|e| MdbaseError::Auth(format!("write temp grant store: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp, &self.path)
            .map_err(|e| MdbaseError::Auth(format!("commit grant store: {e}")))?;
        Ok(())
    }
}

#[async_trait]
impl GrantStore for FileGrantStore {
    async fn get_or_create_identity(&self) -> Result<StoredIdentity> {
        let _guard = self.lock.lock().await;
        let mut data = self.load_sync()?;
        if let Some(id) = &data.identity {
            return Ok(id.clone());
        }
        let (sk, pk) = generate_p256_signing_key();
        let installation_id = application_installation_id_from_public_key(&pk)?;
        let identity = StoredIdentity {
            signing_sk_b64: sk,
            signing_pk_b64: pk,
            installation_id,
        };
        data.identity = Some(identity.clone());
        self.save_sync(&data)?;
        Ok(identity)
    }

    async fn list_grants(&self) -> Result<Vec<StoredGrant>> {
        let _guard = self.lock.lock().await;
        Ok(self.load_sync()?.grants)
    }

    async fn find_grant(&self, query: &str) -> Result<Option<StoredGrant>> {
        let _guard = self.lock.lock().await;
        let data = self.load_sync()?;
        let found = data.grants.into_iter().find(|g| g.matches(query));
        Ok(found)
    }

    async fn save_grant(&self, grant: StoredGrant) -> Result<()> {
        let _guard = self.lock.lock().await;
        let mut data = self.load_sync()?;
        match &grant {
            StoredGrant::Connect(c) => {
                data.grants.retain(|existing| match existing {
                    StoredGrant::Connect(ec) => {
                        !ec.collection_id.eq_ignore_ascii_case(&c.collection_id)
                    }
                    StoredGrant::Direct(ed) => Some(ed.alias.as_str()) != c.alias.as_deref(),
                });
            }
            StoredGrant::Direct(d) => {
                data.grants.retain(|existing| match existing {
                    StoredGrant::Direct(ed) => ed.alias != d.alias,
                    StoredGrant::Connect(ec) => ec.alias.as_deref() != Some(d.alias.as_str()),
                });
            }
        }
        data.grants.push(grant);
        self.save_sync(&data)
    }

    async fn delete_grant(&self, query: &str) -> Result<bool> {
        let _guard = self.lock.lock().await;
        let mut data = self.load_sync()?;
        let before = data.grants.len();
        data.grants.retain(|g| !g.matches(query));
        let removed = data.grants.len() < before;
        if removed {
            self.save_sync(&data)?;
        }
        Ok(removed)
    }
}
