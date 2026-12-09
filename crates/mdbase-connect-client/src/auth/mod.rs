pub mod crypto;
#[cfg(feature = "native-oauth")]
pub mod file_store;
#[cfg(feature = "native-oauth")]
pub mod oauth;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::error::Result;

pub const DEFAULT_CONNECT_SERVER: &str = "https://connect.mdbase.dev";
pub const DEFAULT_APP_ID: &str = "dev.lw54.mdbase-9p";
pub const DEFAULT_APP_NAME: &str = "mdbase-9p";
pub const DEFAULT_DIRECT_ORIGIN: &str = "https://mdbase.dev";

fn default_direct_origin() -> String {
    DEFAULT_DIRECT_ORIGIN.to_owned()
}

/// Canonical RFC 8252 IPv4 loopback origin (omitting port when it is the HTTP default `:80`).
#[must_use]
pub fn loopback_origin(callback_port: u16) -> String {
    if callback_port == 80 {
        "http://127.0.0.1".to_owned()
    } else {
        format!("http://127.0.0.1:{callback_port}")
    }
}

/// Exact v2 native application manifest accepted by Connect `/v1/apps/register`.
#[must_use]
pub fn default_native_manifest(callback_port: u16) -> serde_json::Value {
    let origin = loopback_origin(callback_port);
    json!({
        "manifest_version": 1,
        "distribution": "web",
        "platform": "native",
        "id": DEFAULT_APP_ID,
        "name": DEFAULT_APP_NAME,
        "homepage": origin,
        "redirect_uris": [format!("{origin}/callback")],
        "requirements": {
            "access": "full_collection",
            "contracts": [],
            "capabilities": {
                "contract_version": 2,
                "required": ["collection.read"],
                "optional": ["records.create", "records.edit", "records.delete", "definitions.manage", "history.read"]
            },
            "files": {
                "required": ["list", "read"],
                "optional": ["add", "replace", "move", "delete"],
                "scope": { "kind": "collection" }
            }
        }
    })
}

/// Capabilities and file actions matching `default_native_manifest` for authorization requests.
pub fn default_requested_operations() -> Vec<String> {
    [
        "describe",
        "changes",
        "read",
        "query",
        "list_views",
        "execute_view",
        "read_view_source",
        "validate",
        "read_type",
        "create",
        "update",
        "rename",
        "delete",
        "create_type",
        "update_type",
        "assess_type_pack",
        "apply_type_pack",
        "record_history",
        "record_version",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

pub fn default_requested_file_actions() -> Vec<String> {
    ["list", "read", "add", "replace", "move", "delete"]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredIdentity {
    pub signing_sk_b64: String,
    pub signing_pk_b64: String,
    pub installation_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectGrant {
    pub collection_id: String,
    pub grant_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_grant_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub collection_name: Option<String>,
    pub server: String,
    pub application_id: String,
    pub manifest_digest: String,
    pub access_token: String,
    pub access_expires_at_ms: i64,
    pub refresh_token: String,
    pub refresh_expires_at_ms: i64,
    pub grant_signing_sk_b64: String,
    pub noise_sk_b64: String,
    pub noise_pk_b64: String,
    pub operations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectGrant {
    pub alias: String,
    pub server_url: String,
    pub secret_hex: String,
    #[serde(default = "default_direct_origin")]
    pub origin: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StoredGrant {
    Connect(Box<ConnectGrant>),
    Direct(DirectGrant),
}

impl StoredGrant {
    #[must_use]
    pub fn key(&self) -> &str {
        match self {
            Self::Connect(g) => g.alias.as_deref().unwrap_or(&g.collection_id),
            Self::Direct(d) => &d.alias,
        }
    }

    #[must_use]
    pub fn matches(&self, query: &str) -> bool {
        match self {
            Self::Connect(g) => {
                g.collection_id.eq_ignore_ascii_case(query)
                    || g.alias.as_deref() == Some(query)
                    || g.collection_name.as_deref() == Some(query)
            }
            Self::Direct(d) => d.alias == query,
        }
    }
}

/// Persistent store abstraction for installation keys and granted collection credentials.
#[async_trait]
pub trait GrantStore: Send + Sync {
    async fn get_or_create_identity(&self) -> Result<StoredIdentity>;
    async fn list_grants(&self) -> Result<Vec<StoredGrant>>;
    async fn find_grant(&self, query: &str) -> Result<Option<StoredGrant>>;
    async fn save_grant(&self, grant: StoredGrant) -> Result<()>;
    async fn delete_grant(&self, query: &str) -> Result<bool>;
}
