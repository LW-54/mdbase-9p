use std::fmt;

pub use mdbn_wire::cbor::{Cbor, CborError};
pub use mdbn_wire::client::*;
pub use mdbn_wire::common::*;
pub use mdbn_wire::intent::*;
pub use mdbn_wire::policy::Role;
pub use mdbn_wire::{Ann, SchemaError, Wire};
use sha2::{Digest, Sha256};

use crate::error::{MdbaseError, Result};

/// API versions offered by this client during `hello`, newest first.
pub const API_VERSIONS: &[(u64, u64)] = &[(1, 4), (1, 3), (1, 2), (1, 1), (1, 0)];

#[must_use]
pub fn default_api_versions() -> Vec<Version> {
    API_VERSIONS
        .iter()
        .map(|&(major, minor)| Version { major, minor })
        .collect()
}

/// Target for record or file lookups: either UUID or collection-relative path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordTarget {
    Id(B16),
    Path(String),
}

impl RecordTarget {
    #[must_use]
    pub fn to_cbor(&self) -> Cbor {
        match self {
            Self::Id(id) => id.to_cbor(),
            Self::Path(path) => Cbor::Text(path.clone()),
        }
    }
}

impl From<B16> for RecordTarget {
    fn from(id: B16) -> Self {
        Self::Id(id)
    }
}

impl From<&str> for RecordTarget {
    fn from(path: &str) -> Self {
        Self::Path(path.to_owned())
    }
}

impl From<String> for RecordTarget {
    fn from(path: String) -> Self {
        Self::Path(path)
    }
}

/// Decoded `changes` RPC response (`replica-client-api.md` §4).
#[derive(Debug, Clone, PartialEq)]
pub struct ChangesPage {
    pub changes: Vec<Change>,
    pub cursor: String,
    pub reset: bool,
}

impl ChangesPage {
    /// Decode a `ChangesPage` from a `changes` response CBOR value.
    ///
    /// # Errors
    /// Returns an error if the CBOR payload does not match `changes-result`.
    pub fn from_cbor(c: &Cbor) -> Result<Self> {
        let m = cbor_struct_map(c, "changes-result")?;
        let changes_c = cbor_req(m, 0, "changes-result.changes")?;
        let cursor_c = cbor_req(m, 1, "changes-result.cursor")?;
        let reset_c = cbor_req(m, 2, "changes-result.reset")?;
        Ok(Self {
            changes: Vec::<Change>::from_cbor(changes_c)
                .map_err(|e| MdbaseError::Wire(e.to_string()))?,
            cursor: String::from_cbor(cursor_c).map_err(|e| MdbaseError::Wire(e.to_string()))?,
            reset: bool::from_cbor(reset_c).map_err(|e| MdbaseError::Wire(e.to_string()))?,
        })
    }

    #[must_use]
    pub fn to_cbor(&self) -> Cbor {
        Cbor::Map(vec![
            (Cbor::Uint(0), self.changes.to_cbor()),
            (Cbor::Uint(1), Cbor::Text(self.cursor.clone())),
            (Cbor::Uint(2), Cbor::Bool(self.reset)),
        ])
    }
}

/// Decoded `list_files` RPC response (`replica-client-api.md` §10.1).
#[derive(Debug, Clone, PartialEq)]
pub struct FileListPage {
    pub files: Vec<FileView>,
    pub cursor: Option<String>,
    pub complete: bool,
}

impl FileListPage {
    /// Decode a `FileListPage` from a `list_files` response CBOR value.
    ///
    /// # Errors
    /// Returns an error if the CBOR payload does not match `list-files-result`.
    pub fn from_cbor(c: &Cbor) -> Result<Self> {
        let m = cbor_struct_map(c, "list-files-result")?;
        let files = Vec::<FileView>::from_cbor(cbor_req(m, 0, "list-files.files")?)
            .map_err(|e| MdbaseError::Wire(e.to_string()))?;
        let cursor = cbor_opt(m, 1)
            .map(String::from_cbor)
            .transpose()
            .map_err(|e| MdbaseError::Wire(e.to_string()))?;
        let complete = bool::from_cbor(cbor_req(m, 2, "list-files.complete")?)
            .map_err(|e| MdbaseError::Wire(e.to_string()))?;
        Ok(Self {
            files,
            cursor,
            complete,
        })
    }
}

/// Resource confirmation state (`replica-client-api.md` §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceState {
    Confirmed,
    Pending,
}

/// A configuration/type/contract resource (`replica-client-api.md` §4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceView {
    pub path: String,
    pub revision: B32,
    pub size: u64,
    pub state: ResourceState,
    pub text: Option<String>,
}

impl ResourceView {
    /// Decode a `ResourceView` from a CBOR map.
    ///
    /// # Errors
    /// Returns an error if required fields are missing or malformed.
    pub fn from_cbor(c: &Cbor) -> Result<Self> {
        let m = cbor_struct_map(c, "resource-view")?;
        let path = String::from_cbor(cbor_req(m, 0, "resource-view.path")?)
            .map_err(|e| MdbaseError::Wire(e.to_string()))?;
        let revision = B32::from_cbor(cbor_req(m, 1, "resource-view.revision")?)
            .map_err(|e| MdbaseError::Wire(e.to_string()))?;
        let size = u64::from_cbor(cbor_req(m, 2, "resource-view.size")?)
            .map_err(|e| MdbaseError::Wire(e.to_string()))?;
        let state_raw = u64::from_cbor(cbor_req(m, 3, "resource-view.state")?)
            .map_err(|e| MdbaseError::Wire(e.to_string()))?;
        let state = match state_raw {
            0 => ResourceState::Confirmed,
            1 => ResourceState::Pending,
            other => {
                return Err(MdbaseError::Wire(format!("unknown resource state {other}")));
            }
        };
        let text = cbor_opt(m, 4)
            .map(String::from_cbor)
            .transpose()
            .map_err(|e| MdbaseError::Wire(e.to_string()))?;
        Ok(Self {
            path,
            revision,
            size,
            state,
            text,
        })
    }

    #[must_use]
    pub fn to_cbor(&self) -> Cbor {
        let mut fields = vec![
            (Cbor::Uint(0), Cbor::Text(self.path.clone())),
            (Cbor::Uint(1), self.revision.to_cbor()),
            (Cbor::Uint(2), Cbor::Uint(self.size)),
            (
                Cbor::Uint(3),
                Cbor::Uint(match self.state {
                    ResourceState::Confirmed => 0,
                    ResourceState::Pending => 1,
                }),
            ),
        ];
        if let Some(text) = &self.text {
            fields.push((Cbor::Uint(4), Cbor::Text(text.clone())));
        }
        Cbor::Map(fields)
    }
}

/// Decoded `list_resources` RPC response (`replica-client-api.md` §4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListResourcesPage {
    pub resources: Vec<ResourceView>,
    pub complete: bool,
    pub cursor: Option<String>,
}

impl ListResourcesPage {
    /// Decode a `ListResourcesPage` from a `list_resources` response CBOR value.
    ///
    /// # Errors
    /// Returns an error if the CBOR payload does not match `list-resources-result`.
    pub fn from_cbor(c: &Cbor) -> Result<Self> {
        let m = cbor_struct_map(c, "list-resources-result")?;
        let arr = match cbor_req(m, 0, "list-resources.resources")? {
            Cbor::Array(a) => a,
            other => {
                return Err(MdbaseError::Wire(format!(
                    "list-resources.resources expected array, got {}",
                    other.kind()
                )));
            }
        };
        let resources = arr
            .iter()
            .map(ResourceView::from_cbor)
            .collect::<Result<Vec<_>>>()?;
        let complete = bool::from_cbor(cbor_req(m, 1, "list-resources.complete")?)
            .map_err(|e| MdbaseError::Wire(e.to_string()))?;
        let cursor = cbor_opt(m, 2)
            .map(String::from_cbor)
            .transpose()
            .map_err(|e| MdbaseError::Wire(e.to_string()))?;
        Ok(Self {
            resources,
            complete,
            cursor,
        })
    }
}

/// Simplified `describe` response (`replica-client-api.md` §4.1).
#[derive(Debug, Clone, PartialEq)]
pub struct DescribeInfo {
    pub spec_version: String,
    pub settings: Value,
    pub inclusion: FileInclusion,
    pub issues: Vec<Issue>,
    pub raw: Cbor,
}

impl DescribeInfo {
    /// Decode a `DescribeInfo` from a `describe` response CBOR value.
    ///
    /// # Errors
    /// Returns an error if required describe fields are missing or malformed.
    pub fn from_cbor(c: &Cbor) -> Result<Self> {
        let m = cbor_struct_map(c, "describe-result")?;
        let spec_version = String::from_cbor(cbor_req(m, 0, "describe.spec_version")?)
            .map_err(|e| MdbaseError::Wire(e.to_string()))?;
        let settings = Value::from_cbor(cbor_req(m, 2, "describe.settings")?)
            .map_err(|e| MdbaseError::Wire(e.to_string()))?;
        let inclusion = FileInclusion::from_cbor(cbor_req(m, 3, "describe.inclusion")?)
            .map_err(|e| MdbaseError::Wire(e.to_string()))?;
        let issues = Vec::<Issue>::from_cbor(cbor_req(m, 4, "describe.issues")?)
            .map_err(|e| MdbaseError::Wire(e.to_string()))?;
        Ok(Self {
            spec_version,
            settings,
            inclusion,
            issues,
            raw: c.clone(),
        })
    }
}

/// View `c` as a slice of CBOR map entries.
///
/// # Errors
/// Returns an error if `c` is not a `Cbor::Map`.
pub fn cbor_struct_map<'a>(c: &'a Cbor, ty: &str) -> Result<&'a [(Cbor, Cbor)]> {
    match c {
        Cbor::Map(m) => Ok(m.as_slice()),
        other => Err(MdbaseError::Wire(format!(
            "{ty}: expected map, got {}",
            other.kind()
        ))),
    }
}

#[must_use]
pub fn cbor_opt(m: &[(Cbor, Cbor)], key: u64) -> Option<&Cbor> {
    m.iter()
        .find(|(k, _)| *k == Cbor::Uint(key))
        .map(|(_, v)| v)
}

/// Look up required integer key `key` inside CBOR struct map `m`.
///
/// # Errors
/// Returns an error if `key` is missing.
pub fn cbor_req<'a>(m: &'a [(Cbor, Cbor)], key: u64, what: &str) -> Result<&'a Cbor> {
    cbor_opt(m, key).ok_or_else(|| MdbaseError::Wire(format!("missing {what} (key {key})")))
}

/// Convert a `uuid::Uuid` into `B16`.
#[must_use]
pub const fn uuid_to_b16(u: uuid::Uuid) -> B16 {
    B16(*u.as_bytes())
}

/// Convert `B16` into `uuid::Uuid`.
#[must_use]
pub const fn b16_to_uuid(b: B16) -> uuid::Uuid {
    uuid::Uuid::from_bytes(b.0)
}

/// Parse hyphenated UUID text into `B16`.
///
/// # Errors
/// Returns an error if `s` is not a valid UUID string.
pub fn parse_uuid_b16(s: &str) -> Result<B16> {
    let u = uuid::Uuid::parse_str(s.trim())
        .map_err(|e| MdbaseError::InvalidArgument(format!("invalid UUID '{s}': {e}")))?;
    Ok(uuid_to_b16(u))
}

/// Generate a fresh `UUIDv7` (`B16`).
#[must_use]
pub fn new_uuid_v7() -> B16 {
    uuid_to_b16(uuid::Uuid::now_v7())
}

/// Compute SHA-256 digest (`B32`).
#[must_use]
pub fn sha256_hash(bytes: &[u8]) -> B32 {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    B32(digest)
}

#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        use fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Decode a lowercase or uppercase hex string into raw bytes.
///
/// # Errors
/// Returns an error if `s` has odd length or contains non-hex characters.
pub fn hex_decode(s: &str) -> Result<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return Err(MdbaseError::InvalidArgument(
            "hex string must have even length".into(),
        ));
    }
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let pair_str = std::str::from_utf8(pair)
                .map_err(|e| MdbaseError::InvalidArgument(format!("invalid hex UTF-8: {e}")))?;
            u8::from_str_radix(pair_str, 16)
                .map_err(|e| MdbaseError::InvalidArgument(format!("invalid hex: {e}")))
        })
        .collect()
}

/// Convert `serde_json::Value` to `mdbn_wire::common::Value`.
///
/// # Errors
/// Returns an error if a JSON number cannot be represented as `i64` or finite `f64`.
pub fn json_to_wire_value(v: &serde_json::Value) -> Result<Value> {
    Ok(match v {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(b) => Value::Bool(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::Int(i)
            } else if let Some(f) = n.as_f64().filter(|f| f.is_finite()) {
                Value::Float(f)
            } else {
                return Err(MdbaseError::InvalidArgument(format!(
                    "JSON number {n} cannot be represented in mdbase Value"
                )));
            }
        }
        serde_json::Value::String(s) => Value::Text(s.clone()),
        serde_json::Value::Array(arr) => {
            Value::List(arr.iter().map(json_to_wire_value).collect::<Result<_>>()?)
        }
        serde_json::Value::Object(obj) => Value::Map(
            obj.iter()
                .map(|(k, val)| Ok((k.clone(), json_to_wire_value(val)?)))
                .collect::<Result<_>>()?,
        ),
    })
}

/// Convert `mdbn_wire::common::Value` to `serde_json::Value`.
#[must_use]
pub fn wire_value_to_json(v: &Value) -> serde_json::Value {
    match v {
        Value::Null => serde_json::Value::Null,
        Value::Bool(b) => serde_json::Value::Bool(*b),
        Value::Int(i) => serde_json::Value::Number((*i).into()),
        Value::Float(f) => serde_json::Number::from_f64(*f)
            .map_or(serde_json::Value::Null, serde_json::Value::Number),
        Value::Text(s) => serde_json::Value::String(s.clone()),
        Value::List(arr) => serde_json::Value::Array(arr.iter().map(wire_value_to_json).collect()),
        Value::Map(entries) => {
            let mut m = serde_json::Map::new();
            for (k, val) in entries {
                m.insert(k.clone(), wire_value_to_json(val));
            }
            serde_json::Value::Object(m)
        }
    }
}
