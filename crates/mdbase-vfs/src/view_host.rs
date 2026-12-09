//! Format-agnostic Slice 2 projection and mutation primitives.
//!
//! Designed so both Lua and Nushell namespace engines (Slice 2) target the exact
//! same canonical domain model (`mdbn_core` parsed records + catalog membership)
//! and submit structured format-preserving mutations back through
//! [`apply_mutation_intent`].

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use false9::Service;
use mdbn_core::StateView;
use mdbn_core::doc::{Document, RecordFormat};
use mdbn_core::value::{Map, Value};
use mdbn_core::writer::{self, Change};
use tokio::sync::RwLock;

use crate::error::{VfsError, VfsResult};
use crate::store::{CollectionStore, RawEntryKind};

/// Indexing strategy for a mounted Slice 2 projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IndexMode {
    /// Projection eagerly indexes projected records and updates incrementally on changes.
    #[default]
    Indexed,
    /// Projection evaluates directory listings and views lazily on demand.
    Lazy,
}

/// Canonical record projection supplied to Slice 2 namespace engines.
#[derive(Debug, Clone)]
pub struct ProjectedRecord {
    /// Collection-relative path without leading `/`.
    pub path: String,
    /// Remote record ID when present.
    pub record_id: Option<String>,
    /// Optimistic revision token when present.
    pub revision: Option<String>,
    /// Matched schema types from [`mdbn_core::types::Catalog::membership`].
    pub types: Vec<String>,
    /// Raw frontmatter mapping as JSON.
    pub frontmatter: serde_json::Value,
    /// Effective persisted values (overlaying path-stored fields) as JSON.
    pub effective_values: serde_json::Value,
    /// Document body text.
    pub body: String,
    /// Canonical `b3:...` blake3 content hash.
    pub b3: String,
    /// Monotonic `9p-dotfs` version.
    pub version: u64,
    /// Document byte length.
    pub size: u64,
}

/// Structured mutation intent emitted by synthetic projection views back to the store.
#[derive(Debug, Clone)]
pub enum MutationIntent {
    /// Create a new record document with frontmatter fields and body text.
    CreateRecord {
        /// Target collection-relative path.
        path: String,
        /// Initial frontmatter fields.
        frontmatter: BTreeMap<String, serde_json::Value>,
        /// Markdown body text.
        body: String,
    },
    /// Patch specific frontmatter fields and/or body of an existing record while
    /// preserving unrelated YAML comments, key order, and formatting (spec 12A).
    PatchRecord {
        /// Target collection-relative path.
        path: String,
        /// Top-level fields to set or update.
        set_fields: BTreeMap<String, serde_json::Value>,
        /// Top-level fields to remove.
        remove_fields: Vec<String>,
        /// Optional replacement body (`None` preserves the existing body).
        new_body: Option<String>,
        /// Optional optimistic base blake3 hash.
        base_b3: Option<String>,
    },
    /// Replace full document bytes at `path`.
    WriteDocument {
        /// Target collection-relative path.
        path: String,
        /// Complete new file bytes.
        raw_bytes: Bytes,
        /// Optional optimistic base blake3 hash.
        base_b3: Option<String>,
    },
    /// Rename/move a record across folders.
    RenameRecord {
        /// Current collection-relative path.
        old_path: String,
        /// New collection-relative path.
        new_path: String,
        /// Optional optimistic base blake3 hash.
        base_b3: Option<String>,
    },
    /// Delete a record.
    DeleteRecord {
        /// Target collection-relative path.
        path: String,
        /// Optional optimistic base blake3 hash.
        base_b3: Option<String>,
    },
}

/// Provider trait implemented by Slice 2 namespace engines (Lua, Nushell, native Rust views).
#[async_trait]
pub trait ProjectionProvider: Send + Sync + 'static {
    /// Mount name under collection root `/` (for example `"by-tag"` or `"views"`).
    fn mount_name(&self) -> &str;

    /// Indexing strategy requested by this projection.
    fn index_mode(&self) -> IndexMode;

    /// Plan 9 `Service` serving the projected virtual subtree.
    fn service(&self) -> Arc<dyn Service>;

    /// Invoked whenever [`CollectionStore`] records a local or remote change.
    async fn on_store_changed(&self, _seq: u64) {}
}

/// Registry holding mounted [`ProjectionProvider`] instances.
#[derive(Default)]
pub struct ProjectionHost {
    providers: RwLock<BTreeMap<String, Arc<dyn ProjectionProvider>>>,
}

impl ProjectionHost {
    /// Create an empty projection host.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register or replace a mounted projection provider.
    pub async fn register(&self, mount_name: String, provider: Arc<dyn ProjectionProvider>) {
        let mut map = self.providers.write().await;
        map.insert(mount_name, provider);
    }

    /// Unregister a mounted projection provider by mount name.
    pub async fn unregister(&self, mount_name: &str) -> Option<Arc<dyn ProjectionProvider>> {
        let mut map = self.providers.write().await;
        map.remove(mount_name)
    }

    /// Snapshot currently mounted projection names.
    pub async fn names(&self) -> Vec<String> {
        let map = self.providers.read().await;
        map.keys().cloned().collect()
    }

    /// Notify all mounted projections of a new change sequence.
    pub async fn notify_all(&self, seq: u64) {
        let list: Vec<Arc<dyn ProjectionProvider>> = {
            let map = self.providers.read().await;
            map.values().cloned().collect()
        };
        for provider in list {
            provider.on_store_changed(seq).await;
        }
    }
}

/// Build a canonical [`ProjectedRecord`] snapshot from the store's `MemState` and `Catalog`.
pub async fn snapshot_projected_records(store: &CollectionStore) -> Vec<ProjectedRecord> {
    store
        .with_state(|st| {
            let catalog = st.mem_state.catalog();
            let mut out = Vec::new();
            for (path, entry) in &st.entries {
                if let RawEntryKind::Record {
                    remote_id,
                    revision,
                    source,
                    ..
                } = &entry.kind
                {
                    let doc = Document::parse_at(path, source.as_ref());
                    let membership = catalog.membership(path, doc.frontmatter());
                    let values = catalog.record_values(path, &membership.types, doc.frontmatter());
                    out.push(ProjectedRecord {
                        path: path.clone(),
                        record_id: Some(remote_id.to_uuid_string()),
                        revision: Some(revision.to_hex()),
                        types: membership.types,
                        frontmatter: mdbn_map_to_json(doc.frontmatter()),
                        effective_values: mdbn_map_to_json(&values),
                        body: doc.body().to_owned(),
                        b3: entry.b3.clone(),
                        version: entry.version,
                        size: entry.size,
                    });
                }
            }
            out
        })
        .await
}

/// Apply a structured [`MutationIntent`] to [`CollectionStore`] using
/// [`mdbn_core::writer::write`] for lossless format preservation.
///
/// # Errors
/// Returns [`VfsError`] if validation, frontmatter patching, base hash verification,
/// or remote submission fails.
pub async fn apply_mutation_intent(
    store: &CollectionStore,
    intent: MutationIntent,
) -> VfsResult<()> {
    match intent {
        MutationIntent::CreateRecord {
            path,
            frontmatter,
            body,
        } => {
            let seed = match RecordFormat::for_path(&path) {
                RecordFormat::Markdown => "---\n---\n",
                RecordFormat::YamlDocument => "",
            };
            let doc = Document::parse_at(&path, seed);
            let changes: Vec<(String, Change)> = frontmatter
                .into_iter()
                .map(|(k, v)| (k, Change::Set(json_to_mdbn_value(&v))))
                .collect();
            let rendered = writer::write(&doc, &changes, Some(&body))
                .map_err(|err| VfsError::InvalidInput(err.to_string()))?;
            store.write_file(&path, None, Bytes::from(rendered)).await?;
            Ok(())
        }
        MutationIntent::PatchRecord {
            path,
            set_fields,
            remove_fields,
            new_body,
            base_b3,
        } => {
            let (raw, info) = store.read_bytes(&path).await?;
            if let Some(ref expected) = base_b3
                && info.b3.as_deref() != Some(expected.as_str())
            {
                return Err(VfsError::Conflict(format!(
                    "base hash mismatch on patch for `{path}`"
                )));
            }
            let text = std::str::from_utf8(&raw).map_err(|_| VfsError::InvalidUtf8)?;
            let doc = Document::parse_at(&path, text);
            if doc.problem().is_some() {
                return Err(VfsError::InvalidInput(format!(
                    "cannot patch record `{path}` with invalid frontmatter"
                )));
            }
            let mut changes =
                Vec::with_capacity(set_fields.len().saturating_add(remove_fields.len()));
            for (k, v) in set_fields {
                changes.push((k, Change::Set(json_to_mdbn_value(&v))));
            }
            for k in remove_fields {
                changes.push((k, Change::Remove));
            }
            let updated = writer::write(&doc, &changes, new_body.as_deref())
                .map_err(|err| VfsError::InvalidInput(err.to_string()))?;
            store
                .write_file(&path, base_b3.as_deref(), Bytes::from(updated))
                .await?;
            Ok(())
        }
        MutationIntent::WriteDocument {
            path,
            raw_bytes,
            base_b3,
        } => {
            store
                .write_file(&path, base_b3.as_deref(), raw_bytes)
                .await?;
            Ok(())
        }
        MutationIntent::RenameRecord {
            old_path,
            new_path,
            base_b3,
        } => {
            store
                .rename_path(&old_path, &new_path, base_b3.as_deref())
                .await?;
            Ok(())
        }
        MutationIntent::DeleteRecord { path, base_b3 } => {
            store.delete_path(&path, base_b3.as_deref(), false).await
        }
    }
}

/// Convert an [`mdbn_core::value::Map`] into a [`serde_json::Value::Object`].
#[must_use]
pub fn mdbn_map_to_json(map: &Map) -> serde_json::Value {
    let mut obj = serde_json::Map::with_capacity(map.len());
    for (k, v) in map.iter() {
        obj.insert(k.to_owned(), mdbn_value_to_json(v));
    }
    serde_json::Value::Object(obj)
}

/// Convert an [`mdbn_core::value::Value`] into a [`serde_json::Value`].
#[must_use]
pub fn mdbn_value_to_json(val: &Value) -> serde_json::Value {
    match val {
        Value::Null => serde_json::Value::Null,
        Value::Bool(b) => serde_json::Value::Bool(*b),
        Value::Int(i) => serde_json::Value::Number((*i).into()),
        Value::Float(f) => serde_json::Number::from_f64(*f)
            .map_or(serde_json::Value::Null, serde_json::Value::Number),
        Value::Text(s) => serde_json::Value::String(s.clone()),
        Value::List(items) => {
            serde_json::Value::Array(items.iter().map(mdbn_value_to_json).collect())
        }
        Value::Map(m) => mdbn_map_to_json(m),
    }
}

/// Convert a [`serde_json::Value`] into an [`mdbn_core::value::Value`].
#[must_use]
pub fn json_to_mdbn_value(val: &serde_json::Value) -> Value {
    match val {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(b) => Value::Bool(*b),
        serde_json::Value::Number(n) => n.as_i64().map_or_else(
            || n.as_f64().and_then(Value::float).unwrap_or(Value::Null),
            Value::Int,
        ),
        serde_json::Value::String(s) => Value::Text(s.clone()),
        serde_json::Value::Array(items) => {
            Value::List(items.iter().map(json_to_mdbn_value).collect())
        }
        serde_json::Value::Object(obj) => {
            let mut m = Map::new();
            for (k, v) in obj {
                m.insert(k.clone(), json_to_mdbn_value(v));
            }
            Value::Map(m)
        }
    }
}
