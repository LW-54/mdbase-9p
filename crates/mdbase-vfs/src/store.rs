//! Synchronized in-memory replica store for `mdbase-vfs`.
//!
//! Embeds [`mdbn_core::state::MemState`] for canonical record/resource state
//! and [`mdbn_core::types::Catalog`] compilation, augmented with `9p-dotfs`
//! metadata (blake3 hashes, monotonic versions aligned with `EventLog` seq,
//! flags, empty directory markers), bounded 64 MiB LRU blob/hash caches,
//! Wanix-safe empty-create & truncate staging state, diagnostics (`errors`,
//! `rejected`, `holds`), and dual `EventLog`s (`/raw/.fs/events` and `/.fs/events`).

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use false9::dotfs::{
    Base, CtlReply, EventLog, EventRecord, Flags, IndexEntry, IndexEntryType, b3_hash,
    compare_paths, within_path,
};
use mdbase_connect_client::CollectionClient;
use mdbase_connect_client::types::{
    B16, B32, Change, ChangeEntity, ChangeKind, ChangesPage, ClientPush, Create, Delete,
    DocVersion, Document as DocOp, FileDelete, FileMove, FileView, Include, Op, Receipt,
    ReceiptState, RecordTarget, RecordView, Rename, SubmitParams, Text, Value as WireValue,
    WaitFor, new_uuid_v7,
};
use mdbn_core::StateView;
use mdbn_core::doc::{Document as CoreDocument, RecordFormat};
use mdbn_core::ids::{RecordId, Uuid as CoreUuid};
use mdbn_core::plan::Effect;
use mdbn_core::state::MemState;
use mdbn_core::types::Catalog;
use mdbn_core::value::{Map as CoreMap, Number as CoreNumber, Value as CoreValue};
use mdbn_core::writer::{self as core_writer, Change as CoreWriteChange};
use serde::Serialize;
use tokio::sync::{Mutex, Notify, RwLock, broadcast};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::error::{VfsError, VfsResult};
use crate::staging::StagingTable;

/// Maximum size of the in-memory LRU blob cache (64 MiB).
pub const MAX_BLOB_CACHE_BYTES: usize = 64 * 1024 * 1024;
const MAX_HYDRATE_BLOB_BYTES: u64 = 4 * 1024 * 1024;
const MAX_DIAGNOSTIC_ERRORS: usize = 256;
const EVENT_LOG_CAPACITY: usize = 65_536;

/// Bounded byte-budget LRU cache.
#[derive(Debug, Default)]
pub struct BlobCache {
    max_bytes: usize,
    total_bytes: usize,
    tick: u64,
    entries: BTreeMap<String, (Bytes, u64)>,
}

impl BlobCache {
    /// Create a cache with the given byte capacity.
    #[must_use]
    pub const fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            total_bytes: 0,
            tick: 0,
            entries: BTreeMap::new(),
        }
    }

    /// Look up bytes and bump recency.
    pub fn get(&mut self, key: &str) -> Option<Bytes> {
        self.tick = self.tick.saturating_add(1);
        let tick = self.tick;
        let entry = self.entries.get_mut(key)?;
        entry.1 = tick;
        Some(entry.0.clone())
    }

    /// Check without mutating LRU order.
    #[must_use]
    pub fn peek(&self, key: &str) -> Option<Bytes> {
        self.entries.get(key).map(|(b, _)| b.clone())
    }

    /// Insert or replace `key` with `bytes`, evicting oldest entries as needed.
    pub fn put(&mut self, key: String, bytes: Bytes) {
        if bytes.len() > self.max_bytes {
            return;
        }
        self.remove(&key);
        while self.total_bytes.saturating_add(bytes.len()) > self.max_bytes {
            let oldest_key = self
                .entries
                .iter()
                .min_by_key(|(_, (_, tick))| *tick)
                .map(|(k, _)| k.clone());
            let Some(victim) = oldest_key else {
                break;
            };
            self.remove(&victim);
        }
        self.tick = self.tick.saturating_add(1);
        self.total_bytes = self.total_bytes.saturating_add(bytes.len());
        self.entries.insert(key, (bytes, self.tick));
    }

    /// Remove `key` if present.
    pub fn remove(&mut self, key: &str) {
        if let Some((old, _)) = self.entries.remove(key) {
            self.total_bytes = self.total_bytes.saturating_sub(old.len());
        }
    }
}

/// Sync cursor & state tracked across incremental pulls.
#[derive(Debug, Clone, Default, Serialize)]
pub struct RecordSetState {
    /// Monotonic sync cycle count.
    pub sync_seq: u64,
    /// Last remote change cursor / log sequence.
    pub cursor: Option<String>,
    /// Whether an initial full hydrate has succeeded.
    pub hydrated: bool,
}

/// One diagnostic error recorded during local writes or remote sync.
#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticsEntry {
    /// UNIX timestamp in milliseconds.
    pub timestamp_ms: u64,
    /// Operation name (e.g. `write`, `rename`, `sync`).
    pub op: String,
    /// Collection-relative path associated with the error.
    pub path: String,
    /// Optional structured mdbase error code.
    pub code: Option<String>,
    /// Human-readable message.
    pub message: String,
}

/// A failed write buffer preserved under `/.mdbase/rejected/`.
#[derive(Debug, Clone, Serialize)]
pub struct RejectedEntry {
    /// Original collection path.
    pub path: String,
    /// Flattened unique filename exposed in `/.mdbase/rejected/`.
    pub safe_name: String,
    /// UNIX timestamp in milliseconds.
    pub timestamp_ms: u64,
    /// Structured rejection code.
    pub code: String,
    /// Rejection message.
    pub message: String,
    /// Saved content bytes.
    #[serde(skip_serializing)]
    pub content: Bytes,
}

/// An active edit/conflict hold exposed under `/.mdbase/holds/`.
#[derive(Debug, Clone, Serialize)]
pub struct HoldEntry {
    /// Original collection path.
    pub path: String,
    /// Flattened unique filename exposed in `/.mdbase/holds/`.
    pub safe_name: String,
    /// UNIX timestamp in milliseconds.
    pub timestamp_ms: u64,
    /// Why this path is currently held.
    pub reason: String,
    /// Optional optimistic base blake3 hash.
    pub base_b3: Option<String>,
    /// Preserved local buffer.
    #[serde(skip_serializing)]
    pub local_content: Bytes,
}

/// Bounded diagnostic ring, rejected buffers, and conflict holds.
#[derive(Debug, Default)]
pub struct DiagnosticsStore {
    /// Recent diagnostic entries.
    pub errors: VecDeque<DiagnosticsEntry>,
    /// Rejected write buffers keyed by `safe_name`.
    pub rejected: BTreeMap<String, RejectedEntry>,
    /// Active holds keyed by `safe_name`.
    pub holds: BTreeMap<String, HoldEntry>,
}

impl DiagnosticsStore {
    fn push_error(
        &mut self,
        op: impl Into<String>,
        path: impl Into<String>,
        code: Option<String>,
        message: impl Into<String>,
    ) {
        if self.errors.len() >= MAX_DIAGNOSTIC_ERRORS {
            self.errors.pop_front();
        }
        self.errors.push_back(DiagnosticsEntry {
            timestamp_ms: now_epoch_ms(),
            op: op.into(),
            path: path.into(),
            code,
            message: message.into(),
        });
    }

    fn record_rejection(
        &mut self,
        path: &str,
        code: impl Into<String>,
        message: impl Into<String>,
        content: Bytes,
    ) {
        let code_str = code.into();
        let msg_str = message.into();
        let safe_name = sanitize_flat_name(path);
        self.push_error("rejected", path, Some(code_str.clone()), msg_str.clone());
        self.rejected.insert(
            safe_name.clone(),
            RejectedEntry {
                path: path.to_owned(),
                safe_name,
                timestamp_ms: now_epoch_ms(),
                code: code_str,
                message: msg_str,
                content,
            },
        );
    }

    fn clear_rejection_for_path(&mut self, path: &str) {
        let safe = sanitize_flat_name(path);
        self.rejected.remove(&safe);
    }
}

/// Snapshot status serialized at `/.mdbase/status`.
#[derive(Debug, Clone, Serialize)]
pub struct SyncStatus {
    /// Whether the underlying `CollectionClient` transport is currently connected.
    pub connected: bool,
    /// Transport label (e.g. `local-daemon`, `relay`, `mock`).
    pub transport: String,
    /// Number of reconnects observed.
    pub reconnect_count: u64,
    /// Sync generation counter.
    pub sync_seq: u64,
    /// Last successful sync cursor.
    pub cursor: Option<String>,
    /// Last sync timestamp in UNIX milliseconds.
    pub last_sync_epoch_ms: Option<u64>,
    /// Remote collection identifier.
    pub collection_id: Option<String>,
    /// Spec version reported by `describe`.
    pub spec_version: Option<String>,
    /// Live record count.
    pub record_count: usize,
    /// Live ordinary file count.
    pub file_count: usize,
    /// Live resource count.
    pub resource_count: usize,
    /// Recorded error count.
    pub error_count: usize,
    /// Preserved rejected buffer count.
    pub rejected_count: usize,
    /// Active hold count.
    pub hold_count: usize,
    /// Current `/raw/.fs/events` sequence.
    pub raw_event_seq: u64,
    /// Current `/.fs/events` sequence.
    pub root_event_seq: u64,
}

/// Classification of an entry in `/raw`.
#[derive(Debug, Clone)]
pub enum RawEntryKind {
    /// Indexed mdbase record (`.md`, `.base`, etc.).
    Record {
        /// `RecordId` inside `MemState`.
        record_id: RecordId,
        /// Remote replica record UUID.
        remote_id: B16,
        /// Optimistic revision digest.
        revision: B32,
        /// Exact raw document source.
        source: Arc<str>,
    },
    /// Collection configuration or schema resource (`mdbase.yaml`, `_types/*`, etc.).
    Resource {
        /// Exact resource source.
        source: Arc<str>,
    },
    /// Non-record ordinary or attachment file.
    File {
        /// Remote replica file UUID.
        file_id: B16,
        /// SHA-256 content digest reported by replica.
        digest: B32,
        /// Optional MIME type.
        content_type: Option<String>,
        /// Inline bytes when already materialized locally.
        inline_bytes: Option<Bytes>,
    },
    /// Local zero-byte placeholder created by 2-phase `Tlcreate -> Tclunk -> Twrite`.
    PendingCreate,
}

/// Live entry metadata stored in `CollectionStore`.
#[derive(Debug, Clone)]
pub struct RawEntry {
    /// Collection-relative path without leading `/`.
    pub path: String,
    /// Entry classification and payload metadata.
    pub kind: RawEntryKind,
    /// Monotonic `9p-dotfs` version.
    pub version: u64,
    /// POSIX permission bits (`0o7777` mask).
    pub mode: u32,
    /// Canonical `b3:<hex>` blake3 hash (or `sha256:<hex>` fallback for unhydrated blobs).
    pub b3: String,
    /// Byte length.
    pub size: u64,
    /// Last modification timestamp in UNIX seconds.
    pub mtime_sec: i64,
    /// `9p-dotfs` entry flags.
    pub flags: Flags,
}

impl RawEntry {
    fn to_index_entry(&self, truncated: bool) -> IndexEntry {
        IndexEntry {
            path: to_dotfs_path(&self.path),
            entry_type: IndexEntryType::File,
            mode: self.mode & 0o7777,
            length: if truncated { 0 } else { self.size },
            mtime: self.mtime_sec,
            version: self.version,
            hash: Some(if truncated {
                b3_hash(&[])
            } else {
                self.b3.clone()
            }),
            flags: self.flags.clone(),
            target: None,
        }
    }
}

/// Lightweight directory listing item.
#[derive(Debug, Clone)]
pub struct RawDirItem {
    /// Child filename (single path segment).
    pub name: String,
    /// Full collection-relative path.
    pub path: String,
    /// `true` if directory, `false` if regular file.
    pub is_dir: bool,
    /// POSIX permission bits.
    pub mode: u32,
    /// Size in bytes (`0` for dirs).
    pub size: u64,
    /// Monotonic `9p-dotfs` version.
    pub version: u64,
    /// Last modification timestamp in UNIX seconds.
    pub mtime_sec: i64,
    /// Sub-second modification timestamp component in nanoseconds.
    pub mtime_nsec: u64,
    /// Optional content hash.
    pub b3: Option<String>,
    /// `9p-dotfs` flags.
    pub flags: Flags,
}

/// Full stat metadata returned for a path in `/raw`.
#[derive(Debug, Clone)]
pub struct RawStatInfo {
    /// Collection-relative path (`""` for `/raw` root).
    pub path: String,
    /// `true` for directories.
    pub is_dir: bool,
    /// POSIX permission bits.
    pub mode: u32,
    /// Apparent byte length (`0` when in `pending_truncates`).
    pub size: u64,
    /// Monotonic `9p-dotfs` version.
    pub version: u64,
    /// Last modification time in UNIX seconds.
    pub mtime_sec: i64,
    /// Sub-second modification timestamp component in nanoseconds.
    pub mtime_nsec: u64,
    /// Optional content hash.
    pub b3: Option<String>,
    /// Entry flags.
    pub flags: Flags,
}

#[derive(Debug, Clone)]
struct DirMeta {
    mode: u32,
    version: u64,
    mtime_sec: i64,
    mtime_nsec: u64,
    flags: Flags,
}

impl DirMeta {
    const fn new(mode: u32, version: u64, mtime_sec: i64, flags: Flags) -> Self {
        Self {
            mode,
            version,
            mtime_sec,
            mtime_nsec: 0,
            flags,
        }
    }

    fn to_index_entry(&self, rel: &str) -> IndexEntry {
        IndexEntry {
            path: to_dotfs_path(rel),
            entry_type: IndexEntryType::Dir,
            mode: self.mode & 0o7777,
            length: 0,
            mtime: self.mtime_sec,
            version: self.version,
            hash: None,
            flags: self.flags.clone(),
            target: None,
        }
    }
}

enum FetchPlan {
    Immediate(Bytes, RawStatInfo),
    FetchRemote(RawStatInfo),
}

enum ExistingKind {
    None,
    Record {
        remote_id: B16,
        revision: B32,
        source: Arc<str>,
    },
    File {
        file_id: B16,
        digest: B32,
    },
    Resource,
}

struct WritePreflight {
    catalog: Arc<Catalog>,
    existing: ExistingKind,
    old_flags: Flags,
    old_mode: u32,
}

enum Victim {
    Pending,
    Record(B16, B32),
    File(B16, B32),
    Dir(Vec<(String, RawEntry)>),
}

enum MovePlan {
    File(Box<RawEntry>, Box<Option<RawEntry>>),
    Dir {
        children: Vec<RawEntry>,
        vdirs: Vec<String>,
    },
}

/// Synchronized state inside [`CollectionStore`].
pub struct StoreState {
    /// Upstream deterministic mdbase state + lazy `Catalog`.
    pub mem_state: MemState,
    /// Path-indexed entries in `/raw`.
    pub entries: BTreeMap<String, RawEntry>,
    /// Explicit empty directories created via `mkdir`.
    pub virtual_dirs: BTreeSet<String>,
    /// Per-directory version/mtime/flags metadata (`""` = `/raw` root).
    dir_meta: BTreeMap<String, DirMeta>,
    /// Wanix/POSIX deferred 0-byte creates that may still be followed by a write.
    pub pending_empty_creates: BTreeSet<String>,
    /// Paths truncated via `wstat(size = 0)` awaiting final write or clunk.
    pub pending_truncates: BTreeSet<String>,
    /// Bounded 64 MiB LRU cache for remote binary file reads.
    pub blob_cache: BlobCache,
    /// Bounded 64 MiB LRU content-addressed store keyed by content hash.
    pub content_by_b3: BlobCache,
    /// Sync cursor & counters.
    pub sync_state: RecordSetState,
    /// Collection ID reported by `CollectionClient`.
    pub collection_id: Option<String>,
    /// `spec_version` reported by replica `describe`.
    pub spec_version: Option<String>,
    /// Diagnostics (`errors`, `rejected`, `holds`).
    pub diagnostics: DiagnosticsStore,
    last_sync_epoch_ms: Option<u64>,
}

impl StoreState {
    fn new(collection_id: String) -> Self {
        let now = now_epoch_sec();
        let mut dir_meta = BTreeMap::new();
        dir_meta.insert(String::new(), DirMeta::new(0o755, 1, now, Flags::empty()));
        Self {
            mem_state: MemState::new(),
            entries: BTreeMap::new(),
            virtual_dirs: BTreeSet::new(),
            dir_meta,
            pending_empty_creates: BTreeSet::new(),
            pending_truncates: BTreeSet::new(),
            blob_cache: BlobCache::new(MAX_BLOB_CACHE_BYTES),
            content_by_b3: BlobCache::new(MAX_BLOB_CACHE_BYTES),
            sync_state: RecordSetState::default(),
            collection_id: Some(collection_id),
            spec_version: None,
            diagnostics: DiagnosticsStore::default(),
            last_sync_epoch_ms: None,
        }
    }

    fn ensure_parent_dirs(
        &mut self,
        path: &str,
        mtime_sec: i64,
        raw_log: &EventLog,
        root_log: &EventLog,
        emit_events: bool,
    ) {
        let mut chain = Vec::new();
        let mut cur = rel_parent(path);
        while !cur.is_empty() {
            chain.push(cur.to_owned());
            cur = rel_parent(cur);
        }
        chain.reverse();
        for dir in chain {
            if let Entry::Vacant(slot) = self.dir_meta.entry(dir.clone()) {
                let mut meta = DirMeta::new(0o755, 1, mtime_sec, Flags::empty());
                if emit_events {
                    let raw_idx = meta.to_index_entry(&dir);
                    let root_idx = prefix_index_entry(&raw_idx, "raw");
                    let seq = raw_log.push_with(|seq| {
                        let mut idx = raw_idx.clone();
                        idx.version = seq;
                        EventRecord::Put {
                            seq,
                            entry: idx,
                            dev: None,
                        }
                    });
                    meta.version = seq;
                    root_log.push_with(|root_seq| {
                        let mut idx = root_idx.clone();
                        idx.version = seq;
                        EventRecord::Put {
                            seq: root_seq,
                            entry: idx,
                            dev: None,
                        }
                    });
                }
                slot.insert(meta);
            }
        }
    }

    fn touch_parent_dir(&mut self, child_path: &str, mtime_sec: i64) {
        let parent = rel_parent(child_path);
        let effective_sec = mtime_sec.max(now_epoch_sec());
        if let Some(meta) = self.dir_meta.get_mut(parent) {
            if effective_sec > meta.mtime_sec {
                meta.mtime_sec = effective_sec;
                meta.mtime_nsec = 0;
            } else {
                meta.mtime_nsec = meta.mtime_nsec.saturating_add(1).min(999_999_999);
            }
        } else {
            self.dir_meta.insert(
                parent.to_owned(),
                DirMeta::new(0o755, 1, effective_sec, Flags::empty()),
            );
        }
    }

    fn prune_orphan_dir_meta(&mut self) {
        let stale: Vec<String> = self
            .dir_meta
            .keys()
            .filter(|d| !d.is_empty() && !self.has_dir(d))
            .cloned()
            .collect();
        for dir in stale {
            self.dir_meta.remove(&dir);
        }
    }

    /// Check whether `dir` is root or a known real or virtual directory.
    #[must_use]
    pub fn has_dir(&self, dir: &str) -> bool {
        if dir.is_empty() || self.virtual_dirs.contains(dir) {
            return true;
        }
        let prefix = format!("{dir}/");
        self.entries.keys().any(|p| p.starts_with(&prefix))
            || self.virtual_dirs.iter().any(|d| d.starts_with(&prefix))
    }

    fn is_dir_empty(&self, dir: &str) -> bool {
        if dir.is_empty() {
            return self.entries.is_empty() && self.virtual_dirs.is_empty();
        }
        let prefix = format!("{dir}/");
        !self.entries.keys().any(|p| p.starts_with(&prefix))
            && !self.virtual_dirs.iter().any(|d| d.starts_with(&prefix))
    }

    /// Return current monotonic version for `dir`.
    #[must_use]
    pub fn dir_version(&self, dir: &str) -> u64 {
        self.dir_meta.get(dir).map_or(1, |m| m.version)
    }

    fn dir_meta_or_init(&mut self, dir: &str) -> DirMeta {
        if let Some(meta) = self.dir_meta.get(dir) {
            return meta.clone();
        }
        let meta = DirMeta::new(0o755, 1, now_epoch_sec(), Flags::empty());
        self.dir_meta.insert(dir.to_owned(), meta.clone());
        meta
    }

    fn dir_stat(&mut self, dir: &str) -> RawStatInfo {
        let meta = self.dir_meta_or_init(dir);
        RawStatInfo {
            path: dir.to_owned(),
            is_dir: true,
            mode: meta.mode & 0o7777,
            size: 0,
            version: meta.version,
            mtime_sec: meta.mtime_sec,
            mtime_nsec: meta.mtime_nsec,
            b3: None,
            flags: meta.flags,
        }
    }

    fn entry_stat(&self, path: &str, entry: &RawEntry) -> RawStatInfo {
        let truncated = self.pending_truncates.contains(path);
        RawStatInfo {
            path: entry.path.clone(),
            is_dir: false,
            mode: entry.mode & 0o7777,
            size: if truncated { 0 } else { entry.size },
            version: entry.version,
            mtime_sec: entry.mtime_sec,
            mtime_nsec: 0,
            b3: Some(if truncated {
                b3_hash(&[])
            } else {
                entry.b3.clone()
            }),
            flags: entry.flags.clone(),
        }
    }

    fn apply_remove_entry(&mut self, path: &str) -> Option<RawEntry> {
        self.pending_empty_creates.remove(path);
        self.pending_truncates.remove(path);
        self.blob_cache.remove(path);
        let removed = self.entries.remove(path)?;
        match &removed.kind {
            RawEntryKind::Record { record_id, .. } => {
                self.mem_state.apply_effect(&Effect::RemoveRecord {
                    id: *record_id,
                    path: path.to_owned(),
                });
            }
            RawEntryKind::Resource { .. } => {
                self.mem_state.apply_effect(&Effect::RemoveResource {
                    path: path.to_owned(),
                });
            }
            RawEntryKind::File { .. } | RawEntryKind::PendingCreate => {}
        }
        Some(removed)
    }
}

/// Handle returned by [`CollectionStore::spawn_live_sync`]. Dropping or calling
/// [`LiveSyncHandle::shutdown`] stops the background loop cleanly.
pub struct LiveSyncHandle {
    notify: Arc<Notify>,
    task: Option<JoinHandle<()>>,
}

impl LiveSyncHandle {
    /// Wake the background loop immediately to run a sync pass.
    pub fn trigger_sync(&self) {
        self.notify.notify_one();
    }

    /// Abort the background sync loop and wait for termination.
    pub async fn shutdown(mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

impl Drop for LiveSyncHandle {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Shared collection store backing `/raw`, `/.fs`, `/.mdbase`, and Slice 2 projections.
pub struct CollectionStore {
    client: Arc<CollectionClient>,
    state: RwLock<StoreState>,
    sync_mutex: Mutex<()>,
    staging: Arc<StagingTable>,
    raw_event_log: Arc<EventLog>,
    root_event_log: Arc<EventLog>,
    change_tx: broadcast::Sender<u64>,
}

impl CollectionStore {
    /// Construct a new store bound to `client`. Call [`CollectionStore::hydrate`]
    /// to load initial replica state.
    #[must_use]
    pub fn new(client: Arc<CollectionClient>) -> Arc<Self> {
        let collection_id = client.collection_id().to_uuid_string();
        let (change_tx, _) = broadcast::channel(256);
        Arc::new(Self {
            client,
            state: RwLock::new(StoreState::new(collection_id)),
            sync_mutex: Mutex::new(()),
            staging: Arc::new(StagingTable::new("mdbase-raw")),
            raw_event_log: Arc::new(EventLog::new(EVENT_LOG_CAPACITY)),
            root_event_log: Arc::new(EventLog::new(EVENT_LOG_CAPACITY)),
            change_tx,
        })
    }

    /// Borrow the underlying [`CollectionClient`].
    #[must_use]
    pub const fn client(&self) -> &Arc<CollectionClient> {
        &self.client
    }

    /// Borrow the shared Plan 9 `DMTMP` staging table for `/raw` facets.
    #[must_use]
    pub const fn staging(&self) -> &Arc<StagingTable> {
        &self.staging
    }

    /// Borrow the `EventLog` scoped to `/raw` (`"/"`-prefixed paths relative to `/raw`).
    #[must_use]
    pub const fn raw_event_log(&self) -> &Arc<EventLog> {
        &self.raw_event_log
    }

    /// Borrow the `EventLog` scoped to collection root `/` (`"/raw/..."` paths).
    #[must_use]
    pub const fn root_event_log(&self) -> &Arc<EventLog> {
        &self.root_event_log
    }

    /// Subscribe to state change sequence notifications (for projections / caches).
    #[must_use]
    pub fn subscribe_changes(&self) -> broadcast::Receiver<u64> {
        self.change_tx.subscribe()
    }

    /// Read a compiled [`Catalog`] from the embedded [`MemState`].
    pub async fn catalog(&self) -> Arc<Catalog> {
        self.state.read().await.mem_state.catalog()
    }

    /// Run a read closure against the embedded [`MemState`] and entries map.
    pub async fn with_state<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&StoreState) -> R,
    {
        let st = self.state.read().await;
        f(&st)
    }

    /// Perform an initial full hydration from the remote replica.
    ///
    /// # Errors
    /// Returns [`VfsError`] if the remote replica cannot be queried.
    pub async fn hydrate(&self) -> VfsResult<()> {
        let _guard = self.sync_mutex.lock().await;
        self.hydrate_locked().await
    }

    async fn hydrate_locked(&self) -> VfsResult<()> {
        let first_hydration = !self.state.read().await.sync_state.hydrated;
        if first_hydration {
            tracing::info!("hydrating collection metadata and records");
        }
        // Anchor changes cursor BEFORE reading snapshot so concurrent writes during
        // initial hydration are replayed on the next changes pass instead of skipped.
        let initial_changes = self.client.changes(None, Some(256), true).await.ok();
        let include = Include {
            effective: Some(false),
            body: Some(false),
            document: Some(true),
            diagnostics: Some(false),
        };
        let (desc, records, files, resources) = tokio::try_join!(
            self.client.describe(false),
            self.client.query_all(WireValue::Map(Vec::new()), include),
            self.client.list_all_files(None),
            self.client.list_all_resources(None, true),
        )
        .map_err(VfsError::from_client)?;

        let loaded_resources = self.load_resource_texts(resources).await;
        let hydrated_blobs = self.prefetch_small_files(&files).await;

        let now_sec = now_epoch_sec();
        let mut st = self.state.write().await;
        let was_hydrated = st.sync_state.hydrated;
        st.spec_version = Some(desc.spec_version);
        let diff = self.apply_hydrated_snapshot(
            &mut st,
            loaded_resources,
            records,
            files,
            &hydrated_blobs,
            now_sec,
        );
        st.sync_state.hydrated = true;
        if let Some(page) = initial_changes {
            st.sync_state.cursor = Some(page.cursor);
        }
        st.sync_state.sync_seq = st.sync_state.sync_seq.saturating_add(1);
        st.last_sync_epoch_ms = Some(now_epoch_ms());
        drop(st);
        let any_diff = !was_hydrated || diff;

        if any_diff {
            let _ = self.change_tx.send(self.raw_event_log.current_seq());
        }
        Ok(())
    }

    fn apply_hydrated_snapshot(
        &self,
        st: &mut StoreState,
        loaded_resources: Vec<(String, String)>,
        records: Vec<RecordView>,
        files: Vec<FileView>,
        hydrated_blobs: &BTreeMap<String, Bytes>,
        now_sec: i64,
    ) -> bool {
        let mut new_mem = MemState::new();
        let mut seen_paths = BTreeSet::new();
        let mut any_diff = false;

        st.dir_meta_or_init("");
        for (path, source) in loaded_resources {
            let (norm, changed) =
                self.reconcile_hydrated_resource(st, &mut new_mem, &path, source, now_sec);
            if let Some(n) = norm {
                seen_paths.insert(n);
                any_diff |= changed;
            }
        }
        for rec in records {
            let (norm, changed) = self.reconcile_hydrated_record(st, &mut new_mem, rec, now_sec);
            if let Some(n) = norm {
                seen_paths.insert(n);
                any_diff |= changed;
            }
        }
        for file in files {
            let inline = hydrated_blobs.get(&file.path).cloned();
            let (norm, changed) = self.reconcile_hydrated_file(st, file, inline, now_sec);
            if let Some(n) = norm {
                seen_paths.insert(n);
                any_diff |= changed;
            }
        }

        let stale_paths: Vec<String> = st
            .entries
            .keys()
            .filter(|p| !seen_paths.contains(*p) && !st.pending_empty_creates.contains(*p))
            .cloned()
            .collect();
        for old_path in stale_paths {
            st.entries.remove(&old_path);
            st.blob_cache.remove(&old_path);
            st.pending_truncates.remove(&old_path);
            st.touch_parent_dir(&old_path, now_sec);
            self.push_del_event(&to_dotfs_path(&old_path), None);
            any_diff = true;
        }

        st.mem_state = new_mem;
        st.prune_orphan_dir_meta();
        any_diff
    }

    async fn load_resource_texts(
        &self,
        resources: Vec<mdbase_connect_client::types::ResourceView>,
    ) -> Vec<(String, String)> {
        let mut out = Vec::with_capacity(resources.len());
        for res in resources {
            if let Some(text) = res.text {
                out.push((res.path, text));
            } else if let Ok(full) = self.client.get_resource(&res.path).await
                && let Some(text) = full.text
            {
                out.push((res.path, text));
            }
        }
        out
    }

    async fn prefetch_small_files(&self, files: &[FileView]) -> BTreeMap<String, Bytes> {
        let mut map = BTreeMap::new();
        for f in files {
            let clean = f.path.trim_start_matches('/');
            if clean.starts_with("_9p/")
                && f.size <= MAX_HYDRATE_BLOB_BYTES
                && let Ok((_, bytes)) = self
                    .client
                    .read_file(RecordTarget::Path(f.path.clone()), None, None)
                    .await
            {
                map.insert(f.path.clone(), Bytes::from(bytes));
            }
        }
        map
    }

    fn reconcile_hydrated_resource(
        &self,
        st: &mut StoreState,
        new_mem: &mut MemState,
        path: &str,
        source: String,
        now_sec: i64,
    ) -> (Option<String>, bool) {
        let Ok(norm) = normalize_rel_path(path) else {
            return (None, false);
        };
        new_mem.insert_resource(&norm, &source);
        let bytes = source.as_bytes();
        let b3 = b3_hash(bytes);
        if let Some(old) = st.entries.get(&norm)
            && old.b3 == b3
            && matches!(old.kind, RawEntryKind::Resource { .. })
        {
            return (Some(norm), false);
        }
        st.pending_empty_creates.remove(&norm);
        st.pending_truncates.remove(&norm);
        let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        st.content_by_b3
            .put(b3.clone(), Bytes::copy_from_slice(bytes));
        st.ensure_parent_dirs(
            &norm,
            now_sec,
            &self.raw_event_log,
            &self.root_event_log,
            true,
        );
        st.touch_parent_dir(&norm, now_sec);
        let flags = st
            .entries
            .get(&norm)
            .map_or_else(Flags::empty, |e| e.flags.clone());
        let mut entry = RawEntry {
            path: norm.clone(),
            kind: RawEntryKind::Resource {
                source: Arc::from(source),
            },
            version: 1,
            mode: 0o444,
            b3,
            size,
            mtime_sec: now_sec,
            flags,
        };
        let seq = self.push_put_event(&mut entry, None);
        entry.version = seq;
        st.entries.insert(norm.clone(), entry);
        (Some(norm), true)
    }

    fn reconcile_hydrated_record(
        &self,
        st: &mut StoreState,
        new_mem: &mut MemState,
        rec: RecordView,
        now_sec: i64,
    ) -> (Option<String>, bool) {
        let Ok(norm) = normalize_rel_path(&rec.path) else {
            return (None, false);
        };
        let Some(source) = rec.document else {
            return (None, false);
        };
        let rid = CoreUuid(rec.id.0);
        new_mem.insert_record(rid, &norm, &source);
        let bytes = source.as_bytes();
        let b3 = b3_hash(bytes);
        if let Some(old) = st.entries.get_mut(&norm)
            && old.b3 == b3
            && let RawEntryKind::Record {
                remote_id,
                revision,
                ..
            } = &mut old.kind
        {
            *remote_id = rec.id;
            *revision = rec.revision;
            return (Some(norm), false);
        }
        st.pending_empty_creates.remove(&norm);
        st.pending_truncates.remove(&norm);
        let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let mtime_sec = rec.mtime.map_or(now_sec, ms_to_sec);
        st.content_by_b3
            .put(b3.clone(), Bytes::copy_from_slice(bytes));
        st.ensure_parent_dirs(
            &norm,
            mtime_sec,
            &self.raw_event_log,
            &self.root_event_log,
            true,
        );
        st.touch_parent_dir(&norm, mtime_sec);
        let flags = st
            .entries
            .get(&norm)
            .map_or_else(Flags::empty, |e| e.flags.clone());
        let mode = st.entries.get(&norm).map_or(0o644, |e| e.mode);
        let mut entry = RawEntry {
            path: norm.clone(),
            kind: RawEntryKind::Record {
                record_id: rid,
                remote_id: rec.id,
                revision: rec.revision,
                source: Arc::from(source),
            },
            version: 1,
            mode,
            b3,
            size,
            mtime_sec,
            flags,
        };
        let seq = self.push_put_event(&mut entry, None);
        entry.version = seq;
        st.entries.insert(norm.clone(), entry);
        (Some(norm), true)
    }

    fn reconcile_hydrated_file(
        &self,
        st: &mut StoreState,
        file: FileView,
        inline: Option<Bytes>,
        now_sec: i64,
    ) -> (Option<String>, bool) {
        let Ok(norm) = normalize_rel_path(&file.path) else {
            return (None, false);
        };
        let b3 = inline.as_ref().map_or_else(
            || format!("sha256:{}", file.digest.to_hex()),
            |b| b3_hash(b),
        );
        if let Some(old) = st.entries.get_mut(&norm)
            && old.b3 == b3
            && let RawEntryKind::File {
                file_id, digest, ..
            } = &mut old.kind
        {
            *file_id = file.id;
            *digest = file.digest;
            return (Some(norm), false);
        }
        st.pending_empty_creates.remove(&norm);
        st.pending_truncates.remove(&norm);
        if let Some(ref b) = inline {
            st.blob_cache.put(norm.clone(), b.clone());
            st.content_by_b3.put(b3.clone(), b.clone());
        } else {
            st.blob_cache.remove(&norm);
        }
        let mtime_sec = file.mtime.map_or(now_sec, ms_to_sec);
        st.ensure_parent_dirs(
            &norm,
            mtime_sec,
            &self.raw_event_log,
            &self.root_event_log,
            true,
        );
        st.touch_parent_dir(&norm, mtime_sec);
        let flags = st
            .entries
            .get(&norm)
            .map_or_else(Flags::empty, |e| e.flags.clone());
        let mode = st.entries.get(&norm).map_or(0o644, |e| e.mode);
        let mut entry = RawEntry {
            path: norm.clone(),
            kind: RawEntryKind::File {
                file_id: file.id,
                digest: file.digest,
                content_type: file.media_type,
                inline_bytes: inline,
            },
            version: 1,
            mode,
            b3,
            size: file.size,
            mtime_sec,
            flags,
        };
        let seq = self.push_put_event(&mut entry, None);
        entry.version = seq;
        st.entries.insert(norm.clone(), entry);
        (Some(norm), true)
    }

    /// Apply an already-received [`ChangesPage`] (for example from a `ClientPush`
    /// frame) and return `true` if any local state changed.
    ///
    /// # Errors
    /// Returns [`VfsError`] if fetching remote changes or reset re-hydration fails.
    pub async fn apply_changes_page(&self, page: ChangesPage) -> VfsResult<bool> {
        let _guard = self.sync_mutex.lock().await;
        if page.reset {
            self.hydrate_locked().await?;
            return Ok(true);
        }
        let mut any_changed = false;
        for (norm, ev) in coalesce_changes_by_path(page.changes) {
            if self.apply_remote_change(&norm, &ev).await? {
                any_changed = true;
            }
        }
        {
            let mut st = self.state.write().await;
            st.sync_state.cursor = Some(page.cursor);
            st.sync_state.sync_seq = st.sync_state.sync_seq.saturating_add(1);
            st.last_sync_epoch_ms = Some(now_epoch_ms());
        }
        if any_changed {
            let _ = self.change_tx.send(self.raw_event_log.current_seq());
        }
        Ok(any_changed)
    }

    /// Pull incremental changes (or re-hydrate if necessary).
    ///
    /// Returns `true` if any local state changed.
    ///
    /// # Errors
    /// Returns [`VfsError`] if fetching remote changes fails.
    pub async fn sync_once(&self) -> VfsResult<bool> {
        let _guard = self.sync_mutex.lock().await;
        let (hydrated, cursor) = {
            let st = self.state.read().await;
            (st.sync_state.hydrated, st.sync_state.cursor.clone())
        };
        if !hydrated {
            self.hydrate_locked().await?;
            return Ok(true);
        }
        let resp = match self
            .client
            .changes(cursor.as_deref(), Some(256), true)
            .await
        {
            Ok(r) => r,
            Err(err) => {
                self.state
                    .write()
                    .await
                    .diagnostics
                    .push_error("sync", "", None, err.to_string());
                return Err(VfsError::from_client(err));
            }
        };

        if resp.reset {
            self.hydrate_locked().await?;
            return Ok(true);
        }

        if resp.changes.is_empty() && cursor.as_deref() == Some(resp.cursor.as_str()) {
            self.state.write().await.last_sync_epoch_ms = Some(now_epoch_ms());
            return Ok(false);
        }

        let mut any_changed = false;
        for (norm, ev) in coalesce_changes_by_path(resp.changes) {
            if self.apply_remote_change(&norm, &ev).await? {
                any_changed = true;
            }
        }
        {
            let mut st = self.state.write().await;
            st.sync_state.cursor = Some(resp.cursor);
            st.sync_state.sync_seq = st.sync_state.sync_seq.saturating_add(1);
            st.last_sync_epoch_ms = Some(now_epoch_ms());
        }
        if any_changed {
            let _ = self.change_tx.send(self.raw_event_log.current_seq());
        }
        Ok(any_changed)
    }

    async fn apply_remote_change(&self, norm: &str, ev: &Change) -> VfsResult<bool> {
        match ev.kind {
            ChangeKind::Remove => {
                let mut st = self.state.write().await;
                if st.pending_empty_creates.contains(norm) {
                    drop(st);
                    return Ok(false);
                }
                if st.apply_remove_entry(norm).is_some() {
                    st.touch_parent_dir(norm, now_epoch_sec());
                    st.prune_orphan_dir_meta();
                    self.push_del_event(&to_dotfs_path(norm), None);
                    drop(st);
                    return Ok(true);
                }
                drop(st);
                Ok(false)
            }
            ChangeKind::Put => match self.refresh_remote_entry(norm, ev.entity).await? {
                RemoteRefresh::Updated => Ok(true),
                RemoteRefresh::Unchanged | RemoteRefresh::Missing => Ok(false),
            },
        }
    }

    async fn refresh_remote_entry(
        &self,
        norm: &str,
        entity: Option<ChangeEntity>,
    ) -> VfsResult<RemoteRefresh> {
        if matches!(entity, Some(ChangeEntity::File)) {
            if let Some(res) = self.try_refresh_file(norm).await? {
                return Ok(res);
            }
            if let Some(res) = self.try_refresh_record(norm).await? {
                return Ok(res);
            }
            if let Some(res) = self.try_refresh_resource(norm).await? {
                return Ok(res);
            }
            return Ok(RemoteRefresh::Missing);
        }

        if let Some(res) = self.try_refresh_record(norm).await? {
            return Ok(res);
        }
        if let Some(res) = self.try_refresh_resource(norm).await? {
            return Ok(res);
        }
        if let Some(res) = self.try_refresh_file(norm).await? {
            return Ok(res);
        }
        Ok(RemoteRefresh::Missing)
    }

    async fn try_refresh_record(&self, norm: &str) -> VfsResult<Option<RemoteRefresh>> {
        let include = Include {
            effective: Some(false),
            body: Some(false),
            document: Some(true),
            diagnostics: Some(false),
        };
        match self
            .client
            .get(RecordTarget::Path(norm.to_owned()), include)
            .await
        {
            Ok(rec) => {
                let Some(source) = rec.document else {
                    return Ok(None);
                };
                let changed = self
                    .store_remote_record(norm, rec.id, rec.revision, source, rec.mtime)
                    .await;
                Ok(Some(if changed {
                    RemoteRefresh::Updated
                } else {
                    RemoteRefresh::Unchanged
                }))
            }
            Err(err) if err.is_not_found() => Ok(None),
            Err(err) => Err(VfsError::from_client(err)),
        }
    }

    async fn try_refresh_resource(&self, norm: &str) -> VfsResult<Option<RemoteRefresh>> {
        match self.client.get_resource(norm).await {
            Ok(res) => {
                let Some(source) = res.text else {
                    return Ok(None);
                };
                let changed = self.store_remote_resource(norm, source).await;
                Ok(Some(if changed {
                    RemoteRefresh::Updated
                } else {
                    RemoteRefresh::Unchanged
                }))
            }
            Err(err) if err.is_not_found() => Ok(None),
            Err(err) => Err(VfsError::from_client(err)),
        }
    }

    async fn try_refresh_file(&self, norm: &str) -> VfsResult<Option<RemoteRefresh>> {
        match self
            .client
            .get_file(RecordTarget::Path(norm.to_owned()))
            .await
        {
            Ok(file) => {
                let changed = self.store_remote_file(norm, file).await?;
                Ok(Some(if changed {
                    RemoteRefresh::Updated
                } else {
                    RemoteRefresh::Unchanged
                }))
            }
            Err(err) if err.is_not_found() => Ok(None),
            Err(err) => Err(VfsError::from_client(err)),
        }
    }

    fn evict_stale_record_path(
        &self,
        st: &mut StoreState,
        remote_id: B16,
        new_norm: &str,
        now_sec: i64,
    ) -> bool {
        let stale_paths: Vec<String> = st
            .entries
            .iter()
            .filter_map(|(path, entry)| {
                if path != new_norm
                    && let RawEntryKind::Record {
                        remote_id: existing_id,
                        ..
                    } = &entry.kind
                    && *existing_id == remote_id
                {
                    Some(path.clone())
                } else {
                    None
                }
            })
            .collect();
        if stale_paths.is_empty() {
            return false;
        }
        for old_path in stale_paths {
            st.pending_empty_creates.remove(&old_path);
            st.pending_truncates.remove(&old_path);
            st.blob_cache.remove(&old_path);
            st.entries.remove(&old_path);
            st.touch_parent_dir(&old_path, now_sec);
            self.push_del_event(&to_dotfs_path(&old_path), None);
        }
        st.prune_orphan_dir_meta();
        true
    }

    fn evict_stale_file_path(
        &self,
        st: &mut StoreState,
        file_id: B16,
        new_norm: &str,
        now_sec: i64,
    ) -> bool {
        let stale_paths: Vec<String> = st
            .entries
            .iter()
            .filter_map(|(path, entry)| {
                if path != new_norm
                    && let RawEntryKind::File {
                        file_id: existing_id,
                        ..
                    } = &entry.kind
                    && *existing_id == file_id
                {
                    Some(path.clone())
                } else {
                    None
                }
            })
            .collect();
        if stale_paths.is_empty() {
            return false;
        }
        for old_path in stale_paths {
            st.pending_empty_creates.remove(&old_path);
            st.pending_truncates.remove(&old_path);
            st.blob_cache.remove(&old_path);
            st.entries.remove(&old_path);
            st.touch_parent_dir(&old_path, now_sec);
            self.push_del_event(&to_dotfs_path(&old_path), None);
        }
        st.prune_orphan_dir_meta();
        true
    }

    async fn store_remote_record(
        &self,
        norm: &str,
        remote_id: B16,
        revision: B32,
        source: String,
        mtime: Option<i64>,
    ) -> bool {
        let now_sec = now_epoch_sec();
        let bytes = source.as_bytes();
        let b3 = b3_hash(bytes);
        let mtime_sec = mtime.map_or(now_sec, ms_to_sec);
        let rid = CoreUuid(remote_id.0);
        let mut st = self.state.write().await;
        let evicted = self.evict_stale_record_path(&mut st, remote_id, norm, now_sec);
        if let Some(old) = st.entries.get_mut(norm)
            && old.b3 == b3
            && let RawEntryKind::Record {
                remote_id: old_rid,
                revision: old_rev,
                ..
            } = &mut old.kind
        {
            *old_rid = remote_id;
            *old_rev = revision;
            st.mem_state.insert_record(rid, norm, &source);
            drop(st);
            return evicted;
        }
        st.pending_empty_creates.remove(norm);
        st.pending_truncates.remove(norm);
        let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let flags = st
            .entries
            .get(norm)
            .map_or_else(Flags::empty, |e| e.flags.clone());
        let mode = st.entries.get(norm).map_or(0o644, |e| e.mode);
        st.mem_state.insert_record(rid, norm, &source);
        st.content_by_b3
            .put(b3.clone(), Bytes::copy_from_slice(bytes));
        st.ensure_parent_dirs(
            norm,
            mtime_sec,
            &self.raw_event_log,
            &self.root_event_log,
            true,
        );
        st.touch_parent_dir(norm, mtime_sec);
        let mut entry = RawEntry {
            path: norm.to_owned(),
            kind: RawEntryKind::Record {
                record_id: rid,
                remote_id,
                revision,
                source: Arc::from(source),
            },
            version: 1,
            mode,
            b3,
            size,
            mtime_sec,
            flags,
        };
        let seq = self.push_put_event(&mut entry, None);
        entry.version = seq;
        st.entries.insert(norm.to_owned(), entry);
        drop(st);
        true
    }

    async fn store_remote_resource(&self, norm: &str, source: String) -> bool {
        let now_sec = now_epoch_sec();
        let bytes = source.as_bytes();
        let b3 = b3_hash(bytes);
        let mut st = self.state.write().await;
        if let Some(old) = st.entries.get(norm)
            && old.b3 == b3
            && matches!(old.kind, RawEntryKind::Resource { .. })
        {
            drop(st);
            return false;
        }
        st.pending_empty_creates.remove(norm);
        st.pending_truncates.remove(norm);
        let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        st.mem_state.insert_resource(norm, &source);
        st.content_by_b3
            .put(b3.clone(), Bytes::copy_from_slice(bytes));
        st.ensure_parent_dirs(
            norm,
            now_sec,
            &self.raw_event_log,
            &self.root_event_log,
            true,
        );
        st.touch_parent_dir(norm, now_sec);
        let flags = st
            .entries
            .get(norm)
            .map_or_else(Flags::empty, |e| e.flags.clone());
        let mut entry = RawEntry {
            path: norm.to_owned(),
            kind: RawEntryKind::Resource {
                source: Arc::from(source),
            },
            version: 1,
            mode: 0o444,
            b3,
            size,
            mtime_sec: now_sec,
            flags,
        };
        let seq = self.push_put_event(&mut entry, None);
        entry.version = seq;
        st.entries.insert(norm.to_owned(), entry);
        drop(st);
        true
    }

    async fn store_remote_file(&self, norm: &str, file: FileView) -> VfsResult<bool> {
        let inline = if file.size <= MAX_HYDRATE_BLOB_BYTES {
            match self
                .client
                .read_file(RecordTarget::Path(norm.to_owned()), None, None)
                .await
            {
                Ok((_, b)) => Some(Bytes::from(b)),
                Err(err) if err.is_not_found() => None,
                Err(err) => return Err(VfsError::from_client(err)),
            }
        } else {
            None
        };
        let now_sec = now_epoch_sec();
        let b3 = inline.as_ref().map_or_else(
            || format!("sha256:{}", file.digest.to_hex()),
            |b| b3_hash(b),
        );
        let mtime_sec = file.mtime.map_or(now_sec, ms_to_sec);
        let mut st = self.state.write().await;
        let evicted = self.evict_stale_file_path(&mut st, file.id, norm, now_sec);
        if let Some(old) = st.entries.get_mut(norm)
            && old.b3 == b3
            && let RawEntryKind::File {
                file_id, digest, ..
            } = &mut old.kind
        {
            *file_id = file.id;
            *digest = file.digest;
            drop(st);
            return Ok(evicted);
        }
        st.pending_empty_creates.remove(norm);
        st.pending_truncates.remove(norm);
        if let Some(ref b) = inline {
            st.blob_cache.put(norm.to_owned(), b.clone());
            st.content_by_b3.put(b3.clone(), b.clone());
        } else {
            st.blob_cache.remove(norm);
        }
        let flags = st
            .entries
            .get(norm)
            .map_or_else(Flags::empty, |e| e.flags.clone());
        let mode = st.entries.get(norm).map_or(0o644, |e| e.mode);
        st.ensure_parent_dirs(
            norm,
            mtime_sec,
            &self.raw_event_log,
            &self.root_event_log,
            true,
        );
        st.touch_parent_dir(norm, mtime_sec);
        let mut entry = RawEntry {
            path: norm.to_owned(),
            kind: RawEntryKind::File {
                file_id: file.id,
                digest: file.digest,
                content_type: file.media_type,
                inline_bytes: inline,
            },
            version: 1,
            mode,
            b3,
            size: file.size,
            mtime_sec,
            flags,
        };
        let seq = self.push_put_event(&mut entry, None);
        entry.version = seq;
        st.entries.insert(norm.to_owned(), entry);
        drop(st);
        Ok(true)
    }

    /// Spawn a background task listening for push notifications, polling at
    /// `poll_interval` (if > 0), and reconnecting when needed.
    #[must_use]
    pub fn spawn_live_sync(self: &Arc<Self>, poll_interval: Duration) -> LiveSyncHandle {
        let notify = Arc::new(Notify::new());
        let notify_bg = Arc::clone(&notify);
        let store = Arc::clone(self);
        let task = tokio::spawn(async move {
            let mut push_rx = store.client.subscribe_pushes();
            loop {
                let wait_poll = if poll_interval.is_zero() {
                    Duration::from_secs(3600)
                } else {
                    poll_interval
                };
                tokio::select! {
                    () = notify_bg.notified() => {},
                    res = push_rx.recv() => {
                        match res {
                            Ok(ClientPush { kind, payload }) => {
                                if kind == "changes"
                                    && let Ok(page) = ChangesPage::from_cbor(&payload)
                                    && (!page.changes.is_empty() || page.reset)
                                {
                                    if let Err(err) = store.apply_changes_page(page).await {
                                        warn!(error = %err, "push sync failed");
                                    }
                                    continue;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {}
                            Err(broadcast::error::RecvError::Closed) => {
                                if store.client.can_reconnect() {
                                    let _ = store.client.ensure_connected().await;
                                    push_rx = store.client.subscribe_pushes();
                                } else {
                                    break;
                                }
                            }
                        }
                    },
                    () = tokio::time::sleep(wait_poll) => {
                        if poll_interval.is_zero() {
                            continue;
                        }
                    },
                }

                if store.client.is_closed().await && store.client.can_reconnect() {
                    if let Err(err) = store.client.ensure_connected().await {
                        store.state.write().await.diagnostics.push_error(
                            "reconnect",
                            "",
                            None,
                            err.to_string(),
                        );
                        continue;
                    }
                    push_rx = store.client.subscribe_pushes();
                }

                if let Err(err) = store.sync_once().await {
                    warn!(error = %err, "background sync failed");
                } else {
                    debug!("background sync tick completed");
                }
            }
        });
        LiveSyncHandle {
            notify,
            task: Some(task),
        }
    }

    /// List immediate children under directory `dir_path` (`""` for `/raw` root).
    ///
    /// # Errors
    /// Returns [`VfsError::NotFound`] or [`VfsError::NotDirectory`] when `dir_path`
    /// is missing or not a directory.
    pub async fn list_dir(&self, dir_path: &str) -> VfsResult<Vec<RawDirItem>> {
        let dir = normalize_dir_path(dir_path)?;
        let mut st = self.state.write().await;
        if !dir.is_empty() && st.entries.contains_key(&dir) {
            drop(st);
            return Err(VfsError::NotDirectory(dir));
        }
        if !st.has_dir(&dir) {
            drop(st);
            return Err(VfsError::NotFound(dir));
        }

        let prefix = if dir.is_empty() {
            String::new()
        } else {
            format!("{dir}/")
        };

        let mut child_dirs = BTreeSet::new();
        let mut child_files = Vec::new();

        for (path, entry) in &st.entries {
            let Some(rest) = path.strip_prefix(&prefix) else {
                continue;
            };
            if let Some((seg, _)) = rest.split_once('/') {
                if !seg.is_empty() {
                    child_dirs.insert(seg.to_owned());
                }
            } else if !rest.is_empty() {
                let stat = st.entry_stat(path, entry);
                child_files.push(RawDirItem {
                    name: rest.to_owned(),
                    path: entry.path.clone(),
                    is_dir: false,
                    mode: stat.mode,
                    size: stat.size,
                    version: stat.version,
                    mtime_sec: stat.mtime_sec,
                    mtime_nsec: stat.mtime_nsec,
                    b3: stat.b3,
                    flags: stat.flags,
                });
            }
        }

        for vdir in &st.virtual_dirs {
            let Some(rest) = vdir.strip_prefix(&prefix) else {
                continue;
            };
            let seg = rest.split_once('/').map_or(rest, |(first, _)| first);
            if !seg.is_empty() {
                child_dirs.insert(seg.to_owned());
            }
        }

        let mut items = Vec::with_capacity(child_dirs.len().saturating_add(child_files.len()));
        for name in child_dirs {
            let full = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}{name}")
            };
            let stat = st.dir_stat(&full);
            items.push(RawDirItem {
                name,
                path: full,
                is_dir: true,
                mode: stat.mode,
                size: 0,
                version: stat.version,
                mtime_sec: stat.mtime_sec,
                mtime_nsec: stat.mtime_nsec,
                b3: None,
                flags: stat.flags,
            });
        }
        drop(st);
        items.extend(child_files);
        items.sort_by(|a, b| compare_paths(&a.name, &b.name));
        Ok(items)
    }

    /// Return metadata for file or directory `path` in `/raw`.
    ///
    /// # Errors
    /// Returns [`VfsError::NotFound`] if the path does not exist.
    pub async fn stat_path(&self, path: &str) -> VfsResult<RawStatInfo> {
        let norm = normalize_dir_path(path)?;
        let mut st = self.state.write().await;
        if let Some(entry) = st.entries.get(&norm) {
            return Ok(st.entry_stat(&norm, entry));
        }
        if st.has_dir(&norm) {
            return Ok(st.dir_stat(&norm));
        }
        drop(st);
        Err(VfsError::NotFound(norm))
    }

    /// Read full bytes and metadata for a file at `path`.
    ///
    /// # Errors
    /// Returns [`VfsError`] if the path is missing, is a directory, or fails to download.
    pub async fn read_bytes(&self, path: &str) -> VfsResult<(Bytes, RawStatInfo)> {
        let norm = normalize_rel_path(path)?;
        let plan = {
            let mut st = self.state.write().await;
            if st.has_dir(&norm) && !st.entries.contains_key(&norm) {
                drop(st);
                return Err(VfsError::IsDirectory(norm));
            }
            let Some(entry) = st.entries.get(&norm).cloned() else {
                drop(st);
                return Err(VfsError::NotFound(norm));
            };
            let info = st.entry_stat(&norm, &entry);
            if st.pending_truncates.contains(&norm) {
                FetchPlan::Immediate(Bytes::new(), info)
            } else {
                match entry.kind {
                    RawEntryKind::PendingCreate => FetchPlan::Immediate(Bytes::new(), info),
                    RawEntryKind::Record { source, .. } | RawEntryKind::Resource { source } => {
                        FetchPlan::Immediate(Bytes::copy_from_slice(source.as_bytes()), info)
                    }
                    RawEntryKind::File {
                        inline_bytes: Some(b),
                        ..
                    } => FetchPlan::Immediate(b, info),
                    RawEntryKind::File { .. } => {
                        if let Some(cached) = st.blob_cache.get(&norm) {
                            FetchPlan::Immediate(cached, info)
                        } else {
                            FetchPlan::FetchRemote(info)
                        }
                    }
                }
            }
        };

        match plan {
            FetchPlan::Immediate(bytes, info) => Ok((bytes, info)),
            FetchPlan::FetchRemote(mut expected_stat) => {
                let (_fv, data) = self
                    .client
                    .read_file(RecordTarget::Path(norm.clone()), None, None)
                    .await
                    .map_err(VfsError::from_client)?;
                let bytes = Bytes::from(data);
                let b3 = b3_hash(&bytes);
                let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                expected_stat.b3 = Some(b3.clone());
                expected_stat.size = size;
                let mut st = self.state.write().await;
                st.blob_cache.put(norm.clone(), bytes.clone());
                st.content_by_b3.put(b3.clone(), bytes.clone());
                if let Some(entry) = st.entries.get_mut(&norm) {
                    entry.b3 = b3;
                    entry.size = size;
                }
                drop(st);
                Ok((bytes, expected_stat))
            }
        }
    }

    /// Snapshot `/raw` entries into `9p-dotfs` [`IndexEntry`] rows sorted by byte order
    /// alongside the matching `raw_event_log` sequence.
    pub async fn dotfs_snapshot(&self) -> (u64, Vec<IndexEntry>) {
        let mut st = self.state.write().await;
        let seq = self.raw_event_log.current_seq();

        let mut dirs = BTreeSet::new();
        dirs.insert(String::new());
        for path in st.entries.keys() {
            let mut cur = rel_parent(path);
            while !cur.is_empty() {
                dirs.insert(cur.to_owned());
                cur = rel_parent(cur);
            }
        }
        for vdir in &st.virtual_dirs {
            let mut cur = vdir.as_str();
            while !cur.is_empty() {
                dirs.insert(cur.to_owned());
                cur = rel_parent(cur);
            }
        }

        let mut rows = Vec::with_capacity(dirs.len().saturating_add(st.entries.len()));
        for dir in dirs {
            let meta = st.dir_meta_or_init(&dir);
            rows.push(meta.to_index_entry(&dir));
        }
        for (path, entry) in &st.entries {
            let truncated = st.pending_truncates.contains(path);
            rows.push(entry.to_index_entry(truncated));
        }
        drop(st);

        rows.sort_by(|a, b| compare_paths(&a.path, &b.path));
        (seq, rows)
    }

    /// Atomically snapshot a filtered facet of `/raw` entries into `9p-dotfs` [`IndexEntry`] rows
    /// under a single store lock so `seq` and all entries are point-in-time consistent.
    pub async fn dotfs_snapshot_facet<F>(
        &self,
        include_all_dirs: bool,
        facet: Option<RecordFacet>,
        belongs: F,
    ) -> (u64, Vec<IndexEntry>)
    where
        F: Fn(&RawEntryKind, &str, &mdbn_core::types::Catalog) -> bool,
    {
        let mut st = self.state.write().await;
        let seq = self.raw_event_log.current_seq();
        let cat = st.mem_state.catalog();

        let mut dirs = BTreeSet::new();
        dirs.insert(String::new());
        if include_all_dirs {
            for path in st.entries.keys() {
                let mut cur = rel_parent(path);
                while !cur.is_empty() {
                    dirs.insert(cur.to_owned());
                    cur = rel_parent(cur);
                }
            }
            for vdir in &st.virtual_dirs {
                let mut cur = vdir.as_str();
                while !cur.is_empty() {
                    dirs.insert(cur.to_owned());
                    cur = rel_parent(cur);
                }
            }
        }

        let mut file_rows = Vec::new();
        for (path, entry) in &st.entries {
            if !belongs(&entry.kind, path, &cat) {
                continue;
            }
            if !include_all_dirs {
                let mut cur = rel_parent(path);
                while !cur.is_empty() {
                    dirs.insert(cur.to_owned());
                    cur = rel_parent(cur);
                }
            }
            let truncated = st.pending_truncates.contains(path);
            let mut idx = entry.to_index_entry(truncated);
            if let Some(f) = facet
                && f != RecordFacet::Source
                && !truncated
                && let RawEntryKind::Record { source, .. } = &entry.kind
            {
                let slice = slice_record_facet(path, source.as_ref(), f);
                let out_bytes = slice.as_bytes();
                idx.length = u64::try_from(out_bytes.len()).unwrap_or(u64::MAX);
                idx.hash = Some(b3_hash(out_bytes));
            }
            file_rows.push(idx);
        }

        let mut rows = Vec::with_capacity(dirs.len().saturating_add(file_rows.len()));
        for dir in dirs {
            let meta = st.dir_meta_or_init(&dir);
            rows.push(meta.to_index_entry(&dir));
        }
        drop(st);

        rows.extend(file_rows);
        rows.sort_by(|a, b| compare_paths(&a.path, &b.path));
        (seq, rows)
    }

    /// Look up one `"/"`-prefixed path for `DotFsBackend::stat_entry`.
    pub async fn dotfs_stat_entry(&self, dotfs_path: &str) -> Option<IndexEntry> {
        let rel = dotfs_path.trim_matches('/');
        let mut st = self.state.write().await;
        if let Some(entry) = st.entries.get(rel) {
            let truncated = st.pending_truncates.contains(rel);
            return Some(entry.to_index_entry(truncated));
        }
        if st.has_dir(rel) {
            let meta = st.dir_meta_or_init(rel);
            return Some(meta.to_index_entry(rel));
        }
        drop(st);
        None
    }

    /// Look up previously committed/cached bytes by hash.
    pub async fn ctl_lookup_hash(&self, hash: &str) -> Option<Bytes> {
        let mut st = self.state.write().await;
        if let Some(bytes) = st.content_by_b3.get(hash) {
            return Some(bytes);
        }
        for entry in st.entries.values() {
            if entry.b3 == hash {
                match &entry.kind {
                    RawEntryKind::Record { source, .. } | RawEntryKind::Resource { source } => {
                        return Some(Bytes::copy_from_slice(source.as_bytes()));
                    }
                    RawEntryKind::File {
                        inline_bytes: Some(b),
                        ..
                    } => return Some(b.clone()),
                    RawEntryKind::File { .. } => {
                        if let Some(cached) = st.blob_cache.peek(&entry.path) {
                            return Some(cached);
                        }
                    }
                    RawEntryKind::PendingCreate => return Some(Bytes::new()),
                }
            }
        }
        drop(st);
        None
    }

    /// Register a local zero-byte placeholder for `Tlcreate` / Wanix two-phase creates.
    ///
    /// # Errors
    /// Returns [`VfsError`] if `path` already exists or parent is invalid.
    pub async fn create_empty(&self, path: &str, mode: u32) -> VfsResult<RawStatInfo> {
        let norm = normalize_rel_path(path)?;
        let now_sec = now_epoch_sec();
        let mut st = self.state.write().await;
        if st.entries.contains_key(&norm) || st.has_dir(&norm) {
            drop(st);
            return Err(VfsError::AlreadyExists(norm));
        }
        let parent = rel_parent(&norm);
        if !parent.is_empty() && !st.has_dir(parent) {
            drop(st);
            return Err(VfsError::NotFound(parent.to_owned()));
        }
        let b3 = b3_hash(&[]);
        st.ensure_parent_dirs(
            &norm,
            now_sec,
            &self.raw_event_log,
            &self.root_event_log,
            true,
        );
        st.touch_parent_dir(&norm, now_sec);
        st.pending_empty_creates.insert(norm.clone());
        st.pending_truncates.remove(&norm);
        st.content_by_b3.put(b3.clone(), Bytes::new());
        let mut entry = RawEntry {
            path: norm.clone(),
            kind: RawEntryKind::PendingCreate,
            version: 1,
            mode: mode & 0o7777,
            b3,
            size: 0,
            mtime_sec: now_sec,
            flags: Flags::empty(),
        };
        let seq = self.push_put_event(&mut entry, None);
        entry.version = seq;
        let stat = st.entry_stat(&norm, &entry);
        st.entries.insert(norm, entry);
        drop(st);
        Ok(stat)
    }

    /// Defer a zero-byte `wstat`/`truncate(0)` until the following `write` or `clunk`.
    ///
    /// # Errors
    /// Returns [`VfsError`] if `path` does not exist or is a directory.
    pub async fn truncate_zero(&self, path: &str) -> VfsResult<()> {
        let norm = normalize_rel_path(path)?;
        let mut st = self.state.write().await;
        if !st.entries.contains_key(&norm) {
            let is_dir = st.has_dir(&norm);
            drop(st);
            return Err(if is_dir {
                VfsError::IsDirectory(norm)
            } else {
                VfsError::NotFound(norm)
            });
        }
        st.pending_truncates.insert(norm);
        drop(st);
        Ok(())
    }

    /// Finish a zero-byte create if a client clunked immediately without writing.
    pub async fn finalize_pending_empty_create(&self, path: &str) {
        let Ok(norm) = normalize_rel_path(path) else {
            return;
        };
        let is_pending = self
            .state
            .read()
            .await
            .pending_empty_creates
            .contains(&norm);
        if !is_pending {
            return;
        }
        if let Ok(stat) = self
            .commit_file_internal(&norm, None, None, None, None, None, Bytes::new())
            .await
        {
            debug!(path = %norm, version = stat.version, "committed empty create");
        }
    }

    /// Write full bytes to `path`, checking optional `base_b3`.
    ///
    /// # Errors
    /// Returns [`VfsError`] on base conflict, invalid UTF-8 for records, or remote rejection.
    pub async fn write_file(
        &self,
        path: &str,
        base_b3: Option<&str>,
        bytes: Bytes,
    ) -> VfsResult<RawStatInfo> {
        let norm = normalize_rel_path(path)?;
        self.commit_file_internal(&norm, base_b3, None, None, None, None, bytes)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn commit_file_internal(
        &self,
        norm: &str,
        expected_b3: Option<&str>,
        expected_version: Option<u64>,
        mode_override: Option<u32>,
        mtime_override: Option<i64>,
        dev: Option<&str>,
        bytes: Bytes,
    ) -> VfsResult<RawStatInfo> {
        let pre = match self
            .preflight_write(norm, expected_b3, expected_version)
            .await
        {
            Ok(p) => p,
            Err(err) => {
                self.state.write().await.pending_truncates.remove(norm);
                return Err(err);
            }
        };
        let mode = mode_override.unwrap_or(pre.old_mode) & 0o7777;
        let mtime_sec = mtime_override.unwrap_or_else(now_epoch_sec);

        let res = if pre.catalog.is_record_path(norm) {
            self.commit_record_bytes(
                norm,
                pre.existing,
                pre.old_flags,
                mode,
                mtime_sec,
                dev,
                bytes,
            )
            .await
        } else {
            self.commit_blob_bytes(
                norm,
                pre.existing,
                pre.old_flags,
                mode,
                mtime_sec,
                dev,
                bytes,
            )
            .await
        };
        if res.is_err() {
            self.state.write().await.pending_truncates.remove(norm);
        }
        res
    }

    async fn preflight_write(
        &self,
        norm: &str,
        expected_b3: Option<&str>,
        expected_version: Option<u64>,
    ) -> VfsResult<WritePreflight> {
        let st = self.state.read().await;
        if st.has_dir(norm) && !st.entries.contains_key(norm) {
            drop(st);
            return Err(VfsError::IsDirectory(norm.to_owned()));
        }
        let parent = rel_parent(norm);
        if !parent.is_empty() {
            if st.entries.contains_key(parent) {
                drop(st);
                return Err(VfsError::NotDirectory(parent.to_owned()));
            }
            if !st.has_dir(parent) {
                drop(st);
                return Err(VfsError::NotFound(parent.to_owned()));
            }
        }
        let existing_ref = st.entries.get(norm);
        if let Some(b3) = expected_b3
            && existing_ref.is_none_or(|e| e.b3 != b3)
        {
            drop(st);
            return Err(VfsError::Conflict(format!(
                "base hash mismatch on `{norm}`"
            )));
        }
        let cur_ver = existing_ref.map_or(0, |e| e.version);
        if let Some(exp_v) = expected_version
            && cur_ver != exp_v
        {
            drop(st);
            return Err(VfsError::Conflict(cur_ver.to_string()));
        }
        let existing = match existing_ref.map(|e| &e.kind) {
            None | Some(RawEntryKind::PendingCreate) => ExistingKind::None,
            Some(RawEntryKind::Record {
                remote_id,
                revision,
                source,
                ..
            }) => ExistingKind::Record {
                remote_id: *remote_id,
                revision: *revision,
                source: Arc::clone(source),
            },
            Some(RawEntryKind::File {
                file_id, digest, ..
            }) => ExistingKind::File {
                file_id: *file_id,
                digest: *digest,
            },
            Some(RawEntryKind::Resource { .. }) => ExistingKind::Resource,
        };
        let old_flags = existing_ref.map_or_else(Flags::empty, |e| e.flags.clone());
        let old_mode = existing_ref.map_or(0o644, |e| e.mode);
        let catalog = st.mem_state.catalog();
        drop(st);

        if matches!(existing, ExistingKind::Resource) || catalog.is_resource_path(norm) {
            return Err(VfsError::ReadOnly(format!(
                "resource path `{norm}` cannot be modified via raw VFS writes"
            )));
        }

        Ok(WritePreflight {
            catalog,
            existing,
            old_flags,
            old_mode,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn commit_record_bytes(
        &self,
        norm: &str,
        existing: ExistingKind,
        old_flags: Flags,
        mode: u32,
        mtime_sec: i64,
        dev: Option<&str>,
        bytes: Bytes,
    ) -> VfsResult<RawStatInfo> {
        let Ok(text) = std::str::from_utf8(&bytes) else {
            self.record_write_rejection(norm, &VfsError::InvalidUtf8, bytes)
                .await;
            return Err(VfsError::InvalidUtf8);
        };
        let op = match existing {
            ExistingKind::Record {
                remote_id,
                revision,
                source,
            } => Op::Document(DocOp {
                id: remote_id,
                base: Some(DocVersion {
                    path: norm.to_owned(),
                    doc: Text::Inline((*source).to_owned()),
                }),
                new: Some(DocVersion {
                    path: norm.to_owned(),
                    doc: Text::Inline(text.to_owned()),
                }),
                if_revision: Some(revision),
            }),
            ExistingKind::None | ExistingKind::File { .. } | ExistingKind::Resource => {
                Op::Create(Create {
                    id: new_uuid_v7(),
                    path: Some(norm.to_owned()),
                    type_name: None,
                    frontmatter: None,
                    body: None,
                    document: Some(Text::Inline(text.to_owned())),
                })
            }
        };
        let receipts = match self.submit_ops(vec![op]).await {
            Ok(r) => r,
            Err(err) => {
                self.record_write_rejection(norm, &err, bytes).await;
                return Err(err);
            }
        };
        let (remote_id, revision, canonical_doc) = self.resolve_record_ids(norm, &receipts).await;
        let effective_text = canonical_doc.as_deref().unwrap_or(text);
        let effective_bytes = Bytes::copy_from_slice(effective_text.as_bytes());
        let rid = CoreUuid(remote_id.0);
        let b3 = b3_hash(&effective_bytes);
        let size = u64::try_from(effective_bytes.len()).unwrap_or(u64::MAX);

        let mut st = self.state.write().await;
        st.pending_empty_creates.remove(norm);
        st.pending_truncates.remove(norm);
        st.diagnostics.clear_rejection_for_path(norm);
        st.mem_state.insert_record(rid, norm, effective_text);
        st.content_by_b3.put(b3.clone(), effective_bytes);
        st.ensure_parent_dirs(
            norm,
            mtime_sec,
            &self.raw_event_log,
            &self.root_event_log,
            true,
        );
        st.touch_parent_dir(norm, mtime_sec);
        let mut entry = RawEntry {
            path: norm.to_owned(),
            kind: RawEntryKind::Record {
                record_id: rid,
                remote_id,
                revision,
                source: Arc::from(effective_text),
            },
            version: 1,
            mode,
            b3,
            size,
            mtime_sec,
            flags: old_flags,
        };
        let seq = self.push_put_event(&mut entry, dev);
        entry.version = seq;
        let stat = st.entry_stat(norm, &entry);
        st.entries.insert(norm.to_owned(), entry);
        drop(st);
        let _ = self.change_tx.send(seq);
        Ok(stat)
    }

    #[allow(clippy::too_many_arguments)]
    async fn commit_blob_bytes(
        &self,
        norm: &str,
        existing: ExistingKind,
        old_flags: Flags,
        mode: u32,
        mtime_sec: i64,
        dev: Option<&str>,
        bytes: Bytes,
    ) -> VfsResult<RawStatInfo> {
        let replace = match existing {
            ExistingKind::File { file_id, digest } => Some((file_id, digest)),
            _ => None,
        };
        let receipt = match self.client.upload_file(norm, bytes.as_ref(), replace).await {
            Ok(r) => r,
            Err(err) => {
                let vfs_err = VfsError::from_client(err);
                self.record_write_rejection(norm, &vfs_err, bytes).await;
                return Err(vfs_err);
            }
        };
        if let Err(err) = check_receipts(&[receipt]) {
            self.record_write_rejection(norm, &err, bytes).await;
            return Err(err);
        }
        let (file_id, digest, media_type) = match self
            .client
            .get_file(RecordTarget::Path(norm.to_owned()))
            .await
        {
            Ok(fv) => (fv.id, fv.digest, fv.media_type),
            Err(_) => (new_uuid_v7(), B32([0; 32]), guess_content_type(norm)),
        };

        let b3 = b3_hash(&bytes);
        let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let mut st = self.state.write().await;
        st.pending_empty_creates.remove(norm);
        st.pending_truncates.remove(norm);
        st.diagnostics.clear_rejection_for_path(norm);
        st.blob_cache.put(norm.to_owned(), bytes.clone());
        st.content_by_b3.put(b3.clone(), bytes.clone());
        st.ensure_parent_dirs(
            norm,
            mtime_sec,
            &self.raw_event_log,
            &self.root_event_log,
            true,
        );
        st.touch_parent_dir(norm, mtime_sec);
        let mut entry = RawEntry {
            path: norm.to_owned(),
            kind: RawEntryKind::File {
                file_id,
                digest,
                content_type: media_type,
                inline_bytes: Some(bytes),
            },
            version: 1,
            mode,
            b3,
            size,
            mtime_sec,
            flags: old_flags,
        };
        let seq = self.push_put_event(&mut entry, dev);
        entry.version = seq;
        let stat = st.entry_stat(norm, &entry);
        st.entries.insert(norm.to_owned(), entry);
        drop(st);
        let _ = self.change_tx.send(seq);
        Ok(stat)
    }

    async fn resolve_record_ids(
        &self,
        norm: &str,
        receipts: &[Receipt],
    ) -> (B16, B32, Option<String>) {
        if let Some(rv) = receipts
            .iter()
            .filter_map(|r| r.records.as_ref())
            .flatten()
            .find(|rv| rv.path == norm)
        {
            return (rv.id, rv.revision, rv.document.clone());
        }
        let include = Include {
            effective: Some(false),
            body: Some(false),
            document: Some(true),
            diagnostics: Some(false),
        };
        if let Ok(rv) = self
            .client
            .get(RecordTarget::Path(norm.to_owned()), include)
            .await
        {
            return (rv.id, rv.revision, rv.document);
        }
        (new_uuid_v7(), B32([0; 32]), None)
    }

    async fn record_write_rejection(&self, path: &str, err: &VfsError, bytes: Bytes) {
        let (code, message) = match err {
            VfsError::Rejected { code, message } => (code.clone(), message.clone()),
            other => ("write_failed".to_owned(), other.to_string()),
        };
        let mut st = self.state.write().await;
        st.pending_truncates.remove(path);
        st.diagnostics.record_rejection(path, code, message, bytes);
    }

    async fn submit_ops(&self, ops: Vec<Op>) -> VfsResult<Vec<Receipt>> {
        let params = SubmitParams {
            ops,
            mutation_id: Some(new_uuid_v7()),
            conflict_mode: None,
            timezone: None,
            allow_partial: None,
            mutation_ids: None,
            dry_run: None,
            include: Some(Include {
                effective: Some(false),
                body: Some(false),
                document: Some(true),
                diagnostics: Some(false),
            }),
            wait: Some(WaitFor::Confirmed),
            validation: None,
            source: None,
            room: None,
        };
        let receipts = self
            .client
            .submit(params)
            .await
            .map_err(VfsError::from_client)?;
        check_receipts(&receipts)?;
        Ok(receipts)
    }

    /// Submit structured replica mutations, immediately synchronize touched records
    /// into local [`StoreState`], emit `9p-dotfs` events, and broadcast change seqs.
    ///
    /// # Errors
    /// Returns [`VfsError`] if remote submission or fallback sync fails.
    pub async fn submit_mutation_ops(&self, ops: Vec<Op>) -> VfsResult<Vec<Receipt>> {
        if ops.is_empty() {
            return Ok(Vec::new());
        }
        let needs_sync = ops
            .iter()
            .any(|op| !matches!(op, Op::Create(_) | Op::Update(_) | Op::Document(_)));
        let receipts = self.submit_ops(ops).await?;
        let (applied_count, last_seq) = self.apply_receipt_records(&receipts).await;
        if let Some(seq) = last_seq {
            let _ = self.change_tx.send(seq);
        }
        if needs_sync || applied_count == 0 {
            let _ = self.sync_once().await?;
        }
        Ok(receipts)
    }

    async fn apply_receipt_records(&self, receipts: &[Receipt]) -> (usize, Option<u64>) {
        let now_sec = now_epoch_sec();
        let mut applied = 0_usize;
        let mut last_seq = None;
        let mut st = self.state.write().await;

        for rv in receipts.iter().filter_map(|r| r.records.as_ref()).flatten() {
            let Ok(norm) = normalize_rel_path(&rv.path) else {
                continue;
            };
            let Some(ref doc_text) = rv.document else {
                continue;
            };
            let old_path = st.entries.iter().find_map(|(p, e)| match e.kind {
                RawEntryKind::Record { remote_id, .. } if remote_id == rv.id => Some(p.clone()),
                _ => None,
            });
            let (old_flags, old_mode) = old_path
                .as_ref()
                .and_then(|prev_path| st.entries.get(prev_path))
                .map_or_else(
                    || (Flags::empty(), 0o644_u32),
                    |prev| (prev.flags.clone(), prev.mode),
                );
            if let Some(ref prev_path) = old_path
                && prev_path != &norm
            {
                let _ = st.apply_remove_entry(prev_path);
                let _ = self.push_del_event(&to_dotfs_path(prev_path), None);
                st.touch_parent_dir(prev_path, now_sec);
            }

            let eff_bytes = Bytes::copy_from_slice(doc_text.as_bytes());
            let rid = CoreUuid(rv.id.0);
            let b3 = b3_hash(&eff_bytes);
            let size = u64::try_from(eff_bytes.len()).unwrap_or(u64::MAX);
            let mtime_sec = rv.mtime.map_or(now_sec, ms_to_sec);

            st.pending_empty_creates.remove(&norm);
            st.pending_truncates.remove(&norm);
            st.diagnostics.clear_rejection_for_path(&norm);
            st.mem_state.insert_record(rid, &norm, doc_text);
            st.content_by_b3.put(b3.clone(), eff_bytes);
            st.ensure_parent_dirs(
                &norm,
                mtime_sec,
                &self.raw_event_log,
                &self.root_event_log,
                true,
            );
            st.touch_parent_dir(&norm, mtime_sec);
            let mut entry = RawEntry {
                path: norm.clone(),
                kind: RawEntryKind::Record {
                    record_id: rid,
                    remote_id: rv.id,
                    revision: rv.revision,
                    source: Arc::from(doc_text.as_str()),
                },
                version: 1,
                mode: old_mode,
                b3,
                size,
                mtime_sec,
                flags: old_flags,
            };
            let seq = self.push_put_event(&mut entry, None);
            entry.version = seq;
            st.entries.insert(norm, entry);
            applied = applied.saturating_add(1);
            last_seq = Some(seq);
        }
        st.prune_orphan_dir_meta();
        drop(st);
        (applied, last_seq)
    }

    /// Look up record metadata `(remote_id, revision, source)` by relative `path`.
    pub async fn record_meta_at(&self, path: &str) -> Option<(B16, B32, String)> {
        let norm = normalize_rel_path(path).ok()?;
        let st = self.state.read().await;
        let out = st.entries.get(&norm).and_then(|entry| match &entry.kind {
            RawEntryKind::Record {
                remote_id,
                revision,
                source,
                ..
            } => Some((*remote_id, *revision, source.as_ref().to_owned())),
            _ => None,
        });
        drop(st);
        out
    }

    /// Read bytes + metadata for a specific [`RecordFacet`] at `path`.
    ///
    /// # Errors
    /// Returns [`VfsError`] if `path` is missing, is not a record, or fails to read.
    pub async fn read_record_facet(
        &self,
        path: &str,
        facet: RecordFacet,
    ) -> VfsResult<(Bytes, RawStatInfo)> {
        let (bytes, mut info) = self.read_bytes(path).await?;
        if facet == RecordFacet::Source {
            return Ok((bytes, info));
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| VfsError::InvalidUtf8)?;
        let slice = slice_record_facet(path, text, facet);
        let out = Bytes::copy_from_slice(slice.as_bytes());
        info.b3 = Some(b3_hash(&out));
        info.size = u64::try_from(out.len()).unwrap_or(u64::MAX);
        Ok((out, info))
    }

    /// Compute [`RawStatInfo`] for a path viewed through [`RecordFacet`].
    ///
    /// # Errors
    /// Returns [`VfsError::NotFound`] if the path is missing.
    pub async fn stat_record_facet(
        &self,
        path: &str,
        facet: RecordFacet,
    ) -> VfsResult<RawStatInfo> {
        let mut info = self.stat_path(path).await?;
        if facet == RecordFacet::Source || info.is_dir {
            return Ok(info);
        }
        let norm = normalize_dir_path(path)?;
        let st = self.state.read().await;
        if let Some(entry) = st.entries.get(&norm)
            && let RawEntryKind::Record { source, .. } = &entry.kind
        {
            if st.pending_truncates.contains(&norm) {
                info.size = 0;
                info.b3 = Some(b3_hash(&[]));
            } else {
                let slice = slice_record_facet(&norm, source.as_ref(), facet);
                let out_bytes = slice.as_bytes();
                info.size = u64::try_from(out_bytes.len()).unwrap_or(u64::MAX);
                info.b3 = Some(b3_hash(out_bytes));
            }
        }
        drop(st);
        Ok(info)
    }

    /// Write a record's body while preserving YAML frontmatter and formatting intact.
    ///
    /// # Errors
    /// Returns [`VfsError`] if validation or replica submission fails.
    pub async fn write_record_body(&self, path: &str, new_body: &str) -> VfsResult<RawStatInfo> {
        let norm = normalize_rel_path(path)?;
        if let Some((remote_id, revision, _)) = self.record_meta_at(&norm).await {
            let op = Op::Update(mdbase_connect_client::types::Update {
                id: remote_id,
                patch: None,
                unset: None,
                add: None,
                remove: None,
                body: Some(Text::Inline(new_body.to_owned())),
                body_edits: None,
                body_base: None,
                body_base_text: None,
                base: None,
                if_revision: Some(revision),
                update_refs: None,
            });
            self.submit_mutation_ops(vec![op]).await?;
            return self.stat_record_facet(&norm, RecordFacet::Body).await;
        }
        let doc_text = if new_body.starts_with("---\n") || new_body.starts_with("---\r\n") {
            format!("---\n---\n{new_body}")
        } else {
            new_body.to_owned()
        };
        let _ = self.write_file(&norm, None, Bytes::from(doc_text)).await?;
        self.stat_record_facet(&norm, RecordFacet::Body).await
    }

    /// Write a record's YAML frontmatter while preserving its body and unmodified entries.
    ///
    /// # Errors
    /// Returns [`VfsError`] if YAML is invalid or replica submission fails.
    pub async fn write_record_frontmatter(
        &self,
        path: &str,
        new_yaml: &str,
    ) -> VfsResult<RawStatInfo> {
        let norm = normalize_rel_path(path)?;
        let parsed = CoreDocument::parse_at("_fm.base", new_yaml);
        if let Some(prob) = parsed.problem() {
            return Err(VfsError::InvalidInput(format!(
                "invalid frontmatter YAML: {}",
                prob.reason()
            )));
        }
        if let Some((remote_id, revision, existing_src)) = self.record_meta_at(&norm).await {
            let old_doc = CoreDocument::parse_at(&norm, &existing_src);
            let diffs = core_writer::diff(old_doc.frontmatter(), parsed.frontmatter());
            if diffs.is_empty() {
                return self
                    .stat_record_facet(&norm, RecordFacet::Frontmatter)
                    .await;
            }
            let mut patch_entries = Vec::new();
            let mut unset_keys = Vec::new();
            for (k, change) in diffs {
                match change {
                    CoreWriteChange::Set(val) => {
                        patch_entries.push((k, core_value_to_wire(&val)));
                    }
                    CoreWriteChange::Remove => unset_keys.push(k),
                    _ => {}
                }
            }
            let op = Op::Update(mdbase_connect_client::types::Update {
                id: remote_id,
                patch: (!patch_entries.is_empty())
                    .then_some(mdbase_connect_client::types::DataMap(patch_entries)),
                unset: (!unset_keys.is_empty()).then_some(unset_keys),
                add: None,
                remove: None,
                body: None,
                body_edits: None,
                body_base: None,
                body_base_text: None,
                base: None,
                if_revision: Some(revision),
                update_refs: None,
            });
            self.submit_mutation_ops(vec![op]).await?;
            return self
                .stat_record_facet(&norm, RecordFacet::Frontmatter)
                .await;
        }
        let doc_text = if RecordFormat::for_path(&norm) == RecordFormat::YamlDocument {
            new_yaml.to_owned()
        } else {
            let trimmed = new_yaml.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                "---\n---\n".to_owned()
            } else {
                format!("---\n{trimmed}\n---\n")
            }
        };
        let _ = self.write_file(&norm, None, Bytes::from(doc_text)).await?;
        self.stat_record_facet(&norm, RecordFacet::Frontmatter)
            .await
    }

    /// Create an empty virtual directory at `path`.
    ///
    /// # Errors
    /// Returns [`VfsError`] if `path` exists or parent is missing/not a directory.
    pub async fn mkdir(&self, path: &str, mode: u32) -> VfsResult<RawStatInfo> {
        let norm = normalize_rel_path(path)?;
        self.mkdir_internal(&norm, Base::Any, mode, None).await
    }

    async fn mkdir_internal(
        &self,
        norm: &str,
        base: Base,
        mode: u32,
        dev: Option<&str>,
    ) -> VfsResult<RawStatInfo> {
        let now_sec = now_epoch_sec();
        let mut st = self.state.write().await;
        if let Some(existing) = st.entries.get(norm) {
            let ver = existing.version;
            drop(st);
            return Err(VfsError::Conflict(ver.to_string()));
        }
        if st.has_dir(norm) {
            let meta = st.dir_meta_or_init(norm);
            drop(st);
            return Err(VfsError::Conflict(meta.version.to_string()));
        }
        if let Some(expected) = base.explicit()
            && expected != 0
        {
            drop(st);
            return Err(VfsError::Conflict("0".to_owned()));
        }
        let parent = rel_parent(norm);
        if !parent.is_empty() {
            if st.entries.contains_key(parent) {
                drop(st);
                return Err(VfsError::NotDirectory(parent.to_owned()));
            }
            if !st.has_dir(parent) {
                drop(st);
                return Err(VfsError::NotFound(parent.to_owned()));
            }
        }

        st.virtual_dirs.insert(norm.to_owned());
        let mut meta = DirMeta::new(mode & 0o7777, 1, now_sec, Flags::empty());
        let dev_owned = dev.map(str::to_owned);
        let raw_entry = meta.to_index_entry(norm);
        let root_entry = prefix_index_entry(&raw_entry, "raw");
        let seq = self.raw_event_log.push_with(|seq| {
            let mut e = raw_entry.clone();
            e.version = seq;
            EventRecord::Put {
                seq,
                entry: e,
                dev: dev_owned.clone(),
            }
        });
        meta.version = seq;
        self.root_event_log.push_with(|root_seq| {
            let mut e = root_entry.clone();
            e.version = seq;
            EventRecord::Put {
                seq: root_seq,
                entry: e,
                dev: dev_owned,
            }
        });
        st.dir_meta.insert(norm.to_owned(), meta);
        st.touch_parent_dir(norm, now_sec);
        let stat = st.dir_stat(norm);
        drop(st);
        let _ = self.change_tx.send(seq);
        Ok(stat)
    }

    /// Delete a file or directory (`recursive = true` for `rmtree`).
    ///
    /// # Errors
    /// Returns [`VfsError`] on missing target, base mismatch, or non-empty directory
    /// when `recursive` is false.
    pub async fn delete_path(
        &self,
        path: &str,
        expected_b3: Option<&str>,
        recursive: bool,
    ) -> VfsResult<()> {
        let norm = normalize_rel_path(path)?;
        self.delete_internal(&norm, Base::Any, expected_b3, recursive, None)
            .await
            .map(|_| ())
    }

    async fn delete_internal(
        &self,
        norm: &str,
        base: Base,
        expected_b3: Option<&str>,
        recursive: bool,
        dev: Option<&str>,
    ) -> VfsResult<u64> {
        let victim = self
            .prepare_delete_victim(norm, base, expected_b3, recursive)
            .await?;
        let ops = build_delete_ops(&victim, norm)?;
        if !ops.is_empty() {
            self.submit_ops(ops).await?;
        }
        let seq = self.commit_local_delete(norm, victim, dev).await;
        let _ = self.change_tx.send(seq);
        Ok(seq)
    }

    async fn prepare_delete_victim(
        &self,
        norm: &str,
        base: Base,
        expected_b3: Option<&str>,
        recursive: bool,
    ) -> VfsResult<Victim> {
        let st = self.state.read().await;
        if let Some(entry) = st.entries.get(norm) {
            if let Some(b3) = expected_b3
                && entry.b3 != b3
            {
                drop(st);
                return Err(VfsError::Conflict(format!(
                    "base hash mismatch on `{norm}`"
                )));
            }
            if !base.matches(entry.version) {
                let ver = entry.version;
                drop(st);
                return Err(VfsError::Conflict(ver.to_string()));
            }
            return match &entry.kind {
                RawEntryKind::PendingCreate => Ok(Victim::Pending),
                RawEntryKind::Resource { .. } => {
                    drop(st);
                    Err(VfsError::ReadOnly(format!(
                        "resource `{norm}` cannot be deleted via raw VFS"
                    )))
                }
                RawEntryKind::Record {
                    remote_id,
                    revision,
                    ..
                } => Ok(Victim::Record(*remote_id, *revision)),
                RawEntryKind::File {
                    file_id, digest, ..
                } => Ok(Victim::File(*file_id, *digest)),
            };
        }
        if st.has_dir(norm) {
            if expected_b3.is_some() {
                drop(st);
                return Err(VfsError::Conflict("directory has no hash".to_owned()));
            }
            let dir_ver = st.dir_meta.get(norm).map_or(1, |d| d.version);
            if !base.matches(dir_ver) {
                drop(st);
                return Err(VfsError::Conflict(dir_ver.to_string()));
            }
            if !recursive && !st.is_dir_empty(norm) {
                drop(st);
                return Err(VfsError::DirectoryNotEmpty(norm.to_owned()));
            }
            let prefix = format!("{norm}/");
            let children: Vec<(String, RawEntry)> = st
                .entries
                .iter()
                .filter(|(p, _)| p.starts_with(&prefix))
                .map(|(p, e)| (p.clone(), e.clone()))
                .collect();
            drop(st);
            return Ok(Victim::Dir(children));
        }
        drop(st);
        Err(VfsError::NotFound(norm.to_owned()))
    }

    async fn commit_local_delete(&self, norm: &str, victim: Victim, dev: Option<&str>) -> u64 {
        let mut st = self.state.write().await;
        match victim {
            Victim::Dir(children) => {
                for (cpath, _) in children {
                    let _ = st.apply_remove_entry(&cpath);
                }
                let prefix = format!("{norm}/");
                let subdirs: Vec<String> = st
                    .virtual_dirs
                    .iter()
                    .filter(|d| *d == norm || d.starts_with(&prefix))
                    .cloned()
                    .collect();
                for d in subdirs {
                    st.virtual_dirs.remove(&d);
                    st.dir_meta.remove(&d);
                }
                st.virtual_dirs.remove(norm);
                st.dir_meta.remove(norm);
            }
            Victim::Pending | Victim::Record(..) | Victim::File(..) => {
                let _ = st.apply_remove_entry(norm);
            }
        }
        st.touch_parent_dir(norm, now_epoch_sec());
        st.prune_orphan_dir_meta();
        let seq = self.push_del_event(&to_dotfs_path(norm), dev);
        drop(st);
        seq
    }

    /// Rename a file or directory across paths within `/raw`.
    ///
    /// # Errors
    /// Returns [`VfsError`] if source is missing, destination conflicts, or remote rejects.
    pub async fn rename_path(
        &self,
        old_path: &str,
        new_path: &str,
        expected_b3: Option<&str>,
    ) -> VfsResult<RawStatInfo> {
        let old_norm = normalize_rel_path(old_path)?;
        let new_norm = normalize_rel_path(new_path)?;
        self.rename_internal(
            &old_norm,
            &new_norm,
            Base::Any,
            Base::Any,
            expected_b3,
            false,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn rename_internal(
        &self,
        old_norm: &str,
        new_norm: &str,
        from_base: Base,
        to_base: Base,
        expected_b3: Option<&str>,
        strict_dest_base: bool,
        dev: Option<&str>,
    ) -> VfsResult<RawStatInfo> {
        let old_dot = to_dotfs_path(old_norm);
        let new_dot = to_dotfs_path(new_norm);
        if within_path(&new_dot, &old_dot) && new_norm != old_norm {
            return Err(VfsError::InvalidInput(
                "cannot move directory into itself".to_owned(),
            ));
        }

        let plan = self
            .prepare_move_plan(
                old_norm,
                new_norm,
                from_base,
                to_base,
                expected_b3,
                strict_dest_base,
            )
            .await?;

        if old_norm == new_norm {
            return self.stat_path(old_norm).await;
        }

        match plan {
            MovePlan::File(entry, dst_existing) => {
                self.execute_file_move(old_norm, new_norm, *entry, *dst_existing, dev)
                    .await
            }
            MovePlan::Dir { children, vdirs } => {
                self.execute_dir_move(old_norm, new_norm, children, vdirs, dev)
                    .await
            }
        }
    }

    async fn prepare_move_plan(
        &self,
        old_norm: &str,
        new_norm: &str,
        from_base: Base,
        to_base: Base,
        expected_b3: Option<&str>,
        strict_dest_base: bool,
    ) -> VfsResult<MovePlan> {
        let st = self.state.read().await;
        let dst_parent = rel_parent(new_norm);
        if !dst_parent.is_empty() {
            if st.entries.contains_key(dst_parent) {
                drop(st);
                return Err(VfsError::NotDirectory(dst_parent.to_owned()));
            }
            if !st.has_dir(dst_parent) {
                drop(st);
                return Err(VfsError::NotFound(dst_parent.to_owned()));
            }
        }

        if let Some(entry) = st.entries.get(old_norm).cloned() {
            if let Some(b3) = expected_b3
                && entry.b3 != b3
            {
                drop(st);
                return Err(VfsError::Conflict(format!(
                    "base hash mismatch on `{old_norm}`"
                )));
            }
            if !from_base.matches(entry.version) {
                drop(st);
                return Err(VfsError::Conflict(entry.version.to_string()));
            }
            if matches!(entry.kind, RawEntryKind::Resource { .. }) {
                drop(st);
                return Err(VfsError::ReadOnly(format!(
                    "resource `{old_norm}` cannot be moved"
                )));
            }
            if st.has_dir(new_norm) && !st.entries.contains_key(new_norm) {
                drop(st);
                return Err(VfsError::InvalidInput(
                    "cannot overwrite directory with file".to_owned(),
                ));
            }
            let dst_existing = st.entries.get(new_norm).cloned();
            if strict_dest_base {
                let dst_ver = dst_existing.as_ref().map_or(0, |e| e.version);
                if !to_base.matches(dst_ver) {
                    drop(st);
                    return Err(VfsError::Conflict(dst_ver.to_string()));
                }
            }
            drop(st);
            return Ok(MovePlan::File(Box::new(entry), Box::new(dst_existing)));
        }

        if st.has_dir(old_norm) {
            let src_ver = st.dir_meta.get(old_norm).map_or(1, |d| d.version);
            if !from_base.matches(src_ver) {
                drop(st);
                return Err(VfsError::Conflict(src_ver.to_string()));
            }
            if st.entries.contains_key(new_norm) {
                drop(st);
                return Err(VfsError::InvalidInput(
                    "cannot overwrite file with directory".to_owned(),
                ));
            }
            if st.has_dir(new_norm) && new_norm != old_norm {
                if !st.is_dir_empty(new_norm) {
                    drop(st);
                    return Err(VfsError::DirectoryNotEmpty(new_norm.to_owned()));
                }
                let dst_ver = st.dir_meta.get(new_norm).map_or(1, |d| d.version);
                if strict_dest_base && !to_base.matches(dst_ver) {
                    drop(st);
                    return Err(VfsError::Conflict(dst_ver.to_string()));
                }
            } else if strict_dest_base && !to_base.matches(0) {
                drop(st);
                return Err(VfsError::Conflict("0".to_owned()));
            }
            let prefix = format!("{old_norm}/");
            let children: Vec<RawEntry> = st
                .entries
                .iter()
                .filter(|(p, _)| p.starts_with(&prefix))
                .map(|(_, e)| e.clone())
                .collect();
            let vdirs: Vec<String> = st
                .virtual_dirs
                .iter()
                .filter(|d| *d == old_norm || d.starts_with(&prefix))
                .cloned()
                .collect();
            drop(st);
            return Ok(MovePlan::Dir { children, vdirs });
        }

        drop(st);
        Err(VfsError::NotFound(old_norm.to_owned()))
    }

    async fn execute_file_move(
        &self,
        old_norm: &str,
        new_norm: &str,
        entry: RawEntry,
        dst_existing: Option<RawEntry>,
        dev: Option<&str>,
    ) -> VfsResult<RawStatInfo> {
        let mut ops = Vec::new();
        if let Some(ref dst) = dst_existing {
            push_overwrite_op(&mut ops, dst, new_norm)?;
        }
        push_move_op(&mut ops, &entry, old_norm, new_norm)?;
        if !ops.is_empty() {
            self.submit_ops(ops).await?;
        }

        let now_sec = now_epoch_sec();
        let old_dot = to_dotfs_path(old_norm);
        let new_dot = to_dotfs_path(new_norm);
        let mut st = self.state.write().await;
        let p_create = st.pending_empty_creates.remove(old_norm);
        let p_trunc = st.pending_truncates.remove(old_norm);
        let cached = st.blob_cache.peek(old_norm);
        let _ = st.apply_remove_entry(old_norm);
        let _ = st.apply_remove_entry(new_norm);
        if p_create {
            st.pending_empty_creates.insert(new_norm.to_owned());
        }
        if p_trunc {
            st.pending_truncates.insert(new_norm.to_owned());
        }
        if let Some(b) = cached {
            st.blob_cache.put(new_norm.to_owned(), b);
        }
        st.ensure_parent_dirs(
            new_norm,
            now_sec,
            &self.raw_event_log,
            &self.root_event_log,
            false,
        );
        let seq = self.push_mv_event(&old_dot, &new_dot, dev);
        let mut moved = entry;
        new_norm.clone_into(&mut moved.path);
        moved.version = seq;
        moved.mtime_sec = now_sec;
        if let RawEntryKind::Record {
            record_id, source, ..
        } = &moved.kind
        {
            st.mem_state.insert_record(*record_id, new_norm, source);
        }
        st.entries.insert(new_norm.to_owned(), moved.clone());
        st.touch_parent_dir(old_norm, now_sec);
        st.touch_parent_dir(new_norm, now_sec);
        st.prune_orphan_dir_meta();
        let stat = st.entry_stat(new_norm, &moved);
        drop(st);
        let _ = self.change_tx.send(seq);
        Ok(stat)
    }

    async fn execute_dir_move(
        &self,
        old_norm: &str,
        new_norm: &str,
        children: Vec<RawEntry>,
        vdirs: Vec<String>,
        dev: Option<&str>,
    ) -> VfsResult<RawStatInfo> {
        let mut ops = Vec::new();
        for c in &children {
            let new_c = rebase_child_path(&c.path, old_norm, new_norm);
            push_move_op(&mut ops, c, &c.path, &new_c)?;
        }
        if !ops.is_empty() {
            self.submit_ops(ops).await?;
        }

        let now_sec = now_epoch_sec();
        let old_dot = to_dotfs_path(old_norm);
        let new_dot = to_dotfs_path(new_norm);
        let mut st = self.state.write().await;
        st.ensure_parent_dirs(
            new_norm,
            now_sec,
            &self.raw_event_log,
            &self.root_event_log,
            false,
        );
        let seq = self.push_mv_event(&old_dot, &new_dot, dev);

        for mut c in children {
            let old_c = c.path.clone();
            let new_c = rebase_child_path(&old_c, old_norm, new_norm);
            let p_create = st.pending_empty_creates.remove(&old_c);
            let p_trunc = st.pending_truncates.remove(&old_c);
            let _ = st.apply_remove_entry(&old_c);
            if p_create {
                st.pending_empty_creates.insert(new_c.clone());
            }
            if p_trunc {
                st.pending_truncates.insert(new_c.clone());
            }
            c.path.clone_from(&new_c);
            c.version = seq;
            c.mtime_sec = now_sec;
            if let RawEntryKind::Record {
                record_id, source, ..
            } = &c.kind
            {
                st.mem_state.insert_record(*record_id, &new_c, source);
            }
            st.entries.insert(new_c, c);
        }

        st.virtual_dirs.remove(new_norm);
        st.dir_meta.remove(new_norm);
        let root_old = st.dir_meta.remove(old_norm);
        for vd in vdirs {
            st.virtual_dirs.remove(&vd);
            let old_meta = if vd == old_norm {
                root_old.clone()
            } else {
                st.dir_meta.remove(&vd)
            };
            let new_vd = if vd == old_norm {
                new_norm.to_owned()
            } else {
                rebase_child_path(&vd, old_norm, new_norm)
            };
            st.virtual_dirs.insert(new_vd.clone());
            st.dir_meta.insert(
                new_vd,
                DirMeta::new(
                    old_meta.as_ref().map_or(0o755, |m| m.mode),
                    seq,
                    now_sec,
                    old_meta.map_or_else(Flags::empty, |m| m.flags),
                ),
            );
        }
        st.dir_meta.entry(new_norm.to_owned()).or_insert_with(|| {
            DirMeta::new(
                root_old.as_ref().map_or(0o755, |m| m.mode),
                seq,
                now_sec,
                root_old.map_or_else(Flags::empty, |m| m.flags),
            )
        });
        st.virtual_dirs.insert(new_norm.to_owned());
        st.touch_parent_dir(old_norm, now_sec);
        st.touch_parent_dir(new_norm, now_sec);
        st.prune_orphan_dir_meta();
        let dir_stat = st.dir_stat(new_norm);
        drop(st);
        let _ = self.change_tx.send(seq);
        Ok(dir_stat)
    }

    /// Update `9p-dotfs` flags on a path (`i` returns `CtlReply::Invalid`).
    ///
    /// # Errors
    /// Returns [`VfsError`] if missing or flags invalid.
    pub async fn set_flags(&self, path: &str, flags: Flags) -> VfsResult<()> {
        let dotfs_path = to_dotfs_path(path);
        match self.dotfs_ctl_flags(&dotfs_path, flags, None).await {
            CtlReply::Ok | CtlReply::OkVersion(_) => Ok(()),
            CtlReply::Missing(m) => Err(VfsError::NotFound(m)),
            CtlReply::Invalid(m) => Err(VfsError::InvalidInput(m)),
            CtlReply::Denied(m) => Err(VfsError::PermissionDenied(m)),
            _ => Err(VfsError::InvalidInput("flags failed".to_owned())),
        }
    }

    /// `9p-dotfs` `mkdir` handler.
    pub async fn dotfs_ctl_mkdir(&self, path: &str, base: Base, dev: Option<&str>) -> CtlReply {
        let Ok(norm) = normalize_rel_path(path) else {
            return CtlReply::Invalid("invalid path".to_owned());
        };
        reply_from_vfs(
            self.mkdir_internal(&norm, base, 0o755, dev)
                .await
                .map(|s| s.version),
        )
    }

    /// `9p-dotfs` `rm` handler.
    pub async fn dotfs_ctl_rm(&self, path: &str, base: Base, dev: Option<&str>) -> CtlReply {
        let Ok(norm) = normalize_rel_path(path) else {
            return CtlReply::Invalid("invalid path".to_owned());
        };
        reply_from_vfs(self.delete_internal(&norm, base, None, false, dev).await)
    }

    /// `9p-dotfs` `rmtree` handler.
    pub async fn dotfs_ctl_rmtree(&self, path: &str, base: Base, dev: Option<&str>) -> CtlReply {
        let Ok(norm) = normalize_rel_path(path) else {
            return CtlReply::Invalid("invalid path".to_owned());
        };
        reply_from_vfs(self.delete_internal(&norm, base, None, true, dev).await)
    }

    /// `9p-dotfs` `mv` handler.
    pub async fn dotfs_ctl_mv(
        &self,
        from: &str,
        to: &str,
        base: Base,
        to_base: Base,
        dev: Option<&str>,
    ) -> CtlReply {
        let Ok(old_norm) = normalize_rel_path(from) else {
            return CtlReply::Invalid("invalid source path".to_owned());
        };
        let Ok(new_norm) = normalize_rel_path(to) else {
            return CtlReply::Invalid("invalid destination path".to_owned());
        };
        reply_from_vfs(
            self.rename_internal(&old_norm, &new_norm, base, to_base, None, true, dev)
                .await
                .map(|s| s.version),
        )
    }

    /// `9p-dotfs` `cp` handler.
    pub async fn dotfs_ctl_cp(
        &self,
        from: &str,
        to: &str,
        to_base: Base,
        dev: Option<&str>,
    ) -> CtlReply {
        let Ok(src_norm) = normalize_rel_path(from) else {
            return CtlReply::Invalid("invalid source path".to_owned());
        };
        let Ok(dst_norm) = normalize_rel_path(to) else {
            return CtlReply::Invalid("invalid destination path".to_owned());
        };
        let (mode, mtime) = {
            let st = self.state.read().await;
            if let Some(entry) = st.entries.get(&src_norm) {
                if let Some(dst_entry) = st.entries.get(&dst_norm) {
                    if !to_base.matches(dst_entry.version) {
                        return CtlReply::Conflict {
                            version: dst_entry.version,
                            msg: None,
                        };
                    }
                } else if st.has_dir(&dst_norm) {
                    return CtlReply::Invalid("cannot overwrite directory with cp".to_owned());
                } else if !to_base.matches(0) {
                    return CtlReply::Conflict {
                        version: 0,
                        msg: None,
                    };
                }
                (entry.mode, entry.mtime_sec)
            } else if st.has_dir(&src_norm) {
                return CtlReply::Invalid("cannot cp a directory".to_owned());
            } else {
                return CtlReply::Missing(src_norm);
            }
        };
        let bytes = match self.read_bytes(&src_norm).await {
            Ok((b, _)) => b,
            Err(VfsError::NotFound(m)) => return CtlReply::Missing(m),
            Err(err) => return CtlReply::Invalid(err.to_string()),
        };
        reply_from_vfs(
            self.commit_file_internal(
                &dst_norm,
                None,
                to_base.explicit(),
                Some(mode),
                Some(mtime),
                dev,
                bytes,
            )
            .await
            .map(|s| s.version),
        )
    }

    /// `9p-dotfs` `flags` handler.
    pub async fn dotfs_ctl_flags(&self, path: &str, flags: Flags, dev: Option<&str>) -> CtlReply {
        if flags.has('i') {
            return CtlReply::Invalid("nested index flag i is not supported".to_owned());
        }
        let Ok(rel) = normalize_dir_path(path) else {
            return CtlReply::Invalid("invalid path".to_owned());
        };
        let mut st = self.state.write().await;
        if let Some(entry) = st.entries.get_mut(&rel) {
            entry.flags = flags.clone();
            let seq = self.push_flags_event(&to_dotfs_path(&rel), &flags, dev);
            if let Some(e) = st.entries.get_mut(&rel) {
                e.version = seq;
            }
            drop(st);
            let _ = self.change_tx.send(seq);
            return CtlReply::OkVersion(seq);
        }
        if st.has_dir(&rel) {
            let mut meta = st.dir_meta_or_init(&rel);
            meta.flags = flags.clone();
            let seq = self.push_flags_event(&to_dotfs_path(&rel), &flags, dev);
            meta.version = seq;
            st.dir_meta.insert(rel, meta);
            drop(st);
            let _ = self.change_tx.send(seq);
            return CtlReply::OkVersion(seq);
        }
        drop(st);
        CtlReply::Missing(rel)
    }

    /// `9p-dotfs` `commit` / `commit-hash` handler.
    #[allow(clippy::too_many_arguments)]
    pub async fn dotfs_ctl_commit_bytes(
        &self,
        data: Bytes,
        _hash: String,
        path: &str,
        base: u64,
        mtime: i64,
        mode: u32,
        dev: Option<&str>,
    ) -> CtlReply {
        let Ok(norm) = normalize_rel_path(path) else {
            return CtlReply::Invalid("invalid commit path".to_owned());
        };
        match self
            .commit_file_internal(&norm, None, Some(base), Some(mode), Some(mtime), dev, data)
            .await
        {
            Ok(stat) => {
                let hash = stat.b3.unwrap_or_else(|| b3_hash(&[]));
                CtlReply::OkVersionHash(stat.version, hash)
            }
            Err(err) => reply_from_vfs(Err(err)),
        }
    }

    /// Build a live [`SyncStatus`] snapshot for `/.mdbase/status`.
    pub async fn status(&self) -> SyncStatus {
        let connected = !self.client.is_closed().await;
        let transport = self.client.transport_label().await;
        let st = self.state.read().await;
        let mut record_count = 0usize;
        let mut file_count = 0usize;
        let mut resource_count = 0usize;
        for entry in st.entries.values() {
            match entry.kind {
                RawEntryKind::Record { .. } => {
                    record_count = record_count.saturating_add(1);
                }
                RawEntryKind::File { .. } | RawEntryKind::PendingCreate => {
                    file_count = file_count.saturating_add(1);
                }
                RawEntryKind::Resource { .. } => {
                    resource_count = resource_count.saturating_add(1);
                }
            }
        }
        SyncStatus {
            connected,
            transport,
            reconnect_count: self.client.reconnect_count(),
            sync_seq: st.sync_state.sync_seq,
            cursor: st.sync_state.cursor.clone(),
            last_sync_epoch_ms: st.last_sync_epoch_ms,
            collection_id: st.collection_id.clone(),
            spec_version: st.spec_version.clone(),
            record_count,
            file_count,
            resource_count,
            error_count: st.diagnostics.errors.len(),
            rejected_count: st.diagnostics.rejected.len(),
            hold_count: st.diagnostics.holds.len(),
            raw_event_seq: self.raw_event_log.current_seq(),
            root_event_seq: self.root_event_log.current_seq(),
        }
    }

    /// Render recorded errors as pretty JSON for `/.mdbase/errors`.
    pub async fn errors_json(&self) -> String {
        let st = self.state.read().await;
        serde_json::to_string_pretty(&st.diagnostics.errors).unwrap_or_else(|_| "[]".to_owned())
    }

    /// List rejected buffers.
    pub async fn list_rejected(&self) -> Vec<RejectedEntry> {
        let st = self.state.read().await;
        st.diagnostics.rejected.values().cloned().collect()
    }

    /// Fetch one rejected buffer by its `safe_name`.
    pub async fn get_rejected(&self, safe_name: &str) -> Option<RejectedEntry> {
        let st = self.state.read().await;
        st.diagnostics.rejected.get(safe_name).cloned()
    }

    /// Remove one rejected buffer by `safe_name`.
    pub async fn remove_rejected(&self, safe_name: &str) -> bool {
        self.state
            .write()
            .await
            .diagnostics
            .rejected
            .remove(safe_name)
            .is_some()
    }

    /// List active conflict/edit holds.
    pub async fn list_holds(&self) -> Vec<HoldEntry> {
        let st = self.state.read().await;
        st.diagnostics.holds.values().cloned().collect()
    }

    /// Fetch one active hold by `safe_name`.
    pub async fn get_hold(&self, safe_name: &str) -> Option<HoldEntry> {
        let st = self.state.read().await;
        st.diagnostics.holds.get(safe_name).cloned()
    }

    /// Release one active hold by `safe_name`.
    pub async fn remove_hold(&self, safe_name: &str) -> bool {
        self.state
            .write()
            .await
            .diagnostics
            .holds
            .remove(safe_name)
            .is_some()
    }

    /// Execute a command written to `/.mdbase/ctl`.
    ///
    /// # Errors
    /// Returns [`VfsError`] if the command is unknown or execution fails.
    pub async fn apply_mdbase_ctl(&self, raw_cmd: &str) -> VfsResult<String> {
        let trimmed = raw_cmd.trim();
        let mut parts = trimmed.split_whitespace();
        let Some(verb) = parts.next() else {
            return Ok("ok\n".to_owned());
        };
        match verb {
            "sync" => {
                let changed = self.sync_once().await?;
                Ok(if changed {
                    "synced (changed)\n"
                } else {
                    "synced\n"
                }
                .to_owned())
            }
            "hydrate" | "refresh" => {
                self.hydrate().await?;
                Ok("hydrated\n".to_owned())
            }
            "reconnect" => {
                self.client
                    .ensure_connected()
                    .await
                    .map_err(VfsError::from_client)?;
                self.sync_once().await?;
                Ok("reconnected\n".to_owned())
            }
            "clear-errors" => {
                self.state.write().await.diagnostics.errors.clear();
                Ok("ok\n".to_owned())
            }
            "clear-rejected" => {
                self.state.write().await.diagnostics.rejected.clear();
                Ok("ok\n".to_owned())
            }
            "release-holds" => {
                self.state.write().await.diagnostics.holds.clear();
                Ok("ok\n".to_owned())
            }
            _ => Err(VfsError::InvalidInput(format!(
                "unknown mdbase ctl command `{verb}`"
            ))),
        }
    }

    fn push_put_event(&self, entry: &mut RawEntry, dev: Option<&str>) -> u64 {
        let dev_owned = dev.map(str::to_owned);
        let raw_idx = entry.to_index_entry(false);
        let root_idx = prefix_index_entry(&raw_idx, "raw");
        let seq = self.raw_event_log.push_with(|seq| {
            let mut idx = raw_idx.clone();
            idx.version = seq;
            EventRecord::Put {
                seq,
                entry: idx,
                dev: dev_owned.clone(),
            }
        });
        entry.version = seq;
        self.root_event_log.push_with(|root_seq| {
            let mut idx = root_idx.clone();
            idx.version = seq;
            EventRecord::Put {
                seq: root_seq,
                entry: idx,
                dev: dev_owned,
            }
        });
        seq
    }

    fn push_del_event(&self, dotfs_path: &str, dev: Option<&str>) -> u64 {
        let dev_owned = dev.map(str::to_owned);
        let root_path = prefix_dotfs_path(dotfs_path, "raw");
        let seq = self.raw_event_log.push_with(|seq| EventRecord::Del {
            seq,
            path: dotfs_path.to_owned(),
            dev: dev_owned.clone(),
        });
        self.root_event_log.push_with(|root_seq| EventRecord::Del {
            seq: root_seq,
            path: root_path,
            dev: dev_owned,
        });
        seq
    }

    fn push_mv_event(&self, old_dot: &str, new_dot: &str, dev: Option<&str>) -> u64 {
        let dev_owned = dev.map(str::to_owned);
        let root_from = prefix_dotfs_path(old_dot, "raw");
        let root_to = prefix_dotfs_path(new_dot, "raw");
        let seq = self.raw_event_log.push_with(|seq| EventRecord::Mv {
            seq,
            from: old_dot.to_owned(),
            to: new_dot.to_owned(),
            dev: dev_owned.clone(),
        });
        self.root_event_log.push_with(|root_seq| EventRecord::Mv {
            seq: root_seq,
            from: root_from,
            to: root_to,
            dev: dev_owned,
        });
        seq
    }

    fn push_flags_event(&self, dotfs_path: &str, flags: &Flags, dev: Option<&str>) -> u64 {
        let dev_owned = dev.map(str::to_owned);
        let root_path = prefix_dotfs_path(dotfs_path, "raw");
        let seq = self.raw_event_log.push_with(|seq| EventRecord::Flags {
            seq,
            path: dotfs_path.to_owned(),
            flags: flags.clone(),
            dev: dev_owned.clone(),
        });
        self.root_event_log
            .push_with(|root_seq| EventRecord::Flags {
                seq: root_seq,
                path: root_path,
                flags: flags.clone(),
                dev: dev_owned,
            });
        seq
    }
}

fn reply_from_vfs(res: VfsResult<u64>) -> CtlReply {
    match res {
        Ok(ver) => CtlReply::OkVersion(ver),
        Err(VfsError::Conflict(v)) => CtlReply::Conflict {
            version: v.parse::<u64>().unwrap_or(0),
            msg: None,
        },
        Err(VfsError::NotFound(m)) => CtlReply::Missing(m),
        Err(VfsError::PermissionDenied(m) | VfsError::ReadOnly(m)) => CtlReply::Denied(m),
        Err(err) => CtlReply::Invalid(err.to_string()),
    }
}

fn build_delete_ops(victim: &Victim, norm: &str) -> VfsResult<Vec<Op>> {
    let mut ops = Vec::new();
    match victim {
        Victim::Pending => {}
        Victim::Record(id, rev) => ops.push(Op::Delete(Delete {
            id: *id,
            base_revision: Some(*rev),
            if_revision: None,
        })),
        Victim::File(id, dig) => ops.push(Op::FileDelete(FileDelete {
            id: *id,
            if_revision: Some(*dig),
            base: Some(*dig),
        })),
        Victim::Dir(children) => {
            for (cpath, centry) in children {
                match &centry.kind {
                    RawEntryKind::PendingCreate => {}
                    RawEntryKind::Resource { .. } => {
                        return Err(VfsError::ReadOnly(format!(
                            "cannot rmtree resource `{cpath}` (inside `{norm}`)"
                        )));
                    }
                    RawEntryKind::Record {
                        remote_id,
                        revision,
                        ..
                    } => ops.push(Op::Delete(Delete {
                        id: *remote_id,
                        base_revision: Some(*revision),
                        if_revision: None,
                    })),
                    RawEntryKind::File {
                        file_id, digest, ..
                    } => ops.push(Op::FileDelete(FileDelete {
                        id: *file_id,
                        if_revision: Some(*digest),
                        base: Some(*digest),
                    })),
                }
            }
        }
    }
    Ok(ops)
}

fn push_overwrite_op(ops: &mut Vec<Op>, dst: &RawEntry, new_norm: &str) -> VfsResult<()> {
    match &dst.kind {
        RawEntryKind::PendingCreate => {}
        RawEntryKind::Resource { .. } => {
            return Err(VfsError::ReadOnly(format!(
                "cannot overwrite resource `{new_norm}`"
            )));
        }
        RawEntryKind::Record {
            remote_id,
            revision,
            ..
        } => ops.push(Op::Delete(Delete {
            id: *remote_id,
            base_revision: Some(*revision),
            if_revision: None,
        })),
        RawEntryKind::File {
            file_id, digest, ..
        } => ops.push(Op::FileDelete(FileDelete {
            id: *file_id,
            if_revision: Some(*digest),
            base: Some(*digest),
        })),
    }
    Ok(())
}

fn push_move_op(
    ops: &mut Vec<Op>,
    entry: &RawEntry,
    old_path: &str,
    new_path: &str,
) -> VfsResult<()> {
    match &entry.kind {
        RawEntryKind::PendingCreate => {}
        RawEntryKind::Resource { .. } => {
            return Err(VfsError::ReadOnly(format!(
                "cannot move resource `{old_path}`"
            )));
        }
        RawEntryKind::Record {
            remote_id,
            revision,
            ..
        } => ops.push(Op::Rename(Rename {
            id: *remote_id,
            from: old_path.to_owned(),
            to: new_path.to_owned(),
            update_refs: true,
            if_revision: Some(*revision),
        })),
        RawEntryKind::File {
            file_id, digest, ..
        } => ops.push(Op::FileMove(FileMove {
            id: *file_id,
            from: old_path.to_owned(),
            to: new_path.to_owned(),
            update_refs: true,
            if_revision: Some(*digest),
        })),
    }
    Ok(())
}

fn check_receipts(receipts: &[Receipt]) -> VfsResult<()> {
    for r in receipts {
        if r.state == ReceiptState::Rejected {
            if let Some(ref p) = r.problem {
                return Err(VfsError::from_problem(&p.code, &p.message));
            }
            return Err(VfsError::Rejected {
                code: "rejected".to_owned(),
                message: "replica rejected operation".to_owned(),
            });
        }
    }
    Ok(())
}

/// Convert `""` -> `"/"` and `"notes/a.md"` -> `"/notes/a.md"`.
#[must_use]
pub fn to_dotfs_path(rel: &str) -> String {
    let trimmed = rel.trim_matches('/');
    if trimmed.is_empty() {
        "/".to_owned()
    } else {
        format!("/{trimmed}")
    }
}

/// Prefix a `"/"`-prefixed dotfs path with `mount` (e.g. `"/"` + `"raw"` -> `"/raw"`).
#[must_use]
pub fn prefix_dotfs_path(dotfs_path: &str, mount: &str) -> String {
    if dotfs_path == "/" {
        format!("/{mount}")
    } else {
        format!("/{mount}{dotfs_path}")
    }
}

/// Clone an [`IndexEntry`] under `/{mount}/...`.
#[must_use]
pub fn prefix_index_entry(entry: &IndexEntry, mount: &str) -> IndexEntry {
    let mut cloned = entry.clone();
    cloned.path = prefix_dotfs_path(&entry.path, mount);
    cloned
}

/// Facet of a markdown/YAML record exposed under `/n/mdbase/records/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordFacet {
    /// Complete raw document bytes (`---...---` + body).
    Source,
    /// Markdown body bytes only (empty for YAML-only `.base` records).
    Body,
    /// Raw YAML frontmatter bytes (without `---` delimiters).
    Frontmatter,
}

fn slice_record_facet<'a>(path: &str, source: &'a str, facet: RecordFacet) -> &'a str {
    match facet {
        RecordFacet::Source => source,
        RecordFacet::Body => {
            if RecordFormat::for_path(path) == RecordFormat::YamlDocument {
                return "";
            }
            let after_bom = source.strip_prefix('\u{feff}').unwrap_or(source);
            let eol_len = if after_bom.starts_with("---\r\n") {
                5
            } else if after_bom.starts_with("---\n") {
                4
            } else {
                return source;
            };
            let rest = after_bom.get(eol_len..).unwrap_or("");
            if let Some(body) = rest.strip_prefix("---\r\n") {
                return body;
            }
            if let Some(body) = rest.strip_prefix("---\n") {
                return body;
            }
            if let Some(pos) = rest.find("\n---\r\n") {
                return rest.get(pos.saturating_add(6)..).unwrap_or("");
            }
            if let Some(pos) = rest.find("\n---\n") {
                return rest.get(pos.saturating_add(5)..).unwrap_or("");
            }
            if rest.ends_with("\n---") || rest == "---" {
                return "";
            }
            source
        }
        RecordFacet::Frontmatter => {
            if RecordFormat::for_path(path) == RecordFormat::YamlDocument {
                return source.strip_prefix('\u{feff}').unwrap_or(source);
            }
            let after_bom = source.strip_prefix('\u{feff}').unwrap_or(source);
            let eol_len = if after_bom.starts_with("---\r\n") {
                5
            } else if after_bom.starts_with("---\n") {
                4
            } else {
                return "";
            };
            let rest = after_bom.get(eol_len..).unwrap_or("");
            if rest.starts_with("---\n") || rest.starts_with("---\r\n") || rest == "---" {
                return "";
            }
            if let Some(pos) = rest.find("\n---\r\n").or_else(|| rest.find("\n---\n")) {
                return rest.get(..pos.saturating_add(1)).unwrap_or("");
            }
            if rest.ends_with("\n---") {
                let trimmed = rest.strip_suffix("---").unwrap_or("");
                return trimmed;
            }
            ""
        }
    }
}

/// Convert a [`CoreValue`] to [`WireValue`].
#[must_use]
pub fn core_value_to_wire(v: &CoreValue) -> WireValue {
    match v {
        CoreValue::Null => WireValue::Null,
        CoreValue::Bool(b) => WireValue::Bool(*b),
        CoreValue::Int(i) => WireValue::Int(*i),
        CoreValue::Float(f) => WireValue::Float(*f),
        CoreValue::Text(s) => WireValue::Text(s.clone()),
        CoreValue::List(items) => WireValue::List(items.iter().map(core_value_to_wire).collect()),
        CoreValue::Map(map) => WireValue::Map(
            map.iter()
                .map(|(k, val)| (k.to_owned(), core_value_to_wire(val)))
                .collect(),
        ),
    }
}

/// Convert a [`WireValue`] to [`CoreValue`].
#[must_use]
pub fn wire_value_to_core(v: &WireValue) -> CoreValue {
    match v {
        WireValue::Null => CoreValue::Null,
        WireValue::Bool(b) => CoreValue::Bool(*b),
        WireValue::Int(i) => CoreValue::Int(*i),
        WireValue::Float(f) => CoreValue::float(*f).unwrap_or(CoreValue::Null),
        WireValue::Text(s) => CoreValue::Text(s.clone()),
        WireValue::List(items) => CoreValue::List(items.iter().map(wire_value_to_core).collect()),
        WireValue::Map(entries) => {
            let mut m = CoreMap::new();
            for (k, val) in entries {
                m.insert(k.clone(), wire_value_to_core(val));
            }
            CoreValue::Map(m)
        }
    }
}

/// Convert a `serde_json::Value` to [`CoreValue`].
#[must_use]
pub fn json_to_core_value(v: &serde_json::Value) -> CoreValue {
    match v {
        serde_json::Value::Null => CoreValue::Null,
        serde_json::Value::Bool(b) => CoreValue::Bool(*b),
        serde_json::Value::Number(n) => n.as_i64().map_or_else(
            || {
                n.as_f64()
                    .and_then(CoreValue::float)
                    .unwrap_or(CoreValue::Null)
            },
            CoreValue::Int,
        ),
        serde_json::Value::String(s) => CoreValue::Text(s.clone()),
        serde_json::Value::Array(arr) => {
            CoreValue::List(arr.iter().map(json_to_core_value).collect())
        }
        serde_json::Value::Object(obj) => {
            let mut m = CoreMap::new();
            for (k, val) in obj {
                m.insert(k.clone(), json_to_core_value(val));
            }
            CoreValue::Map(m)
        }
    }
}

/// Convert a [`CoreValue`] to `serde_json::Value`.
#[must_use]
pub fn core_value_to_json(v: &CoreValue) -> serde_json::Value {
    match v {
        CoreValue::Null => serde_json::Value::Null,
        CoreValue::Bool(b) => serde_json::Value::Bool(*b),
        CoreValue::Int(i) => serde_json::Value::Number((*i).into()),
        CoreValue::Float(f) => serde_json::Number::from_f64(*f)
            .map_or(serde_json::Value::Null, serde_json::Value::Number),
        CoreValue::Text(s) => serde_json::Value::String(s.clone()),
        CoreValue::List(items) => {
            serde_json::Value::Array(items.iter().map(core_value_to_json).collect())
        }
        CoreValue::Map(map) => {
            let mut m = serde_json::Map::new();
            for (k, val) in map.iter() {
                m.insert(k.to_owned(), core_value_to_json(val));
            }
            serde_json::Value::Object(m)
        }
    }
}

/// Convert a [`CoreMap`] to `serde_json::Value`.
#[must_use]
pub fn core_map_to_json(map: &CoreMap) -> serde_json::Value {
    let mut obj = serde_json::Map::new();
    for (k, val) in map.iter() {
        obj.insert(k.to_owned(), core_value_to_json(val));
    }
    serde_json::Value::Object(obj)
}

/// Convert a [`CoreNumber`] to `serde_json::Value`.
#[must_use]
pub fn core_number_to_json(n: CoreNumber) -> serde_json::Value {
    match n {
        CoreNumber::Int(i) => serde_json::Value::Number(i.into()),
        CoreNumber::Float(f) => serde_json::Number::from_f64(f)
            .map_or(serde_json::Value::Null, serde_json::Value::Number),
    }
}

fn rel_parent(rel: &str) -> &str {
    rel.rsplit_once('/').map_or("", |(p, _)| p)
}

/// Normalize a non-empty path relative to the collection root.
///
/// # Errors
/// Returns [`VfsError::InvalidPath`] when the normalized path is empty or invalid.
pub fn normalize_rel_path(path: &str) -> VfsResult<String> {
    let norm = normalize_dir_path(path)?;
    if norm.is_empty() {
        return Err(VfsError::InvalidPath("path cannot be empty".to_owned()));
    }
    Ok(norm)
}

/// Normalize a path relative to `/raw`, allowing `""` for root.
///
/// # Errors
/// Returns [`VfsError::InvalidPath`] on `..`, `.`, null bytes, `.fs` reserved segment,
/// or backslashes.
pub fn normalize_dir_path(path: &str) -> VfsResult<String> {
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg == ".fs" || seg.contains('\0') {
            return Err(VfsError::InvalidPath(path.to_owned()));
        }
        parts.push(seg);
    }
    Ok(parts.join("/"))
}

fn rebase_child_path(child: &str, old_dir: &str, new_dir: &str) -> String {
    let suffix = child
        .strip_prefix(old_dir)
        .and_then(|rest| rest.strip_prefix('/'))
        .unwrap_or(child);
    format!("{new_dir}/{suffix}")
}

fn sanitize_flat_name(path: &str) -> String {
    let cleaned = path.replace(['/', '\\', '\0'], "__");
    if cleaned.is_empty() {
        "root".to_owned()
    } else {
        cleaned
    }
}

fn guess_content_type(path: &str) -> Option<String> {
    let ext = path.rsplit('.').next()?.to_ascii_lowercase();
    let mime = match ext.as_str() {
        "md" | "markdown" => "text/markdown",
        "txt" => "text/plain",
        "json" => "application/json",
        "yaml" | "yml" => "application/yaml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "svg" => "image/svg+xml",
        "pdf" => "application/pdf",
        _ => return None,
    };
    Some(mime.to_owned())
}

const fn ms_to_sec(ms: i64) -> i64 {
    ms / 1000
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn now_epoch_sec() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RemoteRefresh {
    Missing,
    Unchanged,
    Updated,
}

fn coalesce_changes_by_path(changes: Vec<Change>) -> Vec<(String, Change)> {
    let mut out: Vec<(String, Change)> = Vec::with_capacity(changes.len());
    for ev in changes {
        let Ok(norm) = normalize_rel_path(&ev.path) else {
            continue;
        };
        out.retain(|(existing, _)| existing != &norm);
        out.push((norm, ev));
    }
    out
}
