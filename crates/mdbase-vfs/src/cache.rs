use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use mdbase_connect_client::CollectionClient;
use mdbase_connect_client::error::Result;
use mdbase_connect_client::types::{
    B16, B32, Change, ChangeEntity, ChangeKind, DescribeInfo, FileView, Include, RecordTarget,
    RecordView, ResourceView, Value, hex_encode,
};
use serde::Serialize;
use tokio::sync::{RwLock, broadcast};

/// Default periodic live-sync catch-up and keepalive poll interval.
///
/// Hosted cloud-copy Workers do not receive pushes from the log and hibernate when idle;
/// a lightweight `changes(cursor, watch: true)` heartbeat keeps external edits arriving promptly
/// and detects/recovers disconnected sessions.
pub const DEFAULT_SYNC_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// Default maximum memory used by the binary file blob LRU cache (64 MiB).
pub const DEFAULT_BLOB_CACHE_BYTES: usize = 64 * 1024 * 1024;

/// Event classification emitted on `/ctl/events`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VfsEventKind {
    Put,
    Remove,
    Reset,
}

/// One live change notification streamed over `/ctl/events` as newline-delimited JSON.
#[derive(Debug, Clone, Serialize)]
pub struct VfsEvent {
    pub seq: u64,
    pub view_gen: u64,
    pub kind: VfsEventKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entity: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    pub source: &'static str,
}

#[derive(Debug, Clone)]
pub struct RecordMeta {
    pub id: B16,
    pub path: String,
    pub revision: B32,
    pub size: u64,
    pub mtime_ms: Option<i64>,
    pub version: u32,
}

#[derive(Debug, Clone)]
pub struct FileMeta {
    pub id: B16,
    pub path: String,
    pub revision: B32,
    pub size: u64,
    pub mtime_ms: Option<i64>,
    pub version: u32,
}

#[derive(Debug, Clone)]
pub struct ResourceMeta {
    pub path: String,
    pub revision: B32,
    pub size: u64,
    pub version: u32,
}

#[derive(Debug, Clone)]
pub enum CachedEntry {
    Record(RecordMeta),
    File(FileMeta),
    Resource(ResourceMeta),
}

impl CachedEntry {
    #[must_use]
    pub fn path(&self) -> &str {
        match self {
            Self::Record(r) => &r.path,
            Self::File(f) => &f.path,
            Self::Resource(res) => &res.path,
        }
    }

    #[must_use]
    pub const fn size(&self) -> u64 {
        match self {
            Self::Record(r) => r.size,
            Self::File(f) => f.size,
            Self::Resource(res) => res.size,
        }
    }

    #[must_use]
    pub const fn version(&self) -> u32 {
        match self {
            Self::Record(r) => r.version,
            Self::File(f) => f.version,
            Self::Resource(res) => res.version,
        }
    }

    #[must_use]
    pub const fn mtime_ms(&self) -> Option<i64> {
        match self {
            Self::Record(r) => r.mtime_ms,
            Self::File(f) => f.mtime_ms,
            Self::Resource(_) => None,
        }
    }

    #[must_use]
    pub fn qid_key(&self) -> String {
        match self {
            Self::Record(r) => format!("rec:{}", r.id.to_uuid_string()),
            Self::File(f) => format!("file:{}", f.id.to_uuid_string()),
            Self::Resource(res) => format!("res:{}", res.path),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirItemKind {
    Dir,
    Entry,
}

#[derive(Debug, Clone)]
pub struct DirItem {
    pub name: String,
    pub kind: DirItemKind,
    pub entry: Option<CachedEntry>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct CacheCounts {
    pub records: usize,
    pub files: usize,
    pub resources: usize,
    pub empty_dirs: usize,
    pub cached_record_docs: usize,
    pub cached_resource_texts: usize,
    pub cached_file_blobs: usize,
    pub cached_file_bytes: usize,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub view_gen: u64,
}

struct BlobCache {
    entries: HashMap<(B16, B32), Vec<u8>>,
    order: VecDeque<(B16, B32)>,
    total_bytes: usize,
    max_bytes: usize,
}

impl Default for BlobCache {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            total_bytes: 0,
            max_bytes: DEFAULT_BLOB_CACHE_BYTES,
        }
    }
}

impl BlobCache {
    fn get(&mut self, key: (B16, B32)) -> Option<Vec<u8>> {
        let bytes = self.entries.get(&key)?.clone();
        if let Some(pos) = self.order.iter().position(|k| *k == key) {
            self.order.remove(pos);
        }
        self.order.push_back(key);
        Some(bytes)
    }

    fn insert(&mut self, key: (B16, B32), bytes: Vec<u8>) {
        if bytes.len() > self.max_bytes {
            return;
        }
        if let Some(prev) = self.entries.remove(&key) {
            self.total_bytes = self.total_bytes.saturating_sub(prev.len());
            if let Some(pos) = self.order.iter().position(|k| *k == key) {
                self.order.remove(pos);
            }
        }
        while self.total_bytes.saturating_add(bytes.len()) > self.max_bytes {
            let Some(evict_key) = self.order.pop_front() else {
                break;
            };
            if let Some(evicted) = self.entries.remove(&evict_key) {
                self.total_bytes = self.total_bytes.saturating_sub(evicted.len());
            }
        }
        self.total_bytes = self.total_bytes.saturating_add(bytes.len());
        self.entries.insert(key, bytes);
        self.order.push_back(key);
    }

    fn remove_id(&mut self, id: B16) {
        let doomed: Vec<(B16, B32)> = self
            .entries
            .keys()
            .copied()
            .filter(|(entry_id, _)| *entry_id == id)
            .collect();
        for key in doomed {
            if let Some(removed) = self.entries.remove(&key) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.len());
            }
            if let Some(pos) = self.order.iter().position(|k| *k == key) {
                self.order.remove(pos);
            }
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
        self.total_bytes = 0;
    }
}

#[derive(Default)]
struct CacheInner {
    describe: Option<DescribeInfo>,
    entries: BTreeMap<String, CachedEntry>,
    by_id: HashMap<B16, String>,
    explicit_dirs: BTreeSet<String>,
    record_docs: HashMap<B16, (B32, String)>,
    resource_texts: HashMap<String, (B32, String)>,
    blob_cache: BlobCache,
    cursor: Option<String>,
}

/// Reactive metadata & content cache for a connected `mdbase-connect` collection.
pub struct CollectionCache {
    client: Arc<CollectionClient>,
    inner: RwLock<CacheInner>,
    view_gen: AtomicU64,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    event_seq: AtomicU64,
    event_tx: broadcast::Sender<VfsEvent>,
}

impl CollectionCache {
    /// Initialize cache, subscribe to live change pushes, and perform initial sync
    /// using [`DEFAULT_SYNC_POLL_INTERVAL`].
    ///
    /// # Errors
    /// Returns an error if describing, listing, or querying the collection fails.
    pub async fn initialize(client: Arc<CollectionClient>) -> Result<Arc<Self>> {
        Self::initialize_with_poll_interval(client, Some(DEFAULT_SYNC_POLL_INTERVAL)).await
    }

    /// Initialize cache with a custom periodic sync poll interval (`None` disables periodic polling).
    ///
    /// # Errors
    /// Returns an error if describing, listing, or querying the collection fails.
    pub async fn initialize_with_poll_interval(
        client: Arc<CollectionClient>,
        poll_interval: Option<Duration>,
    ) -> Result<Arc<Self>> {
        let (event_tx, _) = broadcast::channel(512);
        let cache = Arc::new(Self {
            client: client.clone(),
            inner: RwLock::new(CacheInner::default()),
            view_gen: AtomicU64::new(1),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            event_seq: AtomicU64::new(0),
            event_tx,
        });

        // Subscribe to push stream and register live watcher BEFORE hydrating so no change is missed.
        let mut push_rx = client.subscribe_pushes();
        let initial_watch = client.changes(None, None, true).await?;
        cache.inner.write().await.cursor = Some(initial_watch.cursor);
        cache.resync().await?;
        // Drain any incremental changes that landed while `resync` was running.
        let _ = cache.poll_changes().await;

        let weak = Arc::downgrade(&cache);
        tokio::spawn(async move {
            let mut ticker = poll_interval.map(|d| {
                let mut iv = tokio::time::interval(d);
                iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                iv
            });
            // Consume the immediate first tick so we wait one full interval before polling.
            if let Some(iv) = ticker.as_mut() {
                iv.tick().await;
            }

            loop {
                tokio::select! {
                    recv = push_rx.recv() => {
                        let Some(cache) = weak.upgrade() else {
                            break;
                        };
                        if !cache.handle_push_recv(recv).await {
                            break;
                        }
                    }
                    () = async {
                        match ticker.as_mut() {
                            Some(iv) => {
                                iv.tick().await;
                            }
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        let Some(cache) = weak.upgrade() else {
                            break;
                        };
                        if !cache.handle_poll_tick().await {
                            break;
                        }
                    }
                }
            }
        });

        Ok(cache)
    }

    async fn handle_push_recv(
        &self,
        recv: std::result::Result<
            mdbase_connect_client::types::ClientPush,
            tokio::sync::broadcast::error::RecvError,
        >,
    ) -> bool {
        match recv {
            Ok(push) if push.kind == "changes" => {
                match mdbase_connect_client::types::ChangesPage::from_cbor(&push.payload) {
                    Ok(page) => {
                        if !page.changes.is_empty() || page.reset {
                            tracing::info!(
                                count = page.changes.len(),
                                reset = page.reset,
                                "received live changes push from mdbase"
                            );
                        }
                        if let Err(e) = self.apply_changes_page(page).await {
                            tracing::warn!(error = %e, "failed applying changes push");
                        }
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "failed decoding changes push");
                    }
                }
                true
            }
            Ok(push) if push.kind == "reconnected" => {
                tracing::info!(
                    "session reconnected; resyncing cache and re-registering live watch"
                );
                if let Err(e) = self.resync_and_rewatch().await {
                    tracing::warn!(error = %e, "failed resyncing after reconnect");
                }
                true
            }
            Ok(push) if push.kind == "closed" || push.kind == "disconnected" => {
                if !self.client.can_reconnect() {
                    tracing::info!(
                        kind = %push.kind,
                        "session ended (no reconnect connector configured)"
                    );
                    return false;
                }
                tracing::warn!(kind = %push.kind, "session disconnected; attempting auto-reconnect");
                if let Err(e) = self.client.ensure_connected().await {
                    tracing::warn!(
                        error = %e,
                        "immediate reconnect failed; will retry on next sync tick"
                    );
                }
                true
            }
            Ok(_) => true,
            Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                tracing::warn!(skipped = n, "changes broadcast lagged; resyncing");
                if let Err(e) = self.resync_and_rewatch().await {
                    tracing::warn!(error = %e, "failed resyncing after lag");
                }
                true
            }
            Err(tokio::sync::broadcast::error::RecvError::Closed) => false,
        }
    }

    async fn handle_poll_tick(&self) -> bool {
        if self.client.is_closed().await {
            if self.client.can_reconnect() {
                if let Err(e) = self.client.ensure_connected().await {
                    tracing::warn!(error = %e, "periodic reconnect attempt failed");
                }
                return true;
            }
            return false;
        }
        if let Err(e) = self.poll_changes().await {
            tracing::debug!(error = %e, "periodic live-sync poll failed");
        }
        true
    }

    /// Perform a full snapshot resync of records, files, and resources (including document & resource text).
    ///
    /// # Errors
    /// Returns an error if backend queries or file/resource listings fail.
    pub async fn resync(&self) -> Result<()> {
        let describe = self.client.describe(false).await?;
        let records = self
            .client
            .query_all(
                Value::Map(Vec::new()),
                Include {
                    effective: None,
                    body: None,
                    document: Some(true),
                    diagnostics: None,
                },
            )
            .await?;

        let files = match self.client.list_all_files(None).await {
            Ok(f) => f,
            Err(e) if e.is_forbidden() => Vec::new(),
            Err(e) => return Err(e),
        };

        let resources = match self.client.list_all_resources(None, true).await {
            Ok(r) => r,
            Err(e) if e.is_forbidden() || e.code() == Some("unavailable") => Vec::new(),
            Err(e) => return Err(e),
        };

        let mut inner = self.inner.write().await;
        inner.describe = Some(describe);
        inner.entries.clear();
        inner.by_id.clear();
        inner.record_docs.clear();
        inner.resource_texts.clear();
        inner.blob_cache.clear();

        for rec in records {
            let meta = record_meta_from_view(&rec, 1);
            if let Some(doc) = rec.document {
                inner.record_docs.insert(meta.id, (meta.revision, doc));
            }
            inner.by_id.insert(meta.id, meta.path.clone());
            inner
                .entries
                .insert(meta.path.clone(), CachedEntry::Record(meta));
        }
        for f in files {
            let meta = file_meta_from_view(&f, 1);
            inner.by_id.insert(meta.id, meta.path.clone());
            inner
                .entries
                .insert(meta.path.clone(), CachedEntry::File(meta));
        }
        for res in resources {
            let meta = resource_meta_from_view(&res, 1);
            if let Some(text) = res.text {
                inner
                    .resource_texts
                    .insert(meta.path.clone(), (meta.revision, text));
            }
            inner
                .entries
                .insert(meta.path.clone(), CachedEntry::Resource(meta));
        }
        drop(inner);

        let prev_gen = self.view_gen.fetch_add(1, Ordering::AcqRel);
        if prev_gen > 1 {
            self.emit_event(VfsEventKind::Reset, None, None, None, "resync");
        }
        Ok(())
    }

    /// Re-register the live changes watcher and resync collection state.
    ///
    /// # Errors
    /// Returns an error if `changes` or `resync` fails.
    pub async fn resync_and_rewatch(&self) -> Result<()> {
        let watch_page = self.client.changes(None, None, true).await?;
        self.inner.write().await.cursor = Some(watch_page.cursor);
        self.resync().await?;
        let _ = self.poll_changes().await;
        Ok(())
    }

    /// Poll incremental changes since the last cursor while keeping `watch: true` active.
    ///
    /// # Errors
    /// Returns an error if the `changes` RPC or change application fails.
    pub async fn poll_changes(&self) -> Result<usize> {
        let cursor = self.inner.read().await.cursor.clone();
        let page = self.client.changes(cursor.as_deref(), None, true).await?;
        let count = page.changes.len();
        if count > 0 || page.reset {
            tracing::info!(
                count,
                reset = page.reset,
                "applied live changes from mdbase sync poll"
            );
            self.apply_changes_page(page).await?;
        } else {
            self.inner.write().await.cursor = Some(page.cursor);
        }
        Ok(count)
    }

    /// Return the latest known change-feed cursor, if initialized.
    pub async fn cursor(&self) -> Option<String> {
        self.inner.read().await.cursor.clone()
    }

    /// Subscribe to live [`VfsEvent`] notifications (backing `/ctl/events`).
    #[must_use]
    pub fn subscribe_events(&self) -> broadcast::Receiver<VfsEvent> {
        self.event_tx.subscribe()
    }

    fn emit_event(
        &self,
        kind: VfsEventKind,
        path: Option<String>,
        entity: Option<&'static str>,
        revision: Option<B32>,
        source: &'static str,
    ) {
        let seq = self
            .event_seq
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        let view_gen = self.view_gen.load(Ordering::Acquire);
        let _ = self.event_tx.send(VfsEvent {
            seq,
            view_gen,
            kind,
            path,
            entity,
            revision: revision.map(|r| hex_encode(&r.0)),
            source,
        });
    }

    /// Look up cached markdown document text matching `(id, expected_rev)`.
    pub async fn get_record_doc(&self, id: B16, expected_rev: B32) -> Option<String> {
        let hit = self
            .inner
            .read()
            .await
            .record_docs
            .get(&id)
            .and_then(|(rev, doc)| (*rev == expected_rev).then(|| doc.clone()));
        if hit.is_some() {
            self.cache_hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.cache_misses.fetch_add(1, Ordering::Relaxed);
        }
        hit
    }

    /// Look up cached resource text matching `(path, expected_rev)`.
    pub async fn get_resource_text(&self, path: &str, expected_rev: B32) -> Option<String> {
        let hit = self
            .inner
            .read()
            .await
            .resource_texts
            .get(path)
            .and_then(|(rev, text)| (*rev == expected_rev).then(|| text.clone()));
        if hit.is_some() {
            self.cache_hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.cache_misses.fetch_add(1, Ordering::Relaxed);
        }
        hit
    }

    /// Look up cached binary file bytes matching `(id, expected_digest)` in the bounded LRU cache.
    pub async fn get_file_bytes(&self, id: B16, expected_digest: B32) -> Option<Vec<u8>> {
        let hit = self
            .inner
            .write()
            .await
            .blob_cache
            .get((id, expected_digest));
        if hit.is_some() {
            self.cache_hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.cache_misses.fetch_add(1, Ordering::Relaxed);
        }
        hit
    }

    /// Insert binary file bytes into the bounded LRU cache.
    pub async fn put_file_bytes(&self, id: B16, digest: B32, bytes: Vec<u8>) {
        self.inner
            .write()
            .await
            .blob_cache
            .insert((id, digest), bytes);
    }

    async fn apply_changes_page(
        &self,
        page: mdbase_connect_client::types::ChangesPage,
    ) -> Result<()> {
        if page.reset {
            self.resync().await?;
            self.inner.write().await.cursor = Some(page.cursor);
            return Ok(());
        }

        for change in page.changes {
            self.apply_single_change(change).await;
        }
        self.inner.write().await.cursor = Some(page.cursor);
        self.view_gen.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    async fn apply_single_change(&self, change: Change) {
        match change.kind {
            ChangeKind::Remove => {
                let mut inner = self.inner.write().await;
                let mut removed_entity: Option<&'static str> = None;
                let mut removed_path = change.path.clone();
                if let Some(old_path) = inner.by_id.remove(&change.id) {
                    removed_path.clone_from(&old_path);
                    if let Some(removed) = inner.entries.remove(&old_path) {
                        removed_entity = Some(entry_entity_label(&removed));
                    }
                }
                if let Some(removed) = inner.entries.remove(&change.path) {
                    removed_entity = Some(entry_entity_label(&removed));
                    if let CachedEntry::Record(r) = removed {
                        inner.by_id.remove(&r.id);
                    } else if let CachedEntry::File(f) = removed {
                        inner.by_id.remove(&f.id);
                    }
                }
                inner.record_docs.remove(&change.id);
                inner.blob_cache.remove_id(change.id);
                inner.resource_texts.remove(&change.path);
                drop(inner);
                self.view_gen.fetch_add(1, Ordering::AcqRel);
                self.emit_event(
                    VfsEventKind::Remove,
                    Some(removed_path),
                    removed_entity,
                    None,
                    "remote",
                );
            }
            ChangeKind::Put => match change.entity {
                Some(ChangeEntity::File) => {
                    match self.client.get_file(RecordTarget::Id(change.id)).await {
                        Ok(f) => self.upsert_file_with_source(&f, "remote").await,
                        Err(e) => {
                            tracing::warn!(
                                path = %change.path,
                                id = %change.id.to_uuid_string(),
                                error = %e,
                                "failed fetching updated file during live sync"
                            );
                        }
                    }
                }
                Some(ChangeEntity::Record) | None => {
                    let inc = Include {
                        effective: None,
                        body: None,
                        document: Some(true),
                        diagnostics: None,
                    };
                    match self.client.get(RecordTarget::Id(change.id), inc).await {
                        Ok(r) => self.upsert_record_with_source(&r, "remote").await,
                        Err(rec_err) => {
                            match self.client.get_file(RecordTarget::Id(change.id)).await {
                                Ok(f) => self.upsert_file_with_source(&f, "remote").await,
                                Err(file_err) => {
                                    tracing::warn!(
                                        path = %change.path,
                                        id = %change.id.to_uuid_string(),
                                        record_error = %rec_err,
                                        file_error = %file_err,
                                        "failed fetching updated entry during live sync"
                                    );
                                }
                            }
                        }
                    }
                }
            },
        }
    }

    pub async fn upsert_record(&self, view: &RecordView) {
        self.upsert_record_with_source(view, "local").await;
    }

    async fn upsert_record_with_source(&self, view: &RecordView, source: &'static str) {
        let mut inner = self.inner.write().await;
        let moved_from = if let Some(old_path) = inner.by_id.insert(view.id, view.path.clone())
            && old_path != view.path
        {
            inner.entries.remove(&old_path);
            Some(old_path)
        } else {
            None
        };
        let changed = !matches!(
            inner.entries.get(&view.path),
            Some(CachedEntry::Record(prev)) if prev.revision == view.revision
        );
        let next_ver = match inner.entries.get(&view.path) {
            Some(CachedEntry::Record(prev)) if prev.revision == view.revision => prev.version,
            Some(prev) => prev.version().saturating_add(1),
            None => 1,
        };
        if let Some(doc) = &view.document {
            inner
                .record_docs
                .insert(view.id, (view.revision, doc.clone()));
        } else if changed {
            inner.record_docs.remove(&view.id);
        }
        let meta = record_meta_from_view(view, next_ver);
        inner
            .entries
            .insert(view.path.clone(), CachedEntry::Record(meta));
        drop(inner);

        if moved_from.is_some() || changed {
            self.view_gen.fetch_add(1, Ordering::AcqRel);
            if let Some(old_path) = moved_from {
                self.emit_event(
                    VfsEventKind::Remove,
                    Some(old_path),
                    Some("record"),
                    None,
                    source,
                );
            }
            self.emit_event(
                VfsEventKind::Put,
                Some(view.path.clone()),
                Some("record"),
                Some(view.revision),
                source,
            );
        }
    }

    pub async fn upsert_file(&self, view: &FileView) {
        self.upsert_file_with_source(view, "local").await;
    }

    async fn upsert_file_with_source(&self, view: &FileView, source: &'static str) {
        let mut inner = self.inner.write().await;
        let moved_from = if let Some(old_path) = inner.by_id.insert(view.id, view.path.clone())
            && old_path != view.path
        {
            inner.entries.remove(&old_path);
            Some(old_path)
        } else {
            None
        };
        let changed = !matches!(
            inner.entries.get(&view.path),
            Some(CachedEntry::File(prev)) if prev.revision == view.digest
        );
        let next_ver = match inner.entries.get(&view.path) {
            Some(CachedEntry::File(prev)) if prev.revision == view.digest => prev.version,
            Some(prev) => prev.version().saturating_add(1),
            None => 1,
        };
        let meta = file_meta_from_view(view, next_ver);
        inner
            .entries
            .insert(view.path.clone(), CachedEntry::File(meta));
        drop(inner);

        if moved_from.is_some() || changed {
            self.view_gen.fetch_add(1, Ordering::AcqRel);
            if let Some(old_path) = moved_from {
                self.emit_event(
                    VfsEventKind::Remove,
                    Some(old_path),
                    Some("file"),
                    None,
                    source,
                );
            }
            self.emit_event(
                VfsEventKind::Put,
                Some(view.path.clone()),
                Some("file"),
                Some(view.digest),
                source,
            );
        }
    }

    pub async fn upsert_resource(&self, view: &ResourceView) {
        let mut inner = self.inner.write().await;
        let changed = !matches!(
            inner.entries.get(&view.path),
            Some(CachedEntry::Resource(prev)) if prev.revision == view.revision
        );
        let next_ver = match inner.entries.get(&view.path) {
            Some(CachedEntry::Resource(prev)) if prev.revision == view.revision => prev.version,
            Some(prev) => prev.version().saturating_add(1),
            None => 1,
        };
        if let Some(text) = &view.text {
            inner
                .resource_texts
                .insert(view.path.clone(), (view.revision, text.clone()));
        } else if changed {
            inner.resource_texts.remove(&view.path);
        }
        let meta = resource_meta_from_view(view, next_ver);
        inner
            .entries
            .insert(view.path.clone(), CachedEntry::Resource(meta));
        drop(inner);

        if changed {
            self.view_gen.fetch_add(1, Ordering::AcqRel);
            self.emit_event(
                VfsEventKind::Put,
                Some(view.path.clone()),
                Some("resource"),
                Some(view.revision),
                "local",
            );
        }
    }

    pub async fn remove_path(&self, path: &str, preserve_parent_dir: bool) {
        let mut inner = self.inner.write().await;
        let mut removed_entity: Option<&'static str> = None;
        if let Some(removed) = inner.entries.remove(path) {
            removed_entity = Some(entry_entity_label(&removed));
            match removed {
                CachedEntry::Record(r) => {
                    inner.by_id.remove(&r.id);
                    inner.record_docs.remove(&r.id);
                }
                CachedEntry::File(f) => {
                    inner.by_id.remove(&f.id);
                    inner.blob_cache.remove_id(f.id);
                }
                CachedEntry::Resource(_) => {
                    inner.resource_texts.remove(path);
                }
            }
        }
        if preserve_parent_dir && let Some((parent, _)) = path.rsplit_once('/') {
            inner.explicit_dirs.insert(parent.to_owned());
        }
        drop(inner);
        self.view_gen.fetch_add(1, Ordering::AcqRel);
        if removed_entity.is_some() {
            self.emit_event(
                VfsEventKind::Remove,
                Some(path.to_owned()),
                removed_entity,
                None,
                "local",
            );
        }
    }

    pub async fn lookup(&self, path: &str) -> Option<CachedEntry> {
        self.inner.read().await.entries.get(path).cloned()
    }

    pub async fn is_dir(&self, path: &str) -> bool {
        if path.is_empty() {
            return true;
        }
        let inner = self.inner.read().await;
        if inner.entries.contains_key(path) {
            return false;
        }
        if inner.explicit_dirs.contains(path) {
            return true;
        }
        let prefix = format!("{path}/");
        inner
            .entries
            .range(prefix.clone()..)
            .next()
            .is_some_and(|(k, _)| k.starts_with(&prefix))
            || inner
                .explicit_dirs
                .range(prefix.clone()..)
                .next()
                .is_some_and(|k| k.starts_with(&prefix))
    }

    pub async fn mkdir(&self, path: &str) -> bool {
        let mut inner = self.inner.write().await;
        if inner.entries.contains_key(path) || inner.explicit_dirs.contains(path) {
            return false;
        }
        let prefix = format!("{path}/");
        if inner
            .entries
            .range(prefix.clone()..)
            .next()
            .is_some_and(|(k, _)| k.starts_with(&prefix))
        {
            return false;
        }
        inner.explicit_dirs.insert(path.to_owned());
        drop(inner);
        self.view_gen.fetch_add(1, Ordering::AcqRel);
        true
    }

    /// Remove an empty explicit directory tracked in the cache.
    ///
    /// # Errors
    /// Returns `"not_empty"` if child entries/subdirs exist, or `"not_found"` if absent.
    pub async fn rmdir(&self, path: &str) -> std::result::Result<(), &'static str> {
        let mut inner = self.inner.write().await;
        let prefix = format!("{path}/");
        let has_entry_child = inner
            .entries
            .range(prefix.clone()..)
            .next()
            .is_some_and(|(k, _)| k.starts_with(&prefix));
        let has_dir_child = inner
            .explicit_dirs
            .range(prefix.clone()..)
            .next()
            .is_some_and(|k| k.starts_with(&prefix));
        if has_entry_child || has_dir_child {
            return Err("not_empty");
        }
        if inner.explicit_dirs.remove(path) {
            if let Some((parent, _)) = path.rsplit_once('/') {
                inner.explicit_dirs.insert(parent.to_owned());
            }
            drop(inner);
            self.view_gen.fetch_add(1, Ordering::AcqRel);
            Ok(())
        } else {
            Err("not_found")
        }
    }

    pub async fn entries_under(&self, dir_prefix: &str) -> Vec<CachedEntry> {
        let inner = self.inner.read().await;
        let prefix = if dir_prefix.is_empty() {
            String::new()
        } else {
            format!("{dir_prefix}/")
        };
        inner
            .entries
            .range(prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&prefix))
            .map(|(_, v)| v.clone())
            .collect()
    }

    pub async fn list_dir(&self, dir: &str) -> Vec<DirItem> {
        let prefix = if dir.is_empty() {
            String::new()
        } else {
            format!("{dir}/")
        };
        let mut items: BTreeMap<String, DirItem> = BTreeMap::new();
        let inner = self.inner.read().await;

        for (path, entry) in inner
            .entries
            .range(prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&prefix))
        {
            let rest = path.strip_prefix(&prefix).unwrap_or(path);
            if let Some((child_dir, _)) = rest.split_once('/') {
                items
                    .entry(child_dir.to_owned())
                    .or_insert_with(|| DirItem {
                        name: child_dir.to_owned(),
                        kind: DirItemKind::Dir,
                        entry: None,
                    });
            } else if !rest.is_empty() {
                items.insert(
                    rest.to_owned(),
                    DirItem {
                        name: rest.to_owned(),
                        kind: DirItemKind::Entry,
                        entry: Some(entry.clone()),
                    },
                );
            }
        }

        for dir_path in inner
            .explicit_dirs
            .range(prefix.clone()..)
            .take_while(|k| k.starts_with(&prefix))
        {
            let rest = dir_path.strip_prefix(&prefix).unwrap_or(dir_path);
            if rest.is_empty() {
                continue;
            }
            let child_name = rest.split('/').next().unwrap_or(rest);
            items
                .entry(child_name.to_owned())
                .or_insert_with(|| DirItem {
                    name: child_name.to_owned(),
                    kind: DirItemKind::Dir,
                    entry: None,
                });
        }
        drop(inner);

        items.into_values().collect()
    }

    pub async fn describe(&self) -> Option<DescribeInfo> {
        self.inner.read().await.describe.clone()
    }

    pub async fn counts(&self) -> CacheCounts {
        let inner = self.inner.read().await;
        let mut counts = CacheCounts {
            empty_dirs: inner.explicit_dirs.len(),
            cached_record_docs: inner.record_docs.len(),
            cached_resource_texts: inner.resource_texts.len(),
            cached_file_blobs: inner.blob_cache.entries.len(),
            cached_file_bytes: inner.blob_cache.total_bytes,
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            cache_misses: self.cache_misses.load(Ordering::Relaxed),
            view_gen: self.view_gen.load(Ordering::Acquire),
            ..Default::default()
        };
        for entry in inner.entries.values() {
            match entry {
                CachedEntry::Record(_) => counts.records = counts.records.saturating_add(1),
                CachedEntry::File(_) => counts.files = counts.files.saturating_add(1),
                CachedEntry::Resource(_) => counts.resources = counts.resources.saturating_add(1),
            }
        }
        drop(inner);
        counts
    }

    #[must_use]
    pub fn view_gen(&self) -> u64 {
        self.view_gen.load(Ordering::Acquire)
    }
}

const fn entry_entity_label(entry: &CachedEntry) -> &'static str {
    match entry {
        CachedEntry::Record(_) => "record",
        CachedEntry::File(_) => "file",
        CachedEntry::Resource(_) => "resource",
    }
}

fn record_meta_from_view(r: &RecordView, version: u32) -> RecordMeta {
    let size = r
        .document
        .as_ref()
        .map_or(0, |d| u64::try_from(d.len()).unwrap_or(u64::MAX));
    RecordMeta {
        id: r.id,
        path: r.path.clone(),
        revision: r.revision,
        size,
        mtime_ms: r.mtime,
        version,
    }
}

fn file_meta_from_view(f: &FileView, version: u32) -> FileMeta {
    FileMeta {
        id: f.id,
        path: f.path.clone(),
        revision: f.digest,
        size: f.size,
        mtime_ms: f.mtime,
        version,
    }
}

fn resource_meta_from_view(res: &ResourceView, version: u32) -> ResourceMeta {
    ResourceMeta {
        path: res.path.clone(),
        revision: res.revision,
        size: res.size,
        version,
    }
}
