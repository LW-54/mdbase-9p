use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use mdbase_connect_client::CollectionClient;
use mdbase_connect_client::error::Result;
use mdbase_connect_client::types::{
    B16, B32, Change, ChangeEntity, ChangeKind, DescribeInfo, FileView, Include, RecordTarget,
    RecordView, ResourceView, Value,
};
use tokio::sync::RwLock;

/// Default periodic live-sync catch-up and keepalive poll interval.
///
/// Hosted cloud-copy Workers do not receive pushes from the log and hibernate when idle;
/// a lightweight `changes(cursor, watch: true)` heartbeat keeps external edits arriving promptly
/// and detects/recovers disconnected sessions.
pub const DEFAULT_SYNC_POLL_INTERVAL: Duration = Duration::from_secs(5);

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
    pub view_gen: u64,
}

#[derive(Default)]
struct CacheInner {
    describe: Option<DescribeInfo>,
    entries: BTreeMap<String, CachedEntry>,
    by_id: HashMap<B16, String>,
    explicit_dirs: BTreeSet<String>,
    cursor: Option<String>,
}

/// Reactive metadata cache for a connected `mdbase-connect` collection.
pub struct CollectionCache {
    client: Arc<CollectionClient>,
    inner: RwLock<CacheInner>,
    view_gen: AtomicU64,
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
        let cache = Arc::new(Self {
            client: client.clone(),
            inner: RwLock::new(CacheInner::default()),
            view_gen: AtomicU64::new(1),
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

    /// Perform a full snapshot resync of records, files, and resources.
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

        let resources = match self.client.list_all_resources(None, false).await {
            Ok(r) => r,
            Err(e) if e.is_forbidden() || e.code() == Some("unavailable") => Vec::new(),
            Err(e) => return Err(e),
        };

        let mut inner = self.inner.write().await;
        inner.describe = Some(describe);
        inner.entries.clear();
        inner.by_id.clear();

        for rec in records {
            let meta = record_meta_from_view(&rec, 1);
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
            inner
                .entries
                .insert(meta.path.clone(), CachedEntry::Resource(meta));
        }
        drop(inner);

        self.view_gen.fetch_add(1, Ordering::AcqRel);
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
                if let Some(old_path) = inner.by_id.remove(&change.id) {
                    inner.entries.remove(&old_path);
                }
                if let Some(removed) = inner.entries.remove(&change.path) {
                    if let CachedEntry::Record(r) = removed {
                        inner.by_id.remove(&r.id);
                    } else if let CachedEntry::File(f) = removed {
                        inner.by_id.remove(&f.id);
                    }
                }
            }
            ChangeKind::Put => match change.entity {
                Some(ChangeEntity::File) => {
                    match self.client.get_file(RecordTarget::Id(change.id)).await {
                        Ok(f) => self.upsert_file(&f).await,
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
                        Ok(r) => self.upsert_record(&r).await,
                        Err(rec_err) => {
                            match self.client.get_file(RecordTarget::Id(change.id)).await {
                                Ok(f) => self.upsert_file(&f).await,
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
        let mut inner = self.inner.write().await;
        if let Some(old_path) = inner.by_id.insert(view.id, view.path.clone())
            && old_path != view.path
        {
            inner.entries.remove(&old_path);
        }
        let next_ver = match inner.entries.get(&view.path) {
            Some(CachedEntry::Record(prev)) if prev.revision == view.revision => prev.version,
            Some(prev) => prev.version().saturating_add(1),
            None => 1,
        };
        let meta = record_meta_from_view(view, next_ver);
        inner
            .entries
            .insert(view.path.clone(), CachedEntry::Record(meta));
        drop(inner);
        self.view_gen.fetch_add(1, Ordering::AcqRel);
    }

    pub async fn upsert_file(&self, view: &FileView) {
        let mut inner = self.inner.write().await;
        if let Some(old_path) = inner.by_id.insert(view.id, view.path.clone())
            && old_path != view.path
        {
            inner.entries.remove(&old_path);
        }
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
        self.view_gen.fetch_add(1, Ordering::AcqRel);
    }

    pub async fn upsert_resource(&self, view: &ResourceView) {
        let mut inner = self.inner.write().await;
        let next_ver = match inner.entries.get(&view.path) {
            Some(CachedEntry::Resource(prev)) if prev.revision == view.revision => prev.version,
            Some(prev) => prev.version().saturating_add(1),
            None => 1,
        };
        let meta = resource_meta_from_view(view, next_ver);
        inner
            .entries
            .insert(view.path.clone(), CachedEntry::Resource(meta));
        drop(inner);
        self.view_gen.fetch_add(1, Ordering::AcqRel);
    }

    pub async fn remove_path(&self, path: &str, preserve_parent_dir: bool) {
        let mut inner = self.inner.write().await;
        if let Some(removed) = inner.entries.remove(path) {
            match removed {
                CachedEntry::Record(r) => {
                    inner.by_id.remove(&r.id);
                }
                CachedEntry::File(f) => {
                    inner.by_id.remove(&f.id);
                }
                CachedEntry::Resource(_) => {}
            }
        }
        if preserve_parent_dir && let Some((parent, _)) = path.rsplit_once('/') {
            inner.explicit_dirs.insert(parent.to_owned());
        }
        drop(inner);
        self.view_gen.fetch_add(1, Ordering::AcqRel);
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
