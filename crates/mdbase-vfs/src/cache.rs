use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use mdbase_connect_client::CollectionClient;
use mdbase_connect_client::error::Result;
use mdbase_connect_client::types::{
    B16, B32, Change, ChangeEntity, ChangeKind, DescribeInfo, FileView, Include, RecordTarget,
    RecordView, ResourceView, Value,
};
use tokio::sync::RwLock;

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
    /// Initialize cache, subscribe to live change pushes, and perform initial sync.
    ///
    /// # Errors
    /// Returns an error if describing, listing, or querying the collection fails.
    pub async fn initialize(client: Arc<CollectionClient>) -> Result<Arc<Self>> {
        let cache = Arc::new(Self {
            client: client.clone(),
            inner: RwLock::new(CacheInner::default()),
            view_gen: AtomicU64::new(1),
        });

        // Subscribe to push stream BEFORE hydrating so no push is missed.
        let mut push_rx = client.subscribe_pushes();
        cache.resync().await?;
        let changes_page = client.changes(None, None, true).await?;
        cache.inner.write().await.cursor = Some(changes_page.cursor);

        let weak = Arc::downgrade(&cache);
        tokio::spawn(async move {
            loop {
                match push_rx.recv().await {
                    Ok(push) if push.kind == "changes" => {
                        let Some(cache) = weak.upgrade() else {
                            break;
                        };
                        match mdbase_connect_client::types::ChangesPage::from_cbor(&push.payload) {
                            Ok(page) => {
                                if let Err(e) = cache.apply_changes_page(page).await {
                                    tracing::warn!(error = %e, "failed applying changes push");
                                }
                            }
                            Err(e) => {
                                tracing::warn!(error = %e, "failed decoding changes push");
                            }
                        }
                    }
                    Ok(push) if push.kind == "closed" => break,
                    Ok(_) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        tracing::warn!(skipped = n, "changes broadcast lagged; resyncing");
                        let Some(cache) = weak.upgrade() else {
                            break;
                        };
                        let _ = cache.resync().await;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });

        Ok(cache)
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
                    if let Ok(f) = self.client.get_file(RecordTarget::Id(change.id)).await {
                        self.upsert_file(&f).await;
                    }
                }
                Some(ChangeEntity::Record) | None => {
                    let inc = Include {
                        effective: None,
                        body: None,
                        document: Some(true),
                        diagnostics: None,
                    };
                    if let Ok(r) = self.client.get(RecordTarget::Id(change.id), inc).await {
                        self.upsert_record(&r).await;
                    } else if let Ok(f) = self.client.get_file(RecordTarget::Id(change.id)).await {
                        self.upsert_file(&f).await;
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
