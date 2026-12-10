use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::task::JoinHandle;

use crate::dotfs::fsproto::{Base, CtlReply, Flags, IndexEntry, IndexEntryType, compare_paths};
use crate::dotfs::{DotFsBackend, DotFsCaps, EventLog};
use crate::error::Result;

/// One layer in a [`UnionDotFsBackend`].
#[derive(Clone)]
pub struct UnionLayerBackend {
    pub backend: Arc<dyn DotFsBackend>,
    pub writable: bool,
}

/// Synthesizes a single `9p-dotfs` backend across ordered union mount layers.
pub struct UnionDotFsBackend {
    layers: Vec<UnionLayerBackend>,
    caps: DotFsCaps,
    event_log: Arc<EventLog>,
    shared_log: bool,
    forwarders: Vec<JoinHandle<()>>,
}

impl Drop for UnionDotFsBackend {
    fn drop(&mut self) {
        for handle in &self.forwarders {
            handle.abort();
        }
    }
}

impl UnionDotFsBackend {
    /// Build a composite [`DotFsBackend`] over `layers` ordered by union precedence.
    #[must_use]
    pub fn new(layers: Vec<UnionLayerBackend>) -> Self {
        let caps = combine_caps(&layers);
        let shared = layers.first().and_then(|first| {
            let log = first.backend.event_log();
            layers
                .iter()
                .all(|l| Arc::ptr_eq(l.backend.event_log(), log))
                .then(|| Arc::clone(log))
        });
        if let Some(event_log) = shared {
            return Self {
                layers,
                caps,
                event_log,
                shared_log: true,
                forwarders: Vec::new(),
            };
        }

        let event_log = Arc::new(EventLog::default());
        let forwarders = spawn_log_forwarders(&layers, &event_log);
        Self {
            layers,
            caps,
            event_log,
            shared_log: false,
            forwarders,
        }
    }

    async fn owner_layer(&self, path: &str) -> Result<Option<(usize, bool)>> {
        for (idx, layer) in self.layers.iter().enumerate() {
            if let Some(entry) = layer.backend.stat_entry(path).await? {
                return Ok(Some((idx, entry.entry_type == IndexEntryType::Dir)));
            }
        }
        Ok(None)
    }

    fn accepting_layer(&self, path: &str, is_dir: bool) -> Option<usize> {
        self.layers
            .iter()
            .position(|l| l.backend.accepts_path(path, is_dir))
    }

    fn first_writable_layer(&self) -> Option<usize> {
        self.layers.iter().position(|l| l.writable)
    }
}

#[async_trait]
impl DotFsBackend for UnionDotFsBackend {
    fn capabilities(&self) -> DotFsCaps {
        self.caps
    }

    fn event_log(&self) -> &Arc<EventLog> {
        &self.event_log
    }

    async fn snapshot(&self) -> Result<(u64, Vec<IndexEntry>)> {
        for attempt in 0..64_u8 {
            let start_seq = self.event_log.current_seq();
            let mut by_path: BTreeMap<String, IndexEntry> = BTreeMap::new();
            let mut max_seq = start_seq;
            let mut consistent = true;
            for layer in &self.layers {
                let (seq, entries) = layer.backend.snapshot().await?;
                if self.shared_log && seq != start_seq && attempt < 63 {
                    consistent = false;
                    break;
                }
                max_seq = max_seq.max(seq);
                for entry in entries {
                    by_path.entry(entry.path.clone()).or_insert(entry);
                }
            }
            let end_seq = self.event_log.current_seq();
            if !consistent || (end_seq != start_seq && attempt < 63) {
                tokio::task::yield_now().await;
                continue;
            }
            let mut merged: Vec<IndexEntry> = by_path.into_values().collect();
            merged.sort_by(|a, b| compare_paths(&a.path, &b.path));
            let snap_seq = if self.shared_log {
                max_seq
            } else {
                max_seq.max(end_seq)
            };
            return Ok((snap_seq, merged));
        }
        Ok((self.event_log.current_seq(), Vec::new()))
    }

    async fn stat_entry(&self, path: &str) -> Result<Option<IndexEntry>> {
        for layer in &self.layers {
            if let Some(entry) = layer.backend.stat_entry(path).await? {
                return Ok(Some(entry));
            }
        }
        Ok(None)
    }

    fn accepts_path(&self, path: &str, is_dir: bool) -> bool {
        self.layers
            .iter()
            .any(|l| l.backend.accepts_path(path, is_dir))
    }

    async fn ctl_mkdir(&self, path: &str, base: Base, dev: Option<&str>) -> CtlReply {
        let Some(idx) = self.accepting_layer(path, true) else {
            return CtlReply::Invalid(format!("no layer accepts mkdir `{path}`"));
        };
        let Some(layer) = self.layers.get(idx) else {
            return CtlReply::Invalid("layer missing".to_owned());
        };
        if !layer.writable {
            return CtlReply::Denied("mount layer is read-only".to_owned());
        }
        layer.backend.ctl_mkdir(path, base, dev).await
    }

    async fn ctl_rm(&self, path: &str, base: Base, dev: Option<&str>) -> CtlReply {
        let idx = match self.owner_layer(path).await {
            Ok(Some((i, _))) => Some(i),
            Ok(None) => self
                .accepting_layer(path, false)
                .or_else(|| self.first_writable_layer()),
            Err(err) => return CtlReply::Invalid(err.to_string()),
        };
        let Some(layer) = idx.and_then(|i| self.layers.get(i)) else {
            return CtlReply::Missing(path.to_owned());
        };
        if !layer.writable {
            return CtlReply::Denied("mount layer is read-only".to_owned());
        }
        layer.backend.ctl_rm(path, base, dev).await
    }

    async fn ctl_rmtree(&self, path: &str, base: Base, dev: Option<&str>) -> CtlReply {
        let idx = match self.owner_layer(path).await {
            Ok(Some((i, _))) => Some(i),
            Ok(None) => self
                .accepting_layer(path, true)
                .or_else(|| self.first_writable_layer()),
            Err(err) => return CtlReply::Invalid(err.to_string()),
        };
        let Some(layer) = idx.and_then(|i| self.layers.get(i)) else {
            return CtlReply::Missing(path.to_owned());
        };
        if !layer.writable {
            return CtlReply::Denied("mount layer is read-only".to_owned());
        }
        layer.backend.ctl_rmtree(path, base, dev).await
    }

    async fn ctl_mv(
        &self,
        from: &str,
        to: &str,
        base: Base,
        to_base: Base,
        dev: Option<&str>,
    ) -> CtlReply {
        let owner = match self.owner_layer(from).await {
            Ok(v) => v,
            Err(err) => return CtlReply::Invalid(err.to_string()),
        };
        let (src_idx, is_dir) = match owner {
            Some((i, d)) => (Some(i), d),
            None => (
                self.accepting_layer(from, false)
                    .or_else(|| self.first_writable_layer()),
                false,
            ),
        };
        let Some(src_layer) = src_idx.and_then(|i| self.layers.get(i)) else {
            return CtlReply::Missing(from.to_owned());
        };
        if !src_layer.writable {
            return CtlReply::Denied("source mount layer is read-only".to_owned());
        }
        if let Some(dst_idx) = self.accepting_layer(to, is_dir)
            && self.layers.get(dst_idx).is_some_and(|l| !l.writable)
        {
            return CtlReply::Denied("destination mount layer is read-only".to_owned());
        }
        src_layer.backend.ctl_mv(from, to, base, to_base, dev).await
    }

    async fn ctl_cp(&self, from: &str, to: &str, to_base: Base, dev: Option<&str>) -> CtlReply {
        let src_owner = match self.owner_layer(from).await {
            Ok(Some((i, _))) => Some(i),
            Ok(None) => return CtlReply::Missing(from.to_owned()),
            Err(err) => return CtlReply::Invalid(err.to_string()),
        };
        let Some(src_layer) = src_owner.and_then(|i| self.layers.get(i)) else {
            return CtlReply::Missing(from.to_owned());
        };
        let Some(dst_idx) = self.accepting_layer(to, false) else {
            return CtlReply::Invalid(format!("no layer accepts `{to}`"));
        };
        let Some(dst_layer) = self.layers.get(dst_idx) else {
            return CtlReply::Invalid("destination layer missing".to_owned());
        };
        if !dst_layer.writable {
            return CtlReply::Denied("destination mount layer is read-only".to_owned());
        }
        if src_owner == Some(dst_idx) {
            return dst_layer.backend.ctl_cp(from, to, to_base, dev).await;
        }
        let Ok(Some(src_entry)) = src_layer.backend.stat_entry(from).await else {
            return CtlReply::Missing(from.to_owned());
        };
        if src_entry.entry_type != IndexEntryType::File {
            return CtlReply::Invalid("cannot cp a directory".to_owned());
        }
        let Some(src_hash) = src_entry.hash else {
            return CtlReply::Invalid("source entry has no hash".to_owned());
        };
        let Some(data) = src_layer.backend.ctl_lookup_hash(&src_hash).await else {
            return CtlReply::Invalid("source blob unavailable for cross-layer cp".to_owned());
        };
        let base_ver = match to_base {
            Base::Any => dst_layer
                .backend
                .stat_entry(to)
                .await
                .ok()
                .flatten()
                .map_or(0, |e| e.version),
            Base::At(v) => v,
        };
        dst_layer
            .backend
            .ctl_commit_bytes(
                data,
                src_hash,
                to,
                base_ver,
                src_entry.mtime,
                src_entry.mode,
                dev,
            )
            .await
    }

    async fn ctl_flags(&self, path: &str, flags: Flags, dev: Option<&str>) -> CtlReply {
        let idx = match self.owner_layer(path).await {
            Ok(Some((i, _))) => Some(i),
            Ok(None) => return CtlReply::Missing(path.to_owned()),
            Err(err) => return CtlReply::Invalid(err.to_string()),
        };
        let Some(layer) = idx.and_then(|i| self.layers.get(i)) else {
            return CtlReply::Missing(path.to_owned());
        };
        if !layer.writable {
            return CtlReply::Denied("mount layer is read-only".to_owned());
        }
        layer.backend.ctl_flags(path, flags, dev).await
    }

    async fn ctl_commit_bytes(
        &self,
        data: Bytes,
        hash: String,
        path: &str,
        base: u64,
        mtime: i64,
        mode: u32,
        dev: Option<&str>,
    ) -> CtlReply {
        let Some(idx) = self.accepting_layer(path, false) else {
            return CtlReply::Invalid(format!("no layer accepts `{path}`"));
        };
        let Some(layer) = self.layers.get(idx) else {
            return CtlReply::Invalid("layer missing".to_owned());
        };
        if !layer.writable {
            return CtlReply::Denied("mount layer is read-only".to_owned());
        }
        layer
            .backend
            .ctl_commit_bytes(data, hash, path, base, mtime, mode, dev)
            .await
    }

    async fn ctl_lookup_hash(&self, hash: &str) -> Option<Bytes> {
        for layer in &self.layers {
            if let Some(bytes) = layer.backend.ctl_lookup_hash(hash).await {
                return Some(bytes);
            }
        }
        None
    }
}

fn combine_caps(layers: &[UnionLayerBackend]) -> DotFsCaps {
    if layers.iter().any(|l| l.writable) {
        DotFsCaps::full_sync()
    } else {
        DotFsCaps::watchable_readonly()
    }
}

fn spawn_log_forwarders(
    layers: &[UnionLayerBackend],
    target: &Arc<EventLog>,
) -> Vec<JoinHandle<()>> {
    if tokio::runtime::Handle::try_current().is_err() {
        return Vec::new();
    }
    let mut handles = Vec::new();
    for layer in layers {
        let src = Arc::clone(layer.backend.event_log());
        let dst = Arc::clone(target);
        handles.push(tokio::spawn(async move {
            let mut cursor = src.current_seq();
            loop {
                src.notified().await;
                let (latest, _, records) = src.read_since(cursor);
                for ev in records {
                    let reseq = rebase_event_seq(ev, &dst);
                    cursor = cursor.max(reseq);
                }
                cursor = cursor.max(latest);
            }
        }));
    }
    handles
}

fn rebase_event_seq(ev: crate::dotfs::EventRecord, dst: &EventLog) -> u64 {
    let orig_seq = ev.seq();
    let _ = dst.push_with(move |seq| ev.with_seq(seq));
    orig_seq
}

/// Filters and rebases a parent [`DotFsBackend`] down to a slash-separated subtree prefix.
pub struct SubtreeDotFsBackend {
    inner: Arc<dyn DotFsBackend>,
    prefix_dot: String,
    event_log: Arc<EventLog>,
    forwarder: Option<JoinHandle<()>>,
}

impl Drop for SubtreeDotFsBackend {
    fn drop(&mut self) {
        if let Some(h) = &self.forwarder {
            h.abort();
        }
    }
}

impl SubtreeDotFsBackend {
    /// Construct a scoped backend exposing entries under `prefix` (e.g., `["records", "source"]`).
    #[must_use]
    pub fn new(inner: Arc<dyn DotFsBackend>, prefix: &[String]) -> Self {
        let prefix_dot = if prefix.is_empty() {
            "/".to_owned()
        } else {
            format!("/{}", prefix.join("/"))
        };
        if prefix_dot == "/" {
            let log = Arc::clone(inner.event_log());
            return Self {
                inner,
                prefix_dot,
                event_log: log,
                forwarder: None,
            };
        }
        let src_log = Arc::clone(inner.event_log());
        let event_log = Arc::new(EventLog::default());
        let forwarder = if tokio::runtime::Handle::try_current().is_ok() {
            let dst = Arc::clone(&event_log);
            let pfx = prefix_dot.clone();
            Some(tokio::spawn(async move {
                let mut cursor = src_log.current_seq();
                loop {
                    src_log.notified().await;
                    let (latest, _, records) = src_log.read_since(cursor);
                    for ev in records {
                        cursor = cursor.max(ev.seq());
                        if let Some(rebased) = rebase_event_record(ev, &pfx) {
                            let _ = dst.push_with(move |seq| rebased.with_seq(seq));
                        }
                    }
                    cursor = cursor.max(latest);
                }
            }))
        } else {
            None
        };
        Self {
            inner,
            prefix_dot,
            event_log,
            forwarder,
        }
    }

    fn to_inner_path(&self, rel: &str) -> String {
        if self.prefix_dot == "/" {
            return rel.to_owned();
        }
        if rel == "/" {
            self.prefix_dot.clone()
        } else {
            format!("{}{rel}", self.prefix_dot)
        }
    }

    fn to_outer_path(&self, inner: &str) -> Option<String> {
        if self.prefix_dot == "/" {
            return Some(inner.to_owned());
        }
        if inner == self.prefix_dot {
            return Some("/".to_owned());
        }
        inner
            .strip_prefix(&self.prefix_dot)
            .filter(|rest| rest.starts_with('/'))
            .map(ToOwned::to_owned)
    }
}

#[async_trait]
impl DotFsBackend for SubtreeDotFsBackend {
    fn capabilities(&self) -> DotFsCaps {
        self.inner.capabilities()
    }

    fn event_log(&self) -> &Arc<EventLog> {
        &self.event_log
    }

    async fn snapshot(&self) -> Result<(u64, Vec<IndexEntry>)> {
        let (seq, all) = self.inner.snapshot().await?;
        let mut out = Vec::new();
        for mut entry in all {
            if let Some(outer) = self.to_outer_path(&entry.path) {
                entry.path = outer;
                out.push(entry);
            }
        }
        Ok((seq, out))
    }

    async fn stat_entry(&self, path: &str) -> Result<Option<IndexEntry>> {
        let inner_p = self.to_inner_path(path);
        let Some(mut entry) = self.inner.stat_entry(&inner_p).await? else {
            return Ok(None);
        };
        if let Some(outer) = self.to_outer_path(&entry.path) {
            entry.path = outer;
            Ok(Some(entry))
        } else {
            Ok(None)
        }
    }

    fn accepts_path(&self, path: &str, is_dir: bool) -> bool {
        self.inner.accepts_path(&self.to_inner_path(path), is_dir)
    }

    async fn ctl_mkdir(&self, path: &str, base: Base, dev: Option<&str>) -> CtlReply {
        self.inner
            .ctl_mkdir(&self.to_inner_path(path), base, dev)
            .await
    }

    async fn ctl_rm(&self, path: &str, base: Base, dev: Option<&str>) -> CtlReply {
        self.inner
            .ctl_rm(&self.to_inner_path(path), base, dev)
            .await
    }

    async fn ctl_rmtree(&self, path: &str, base: Base, dev: Option<&str>) -> CtlReply {
        self.inner
            .ctl_rmtree(&self.to_inner_path(path), base, dev)
            .await
    }

    async fn ctl_mv(
        &self,
        from: &str,
        to: &str,
        base: Base,
        to_base: Base,
        dev: Option<&str>,
    ) -> CtlReply {
        self.inner
            .ctl_mv(
                &self.to_inner_path(from),
                &self.to_inner_path(to),
                base,
                to_base,
                dev,
            )
            .await
    }

    async fn ctl_cp(&self, from: &str, to: &str, to_base: Base, dev: Option<&str>) -> CtlReply {
        self.inner
            .ctl_cp(
                &self.to_inner_path(from),
                &self.to_inner_path(to),
                to_base,
                dev,
            )
            .await
    }

    async fn ctl_flags(&self, path: &str, flags: Flags, dev: Option<&str>) -> CtlReply {
        self.inner
            .ctl_flags(&self.to_inner_path(path), flags, dev)
            .await
    }

    async fn ctl_commit_bytes(
        &self,
        data: Bytes,
        hash: String,
        path: &str,
        base: u64,
        mtime: i64,
        mode: u32,
        dev: Option<&str>,
    ) -> CtlReply {
        self.inner
            .ctl_commit_bytes(
                data,
                hash,
                &self.to_inner_path(path),
                base,
                mtime,
                mode,
                dev,
            )
            .await
    }

    async fn ctl_lookup_hash(&self, hash: &str) -> Option<Bytes> {
        self.inner.ctl_lookup_hash(hash).await
    }
}

fn rebase_event_record(
    ev: crate::dotfs::EventRecord,
    prefix: &str,
) -> Option<crate::dotfs::EventRecord> {
    let strip = |p: &str| -> Option<String> {
        if p == prefix {
            Some("/".to_owned())
        } else {
            p.strip_prefix(prefix)
                .filter(|r| r.starts_with('/'))
                .map(ToOwned::to_owned)
        }
    };
    match ev {
        crate::dotfs::EventRecord::Put {
            seq,
            mut entry,
            dev,
        } => {
            entry.path = strip(&entry.path)?;
            Some(crate::dotfs::EventRecord::Put { seq, entry, dev })
        }
        crate::dotfs::EventRecord::Del { seq, path, dev } => Some(crate::dotfs::EventRecord::Del {
            seq,
            path: strip(&path)?,
            dev,
        }),
        crate::dotfs::EventRecord::Mv { seq, from, to, dev } => {
            Some(crate::dotfs::EventRecord::Mv {
                seq,
                from: strip(&from)?,
                to: strip(&to)?,
                dev,
            })
        }
        crate::dotfs::EventRecord::Flags {
            seq,
            path,
            flags,
            dev,
        } => Some(crate::dotfs::EventRecord::Flags {
            seq,
            path: strip(&path)?,
            flags,
            dev,
        }),
        other => Some(other),
    }
}
