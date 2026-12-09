use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use mdbase_connect_client::CollectionClient;
use mdbase_connect_client::error::MdbaseError;
use serde::Serialize;
use tokio::sync::{Mutex, RwLock, broadcast};

use crate::cache::{CollectionCache, VfsEvent};
use crate::error::{Result, VfsError};
use crate::namespace::{Namespace, OpenHandle};
use crate::qid::{Qid, qid_dir, qid_file};
use crate::types::{DirEntry, EntryAttr, OpenFlags, SetAttr};

const MAX_ERRORS: usize = 256;
const MAX_REJECTED: usize = 64;

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticEntry {
    pub seq: u64,
    pub path: String,
    pub op: String,
    pub code: String,
    pub reason: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct RejectedEntry {
    pub name: String,
    pub data: Vec<u8>,
    pub version: u32,
}

/// Shared control state recording write failures and preserving rejected editor buffers.
#[derive(Default)]
pub struct CtlState {
    next_seq: AtomicU64,
    errors: RwLock<VecDeque<DiagnosticEntry>>,
    rejected: RwLock<BTreeMap<String, RejectedEntry>>,
}

impl CtlState {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub async fn record_error(&self, path: &str, op: &str, err: &MdbaseError) {
        let seq = self
            .next_seq
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        let entry = DiagnosticEntry {
            seq,
            path: path.to_owned(),
            op: op.to_owned(),
            code: err.code().unwrap_or("client_error").to_owned(),
            reason: err.reason().map(str::to_owned),
            message: err.to_string(),
        };
        let mut guard = self.errors.write().await;
        if guard.len() >= MAX_ERRORS {
            guard.pop_front();
        }
        guard.push_back(entry);
    }

    pub async fn record_vfs_error(&self, path: &str, op: &str, code: &str, message: &str) {
        let seq = self
            .next_seq
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        let entry = DiagnosticEntry {
            seq,
            path: path.to_owned(),
            op: op.to_owned(),
            code: code.to_owned(),
            reason: None,
            message: message.to_owned(),
        };
        let mut guard = self.errors.write().await;
        if guard.len() >= MAX_ERRORS {
            guard.pop_front();
        }
        guard.push_back(entry);
    }

    pub async fn save_rejected(&self, filename_hint: &str, bytes: Vec<u8>) -> String {
        let seq = self
            .next_seq
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        let sanitized: String = filename_hint
            .chars()
            .map(|c| match c {
                '/' | '\\' | '\0' => '_',
                other => other,
            })
            .collect();
        let name = format!("{seq:06}-{sanitized}");
        let mut guard = self.rejected.write().await;
        while guard.len() >= MAX_REJECTED {
            if let Some(oldest) = guard.keys().next().cloned() {
                guard.remove(&oldest);
            } else {
                break;
            }
        }
        guard.insert(
            name.clone(),
            RejectedEntry {
                name: name.clone(),
                data: bytes,
                version: 1,
            },
        );
        name
    }

    pub async fn errors_text(&self) -> Vec<u8> {
        let guard = self.errors.read().await;
        let items: Vec<DiagnosticEntry> = guard.iter().cloned().collect();
        drop(guard);
        let mut out = String::new();
        for item in &items {
            if let Ok(line) = serde_json::to_string(item) {
                out.push_str(&line);
                out.push('\n');
            }
        }
        out.into_bytes()
    }

    pub async fn list_rejected(&self) -> Vec<RejectedEntry> {
        self.rejected.read().await.values().cloned().collect()
    }

    pub async fn get_rejected(&self, name: &str) -> Option<RejectedEntry> {
        self.rejected.read().await.get(name).cloned()
    }

    pub async fn remove_rejected(&self, name: &str) -> bool {
        self.rejected.write().await.remove(name).is_some()
    }
}

/// Control & diagnostics namespace mounted at `/ctl`.
pub struct CtlNamespace {
    client: Arc<CollectionClient>,
    cache: Arc<CollectionCache>,
    ctl: Arc<CtlState>,
}

impl CtlNamespace {
    #[must_use]
    pub const fn new(
        client: Arc<CollectionClient>,
        cache: Arc<CollectionCache>,
        ctl: Arc<CtlState>,
    ) -> Self {
        Self { client, cache, ctl }
    }

    async fn status_bytes(&self) -> Vec<u8> {
        let counts = self.cache.counts().await;
        let hello = self.client.current_hello().await;
        let sync = self
            .client
            .get_status()
            .await
            .ok()
            .unwrap_or_else(|| hello.status.clone());
        let connected = !self.client.is_closed().await;
        let transport = self.client.transport_label().await;
        let reconnects = self.client.reconnect_count();
        let cursor = self.cache.cursor().await;
        let rejected_count = self.ctl.rejected.read().await.len();
        let error_count = self.ctl.errors.read().await.len();

        let payload = serde_json::json!({
            "collection_id": hello.collection.to_uuid_string(),
            "runtime_version": hello.runtime_version,
            "api_version": [hello.version.major, hello.version.minor],
            "sem": [hello.sem.major, hello.sem.minor],
            "transport": transport,
            "connected": connected,
            "reconnects": reconnects,
            "capabilities": hello.grant.capabilities,
            "sync": {
                "mode": format!("{:?}", sync.mode),
                "connection": format!("{:?}", sync.connection),
                "confirmed_through": sync.confirmed_through,
                "head_known": sync.head_known,
                "pending": sync.pending,
                "holds": sync.holds,
                "unresolved": sync.unresolved,
                "cursor": cursor,
            },
            "cache": {
                "records": counts.records,
                "files": counts.files,
                "resources": counts.resources,
                "empty_dirs": counts.empty_dirs,
                "cached_record_docs": counts.cached_record_docs,
                "cached_resource_texts": counts.cached_resource_texts,
                "cached_file_blobs": counts.cached_file_blobs,
                "cached_file_bytes": counts.cached_file_bytes,
                "hits": counts.cache_hits,
                "misses": counts.cache_misses,
                "view_gen": counts.view_gen,
            },
            "error_count": error_count,
            "rejected_count": rejected_count,
        });
        let mut s = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_owned());
        s.push('\n');
        s.into_bytes()
    }
}

/// Per-open-fid blocking NDJSON stream reader for `/ctl/events`.
pub struct EventStreamReader {
    rx: broadcast::Receiver<VfsEvent>,
    pending: VecDeque<u8>,
}

impl EventStreamReader {
    const fn new(rx: broadcast::Receiver<VfsEvent>) -> Self {
        Self {
            rx,
            pending: VecDeque::new(),
        }
    }

    fn push_event(&mut self, ev: &VfsEvent) {
        if let Ok(mut line) = serde_json::to_string(ev) {
            line.push('\n');
            self.pending.extend(line.into_bytes());
        }
    }

    fn push_lagged(&mut self, skipped: u64) {
        let line = format!("{{\"kind\":\"reset\",\"source\":\"lagged\",\"skipped\":{skipped}}}\n");
        self.pending.extend(line.into_bytes());
    }

    fn drain_up_to(&mut self, count: usize) -> Vec<u8> {
        let n = count.min(self.pending.len());
        self.pending.drain(..n).collect()
    }

    async fn read_next(&mut self, count: usize) -> Vec<u8> {
        if count == 0 {
            return Vec::new();
        }
        if !self.pending.is_empty() {
            return self.drain_up_to(count);
        }

        match self.rx.recv().await {
            Ok(ev) => self.push_event(&ev),
            Err(broadcast::error::RecvError::Lagged(skipped)) => self.push_lagged(skipped),
            Err(broadcast::error::RecvError::Closed) => return Vec::new(),
        }

        // Coalesce any additional already-queued events that fit within `count`.
        while self.pending.len() < count {
            match self.rx.try_recv() {
                Ok(ev) => self.push_event(&ev),
                Err(broadcast::error::TryRecvError::Lagged(skipped)) => {
                    self.push_lagged(skipped);
                }
                Err(
                    broadcast::error::TryRecvError::Empty | broadcast::error::TryRecvError::Closed,
                ) => break,
            }
        }

        self.drain_up_to(count)
    }
}

pub enum CtlOpenState {
    ReadSnapshot { data: Vec<u8> },
    EventStream(Arc<Mutex<EventStreamReader>>),
    RefreshSink,
}

#[async_trait]
impl Namespace for CtlNamespace {
    fn name(&self) -> &'static str {
        "ctl"
    }

    async fn walk_one(&self, rel_dir: &str, child: &str) -> Result<Qid> {
        match (rel_dir, child) {
            ("", "status") => Ok(qid_file("ctl", "status", 0)),
            ("", "errors") => Ok(qid_file("ctl", "errors", 0)),
            ("", "events") => Ok(qid_file("ctl", "events", 0)),
            ("", "refresh") => Ok(qid_file("ctl", "refresh", 0)),
            ("", "rejected") => Ok(qid_dir("ctl", "rejected")),
            ("rejected", name) => {
                let entry = self
                    .ctl
                    .get_rejected(name)
                    .await
                    .ok_or(VfsError::NotFound)?;
                Ok(qid_file("ctl_rej", &entry.name, entry.version))
            }
            _ => Err(VfsError::NotFound),
        }
    }

    async fn getattr(&self, rel_path: &str, open_handle: Option<&OpenHandle>) -> Result<EntryAttr> {
        if let Some(OpenHandle::Ctl(CtlOpenState::ReadSnapshot { data })) = open_handle {
            let qid = match rel_path {
                "status" => qid_file("ctl", "status", 0),
                "errors" => qid_file("ctl", "errors", 0),
                _ => qid_file("ctl_rej", rel_path, 1),
            };
            return Ok(file_attr(
                qid,
                0o444,
                u64::try_from(data.len()).unwrap_or(u64::MAX),
            ));
        }

        match rel_path {
            "" => Ok(dir_attr(qid_dir("ctl", ""))),
            "rejected" => Ok(dir_attr(qid_dir("ctl", "rejected"))),
            "status" => {
                let bytes = self.status_bytes().await;
                Ok(file_attr(
                    qid_file("ctl", "status", 0),
                    0o444,
                    u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                ))
            }
            "errors" => {
                let bytes = self.ctl.errors_text().await;
                Ok(file_attr(
                    qid_file("ctl", "errors", 0),
                    0o444,
                    u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                ))
            }
            "events" => Ok(file_attr(qid_file("ctl", "events", 0), 0o444, 0)),
            "refresh" => Ok(file_attr(qid_file("ctl", "refresh", 0), 0o200, 0)),
            rest => {
                let Some(name) = rest.strip_prefix("rejected/") else {
                    return Err(VfsError::NotFound);
                };
                let entry = self
                    .ctl
                    .get_rejected(name)
                    .await
                    .ok_or(VfsError::NotFound)?;
                Ok(file_attr(
                    qid_file("ctl_rej", &entry.name, entry.version),
                    0o444,
                    u64::try_from(entry.data.len()).unwrap_or(u64::MAX),
                ))
            }
        }
    }

    async fn setattr(
        &self,
        rel_path: &str,
        _open_handle: Option<&mut OpenHandle>,
        attr: SetAttr,
    ) -> Result<()> {
        if rel_path == "refresh" && attr.size.is_some() {
            return Ok(());
        }
        Err(VfsError::ReadOnly)
    }

    async fn readdir(&self, rel_dir: &str) -> Result<Vec<DirEntry>> {
        match rel_dir {
            "" => Ok(vec![
                DirEntry {
                    name: "errors".to_owned(),
                    qid: qid_file("ctl", "errors", 0),
                },
                DirEntry {
                    name: "events".to_owned(),
                    qid: qid_file("ctl", "events", 0),
                },
                DirEntry {
                    name: "refresh".to_owned(),
                    qid: qid_file("ctl", "refresh", 0),
                },
                DirEntry {
                    name: "rejected".to_owned(),
                    qid: qid_dir("ctl", "rejected"),
                },
                DirEntry {
                    name: "status".to_owned(),
                    qid: qid_file("ctl", "status", 0),
                },
            ]),
            "rejected" => Ok(self
                .ctl
                .list_rejected()
                .await
                .into_iter()
                .map(|r| DirEntry {
                    name: r.name.clone(),
                    qid: qid_file("ctl_rej", &r.name, r.version),
                })
                .collect()),
            _ => Err(VfsError::NotDir),
        }
    }

    async fn open(&self, rel_path: &str, flags: OpenFlags) -> Result<(Qid, OpenHandle)> {
        match rel_path {
            "status" => {
                if flags.can_write() {
                    return Err(VfsError::ReadOnly);
                }
                let data = self.status_bytes().await;
                Ok((
                    qid_file("ctl", "status", 0),
                    OpenHandle::Ctl(CtlOpenState::ReadSnapshot { data }),
                ))
            }
            "errors" => {
                if flags.can_write() {
                    return Err(VfsError::ReadOnly);
                }
                let data = self.ctl.errors_text().await;
                Ok((
                    qid_file("ctl", "errors", 0),
                    OpenHandle::Ctl(CtlOpenState::ReadSnapshot { data }),
                ))
            }
            "events" => {
                if flags.can_write() {
                    return Err(VfsError::ReadOnly);
                }
                let reader = EventStreamReader::new(self.cache.subscribe_events());
                Ok((
                    qid_file("ctl", "events", 0),
                    OpenHandle::Ctl(CtlOpenState::EventStream(Arc::new(Mutex::new(reader)))),
                ))
            }
            "refresh" => Ok((
                qid_file("ctl", "refresh", 0),
                OpenHandle::Ctl(CtlOpenState::RefreshSink),
            )),
            rest => {
                let Some(name) = rest.strip_prefix("rejected/") else {
                    return Err(VfsError::NotFound);
                };
                if flags.can_write() {
                    return Err(VfsError::ReadOnly);
                }
                let entry = self
                    .ctl
                    .get_rejected(name)
                    .await
                    .ok_or(VfsError::NotFound)?;
                Ok((
                    qid_file("ctl_rej", &entry.name, entry.version),
                    OpenHandle::Ctl(CtlOpenState::ReadSnapshot { data: entry.data }),
                ))
            }
        }
    }

    async fn read(
        &self,
        _rel_path: &str,
        handle: &OpenHandle,
        offset: u64,
        count: usize,
    ) -> Result<Vec<u8>> {
        match handle {
            OpenHandle::Ctl(CtlOpenState::ReadSnapshot { data }) => {
                let Some(off) = usize::try_from(offset).ok() else {
                    return Ok(Vec::new());
                };
                if off >= data.len() {
                    return Ok(Vec::new());
                }
                let end = off.saturating_add(count).min(data.len());
                Ok(data.get(off..end).unwrap_or_default().to_vec())
            }
            OpenHandle::Ctl(CtlOpenState::EventStream(reader)) => {
                Ok(reader.lock().await.read_next(count).await)
            }
            OpenHandle::Ctl(CtlOpenState::RefreshSink) => Ok(Vec::new()),
            _ => Err(VfsError::InvalidInput("mismatched handle for ctl".into())),
        }
    }

    async fn write(
        &self,
        rel_path: &str,
        handle: &mut OpenHandle,
        _offset: u64,
        data: &[u8],
    ) -> Result<usize> {
        match handle {
            OpenHandle::Ctl(CtlOpenState::RefreshSink) if rel_path == "refresh" => {
                self.cache
                    .resync()
                    .await
                    .map_err(|e| VfsError::Io(e.to_string()))?;
                Ok(data.len())
            }
            _ => Err(VfsError::ReadOnly),
        }
    }

    async fn fsync(&self, _rel_path: &str, _handle: &mut OpenHandle) -> Result<()> {
        Ok(())
    }

    async fn clunk(&self, _rel_path: &str, _handle: OpenHandle) -> Result<()> {
        Ok(())
    }

    async fn unlink(&self, rel_dir: &str, name: &str, is_dir: bool) -> Result<()> {
        if rel_dir == "rejected" && !is_dir {
            if self.ctl.remove_rejected(name).await {
                return Ok(());
            }
            return Err(VfsError::NotFound);
        }
        Err(VfsError::ReadOnly)
    }
}

const fn dir_attr(qid: Qid) -> EntryAttr {
    EntryAttr {
        qid,
        mode: 0o555,
        nlink: 2,
        size: 0,
        atime_ns: 0,
        mtime_ns: 0,
        ctime_ns: 0,
    }
}

const fn file_attr(qid: Qid, mode: u32, size: u64) -> EntryAttr {
    EntryAttr {
        qid,
        mode,
        nlink: 1,
        size,
        atime_ns: 0,
        mtime_ns: 0,
        ctime_ns: 0,
    }
}
