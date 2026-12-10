use std::any::Any;
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex as StdMutex};

use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::{Mutex, Notify, RwLock};

use crate::dotfs::fsproto::{
    Base, CtlCommand, CtlReply, EventRecord, Flags, IndexEntry, b3_hash, check_hash, check_path,
    check_stage_name, has_fs_component, needs_escape, unescape_path,
};
use crate::error::{Errno, Error, Result};
use crate::service::{Fid, Service, validate_open_dir, walk_steps};
use crate::types::{DMTMP, OpenFlags, Qid, Stat, StatChanges, is_valid_component, qid_path};

const DEFAULT_EVENT_LOG_CAPACITY: usize = 65_536;
const MAX_STAGE_FILE_BYTES: usize = 64 * 1024 * 1024;

/// Capabilities advertised by a [`DotFsBackend`] using bitflags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DotFsCaps(u16);

impl DotFsCaps {
    const HAS_INDEX: u16 = 1 << 0;
    const HAS_EVENTS: u16 = 1 << 1;
    const HAS_CTL: u16 = 1 << 2;
    const HAS_STAGE: u16 = 1 << 3;
    const CAN_MKDIR: u16 = 1 << 4;
    const CAN_RM: u16 = 1 << 5;
    const CAN_RMTREE: u16 = 1 << 6;
    const CAN_MV: u16 = 1 << 7;
    const CAN_CP: u16 = 1 << 8;
    const CAN_FLAGS: u16 = 1 << 9;

    /// Full `Sync` profile (`index`, `events`, `ctl`, `stage/` + all 12 commands).
    #[must_use]
    pub const fn full_sync() -> Self {
        Self(
            Self::HAS_INDEX
                | Self::HAS_EVENTS
                | Self::HAS_CTL
                | Self::HAS_STAGE
                | Self::CAN_MKDIR
                | Self::CAN_RM
                | Self::CAN_RMTREE
                | Self::CAN_MV
                | Self::CAN_CP
                | Self::CAN_FLAGS,
        )
    }

    /// Watchable profile without staged commit (`index`, `events`, read/stat `ctl`).
    #[must_use]
    pub const fn watchable_readonly() -> Self {
        Self(Self::HAS_INDEX | Self::HAS_EVENTS | Self::HAS_CTL)
    }

    #[must_use]
    pub const fn has_index(self) -> bool {
        (self.0 & Self::HAS_INDEX) != 0
    }

    #[must_use]
    pub const fn has_events(self) -> bool {
        (self.0 & Self::HAS_EVENTS) != 0
    }

    #[must_use]
    pub const fn has_ctl(self) -> bool {
        (self.0 & Self::HAS_CTL) != 0
    }

    #[must_use]
    pub const fn has_stage(self) -> bool {
        (self.0 & Self::HAS_STAGE) != 0
    }

    #[must_use]
    pub const fn can_mkdir(self) -> bool {
        (self.0 & Self::CAN_MKDIR) != 0
    }

    #[must_use]
    pub const fn can_rm(self) -> bool {
        (self.0 & Self::CAN_RM) != 0
    }

    #[must_use]
    pub const fn can_rmtree(self) -> bool {
        (self.0 & Self::CAN_RMTREE) != 0
    }

    #[must_use]
    pub const fn can_mv(self) -> bool {
        (self.0 & Self::CAN_MV) != 0
    }

    #[must_use]
    pub const fn can_cp(self) -> bool {
        (self.0 & Self::CAN_CP) != 0
    }

    #[must_use]
    pub const fn can_flags(self) -> bool {
        (self.0 & Self::CAN_FLAGS) != 0
    }

    #[must_use]
    pub fn advertised_commands(self) -> Vec<&'static str> {
        if !self.has_ctl() {
            return Vec::new();
        }
        let mut out = vec!["caps", "hello", "stat"];
        if self.can_mkdir() {
            out.push("mkdir");
        }
        if self.can_rm() {
            out.push("rm");
        }
        if self.can_rmtree() {
            out.push("rmtree");
        }
        if self.can_mv() {
            out.push("mv");
        }
        if self.can_cp() && self.has_stage() {
            out.push("cp");
        }
        if self.can_flags() {
            out.push("flags");
        }
        if self.has_stage() {
            out.push("commit");
            out.push("commit-hash");
            out.push("abort");
        }
        out
    }
}

#[derive(Debug)]
struct EventLogInner {
    seq: u64,
    trim_floor: u64,
    capacity: usize,
    events: VecDeque<EventRecord>,
}

/// Bounded sequence-numbered ring buffer + wakeup notifier backing `/.fs/events`.
pub struct EventLog {
    inner: StdMutex<EventLogInner>,
    notify: Notify,
}

impl Default for EventLog {
    fn default() -> Self {
        Self::new(DEFAULT_EVENT_LOG_CAPACITY)
    }
}

impl EventLog {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: StdMutex::new(EventLogInner {
                seq: 0,
                trim_floor: 0,
                capacity: capacity.max(16),
                events: VecDeque::new(),
            }),
            notify: Notify::new(),
        }
    }

    #[must_use]
    pub fn current_seq(&self) -> u64 {
        self.inner.lock().map_or(0, |g| g.seq)
    }

    /// Allocate the next sequence number and append an event produced by `make_event`.
    pub fn push_with<F>(&self, make_event: F) -> u64
    where
        F: FnOnce(u64) -> EventRecord,
    {
        let seq = {
            let Ok(mut g) = self.inner.lock() else {
                return 0;
            };
            g.seq = g.seq.saturating_add(1);
            let seq = g.seq;
            let rec = make_event(seq);
            if g.events.len() >= g.capacity
                && let Some(evicted) = g.events.pop_front()
            {
                g.trim_floor = g.trim_floor.max(evicted.seq());
            }
            g.events.push_back(rec);
            seq
        };
        self.notify.notify_waiters();
        seq
    }

    /// Trim retained events up through `seq` (useful for tests exercising `reset`).
    pub fn trim_to(&self, seq: u64) {
        let Ok(mut g) = self.inner.lock() else {
            return;
        };
        let target = seq.min(g.seq);
        if target > g.trim_floor {
            g.trim_floor = target;
        }
        while let Some(front) = g.events.front() {
            if front.seq() <= target {
                g.events.pop_front();
            } else {
                break;
            }
        }
        drop(g);
        self.notify.notify_waiters();
    }

    /// Return `(current_seq, trim_floor, events_after_cursor)` atomically.
    #[must_use]
    pub fn read_since(&self, cursor: u64) -> (u64, u64, Vec<EventRecord>) {
        let Ok(g) = self.inner.lock() else {
            return (0, 0, Vec::new());
        };
        let matching = g
            .events
            .iter()
            .filter(|ev| ev.seq() > cursor)
            .cloned()
            .collect();
        (g.seq, g.trim_floor, matching)
    }

    pub fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }
}

/// In-memory stage store for `/.fs/stage/<name>`, isolated per attaching user.
#[derive(Default)]
pub struct StageStore {
    files: RwLock<BTreeMap<(String, String), Bytes>>,
}

impl StageStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn list(&self, user: &str) -> Vec<(String, u64)> {
        self.files
            .read()
            .await
            .iter()
            .filter(|((u, _), _)| u == user)
            .map(|((_, k), v)| (k.clone(), u64::try_from(v.len()).unwrap_or(u64::MAX)))
            .collect()
    }

    pub async fn get(&self, user: &str, name: &str) -> Option<Bytes> {
        self.files
            .read()
            .await
            .get(&(user.to_owned(), name.to_owned()))
            .cloned()
    }

    /// Create or truncate/open a staged buffer scoped to `user`.
    ///
    /// # Errors
    /// Returns `Einval` on invalid stage names or `Eexist` if `excl` is set on existing stage.
    pub async fn create(&self, user: &str, name: &str, trunc: bool, excl: bool) -> Result<()> {
        check_stage_name(name).map_err(Error::invalid)?;
        let key = (user.to_owned(), name.to_owned());
        let mut guard = self.files.write().await;
        if excl && guard.contains_key(&key) {
            return Err(Error::exists(format!("stage {name:?} already exists")));
        }
        if trunc || !guard.contains_key(&key) {
            guard.insert(key, Bytes::new());
        }
        drop(guard);
        Ok(())
    }

    /// Write `data` at `offset` into a stage file owned by `user`.
    ///
    /// # Errors
    /// Returns an error if the stage file is missing or exceeds size bounds.
    pub async fn write(&self, user: &str, name: &str, offset: u64, data: &[u8]) -> Result<u32> {
        let off = usize::try_from(offset).map_err(|_| Error::invalid("offset overflow"))?;
        let end = off
            .checked_add(data.len())
            .ok_or_else(|| Error::invalid("write length overflow"))?;
        if end > MAX_STAGE_FILE_BYTES {
            return Err(Error::new(
                Errno::Enospc,
                "staged file exceeds 64 MiB limit",
            ));
        }
        let key = (user.to_owned(), name.to_owned());
        let mut guard = self.files.write().await;
        let slot = guard
            .get_mut(&key)
            .ok_or_else(|| Error::not_found(format!("missing stage {name:?}")))?;
        let mut buf = slot.to_vec();
        if end > buf.len() {
            buf.resize(end, 0);
        }
        let slice = buf
            .get_mut(off..end)
            .ok_or_else(|| Error::io("stage slice bounds error"))?;
        slice.copy_from_slice(data);
        *slot = Bytes::from(buf);
        drop(guard);
        u32::try_from(data.len()).map_err(|_| Error::invalid("write count overflow"))
    }

    /// Set length of a stage buffer owned by `user`.
    ///
    /// # Errors
    /// Returns `Enoent` if absent or `Einval` on overflow.
    pub async fn set_len(&self, user: &str, name: &str, new_len: u64) -> Result<()> {
        let target = usize::try_from(new_len).map_err(|_| Error::invalid("size overflow"))?;
        if target > MAX_STAGE_FILE_BYTES {
            return Err(Error::new(
                Errno::Enospc,
                "staged file exceeds 64 MiB limit",
            ));
        }
        let key = (user.to_owned(), name.to_owned());
        let mut guard = self.files.write().await;
        let slot = guard
            .get_mut(&key)
            .ok_or_else(|| Error::not_found(format!("missing stage {name:?}")))?;
        let mut buf = slot.to_vec();
        buf.resize(target, 0);
        *slot = Bytes::from(buf);
        drop(guard);
        Ok(())
    }

    pub async fn take(&self, user: &str, name: &str) -> Option<Bytes> {
        self.files
            .write()
            .await
            .remove(&(user.to_owned(), name.to_owned()))
    }

    pub async fn remove(&self, user: &str, name: &str) -> bool {
        self.files
            .write()
            .await
            .remove(&(user.to_owned(), name.to_owned()))
            .is_some()
    }
}

/// Backend contract connecting a concrete filesystem scope to `/.fs/`.
#[async_trait]
pub trait DotFsBackend: Send + Sync + 'static {
    fn capabilities(&self) -> DotFsCaps;
    fn event_log(&self) -> &Arc<EventLog>;

    /// Capture an atomic `(seq, sorted_entries)` snapshot of this scope.
    ///
    /// # Errors
    /// Returns an error if snapshot generation fails.
    async fn snapshot(&self) -> Result<(u64, Vec<IndexEntry>)>;

    /// Stat one path (`"/"`-prefixed) within this scope.
    ///
    /// # Errors
    /// Returns an error on backend I/O failure.
    async fn stat_entry(&self, path: &str) -> Result<Option<IndexEntry>>;

    /// Whether this layer owns/accepts mutations targeting `path` inside a union mount.
    fn accepts_path(&self, _path: &str, _is_dir: bool) -> bool {
        true
    }

    async fn ctl_mkdir(&self, path: &str, base: Base, dev: Option<&str>) -> CtlReply {
        let _ = (path, base, dev);
        CtlReply::Invalid("mkdir is not supported".to_owned())
    }

    async fn ctl_rm(&self, path: &str, base: Base, dev: Option<&str>) -> CtlReply {
        let _ = (path, base, dev);
        CtlReply::Invalid("rm is not supported".to_owned())
    }

    async fn ctl_rmtree(&self, path: &str, base: Base, dev: Option<&str>) -> CtlReply {
        let _ = (path, base, dev);
        CtlReply::Invalid("rmtree is not supported".to_owned())
    }

    async fn ctl_mv(
        &self,
        from: &str,
        to: &str,
        base: Base,
        to_base: Base,
        dev: Option<&str>,
    ) -> CtlReply {
        let _ = (from, to, base, to_base, dev);
        CtlReply::Invalid("mv is not supported".to_owned())
    }

    async fn ctl_cp(&self, from: &str, to: &str, to_base: Base, dev: Option<&str>) -> CtlReply {
        let _ = (from, to, to_base, dev);
        CtlReply::Invalid("cp is not supported".to_owned())
    }

    async fn ctl_flags(&self, path: &str, flags: Flags, dev: Option<&str>) -> CtlReply {
        let _ = (path, flags, dev);
        CtlReply::Invalid("flags is not supported".to_owned())
    }

    #[allow(clippy::too_many_arguments)]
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
        let _ = (data, hash, path, base, mtime, mode, dev);
        CtlReply::Invalid("commit is not supported".to_owned())
    }

    async fn ctl_lookup_hash(&self, hash: &str) -> Option<Bytes> {
        let _ = hash;
        None
    }
}

/// Mountable `/.fs/` virtual filesystem implementing `Service` + `Fid` for `9p-dotfs`.
pub struct DotFsService {
    scope_id: String,
    backend: Arc<dyn DotFsBackend>,
    stages: Arc<StageStore>,
}

impl DotFsService {
    #[must_use]
    pub fn new(scope_id: impl Into<String>, backend: Arc<dyn DotFsBackend>) -> Arc<Self> {
        Arc::new(Self {
            scope_id: scope_id.into(),
            backend,
            stages: Arc::new(StageStore::new()),
        })
    }

    #[must_use]
    pub fn new_with_stages(
        scope_id: impl Into<String>,
        backend: Arc<dyn DotFsBackend>,
        stages: Arc<StageStore>,
    ) -> Arc<Self> {
        Arc::new(Self {
            scope_id: scope_id.into(),
            backend,
            stages,
        })
    }

    #[must_use]
    pub const fn stages(&self) -> &Arc<StageStore> {
        &self.stages
    }

    #[must_use]
    pub fn qid_for_node(&self, node: &DotFsNode) -> Qid {
        let log = self.backend.event_log();
        match node {
            DotFsNode::Root => Qid::dir(qid_path(&self.scope_id, ".fs"), 0),
            DotFsNode::Index => Qid::file(
                qid_path(&self.scope_id, ".fs/index"),
                u32::try_from(log.current_seq() & 0xFFFF_FFFF).unwrap_or(0),
            ),
            DotFsNode::Events => Qid::file(qid_path(&self.scope_id, ".fs/events"), 0),
            DotFsNode::Ctl => Qid::file(qid_path(&self.scope_id, ".fs/ctl"), 0),
            DotFsNode::StageDir => Qid::dir(qid_path(&self.scope_id, ".fs/stage"), 0),
            DotFsNode::StageFile(name) => {
                Qid::tmp(qid_path(&self.scope_id, &format!(".fs/stage/{name}")), 0)
            }
        }
    }

    #[must_use]
    pub fn root_fid(self: &Arc<Self>) -> Arc<dyn Fid> {
        self.root_fid_for_user("")
    }

    #[must_use]
    pub fn root_fid_for_user(self: &Arc<Self>, user: &str) -> Arc<dyn Fid> {
        Arc::new(DotFsFid {
            service: Arc::clone(self),
            user: user.to_owned(),
            state: Mutex::new(DotFsFidState {
                node: DotFsNode::Root,
                open: None,
            }),
        })
    }
}

#[async_trait]
impl Service for DotFsService {
    async fn attach(
        &self,
        _aname: &str,
        _uname: &str,
        _n_uname: Option<u32>,
    ) -> Result<Arc<dyn Fid>> {
        Err(Error::unsupported("attach to /.fs directly is unsupported"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DotFsNode {
    Root,
    Index,
    Events,
    Ctl,
    StageDir,
    StageFile(String),
}

enum DotFsOpen {
    Dir,
    Index {
        snapshot: Option<Bytes>,
    },
    Events(Arc<Mutex<EventsStreamState>>),
    Ctl {
        device: Option<String>,
        reply: Bytes,
    },
    StageFile,
}

struct EventsStreamState {
    since: Option<u64>,
    filters: Vec<String>,
    flags: u8,
    cursor: u64,
}

impl EventsStreamState {
    const COALESCE: u8 = 1 << 0;
    const STARTED: u8 = 1 << 1;
    const ENDED: u8 = 1 << 2;

    const fn new() -> Self {
        Self {
            since: None,
            filters: Vec::new(),
            flags: 0,
            cursor: 0,
        }
    }

    const fn coalesce(&self) -> bool {
        (self.flags & Self::COALESCE) != 0
    }

    const fn started(&self) -> bool {
        (self.flags & Self::STARTED) != 0
    }

    const fn ended(&self) -> bool {
        (self.flags & Self::ENDED) != 0
    }

    const fn set_flag(&mut self, bit: u8) {
        self.flags |= bit;
    }

    fn apply_setup_write(&mut self, data: &[u8]) -> Result<()> {
        if self.started() {
            return Err(Error::invalid("events setup write after reading started"));
        }
        let text =
            std::str::from_utf8(data).map_err(|_| Error::invalid("events setup must be UTF-8"))?;
        for raw_line in text.lines() {
            let line = raw_line.trim_end_matches('\r');
            if line.is_empty() {
                continue;
            }
            if let Some(rest) = line.strip_prefix("since ") {
                let seq = rest
                    .parse::<u64>()
                    .map_err(|_| Error::invalid(format!("bad since value {rest:?}")))?;
                self.since = Some(seq);
            } else if let Some(rest) = line.strip_prefix("path ") {
                let path = unescape_path(rest).map_err(Error::invalid)?;
                check_path(&path).map_err(Error::invalid)?;
                if has_fs_component(&path) {
                    return Err(Error::invalid(".fs paths are not valid in events filter"));
                }
                self.filters.push(path);
            } else if line == "coalesce" {
                self.set_flag(Self::COALESCE);
            } else {
                return Err(Error::invalid(format!(
                    "unknown events setup command {line:?}"
                )));
            }
        }
        Ok(())
    }
}

struct DotFsFidState {
    node: DotFsNode,
    open: Option<DotFsOpen>,
}

struct DotFsFid {
    service: Arc<DotFsService>,
    user: String,
    state: Mutex<DotFsFidState>,
}

impl DotFsFid {
    async fn execute_ctl(&self, line: &str, device: Option<&mut Option<String>>) -> String {
        let caps = self.service.backend.capabilities();
        let cmd = match CtlCommand::parse(line) {
            Ok(c) => c,
            Err(reason) => return CtlReply::Invalid(reason).encode(),
        };
        let cur_dev = device.as_ref().and_then(|d| d.as_deref());
        let reply = match cmd {
            CtlCommand::Caps => CtlReply::OkCaps(caps.advertised_commands()),
            CtlCommand::Hello { device: new_dev } => {
                if let Some(slot) = device {
                    *slot = Some(new_dev);
                }
                CtlReply::Ok
            }
            CtlCommand::Stat { path } => self.exec_stat(&path).await,
            other => self.exec_mutation_ctl(other, caps, cur_dev).await,
        };
        reply.encode()
    }

    async fn exec_stat(&self, path: &str) -> CtlReply {
        if has_fs_component(path) {
            return CtlReply::Invalid("cannot access .fs through ctl".to_owned());
        }
        match self.service.backend.stat_entry(path).await {
            Ok(Some(entry)) => CtlReply::OkEntry(entry),
            Ok(None) => CtlReply::Missing(format!("missing path {path}")),
            Err(e) => CtlReply::Invalid(e.message),
        }
    }

    async fn exec_mutation_ctl(
        &self,
        cmd: CtlCommand,
        caps: DotFsCaps,
        dev: Option<&str>,
    ) -> CtlReply {
        match cmd {
            CtlCommand::Mkdir { path, base } => {
                if !caps.can_mkdir() {
                    CtlReply::Invalid("mkdir is not enabled".to_owned())
                } else if has_fs_component(&path) || path == "/" {
                    CtlReply::Invalid("invalid path for mkdir".to_owned())
                } else {
                    self.service.backend.ctl_mkdir(&path, base, dev).await
                }
            }
            CtlCommand::Rm { path, base } => {
                if !caps.can_rm() {
                    CtlReply::Invalid("rm is not enabled".to_owned())
                } else if has_fs_component(&path) || path == "/" {
                    CtlReply::Invalid("cannot remove root or .fs".to_owned())
                } else {
                    self.service.backend.ctl_rm(&path, base, dev).await
                }
            }
            CtlCommand::Rmtree { path, base } => {
                if !caps.can_rmtree() {
                    CtlReply::Invalid("rmtree is not enabled".to_owned())
                } else if has_fs_component(&path) || path == "/" {
                    CtlReply::Invalid("cannot rmtree root or .fs".to_owned())
                } else {
                    self.service.backend.ctl_rmtree(&path, base, dev).await
                }
            }
            CtlCommand::Mv {
                from,
                to,
                base,
                to_base,
            } => self.exec_mv(caps, &from, &to, base, to_base, dev).await,
            CtlCommand::Cp { from, to, to_base } => {
                self.exec_cp(caps, &from, &to, to_base, dev).await
            }
            CtlCommand::Flags { path, flags } => {
                if !caps.can_flags() {
                    CtlReply::Invalid("flags is not enabled".to_owned())
                } else if has_fs_component(&path) {
                    CtlReply::Invalid("invalid path for flags".to_owned())
                } else {
                    self.service.backend.ctl_flags(&path, flags, dev).await
                }
            }
            CtlCommand::Commit {
                stage,
                path,
                base,
                mtime,
                mode,
                hash,
            } => {
                self.exec_commit(caps, &stage, &path, base, mtime, mode, hash.as_deref(), dev)
                    .await
            }
            CtlCommand::CommitHash {
                hash,
                path,
                base,
                mtime,
                mode,
            } => {
                self.exec_commit_hash(caps, hash, &path, base, mtime, mode, dev)
                    .await
            }
            CtlCommand::Abort { stage } => {
                if caps.has_stage() {
                    let _ = self.service.stages.remove(&self.user, &stage).await;
                    CtlReply::Ok
                } else {
                    CtlReply::Invalid("stage is not enabled".to_owned())
                }
            }
            CtlCommand::Caps | CtlCommand::Hello { .. } | CtlCommand::Stat { .. } => CtlReply::Ok,
        }
    }

    async fn exec_mv(
        &self,
        caps: DotFsCaps,
        from: &str,
        to: &str,
        base: Base,
        to_base: Base,
        dev: Option<&str>,
    ) -> CtlReply {
        if !caps.can_mv() {
            return CtlReply::Invalid("mv is not enabled".to_owned());
        }
        if has_fs_component(from) || has_fs_component(to) || from == "/" || to == "/" {
            return CtlReply::Invalid("invalid path for mv".to_owned());
        }
        self.service
            .backend
            .ctl_mv(from, to, base, to_base, dev)
            .await
    }

    async fn exec_cp(
        &self,
        caps: DotFsCaps,
        from: &str,
        to: &str,
        to_base: Base,
        dev: Option<&str>,
    ) -> CtlReply {
        if !caps.can_cp() || !caps.has_stage() {
            return CtlReply::Invalid("cp is not enabled".to_owned());
        }
        if has_fs_component(from) || has_fs_component(to) || from == "/" || to == "/" {
            return CtlReply::Invalid("invalid path for cp".to_owned());
        }
        self.service.backend.ctl_cp(from, to, to_base, dev).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn exec_commit(
        &self,
        caps: DotFsCaps,
        stage: &str,
        path: &str,
        base: u64,
        mtime: i64,
        mode: u32,
        expected_hash: Option<&str>,
        dev: Option<&str>,
    ) -> CtlReply {
        if !caps.has_stage() {
            return CtlReply::Invalid("stage is not enabled".to_owned());
        }
        if has_fs_component(path) || path == "/" {
            return CtlReply::Invalid("invalid path for commit".to_owned());
        }
        self.execute_commit(stage, path, base, mtime, mode, expected_hash, dev)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn exec_commit_hash(
        &self,
        caps: DotFsCaps,
        hash: String,
        path: &str,
        base: u64,
        mtime: i64,
        mode: u32,
        dev: Option<&str>,
    ) -> CtlReply {
        if !caps.has_stage() {
            return CtlReply::Invalid("stage is not enabled".to_owned());
        }
        if has_fs_component(path) || path == "/" {
            return CtlReply::Invalid("invalid path for commit-hash".to_owned());
        }
        if !check_hash(&hash) {
            return CtlReply::Invalid(format!("bad hash {hash:?}"));
        }
        if let Some(data) = self.service.backend.ctl_lookup_hash(&hash).await {
            self.service
                .backend
                .ctl_commit_bytes(data, hash, path, base, mtime, mode, dev)
                .await
        } else {
            CtlReply::Missing(format!("unknown content hash {hash}"))
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_commit(
        &self,
        stage: &str,
        path: &str,
        base: u64,
        mtime: i64,
        mode: u32,
        expected_hash: Option<&str>,
        dev: Option<&str>,
    ) -> CtlReply {
        let Some(data) = self.service.stages.take(&self.user, stage).await else {
            return CtlReply::Missing(format!("missing stage {stage:?}"));
        };
        let computed = b3_hash(&data);
        if let Some(exp) = expected_hash
            && exp != computed
        {
            return CtlReply::Invalid(format!(
                "stage hash mismatch: expected {exp}, got {computed}"
            ));
        }
        self.service
            .backend
            .ctl_commit_bytes(data, computed, path, base, mtime, mode, dev)
            .await
    }
}

#[async_trait]
impl Fid for DotFsFid {
    fn qid(&self) -> Qid {
        self.state.try_lock().map_or_else(
            |_| Qid::file(qid_path(&self.service.scope_id, ".fs/busy"), 0),
            |g| self.service.qid_for_node(&g.node),
        )
    }

    async fn clone_fid(&self) -> Result<Arc<dyn Fid>> {
        let node = self.state.lock().await.node.clone();
        Ok(Arc::new(Self {
            service: Arc::clone(&self.service),
            user: self.user.clone(),
            state: Mutex::new(DotFsFidState { node, open: None }),
        }))
    }

    async fn walk(&self, wnames: &[String]) -> Result<(Vec<Qid>, Option<Arc<dyn Fid>>)> {
        let caps = self.service.backend.capabilities();
        let stages = Arc::clone(&self.service.stages);
        let user = self.user.clone();
        walk_steps(self, wnames, move |cur, name| {
            let service = Arc::clone(&self.service);
            let stages = Arc::clone(&stages);
            let user = user.clone();
            async move {
                if name == "." {
                    return cur.clone_fid().await;
                }
                let Some(dfid) = cur.as_any().downcast_ref::<Self>() else {
                    return Err(Error::not_dir("invalid dotfs fid"));
                };
                let cur_node = dfid.state.lock().await.node.clone();
                let next_node = match (cur_node, name.as_str()) {
                    (DotFsNode::Root | DotFsNode::StageDir, "..") => DotFsNode::Root,
                    (DotFsNode::Root, "index") if caps.has_index() => DotFsNode::Index,
                    (DotFsNode::Root, "events") if caps.has_events() => DotFsNode::Events,
                    (DotFsNode::Root, "ctl") if caps.has_ctl() => DotFsNode::Ctl,
                    (DotFsNode::Root, "stage") if caps.has_stage() => DotFsNode::StageDir,
                    (DotFsNode::StageDir, child) if caps.has_stage() => {
                        if stages.get(&user, child).await.is_some() {
                            DotFsNode::StageFile(child.to_owned())
                        } else {
                            return Err(Error::not_found(format!("no staged file {child:?}")));
                        }
                    }
                    _ => return Err(Error::not_found(format!("no such .fs entry {name:?}"))),
                };
                let fid: Arc<dyn Fid> = Arc::new(Self {
                    service,
                    user,
                    state: Mutex::new(DotFsFidState {
                        node: next_node,
                        open: None,
                    }),
                });
                Ok(fid)
            }
        })
        .await
    }

    async fn open(&self, flags: OpenFlags) -> Result<(Qid, u32)> {
        let mut g = self.state.lock().await;
        if g.open.is_some() {
            return Err(Error::invalid("fid already open"));
        }
        let is_dir = matches!(g.node, DotFsNode::Root | DotFsNode::StageDir);
        validate_open_dir(is_dir, flags)?;

        let qid = self.service.qid_for_node(&g.node);
        match &g.node {
            DotFsNode::Root | DotFsNode::StageDir => {
                g.open = Some(DotFsOpen::Dir);
            }
            DotFsNode::Index => {
                g.open = Some(DotFsOpen::Index { snapshot: None });
            }
            DotFsNode::Events => {
                g.open = Some(DotFsOpen::Events(Arc::new(Mutex::new(
                    EventsStreamState::new(),
                ))));
            }
            DotFsNode::Ctl => {
                g.open = Some(DotFsOpen::Ctl {
                    device: None,
                    reply: Bytes::new(),
                });
            }
            DotFsNode::StageFile(name) => {
                if self.service.stages.get(&self.user, name).await.is_none() {
                    return Err(Error::not_found(format!("missing stage {name:?}")));
                }
                if flags.trunc() {
                    self.service.stages.set_len(&self.user, name, 0).await?;
                }
                g.open = Some(DotFsOpen::StageFile);
            }
        }
        drop(g);
        Ok((qid, 65_536))
    }

    async fn create(
        &self,
        name: &str,
        flags: OpenFlags,
        _perm: u32,
        dm_bits: u32,
        _extension: Option<&str>,
    ) -> Result<(Qid, u32)> {
        if !is_valid_component(name) {
            return Err(Error::invalid("invalid stage name"));
        }
        if (dm_bits & !DMTMP) != 0 {
            return Err(Error::perm("directories/symlinks not allowed in .fs/stage"));
        }
        let mut g = self.state.lock().await;
        if g.open.is_some() {
            return Err(Error::invalid("fid already open"));
        }
        if g.node != DotFsNode::StageDir {
            return Err(Error::read_only("creation only allowed inside .fs/stage"));
        }
        self.service
            .stages
            .create(&self.user, name, flags.trunc(), flags.excl())
            .await?;
        let next = DotFsNode::StageFile(name.to_owned());
        let qid = self.service.qid_for_node(&next);
        g.node = next;
        g.open = Some(DotFsOpen::StageFile);
        drop(g);
        Ok((qid, 65_536))
    }

    async fn read(&self, offset: u64, count: u32) -> Result<Bytes> {
        let count_usize = usize::try_from(count).unwrap_or(usize::MAX);
        if count_usize == 0 {
            return Ok(Bytes::new());
        }

        let mut g = self.state.lock().await;
        let node = g.node.clone();
        let Some(open) = g.open.as_mut() else {
            return Err(Error::bad_fid("fid is not open"));
        };

        match (node, open) {
            (DotFsNode::Index, DotFsOpen::Index { snapshot }) => {
                if snapshot.is_none() {
                    let (seq, entries) = self.service.backend.snapshot().await?;
                    let buf = encode_index_bytes(seq, &entries);
                    *snapshot = Some(buf);
                }
                let out = snapshot.as_ref().map_or_else(Bytes::new, |buf| {
                    slice_bytes_offset(buf, offset, count_usize)
                });
                drop(g);
                Ok(out)
            }
            (DotFsNode::Events, DotFsOpen::Events(stream)) => {
                let stream = Arc::clone(stream);
                drop(g);
                read_events_stream(self.service.backend.event_log(), &stream, count_usize).await
            }
            (DotFsNode::Ctl, DotFsOpen::Ctl { reply, .. }) => {
                let out = slice_bytes_offset(reply, offset, count_usize);
                drop(g);
                Ok(out)
            }
            (DotFsNode::StageFile(name), DotFsOpen::StageFile) => {
                drop(g);
                let data = self
                    .service
                    .stages
                    .get(&self.user, &name)
                    .await
                    .ok_or_else(|| Error::not_found(format!("missing stage {name:?}")))?;
                Ok(slice_bytes_offset(&data, offset, count_usize))
            }
            _ => Err(Error::is_dir("cannot read directory via read")),
        }
    }

    async fn write(&self, offset: u64, data: &[u8]) -> Result<u32> {
        let mut g = self.state.lock().await;
        let node = g.node.clone();
        let Some(open) = g.open.as_mut() else {
            return Err(Error::bad_fid("fid is not open"));
        };

        match (node, open) {
            (DotFsNode::Index, DotFsOpen::Index { snapshot }) => {
                if snapshot.is_some() {
                    return Err(Error::invalid("cannot write to .fs/index after reading"));
                }
                drop(g);
                let text = std::str::from_utf8(data)
                    .map_err(|_| Error::invalid("index options must be UTF-8"))?;
                for line in text.lines() {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() && !trimmed.starts_with("accept ") {
                        return Err(Error::invalid("unknown .fs/index option"));
                    }
                }
                u32::try_from(data.len()).map_err(|_| Error::invalid("write count overflow"))
            }
            (DotFsNode::Events, DotFsOpen::Events(stream)) => {
                let stream = Arc::clone(stream);
                drop(g);
                stream.lock().await.apply_setup_write(data)?;
                u32::try_from(data.len()).map_err(|_| Error::invalid("write count overflow"))
            }
            (DotFsNode::Ctl, DotFsOpen::Ctl { device, .. }) => {
                let line = std::str::from_utf8(data)
                    .map_err(|_| Error::invalid("ctl command must be UTF-8"))?
                    .to_owned();
                let mut dev = device.take();
                drop(g);
                let out_line = self.execute_ctl(&line, Some(&mut dev)).await;
                let mut g = self.state.lock().await;
                if let Some(DotFsOpen::Ctl {
                    device: dev_slot,
                    reply: reply_slot,
                }) = g.open.as_mut()
                {
                    *dev_slot = dev;
                    let mut full = out_line.into_bytes();
                    full.push(b'\n');
                    *reply_slot = Bytes::from(full);
                }
                drop(g);
                u32::try_from(data.len()).map_err(|_| Error::invalid("write count overflow"))
            }
            (DotFsNode::StageFile(name), DotFsOpen::StageFile) => {
                let stages = Arc::clone(&self.service.stages);
                drop(g);
                stages.write(&self.user, &name, offset, data).await
            }
            _ => Err(Error::read_only("write not permitted on this .fs node")),
        }
    }

    async fn clunk(&self) -> Result<()> {
        self.state.lock().await.open = None;
        Ok(())
    }

    async fn remove(&self) -> Result<()> {
        let g = self.state.lock().await;
        if let DotFsNode::StageFile(ref name) = g.node {
            let stages = Arc::clone(&self.service.stages);
            let owned_name = name.clone();
            drop(g);
            if stages.remove(&self.user, &owned_name).await {
                return Ok(());
            }
            return Err(Error::not_found("missing staged file"));
        }
        Err(Error::perm("cannot remove .fs protocol file"))
    }

    async fn stat(&self) -> Result<Stat> {
        let g = self.state.lock().await;
        let qid = self.service.qid_for_node(&g.node);
        let node = g.node.clone();
        drop(g);
        let st = match &node {
            DotFsNode::Root => Stat::new(".fs", qid, 0o555, 0),
            DotFsNode::Index => Stat::new("index", qid, 0o444, 0),
            DotFsNode::Events => Stat::new("events", qid, 0o666, 0),
            DotFsNode::Ctl => Stat::new("ctl", qid, 0o666, 0),
            DotFsNode::StageDir => Stat::new("stage", qid, 0o755, 0),
            DotFsNode::StageFile(name) => {
                let size = self
                    .service
                    .stages
                    .get(&self.user, name)
                    .await
                    .map_or(0, |b| u64::try_from(b.len()).unwrap_or(u64::MAX));
                Stat::new(name, qid, 0o600, size)
            }
        };
        Ok(st)
    }

    async fn wstat(&self, changes: &StatChanges) -> Result<()> {
        let g = self.state.lock().await;
        let node = g.node.clone();
        drop(g);
        match node {
            DotFsNode::StageFile(name) => {
                if let Some(new_size) = changes.size {
                    self.service
                        .stages
                        .set_len(&self.user, &name, new_size)
                        .await?;
                }
                Ok(())
            }
            DotFsNode::Index | DotFsNode::Events | DotFsNode::Ctl => {
                if changes.size.is_some()
                    || changes.atime.is_some()
                    || changes.mtime.is_some()
                    || changes.perm.is_some()
                {
                    Ok(())
                } else {
                    Err(Error::perm("cannot rename or chown .fs entry"))
                }
            }
            DotFsNode::Root | DotFsNode::StageDir => {
                Err(Error::perm("cannot modify .fs directory"))
            }
        }
    }

    async fn readdir(&self) -> Result<Vec<Stat>> {
        let caps = self.service.backend.capabilities();
        let node = self.state.lock().await.node.clone();
        match node {
            DotFsNode::Root => {
                let mut out = Vec::new();
                if caps.has_index() {
                    out.push(Stat::new(
                        "index",
                        self.service.qid_for_node(&DotFsNode::Index),
                        0o444,
                        0,
                    ));
                }
                if caps.has_events() {
                    out.push(Stat::new(
                        "events",
                        self.service.qid_for_node(&DotFsNode::Events),
                        0o666,
                        0,
                    ));
                }
                if caps.has_ctl() {
                    out.push(Stat::new(
                        "ctl",
                        self.service.qid_for_node(&DotFsNode::Ctl),
                        0o666,
                        0,
                    ));
                }
                if caps.has_stage() {
                    out.push(Stat::new(
                        "stage",
                        self.service.qid_for_node(&DotFsNode::StageDir),
                        0o755,
                        0,
                    ));
                }
                Ok(out)
            }
            DotFsNode::StageDir => {
                let items = self.service.stages.list(&self.user).await;
                Ok(items
                    .into_iter()
                    .map(|(name, size)| {
                        let qid = self
                            .service
                            .qid_for_node(&DotFsNode::StageFile(name.clone()));
                        Stat::new(name, qid, 0o600, size)
                    })
                    .collect())
            }
            _ => Err(Error::not_dir("not a directory")),
        }
    }

    async fn mkdir(&self, _name: &str, _perm: u32) -> Result<Qid> {
        Err(Error::perm("cannot mkdir inside .fs"))
    }

    async fn symlink(&self, _name: &str, _target: &str) -> Result<Qid> {
        Err(Error::perm("cannot symlink inside .fs"))
    }

    async fn unlink_at(&self, name: &str, is_dir: bool) -> Result<()> {
        let node = self.state.lock().await.node.clone();
        if node == DotFsNode::StageDir {
            if is_dir {
                return Err(Error::not_dir("stage entry is not a directory"));
            }
            if self.service.stages.remove(&self.user, name).await {
                return Ok(());
            }
            return Err(Error::not_found("missing stage entry"));
        }
        Err(Error::perm("cannot unlink inside .fs"))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

fn encode_index_bytes(seq: u64, entries: &[IndexEntry]) -> Bytes {
    let mut out = format!("fsindex 1 seq {seq}\n");
    for entry in entries {
        out.push_str(&entry.encode_line());
        out.push('\n');
    }
    Bytes::from(out)
}

fn slice_bytes_offset(buf: &[u8], offset: u64, count: usize) -> Bytes {
    let Ok(off) = usize::try_from(offset) else {
        return Bytes::new();
    };
    if off >= buf.len() {
        return Bytes::new();
    }
    let end = off.saturating_add(count).min(buf.len());
    Bytes::copy_from_slice(buf.get(off..end).unwrap_or(&[]))
}

fn coalesce_events(events: Vec<EventRecord>) -> Vec<EventRecord> {
    if events.len() <= 1 {
        return events;
    }
    let mut out: Vec<EventRecord> = Vec::with_capacity(events.len());
    for ev in events {
        match (&ev, out.last()) {
            (
                EventRecord::Flags { path, .. },
                Some(EventRecord::Flags {
                    path: prev_path, ..
                }),
            ) if path == prev_path => {
                let _ = out.pop();
                out.push(ev);
            }
            (
                EventRecord::Flags {
                    seq,
                    path,
                    flags,
                    dev,
                },
                Some(EventRecord::Put { entry, .. }),
            ) if entry.path == *path => {
                if let Some(EventRecord::Put {
                    seq: prev_seq,
                    entry: prev_entry,
                    dev: prev_dev,
                }) = out.last_mut()
                {
                    *prev_seq = *seq;
                    prev_entry.version = *seq;
                    prev_entry.flags = flags.clone();
                    if dev.is_some() {
                        prev_dev.clone_from(dev);
                    }
                }
            }
            (EventRecord::Put { entry, .. }, Some(EventRecord::Put { entry: prev, .. }))
                if entry.path == prev.path =>
            {
                let _ = out.pop();
                out.push(ev);
            }
            _ => out.push(ev),
        }
    }
    out
}

async fn read_events_stream(
    log: &Arc<EventLog>,
    stream_lock: &Arc<Mutex<EventsStreamState>>,
    count: usize,
) -> Result<Bytes> {
    let mut s = stream_lock.lock().await;
    if s.ended() {
        return Ok(Bytes::new());
    }
    let first_read = !s.started();
    s.set_flag(EventsStreamState::STARTED);

    if first_read {
        if let Some(since_seq) = s.since {
            s.cursor = since_seq;
        } else {
            let cur = log.current_seq();
            s.cursor = cur;
            drop(s);
            let mut line = EventRecord::Seq { seq: cur }.encode_line();
            line.push('\n');
            if line.len() > count {
                return Err(Error::invalid("read count too small for seq record"));
            }
            return Ok(Bytes::from(line));
        }
    }

    loop {
        let notified = log.notified();
        tokio::pin!(notified);

        let (cur, trim_floor, raw_events) = log.read_since(s.cursor);
        if s.cursor > cur || s.cursor < trim_floor {
            s.set_flag(EventsStreamState::ENDED);
            drop(s);
            let mut line = EventRecord::Reset { seq: cur }.encode_line();
            line.push('\n');
            if line.len() > count {
                return Err(Error::invalid("read count too small for reset record"));
            }
            return Ok(Bytes::from(line));
        }

        let max_seen_seq = raw_events.last().map_or(s.cursor, EventRecord::seq);
        let mut filtered: Vec<EventRecord> = raw_events
            .into_iter()
            .filter(|ev| ev.matches_filters(&s.filters))
            .collect();

        if filtered.is_empty() {
            s.cursor = max_seen_seq;
            notified.await;
            continue;
        }

        if s.coalesce() {
            filtered = coalesce_events(filtered);
        }

        let mut buf = Vec::new();
        let mut new_cursor = s.cursor;
        for ev in &filtered {
            let mut line = ev.encode_line();
            line.push('\n');
            let line_bytes = line.into_bytes();
            if buf.is_empty() && line_bytes.len() > count {
                return Err(Error::invalid("read count too small for event record"));
            }
            if buf.len().saturating_add(line_bytes.len()) > count {
                break;
            }
            buf.extend_from_slice(&line_bytes);
            new_cursor = ev.seq();
        }
        if new_cursor == filtered.last().map_or(s.cursor, EventRecord::seq) {
            s.cursor = max_seen_seq.max(new_cursor);
        } else {
            s.cursor = new_cursor;
        }
        drop(s);
        return Ok(Bytes::from(buf));
    }
}

/// Escape check helper exposed for tests.
#[must_use]
pub fn path_needs_escape(path: &str) -> bool {
    path.bytes().any(needs_escape)
}
