//! `/raw` synthetic Plan 9 filesystem service and `9p-dotfs` backend.
//!
//! Serves replica records, resources, and files cleanly over `false9::Service` +
//! `false9::Fid`, with:
//! - Walk-only `/raw/.fs/` (`DotFsCaps::full_sync()`, omitted from `readdir`)
//! - Atomic `QType::TMP` (`DMTMP`) staging + atomic cross-dir rename promotion
//! - Wanix two-phase `Tlcreate -> Tclunk -> Twrite` support (`pending_empty_creates`)
//! - Deferred `wstat(0)` / `O_TRUNC` truncation (`pending_truncates`)
//! - Non-dirty `O_RDWR` `clunk` without spurious remote writes
//! - `O_RDONLY` fallback on the same fid after a rejected write `open`

use std::any::Any;
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex as StdMutex, PoisonError};

use async_trait::async_trait;
use bytes::Bytes;
use false9::dotfs::{
    Base, CtlReply, DotFsBackend, DotFsCaps, DotFsService, EventLog, Flags, IndexEntry,
    compare_paths,
};
use false9::{
    DMDIR, DMTMP, Error, Fid, OpenFlags, Qid, Result as F9Result, Service, Stat, StatChanges,
    StatFs, is_valid_component, qid_path, validate_open_dir,
};
use tokio::sync::Mutex;

use crate::staging::StagingTable;
use crate::store::CollectionStore;

const MAX_RAW_FILE_SIZE: u64 = 64 * 1024 * 1024;

const RAW_NS: &str = "mdbase-raw";
const RAW_DOTFS_NS: &str = "mdbase-raw-dotfs";

/// Service exposing `/raw` and its embedded `DotFsBackend`.
pub struct RawService {
    store: Arc<CollectionStore>,
    staging: Arc<StagingTable>,
    raw_dotfs: Arc<DotFsService>,
}

impl RawService {
    /// Create a `/raw` service bound to `store`.
    #[must_use]
    pub fn new(store: Arc<CollectionStore>) -> Arc<Self> {
        let backend = Arc::new(RawDotFsBackend {
            store: Arc::clone(&store),
        });
        let raw_dotfs = DotFsService::new(RAW_DOTFS_NS, backend);
        Arc::new(Self {
            store,
            staging: Arc::new(StagingTable::new(RAW_NS)),
            raw_dotfs,
        })
    }

    /// Borrow the underlying [`CollectionStore`].
    #[must_use]
    pub const fn store(&self) -> &Arc<CollectionStore> {
        &self.store
    }

    /// Borrow the `/raw/.fs` dotfs service.
    #[must_use]
    pub const fn raw_dotfs(&self) -> &Arc<DotFsService> {
        &self.raw_dotfs
    }

    fn qid_dir(&self, path: &str, version: u64) -> Qid {
        let _ = self;
        Qid::dir(qid_path(RAW_NS, &format!("raw-dir:{path}")), low32(version))
    }

    fn qid_file(&self, path: &str, version: u64) -> Qid {
        let _ = self;
        Qid::file(
            qid_path(RAW_NS, &format!("raw-file:{path}")),
            low32(version),
        )
    }

    fn clone_arc(&self) -> Arc<Self> {
        Arc::new(Self {
            store: Arc::clone(&self.store),
            staging: Arc::clone(&self.staging),
            raw_dotfs: Arc::clone(&self.raw_dotfs),
        })
    }
}

#[async_trait]
impl Service for RawService {
    async fn attach(
        &self,
        _aname: &str,
        uname: &str,
        _n_uname: Option<u32>,
    ) -> F9Result<Arc<dyn Fid>> {
        let info = self.store.stat_path("").await.map_err(Error::from)?;
        let qid = self.qid_dir("", info.version);
        Ok(Arc::new(RawFid::new_dir(
            self.clone_arc(),
            uname.to_owned(),
            String::new(),
            qid,
        )))
    }

    async fn statfs(&self) -> F9Result<StatFs> {
        let status = self.store.status().await;
        let files = u64::try_from(
            status
                .record_count
                .saturating_add(status.file_count)
                .saturating_add(status.resource_count),
        )
        .unwrap_or(0);
        Ok(StatFs {
            bsize: 4096,
            blocks: 1_048_576,
            bfree: 524_288,
            bavail: 524_288,
            files,
            ffree: 1_000_000,
            namelen: 255,
            fsid: 0x4D44_4252,
        })
    }
}

#[derive(Clone, Copy)]
enum FidOpenMode {
    Closed,
    Open {
        flags: OpenFlags,
        dirty: bool,
        staged_tmp: bool,
    },
}

struct RawFidState {
    path: String,
    is_dir: bool,
    mode: FidOpenMode,
    buffer: Vec<u8>,
}

/// Fid implementation for `/raw` directories and files.
pub struct RawFid {
    svc: Arc<RawService>,
    uname: String,
    qid: StdMutex<Qid>,
    state: Mutex<RawFidState>,
}

impl RawFid {
    fn new_dir(svc: Arc<RawService>, uname: String, path: String, qid: Qid) -> Self {
        Self {
            svc,
            uname,
            qid: StdMutex::new(qid),
            state: Mutex::new(RawFidState {
                path,
                is_dir: true,
                mode: FidOpenMode::Closed,
                buffer: Vec::new(),
            }),
        }
    }

    fn new_file(svc: Arc<RawService>, uname: String, path: String, qid: Qid) -> Self {
        Self {
            svc,
            uname,
            qid: StdMutex::new(qid),
            state: Mutex::new(RawFidState {
                path,
                is_dir: false,
                mode: FidOpenMode::Closed,
                buffer: Vec::new(),
            }),
        }
    }

    fn set_qid(&self, qid: Qid) {
        let mut guard = self.qid.lock().unwrap_or_else(PoisonError::into_inner);
        *guard = qid;
    }

    async fn flush_dirty(&self, is_clunk: bool) -> F9Result<()> {
        let (path, is_dir, mode_snap, data) = {
            let mut st = self.state.lock().await;
            let snap = st.mode;
            if let FidOpenMode::Open {
                dirty: true,
                staged_tmp: false,
                ..
            } = st.mode
            {
                st.mode = FidOpenMode::Open {
                    flags: match snap {
                        FidOpenMode::Open { flags, .. } => flags,
                        FidOpenMode::Closed => OpenFlags::read_only(),
                    },
                    dirty: false,
                    staged_tmp: false,
                };
            }
            let out = (st.path.clone(), st.is_dir, snap, st.buffer.clone());
            drop(st);
            out
        };

        let FidOpenMode::Open {
            flags,
            dirty,
            staged_tmp,
        } = mode_snap
        else {
            return Ok(());
        };
        if is_dir {
            return Ok(());
        }

        if staged_tmp {
            if is_clunk && flags.rclose() {
                self.svc.staging.remove(&path);
            } else if dirty {
                self.svc
                    .staging
                    .replace_bytes(&path, data)
                    .map_err(Error::from)?;
            }
            return Ok(());
        }

        if flags.rclose() && is_clunk {
            let _ = self.svc.store.delete_path(&path, None, false).await;
            return Ok(());
        }

        if !dirty {
            return Ok(());
        }

        if data.is_empty() && is_clunk {
            let is_pending_create = self
                .svc
                .store
                .with_state(|st| st.pending_empty_creates.contains(&path))
                .await;
            if is_pending_create {
                self.svc.store.finalize_pending_empty_create(&path).await;
                return Ok(());
            }
        }

        let stat = self
            .svc
            .store
            .write_file(&path, None, Bytes::from(data))
            .await
            .map_err(Error::from)?;
        self.set_qid(self.svc.qid_file(&path, stat.version));
        Ok(())
    }

    async fn stat_current(&self) -> F9Result<Stat> {
        let (path, is_dir, mode_snap, buf_len) = {
            let st = self.state.lock().await;
            (st.path.clone(), st.is_dir, st.mode, st.buffer.len())
        };
        let is_dirty = matches!(mode_snap, FidOpenMode::Open { dirty: true, .. });
        let is_staged = matches!(
            mode_snap,
            FidOpenMode::Open {
                staged_tmp: true,
                ..
            }
        );

        if !is_dir
            && (is_staged || self.svc.staging.contains(&path))
            && let Some(mut stat) = self.svc.staging.stat(&path)
        {
            if is_dirty {
                stat.size = u64::try_from(buf_len).unwrap_or(u64::MAX);
            }
            return Ok(stat);
        }

        let mut info = self.svc.store.stat_path(&path).await.map_err(Error::from)?;
        if !info.is_dir && is_dirty {
            info.size = u64::try_from(buf_len).unwrap_or(u64::MAX);
        }
        let qid = if info.is_dir {
            self.svc.qid_dir(&info.path, info.version)
        } else {
            self.svc.qid_file(&info.path, info.version)
        };
        self.set_qid(qid);
        let name = if info.path.is_empty() {
            "/".to_owned()
        } else {
            info.path
                .rsplit('/')
                .next()
                .unwrap_or(&info.path)
                .to_owned()
        };
        let sec = u64::try_from(info.mtime_sec.max(0)).unwrap_or(0);
        let mut stat = Stat::new(
            name,
            qid,
            info.mode & 0o7777,
            if info.is_dir { 0 } else { info.size },
        );
        stat.atime_sec = sec;
        stat.atime_nsec = info.mtime_nsec;
        stat.mtime_sec = sec;
        stat.mtime_nsec = info.mtime_nsec;
        stat.ctime_sec = sec;
        stat.ctime_nsec = info.mtime_nsec;
        stat.nlink = if info.is_dir { 2 } else { 1 };
        "mdbase".clone_into(&mut stat.uname);
        "mdbase".clone_into(&mut stat.gname);
        "mdbase".clone_into(&mut stat.muid);
        Ok(stat)
    }

    async fn walk_single(
        &self,
        cur_path: &mut String,
        cur_is_dir: &mut bool,
        name: &str,
    ) -> F9Result<Qid> {
        if name == "." {
            let info = self
                .svc
                .store
                .stat_path(cur_path)
                .await
                .map_err(Error::from)?;
            return Ok(self.svc.qid_dir(cur_path, info.version));
        }
        if name == ".." {
            let parent_len = rel_parent(cur_path).len();
            cur_path.truncate(parent_len);
            let info = self
                .svc
                .store
                .stat_path(cur_path)
                .await
                .map_err(Error::from)?;
            return Ok(self.svc.qid_dir(cur_path, info.version));
        }
        if !is_valid_component(name) || name == ".fs" {
            return Err(Error::not_found(name.to_owned()));
        }

        let next_path = join_rel(cur_path, name);
        if let Some(st) = self.svc.staging.stat(&next_path) {
            *cur_path = next_path;
            *cur_is_dir = false;
            return Ok(st.qid);
        }
        let info = self
            .svc
            .store
            .stat_path(&next_path)
            .await
            .map_err(Error::from)?;
        *cur_is_dir = info.is_dir;
        cur_path.clone_from(&info.path);
        Ok(if info.is_dir {
            self.svc.qid_dir(&info.path, info.version)
        } else {
            self.svc.qid_file(&info.path, info.version)
        })
    }
}

#[async_trait]
impl Fid for RawFid {
    fn qid(&self) -> Qid {
        *self.qid.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn clone_fid(&self) -> F9Result<Arc<dyn Fid>> {
        let (path, is_dir) = {
            let st = self.state.lock().await;
            if !matches!(st.mode, FidOpenMode::Closed) {
                drop(st);
                return Err(Error::invalid("cannot clone an already-open fid"));
            }
            let pair = (st.path.clone(), st.is_dir);
            drop(st);
            pair
        };
        let qid = self.qid();
        if is_dir {
            Ok(Arc::new(Self::new_dir(
                Arc::clone(&self.svc),
                self.uname.clone(),
                path,
                qid,
            )))
        } else {
            Ok(Arc::new(Self::new_file(
                Arc::clone(&self.svc),
                self.uname.clone(),
                path,
                qid,
            )))
        }
    }

    async fn walk(&self, wnames: &[String]) -> F9Result<(Vec<Qid>, Option<Arc<dyn Fid>>)> {
        let (start_path, start_is_dir) = {
            let st = self.state.lock().await;
            if !matches!(st.mode, FidOpenMode::Closed) {
                drop(st);
                return Err(Error::invalid("cannot walk from an open fid"));
            }
            let pair = (st.path.clone(), st.is_dir);
            drop(st);
            pair
        };

        if wnames.is_empty() {
            return Ok((Vec::new(), Some(self.clone_fid().await?)));
        }

        let mut cur_path = start_path;
        let mut cur_is_dir = start_is_dir;
        let mut qids = Vec::with_capacity(wnames.len());

        for (idx, name) in wnames.iter().enumerate() {
            if !cur_is_dir {
                if idx == 0 {
                    return Err(Error::not_dir("cannot walk through a regular file"));
                }
                return Ok((qids, None));
            }
            if cur_path.is_empty() && name == ".fs" {
                let dotfs_root = self.svc.raw_dotfs.root_fid_for_user(&self.uname);
                qids.push(dotfs_root.qid());
                let rest = wnames.get(idx.saturating_add(1)..).unwrap_or(&[]);
                if rest.is_empty() {
                    return Ok((qids, Some(dotfs_root)));
                }
                let (mut sub_qids, sub_fid) = dotfs_root.walk(rest).await?;
                qids.append(&mut sub_qids);
                return Ok((qids, sub_fid));
            }
            match self.walk_single(&mut cur_path, &mut cur_is_dir, name).await {
                Ok(qid) => qids.push(qid),
                Err(err) => {
                    if idx == 0 {
                        return Err(err);
                    }
                    return Ok((qids, None));
                }
            }
        }

        let Some(&last_qid) = qids.last() else {
            return Err(Error::not_found("empty walk result"));
        };
        let target: Arc<dyn Fid> = if cur_is_dir {
            Arc::new(Self::new_dir(
                Arc::clone(&self.svc),
                self.uname.clone(),
                cur_path,
                last_qid,
            ))
        } else {
            Arc::new(Self::new_file(
                Arc::clone(&self.svc),
                self.uname.clone(),
                cur_path,
                last_qid,
            ))
        };
        Ok((qids, Some(target)))
    }

    async fn open(&self, flags: OpenFlags) -> F9Result<(Qid, u32)> {
        let (path, is_dir) = {
            let st = self.state.lock().await;
            if !matches!(st.mode, FidOpenMode::Closed) {
                drop(st);
                return Err(Error::invalid("fid is already open"));
            }
            let pair = (st.path.clone(), st.is_dir);
            drop(st);
            pair
        };
        if is_dir {
            validate_open_dir(true, flags)?;
            let info = self.svc.store.stat_path(&path).await.map_err(Error::from)?;
            let qid = self.svc.qid_dir(&path, info.version);
            self.set_qid(qid);
            let mut st = self.state.lock().await;
            st.mode = FidOpenMode::Open {
                flags,
                dirty: false,
                staged_tmp: false,
            };
            drop(st);
            return Ok((qid, 0));
        }

        let catalog = self.svc.store.catalog().await;
        let wants_write = flags.can_write() || flags.trunc();
        if wants_write && catalog.is_resource_path(&path) {
            return Err(Error::read_only(format!("resource `{path}` is read-only")));
        }

        if let Some((bytes, qid)) = self.svc.staging.read_all(&path) {
            self.set_qid(qid);
            let mut st = self.state.lock().await;
            st.mode = FidOpenMode::Open {
                flags,
                dirty: flags.trunc(),
                staged_tmp: true,
            };
            st.buffer = if flags.trunc() {
                Vec::new()
            } else {
                bytes.to_vec()
            };
            drop(st);
            return Ok((qid, 0));
        }

        let (bytes, info) = self
            .svc
            .store
            .read_bytes(&path)
            .await
            .map_err(Error::from)?;
        if flags.trunc() {
            self.svc
                .store
                .truncate_zero(&path)
                .await
                .map_err(Error::from)?;
        }
        let qid = self.svc.qid_file(&path, info.version);
        self.set_qid(qid);
        let mut st = self.state.lock().await;
        st.mode = FidOpenMode::Open {
            flags,
            dirty: flags.trunc(),
            staged_tmp: false,
        };
        if flags.trunc() {
            st.buffer.clear();
        } else {
            st.buffer = bytes.to_vec();
        }
        drop(st);
        Ok((qid, 0))
    }

    async fn create(
        &self,
        name: &str,
        flags: OpenFlags,
        perm: u32,
        dm_bits: u32,
        _extension: Option<&str>,
    ) -> F9Result<(Qid, u32)> {
        if !is_valid_component(name) || name == ".fs" {
            return Err(Error::invalid(format!("invalid filename `{name}`")));
        }

        let dir_path = {
            let st = self.state.lock().await;
            if !matches!(st.mode, FidOpenMode::Closed) {
                drop(st);
                return Err(Error::invalid("cannot create using an already-open fid"));
            }
            if !st.is_dir {
                drop(st);
                return Err(Error::not_dir("create requires a directory fid"));
            }
            let dir = st.path.clone();
            drop(st);
            dir
        };

        let child_path = join_rel(&dir_path, name);
        if (dm_bits & DMDIR) != 0 {
            let info = self
                .svc
                .store
                .mkdir(&child_path, perm & 0o777)
                .await
                .map_err(Error::from)?;
            let qid = self.svc.qid_dir(&child_path, info.version);
            self.set_qid(qid);
            let mut st = self.state.lock().await;
            st.path = child_path;
            st.is_dir = true;
            st.mode = FidOpenMode::Open {
                flags,
                dirty: false,
                staged_tmp: false,
            };
            drop(st);
            return Ok((qid, 0));
        }

        if (dm_bits & DMTMP) != 0 {
            let qid = self
                .svc
                .staging
                .create(&child_path, perm)
                .map_err(Error::from)?;
            self.set_qid(qid);
            let mut st = self.state.lock().await;
            st.path = child_path;
            st.is_dir = false;
            st.mode = FidOpenMode::Open {
                flags,
                dirty: false,
                staged_tmp: true,
            };
            st.buffer.clear();
            drop(st);
            return Ok((qid, 0));
        }

        if self.svc.staging.contains(&child_path) {
            return Err(Error::exists(child_path));
        }
        let catalog = self.svc.store.catalog().await;
        if catalog.is_resource_path(&child_path) {
            return Err(Error::read_only(format!(
                "resource `{child_path}` cannot be created via raw VFS"
            )));
        }

        let info = self
            .svc
            .store
            .create_empty(&child_path, perm & 0o777)
            .await
            .map_err(Error::from)?;
        let qid = self.svc.qid_file(&child_path, info.version);
        self.set_qid(qid);
        let mut st = self.state.lock().await;
        st.path = child_path;
        st.is_dir = false;
        st.mode = FidOpenMode::Open {
            flags,
            dirty: true,
            staged_tmp: false,
        };
        st.buffer.clear();
        drop(st);
        Ok((qid, 0))
    }

    async fn read(&self, offset: u64, count: u32) -> F9Result<Bytes> {
        let st = self.state.lock().await;
        let FidOpenMode::Open { flags, .. } = st.mode else {
            drop(st);
            return Err(Error::invalid("fid is not open"));
        };
        if st.is_dir {
            drop(st);
            return Err(Error::is_dir("use readdir to read a directory"));
        }
        if !flags.can_read() {
            drop(st);
            return Err(Error::perm("fid not open for reading"));
        }
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        if start >= st.buffer.len() {
            drop(st);
            return Ok(Bytes::new());
        }
        let max_len = usize::try_from(count).unwrap_or(usize::MAX);
        let end = start.saturating_add(max_len).min(st.buffer.len());
        let out = Bytes::copy_from_slice(st.buffer.get(start..end).unwrap_or(&[]));
        drop(st);
        Ok(out)
    }

    async fn write(&self, offset: u64, data: &[u8]) -> F9Result<u32> {
        let mut st = self.state.lock().await;
        let FidOpenMode::Open {
            flags, staged_tmp, ..
        } = st.mode
        else {
            drop(st);
            return Err(Error::invalid("fid is not open"));
        };
        if st.is_dir {
            drop(st);
            return Err(Error::is_dir("cannot write to a directory"));
        }
        if !flags.can_write() && !flags.trunc() {
            drop(st);
            return Err(Error::perm("fid not open for writing"));
        }
        let start = if flags.append() {
            u64::try_from(st.buffer.len()).unwrap_or(u64::MAX)
        } else {
            offset
        };
        let data_u64 = u64::try_from(data.len()).unwrap_or(u64::MAX);
        let Some(end_u64) = start.checked_add(data_u64) else {
            drop(st);
            return Err(Error::file_too_big("write offset overflow"));
        };
        if end_u64 > MAX_RAW_FILE_SIZE {
            drop(st);
            return Err(Error::file_too_big("file exceeds 64 MiB collection limit"));
        }
        let Ok(start_usize) = usize::try_from(start) else {
            drop(st);
            return Err(Error::file_too_big("write offset overflow"));
        };
        let Ok(end) = usize::try_from(end_u64) else {
            drop(st);
            return Err(Error::file_too_big("write size overflow"));
        };
        if end > st.buffer.len() {
            st.buffer.resize(end, 0);
        }
        if let Some(target) = st.buffer.get_mut(start_usize..end) {
            target.copy_from_slice(data);
        }
        st.mode = FidOpenMode::Open {
            flags,
            dirty: true,
            staged_tmp,
        };
        if staged_tmp {
            let _ = self.svc.staging.replace_bytes(&st.path, st.buffer.clone());
        }
        drop(st);
        u32::try_from(data.len()).map_err(|_| Error::invalid("write count exceeds u32"))
    }

    async fn clunk(&self) -> F9Result<()> {
        self.flush_dirty(true).await
    }

    async fn remove(&self) -> F9Result<()> {
        let path = {
            let st = self.state.lock().await;
            st.path.clone()
        };
        if path.is_empty() {
            return Err(Error::perm("cannot remove /raw root"));
        }
        if self.svc.staging.remove(&path) {
            return Ok(());
        }
        self.svc
            .store
            .delete_path(&path, None, false)
            .await
            .map_err(Error::from)
    }

    async fn stat(&self) -> F9Result<Stat> {
        self.stat_current().await
    }

    async fn wstat(&self, changes: &StatChanges) -> F9Result<()> {
        let (path, is_dir, mode_snap) = {
            let st = self.state.lock().await;
            (st.path.clone(), st.is_dir, st.mode)
        };
        let is_open = !matches!(mode_snap, FidOpenMode::Closed);
        let is_staged = matches!(
            mode_snap,
            FidOpenMode::Open {
                staged_tmp: true,
                ..
            }
        );

        if let Some(new_len) = changes.size {
            self.wstat_resize(&path, is_dir, is_open, is_staged, new_len)
                .await?;
        }
        if let Some(ref new_name) = changes.name {
            self.wstat_rename(&path, is_dir, new_name).await?;
        }
        Ok(())
    }

    async fn readdir(&self) -> F9Result<Vec<Stat>> {
        let (path, is_dir, mode_snap) = {
            let st = self.state.lock().await;
            (st.path.clone(), st.is_dir, st.mode)
        };
        if matches!(mode_snap, FidOpenMode::Closed) {
            return Err(Error::invalid("directory fid is not open"));
        }
        if !is_dir {
            return Err(Error::not_dir("readdir requires a directory fid"));
        }
        let items = self.svc.store.list_dir(&path).await.map_err(Error::from)?;
        let mut stats = Vec::with_capacity(items.len());
        let mut seen = BTreeSet::new();
        for item in items {
            if item.name == ".fs" {
                continue;
            }
            seen.insert(item.name.clone());
            let qid = if item.is_dir {
                self.svc.qid_dir(&item.path, item.version)
            } else {
                self.svc.qid_file(&item.path, item.version)
            };
            let sec = u64::try_from(item.mtime_sec.max(0)).unwrap_or(0);
            let mut stat = Stat::new(
                item.name,
                qid,
                item.mode & 0o7777,
                if item.is_dir { 0 } else { item.size },
            );
            stat.atime_sec = sec;
            stat.atime_nsec = item.mtime_nsec;
            stat.mtime_sec = sec;
            stat.mtime_nsec = item.mtime_nsec;
            stat.ctime_sec = sec;
            stat.ctime_nsec = item.mtime_nsec;
            stat.nlink = if item.is_dir { 2 } else { 1 };
            "mdbase".clone_into(&mut stat.uname);
            "mdbase".clone_into(&mut stat.gname);
            "mdbase".clone_into(&mut stat.muid);
            stats.push(stat);
        }
        for staged in self.svc.staging.list_dir(&path) {
            if !seen.contains(&staged.name) {
                stats.push(staged);
            }
        }
        stats.sort_by(|a, b| compare_paths(&a.name, &b.name));
        Ok(stats)
    }

    async fn mkdir(&self, name: &str, mode: u32) -> F9Result<Qid> {
        if !is_valid_component(name) || name == ".fs" {
            return Err(Error::invalid(format!("invalid directory name `{name}`")));
        }
        let (dir_path, is_dir) = {
            let st = self.state.lock().await;
            (st.path.clone(), st.is_dir)
        };
        if !is_dir {
            return Err(Error::not_dir("mkdir requires a directory fid"));
        }
        let target = join_rel(&dir_path, name);
        let info = self
            .svc
            .store
            .mkdir(&target, mode & 0o777)
            .await
            .map_err(Error::from)?;
        Ok(self.svc.qid_dir(&target, info.version))
    }

    async fn unlink_at(&self, name: &str, is_dir_flag: bool) -> F9Result<()> {
        if !is_valid_component(name) || name == ".fs" {
            return Err(Error::invalid(format!("invalid name `{name}`")));
        }
        let (dir_path, is_dir) = {
            let st = self.state.lock().await;
            (st.path.clone(), st.is_dir)
        };
        if !is_dir {
            return Err(Error::not_dir("unlink_at requires a directory fid"));
        }
        let target = join_rel(&dir_path, name);
        if self.svc.staging.remove(&target) {
            return Ok(());
        }
        let info = self
            .svc
            .store
            .stat_path(&target)
            .await
            .map_err(Error::from)?;
        if is_dir_flag && !info.is_dir {
            return Err(Error::not_dir(target));
        }
        if !is_dir_flag && info.is_dir {
            return Err(Error::is_dir(target));
        }
        self.svc
            .store
            .delete_path(&target, None, false)
            .await
            .map_err(Error::from)
    }

    async fn rename_at(&self, old_name: &str, new_dir: &dyn Fid, new_name: &str) -> F9Result<()> {
        let Some(target_dir) = new_dir.as_any().downcast_ref::<Self>() else {
            return Err(Error::cross_dev());
        };
        if !is_valid_component(old_name)
            || !is_valid_component(new_name)
            || old_name == ".fs"
            || new_name == ".fs"
        {
            return Err(Error::invalid("invalid rename path component"));
        }

        let (old_dir_path, old_is_dir) = {
            let st = self.state.lock().await;
            (st.path.clone(), st.is_dir)
        };
        let (new_dir_path, new_is_dir) = {
            let st = target_dir.state.lock().await;
            (st.path.clone(), st.is_dir)
        };
        if !old_is_dir || !new_is_dir {
            return Err(Error::not_dir("rename_at requires directory fids"));
        }

        let old_path = join_rel(&old_dir_path, old_name);
        let new_path = join_rel(&new_dir_path, new_name);

        if let Some(staged_bytes) = self.svc.staging.take(&old_path) {
            self.svc
                .store
                .write_file(&new_path, None, staged_bytes)
                .await
                .map_err(Error::from)?;
            return Ok(());
        }

        self.svc
            .store
            .rename_path(&old_path, &new_path, None)
            .await
            .map_err(Error::from)?;
        Ok(())
    }

    async fn fsync(&self) -> F9Result<()> {
        self.flush_dirty(false).await
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl RawFid {
    async fn wstat_resize(
        &self,
        path: &str,
        is_dir: bool,
        opened: bool,
        is_staged: bool,
        new_len: u64,
    ) -> F9Result<()> {
        if is_dir {
            return Err(Error::is_dir("cannot truncate a directory"));
        }
        if new_len > MAX_RAW_FILE_SIZE {
            return Err(Error::file_too_big("file exceeds 64 MiB collection limit"));
        }
        let target_len =
            usize::try_from(new_len).map_err(|_| Error::file_too_big("target length overflow"))?;
        if opened {
            let mut st = self.state.lock().await;
            st.buffer.resize(target_len, 0);
            if let FidOpenMode::Open {
                flags, staged_tmp, ..
            } = st.mode
            {
                st.mode = FidOpenMode::Open {
                    flags,
                    dirty: true,
                    staged_tmp,
                };
            }
            let buf_clone = st.buffer.clone();
            drop(st);
            if target_len == 0 && !is_staged {
                let _ = self.svc.store.truncate_zero(path).await;
            } else if is_staged {
                self.svc
                    .staging
                    .replace_bytes(path, buf_clone)
                    .map_err(Error::from)?;
            }
        } else if is_staged || self.svc.staging.contains(path) {
            if let Some((old_bytes, _)) = self.svc.staging.read_all(path) {
                let mut buf = old_bytes.to_vec();
                buf.resize(target_len, 0);
                self.svc
                    .staging
                    .replace_bytes(path, buf)
                    .map_err(Error::from)?;
            }
        } else if target_len == 0 {
            self.svc
                .store
                .truncate_zero(path)
                .await
                .map_err(Error::from)?;
        } else {
            let (old_bytes, _) = self.svc.store.read_bytes(path).await.map_err(Error::from)?;
            let mut buf = old_bytes.to_vec();
            buf.resize(target_len, 0);
            let stat = self
                .svc
                .store
                .write_file(path, None, Bytes::from(buf))
                .await
                .map_err(Error::from)?;
            self.set_qid(self.svc.qid_file(path, stat.version));
        }
        Ok(())
    }

    async fn wstat_rename(&self, path: &str, is_dir: bool, new_name: &str) -> F9Result<()> {
        if !is_valid_component(new_name) || new_name == ".fs" {
            return Err(Error::invalid(format!(
                "invalid rename target `{new_name}`"
            )));
        }
        if path.is_empty() {
            return Err(Error::perm("cannot rename /raw root"));
        }
        let parent = rel_parent(path);
        let target_path = join_rel(parent, new_name);
        if target_path == path {
            return Ok(());
        }
        if let Some(staged_bytes) = self.svc.staging.take(path) {
            let stat = self
                .svc
                .store
                .write_file(&target_path, None, staged_bytes)
                .await
                .map_err(Error::from)?;
            self.set_qid(self.svc.qid_file(&target_path, stat.version));
            let mut st = self.state.lock().await;
            st.path = target_path;
            if let FidOpenMode::Open { flags, dirty, .. } = st.mode {
                st.mode = FidOpenMode::Open {
                    flags,
                    dirty,
                    staged_tmp: false,
                };
            }
            drop(st);
        } else {
            let stat = self
                .svc
                .store
                .rename_path(path, &target_path, None)
                .await
                .map_err(Error::from)?;
            let qid = if is_dir {
                self.svc.qid_dir(&target_path, stat.version)
            } else {
                self.svc.qid_file(&target_path, stat.version)
            };
            self.set_qid(qid);
            let mut st = self.state.lock().await;
            st.path = target_path;
            drop(st);
        }
        Ok(())
    }
}

/// `DotFsBackend` adapter backed by [`CollectionStore`] for `/raw/.fs`.
pub struct RawDotFsBackend {
    store: Arc<CollectionStore>,
}

#[async_trait]
impl DotFsBackend for RawDotFsBackend {
    fn capabilities(&self) -> DotFsCaps {
        DotFsCaps::full_sync()
    }

    fn event_log(&self) -> &Arc<EventLog> {
        self.store.raw_event_log()
    }

    async fn snapshot(&self) -> F9Result<(u64, Vec<IndexEntry>)> {
        Ok(self.store.dotfs_snapshot().await)
    }

    async fn stat_entry(&self, path: &str) -> F9Result<Option<IndexEntry>> {
        Ok(self.store.dotfs_stat_entry(path).await)
    }

    async fn ctl_mkdir(&self, path: &str, base: Base, dev: Option<&str>) -> CtlReply {
        self.store.dotfs_ctl_mkdir(path, base, dev).await
    }

    async fn ctl_rm(&self, path: &str, base: Base, dev: Option<&str>) -> CtlReply {
        self.store.dotfs_ctl_rm(path, base, dev).await
    }

    async fn ctl_rmtree(&self, path: &str, base: Base, dev: Option<&str>) -> CtlReply {
        self.store.dotfs_ctl_rmtree(path, base, dev).await
    }

    async fn ctl_mv(
        &self,
        src: &str,
        dst: &str,
        base: Base,
        to_base: Base,
        dev: Option<&str>,
    ) -> CtlReply {
        self.store.dotfs_ctl_mv(src, dst, base, to_base, dev).await
    }

    async fn ctl_cp(&self, src: &str, dst: &str, to_base: Base, dev: Option<&str>) -> CtlReply {
        self.store.dotfs_ctl_cp(src, dst, to_base, dev).await
    }

    async fn ctl_flags(&self, path: &str, flags: Flags, dev: Option<&str>) -> CtlReply {
        self.store.dotfs_ctl_flags(path, flags, dev).await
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
        self.store
            .dotfs_ctl_commit_bytes(data, hash, path, base, mtime, mode, dev)
            .await
    }

    async fn ctl_lookup_hash(&self, hash: &str) -> Option<Bytes> {
        self.store.ctl_lookup_hash(hash).await
    }
}

fn rel_parent(rel: &str) -> &str {
    rel.rsplit_once('/').map_or("", |(p, _)| p)
}

fn join_rel(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_owned()
    } else {
        format!("{dir}/{name}")
    }
}

fn low32(v: u64) -> u32 {
    u32::try_from(v & u64::from(u32::MAX)).unwrap_or(0)
}
