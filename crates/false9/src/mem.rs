use std::any::Any;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::{Mutex, RwLock};

use crate::dotfs::fsproto::{
    Base, CtlReply, EventRecord, Flags, IndexEntry, IndexEntryType, b3_hash, compare_paths,
    parent_path, rebase_path, within_path,
};
use crate::dotfs::{DotFsBackend, DotFsCaps, DotFsService, EventLog};
use crate::error::{Error, Result};
use crate::service::{Fid, Service, validate_open_dir, walk_steps};
use crate::types::{
    DMAPPEND, DMDIR, DMEXCL, DMSYMLINK, DMTMP, OpenFlags, QType, Qid, Stat, StatChanges,
    TimeChange, is_valid_component, qid_path,
};

const DENSE_LIMIT: u64 = 2 * 1024 * 1024;
const MAX_RAMFS_FILE_SIZE: u64 = 16 * 1024 * 1024 * 1024;
const SPARSE_PAGE_SIZE: u64 = 65_536;
const SPARSE_PAGE_USIZE: usize = 65_536;

#[derive(Debug, Clone)]
enum MemFile {
    Dense {
        data: Bytes,
        hash: String,
    },
    Sparse {
        size: u64,
        pages: Arc<BTreeMap<u64, Vec<u8>>>,
        hash: String,
    },
}

fn sparse_hash(size: u64, pages: &BTreeMap<u64, Vec<u8>>) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"sparse:");
    hasher.update(&size.to_le_bytes());
    for (idx, page) in pages {
        hasher.update(&idx.to_le_bytes());
        hasher.update(page);
    }
    format!("b3:{}", hasher.finalize().to_hex())
}

fn incremental_sparse_hash(prev_hash: &str, offset: u64, new_size: u64, data: &[u8]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"sparse-step:");
    hasher.update(prev_hash.as_bytes());
    hasher.update(&offset.to_le_bytes());
    hasher.update(&new_size.to_le_bytes());
    hasher.update(data);
    format!("b3:{}", hasher.finalize().to_hex())
}

impl MemFile {
    fn from_dense(data: Bytes) -> Self {
        let hash = b3_hash(&data);
        Self::Dense { data, hash }
    }

    fn from_dense_with_hash(data: Bytes, hash: String, blobs: &mut HashMap<String, Bytes>) -> Self {
        blobs.insert(hash.clone(), data.clone());
        Self::Dense { data, hash }
    }

    fn len(&self) -> u64 {
        match self {
            Self::Dense { data, .. } => u64::try_from(data.len()).unwrap_or(u64::MAX),
            Self::Sparse { size, .. } => *size,
        }
    }

    fn hash(&self) -> &str {
        match self {
            Self::Dense { hash, .. } | Self::Sparse { hash, .. } => hash,
        }
    }

    fn read_slice(&self, offset: u64, count: u32) -> Bytes {
        match self {
            Self::Dense { data, .. } => {
                let Ok(off) = usize::try_from(offset) else {
                    return Bytes::new();
                };
                if off >= data.len() {
                    return Bytes::new();
                }
                let end = off
                    .saturating_add(usize::try_from(count).unwrap_or(usize::MAX))
                    .min(data.len());
                data.slice(off..end)
            }
            Self::Sparse { size, pages, .. } => {
                if offset >= *size || count == 0 {
                    return Bytes::new();
                }
                let avail = size.saturating_sub(offset).min(u64::from(count));
                let Ok(out_len) = usize::try_from(avail) else {
                    return Bytes::new();
                };
                let mut out = vec![0_u8; out_len];
                let end_off = offset.saturating_add(avail);
                let first_page = offset.checked_div(SPARSE_PAGE_SIZE).unwrap_or(0);
                let last_page = end_off
                    .saturating_sub(1)
                    .checked_div(SPARSE_PAGE_SIZE)
                    .unwrap_or(0);
                for (page_idx, page) in pages.range(first_page..=last_page) {
                    let page_start = page_idx.saturating_mul(SPARSE_PAGE_SIZE);
                    let page_end = page_start
                        .saturating_add(u64::try_from(page.len()).unwrap_or(SPARSE_PAGE_SIZE));
                    let ov_start = offset.max(page_start);
                    let ov_end = end_off.min(page_end);
                    if ov_start >= ov_end {
                        continue;
                    }
                    let src_start =
                        usize::try_from(ov_start.saturating_sub(page_start)).unwrap_or(0);
                    let src_end = usize::try_from(ov_end.saturating_sub(page_start)).unwrap_or(0);
                    let dst_start = usize::try_from(ov_start.saturating_sub(offset)).unwrap_or(0);
                    let dst_end = usize::try_from(ov_end.saturating_sub(offset)).unwrap_or(0);
                    if let (Some(src), Some(dst)) = (
                        page.get(src_start..src_end),
                        out.get_mut(dst_start..dst_end),
                    ) {
                        dst.copy_from_slice(src);
                    }
                }
                Bytes::from(out)
            }
        }
    }

    fn upgrade_to_sparse(&mut self) {
        let dense = match self {
            Self::Dense { data, .. } => data.clone(),
            Self::Sparse { .. } => return,
        };
        let size = u64::try_from(dense.len()).unwrap_or(u64::MAX);
        let mut pages = BTreeMap::new();
        for (idx, chunk) in dense.chunks(SPARSE_PAGE_USIZE).enumerate() {
            if chunk.iter().any(|&b| b != 0) {
                let mut page = vec![0_u8; SPARSE_PAGE_USIZE];
                if let Some(dst) = page.get_mut(..chunk.len()) {
                    dst.copy_from_slice(chunk);
                }
                if let Ok(page_idx) = u64::try_from(idx) {
                    pages.insert(page_idx, page);
                }
            }
        }
        let hash = sparse_hash(size, &pages);
        *self = Self::Sparse {
            size,
            pages: Arc::new(pages),
            hash,
        };
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            if i64::try_from(offset).is_err() {
                return Err(Error::invalid("negative write offset"));
            }
            return Ok(());
        }
        let data_len =
            u64::try_from(data.len()).map_err(|_| Error::file_too_big("write too large"))?;
        let end = offset
            .checked_add(data_len)
            .ok_or_else(|| Error::file_too_big("write offset overflow"))?;
        if end > MAX_RAMFS_FILE_SIZE {
            return Err(Error::file_too_big("file exceeds maximum size"));
        }
        if matches!(self, Self::Dense { .. })
            && end <= DENSE_LIMIT
            && let Self::Dense { data: existing, .. } = self
        {
            let mut buf = existing.to_vec();
            let start =
                usize::try_from(offset).map_err(|_| Error::file_too_big("offset overflow"))?;
            let end_usize =
                usize::try_from(end).map_err(|_| Error::file_too_big("size overflow"))?;
            if end_usize > buf.len() {
                buf.resize(end_usize, 0);
            }
            let slice = buf
                .get_mut(start..end_usize)
                .ok_or_else(|| Error::io("write slice bounds error"))?;
            slice.copy_from_slice(data);
            *self = Self::from_dense(Bytes::from(buf));
            return Ok(());
        }
        self.write_sparse(offset, data, end)
    }

    fn write_sparse(&mut self, offset: u64, data: &[u8], end: u64) -> Result<()> {
        self.upgrade_to_sparse();
        let Self::Sparse { size, pages, hash } = self else {
            return Err(Error::io("expected sparse file representation"));
        };
        let page_map = Arc::make_mut(pages);
        let mut cur_off = offset;
        let mut remaining = data;
        while !remaining.is_empty() {
            let page_idx = cur_off.checked_div(SPARSE_PAGE_SIZE).unwrap_or(0);
            let in_page =
                usize::try_from(cur_off.checked_rem(SPARSE_PAGE_SIZE).unwrap_or(0)).unwrap_or(0);
            let space = SPARSE_PAGE_USIZE.saturating_sub(in_page);
            let take = remaining.len().min(space);
            let (chunk, rest) = remaining.split_at(take);
            let page = page_map
                .entry(page_idx)
                .or_insert_with(|| vec![0_u8; SPARSE_PAGE_USIZE]);
            if let Some(dst) = page.get_mut(in_page..in_page.saturating_add(take)) {
                dst.copy_from_slice(chunk);
            }
            cur_off = cur_off.saturating_add(u64::try_from(take).unwrap_or(0));
            remaining = rest;
        }
        *size = (*size).max(end);
        *hash = incremental_sparse_hash(hash, offset, *size, data);
        Ok(())
    }

    fn resize(&mut self, new_size: u64) -> Result<()> {
        if new_size > MAX_RAMFS_FILE_SIZE {
            return Err(Error::file_too_big("file exceeds maximum size"));
        }
        if new_size == 0 {
            *self = Self::from_dense(Bytes::new());
            return Ok(());
        }
        if matches!(self, Self::Dense { .. })
            && new_size <= DENSE_LIMIT
            && let Self::Dense { data, .. } = self
        {
            let mut buf = data.to_vec();
            let target =
                usize::try_from(new_size).map_err(|_| Error::file_too_big("size overflow"))?;
            buf.resize(target, 0);
            *self = Self::from_dense(Bytes::from(buf));
            return Ok(());
        }
        self.upgrade_to_sparse();
        if let Self::Sparse { size, pages, hash } = self {
            let old_size = *size;
            if new_size < old_size {
                let page_map = Arc::make_mut(pages);
                let first_drop = new_size
                    .saturating_add(SPARSE_PAGE_SIZE.saturating_sub(1))
                    .checked_div(SPARSE_PAGE_SIZE)
                    .unwrap_or(0);
                let tail = usize::try_from(new_size.checked_rem(SPARSE_PAGE_SIZE).unwrap_or(0))
                    .unwrap_or(0);
                let keep_last =
                    (tail > 0).then(|| new_size.checked_div(SPARSE_PAGE_SIZE).unwrap_or(0));
                page_map.retain(|&idx, _| idx < first_drop);
                if let Some(last_idx) = keep_last
                    && let Some(last_page) = page_map.get_mut(&last_idx)
                    && let Some(zeros) = last_page.get_mut(tail..)
                {
                    zeros.fill(0);
                }
            }
            *size = new_size;
            *hash = incremental_sparse_hash(hash, new_size, new_size, &[]);
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
enum MemNodeKind {
    Dir,
    File(MemFile),
    Symlink { target: String },
}

#[derive(Debug, Clone, Copy)]
struct Timestamp {
    sec: i64,
    nsec: u64,
}

#[derive(Debug, Clone)]
struct MemNode {
    path: String,
    kind: MemNodeKind,
    qid_path: u64,
    perm: u32,
    dm_flags: u32,
    atime_sec: i64,
    atime_nsec: u64,
    mtime_sec: i64,
    mtime_nsec: u64,
    ctime_sec: i64,
    ctime_nsec: u64,
    uid_num: u32,
    gid_num: u32,
    uname: String,
    gname: String,
    muid: String,
    version: u64,
    flags: Flags,
}

impl MemNode {
    const fn is_dir(&self) -> bool {
        matches!(self.kind, MemNodeKind::Dir)
    }

    fn qid(&self) -> Qid {
        let qtype = match self.kind {
            MemNodeKind::Dir => QType::DIR,
            MemNodeKind::File(_) => {
                let mut qt = QType::FILE;
                if (self.dm_flags & DMAPPEND) != 0 {
                    qt = qt.union(QType::APPEND);
                }
                if (self.dm_flags & DMEXCL) != 0 {
                    qt = qt.union(QType::EXCL);
                }
                if (self.dm_flags & DMTMP) != 0 {
                    qt = qt.union(QType::TMP);
                }
                qt
            }
            MemNodeKind::Symlink { .. } => QType::SYMLINK,
        };
        Qid {
            qtype,
            version: u32::try_from(self.version & 0xFFFF_FFFF).unwrap_or(0),
            path: self.qid_path,
        }
    }

    fn size(&self) -> u64 {
        match &self.kind {
            MemNodeKind::Dir => 0,
            MemNodeKind::File(file) => file.len(),
            MemNodeKind::Symlink { target } => {
                u64::try_from(crate::types::f9str_to_bytes(target).len()).unwrap_or(u64::MAX)
            }
        }
    }

    fn to_stat(&self, dir_subdirs: u64) -> Stat {
        let name = if self.path == "/" {
            "/".to_owned()
        } else {
            self.path
                .rsplit('/')
                .next()
                .unwrap_or(&self.path)
                .to_owned()
        };
        let symlink_target = match &self.kind {
            MemNodeKind::Symlink { target } => Some(target.clone()),
            _ => None,
        };
        let nlink = if self.is_dir() {
            2_u64.saturating_add(dir_subdirs)
        } else {
            1
        };
        Stat {
            qid: self.qid(),
            name,
            perm: self.perm,
            size: self.size(),
            atime_sec: u64::try_from(self.atime_sec.max(0)).unwrap_or(0),
            atime_nsec: self.atime_nsec,
            mtime_sec: u64::try_from(self.mtime_sec.max(0)).unwrap_or(0),
            mtime_nsec: self.mtime_nsec,
            ctime_sec: u64::try_from(self.ctime_sec.max(0)).unwrap_or(0),
            ctime_nsec: self.ctime_nsec,
            nlink,
            uid_num: self.uid_num,
            gid_num: self.gid_num,
            uname: self.uname.clone(),
            gname: self.gname.clone(),
            muid: self.muid.clone(),
            symlink_target,
        }
    }

    fn to_index_entry(&self) -> IndexEntry {
        let (entry_type, length, hash, target) = match &self.kind {
            MemNodeKind::Dir => (IndexEntryType::Dir, 0, None, None),
            MemNodeKind::File(file) => (
                IndexEntryType::File,
                file.len(),
                Some(file.hash().to_owned()),
                None,
            ),
            MemNodeKind::Symlink { target } => (
                IndexEntryType::Symlink,
                u64::try_from(crate::types::f9str_to_bytes(target).len()).unwrap_or(u64::MAX),
                None,
                Some(target.clone()),
            ),
        };
        IndexEntry {
            path: self.path.clone(),
            entry_type,
            mode: self.perm & 0o7777,
            length,
            mtime: self.mtime_sec,
            version: self.version,
            hash,
            flags: self.flags.clone(),
            target,
        }
    }
}

struct MemTree {
    nodes: BTreeMap<String, MemNode>,
    blobs_by_hash: HashMap<String, Bytes>,
}

impl MemTree {
    fn direct_subdir_count(&self, dir_path: &str) -> u64 {
        let prefix = if dir_path == "/" {
            "/".to_owned()
        } else {
            format!("{dir_path}/")
        };
        let mut count = 0_u64;
        for (path, node) in self.nodes.range(prefix.clone()..) {
            let Some(rest) = path.strip_prefix(&prefix) else {
                break;
            };
            if !rest.is_empty() && !rest.contains('/') && node.is_dir() {
                count = count.saturating_add(1);
            }
        }
        count
    }

    fn node_stat(&self, node: &MemNode) -> Stat {
        let subdirs = if node.is_dir() {
            self.direct_subdir_count(&node.path)
        } else {
            0
        };
        node.to_stat(subdirs)
    }
}

/// Full in-memory Plan 9 / `9p-dotfs` filesystem (`ramfs`).
pub struct MemService {
    scope_id: String,
    tree: RwLock<MemTree>,
    event_log: Arc<EventLog>,
    next_ino: AtomicU64,
    clock_ns: AtomicU64,
    excl_open: Arc<std::sync::Mutex<HashSet<u64>>>,
    dotfs: std::sync::OnceLock<Arc<DotFsService>>,
}

impl MemService {
    #[must_use]
    pub fn new(scope_id: impl Into<String>) -> Arc<Self> {
        let scope_id = scope_id.into();
        let initial_ns = now_unix_nanos();
        let ts = split_unix_nanos(initial_ns);
        let mut nodes = BTreeMap::new();
        nodes.insert(
            "/".to_owned(),
            MemNode {
                path: "/".to_owned(),
                kind: MemNodeKind::Dir,
                qid_path: qid_path(&scope_id, "/"),
                perm: 0o755,
                dm_flags: 0,
                atime_sec: ts.sec,
                atime_nsec: ts.nsec,
                mtime_sec: ts.sec,
                mtime_nsec: ts.nsec,
                ctime_sec: ts.sec,
                ctime_nsec: ts.nsec,
                uid_num: 0,
                gid_num: 0,
                uname: "adm".to_owned(),
                gname: "adm".to_owned(),
                muid: "adm".to_owned(),
                version: 0,
                flags: Flags::empty(),
            },
        );
        let svc = Arc::new(Self {
            scope_id: scope_id.clone(),
            tree: RwLock::new(MemTree {
                nodes,
                blobs_by_hash: HashMap::new(),
            }),
            event_log: Arc::new(EventLog::default()),
            next_ino: AtomicU64::new(1),
            clock_ns: AtomicU64::new(initial_ns),
            excl_open: Arc::new(std::sync::Mutex::new(HashSet::new())),
            dotfs: std::sync::OnceLock::new(),
        });
        let backend: Arc<dyn DotFsBackend> = svc.clone();
        let dotfs = DotFsService::new(scope_id, backend);
        let _ = svc.dotfs.set(dotfs);
        svc
    }

    fn next_timestamp(&self) -> Timestamp {
        let wall = now_unix_nanos();
        let ns = loop {
            let prev = self.clock_ns.load(Ordering::Relaxed);
            let candidate = if wall > prev {
                wall
            } else {
                prev.saturating_add(1)
            };
            if self
                .clock_ns
                .compare_exchange_weak(prev, candidate, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                break candidate;
            }
        };
        split_unix_nanos(ns)
    }

    #[must_use]
    pub const fn event_log_arc(&self) -> &Arc<EventLog> {
        &self.event_log
    }

    fn alloc_qid_path(&self, hint: &str) -> u64 {
        let id = self.next_ino.fetch_add(1, Ordering::Relaxed);
        qid_path(&self.scope_id, &format!("{id}:{hint}"))
    }

    fn dotfs_service(&self) -> Result<&Arc<DotFsService>> {
        self.dotfs
            .get()
            .ok_or_else(|| Error::io("dotfs service uninitialized"))
    }

    async fn create_entry(
        &self,
        parent_path_str: &str,
        name: &str,
        perm: u32,
        dm_bits: u32,
        symlink_target: Option<&str>,
        creator: (u32, &str),
    ) -> Result<String> {
        let (uid_num, uname) = creator;
        if !is_valid_component(name) {
            return Err(Error::invalid("invalid entry name"));
        }
        if crate::types::f9str_to_bytes(name).len() > 255 {
            return Err(Error::name_too_long("entry name exceeds 255 bytes"));
        }
        let child_path = join_scope_path(parent_path_str, name);
        if parent_path_str == "/" && name == ".fs" {
            return Err(Error::exists(".fs already exists at scope root"));
        }

        let mut tree = self.tree.write().await;
        let Some(parent) = tree.nodes.get(parent_path_str) else {
            return Err(Error::not_found(format!(
                "missing parent {parent_path_str}"
            )));
        };
        if !parent.is_dir() {
            return Err(Error::not_dir(format!(
                "{parent_path_str} is not a directory"
            )));
        }
        let parent_is_setgid = (parent.perm & 0o2000) != 0;
        let parent_gid = parent.gid_num;
        let parent_gname = parent.gname.clone();
        if tree.nodes.contains_key(&child_path) {
            return Err(Error::exists(format!("{child_path} already exists")));
        }

        let is_dir = (dm_bits & DMDIR) != 0;
        let is_symlink = (dm_bits & DMSYMLINK) != 0;
        let ts = self.next_timestamp();
        let (kind, default_perm, dm_flags) = if is_dir {
            (MemNodeKind::Dir, perm & 0o7777, 0)
        } else if is_symlink {
            let tgt = symlink_target
                .ok_or_else(|| Error::invalid("missing symlink target"))?
                .to_owned();
            (MemNodeKind::Symlink { target: tgt }, 0o777, 0)
        } else {
            let empty_file = MemFile::from_dense(Bytes::new());
            (
                MemNodeKind::File(empty_file),
                perm & 0o7777,
                dm_bits & (DMAPPEND | DMEXCL | DMTMP),
            )
        };

        let owner = if uname.is_empty() { "adm" } else { uname };
        let (child_gid, child_gname) = if parent_is_setgid {
            (parent_gid, parent_gname)
        } else {
            (uid_num, owner.to_owned())
        };
        let mut node = MemNode {
            path: child_path.clone(),
            kind,
            qid_path: self.alloc_qid_path(&child_path),
            perm: default_perm,
            dm_flags,
            atime_sec: ts.sec,
            atime_nsec: ts.nsec,
            mtime_sec: ts.sec,
            mtime_nsec: ts.nsec,
            ctime_sec: ts.sec,
            ctime_nsec: ts.nsec,
            uid_num,
            gid_num: child_gid,
            uname: owner.to_owned(),
            gname: child_gname,
            muid: owner.to_owned(),
            version: 0,
            flags: Flags::empty(),
        };
        let seq = self.event_log.push_with(|seq| {
            node.version = seq;
            EventRecord::Put {
                seq,
                entry: node.to_index_entry(),
                dev: None,
            }
        });
        node.version = seq;
        tree.nodes.insert(child_path.clone(), node);
        touch_parent_dir(&mut tree.nodes, &child_path, ts);
        drop(tree);
        Ok(child_path)
    }

    async fn update_file(
        &self,
        path: &str,
        transform: impl FnOnce(&mut MemFile, u32) -> Result<()>,
    ) -> Result<()> {
        let mut tree = self.tree.write().await;
        let Some(node) = tree.nodes.get_mut(path) else {
            return Err(Error::not_found(format!("missing {path}")));
        };
        let dm_flags = node.dm_flags;
        let file = match &mut node.kind {
            MemNodeKind::File(file) => file,
            MemNodeKind::Dir => return Err(Error::is_dir(format!("{path} is a directory"))),
            MemNodeKind::Symlink { .. } => {
                return Err(Error::invalid(format!("{path} is a symlink")));
            }
        };
        transform(file, dm_flags)?;

        let ts = self.next_timestamp();
        node.mtime_sec = ts.sec;
        node.mtime_nsec = ts.nsec;
        node.ctime_sec = ts.sec;
        node.ctime_nsec = ts.nsec;
        let entry_snapshot = node.to_index_entry();
        let seq = self.event_log.push_with(|seq| {
            let mut e = entry_snapshot;
            e.version = seq;
            EventRecord::Put {
                seq,
                entry: e,
                dev: None,
            }
        });
        node.version = seq;
        drop(tree);
        Ok(())
    }

    async fn remove_path_single(&self, path: &str) -> Result<()> {
        if path == "/" {
            return Err(Error::perm("cannot remove root directory"));
        }
        let mut tree = self.tree.write().await;
        let Some(node) = tree.nodes.get(path) else {
            return Err(Error::not_found(format!("missing {path}")));
        };
        if node.is_dir() {
            let has_child = tree.nodes.keys().any(|k| k != path && within_path(k, path));
            if has_child {
                return Err(Error::not_empty(format!("directory {path} not empty")));
            }
        }
        let ts = self.next_timestamp();
        tree.nodes.remove(path);
        touch_parent_dir(&mut tree.nodes, path, ts);
        let _seq = self.event_log.push_with(|seq| EventRecord::Del {
            seq,
            path: path.to_owned(),
            dev: None,
        });
        drop(tree);
        Ok(())
    }

    async fn rename_subtree(&self, from: &str, to: &str, allow_overwrite: bool) -> Result<()> {
        if from == "/" || to == "/" {
            return Err(Error::perm("cannot rename root directory"));
        }
        if let Some(last) = to.rsplit('/').next()
            && crate::types::f9str_to_bytes(last).len() > 255
        {
            return Err(Error::name_too_long("rename target exceeds 255 bytes"));
        }
        if from == to {
            return Ok(());
        }
        if within_path(to, from) {
            return Err(Error::invalid("cannot move directory inside itself"));
        }
        let mut tree = self.tree.write().await;
        let Some(src_node) = tree.nodes.get(from) else {
            return Err(Error::not_found(format!("missing {from}")));
        };
        let src_is_dir = src_node.is_dir();

        let dst_parent = parent_path(to);
        let Some(parent) = tree.nodes.get(dst_parent) else {
            return Err(Error::not_found(format!(
                "missing destination parent {dst_parent}"
            )));
        };
        if !parent.is_dir() {
            return Err(Error::not_dir("destination parent is not a directory"));
        }

        if let Some(dst_node) = tree.nodes.get(to) {
            if !allow_overwrite {
                return Err(Error::exists(format!("{to} already exists")));
            }
            if src_is_dir != dst_node.is_dir() {
                return Err(if dst_node.is_dir() {
                    Error::is_dir("cannot overwrite directory with non-directory")
                } else {
                    Error::not_dir("cannot overwrite non-directory with directory")
                });
            }
            if dst_node.is_dir() {
                let has_child = tree.nodes.keys().any(|k| k != to && within_path(k, to));
                if has_child {
                    return Err(Error::not_empty("destination directory is not empty"));
                }
            }
            tree.nodes.remove(to);
        }

        let moved_keys: Vec<String> = tree
            .nodes
            .keys()
            .filter(|k| within_path(k, from))
            .cloned()
            .collect();

        let ts = self.next_timestamp();
        let seq = self.event_log.push_with(|seq| EventRecord::Mv {
            seq,
            from: from.to_owned(),
            to: to.to_owned(),
            dev: None,
        });

        let mut reinserts = Vec::with_capacity(moved_keys.len());
        for old_k in moved_keys {
            if let Some(mut node) = tree.nodes.remove(&old_k) {
                let new_k = rebase_path(&old_k, from, to);
                node.path.clone_from(&new_k);
                if old_k == from {
                    node.version = seq;
                    node.ctime_sec = ts.sec;
                    node.ctime_nsec = ts.nsec;
                }
                reinserts.push((new_k, node));
            }
        }
        for (new_k, node) in reinserts {
            tree.nodes.insert(new_k, node);
        }
        touch_parent_dir(&mut tree.nodes, from, ts);
        touch_parent_dir(&mut tree.nodes, to, ts);
        drop(tree);
        Ok(())
    }
}

#[async_trait]
impl Service for MemService {
    async fn attach(
        &self,
        _aname: &str,
        _uname: &str,
        _n_uname: Option<u32>,
    ) -> Result<Arc<dyn Fid>> {
        // Attach creates a fid pointing at "/". Using Arc via self-reference requires owning Arc<MemService>;
        // callers attach via `MemService::attach_arc(&svc)` or wrap in `Namespace`. Provide an error here if
        // not attached through `MemRootService` or store Weak<MemService> inside MemService!
        Err(Error::unsupported(
            "use MemRootService or Namespace::bind to attach MemService",
        ))
    }
}

/// Owned wrapper implementing `Service` + `attach` cleanly without `Arc::from_raw`.
pub struct RamFs {
    inner: Arc<MemService>,
}

impl RamFs {
    #[must_use]
    pub fn new(scope_id: impl Into<String>) -> Arc<Self> {
        Arc::new(Self {
            inner: MemService::new(scope_id),
        })
    }

    #[must_use]
    pub const fn mem(&self) -> &Arc<MemService> {
        &self.inner
    }
}

#[async_trait]
impl Service for RamFs {
    async fn attach(
        &self,
        _aname: &str,
        uname: &str,
        n_uname: Option<u32>,
    ) -> Result<Arc<dyn Fid>> {
        let uid = n_uname.unwrap_or(0);
        let root_qid = self.inner.tree.read().await.nodes.get("/").map_or_else(
            || Qid::dir(qid_path(&self.inner.scope_id, "/"), 0),
            MemNode::qid,
        );
        Ok(Arc::new(MemFid {
            mem: Arc::clone(&self.inner),
            uname: uname.to_owned(),
            uid,
            last_qid: std::sync::Mutex::new(root_qid),
            state: Mutex::new(MemFidState {
                path: "/".to_owned(),
                open: None,
                read_snapshot: None,
                excl_guard: None,
            }),
        }))
    }

    fn dotfs_backend(&self, _aname: &str) -> Option<Arc<dyn DotFsBackend>> {
        let backend: Arc<dyn DotFsBackend> = Arc::<MemService>::clone(&self.inner);
        Some(backend)
    }
}

struct ExclGuard {
    set: Arc<std::sync::Mutex<HashSet<u64>>>,
    qid_path: u64,
}

impl ExclGuard {
    fn try_acquire(set: &Arc<std::sync::Mutex<HashSet<u64>>>, qid_path: u64) -> Result<Self> {
        let mut g = set.lock().map_err(|_| Error::io("excl lock poisoned"))?;
        if !g.insert(qid_path) {
            return Err(Error::busy("exclusive file is already open"));
        }
        drop(g);
        Ok(Self {
            set: Arc::clone(set),
            qid_path,
        })
    }
}

impl Drop for ExclGuard {
    fn drop(&mut self) {
        if let Ok(mut g) = self.set.lock() {
            g.remove(&self.qid_path);
        }
    }
}

struct MemFidState {
    path: String,
    open: Option<OpenFlags>,
    read_snapshot: Option<MemFile>,
    excl_guard: Option<ExclGuard>,
}

struct MemFid {
    mem: Arc<MemService>,
    uname: String,
    uid: u32,
    last_qid: std::sync::Mutex<Qid>,
    state: Mutex<MemFidState>,
}

impl MemFid {
    fn set_last_qid(&self, qid: Qid) {
        if let Ok(mut g) = self.last_qid.lock() {
            *g = qid;
        }
    }
}

#[async_trait]
impl Fid for MemFid {
    fn qid(&self) -> Qid {
        if let Ok(fid_g) = self.state.try_lock() {
            let path = fid_g.path.clone();
            drop(fid_g);
            if let Ok(tree) = self.mem.tree.try_read()
                && let Some(node) = tree.nodes.get(&path)
            {
                let q = node.qid();
                self.set_last_qid(q);
                return q;
            }
        }
        self.last_qid
            .lock()
            .map_or_else(|_| Qid::file(0, 0), |g| *g)
    }

    async fn clone_fid(&self) -> Result<Arc<dyn Fid>> {
        let path = self.state.lock().await.path.clone();
        let q = self.qid();
        Ok(Arc::new(Self {
            mem: Arc::clone(&self.mem),
            uname: self.uname.clone(),
            uid: self.uid,
            last_qid: std::sync::Mutex::new(q),
            state: Mutex::new(MemFidState {
                path,
                open: None,
                read_snapshot: None,
                excl_guard: None,
            }),
        }))
    }

    async fn walk(&self, wnames: &[String]) -> Result<(Vec<Qid>, Option<Arc<dyn Fid>>)> {
        let clone = self.clone_fid().await?;
        if wnames.is_empty() {
            return Ok((Vec::new(), Some(clone)));
        }

        // Handle entering hidden `/.fs` from `/` cleanly, including remaining wnames inside `.fs`!
        let start_path = self.state.lock().await.path.clone();
        if start_path == "/" && wnames.first().is_some_and(|w| w == ".fs") {
            let dotfs_svc = self.mem.dotfs_service()?;
            let dotfs_root = dotfs_svc.root_fid_for_user(&self.uname);
            let rest = wnames.get(1..).unwrap_or(&[]);
            if rest.is_empty() {
                return Ok((vec![dotfs_root.qid()], Some(dotfs_root)));
            }
            let (mut rest_qids, dest) = dotfs_root.walk(rest).await?;
            let mut qids = Vec::with_capacity(1_usize.saturating_add(rest_qids.len()));
            qids.push(dotfs_root.qid());
            qids.append(&mut rest_qids);
            return Ok((qids, dest));
        }

        let uname = self.uname.clone();
        let uid = self.uid;
        walk_steps(self, wnames, move |cur, name| {
            let mem = Arc::clone(&self.mem);
            let uname = uname.clone();
            async move {
                let cur_path = if let Some(mf) = cur.as_any().downcast_ref::<Self>() {
                    mf.state.lock().await.path.clone()
                } else {
                    // Hand off to dotfs fid if a later step walked into `.fs`.
                    return Err(Error::not_dir("unexpected fid type in MemFid walk"));
                };
                if name == "." {
                    return cur.clone_fid().await;
                }
                if name == ".." {
                    let next_path = parent_path(&cur_path).to_owned();
                    let next_qid = mem.tree.read().await.nodes.get(&next_path).map_or_else(
                        || Qid::dir(qid_path(&mem.scope_id, &next_path), 0),
                        MemNode::qid,
                    );
                    let fid: Arc<dyn Fid> = Arc::new(Self {
                        mem,
                        uname,
                        uid,
                        last_qid: std::sync::Mutex::new(next_qid),
                        state: Mutex::new(MemFidState {
                            path: next_path,
                            open: None,
                            read_snapshot: None,
                            excl_guard: None,
                        }),
                    });
                    return Ok(fid);
                }
                if cur_path == "/" && name == ".fs" {
                    let dotfs_svc = mem.dotfs_service()?;
                    return Ok(dotfs_svc.root_fid_for_user(&uname));
                }
                if !is_valid_component(&name) {
                    return Err(Error::not_found(format!("invalid path component {name:?}")));
                }
                if crate::types::f9str_to_bytes(&name).len() > 255 {
                    return Err(Error::name_too_long("path component exceeds 255 bytes"));
                }
                let child = join_scope_path(&cur_path, &name);
                let tree = mem.tree.read().await;
                let Some(node) = tree.nodes.get(&child) else {
                    return Err(Error::not_found(format!("missing {child}")));
                };
                let child_qid = node.qid();
                drop(tree);
                let fid: Arc<dyn Fid> = Arc::new(Self {
                    mem,
                    uname,
                    uid,
                    last_qid: std::sync::Mutex::new(child_qid),
                    state: Mutex::new(MemFidState {
                        path: child,
                        open: None,
                        read_snapshot: None,
                        excl_guard: None,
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
        let path = g.path.clone();
        let tree = self.mem.tree.read().await;
        let Some(node) = tree.nodes.get(&path) else {
            return Err(Error::not_found(format!("missing {path}")));
        };
        let is_dir = node.is_dir();
        let is_excl = (node.dm_flags & DMEXCL) != 0;
        let qid = node.qid();
        let mut read_snapshot = match &node.kind {
            MemNodeKind::File(file) if !flags.trunc() => Some(file.clone()),
            _ => None,
        };
        drop(tree);

        validate_open_dir(is_dir, flags)?;

        let excl_guard = if is_excl {
            Some(ExclGuard::try_acquire(&self.mem.excl_open, qid.path)?)
        } else {
            None
        };

        if !is_dir && flags.trunc() {
            self.mem
                .update_file(&path, |file, _| file.resize(0))
                .await?;
            read_snapshot = Some(MemFile::Dense {
                data: Bytes::new(),
                hash: b3_hash(&Bytes::new()),
            });
        }
        let updated_qid = self
            .mem
            .tree
            .read()
            .await
            .nodes
            .get(&path)
            .map_or(qid, MemNode::qid);
        self.set_last_qid(updated_qid);
        g.open = Some(flags);
        g.read_snapshot = read_snapshot;
        g.excl_guard = excl_guard;
        drop(g);
        Ok((updated_qid, 65_536))
    }

    async fn create(
        &self,
        name: &str,
        flags: OpenFlags,
        perm: u32,
        dm_bits: u32,
        extension: Option<&str>,
    ) -> Result<(Qid, u32)> {
        let mut g = self.state.lock().await;
        if g.open.is_some() {
            return Err(Error::invalid("fid already open"));
        }
        let parent = g.path.clone();
        if (dm_bits & DMDIR) != 0 && (flags.can_write() || flags.trunc()) {
            return Err(Error::is_dir("cannot open directory for write"));
        }
        let child_path = self
            .mem
            .create_entry(
                &parent,
                name,
                perm,
                dm_bits,
                extension,
                (self.uid, &self.uname),
            )
            .await?;
        let qid = self
            .mem
            .tree
            .read()
            .await
            .nodes
            .get(&child_path)
            .ok_or_else(|| Error::io("created node vanished"))?
            .qid();
        let excl_guard = if (dm_bits & DMEXCL) != 0 && (dm_bits & (DMDIR | DMSYMLINK)) == 0 {
            Some(ExclGuard::try_acquire(&self.mem.excl_open, qid.path)?)
        } else {
            None
        };
        self.set_last_qid(qid);
        g.path = child_path;
        g.open = Some(flags);
        g.read_snapshot = None;
        g.excl_guard = excl_guard;
        drop(g);
        Ok((qid, 65_536))
    }

    async fn read(&self, offset: u64, count: u32) -> Result<Bytes> {
        let g = self.state.lock().await;
        let Some(flags) = g.open else {
            return Err(Error::bad_fid("fid is not open"));
        };
        if !flags.can_read() {
            return Err(Error::bad_fid("fid not open for read"));
        }
        let path = g.path.clone();
        let snap = g.read_snapshot.clone();
        drop(g);

        let data = if let Some(cached) = snap {
            cached
        } else {
            let tree = self.mem.tree.read().await;
            let res = tree.nodes.get(&path).map_or_else(
                || Err(Error::not_found(format!("missing {path}"))),
                |node| match &node.kind {
                    MemNodeKind::File(file) => Ok(file.clone()),
                    MemNodeKind::Dir => {
                        Err(Error::is_dir("directory read handled at session layer"))
                    }
                    MemNodeKind::Symlink { target } => Ok(MemFile::Dense {
                        data: Bytes::from(crate::types::f9str_to_bytes(target)),
                        hash: String::new(),
                    }),
                },
            );
            drop(tree);
            res?
        };

        Ok(data.read_slice(offset, count))
    }

    async fn write(&self, offset: u64, data: &[u8]) -> Result<u32> {
        let mut g = self.state.lock().await;
        let Some(flags) = g.open else {
            return Err(Error::bad_fid("fid is not open"));
        };
        if !flags.can_write() {
            return Err(Error::bad_fid("fid not open for write"));
        }
        let path = g.path.clone();
        g.read_snapshot = None;
        drop(g);

        let written =
            u32::try_from(data.len()).map_err(|_| Error::invalid("write count overflow"))?;
        self.mem
            .update_file(&path, |file, dm_flags| {
                let is_append = flags.append() || (dm_flags & DMAPPEND) != 0;
                let write_off = if is_append { file.len() } else { offset };
                file.write_at(write_off, data)
            })
            .await?;
        Ok(written)
    }

    async fn clunk(&self) -> Result<()> {
        let mut g = self.state.lock().await;
        let path = g.path.clone();
        let was_rclose = g.open.is_some_and(OpenFlags::rclose);
        g.open = None;
        g.read_snapshot = None;
        g.excl_guard = None;
        drop(g);
        if was_rclose {
            self.mem.remove_path_single(&path).await?;
        }
        Ok(())
    }

    async fn remove(&self) -> Result<()> {
        let mut g = self.state.lock().await;
        let path = g.path.clone();
        g.open = None;
        g.read_snapshot = None;
        g.excl_guard = None;
        drop(g);
        self.mem.remove_path_single(&path).await
    }

    async fn stat(&self) -> Result<Stat> {
        let path = self.state.lock().await.path.clone();
        let tree = self.mem.tree.read().await;
        let stat = tree
            .nodes
            .get(&path)
            .map(|node| tree.node_stat(node))
            .ok_or_else(|| Error::not_found(format!("missing {path}")))?;
        drop(tree);
        self.set_last_qid(stat.qid);
        Ok(stat)
    }

    async fn wstat(&self, changes: &StatChanges) -> Result<()> {
        let mut g = self.state.lock().await;
        let path = g.path.clone();
        if changes.size.is_some() {
            g.read_snapshot = None;
        }
        drop(g);
        if let Some(size) = changes.size {
            self.mem
                .update_file(&path, |file, _| file.resize(size))
                .await?;
        }

        let mut tree = self.mem.tree.write().await;
        let ts = self.mem.next_timestamp();
        let Some(node) = tree.nodes.get_mut(&path) else {
            return Err(Error::not_found(format!("missing {path}")));
        };
        let meta_changed = apply_wstat_metadata(node, changes, ts);
        if meta_changed && changes.size.is_none() {
            let entry_snapshot = node.to_index_entry();
            let seq = self.mem.event_log.push_with(|seq| {
                let mut e = entry_snapshot;
                e.version = seq;
                EventRecord::Put {
                    seq,
                    entry: e,
                    dev: None,
                }
            });
            node.version = seq;
        }
        let maybe_rename = changes.name.clone();
        drop(tree);

        if let Some(new_name) = maybe_rename {
            if !is_valid_component(&new_name) {
                return Err(Error::invalid("invalid rename target name"));
            }
            if crate::types::f9str_to_bytes(&new_name).len() > 255 {
                return Err(Error::name_too_long("rename target exceeds 255 bytes"));
            }
            if path == "/" {
                return Err(Error::perm("cannot rename root directory"));
            }
            let new_path = join_scope_path(parent_path(&path), &new_name);
            if new_path != path {
                self.mem.rename_subtree(&path, &new_path, false).await?;
                self.state.lock().await.path = new_path;
            }
        }
        Ok(())
    }

    async fn readdir(&self) -> Result<Vec<Stat>> {
        let dir_path = self.state.lock().await.path.clone();
        let tree = self.mem.tree.read().await;
        let Some(dir_node) = tree.nodes.get(&dir_path) else {
            return Err(Error::not_found(format!("missing {dir_path}")));
        };
        if !dir_node.is_dir() {
            return Err(Error::not_dir(format!("{dir_path} is not a directory")));
        }
        let prefix = if dir_path == "/" {
            "/".to_owned()
        } else {
            format!("{dir_path}/")
        };
        let mut children = Vec::new();
        for (path, node) in tree.nodes.range(prefix.clone()..) {
            let Some(rest) = path.strip_prefix(&prefix) else {
                break;
            };
            if !rest.is_empty() && !rest.contains('/') {
                children.push(tree.node_stat(node));
            }
        }
        drop(tree);
        Ok(children)
    }

    async fn mkdir(&self, name: &str, perm: u32) -> Result<Qid> {
        let dir_path = self.state.lock().await.path.clone();
        let child = self
            .mem
            .create_entry(&dir_path, name, perm, DMDIR, None, (self.uid, &self.uname))
            .await?;
        let tree = self.mem.tree.read().await;
        tree.nodes
            .get(&child)
            .map(MemNode::qid)
            .ok_or_else(|| Error::io("created directory missing"))
    }

    async fn symlink(&self, name: &str, target: &str) -> Result<Qid> {
        let dir_path = self.state.lock().await.path.clone();
        let child = self
            .mem
            .create_entry(
                &dir_path,
                name,
                0o777,
                DMSYMLINK,
                Some(target),
                (self.uid, &self.uname),
            )
            .await?;
        let tree = self.mem.tree.read().await;
        tree.nodes
            .get(&child)
            .map(MemNode::qid)
            .ok_or_else(|| Error::io("created symlink missing"))
    }

    async fn unlink_at(&self, name: &str, is_dir: bool) -> Result<()> {
        if !is_valid_component(name) {
            return Err(Error::invalid("invalid unlink name"));
        }
        let dir_path = self.state.lock().await.path.clone();
        let child = join_scope_path(&dir_path, name);
        let tree = self.mem.tree.read().await;
        let Some(node) = tree.nodes.get(&child) else {
            return Err(Error::not_found(format!("missing {child}")));
        };
        let child_is_dir = node.is_dir();
        drop(tree);
        if is_dir && !child_is_dir {
            return Err(Error::not_dir(format!("{child} is not a directory")));
        }
        if !is_dir && child_is_dir {
            return Err(Error::is_dir(format!("{child} is a directory")));
        }
        self.mem.remove_path_single(&child).await
    }

    async fn rename_at(&self, old_name: &str, new_dir: &dyn Fid, new_name: &str) -> Result<()> {
        if !is_valid_component(old_name) || !is_valid_component(new_name) {
            return Err(Error::invalid("invalid rename name"));
        }
        let Some(new_mem_fid) = new_dir.as_any().downcast_ref::<Self>() else {
            return Err(Error::cross_dev());
        };
        if !Arc::ptr_eq(&self.mem, &new_mem_fid.mem) {
            return Err(Error::cross_dev());
        }
        let old_dir_path = self.state.lock().await.path.clone();
        let new_dir_path = new_mem_fid.state.lock().await.path.clone();
        let from = join_scope_path(&old_dir_path, old_name);
        let to = join_scope_path(&new_dir_path, new_name);
        self.mem.rename_subtree(&from, &to, true).await
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[async_trait]
impl DotFsBackend for MemService {
    fn capabilities(&self) -> DotFsCaps {
        DotFsCaps::full_sync()
    }

    fn event_log(&self) -> &Arc<EventLog> {
        &self.event_log
    }

    async fn snapshot(&self) -> Result<(u64, Vec<IndexEntry>)> {
        let tree = self.tree.read().await;
        let seq = self.event_log.current_seq();
        let mut entries: Vec<IndexEntry> =
            tree.nodes.values().map(MemNode::to_index_entry).collect();
        drop(tree);
        entries.sort_by(|a, b| compare_paths(&a.path, &b.path));
        Ok((seq, entries))
    }

    async fn stat_entry(&self, path: &str) -> Result<Option<IndexEntry>> {
        let tree = self.tree.read().await;
        Ok(tree.nodes.get(path).map(MemNode::to_index_entry))
    }

    async fn ctl_mkdir(&self, path: &str, base: Base, dev: Option<&str>) -> CtlReply {
        let mut tree = self.tree.write().await;
        if let Some(existing) = tree.nodes.get(path) {
            return CtlReply::Conflict {
                version: existing.version,
                msg: None,
            };
        }
        if let Some(expected) = base.explicit()
            && expected != 0
        {
            return CtlReply::Conflict {
                version: 0,
                msg: None,
            };
        }
        let parent = parent_path(path);
        let Some(pnode) = tree.nodes.get(parent) else {
            return CtlReply::Missing(format!("missing parent {parent}"));
        };
        if !pnode.is_dir() {
            return CtlReply::Invalid(format!("{parent} is not a directory"));
        }
        let ts = self.next_timestamp();
        let mut node = MemNode {
            path: path.to_owned(),
            kind: MemNodeKind::Dir,
            qid_path: self.alloc_qid_path(path),
            perm: 0o755,
            dm_flags: 0,
            atime_sec: ts.sec,
            atime_nsec: ts.nsec,
            mtime_sec: ts.sec,
            mtime_nsec: ts.nsec,
            ctime_sec: ts.sec,
            ctime_nsec: ts.nsec,
            uid_num: 0,
            gid_num: 0,
            uname: "adm".to_owned(),
            gname: "adm".to_owned(),
            muid: "adm".to_owned(),
            version: 0,
            flags: Flags::empty(),
        };
        let dev_owned = dev.map(str::to_owned);
        let seq = self.event_log.push_with(|seq| {
            node.version = seq;
            EventRecord::Put {
                seq,
                entry: node.to_index_entry(),
                dev: dev_owned,
            }
        });
        node.version = seq;
        tree.nodes.insert(path.to_owned(), node);
        touch_parent_dir(&mut tree.nodes, path, ts);
        drop(tree);
        CtlReply::OkVersion(seq)
    }

    async fn ctl_rm(&self, path: &str, base: Base, dev: Option<&str>) -> CtlReply {
        let mut tree = self.tree.write().await;
        let Some(existing) = tree.nodes.get(path) else {
            return CtlReply::Missing(format!("missing {path}"));
        };
        if !base.matches(existing.version) {
            return CtlReply::Conflict {
                version: existing.version,
                msg: None,
            };
        }
        if existing.is_dir() && tree.nodes.keys().any(|k| k != path && within_path(k, path)) {
            return CtlReply::Invalid("directory is not empty".to_owned());
        }
        let ts = self.next_timestamp();
        tree.nodes.remove(path);
        touch_parent_dir(&mut tree.nodes, path, ts);
        let dev_owned = dev.map(str::to_owned);
        let seq = self.event_log.push_with(|seq| EventRecord::Del {
            seq,
            path: path.to_owned(),
            dev: dev_owned,
        });
        drop(tree);
        CtlReply::OkVersion(seq)
    }

    async fn ctl_rmtree(&self, path: &str, base: Base, dev: Option<&str>) -> CtlReply {
        let mut tree = self.tree.write().await;
        let Some(existing) = tree.nodes.get(path) else {
            return CtlReply::Missing(format!("missing {path}"));
        };
        if !base.matches(existing.version) {
            return CtlReply::Conflict {
                version: existing.version,
                msg: None,
            };
        }
        let victims: Vec<String> = tree
            .nodes
            .keys()
            .filter(|k| within_path(k, path))
            .cloned()
            .collect();
        let ts = self.next_timestamp();
        for k in victims {
            tree.nodes.remove(&k);
        }
        touch_parent_dir(&mut tree.nodes, path, ts);
        let dev_owned = dev.map(str::to_owned);
        let seq = self.event_log.push_with(|seq| EventRecord::Del {
            seq,
            path: path.to_owned(),
            dev: dev_owned,
        });
        drop(tree);
        CtlReply::OkVersion(seq)
    }

    async fn ctl_mv(
        &self,
        from: &str,
        to: &str,
        base: Base,
        to_base: Base,
        dev: Option<&str>,
    ) -> CtlReply {
        if within_path(to, from) {
            return CtlReply::Invalid("cannot move path onto or into itself".to_owned());
        }
        let mut tree = self.tree.write().await;
        let Some(src) = tree.nodes.get(from) else {
            return CtlReply::Missing(format!("missing {from}"));
        };
        let src_ver = src.version;
        let src_is_dir = src.is_dir();

        let dst_parent = parent_path(to);
        let Some(dst_parent_node) = tree.nodes.get(dst_parent) else {
            return CtlReply::Missing(format!("missing parent {dst_parent}"));
        };
        if !dst_parent_node.is_dir() {
            return CtlReply::Invalid("destination parent is not a directory".to_owned());
        }

        if let Some(dst) = tree.nodes.get(to) {
            if src_is_dir != dst.is_dir() {
                return CtlReply::Invalid(
                    "cannot overwrite file with directory or vice versa".to_owned(),
                );
            }
            if dst.is_dir() && tree.nodes.keys().any(|k| k != to && within_path(k, to)) {
                return CtlReply::Invalid("destination directory is not empty".to_owned());
            }
            if !base.matches(src_ver) {
                return CtlReply::Conflict {
                    version: src_ver,
                    msg: None,
                };
            }
            if !to_base.matches(dst.version) {
                return CtlReply::Conflict {
                    version: dst.version,
                    msg: None,
                };
            }
            tree.nodes.remove(to);
        } else {
            if !base.matches(src_ver) {
                return CtlReply::Conflict {
                    version: src_ver,
                    msg: None,
                };
            }
            if !to_base.matches(0) {
                return CtlReply::Conflict {
                    version: 0,
                    msg: None,
                };
            }
        }

        let moved_keys: Vec<String> = tree
            .nodes
            .keys()
            .filter(|k| within_path(k, from))
            .cloned()
            .collect();
        let dev_owned = dev.map(str::to_owned);
        let ts = self.next_timestamp();
        let seq = self.event_log.push_with(|seq| EventRecord::Mv {
            seq,
            from: from.to_owned(),
            to: to.to_owned(),
            dev: dev_owned,
        });
        let mut reinserts = Vec::with_capacity(moved_keys.len());
        for old_k in moved_keys {
            if let Some(mut node) = tree.nodes.remove(&old_k) {
                let new_k = rebase_path(&old_k, from, to);
                node.path.clone_from(&new_k);
                if old_k == from {
                    node.version = seq;
                    node.ctime_sec = ts.sec;
                    node.ctime_nsec = ts.nsec;
                }
                reinserts.push((new_k, node));
            }
        }
        for (new_k, node) in reinserts {
            tree.nodes.insert(new_k, node);
        }
        touch_parent_dir(&mut tree.nodes, from, ts);
        touch_parent_dir(&mut tree.nodes, to, ts);
        drop(tree);
        CtlReply::OkVersion(seq)
    }

    async fn ctl_cp(&self, from: &str, to: &str, to_base: Base, dev: Option<&str>) -> CtlReply {
        let mut tree = self.tree.write().await;
        let Some(src) = tree.nodes.get(from).cloned() else {
            return CtlReply::Missing(format!("missing {from}"));
        };
        if src.is_dir() {
            return CtlReply::Invalid("cannot cp a directory".to_owned());
        }
        let dst_parent = parent_path(to);
        let Some(dst_parent_node) = tree.nodes.get(dst_parent) else {
            return CtlReply::Missing(format!("missing parent {dst_parent}"));
        };
        if !dst_parent_node.is_dir() {
            return CtlReply::Invalid("destination parent is not a directory".to_owned());
        }
        let dst_existing = tree.nodes.get(to);
        if dst_existing.is_some_and(MemNode::is_dir) {
            return CtlReply::Invalid("cannot overwrite directory with cp".to_owned());
        }
        let dst_ver = dst_existing.map_or(0, |n| n.version);
        if !to_base.matches(dst_ver) {
            return CtlReply::Conflict {
                version: dst_ver,
                msg: None,
            };
        }
        let ts = self.next_timestamp();
        let mut copy_node = MemNode {
            path: to.to_owned(),
            kind: src.kind,
            qid_path: dst_existing.map_or_else(|| self.alloc_qid_path(to), |n| n.qid_path),
            perm: src.perm,
            dm_flags: src.dm_flags,
            atime_sec: ts.sec,
            atime_nsec: ts.nsec,
            mtime_sec: src.mtime_sec,
            mtime_nsec: src.mtime_nsec,
            ctime_sec: ts.sec,
            ctime_nsec: ts.nsec,
            uid_num: src.uid_num,
            gid_num: src.gid_num,
            uname: src.uname,
            gname: src.gname,
            muid: src.muid,
            version: 0,
            flags: dst_existing.map_or_else(Flags::empty, |n| n.flags.clone()),
        };
        let dev_owned = dev.map(str::to_owned);
        let seq = self.event_log.push_with(|seq| {
            copy_node.version = seq;
            EventRecord::Put {
                seq,
                entry: copy_node.to_index_entry(),
                dev: dev_owned,
            }
        });
        copy_node.version = seq;
        tree.nodes.insert(to.to_owned(), copy_node);
        touch_parent_dir(&mut tree.nodes, to, ts);
        drop(tree);
        CtlReply::OkVersion(seq)
    }

    async fn ctl_flags(&self, path: &str, flags: Flags, dev: Option<&str>) -> CtlReply {
        if flags.has('i') {
            return CtlReply::Invalid("nested index flag i is not supported".to_owned());
        }
        let mut tree = self.tree.write().await;
        let Some(node) = tree.nodes.get_mut(path) else {
            return CtlReply::Missing(format!("missing {path}"));
        };
        node.flags = flags.clone();
        let dev_owned = dev.map(str::to_owned);
        let seq = self.event_log.push_with(|seq| EventRecord::Flags {
            seq,
            path: path.to_owned(),
            flags,
            dev: dev_owned,
        });
        node.version = seq;
        drop(tree);
        CtlReply::OkVersion(seq)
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
        let mut tree = self.tree.write().await;
        let parent = parent_path(path);
        let Some(pnode) = tree.nodes.get(parent) else {
            return CtlReply::Missing(format!("missing parent {parent}"));
        };
        if !pnode.is_dir() {
            return CtlReply::Invalid("parent is not a directory".to_owned());
        }
        let existing = tree.nodes.get(path);
        if existing.is_some_and(MemNode::is_dir) {
            return CtlReply::Invalid("cannot overwrite directory with commit".to_owned());
        }
        let cur_ver = existing.map_or(0, |n| n.version);
        if cur_ver != base {
            return CtlReply::Conflict {
                version: cur_ver,
                msg: None,
            };
        }
        let preserved_flags = existing.map_or_else(Flags::empty, |n| n.flags.clone());
        let qid_p = existing.map_or_else(|| self.alloc_qid_path(path), |n| n.qid_path);
        let mem_file = MemFile::from_dense_with_hash(data, hash.clone(), &mut tree.blobs_by_hash);

        let ts = self.next_timestamp();
        let mut node = MemNode {
            path: path.to_owned(),
            kind: MemNodeKind::File(mem_file),
            qid_path: qid_p,
            perm: mode & 0o7777,
            dm_flags: 0,
            atime_sec: ts.sec,
            atime_nsec: ts.nsec,
            mtime_sec: mtime,
            mtime_nsec: 0,
            ctime_sec: ts.sec,
            ctime_nsec: ts.nsec,
            uid_num: 0,
            gid_num: 0,
            uname: "adm".to_owned(),
            gname: "adm".to_owned(),
            muid: "adm".to_owned(),
            version: 0,
            flags: preserved_flags,
        };
        let dev_owned = dev.map(str::to_owned);
        let seq = self.event_log.push_with(|seq| {
            node.version = seq;
            EventRecord::Put {
                seq,
                entry: node.to_index_entry(),
                dev: dev_owned,
            }
        });
        node.version = seq;
        tree.nodes.insert(path.to_owned(), node);
        touch_parent_dir(&mut tree.nodes, path, ts);
        drop(tree);
        CtlReply::OkVersionHash(seq, hash)
    }

    async fn ctl_lookup_hash(&self, hash: &str) -> Option<Bytes> {
        let tree = self.tree.read().await;
        let out = tree.blobs_by_hash.get(hash).cloned().or_else(|| {
            tree.nodes.values().find_map(|node| {
                if let MemNodeKind::File(MemFile::Dense {
                    data,
                    hash: node_hash,
                }) = &node.kind
                    && node_hash == hash
                {
                    Some(data.clone())
                } else {
                    None
                }
            })
        });
        drop(tree);
        out
    }
}

fn apply_wstat_metadata(node: &mut MemNode, changes: &StatChanges, ts: Timestamp) -> bool {
    let bump_ctime = changes.ctime_now
        || changes.perm.is_some()
        || changes.uid_num.is_some()
        || changes.gid_num.is_some()
        || changes.uname.is_some()
        || changes.gname.is_some();
    let mut meta_changed = bump_ctime;
    if let Some(perm) = changes.perm {
        node.perm = perm & 0o7777;
    }
    if let Some(uid) = changes.uid_num {
        node.uid_num = uid;
    }
    if let Some(gid) = changes.gid_num {
        node.gid_num = gid;
    }
    if let Some(ref uname) = changes.uname {
        node.uname.clone_from(uname);
    }
    if let Some(ref gname) = changes.gname {
        node.gname.clone_from(gname);
    }
    if let Some(atime) = changes.atime {
        match atime {
            TimeChange::Now => {
                node.atime_sec = ts.sec;
                node.atime_nsec = ts.nsec;
            }
            TimeChange::Set { sec, nsec } => {
                node.atime_sec = i64::try_from(sec).unwrap_or(i64::MAX);
                node.atime_nsec = clamp_nsec(nsec);
            }
        }
    }
    if let Some(mtime) = changes.mtime {
        match mtime {
            TimeChange::Now => {
                node.mtime_sec = ts.sec;
                node.mtime_nsec = ts.nsec;
            }
            TimeChange::Set { sec, nsec } => {
                node.mtime_sec = i64::try_from(sec).unwrap_or(i64::MAX);
                node.mtime_nsec = clamp_nsec(nsec);
            }
        }
        meta_changed = true;
    }
    if bump_ctime {
        node.ctime_sec = ts.sec;
        node.ctime_nsec = ts.nsec;
    }
    meta_changed
}

fn join_scope_path(dir: &str, name: &str) -> String {
    if dir == "/" {
        format!("/{name}")
    } else {
        format!("{dir}/{name}")
    }
}

fn touch_parent_dir(nodes: &mut BTreeMap<String, MemNode>, child_path: &str, ts: Timestamp) {
    if child_path == "/" {
        return;
    }
    if let Some(p) = nodes.get_mut(parent_path(child_path)) {
        p.mtime_sec = ts.sec;
        p.mtime_nsec = ts.nsec;
        p.ctime_sec = ts.sec;
        p.ctime_nsec = ts.nsec;
    }
}

fn clamp_nsec(nsec: u64) -> u64 {
    nsec.min(999_999_999)
}

fn split_unix_nanos(ns: u64) -> Timestamp {
    let sec = ns
        .checked_div(1_000_000_000)
        .and_then(|v| i64::try_from(v).ok())
        .unwrap_or(i64::MAX);
    let nsec = ns.checked_rem(1_000_000_000).unwrap_or(0);
    Timestamp { sec, nsec }
}

#[cfg(not(target_arch = "wasm32"))]
fn now_unix_nanos() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_nanos()).ok())
        .unwrap_or(1_000_000_000)
}

#[cfg(target_arch = "wasm32")]
const fn now_unix_nanos() -> u64 {
    1_000_000_000
}
