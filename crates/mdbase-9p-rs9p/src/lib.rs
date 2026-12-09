//! Thin `9P2000.L` server adapter over [`mdbase_vfs::MdbaseVfs`] using [`rs9p`].

pub mod convert;
mod dispatch;

use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use mdbase_vfs::{MdbaseVfs, QidKind, VfsHandle};
use nix::libc;
use rs9p::error::errno;
use rs9p::srv::{FId, Filesystem};
use rs9p::{
    Data, DirEntry, DirEntryData, Error, FCall, GetAttrMask, P92000L, QId, Result, SetAttr,
    SetAttrMask, StatFs, VERSION_UNKNOWN,
};
use tokio::sync::RwLock;

use crate::convert::{
    attr_to_rs9p_stat, qid_to_rs9p, rs9p_flags_to_open_flags, rs9p_setattr_to_vfs, vfs_err_to_rs9p,
};

const MAX_READ_CHUNK: usize = 64 * 1024;
const DT_DIR: u8 = 4;
const DT_REG: u8 = 8;

/// Per-fid wrapper holding an optional [`VfsHandle`].
#[derive(Default)]
pub struct Rs9pFid {
    handle: RwLock<Option<VfsHandle>>,
}

pub(crate) type FidSlot = Rs9pFid;

/// `rs9p::srv::Filesystem` implementation delegating all VFS operations to [`MdbaseVfs`].
#[derive(Clone)]
pub struct Rs9pServer {
    vfs: Arc<MdbaseVfs>,
    uid: u32,
    gid: u32,
}

impl Rs9pServer {
    #[must_use]
    pub fn new(vfs: Arc<MdbaseVfs>) -> Self {
        let uid = nix::unistd::Uid::current().as_raw();
        let gid = nix::unistd::Gid::current().as_raw();
        Self { vfs, uid, gid }
    }

    #[must_use]
    pub const fn with_ids(vfs: Arc<MdbaseVfs>, uid: u32, gid: u32) -> Self {
        Self { vfs, uid, gid }
    }

    pub(crate) fn handle_version(msize: u32, version: &str) -> FCall {
        FCall::RVersion {
            msize: msize.min(1024 * 1024),
            version: if ver_match(version) {
                P92000L.to_owned()
            } else {
                VERSION_UNKNOWN.to_owned()
            },
        }
    }

    pub(crate) async fn handle_attach(&self, slot: &FidSlot, aname: &str) -> Result<FCall> {
        let handle = self.vfs.attach(aname).map_err(|e| vfs_err_to_rs9p(&e))?;
        let qid = qid_to_rs9p(handle.qid);
        *slot.handle.write().await = Some(handle);
        Ok(FCall::RAttach { qid })
    }

    pub(crate) async fn handle_walk(
        &self,
        src: &FidSlot,
        dst: &FidSlot,
        same_fid: bool,
        wnames: &[String],
    ) -> Result<FCall> {
        let orig = src
            .handle
            .read()
            .await
            .clone()
            .ok_or(Error::No(errno::EBADF))?;

        if wnames.is_empty() {
            *dst.handle.write().await = Some(orig);
            return Ok(FCall::RWalk { wqids: Vec::new() });
        }

        let mut cur = orig.clone();
        let mut wqids: Vec<QId> = Vec::with_capacity(wnames.len());

        for (i, name) in wnames.iter().enumerate() {
            match self.vfs.walk_step(&cur, name).await {
                Ok(next) => {
                    wqids.push(qid_to_rs9p(next.qid));
                    cur = next;
                }
                Err(e) => {
                    if i == 0 {
                        return Err(vfs_err_to_rs9p(&e));
                    }
                    if same_fid {
                        *dst.handle.write().await = Some(orig);
                    } else {
                        *dst.handle.write().await = Some(cur);
                    }
                    return Ok(FCall::RWalk { wqids });
                }
            }
        }

        *dst.handle.write().await = Some(cur);
        Ok(FCall::RWalk { wqids })
    }

    pub(crate) async fn handle_getattr(
        &self,
        slot: &FidSlot,
        req_mask: GetAttrMask,
    ) -> Result<FCall> {
        let guard = slot.handle.read().await;
        let handle = guard.as_ref().ok_or(Error::No(errno::EBADF))?;
        let attr = self
            .vfs
            .getattr(handle)
            .await
            .map_err(|e| vfs_err_to_rs9p(&e))?;
        drop(guard);
        Ok(FCall::RGetAttr {
            valid: req_mask,
            qid: qid_to_rs9p(attr.qid),
            stat: attr_to_rs9p_stat(&attr, self.uid, self.gid),
        })
    }

    pub(crate) async fn handle_setattr(
        &self,
        slot: &FidSlot,
        valid: SetAttrMask,
        stat: &SetAttr,
    ) -> Result<FCall> {
        let mut guard = slot.handle.write().await;
        let handle = guard.as_mut().ok_or(Error::No(errno::EBADF))?;
        self.vfs
            .setattr(handle, rs9p_setattr_to_vfs(valid, stat))
            .await
            .map_err(|e| vfs_err_to_rs9p(&e))?;
        drop(guard);
        Ok(FCall::RSetAttr)
    }

    pub(crate) async fn handle_readdir(
        &self,
        slot: &FidSlot,
        offset: u64,
        count: u32,
    ) -> Result<FCall> {
        let guard = slot.handle.read().await;
        let handle = guard.as_ref().ok_or(Error::No(errno::EBADF))?;

        let cur_attr = self
            .vfs
            .getattr(handle)
            .await
            .map_err(|e| vfs_err_to_rs9p(&e))?;
        let parent_handle = self
            .vfs
            .walk_step(handle, "..")
            .await
            .map_err(|e| vfs_err_to_rs9p(&e))?;
        let entries = self
            .vfs
            .readdir(handle)
            .await
            .map_err(|e| vfs_err_to_rs9p(&e))?;
        drop(guard);

        let mut all: Vec<DirEntry> = Vec::with_capacity(entries.len().saturating_add(2));
        all.push(DirEntry {
            qid: qid_to_rs9p(cur_attr.qid),
            offset: 1,
            typ: DT_DIR,
            name: ".".to_owned(),
        });
        all.push(DirEntry {
            qid: qid_to_rs9p(parent_handle.qid),
            offset: 2,
            typ: DT_DIR,
            name: "..".to_owned(),
        });
        for (idx, entry) in entries.into_iter().enumerate() {
            let typ = if entry.qid.kind == QidKind::Dir {
                DT_DIR
            } else {
                DT_REG
            };
            all.push(DirEntry {
                qid: qid_to_rs9p(entry.qid),
                offset: u64::try_from(idx.saturating_add(3)).unwrap_or(u64::MAX),
                typ,
                name: entry.name,
            });
        }

        let mut data = DirEntryData::new();
        let skip = usize::try_from(offset).unwrap_or(usize::MAX);
        for dirent in all.into_iter().skip(skip) {
            if data.size().saturating_add(dirent.size()) > count {
                break;
            }
            data.push(dirent);
        }

        Ok(FCall::RReadDir { data })
    }

    pub(crate) async fn handle_lopen(&self, slot: &FidSlot, flags: u32) -> Result<FCall> {
        let mut guard = slot.handle.write().await;
        let handle = guard.as_mut().ok_or(Error::No(errno::EBADF))?;
        let open_flags = rs9p_flags_to_open_flags(flags);
        let qid = self
            .vfs
            .open(handle, open_flags)
            .await
            .map_err(|e| vfs_err_to_rs9p(&e))?;
        drop(guard);
        Ok(FCall::RlOpen {
            qid: qid_to_rs9p(qid),
            iounit: 0,
        })
    }

    pub(crate) async fn handle_lcreate(
        &self,
        slot: &FidSlot,
        name: &str,
        flags: u32,
        mode: u32,
    ) -> Result<FCall> {
        let mut guard = slot.handle.write().await;
        let handle = guard.as_mut().ok_or(Error::No(errno::EBADF))?;
        let open_flags = rs9p_flags_to_open_flags(flags);
        let qid = self
            .vfs
            .create(handle, name, open_flags, mode)
            .await
            .map_err(|e| vfs_err_to_rs9p(&e))?;
        drop(guard);
        Ok(FCall::RlCreate {
            qid: qid_to_rs9p(qid),
            iounit: 0,
        })
    }

    pub(crate) async fn handle_mkdir(
        &self,
        slot: &FidSlot,
        name: &str,
        mode: u32,
    ) -> Result<FCall> {
        let guard = slot.handle.read().await;
        let handle = guard.as_ref().ok_or(Error::No(errno::EBADF))?;
        let qid = self
            .vfs
            .mkdir(handle, name, mode)
            .await
            .map_err(|e| vfs_err_to_rs9p(&e))?;
        drop(guard);
        Ok(FCall::RMkDir {
            qid: qid_to_rs9p(qid),
        })
    }

    pub(crate) async fn handle_read(
        &self,
        slot: &FidSlot,
        offset: u64,
        count: u32,
    ) -> Result<FCall> {
        let guard = slot.handle.read().await;
        let handle = guard.as_ref().ok_or(Error::No(errno::EBADF))?;
        let max_read = usize::try_from(count)
            .unwrap_or(usize::MAX)
            .min(MAX_READ_CHUNK);
        let bytes = self
            .vfs
            .read(handle, offset, max_read)
            .await
            .map_err(|e| vfs_err_to_rs9p(&e))?;
        drop(guard);
        Ok(FCall::RRead { data: Data(bytes) })
    }

    pub(crate) async fn handle_write(
        &self,
        slot: &FidSlot,
        offset: u64,
        data: &Data,
    ) -> Result<FCall> {
        let mut guard = slot.handle.write().await;
        let handle = guard.as_mut().ok_or(Error::No(errno::EBADF))?;
        let written = self
            .vfs
            .write(handle, offset, &data.0)
            .await
            .map_err(|e| vfs_err_to_rs9p(&e))?;
        drop(guard);
        Ok(FCall::RWrite {
            count: u32::try_from(written).unwrap_or(u32::MAX),
        })
    }

    pub(crate) async fn handle_fsync(&self, slot: &FidSlot) -> Result<FCall> {
        let mut guard = slot.handle.write().await;
        let handle = guard.as_mut().ok_or(Error::No(errno::EBADF))?;
        self.vfs
            .fsync(handle)
            .await
            .map_err(|e| vfs_err_to_rs9p(&e))?;
        drop(guard);
        Ok(FCall::RFSync)
    }

    pub(crate) async fn handle_rename(
        &self,
        src: &FidSlot,
        dst_dir: &FidSlot,
        name: &str,
    ) -> Result<FCall> {
        let old_path = src
            .handle
            .read()
            .await
            .as_ref()
            .ok_or(Error::No(errno::EBADF))?
            .path
            .clone();
        let (old_parent_path, old_name) =
            old_path.rsplit_once('/').ok_or(Error::No(errno::EROFS))?;
        let mut old_dir = self.vfs.attach("").map_err(|e| vfs_err_to_rs9p(&e))?;
        for comp in old_parent_path.split('/').filter(|s| !s.is_empty()) {
            old_dir = self
                .vfs
                .walk_step(&old_dir, comp)
                .await
                .map_err(|e| vfs_err_to_rs9p(&e))?;
        }

        let new_guard = dst_dir.handle.read().await;
        let new_dir = new_guard.as_ref().ok_or(Error::No(errno::EBADF))?;
        self.vfs
            .rename(&old_dir, old_name, new_dir, name)
            .await
            .map_err(|e| vfs_err_to_rs9p(&e))?;
        drop(new_guard);
        Ok(FCall::RRename)
    }

    pub(crate) async fn handle_renameat(
        &self,
        old_dir_slot: &FidSlot,
        oldname: &str,
        new_dir_slot: &FidSlot,
        newname: &str,
    ) -> Result<FCall> {
        let old_guard = old_dir_slot.handle.read().await;
        let old_dir = old_guard.as_ref().ok_or(Error::No(errno::EBADF))?;
        let new_guard = new_dir_slot.handle.read().await;
        let new_dir = new_guard.as_ref().ok_or(Error::No(errno::EBADF))?;
        self.vfs
            .rename(old_dir, oldname, new_dir, newname)
            .await
            .map_err(|e| vfs_err_to_rs9p(&e))?;
        drop(new_guard);
        drop(old_guard);
        Ok(FCall::RRenameAt)
    }

    pub(crate) async fn handle_unlinkat(
        &self,
        dir_slot: &FidSlot,
        name: &str,
        flags: u32,
    ) -> Result<FCall> {
        let guard = dir_slot.handle.read().await;
        let dir_handle = guard.as_ref().ok_or(Error::No(errno::EBADF))?;
        let is_dir = (flags & libc::AT_REMOVEDIR.cast_unsigned()) != 0;
        self.vfs
            .unlink(dir_handle, name, is_dir)
            .await
            .map_err(|e| vfs_err_to_rs9p(&e))?;
        drop(guard);
        Ok(FCall::RUnlinkAt)
    }

    pub(crate) async fn handle_remove(&self, slot: &FidSlot) -> Result<FCall> {
        let mut guard = slot.handle.write().await;
        let handle = guard.take().ok_or(Error::No(errno::EBADF))?;
        drop(guard);
        self.vfs
            .remove_handle(&handle)
            .await
            .map_err(|e| vfs_err_to_rs9p(&e))?;
        Ok(FCall::RRemove)
    }

    pub(crate) async fn handle_clunk(&self, slot: &FidSlot) -> Result<FCall> {
        let mut guard = slot.handle.write().await;
        if let Some(mut handle) = guard.take() {
            drop(guard);
            if let Err(err) = self.vfs.clunk(&mut handle).await {
                tracing::warn!(path = %handle.path, error = %err, "9P clunk flush failed");
            }
        }
        Ok(FCall::RClunk)
    }

    pub(crate) async fn handle_statfs(&self) -> Result<FCall> {
        let s = self.vfs.statfs().await;
        Ok(FCall::RStatFs {
            statfs: StatFs {
                typ: 0x0102_1997,
                bsize: s.bsize,
                blocks: s.blocks,
                bfree: s.bfree,
                bavail: s.bavail,
                files: s.files,
                ffree: s.ffree,
                fsid: 0,
                namelen: s.namelen,
            },
        })
    }
}

/// Serve `vfs` over a 9P2000.L Unix domain socket.
///
/// # Errors
/// Returns an error if creating parent directories, cleaning a stale socket, binding, or serving fails.
pub async fn serve_unix(vfs: Arc<MdbaseVfs>, path: impl AsRef<Path>) -> rs9p::Result<()> {
    let path = path.as_ref();
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    if path.exists() {
        // Check if an active listener is already bound; remove only if stale.
        if tokio::net::UnixStream::connect(path).await.is_ok() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                format!("socket {} is already in use", path.display()),
            )
            .into());
        }
        std::fs::remove_file(path)?;
    }
    dispatch::listen_unix(Rs9pServer::new(vfs), path).await
}

/// Serve `vfs` over a 9P2000.L TCP socket (e.g. `"127.0.0.1:5640"`).
///
/// # Errors
/// Returns an error if binding the TCP address or running the 9P server loop fails.
pub async fn serve_tcp(vfs: Arc<MdbaseVfs>, addr: &str) -> rs9p::Result<()> {
    dispatch::listen_tcp(Rs9pServer::new(vfs), addr).await
}

#[async_trait]
impl Filesystem for Rs9pServer {
    type FId = Rs9pFid;

    async fn rversion(&self, msize: u32, version: &str) -> Result<FCall> {
        Ok(Self::handle_version(msize, version))
    }

    async fn rattach(
        &self,
        fid: &FId<Self::FId>,
        _afid: Option<&FId<Self::FId>>,
        _uname: &str,
        aname: &str,
        _n_uname: u32,
    ) -> Result<FCall> {
        self.handle_attach(&fid.aux, aname).await
    }

    async fn rwalk(
        &self,
        fid: &FId<Self::FId>,
        newfid: &FId<Self::FId>,
        wnames: &[String],
    ) -> Result<FCall> {
        self.handle_walk(&fid.aux, &newfid.aux, fid.fid() == newfid.fid(), wnames)
            .await
    }

    async fn rgetattr(&self, fid: &FId<Self::FId>, req_mask: GetAttrMask) -> Result<FCall> {
        self.handle_getattr(&fid.aux, req_mask).await
    }

    async fn rsetattr(
        &self,
        fid: &FId<Self::FId>,
        valid: SetAttrMask,
        stat: &SetAttr,
    ) -> Result<FCall> {
        self.handle_setattr(&fid.aux, valid, stat).await
    }

    async fn rreaddir(&self, fid: &FId<Self::FId>, offset: u64, count: u32) -> Result<FCall> {
        self.handle_readdir(&fid.aux, offset, count).await
    }

    async fn rlopen(&self, fid: &FId<Self::FId>, flags: u32) -> Result<FCall> {
        self.handle_lopen(&fid.aux, flags).await
    }

    async fn rlcreate(
        &self,
        fid: &FId<Self::FId>,
        name: &str,
        flags: u32,
        mode: u32,
        _gid: u32,
    ) -> Result<FCall> {
        self.handle_lcreate(&fid.aux, name, flags, mode).await
    }

    async fn rmkdir(
        &self,
        dfid: &FId<Self::FId>,
        name: &str,
        mode: u32,
        _gid: u32,
    ) -> Result<FCall> {
        self.handle_mkdir(&dfid.aux, name, mode).await
    }

    async fn rread(&self, fid: &FId<Self::FId>, offset: u64, count: u32) -> Result<FCall> {
        self.handle_read(&fid.aux, offset, count).await
    }

    async fn rwrite(&self, fid: &FId<Self::FId>, offset: u64, data: &Data) -> Result<FCall> {
        self.handle_write(&fid.aux, offset, data).await
    }

    async fn rfsync(&self, fid: &FId<Self::FId>) -> Result<FCall> {
        self.handle_fsync(&fid.aux).await
    }

    async fn rrename(
        &self,
        fid: &FId<Self::FId>,
        dfid: &FId<Self::FId>,
        name: &str,
    ) -> Result<FCall> {
        self.handle_rename(&fid.aux, &dfid.aux, name).await
    }

    async fn rrenameat(
        &self,
        olddirfid: &FId<Self::FId>,
        oldname: &str,
        newdirfid: &FId<Self::FId>,
        newname: &str,
    ) -> Result<FCall> {
        self.handle_renameat(&olddirfid.aux, oldname, &newdirfid.aux, newname)
            .await
    }

    async fn runlinkat(&self, dirfid: &FId<Self::FId>, name: &str, flags: u32) -> Result<FCall> {
        self.handle_unlinkat(&dirfid.aux, name, flags).await
    }

    async fn rremove(&self, fid: &FId<Self::FId>) -> Result<FCall> {
        self.handle_remove(&fid.aux).await
    }

    async fn rclunk(&self, fid: &FId<Self::FId>) -> Result<FCall> {
        self.handle_clunk(&fid.aux).await
    }

    async fn rstatfs(&self, _fid: &FId<Self::FId>) -> Result<FCall> {
        self.handle_statfs().await
    }
}

fn ver_match(version: &str) -> bool {
    version == P92000L
}
