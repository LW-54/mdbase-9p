//! Thin `9P2000.L` server adapter over [`mdbase_vfs::MdbaseVfs`] using [`rs9p`].

pub mod convert;

use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use mdbase_vfs::{MdbaseVfs, QidKind, VfsHandle};
use nix::libc;
use rs9p::error::errno;
use rs9p::srv::{FId, Filesystem, srv_async_tcp, srv_async_unix};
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
    srv_async_unix(Rs9pServer::new(vfs), path).await
}

/// Serve `vfs` over a 9P2000.L TCP socket (e.g. `"127.0.0.1:5640"`).
///
/// # Errors
/// Returns an error if binding the TCP address or running the 9P server loop fails.
pub async fn serve_tcp(vfs: Arc<MdbaseVfs>, addr: &str) -> rs9p::Result<()> {
    srv_async_tcp(Rs9pServer::new(vfs), addr).await
}

#[async_trait]
impl Filesystem for Rs9pServer {
    type FId = Rs9pFid;

    async fn rversion(&self, msize: u32, version: &str) -> Result<FCall> {
        Ok(FCall::RVersion {
            msize: msize.min(1024 * 1024),
            version: if ver_match(version) {
                P92000L.to_owned()
            } else {
                VERSION_UNKNOWN.to_owned()
            },
        })
    }

    async fn rattach(
        &self,
        fid: &FId<Self::FId>,
        _afid: Option<&FId<Self::FId>>,
        _uname: &str,
        aname: &str,
        _n_uname: u32,
    ) -> Result<FCall> {
        let handle = self.vfs.attach(aname).map_err(|e| vfs_err_to_rs9p(&e))?;
        let qid = qid_to_rs9p(handle.qid);
        *fid.aux.handle.write().await = Some(handle);
        Ok(FCall::RAttach { qid })
    }

    async fn rwalk(
        &self,
        fid: &FId<Self::FId>,
        newfid: &FId<Self::FId>,
        wnames: &[String],
    ) -> Result<FCall> {
        let orig = fid
            .aux
            .handle
            .read()
            .await
            .clone()
            .ok_or(Error::No(errno::EBADF))?;

        if wnames.is_empty() {
            *newfid.aux.handle.write().await = Some(orig);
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
                    // Partial walk: restore `orig` if `fid == newfid` because `rs9p`'s
                    // dispatcher inserts `newfid` into `fsfids` whenever `rwalk` returns `Ok`.
                    if fid.fid() == newfid.fid() {
                        *newfid.aux.handle.write().await = Some(orig);
                    } else {
                        *newfid.aux.handle.write().await = Some(cur);
                    }
                    return Ok(FCall::RWalk { wqids });
                }
            }
        }

        *newfid.aux.handle.write().await = Some(cur);
        Ok(FCall::RWalk { wqids })
    }

    async fn rgetattr(&self, fid: &FId<Self::FId>, req_mask: GetAttrMask) -> Result<FCall> {
        let guard = fid.aux.handle.read().await;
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

    async fn rsetattr(
        &self,
        fid: &FId<Self::FId>,
        valid: SetAttrMask,
        stat: &SetAttr,
    ) -> Result<FCall> {
        let mut guard = fid.aux.handle.write().await;
        let handle = guard.as_mut().ok_or(Error::No(errno::EBADF))?;
        self.vfs
            .setattr(handle, rs9p_setattr_to_vfs(valid, stat))
            .await
            .map_err(|e| vfs_err_to_rs9p(&e))?;
        drop(guard);
        Ok(FCall::RSetAttr)
    }

    async fn rreaddir(&self, fid: &FId<Self::FId>, offset: u64, count: u32) -> Result<FCall> {
        let guard = fid.aux.handle.read().await;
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

    async fn rlopen(&self, fid: &FId<Self::FId>, flags: u32) -> Result<FCall> {
        let mut guard = fid.aux.handle.write().await;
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

    async fn rlcreate(
        &self,
        fid: &FId<Self::FId>,
        name: &str,
        flags: u32,
        mode: u32,
        _gid: u32,
    ) -> Result<FCall> {
        let mut guard = fid.aux.handle.write().await;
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

    async fn rmkdir(
        &self,
        dfid: &FId<Self::FId>,
        name: &str,
        mode: u32,
        _gid: u32,
    ) -> Result<FCall> {
        let guard = dfid.aux.handle.read().await;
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

    async fn rread(&self, fid: &FId<Self::FId>, offset: u64, count: u32) -> Result<FCall> {
        let guard = fid.aux.handle.read().await;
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

    async fn rwrite(&self, fid: &FId<Self::FId>, offset: u64, data: &Data) -> Result<FCall> {
        let mut guard = fid.aux.handle.write().await;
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

    async fn rfsync(&self, fid: &FId<Self::FId>) -> Result<FCall> {
        let mut guard = fid.aux.handle.write().await;
        let handle = guard.as_mut().ok_or(Error::No(errno::EBADF))?;
        self.vfs
            .fsync(handle)
            .await
            .map_err(|e| vfs_err_to_rs9p(&e))?;
        drop(guard);
        Ok(FCall::RFSync)
    }

    async fn rrename(
        &self,
        fid: &FId<Self::FId>,
        dfid: &FId<Self::FId>,
        name: &str,
    ) -> Result<FCall> {
        let old_path = fid
            .aux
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

        let new_guard = dfid.aux.handle.read().await;
        let new_dir = new_guard.as_ref().ok_or(Error::No(errno::EBADF))?;
        self.vfs
            .rename(&old_dir, old_name, new_dir, name)
            .await
            .map_err(|e| vfs_err_to_rs9p(&e))?;
        drop(new_guard);
        Ok(FCall::RRename)
    }

    async fn rrenameat(
        &self,
        olddirfid: &FId<Self::FId>,
        oldname: &str,
        newdirfid: &FId<Self::FId>,
        newname: &str,
    ) -> Result<FCall> {
        let old_guard = olddirfid.aux.handle.read().await;
        let old_dir = old_guard.as_ref().ok_or(Error::No(errno::EBADF))?;
        let new_guard = newdirfid.aux.handle.read().await;
        let new_dir = new_guard.as_ref().ok_or(Error::No(errno::EBADF))?;
        self.vfs
            .rename(old_dir, oldname, new_dir, newname)
            .await
            .map_err(|e| vfs_err_to_rs9p(&e))?;
        drop(new_guard);
        drop(old_guard);
        Ok(FCall::RRenameAt)
    }

    async fn runlinkat(&self, dirfid: &FId<Self::FId>, name: &str, flags: u32) -> Result<FCall> {
        let guard = dirfid.aux.handle.read().await;
        let dir_handle = guard.as_ref().ok_or(Error::No(errno::EBADF))?;
        let is_dir = (flags & libc::AT_REMOVEDIR.cast_unsigned()) != 0;
        self.vfs
            .unlink(dir_handle, name, is_dir)
            .await
            .map_err(|e| vfs_err_to_rs9p(&e))?;
        drop(guard);
        Ok(FCall::RUnlinkAt)
    }

    async fn rremove(&self, fid: &FId<Self::FId>) -> Result<FCall> {
        let mut guard = fid.aux.handle.write().await;
        let handle = guard.take().ok_or(Error::No(errno::EBADF))?;
        drop(guard);
        self.vfs
            .remove_handle(&handle)
            .await
            .map_err(|e| vfs_err_to_rs9p(&e))?;
        Ok(FCall::RRemove)
    }

    async fn rclunk(&self, fid: &FId<Self::FId>) -> Result<FCall> {
        let mut guard = fid.aux.handle.write().await;
        if let Some(mut handle) = guard.take() {
            drop(guard);
            if let Err(err) = self.vfs.clunk(&mut handle).await {
                tracing::warn!(path = %handle.path, error = %err, "9P clunk flush failed");
            }
        }
        Ok(FCall::RClunk)
    }

    async fn rstatfs(&self, _fid: &FId<Self::FId>) -> Result<FCall> {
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

fn ver_match(version: &str) -> bool {
    version == P92000L
}
