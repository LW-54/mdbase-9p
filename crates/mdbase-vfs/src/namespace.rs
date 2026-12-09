use async_trait::async_trait;

use crate::ctl::CtlOpenState;
use crate::error::{Result, VfsError};
use crate::qid::Qid;
use crate::raw::RawOpenState;
use crate::types::{DirEntry, EntryAttr, OpenFlags, SetAttr};

/// Per-fid open state owned by a [`VfsHandle`](crate::vfs::VfsHandle).
pub enum OpenHandle {
    Raw(RawOpenState),
    Ctl(CtlOpenState),
}

/// Pluggable virtual namespace mounted under a top-level root folder (e.g. `/raw`, `/ctl`).
///
/// Future Memex namespaces (`/records`, `/where`, `/by`, `/views`, `/lens`, `/q`) implement
/// this exact trait and register into [`MdbaseVfs`](crate::vfs::MdbaseVfs).
#[async_trait]
pub trait Namespace: Send + Sync {
    fn name(&self) -> &'static str;

    async fn walk_one(&self, rel_dir: &str, child: &str) -> Result<Qid>;

    async fn getattr(&self, rel_path: &str, open_handle: Option<&OpenHandle>) -> Result<EntryAttr>;

    async fn setattr(
        &self,
        _rel_path: &str,
        _open_handle: Option<&mut OpenHandle>,
        _attr: SetAttr,
    ) -> Result<()> {
        Err(VfsError::ReadOnly)
    }

    async fn readdir(&self, rel_dir: &str) -> Result<Vec<DirEntry>>;

    async fn open(&self, rel_path: &str, flags: OpenFlags) -> Result<(Qid, OpenHandle)>;

    async fn create(
        &self,
        _rel_dir: &str,
        _name: &str,
        _flags: OpenFlags,
        _mode: u32,
    ) -> Result<(Qid, OpenHandle)> {
        Err(VfsError::ReadOnly)
    }

    async fn mkdir(&self, _rel_dir: &str, _name: &str, _mode: u32) -> Result<Qid> {
        Err(VfsError::ReadOnly)
    }

    async fn read(
        &self,
        rel_path: &str,
        handle: &OpenHandle,
        offset: u64,
        count: usize,
    ) -> Result<Vec<u8>>;

    async fn write(
        &self,
        _rel_path: &str,
        _handle: &mut OpenHandle,
        _offset: u64,
        _data: &[u8],
    ) -> Result<usize> {
        Err(VfsError::ReadOnly)
    }

    async fn fsync(&self, _rel_path: &str, _handle: &mut OpenHandle) -> Result<()> {
        Ok(())
    }

    async fn clunk(&self, _rel_path: &str, _handle: OpenHandle) -> Result<()> {
        Ok(())
    }

    async fn rename(
        &self,
        _old_dir: &str,
        _old_name: &str,
        _new_dir: &str,
        _new_name: &str,
    ) -> Result<()> {
        Err(VfsError::ReadOnly)
    }

    async fn unlink(&self, _rel_dir: &str, _name: &str, _is_dir: bool) -> Result<()> {
        Err(VfsError::ReadOnly)
    }
}
