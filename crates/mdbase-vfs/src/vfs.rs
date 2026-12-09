use std::collections::BTreeMap;
use std::sync::Arc;

use mdbase_connect_client::CollectionClient;
use mdbase_connect_client::error::Result as ClientResult;

use crate::cache::CollectionCache;
use crate::ctl::{CtlNamespace, CtlState};
use crate::error::{Result, VfsError};
use crate::namespace::{Namespace, OpenHandle};
use crate::qid::{Qid, qid_dir};
use crate::raw::RawNamespace;
use crate::types::{DirEntry, EntryAttr, FsStats, OpenFlags, SetAttr};

/// Per-fid handle pointing to a path inside [`MdbaseVfs`].
pub struct VfsHandle {
    pub path: String,
    pub qid: Qid,
    pub open_state: Option<OpenHandle>,
}

impl Clone for VfsHandle {
    /// Cloning a handle only preserves path & qid (an unopened fid cloned during `walk`).
    fn clone(&self) -> Self {
        Self {
            path: self.path.clone(),
            qid: self.qid,
            open_state: None,
        }
    }
}

use tokio::sync::RwLock;

/// Protocol-agnostic synthetic VFS core for one `mdbase-connect` collection.
pub struct MdbaseVfs {
    client: Arc<CollectionClient>,
    cache: Arc<CollectionCache>,
    ctl: Arc<CtlState>,
    namespaces: RwLock<BTreeMap<String, Arc<dyn Namespace>>>,
}

impl MdbaseVfs {
    /// Initialize cache + live change feed and mount the core `/raw` and `/ctl` namespaces.
    ///
    /// # Errors
    /// Returns an error if the initial collection hydration RPC fails.
    pub async fn new(client: Arc<CollectionClient>) -> ClientResult<Arc<Self>> {
        Self::new_with_poll_interval(client, Some(crate::cache::DEFAULT_SYNC_POLL_INTERVAL)).await
    }

    /// Initialize cache + live change feed with a custom periodic sync poll interval
    /// (`None` disables periodic polling, relying solely on replica pushes).
    ///
    /// # Errors
    /// Returns an error if the initial collection hydration RPC fails.
    pub async fn new_with_poll_interval(
        client: Arc<CollectionClient>,
        poll_interval: Option<std::time::Duration>,
    ) -> ClientResult<Arc<Self>> {
        let cache =
            CollectionCache::initialize_with_poll_interval(client.clone(), poll_interval).await?;
        let ctl_state = CtlState::new();

        let mut namespaces: BTreeMap<String, Arc<dyn Namespace>> = BTreeMap::new();
        let raw: Arc<dyn Namespace> = Arc::new(RawNamespace::new(
            client.clone(),
            cache.clone(),
            ctl_state.clone(),
        ));
        let ctl: Arc<dyn Namespace> = Arc::new(CtlNamespace::new(
            client.clone(),
            cache.clone(),
            ctl_state.clone(),
        ));
        namespaces.insert("raw".to_owned(), raw);
        namespaces.insert("ctl".to_owned(), ctl);

        Ok(Arc::new(Self {
            client,
            cache,
            ctl: ctl_state,
            namespaces: RwLock::new(namespaces),
        }))
    }

    /// Mount an additional top-level synthetic namespace (e.g. `records`, `where`, `lens`).
    pub async fn mount_namespace(&self, ns: Arc<dyn Namespace>) {
        self.namespaces
            .write()
            .await
            .insert(ns.name().to_owned(), ns);
    }

    #[must_use]
    pub const fn client(&self) -> &Arc<CollectionClient> {
        &self.client
    }

    #[must_use]
    pub const fn cache(&self) -> &Arc<CollectionCache> {
        &self.cache
    }

    #[must_use]
    pub const fn ctl(&self) -> &Arc<CtlState> {
        &self.ctl
    }

    /// Root handle (`/`) returned on `attach`.
    ///
    /// # Errors
    /// Currently infallible.
    pub fn attach(&self, _aname: &str) -> Result<VfsHandle> {
        Ok(VfsHandle {
            path: String::new(),
            qid: qid_dir("root", ""),
            open_state: None,
        })
    }

    /// Walk one path component (`"."`, `".."`, or child name) from `cur`.
    ///
    /// # Errors
    /// Returns an error if the component is invalid or does not exist.
    pub async fn walk_step(&self, cur: &VfsHandle, name: &str) -> Result<VfsHandle> {
        if name == "." {
            return Ok(VfsHandle {
                path: cur.path.clone(),
                qid: cur.qid,
                open_state: None,
            });
        }
        if name == ".." {
            if cur.path.is_empty() {
                return self.attach("");
            }
            let parent = match cur.path.rsplit_once('/') {
                Some((p, _)) => p.to_owned(),
                None => String::new(),
            };
            let qid = self.qid_for_dir(&parent).await?;
            return Ok(VfsHandle {
                path: parent,
                qid,
                open_state: None,
            });
        }
        if name.contains('/') || name.contains('\0') {
            return Err(VfsError::InvalidInput("invalid path component".into()));
        }

        if cur.path.is_empty() {
            let ns_name = self
                .namespaces
                .read()
                .await
                .get(name)
                .ok_or(VfsError::NotFound)?
                .name();
            return Ok(VfsHandle {
                path: name.to_owned(),
                qid: qid_dir("ns_root", ns_name),
                open_state: None,
            });
        }

        let (ns, rel_dir) = self.resolve_ns(&cur.path).await?;
        let qid = ns.walk_one(rel_dir, name).await?;
        let next_path = format!("{}/{}", cur.path, name);
        Ok(VfsHandle {
            path: next_path,
            qid,
            open_state: None,
        })
    }

    /// Fetch attributes for a handle.
    ///
    /// # Errors
    /// Returns an error if the target does not exist or backend lookup fails.
    pub async fn getattr(&self, handle: &VfsHandle) -> Result<EntryAttr> {
        if handle.path.is_empty() {
            return Ok(EntryAttr {
                qid: qid_dir("root", ""),
                mode: 0o555,
                nlink: 2,
                size: 0,
                atime_ns: 0,
                mtime_ns: 0,
                ctime_ns: 0,
            });
        }
        let (ns, rel) = self.resolve_ns(&handle.path).await?;
        ns.getattr(rel, handle.open_state.as_ref()).await
    }

    /// Modify attributes (e.g., truncate size) on a handle.
    ///
    /// # Errors
    /// Returns an error if the target is read-only or modification fails.
    pub async fn setattr(&self, handle: &mut VfsHandle, attr: SetAttr) -> Result<()> {
        if handle.path.is_empty() {
            return Err(VfsError::ReadOnly);
        }
        let (ns, rel) = self.resolve_ns(&handle.path).await?;
        ns.setattr(rel, handle.open_state.as_mut(), attr).await
    }

    /// List directory entries under a directory handle.
    ///
    /// # Errors
    /// Returns an error if the handle is not a directory or listing fails.
    pub async fn readdir(&self, handle: &VfsHandle) -> Result<Vec<DirEntry>> {
        if handle.path.is_empty() {
            let guard = self.namespaces.read().await;
            return Ok(guard
                .keys()
                .map(|name| DirEntry {
                    name: name.clone(),
                    qid: qid_dir("ns_root", name),
                })
                .collect());
        }
        let (ns, rel) = self.resolve_ns(&handle.path).await?;
        ns.readdir(rel).await
    }

    /// Open a handle for reading and/or writing.
    ///
    /// # Errors
    /// Returns an error if opening a directory for write, path not found, or backend error.
    pub async fn open(&self, handle: &mut VfsHandle, flags: OpenFlags) -> Result<Qid> {
        if handle.path.is_empty() {
            if flags.can_write() {
                return Err(VfsError::IsDir);
            }
            return Ok(qid_dir("root", ""));
        }
        let (ns, rel) = self.resolve_ns(&handle.path).await?;
        if rel.is_empty() {
            if flags.can_write() {
                return Err(VfsError::IsDir);
            }
            return Ok(qid_dir("ns_root", ns.name()));
        }
        let (qid, state) = ns.open(rel, flags).await?;
        handle.qid = qid;
        handle.open_state = Some(state);
        Ok(qid)
    }

    /// Create and open a new file under a directory handle.
    ///
    /// # Errors
    /// Returns an error if the filename is invalid, directory is read-only, or creation fails.
    pub async fn create(
        &self,
        dir_handle: &mut VfsHandle,
        name: &str,
        flags: OpenFlags,
        mode: u32,
    ) -> Result<Qid> {
        if name == "." || name == ".." || name.contains('/') || name.contains('\0') {
            return Err(VfsError::InvalidInput("invalid filename".into()));
        }
        if dir_handle.path.is_empty() {
            return Err(VfsError::ReadOnly);
        }
        let (ns, rel_dir) = self.resolve_ns(&dir_handle.path).await?;
        let (qid, state) = ns.create(rel_dir, name, flags, mode).await?;
        dir_handle.path = format!("{}/{}", dir_handle.path, name);
        dir_handle.qid = qid;
        dir_handle.open_state = Some(state);
        Ok(qid)
    }

    /// Create a directory under a directory handle.
    ///
    /// # Errors
    /// Returns an error if the name is invalid, parent is read-only, or creation fails.
    pub async fn mkdir(&self, dir_handle: &VfsHandle, name: &str, mode: u32) -> Result<Qid> {
        if name == "." || name == ".." || name.contains('/') || name.contains('\0') {
            return Err(VfsError::InvalidInput("invalid directory name".into()));
        }
        if dir_handle.path.is_empty() {
            return Err(VfsError::ReadOnly);
        }
        let (ns, rel_dir) = self.resolve_ns(&dir_handle.path).await?;
        ns.mkdir(rel_dir, name, mode).await
    }

    /// Read bytes from an open handle starting at `offset`.
    ///
    /// # Errors
    /// Returns an error if the handle is closed, a directory, or reading fails.
    pub async fn read(&self, handle: &VfsHandle, offset: u64, count: usize) -> Result<Vec<u8>> {
        if handle.path.is_empty() {
            return Err(VfsError::IsDir);
        }
        let state = handle
            .open_state
            .as_ref()
            .ok_or_else(|| VfsError::InvalidInput("fid not open".into()))?;
        let (ns, rel) = self.resolve_ns(&handle.path).await?;
        ns.read(rel, state, offset, count).await
    }

    /// Write bytes to an open handle starting at `offset`.
    ///
    /// # Errors
    /// Returns an error if the handle is closed, read-only, a directory, or writing fails.
    pub async fn write(&self, handle: &mut VfsHandle, offset: u64, data: &[u8]) -> Result<usize> {
        if handle.path.is_empty() {
            return Err(VfsError::IsDir);
        }
        let state = handle
            .open_state
            .as_mut()
            .ok_or_else(|| VfsError::InvalidInput("fid not open".into()))?;
        let (ns, rel) = self.resolve_ns(&handle.path).await?;
        ns.write(rel, state, offset, data).await
    }

    /// Flush buffered writes on an open handle.
    ///
    /// # Errors
    /// Returns an error if committing buffered writes fails validation or backend RPC.
    pub async fn fsync(&self, handle: &mut VfsHandle) -> Result<()> {
        if handle.path.is_empty() {
            return Ok(());
        }
        let Some(state) = handle.open_state.as_mut() else {
            return Ok(());
        };
        let (ns, rel) = self.resolve_ns(&handle.path).await?;
        ns.fsync(rel, state).await
    }

    /// Release an open handle and commit any pending state on close.
    ///
    /// # Errors
    /// Returns an error if closing commits fail.
    pub async fn clunk(&self, handle: &mut VfsHandle) -> Result<()> {
        let Some(state) = handle.open_state.take() else {
            return Ok(());
        };
        if handle.path.is_empty() {
            return Ok(());
        }
        let (ns, rel) = self.resolve_ns(&handle.path).await?;
        ns.clunk(rel, state).await
    }

    /// Rename or move an entry within the same namespace.
    ///
    /// # Errors
    /// Returns an error on invalid names, cross-namespace moves, or backend failure.
    pub async fn rename(
        &self,
        old_dir: &VfsHandle,
        old_name: &str,
        new_dir: &VfsHandle,
        new_name: &str,
    ) -> Result<()> {
        if old_name == "." || old_name == ".." || new_name == "." || new_name == ".." {
            return Err(VfsError::InvalidInput("cannot rename . or ..".into()));
        }
        if old_dir.path.is_empty() || new_dir.path.is_empty() {
            return Err(VfsError::ReadOnly);
        }
        let (old_ns, old_rel) = self.resolve_ns(&old_dir.path).await?;
        let (new_ns, new_rel) = self.resolve_ns(&new_dir.path).await?;
        if old_ns.name() != new_ns.name() {
            return Err(VfsError::Unsupported);
        }
        old_ns.rename(old_rel, old_name, new_rel, new_name).await
    }

    /// Remove a file or empty directory under `dir_handle`.
    ///
    /// # Errors
    /// Returns an error if the target is read-only, non-empty, or backend unlink fails.
    pub async fn unlink(&self, dir_handle: &VfsHandle, name: &str, is_dir: bool) -> Result<()> {
        if name == "." || name == ".." || name.contains('/') || name.contains('\0') {
            return Err(VfsError::InvalidInput("invalid unlink target".into()));
        }
        if dir_handle.path.is_empty() {
            return Err(VfsError::ReadOnly);
        }
        let (ns, rel_dir) = self.resolve_ns(&dir_handle.path).await?;
        ns.unlink(rel_dir, name, is_dir).await
    }

    /// Remove the entry referenced directly by `handle` (`remove` / `Tremove` semantics).
    ///
    /// # Errors
    /// Returns an error if `handle` refers to a namespace root or unlink fails.
    pub async fn remove_handle(&self, handle: &VfsHandle) -> Result<()> {
        if handle.path.is_empty() {
            return Err(VfsError::ReadOnly);
        }
        let Some((parent, name)) = handle.path.rsplit_once('/') else {
            return Err(VfsError::ReadOnly);
        };
        let parent_handle = VfsHandle {
            path: parent.to_owned(),
            qid: self.qid_for_dir(parent).await?,
            open_state: None,
        };
        self.unlink(&parent_handle, name, false).await
    }

    pub async fn statfs(&self) -> FsStats {
        let counts = self.cache.counts().await;
        let total = counts
            .records
            .saturating_add(counts.files)
            .saturating_add(counts.resources);
        let used_files = u64::try_from(total).unwrap_or(u64::MAX);
        FsStats {
            bsize: 4096,
            blocks: 1_048_576,
            bfree: 1_048_576,
            bavail: 1_048_576,
            files: used_files.saturating_add(100_000),
            ffree: 100_000,
            namelen: 255,
        }
    }

    async fn resolve_ns<'a>(&self, path: &'a str) -> Result<(Arc<dyn Namespace>, &'a str)> {
        let (ns_name, rest) = match path.split_once('/') {
            Some((head, tail)) => (head, tail),
            None => (path, ""),
        };
        let ns = self
            .namespaces
            .read()
            .await
            .get(ns_name)
            .cloned()
            .ok_or(VfsError::NotFound)?;
        Ok((ns, rest))
    }

    async fn qid_for_dir(&self, path: &str) -> Result<Qid> {
        if path.is_empty() {
            return Ok(qid_dir("root", ""));
        }
        let (ns, rel) = self.resolve_ns(path).await?;
        if rel.is_empty() {
            Ok(qid_dir("ns_root", ns.name()))
        } else {
            Ok(qid_dir("raw_dir", rel))
        }
    }
}
