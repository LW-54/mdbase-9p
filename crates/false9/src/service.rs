use std::any::Any;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;

use crate::error::{Error, Result};
use crate::types::{DMDIR, DMSYMLINK, OpenAccess, OpenFlags, Qid, Stat, StatChanges, StatFs};

/// Mounted filesystem root that accepts `Tattach` connections and produces root [`Fid`]s.
#[async_trait]
pub trait Service: Send + Sync + 'static {
    /// Attach to this service, optionally scoped by `aname`.
    ///
    /// # Errors
    /// Returns an error if `aname` is unknown or authentication/permission fails.
    async fn attach(&self, aname: &str, uname: &str, n_uname: Option<u32>) -> Result<Arc<dyn Fid>>;

    /// Return capacity statistics (`9P2000.L` `Tstatfs`).
    async fn statfs(&self) -> Result<StatFs> {
        Ok(StatFs::default())
    }

    /// Expose this service's [`DotFsBackend`] (when supported) so a parent union
    /// mount can synthesize a unified `/.fs/` view over multiple mounted layers.
    fn dotfs_backend(&self, _aname: &str) -> Option<Arc<dyn crate::dotfs::DotFsBackend>> {
        None
    }

    /// Optional native subtree binding hook (Plan 9 `bind /mount/sub /target`),
    /// letting services like `/srv/mdbase`, `/srv/structex`, or `/srv/query`
    /// return a dedicated standalone [`Service`] (with its own `/.fs/`) for `subpath`.
    async fn bind_target(
        &self,
        _aname: &str,
        _subpath: &[String],
    ) -> Option<Result<Arc<dyn Service>>> {
        None
    }
}

/// Plan 9 channel/fid primitive plus optional wide ops (`hyper9` / `9P2000.L`).
///
/// All methods take `&self` and use interior synchronization where per-fid state changes,
/// allowing concurrent protocol tasks (`Tread` on blocking streams, `Tflush` cancellation)
/// without holding table locks across `.await` points.
#[async_trait]
pub trait Fid: Send + Sync + 'static {
    /// Current `Qid` of the fid.
    fn qid(&self) -> Qid;

    /// Clone an unopened fid onto a fresh fid handle (`walk([])`).
    ///
    /// # Errors
    /// Returns an error if cloning the underlying capability fails.
    async fn clone_fid(&self) -> Result<Arc<dyn Fid>>;

    /// Walk `wnames` from this fid per Plan 9 `walk(5)` semantics:
    /// - empty `wnames` -> `Ok((vec![], Some(clone)))`
    /// - failure on first element -> `Err(err)`
    /// - failure after first element -> `Ok((qids_walked, None))`
    /// - full walk -> `Ok((qids, Some(dest_fid)))`
    ///
    /// # Errors
    /// Returns an error if the first walk step fails or `self` cannot be walked.
    async fn walk(&self, wnames: &[String]) -> Result<(Vec<Qid>, Option<Arc<dyn Fid>>)>;

    /// Open this fid with `flags`, returning `(qid, iounit_hint)`.
    ///
    /// Implementations must leave the fid unopened and intact if `open` returns an error.
    ///
    /// # Errors
    /// Returns an error if access permissions fail or the target cannot be opened.
    async fn open(&self, flags: OpenFlags) -> Result<(Qid, u32)>;

    /// Plan 9 `create(5)`: create `name` under this directory fid and transition this fid
    /// to point to the newly opened child.
    ///
    /// # Errors
    /// Returns an error if `self` is not a directory, `name` exists/is invalid, or creation fails.
    async fn create(
        &self,
        name: &str,
        flags: OpenFlags,
        perm: u32,
        dm_bits: u32,
        extension: Option<&str>,
    ) -> Result<(Qid, u32)>;

    /// Read up to `count` bytes starting at `offset` on an opened file fid.
    ///
    /// # Errors
    /// Returns an error on invalid offset/fid state or backend read failure.
    async fn read(&self, offset: u64, count: u32) -> Result<Bytes>;

    /// Write `data` starting at `offset` on an opened file fid, returning bytes written.
    ///
    /// # Errors
    /// Returns an error on read-only fid, overflow, validation failure, or I/O error.
    async fn write(&self, offset: u64, data: &[u8]) -> Result<u32>;

    /// Close/release any per-open resources (and flush pending buffers if buffered).
    ///
    /// # Errors
    /// Returns an error if flushing/committing on close fails.
    async fn clunk(&self) -> Result<()>;

    /// Remove the filesystem entry referenced by this fid (`Tremove` / `remove(5)`).
    ///
    /// # Errors
    /// Returns an error if the entry is protected, non-empty, or missing.
    async fn remove(&self) -> Result<()>;

    /// Query metadata for this fid (`Tstat` / `Tgetattr`).
    ///
    /// # Errors
    /// Returns an error if the entry no longer exists or backend stat fails.
    async fn stat(&self) -> Result<Stat>;

    /// Update metadata on this fid (`Twstat` / `Tsetattr`).
    ///
    /// # Errors
    /// Returns an error if fields are read-only or invalid.
    async fn wstat(&self, changes: &StatChanges) -> Result<()>;

    /// List entries of this directory fid (excluding `.` and `..`).
    ///
    /// # Errors
    /// Returns `Enotdir` if called on a non-directory or an I/O error on failure.
    async fn readdir(&self) -> Result<Vec<Stat>>;

    /// Optional wide op (`Tmkdir`): create a subdirectory using Plan 9 `create(DMDIR)`.
    ///
    /// # Errors
    /// Returns an error if creation fails.
    async fn mkdir(&self, name: &str, perm: u32) -> Result<Qid> {
        let clone = self.clone_fid().await?;
        let (qid, _) = clone
            .create(name, OpenFlags::read_only(), perm, DMDIR, None)
            .await?;
        let _ = clone.clunk().await;
        Ok(qid)
    }

    /// Optional wide op (`Tsymlink`): create a symlink using Plan 9 `create(DMSYMLINK)`.
    ///
    /// # Errors
    /// Returns an error if symlink creation is unsupported or fails.
    async fn symlink(&self, name: &str, target: &str) -> Result<Qid> {
        let clone = self.clone_fid().await?;
        let (qid, _) = clone
            .create(name, OpenFlags::read_only(), 0o777, DMSYMLINK, Some(target))
            .await?;
        let _ = clone.clunk().await;
        Ok(qid)
    }

    /// Optional wide op (`Treadlink`): return symlink target string.
    ///
    /// # Errors
    /// Returns an error if the entry is not a symlink or cannot be stated.
    async fn readlink(&self) -> Result<String> {
        self.stat()
            .await?
            .symlink_target
            .ok_or_else(|| Error::invalid("not a symbolic link"))
    }

    /// Optional wide op (`Tunlinkat`): remove child `name` with optional directory check.
    ///
    /// # Errors
    /// Returns an error if child is missing, type mismatches `is_dir`, or removal fails.
    async fn unlink_at(&self, name: &str, is_dir: bool) -> Result<()> {
        let names = [name.to_owned()];
        let (_, target) = self.walk(&names).await?;
        let child = target.ok_or_else(|| Error::not_found(format!("missing child: {name}")))?;
        let child_is_dir = child.qid().qtype.is_dir();
        if is_dir && !child_is_dir {
            return Err(Error::not_dir(format!("{name} is not a directory")));
        }
        if !is_dir && child_is_dir {
            return Err(Error::is_dir(format!("{name} is a directory")));
        }
        child.remove().await
    }

    /// Optional wide op (`Trenameat` / `Trename`): move `old_name` in `self` to `new_name` in `new_dir`.
    ///
    /// # Errors
    /// Default implementation returns `Exdev` across disjoint services.
    async fn rename_at(&self, _old_name: &str, _new_dir: &dyn Fid, _new_name: &str) -> Result<()> {
        Err(Error::cross_dev())
    }

    /// Optional wide op (`Tfsync`): flush any buffered writes to backing storage.
    ///
    /// # Errors
    /// Returns an error if flushing fails.
    async fn fsync(&self) -> Result<()> {
        Ok(())
    }

    /// Downcast escape hatch so services can check whether `rename_at`'s `new_dir`
    /// belongs to the same service instance.
    fn as_any(&self) -> &dyn Any;
}

/// Implement multi-step Plan 9 `walk(5)` semantics by stepping from `start`.
///
/// # Errors
/// Returns an error on `wnames.is_empty()` clone failure or first-component failure.
pub async fn walk_steps<F, Fut>(
    start: &dyn Fid,
    wnames: &[String],
    mut step: F,
) -> Result<(Vec<Qid>, Option<Arc<dyn Fid>>)>
where
    F: FnMut(Arc<dyn Fid>, String) -> Fut,
    Fut: std::future::Future<Output = Result<Arc<dyn Fid>>> + Send,
{
    let clone = start.clone_fid().await?;
    if wnames.is_empty() {
        return Ok((Vec::new(), Some(clone)));
    }
    let mut cur = clone;
    let mut qids = Vec::with_capacity(wnames.len());
    for (idx, component) in wnames.iter().enumerate() {
        if !cur.qid().qtype.is_dir() {
            let err = Error::not_dir("cannot walk non-directory");
            return if idx == 0 { Err(err) } else { Ok((qids, None)) };
        }
        match step(Arc::clone(&cur), component.clone()).await {
            Ok(next) => {
                qids.push(next.qid());
                cur = next;
            }
            Err(err) => {
                return if idx == 0 { Err(err) } else { Ok((qids, None)) };
            }
        }
    }
    Ok((qids, Some(cur)))
}

/// Validate directory vs file open flags (`Eisdir` when writing/truncating/rclose on a dir).
///
/// # Errors
/// Returns `Eisdir` when opening a directory with write, truncate, or remove-on-close intent.
pub fn validate_open_dir(is_dir: bool, flags: OpenFlags) -> Result<()> {
    if is_dir
        && (flags.can_write()
            || flags.trunc()
            || flags.rclose()
            || flags.access == OpenAccess::Exec)
    {
        return Err(Error::is_dir(
            "cannot open directory for writing, truncation, or remove-on-close",
        ));
    }
    if !is_dir && flags.directory() {
        return Err(Error::not_dir("O_DIRECTORY set on non-directory"));
    }
    Ok(())
}

/// Service exposing a subtree (`prefix`) of an inner [`Service`] as a standalone root.
pub struct SubtreeService {
    inner: Arc<dyn Service>,
    aname: String,
    prefix: Vec<String>,
}

impl SubtreeService {
    /// Construct a standalone service rooted at `prefix` under `inner.attach(aname)`.
    #[must_use]
    pub fn new(inner: Arc<dyn Service>, aname: impl Into<String>, prefix: Vec<String>) -> Self {
        Self {
            inner,
            aname: aname.into(),
            prefix,
        }
    }
}

#[async_trait]
impl Service for SubtreeService {
    async fn attach(&self, aname: &str, uname: &str, n_uname: Option<u32>) -> Result<Arc<dyn Fid>> {
        let effective_aname = if aname.is_empty() {
            self.aname.as_str()
        } else {
            aname
        };
        let root = self.inner.attach(effective_aname, uname, n_uname).await?;
        let target = if self.prefix.is_empty() {
            root
        } else {
            let walked = root.walk(&self.prefix).await;
            let _ = root.clunk().await;
            let (_, opt) = walked?;
            opt.ok_or_else(|| {
                Error::not_found(format!("missing bind subpath {}", self.prefix.join("/")))
            })?
        };
        Ok(Arc::new(SubtreeFid {
            inner: target,
            depth: 0,
        }))
    }

    async fn statfs(&self) -> Result<StatFs> {
        self.inner.statfs().await
    }

    fn dotfs_backend(&self, aname: &str) -> Option<Arc<dyn crate::dotfs::DotFsBackend>> {
        let effective = if aname.is_empty() {
            self.aname.as_str()
        } else {
            aname
        };
        let inner = self.inner.dotfs_backend(effective)?;
        if self.prefix.is_empty() {
            Some(inner)
        } else {
            let scoped: Arc<dyn crate::dotfs::DotFsBackend> =
                Arc::new(crate::dotfs::SubtreeDotFsBackend::new(inner, &self.prefix));
            Some(scoped)
        }
    }

    async fn bind_target(
        &self,
        aname: &str,
        subpath: &[String],
    ) -> Option<Result<Arc<dyn Service>>> {
        let mut combined = self.prefix.clone();
        combined.extend_from_slice(subpath);
        let effective = if aname.is_empty() {
            self.aname.as_str()
        } else {
            aname
        };
        self.inner.bind_target(effective, &combined).await
    }
}

struct SubtreeFid {
    inner: Arc<dyn Fid>,
    depth: usize,
}

#[async_trait]
impl Fid for SubtreeFid {
    fn qid(&self) -> Qid {
        self.inner.qid()
    }

    async fn clone_fid(&self) -> Result<Arc<dyn Fid>> {
        let cloned = self.inner.clone_fid().await?;
        Ok(Arc::new(Self {
            inner: cloned,
            depth: self.depth,
        }))
    }

    async fn walk(&self, wnames: &[String]) -> Result<(Vec<Qid>, Option<Arc<dyn Fid>>)> {
        if wnames.is_empty() {
            let cloned = self.clone_fid().await?;
            return Ok((Vec::new(), Some(cloned)));
        }
        let mut cur = self.inner.clone_fid().await?;
        let mut depth = self.depth;
        let mut qids = Vec::with_capacity(wnames.len());
        for (idx, name) in wnames.iter().enumerate() {
            if depth == 0 && (name == ".." || name == ".") {
                qids.push(cur.qid());
                continue;
            }
            match cur.walk(std::slice::from_ref(name)).await {
                Ok((_, Some(next))) => {
                    if name == ".." {
                        depth = depth.saturating_sub(1);
                    } else if name != "." {
                        depth = depth.saturating_add(1);
                    }
                    qids.push(next.qid());
                    let _ = cur.clunk().await;
                    cur = next;
                }
                Ok((_, None)) => {
                    let _ = cur.clunk().await;
                    return if idx == 0 {
                        Err(Error::not_found(format!("missing {name}")))
                    } else {
                        Ok((qids, None))
                    };
                }
                Err(err) => {
                    let _ = cur.clunk().await;
                    return if idx == 0 { Err(err) } else { Ok((qids, None)) };
                }
            }
        }
        Ok((qids, Some(Arc::new(Self { inner: cur, depth }))))
    }

    async fn open(&self, flags: OpenFlags) -> Result<(Qid, u32)> {
        self.inner.open(flags).await
    }

    async fn create(
        &self,
        name: &str,
        flags: OpenFlags,
        perm: u32,
        dm_bits: u32,
        extension: Option<&str>,
    ) -> Result<(Qid, u32)> {
        self.inner
            .create(name, flags, perm, dm_bits, extension)
            .await
    }

    async fn read(&self, offset: u64, count: u32) -> Result<Bytes> {
        self.inner.read(offset, count).await
    }

    async fn write(&self, offset: u64, data: &[u8]) -> Result<u32> {
        self.inner.write(offset, data).await
    }

    async fn clunk(&self) -> Result<()> {
        self.inner.clunk().await
    }

    async fn remove(&self) -> Result<()> {
        self.inner.remove().await
    }

    async fn stat(&self) -> Result<Stat> {
        self.inner.stat().await
    }

    async fn wstat(&self, changes: &StatChanges) -> Result<()> {
        self.inner.wstat(changes).await
    }

    async fn readdir(&self) -> Result<Vec<Stat>> {
        self.inner.readdir().await
    }

    async fn mkdir(&self, name: &str, perm: u32) -> Result<Qid> {
        self.inner.mkdir(name, perm).await
    }

    async fn symlink(&self, name: &str, target: &str) -> Result<Qid> {
        self.inner.symlink(name, target).await
    }

    async fn readlink(&self) -> Result<String> {
        self.inner.readlink().await
    }

    async fn unlink_at(&self, name: &str, is_dir: bool) -> Result<()> {
        self.inner.unlink_at(name, is_dir).await
    }

    async fn rename_at(&self, old_name: &str, new_dir: &dyn Fid, new_name: &str) -> Result<()> {
        self.inner.rename_at(old_name, new_dir, new_name).await
    }

    async fn fsync(&self) -> Result<()> {
        self.inner.fsync().await
    }

    fn as_any(&self) -> &dyn Any {
        self.inner.as_any()
    }
}
