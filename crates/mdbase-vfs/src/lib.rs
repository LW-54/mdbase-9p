//! Portable synthetic VFS for `mdbase-connect` collections built on `false9` and `mdbn-core`.
//!
//! Collection root mounts:
//! - `/raw`: Full collection filesystem with `/raw/.fs/` (`DotFsCaps::full_sync()`),
//!   also attachable directly via `aname = "raw"`.
//! - `/.fs`: Walk-only root `9p-dotfs` watchable index & live events (`DotFsCaps::watchable_readonly()`).
//! - `/.mdbase`: Walk-only collection status, control, errors, rejected buffers, and conflict holds.

#![forbid(unsafe_code)]

pub mod error;
pub mod mdbase_ctl;
pub mod raw;
pub mod staging;
pub mod store;
pub mod view_host;

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use false9::dotfs::{
    DotFsBackend, DotFsCaps, DotFsService, EventLog, Flags, IndexEntry, IndexEntryType,
    compare_paths,
};
use false9::{BindOptions, Error, Namespace, Result as F9Result, Service};
use mdbase_connect_client::CollectionClient;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;

pub use error::{VfsError, VfsResult};
pub use mdbase_ctl::MdbaseCtlService;
pub use raw::RawService;
pub use store::{
    BlobCache, CollectionStore, DiagnosticsEntry, DiagnosticsStore, HoldEntry, LiveSyncHandle,
    MAX_BLOB_CACHE_BYTES, RawDirItem, RawEntry, RawEntryKind, RawStatInfo, RecordSetState,
    RejectedEntry, SyncStatus, prefix_dotfs_path, prefix_index_entry, to_dotfs_path,
};
pub use view_host::{
    IndexMode, MutationIntent, ProjectedRecord, ProjectionHost, ProjectionProvider,
    apply_mutation_intent, json_to_mdbn_value, mdbn_map_to_json, mdbn_value_to_json,
    snapshot_projected_records,
};

const ROOT_NAMESPACE_ID: &str = "mdbase-root";
const ROOT_DOTFS_NS: &str = "mdbase-root-dotfs";

/// Top-level synthetic collection VFS combining `false9::Namespace`,
/// [`CollectionStore`], `/raw`, `/.fs`, `/.mdbase`, and Slice 2 [`ProjectionHost`].
pub struct MdbaseVfs {
    store: Arc<CollectionStore>,
    namespace: Arc<Namespace>,
    raw_service: Arc<RawService>,
    mdbase_ctl: Arc<MdbaseCtlService>,
    root_dotfs: Arc<DotFsService>,
    projection_host: Arc<ProjectionHost>,
    change_forwarder: Option<JoinHandle<()>>,
}

impl MdbaseVfs {
    /// Construct a new [`MdbaseVfs`] assembled on a `false9::Namespace`.
    /// Call [`MdbaseVfs::hydrate`] to perform initial sync before serving traffic,
    /// or use [`MdbaseVfs::connect_and_hydrate`].
    pub async fn new(client: Arc<CollectionClient>) -> Arc<Self> {
        let store = CollectionStore::new(client);
        let namespace = Namespace::new(ROOT_NAMESPACE_ID);
        let raw_service = RawService::new(Arc::clone(&store));
        let mdbase_ctl = MdbaseCtlService::new(Arc::clone(&store));
        let projection_host = Arc::new(ProjectionHost::new());

        let root_backend = Arc::new(RootDotFsBackend {
            store: Arc::clone(&store),
            projection_host: Arc::clone(&projection_host),
        });
        let root_dotfs = DotFsService::new(ROOT_DOTFS_NS, root_backend);

        let raw_dyn = into_service(Arc::clone(&raw_service));
        let mdbase_dyn = into_service(Arc::clone(&mdbase_ctl));
        let root_dotfs_dyn = into_service(Arc::new(HiddenDotFsService(Arc::clone(&root_dotfs))));

        let _ = namespace
            .bind("/raw", Arc::clone(&raw_dyn), BindOptions::replace())
            .await;
        namespace.bind_aname("raw", raw_dyn).await;
        let _ = namespace.bind_hidden("/.fs", root_dotfs_dyn).await;
        let _ = namespace.bind_hidden("/.mdbase", mdbase_dyn).await;

        let mut rx = store.subscribe_changes();
        let host_bg = Arc::clone(&projection_host);
        let change_forwarder = Some(tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(seq) => host_bg.notify_all(seq).await,
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        host_bg.notify_all(0).await;
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }));

        Arc::new(Self {
            store,
            namespace,
            raw_service,
            mdbase_ctl,
            root_dotfs,
            projection_host,
            change_forwarder,
        })
    }

    /// Construct [`MdbaseVfs`] and perform initial full hydration.
    ///
    /// # Errors
    /// Returns [`VfsError`] if hydrating from the replica fails.
    pub async fn connect_and_hydrate(client: Arc<CollectionClient>) -> VfsResult<Arc<Self>> {
        let vfs = Self::new(client).await;
        vfs.hydrate().await?;
        Ok(vfs)
    }

    /// Return the root `false9::Service` suitable for passing directly to
    /// `false9_9p::{serve_tcp, serve_unix, serve_ws, serve_stdio}`.
    #[must_use]
    pub fn service(&self) -> Arc<dyn Service> {
        into_service(Arc::clone(&self.namespace))
    }

    /// Borrow the underlying [`false9::Namespace`].
    #[must_use]
    pub const fn namespace(&self) -> &Arc<Namespace> {
        &self.namespace
    }

    /// Borrow the underlying [`CollectionStore`].
    #[must_use]
    pub const fn store(&self) -> &Arc<CollectionStore> {
        &self.store
    }

    /// Borrow `/raw`'s standalone [`RawService`].
    #[must_use]
    pub const fn raw_service(&self) -> &Arc<RawService> {
        &self.raw_service
    }

    /// Borrow `/.mdbase`'s [`MdbaseCtlService`].
    #[must_use]
    pub const fn mdbase_ctl(&self) -> &Arc<MdbaseCtlService> {
        &self.mdbase_ctl
    }

    /// Borrow root `/.fs` [`DotFsService`].
    #[must_use]
    pub const fn root_dotfs(&self) -> &Arc<DotFsService> {
        &self.root_dotfs
    }

    /// Perform initial hydration.
    ///
    /// # Errors
    /// Returns [`VfsError`] if remote hydration fails.
    pub async fn hydrate(&self) -> VfsResult<()> {
        self.store.hydrate().await
    }

    /// Pull incremental remote changes.
    ///
    /// # Errors
    /// Returns [`VfsError`] if fetching remote changes fails.
    pub async fn sync_once(&self) -> VfsResult<bool> {
        self.store.sync_once().await
    }

    /// Start background live push/poll sync loop.
    #[must_use]
    pub fn spawn_live_sync(&self, poll_interval: Duration) -> LiveSyncHandle {
        self.store.spawn_live_sync(poll_interval)
    }

    /// Snapshot canonical records from `MemState` + `Catalog` for Slice 2 projections.
    pub async fn projected_records(&self) -> Vec<ProjectedRecord> {
        snapshot_projected_records(&self.store).await
    }

    /// Apply a Slice 2 [`MutationIntent`] to the store.
    ///
    /// # Errors
    /// Returns [`VfsError`] if applying or submitting the intent fails.
    pub async fn apply_intent(&self, intent: MutationIntent) -> VfsResult<()> {
        apply_mutation_intent(&self.store, intent).await
    }

    /// Mount a Slice 2 [`ProjectionProvider`] at `/<mount_name>`.
    ///
    /// # Errors
    /// Returns [`VfsError::InvalidPath`] if `mount_name` collides with reserved root mounts.
    pub async fn mount_projection(&self, provider: Arc<dyn ProjectionProvider>) -> VfsResult<()> {
        let name = provider.mount_name().trim_matches('/').to_owned();
        if name.is_empty() || name == "raw" || name == ".fs" || name == ".mdbase" {
            return Err(VfsError::InvalidPath(format!(
                "reserved projection mount name `{name}`"
            )));
        }
        let mount_path = format!("/{name}");
        self.namespace
            .bind(&mount_path, provider.service(), BindOptions::replace())
            .await
            .map_err(VfsError::Vfs)?;
        self.projection_host.register(name, provider).await;
        Ok(())
    }

    /// Unmount a previously mounted Slice 2 projection.
    ///
    /// # Errors
    /// Returns [`VfsError`] if unbinding fails.
    pub async fn unmount_projection(&self, mount_name: &str) -> VfsResult<()> {
        let clean = mount_name.trim_matches('/');
        let mount_path = format!("/{clean}");
        self.projection_host.unregister(clean).await;
        self.namespace
            .unbind(&mount_path)
            .await
            .map_err(VfsError::Vfs)?;
        Ok(())
    }
}

impl Drop for MdbaseVfs {
    fn drop(&mut self) {
        if let Some(handle) = self.change_forwarder.take() {
            handle.abort();
        }
    }
}

struct RootDotFsBackend {
    store: Arc<CollectionStore>,
    projection_host: Arc<ProjectionHost>,
}

#[async_trait]
impl DotFsBackend for RootDotFsBackend {
    fn capabilities(&self) -> DotFsCaps {
        DotFsCaps::watchable_readonly()
    }

    fn event_log(&self) -> &Arc<EventLog> {
        self.store.root_event_log()
    }

    async fn snapshot(&self) -> F9Result<(u64, Vec<IndexEntry>)> {
        let seq = self.store.root_event_log().current_seq();
        let (_, raw_entries) = self.store.dotfs_snapshot().await;
        let raw_root = self.store.stat_path("").await.map_err(Error::from)?;

        let mut entries = Vec::with_capacity(raw_entries.len().saturating_add(4));
        entries.push(IndexEntry {
            path: "/".to_owned(),
            entry_type: IndexEntryType::Dir,
            mode: 0o755,
            length: 0,
            mtime: raw_root.mtime_sec,
            version: seq.max(1),
            hash: None,
            flags: Flags::empty(),
            target: None,
        });

        for raw_entry in raw_entries {
            entries.push(prefix_index_entry(&raw_entry, "raw"));
        }

        for proj_name in self.projection_host.names().await {
            entries.push(IndexEntry {
                path: format!("/{proj_name}"),
                entry_type: IndexEntryType::Dir,
                mode: 0o555,
                length: 0,
                mtime: raw_root.mtime_sec,
                version: 1,
                hash: None,
                flags: Flags::empty(),
                target: None,
            });
        }

        entries.sort_by(|a, b| compare_paths(&a.path, &b.path));
        Ok((seq, entries))
    }

    async fn stat_entry(&self, path: &str) -> F9Result<Option<IndexEntry>> {
        let clean = path.trim_matches('/');
        if clean.is_empty() {
            let raw_root = self.store.stat_path("").await.map_err(Error::from)?;
            return Ok(Some(IndexEntry {
                path: "/".to_owned(),
                entry_type: IndexEntryType::Dir,
                mode: 0o755,
                length: 0,
                mtime: raw_root.mtime_sec,
                version: self.store.root_event_log().current_seq().max(1),
                hash: None,
                flags: Flags::empty(),
                target: None,
            }));
        }
        if clean == "raw" {
            let raw_root = self.store.stat_path("").await.map_err(Error::from)?;
            return Ok(Some(IndexEntry {
                path: "/raw".to_owned(),
                entry_type: IndexEntryType::Dir,
                mode: raw_root.mode & 0o7777,
                length: 0,
                mtime: raw_root.mtime_sec,
                version: raw_root.version,
                hash: None,
                flags: raw_root.flags,
                target: None,
            }));
        }
        if let Some(sub) = clean.strip_prefix("raw/") {
            let dot = to_dotfs_path(sub);
            return Ok(self
                .store
                .dotfs_stat_entry(&dot)
                .await
                .map(|item| prefix_index_entry(&item, "raw")));
        }
        Ok(None)
    }
}

fn into_service<T: Service>(svc: Arc<T>) -> Arc<dyn Service> {
    svc
}

struct HiddenDotFsService(Arc<DotFsService>);

#[async_trait]
impl Service for HiddenDotFsService {
    async fn attach(
        &self,
        aname: &str,
        uname: &str,
        _n_uname: Option<u32>,
    ) -> F9Result<Arc<dyn false9::Fid>> {
        if !aname.trim().is_empty() {
            return Err(Error::unsupported(
                "attach to /.fs with aname is unsupported",
            ));
        }
        Ok(self.0.root_fid_for_user(uname))
    }
}
