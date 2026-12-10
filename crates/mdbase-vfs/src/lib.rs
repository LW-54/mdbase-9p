//! Portable synthetic VFS for `mdbase-connect` collections built on Plan 9
//! primitives and `false9::Namespace` composition.
//!
//! Exposed Plan 9 `/srv` devices:
//! - `/srv/mdbase`: 1-to-1 typed representation & primitive operations over `CollectionStore`
//! - `/srv/structex`: Bidirectional structural-regexp & CEL span transducer
//! - `/srv/query`: Relational walk-combinator query engine (`Spec 11`)
//! - `/srv/views`: Unified `obsidian.base` (`.base`) and `mdbase.view` saved-view executor
//! - Any external `9P2000.L` services dialed via `--srv <name>=<addr>` or `/ctl srv`
//!
//! Default bootstrap `namespace(6)` mounts `/srv/mdbase` at `/n/mdbase`,
//! dot-includes `_9p/ns/raw` -> `/raw` and `_9p/ns/inline` -> `/inline`, and
//! binds `/q` and `/views`. Neither `/raw` nor `/inline` has special casing in
//! the VFS core.

#![forbid(unsafe_code)]

pub mod error;
pub mod provenance;
pub mod srv_mdbase;
pub mod srv_query;
pub mod srv_structex;
pub mod srv_views;
pub mod staging;
pub mod store;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use false9::dotfs::{
    DotFsBackend, DotFsCaps, DotFsService, EventLog, Flags, IndexEntry, IndexEntryType,
    compare_paths,
};
use false9::{
    BindOptions, Error, Fid, Namespace, NamespaceFallback, NsCtlService, OpenFlags,
    Result as F9Result, Service, SrvDialer, SrvRegistry, eval_namespace_script,
};
use mdbase_connect_client::CollectionClient;

pub use error::{VfsError, VfsResult};
pub use provenance::{PortalHub, PortalRouter, PortalScope};
pub use srv_mdbase::{FacetKind, MdbaseFacetService, MdbaseService};
pub use srv_query::QueryService;
pub use srv_structex::{DEFAULT_INLINE_SX, StructexService, StructexTreeService};
pub use srv_views::ViewsService;
pub use store::{
    BlobCache, CollectionStore, DiagnosticsEntry, DiagnosticsStore, HoldEntry, LiveSyncHandle,
    MAX_BLOB_CACHE_BYTES, RawDirItem, RawEntry, RawEntryKind, RawStatInfo, RecordSetState,
    RejectedEntry, SyncStatus, prefix_dotfs_path, prefix_index_entry, to_dotfs_path,
};

const ROOT_NAMESPACE_ID: &str = "mdbase-root";
const ROOT_DOTFS_NS: &str = "mdbase-root-dotfs";

/// Collection-relative path for the root `namespace(6)` configuration script.
pub const STARTER_NAMESPACE_PATH: &str = "_9p/namespace";
/// Collection-relative path for the `/raw` union bind fragment.
pub const STARTER_NS_RAW_PATH: &str = "_9p/ns/raw";
/// Collection-relative path for the `/inline` structex bind fragment.
pub const STARTER_NS_INLINE_PATH: &str = "_9p/ns/inline";
/// Collection-relative path for the starter `/inline` Pike + CEL program.
pub const STARTER_SX_INLINE_PATH: &str = "_9p/sx/inline.sx";

/// Default bootstrap `namespace(6)` script when `_9p/namespace` is absent.
pub const STARTER_NAMESPACE: &str = "\
# mdbase-9p Plan 9 namespace(6) configuration
mount /srv/mdbase /n/mdbase

. /n/mdbase/files/_9p/ns/raw
. /n/mdbase/files/_9p/ns/inline

bind /srv/query /q
bind /srv/views /views
";

/// Starter `_9p/ns/raw` bind fragment composing `/raw` from `/n/mdbase` facets.
pub const STARTER_NS_RAW: &str = "\
# /raw: union of writable record sources, read-only resources, and writable files
bind -c /n/mdbase/records/source /raw
bind -a /n/mdbase/resources /raw
bind -ac /n/mdbase/files /raw
";

/// Starter `_9p/ns/inline` bind fragment composing body-only seamless `/inline`.
pub const STARTER_NS_INLINE: &str = "\
# /inline: body-only seamless CEL span transducer over /n/mdbase/records/body
bind -c /srv/structex/@over/n/mdbase/records/body/@rule/_9p%2Fsx%2Finline.sx/@@ /inline
";

/// Starter `_9p/sx/inline.sx` rule content.
pub const STARTER_SX_INLINE: &str = DEFAULT_INLINE_SX;

/// Configuration options for constructing [`MdbaseVfs`].
#[derive(Clone, Default)]
pub struct VfsConfig {
    /// Optional explicit `namespace(6)` script override (e.g. from `--namespace <path>`).
    pub namespace_script: Option<String>,
    /// External 9P services to dial and register under `/srv/<name>` (`name`, `addr`).
    pub extra_srv: Vec<(String, String)>,
    /// Seed starter `_9p/*` files into the collection during hydration if missing.
    pub init_9p: bool,
    /// Optional dialer for external `/srv/<name>` services (`unix:...`, `tcp:...`).
    pub srv_dialer: Option<Arc<dyn SrvDialer>>,
}

/// Pure Plan 9 synthetic VFS assembling `false9::Namespace`, `/srv/*` primitives,
/// `/ctl`, `/ns`, hidden root `/.fs`, and walk-only `@sx` / `@q` portals.
pub struct MdbaseVfs {
    store: Arc<CollectionStore>,
    namespace: Arc<Namespace>,
    srv_registry: Arc<SrvRegistry>,
    ns_ctl: Arc<NsCtlService>,
    portal_hub: Arc<PortalHub>,
    _portal_router: Arc<dyn PortalRouter>,
    mdbase_svc: Arc<MdbaseService>,
    root_dotfs: Arc<DotFsService>,
    config: VfsConfig,
}

impl MdbaseVfs {
    /// Construct a new [`MdbaseVfs`] with default configuration and initial bootstrap bindings.
    pub async fn new(client: Arc<CollectionClient>) -> Arc<Self> {
        let vfs = Self::init_shell(client, VfsConfig::default()).await;
        if let Err(err) = vfs.reload_namespace().await {
            tracing::error!(error = %err, "default bootstrap namespace evaluation failed");
        }
        vfs
    }

    /// Construct a new [`MdbaseVfs`] with explicit [`VfsConfig`].
    ///
    /// # Errors
    /// Returns [`VfsError`] if external `--srv` dialing or initial namespace evaluation fails.
    pub async fn try_with_config(
        client: Arc<CollectionClient>,
        config: VfsConfig,
    ) -> VfsResult<Arc<Self>> {
        let vfs = Self::init_shell(client, config).await;
        for (name, addr) in &vfs.config.extra_srv {
            let _ = vfs
                .srv_registry
                .dial_and_register(name, addr)
                .await
                .map_err(VfsError::Vfs)?;
        }
        vfs.reload_namespace().await?;
        Ok(vfs)
    }

    async fn init_shell(client: Arc<CollectionClient>, config: VfsConfig) -> Arc<Self> {
        let store = CollectionStore::new(client);
        let namespace = Namespace::new(ROOT_NAMESPACE_ID);
        let srv_registry = SrvRegistry::new();
        if let Some(ref dialer) = config.srv_dialer {
            srv_registry.set_dialer(Arc::clone(dialer)).await;
        }

        let portal_hub = PortalHub::new();
        let mdbase_svc = MdbaseService::new(Arc::clone(&store), Arc::clone(&portal_hub));
        let structex_svc = StructexService::new(Arc::clone(&store), Arc::clone(&portal_hub));
        let query_svc = QueryService::new(Arc::clone(&store), Arc::clone(&portal_hub));
        let views_svc = ViewsService::new(Arc::clone(&store), Arc::clone(&portal_hub));

        structex_svc.set_namespace(&namespace).await;
        query_svc.set_namespace(&namespace).await;
        views_svc.set_namespace(&namespace).await;

        let portal_router: Arc<dyn PortalRouter> = Arc::new(VfsPortalRouter {
            structex: Arc::clone(&structex_svc),
            query: Arc::clone(&query_svc),
        });
        portal_hub.set_router(&portal_router).await;

        let _ = srv_registry
            .register(
                "mdbase",
                into_service(Arc::clone(&mdbase_svc)),
                "1-to-1 typed mdbase collection store & tx primitives",
            )
            .await;
        let _ = srv_registry
            .register(
                "structex",
                into_service(structex_svc),
                "bidirectional Pike structex + CEL span transducer",
            )
            .await;
        let _ = srv_registry
            .register(
                "query",
                into_service(query_svc),
                "relational Spec 11 walk-combinator query engine",
            )
            .await;
        let _ = srv_registry
            .register(
                "views",
                into_service(views_svc),
                "saved obsidian.base & mdbase.view executor",
            )
            .await;

        let ns_ctl = NsCtlService::new(Arc::clone(&namespace), Arc::clone(&srv_registry));
        ns_ctl
            .set_fallback(Arc::new(StarterNamespaceFallback))
            .await;

        let root_backend = Arc::new(RootDotFsBackend {
            store: Arc::clone(&store),
            namespace: Arc::clone(&namespace),
        });
        let root_dotfs = DotFsService::new(ROOT_DOTFS_NS, root_backend);
        let hidden_dotfs = into_service(Arc::new(HiddenDotFsService(Arc::clone(&root_dotfs))));
        let _ = namespace.bind_hidden("/.fs", hidden_dotfs).await;

        Arc::new(Self {
            store,
            namespace,
            srv_registry,
            ns_ctl,
            portal_hub,
            _portal_router: portal_router,
            mdbase_svc,
            root_dotfs,
            config,
        })
    }

    /// Construct [`MdbaseVfs`] and perform initial full hydration.
    ///
    /// # Errors
    /// Returns [`VfsError`] if hydrating from the replica or applying `_9p/namespace` fails.
    pub async fn connect_and_hydrate(client: Arc<CollectionClient>) -> VfsResult<Arc<Self>> {
        Self::connect_and_hydrate_with_config(client, VfsConfig::default()).await
    }

    /// Construct [`MdbaseVfs`] with custom [`VfsConfig`] and perform initial full hydration.
    ///
    /// # Errors
    /// Returns [`VfsError`] if external `/srv` dialing, hydrating, or namespace setup fails.
    pub async fn connect_and_hydrate_with_config(
        client: Arc<CollectionClient>,
        config: VfsConfig,
    ) -> VfsResult<Arc<Self>> {
        let vfs = Self::try_with_config(client, config).await?;
        vfs.hydrate().await?;
        Ok(vfs)
    }

    /// Return the root `false9::Service` suitable for passing directly to `false9-9p`.
    #[must_use]
    pub fn service(&self) -> Arc<dyn Service> {
        into_service(Arc::clone(&self.namespace))
    }

    /// Alias of [`Self::service`].
    #[must_use]
    pub fn as_service(&self) -> Arc<dyn Service> {
        self.service()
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

    /// Borrow `/srv` service registry.
    #[must_use]
    pub const fn srv_registry(&self) -> &Arc<SrvRegistry> {
        &self.srv_registry
    }

    /// Borrow root `/.fs` [`DotFsService`].
    #[must_use]
    pub const fn root_dotfs(&self) -> &Arc<DotFsService> {
        &self.root_dotfs
    }

    /// Borrow the [`PortalHub`] shared across services.
    #[must_use]
    pub const fn portal_hub(&self) -> &Arc<PortalHub> {
        &self.portal_hub
    }

    /// Perform initial hydration, optional starter `_9p/*` seeding, and namespace evaluation.
    ///
    /// # Errors
    /// Returns [`VfsError`] if remote hydration or namespace evaluation fails.
    pub async fn hydrate(&self) -> VfsResult<()> {
        self.store.hydrate().await?;
        if self.config.init_9p
            && let Err(err) = self.seed_starter_9p().await
        {
            tracing::warn!(
                error = %err,
                "failed to seed starter _9p/* files during hydration; continuing with built-in starter namespace"
            );
        }
        self.reload_namespace().await
    }

    /// Re-evaluate the active `namespace(6)` script (`--namespace` override, collection
    /// `_9p/namespace`, or [`STARTER_NAMESPACE`]).
    ///
    /// # Errors
    /// Returns [`VfsError`] if executing the namespace script fails.
    pub async fn reload_namespace(&self) -> VfsResult<()> {
        let script = self.resolve_namespace_script().await;
        self.namespace.clear_visible().await;
        self.install_system_mounts().await?;

        let vars = BTreeMap::new();
        eval_namespace_script(
            &self.namespace,
            &self.srv_registry,
            &script,
            &vars,
            Some(&StarterNamespaceFallback),
        )
        .await
        .map_err(VfsError::Vfs)
    }

    /// Seed missing starter `_9p/*` configuration files into `/n/mdbase/files/_9p/*`.
    /// Existing files are left untouched. Returns newly created collection paths.
    ///
    /// # Errors
    /// Returns [`VfsError`] if writing files to the collection store fails.
    pub async fn seed_starter_9p(&self) -> VfsResult<Vec<String>> {
        let files_svc = self.mdbase_svc.facet_service(FacetKind::Files);
        let seeds = [
            (STARTER_NAMESPACE_PATH, STARTER_NAMESPACE),
            (STARTER_NS_RAW_PATH, STARTER_NS_RAW),
            (STARTER_NS_INLINE_PATH, STARTER_NS_INLINE),
            (STARTER_SX_INLINE_PATH, STARTER_SX_INLINE),
        ];
        let mut created = Vec::new();
        for (path, content) in seeds {
            if self.store.read_bytes(path).await.is_ok() {
                continue;
            }
            write_via_files_facet(files_svc.as_ref(), path, content.as_bytes())
                .await
                .map_err(VfsError::Vfs)?;
            created.push(path.to_owned());
        }
        Ok(created)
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

    async fn install_system_mounts(&self) -> VfsResult<()> {
        self.namespace
            .mount_service(
                "/srv",
                self.srv_registry.service(),
                "",
                "/srv",
                BindOptions::replace(),
            )
            .await
            .map_err(VfsError::Vfs)?;
        self.namespace
            .mount_service(
                "/",
                into_service(Arc::clone(&self.ns_ctl)),
                "",
                "nsctl",
                BindOptions::after(),
            )
            .await
            .map_err(VfsError::Vfs)?;
        Ok(())
    }

    async fn resolve_namespace_script(&self) -> String {
        if let Some(ref script) = self.config.namespace_script {
            return script.clone();
        }
        if let Ok((bytes, _)) = self.store.read_bytes(STARTER_NAMESPACE_PATH).await
            && let Ok(txt) = std::str::from_utf8(&bytes)
        {
            return txt.to_owned();
        }
        STARTER_NAMESPACE.to_owned()
    }
}

async fn write_via_files_facet(svc: &dyn Service, rel_path: &str, data: &[u8]) -> F9Result<()> {
    let root = svc.attach("", "init-9p", None).await?;
    let res = async {
        let mut cur = root.clone_fid().await?;
        let parts: Vec<&str> = rel_path.split('/').filter(|s| !s.is_empty()).collect();
        let Some((leaf, parents)) = parts.split_last() else {
            let _ = cur.clunk().await;
            return Err(Error::invalid("empty seed path"));
        };
        for dir_seg in parents {
            if let Ok((_, Some(next))) = cur.walk(&[(*dir_seg).to_owned()]).await {
                let _ = cur.clunk().await;
                cur = next;
            } else {
                cur.mkdir(dir_seg, 0o755).await?;
                let (_, next_opt) = cur.walk(&[(*dir_seg).to_owned()]).await?;
                let next = next_opt.ok_or_else(|| Error::not_found((*dir_seg).to_owned()))?;
                let _ = cur.clunk().await;
                cur = next;
            }
        }
        let open_res = cur
            .create(
                leaf,
                OpenFlags::write_only().with_truncate(true),
                0o644,
                0,
                None,
            )
            .await;
        if let Err(err) = open_res {
            let _ = cur.clunk().await;
            return Err(err);
        }
        let mut off = 0_u64;
        for chunk in data.chunks(65_536) {
            let n = cur.write(off, chunk).await?;
            off = off.saturating_add(u64::from(n));
        }
        cur.fsync().await?;
        cur.clunk().await
    }
    .await;
    let _ = root.clunk().await;
    res
}

struct VfsPortalRouter {
    structex: Arc<StructexService>,
    query: Arc<QueryService>,
}

#[async_trait]
impl PortalRouter for VfsPortalRouter {
    async fn open_sx_fid(&self, scope: &PortalScope) -> F9Result<Arc<dyn Fid>> {
        Ok(self.structex.open_scoped_fid(scope))
    }

    async fn open_q_fid(&self, scope: &PortalScope) -> F9Result<Arc<dyn Fid>> {
        Ok(self.query.open_scoped_fid(scope))
    }
}

struct StarterNamespaceFallback;

impl NamespaceFallback for StarterNamespaceFallback {
    fn read_fallback(&self, ns_path: &str) -> Option<String> {
        let norm = ns_path.trim();
        if norm.ends_with(STARTER_NAMESPACE_PATH) {
            Some(STARTER_NAMESPACE.to_owned())
        } else if norm.ends_with(STARTER_NS_RAW_PATH) {
            Some(STARTER_NS_RAW.to_owned())
        } else if norm.ends_with(STARTER_NS_INLINE_PATH) {
            Some(STARTER_NS_INLINE.to_owned())
        } else if norm.ends_with(STARTER_SX_INLINE_PATH) {
            Some(STARTER_SX_INLINE.to_owned())
        } else {
            None
        }
    }
}

struct RootDotFsBackend {
    store: Arc<CollectionStore>,
    namespace: Arc<Namespace>,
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
        let raw_root = self.store.stat_path("").await.map_err(Error::from)?;
        let mounts = self.namespace.snapshot_mounts().await;

        let mut entries = Vec::new();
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

        let mut seen_targets = BTreeSet::new();
        for mount in mounts {
            let trimmed = mount.target.trim_matches('/');
            if trimmed.is_empty() || !seen_targets.insert(trimmed.to_owned()) {
                continue;
            }
            let Ok(svc) = self.namespace.resolve_bind_source(&mount.target).await else {
                continue;
            };
            let Some(backend) = svc.dotfs_backend("") else {
                continue;
            };
            if let Ok((_, sub_entries)) = backend.snapshot().await {
                for item in sub_entries {
                    entries.push(prefix_index_entry(&item, trimmed));
                }
            }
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
        let mounts = self.namespace.snapshot_mounts().await;
        let mut best_target: Option<String> = None;
        for mount in mounts {
            let t = mount.target.trim_matches('/');
            if t.is_empty() {
                continue;
            }
            if (clean == t || clean.starts_with(&format!("{t}/")))
                && best_target.as_ref().is_none_or(|b| t.len() > b.len())
            {
                best_target = Some(t.to_owned());
            }
        }
        let Some(target) = best_target else {
            return Ok(None);
        };
        let Ok(svc) = self
            .namespace
            .resolve_bind_source(&format!("/{target}"))
            .await
        else {
            return Ok(None);
        };
        let Some(backend) = svc.dotfs_backend("") else {
            return Ok(None);
        };
        let sub = clean
            .strip_prefix(&target)
            .unwrap_or("")
            .trim_start_matches('/');
        let dot = to_dotfs_path(sub);
        Ok(backend
            .stat_entry(&dot)
            .await?
            .map(|entry| prefix_index_entry(&entry, &target)))
    }
}

fn into_service<T: Service>(svc: Arc<T>) -> Arc<dyn Service> {
    svc
}

pub(crate) fn is_combinator_builder_fid(fid: &dyn Fid) -> bool {
    srv_query::is_query_builder_fid(fid) || srv_structex::is_sx_builder_fid(fid)
}

pub(crate) async fn resolve_valid_over_target(
    ns: &Namespace,
    mount_path: &str,
) -> Option<Arc<dyn Service>> {
    let norm = if mount_path.starts_with('/') {
        mount_path.to_owned()
    } else {
        format!("/{mount_path}")
    };
    if norm == "/"
        || norm == "/srv"
        || norm.starts_with("/srv/")
        || norm == "/.fs"
        || norm.starts_with("/.fs/")
    {
        return None;
    }
    let resolved = ns.resolve_bind_source(&norm).await.ok()?;
    let probe = resolved.attach("", "over-check", None).await.ok()?;
    let ok = probe.qid().qtype.is_dir() && !is_combinator_builder_fid(probe.as_ref());
    let _ = probe.clunk().await;
    ok.then_some(resolved)
}

struct HiddenDotFsService(Arc<DotFsService>);

#[async_trait]
impl Service for HiddenDotFsService {
    async fn attach(
        &self,
        aname: &str,
        uname: &str,
        _n_uname: Option<u32>,
    ) -> F9Result<Arc<dyn Fid>> {
        if !aname.trim().is_empty() {
            return Err(Error::unsupported(
                "attach to /.fs with aname is unsupported",
            ));
        }
        Ok(self.0.root_fid_for_user(uname))
    }
}
