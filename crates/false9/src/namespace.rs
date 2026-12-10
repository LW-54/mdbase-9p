use std::any::Any;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::{Mutex, RwLock};

use crate::dotfs::DotFsBackend;
use crate::dotfs::fsproto::{check_path, parent_path};
use crate::error::{Error, Result};
use crate::service::{Fid, Service, SubtreeService, validate_open_dir};
use crate::types::{OpenFlags, Qid, Stat, StatChanges, StatFs, is_valid_component, qid_path};
use crate::union::{UnionDirFid, UnionLayer, UnionParentHook, UnionService, walk_layer};

/// Plan 9 union mount placement (`bind(1)` / `sysbind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindMode {
    Replace,
    Before,
    After,
}

/// Options controlling a [`Namespace::bind`] mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BindOptions {
    pub mode: BindMode,
    pub create: bool,
    pub hidden: bool,
}

impl BindOptions {
    #[must_use]
    pub const fn replace() -> Self {
        Self {
            mode: BindMode::Replace,
            create: false,
            hidden: false,
        }
    }

    #[must_use]
    pub const fn before() -> Self {
        Self {
            mode: BindMode::Before,
            create: false,
            hidden: false,
        }
    }

    #[must_use]
    pub const fn after() -> Self {
        Self {
            mode: BindMode::After,
            create: false,
            hidden: false,
        }
    }

    #[must_use]
    pub const fn with_create(mut self, create: bool) -> Self {
        self.create = create;
        self
    }

    #[must_use]
    pub const fn with_hidden(mut self, hidden: bool) -> Self {
        self.hidden = hidden;
        self
    }
}

/// Public snapshot descriptor for one active mount layer in [`Namespace`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountInfo {
    pub target: String,
    pub label: String,
    pub create: bool,
    pub hidden: bool,
    pub mode: BindMode,
}

#[derive(Default)]
struct MountTable {
    mounts: BTreeMap<String, Vec<UnionLayer>>,
    unions: BTreeMap<String, Arc<UnionService>>,
    anames: BTreeMap<String, Arc<dyn Service>>,
}

impl MountTable {
    fn sync_union_cache(&mut self, id: &str, norm: &str) {
        let Some(layers) = self.mounts.get(norm) else {
            self.unions.remove(norm);
            return;
        };
        if layers.len() > 1 {
            let union = UnionService::new(format!("{id}:union:{norm}"), layers.clone());
            self.unions.insert(norm.to_owned(), union);
        } else {
            self.unions.remove(norm);
        }
    }
}

struct NamespaceInner {
    id: String,
    table: RwLock<MountTable>,
}

impl NamespaceInner {
    fn synthetic_dir_qid(&self, path: &str) -> Qid {
        Qid::dir(qid_path(&self.id, path), 0)
    }

    async fn layers_at(&self, path: &str) -> Vec<UnionLayer> {
        self.table
            .read()
            .await
            .mounts
            .get(path)
            .cloned()
            .unwrap_or_default()
    }

    async fn union_at(&self, path: &str) -> Option<Arc<UnionService>> {
        self.table.read().await.unions.get(path).cloned()
    }

    async fn has_mount_or_ancestor_dir(&self, path: &str) -> bool {
        if path == "/" {
            return true;
        }
        let table = self.table.read().await;
        if table.mounts.contains_key(path) {
            return true;
        }
        let prefix = format!("{path}/");
        let found = table.mounts.keys().any(|m| m.starts_with(&prefix));
        drop(table);
        found
    }

    async fn has_visible_mount_or_descendant(&self, path: &str) -> bool {
        let table = self.table.read().await;
        if let Some(layers) = table.mounts.get(path)
            && layers.iter().any(|l| !l.hidden)
        {
            return true;
        }
        let prefix = if path == "/" {
            "/".to_owned()
        } else {
            format!("{path}/")
        };
        let found = table.mounts.iter().any(|(m, layers)| {
            m != path && m.starts_with(&prefix) && layers.iter().any(|l| !l.hidden)
        });
        drop(table);
        found
    }

    async fn has_descendant_mount(&self, path: &str) -> bool {
        let prefix = if path == "/" {
            "/".to_owned()
        } else {
            format!("{path}/")
        };
        let table = self.table.read().await;
        let found = table
            .mounts
            .keys()
            .any(|m| m != path && m.starts_with(&prefix));
        drop(table);
        found
    }

    async fn visible_child_mounts(&self, dir_path: &str) -> Vec<(String, Vec<UnionLayer>)> {
        let prefix = if dir_path == "/" {
            "/".to_owned()
        } else {
            format!("{dir_path}/")
        };
        let table = self.table.read().await;
        let mut children: BTreeMap<String, Vec<UnionLayer>> = BTreeMap::new();
        for (mpath, entries) in &table.mounts {
            let Some(rest) = mpath.strip_prefix(&prefix) else {
                continue;
            };
            if rest.is_empty() {
                continue;
            }
            if let Some((dir_name, _)) = rest.split_once('/') {
                if entries.iter().any(|e| !e.hidden) {
                    children.entry(dir_name.to_owned()).or_default();
                }
            } else {
                let visible: Vec<UnionLayer> =
                    entries.iter().filter(|e| !e.hidden).cloned().collect();
                if !visible.is_empty() {
                    children.insert(rest.to_owned(), visible);
                }
            }
        }
        drop(table);
        children.into_iter().collect()
    }
}

/// Dynamic Plan 9 per-session/per-app mount table (`mount`, `bind`, `unmount`, union dirs, hidden dot-mounts, and `aname` scopes).
#[derive(Clone)]
pub struct Namespace {
    inner: Arc<NamespaceInner>,
}

impl Namespace {
    #[must_use]
    pub fn new(id: impl Into<String>) -> Arc<Self> {
        Arc::new(Self {
            inner: Arc::new(NamespaceInner {
                id: id.into(),
                table: RwLock::new(MountTable::default()),
            }),
        })
    }

    /// Mount `service` directly at `mount_path` without an attach specifier.
    ///
    /// # Errors
    /// Returns `Einval` if `mount_path` is invalid.
    pub async fn bind(
        &self,
        mount_path: &str,
        service: Arc<dyn Service>,
        opts: BindOptions,
    ) -> Result<()> {
        self.mount_service(mount_path, service, "", "", opts).await
    }

    /// Mount `service` (with `aname` specifier and human-readable `label`) at `mount_path`.
    ///
    /// # Errors
    /// Returns `Einval` if `mount_path` is not a valid normalized path.
    pub async fn mount_service(
        &self,
        mount_path: &str,
        service: Arc<dyn Service>,
        aname: impl Into<String>,
        label: impl Into<String>,
        opts: BindOptions,
    ) -> Result<()> {
        let norm = normalize_mount_path(mount_path)?;
        let aname_s = aname.into();
        let label_s = label.into();
        let display = if label_s.is_empty() {
            if aname_s.is_empty() {
                "service".to_owned()
            } else {
                format!("service:{aname_s}")
            }
        } else {
            label_s
        };
        let entry = UnionLayer {
            service,
            aname: aname_s,
            create: opts.create,
            hidden: opts.hidden,
            label: display,
        };
        let mut table = self.inner.table.write().await;
        let list = table.mounts.entry(norm.clone()).or_default();
        match opts.mode {
            BindMode::Replace => {
                list.clear();
                list.push(entry);
            }
            BindMode::Before => {
                list.insert(0, entry);
            }
            BindMode::After => {
                list.push(entry);
            }
        }
        table.sync_union_cache(&self.inner.id, &norm);
        drop(table);
        Ok(())
    }

    /// Resolve `source_path` in the current namespace into an independent [`Arc<dyn Service>`],
    /// preserving live handles even if `source_path` is later unmounted (`bind(2)` semantics).
    ///
    /// # Errors
    /// Returns `Enoent` or `Einval` if `source_path` does not exist in the mount table.
    pub async fn resolve_bind_source(&self, source_path: &str) -> Result<Arc<dyn Service>> {
        let norm = normalize_mount_path(source_path)?;
        let parts: Vec<String> = norm
            .trim_start_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();

        let matched = {
            let table = self.inner.table.read().await;
            let mut found = None;
            for split in (0..=parts.len()).rev() {
                let prefix = if split == 0 {
                    "/".to_owned()
                } else {
                    format!("/{}", parts.get(..split).unwrap_or(&[]).join("/"))
                };
                if let Some(layers) = table.mounts.get(&prefix) {
                    let sub = parts.get(split..).unwrap_or(&[]).to_vec();
                    let union = table.unions.get(&prefix).cloned();
                    found = Some((prefix, layers.clone(), union, sub));
                    break;
                }
            }
            drop(table);
            found
        };

        let Some((_, layers, union, sub)) = matched else {
            return Err(Error::not_found(format!(
                "missing bind source {source_path:?}"
            )));
        };

        if let Some(u) = union {
            let svc: Arc<dyn Service> = u;
            if sub.is_empty() {
                return Ok(svc);
            }
            if let Some(res) = svc.bind_target("", &sub).await {
                return res;
            }
            return Ok(svc);
        }

        let Some(first) = layers.first() else {
            return Err(Error::not_found(format!(
                "empty mount layer at {source_path:?}"
            )));
        };
        if let Some(res) = first.service.bind_target(&first.aname, &sub).await {
            return res;
        }
        if sub.is_empty() && first.aname.is_empty() {
            return Ok(Arc::clone(&first.service));
        }
        // Validate subtree exists eagerly so bad bind paths fail cleanly.
        let root = first.service.attach(&first.aname, "ns", None).await?;
        let walked = root.walk(&sub).await;
        let _ = root.clunk().await;
        let (_, dest) = walked?;
        let target =
            dest.ok_or_else(|| Error::not_found(format!("missing bind source {source_path:?}")))?;
        let _ = target.clunk().await;
        Ok(Arc::new(SubtreeService::new(
            Arc::clone(&first.service),
            first.aname.clone(),
            sub,
        )))
    }

    /// Plan 9 `bind`: bind `source_path` in the current namespace onto `target_path`.
    ///
    /// # Errors
    /// Returns an error if `source_path` cannot be resolved or `target_path` is invalid.
    pub async fn bind_path(
        &self,
        source_path: &str,
        target_path: &str,
        opts: BindOptions,
    ) -> Result<()> {
        let svc = self.resolve_bind_source(source_path).await?;
        self.mount_service(target_path, svc, "", source_path, opts)
            .await
    }

    /// Bind a walk-only hidden directory (e.g., `/.fs`) omitted from parent `readdir`.
    ///
    /// # Errors
    /// Returns `Einval` if `mount_path` is invalid.
    pub async fn bind_hidden(&self, mount_path: &str, service: Arc<dyn Service>) -> Result<()> {
        self.mount_service(
            mount_path,
            service,
            "",
            mount_path,
            BindOptions::replace().with_hidden(true),
        )
        .await
    }

    /// Register a named attach root (`aname`, e.g., `"raw"`) bypassing `/` when requested by `Tattach`.
    pub async fn bind_aname(&self, aname: &str, service: Arc<dyn Service>) {
        let norm = aname.trim().trim_matches('/').to_owned();
        if !norm.is_empty() {
            self.inner.table.write().await.anames.insert(norm, service);
        }
    }

    /// Remove all mounts bound directly at `mount_path`, returning `true` if any existed.
    ///
    /// # Errors
    /// Returns `Einval` if `mount_path` is invalid.
    pub async fn unbind(&self, mount_path: &str) -> Result<bool> {
        let norm = normalize_mount_path(mount_path)?;
        let mut table = self.inner.table.write().await;
        let existed = table.mounts.remove(&norm).is_some();
        table.unions.remove(&norm);
        drop(table);
        Ok(existed)
    }

    /// Remove either a matching source layer or all layers at `mount_path`.
    ///
    /// # Errors
    /// Returns `Einval` if `mount_path` is invalid or `Enoent` if nothing matched.
    pub async fn unmount(&self, source_label: Option<&str>, mount_path: &str) -> Result<()> {
        let norm = normalize_mount_path(mount_path)?;
        let mut table = self.inner.table.write().await;
        if let Some(src) = source_label {
            let norm_src = normalize_mount_path(src).unwrap_or_else(|_| src.to_owned());
            let Some(list) = table.mounts.get_mut(&norm) else {
                drop(table);
                return Err(Error::not_found(format!("not mounted: {norm}")));
            };
            let before = list.len();
            list.retain(|layer| layer.label != src && layer.label != norm_src);
            if list.len() == before {
                drop(table);
                return Err(Error::not_found(format!("no mount `{src}` on {norm}")));
            }
            if list.is_empty() {
                table.mounts.remove(&norm);
            }
            table.sync_union_cache(&self.inner.id, &norm);
        } else if table.mounts.remove(&norm).is_some() {
            table.unions.remove(&norm);
        } else {
            drop(table);
            return Err(Error::not_found(format!("not mounted: {norm}")));
        }
        drop(table);
        Ok(())
    }

    /// Snapshot current non-hidden mount points and layers for `/ns`.
    pub async fn snapshot_mounts(&self) -> Vec<MountInfo> {
        let table = self.inner.table.read().await;
        let mut out = Vec::new();
        for (target, layers) in &table.mounts {
            for (idx, layer) in layers.iter().enumerate() {
                if layer.hidden {
                    continue;
                }
                let mode = if idx == 0 {
                    BindMode::Replace
                } else {
                    BindMode::After
                };
                out.push(MountInfo {
                    target: target.clone(),
                    label: layer.label.clone(),
                    create: layer.create,
                    hidden: layer.hidden,
                    mode,
                });
            }
        }
        drop(table);
        out
    }

    /// Remove all non-hidden user mounts (used by Plan 9 `clear` before keeping/restoring system paths).
    pub async fn clear_visible(&self) {
        let mut table = self.inner.table.write().await;
        table.mounts.retain(|_, layers| {
            layers.retain(|l| l.hidden);
            !layers.is_empty()
        });
        let ids: Vec<String> = table.mounts.keys().cloned().collect();
        table.unions.clear();
        for k in ids {
            table.sync_union_cache(&self.inner.id, &k);
        }
        drop(table);
    }
}

#[async_trait]
impl Service for Namespace {
    async fn attach(&self, aname: &str, uname: &str, n_uname: Option<u32>) -> Result<Arc<dyn Fid>> {
        let trimmed = aname.trim().trim_matches('/');
        if !trimmed.is_empty() {
            let direct = self.inner.table.read().await.anames.get(trimmed).cloned();
            if let Some(svc) = direct {
                return svc.attach("", uname, n_uname).await;
            }
            let candidate = format!("/{trimmed}");
            let has_desc = self.inner.has_descendant_mount(&candidate).await;
            let layers = self.inner.layers_at(&candidate).await;
            if !has_desc && layers.iter().any(|l| !l.hidden) {
                if layers.len() > 1
                    && let Some(union) = self.inner.union_at(&candidate).await
                {
                    return union.root_fid(uname, n_uname, None).await;
                }
                if let Some(first) = layers.iter().find(|l| !l.hidden) {
                    return first.service.attach(&first.aname, uname, n_uname).await;
                }
            }
            if self.inner.has_visible_mount_or_descendant(&candidate).await {
                return Ok(Arc::new(RootDirFid {
                    ns: Arc::clone(&self.inner),
                    uname: uname.to_owned(),
                    n_uname,
                    root_bound: candidate.clone(),
                    state: Mutex::new(NsDirState {
                        path: candidate,
                        open: None,
                        delegated: None,
                    }),
                }));
            }
            return Err(Error::not_found(format!("unknown attach target {aname:?}")));
        }

        Ok(Arc::new(RootDirFid {
            ns: Arc::clone(&self.inner),
            uname: uname.to_owned(),
            n_uname,
            root_bound: "/".to_owned(),
            state: Mutex::new(NsDirState {
                path: "/".to_owned(),
                open: None,
                delegated: None,
            }),
        }))
    }

    async fn statfs(&self) -> Result<StatFs> {
        Ok(StatFs::default())
    }

    fn dotfs_backend(&self, aname: &str) -> Option<Arc<dyn DotFsBackend>> {
        let trimmed = aname.trim().trim_matches('/');
        let path = if trimmed.is_empty() {
            "/.fs".to_owned()
        } else {
            format!("/{trimmed}/.fs")
        };
        let Ok(table) = self.inner.table.try_read() else {
            return None;
        };
        if !trimmed.is_empty()
            && let Some(union) = table.unions.get(&format!("/{trimmed}"))
        {
            return union.dotfs_backend("");
        }
        table
            .mounts
            .get(&path)
            .and_then(|layers| layers.first())
            .and_then(|l| l.service.dotfs_backend(&l.aname))
    }

    async fn bind_target(
        &self,
        aname: &str,
        subpath: &[String],
    ) -> Option<Result<Arc<dyn Service>>> {
        let base = aname.trim().trim_matches('/');
        let mut target = if base.is_empty() {
            String::new()
        } else {
            format!("/{base}")
        };
        for seg in subpath {
            target.push('/');
            target.push_str(seg);
        }
        if target.is_empty() {
            target.push('/');
        }
        Some(self.resolve_bind_source(&target).await)
    }
}

struct RootHook {
    ns: Arc<NamespaceInner>,
    parent_path: String,
    mount_name: String,
    root_bound: String,
}

#[async_trait]
impl UnionParentHook for RootHook {
    async fn parent_fid(&self, uname: &str, n_uname: Option<u32>) -> Result<Arc<dyn Fid>> {
        Ok(Arc::new(RootDirFid {
            ns: Arc::clone(&self.ns),
            uname: uname.to_owned(),
            n_uname,
            root_bound: self.root_bound.clone(),
            state: Mutex::new(NsDirState {
                path: self.parent_path.clone(),
                open: None,
                delegated: None,
            }),
        }))
    }

    fn root_name(&self) -> Option<&str> {
        Some(&self.mount_name)
    }
}

struct NsDirState {
    path: String,
    open: Option<OpenFlags>,
    delegated: Option<Arc<dyn Fid>>,
}

struct RootDirFid {
    ns: Arc<NamespaceInner>,
    uname: String,
    n_uname: Option<u32>,
    root_bound: String,
    state: Mutex<NsDirState>,
}

impl RootDirFid {
    async fn delegated_fid(&self) -> Option<Arc<dyn Fid>> {
        self.state.lock().await.delegated.clone()
    }

    async fn walk_single(&self, cur_path: &str, name: &str) -> Result<Arc<dyn Fid>> {
        if name == "." {
            return Ok(Arc::new(Self {
                ns: Arc::clone(&self.ns),
                uname: self.uname.clone(),
                n_uname: self.n_uname,
                root_bound: self.root_bound.clone(),
                state: Mutex::new(NsDirState {
                    path: cur_path.to_owned(),
                    open: None,
                    delegated: None,
                }),
            }));
        }
        if name == ".." {
            let up = if cur_path == self.root_bound {
                self.root_bound.clone()
            } else {
                parent_path(cur_path).to_owned()
            };
            return Ok(Arc::new(Self {
                ns: Arc::clone(&self.ns),
                uname: self.uname.clone(),
                n_uname: self.n_uname,
                root_bound: self.root_bound.clone(),
                state: Mutex::new(NsDirState {
                    path: up,
                    open: None,
                    delegated: None,
                }),
            }));
        }
        if !is_valid_component(name) {
            return Err(Error::not_found(format!("invalid path component {name:?}")));
        }

        let child_path = join_ns_path(cur_path, name);
        let direct_layers = self.ns.layers_at(&child_path).await;
        if !self.ns.has_descendant_mount(&child_path).await {
            if let [first] = direct_layers.as_slice() {
                let root = first
                    .service
                    .attach(&first.aname, &self.uname, self.n_uname)
                    .await?;
                return Ok(Arc::new(MountedSubtreeFid {
                    ns: Arc::clone(&self.ns),
                    uname: self.uname.clone(),
                    n_uname: self.n_uname,
                    mount_path: child_path,
                    root_bound: self.root_bound.clone(),
                    layer_service: Arc::clone(&first.service),
                    layer_aname: first.aname.clone(),
                    depth: 0,
                    inner: root,
                }));
            }
            if direct_layers.len() > 1
                && let Some(union) = self.ns.union_at(&child_path).await
            {
                let hook: Arc<dyn UnionParentHook> = Arc::new(RootHook {
                    ns: Arc::clone(&self.ns),
                    parent_path: cur_path.to_owned(),
                    mount_name: name.to_owned(),
                    root_bound: self.root_bound.clone(),
                });
                return union.root_fid(&self.uname, self.n_uname, Some(hook)).await;
            }
        }

        if self.ns.has_mount_or_ancestor_dir(&child_path).await {
            return Ok(Arc::new(Self {
                ns: Arc::clone(&self.ns),
                uname: self.uname.clone(),
                n_uname: self.n_uname,
                root_bound: self.root_bound.clone(),
                state: Mutex::new(NsDirState {
                    path: child_path,
                    open: None,
                    delegated: None,
                }),
            }));
        }

        self.walk_child_layers(cur_path, name, &child_path).await
    }

    async fn walk_child_layers(
        &self,
        cur_path: &str,
        name: &str,
        child_path: &str,
    ) -> Result<Arc<dyn Fid>> {
        for layer in self.ns.layers_at(cur_path).await {
            let attached = layer
                .service
                .attach(&layer.aname, &self.uname, self.n_uname)
                .await?;
            let names = [name.to_owned()];
            let walked = attached.walk(&names).await;
            let _ = attached.clunk().await;
            if let Ok((_, Some(target))) = walked {
                return Ok(Arc::new(MountedSubtreeFid {
                    ns: Arc::clone(&self.ns),
                    uname: self.uname.clone(),
                    n_uname: self.n_uname,
                    mount_path: cur_path.to_owned(),
                    root_bound: self.root_bound.clone(),
                    layer_service: Arc::clone(&layer.service),
                    layer_aname: layer.aname,
                    depth: 1,
                    inner: target,
                }));
            }
        }

        Err(Error::not_found(format!("missing {child_path}")))
    }

    async fn resolve_layer_for_service(
        ns_dir: &Self,
        svc: &Arc<dyn Service>,
        aname: &str,
    ) -> Result<Option<(Arc<dyn Fid>, bool)>> {
        if let Some(d) = ns_dir.delegated_fid().await {
            return Ok(Some((d, false)));
        }
        let dst_path = ns_dir.state.lock().await.path.clone();
        for layer in ns_dir.ns.layers_at(&dst_path).await {
            if Arc::ptr_eq(&layer.service, svc) && layer.aname == aname {
                let fid = layer
                    .service
                    .attach(&layer.aname, &ns_dir.uname, ns_dir.n_uname)
                    .await?;
                return Ok(Some((fid, true)));
            }
        }
        Ok(None)
    }

    async fn rename_union_entry(
        &self,
        old_name: &str,
        new_dir: &dyn Fid,
        new_name: &str,
    ) -> Result<()> {
        if let Some(d) = self.delegated_fid().await {
            if let Some(other) = new_dir.as_any().downcast_ref::<Self>()
                && let Some(other_d) = other.delegated_fid().await
            {
                return d.rename_at(old_name, other_d.as_ref(), new_name).await;
            }
            return d.rename_at(old_name, new_dir, new_name).await;
        }

        let src_path = self.state.lock().await.path.clone();
        for layer in self.ns.layers_at(&src_path).await {
            let src_fid = layer
                .service
                .attach(&layer.aname, &self.uname, self.n_uname)
                .await?;
            let probe = src_fid.walk(&[old_name.to_owned()]).await;
            let found = if let Ok((_, Some(target))) = probe {
                let _ = target.clunk().await;
                true
            } else {
                false
            };
            if !found {
                let _ = src_fid.clunk().await;
                continue;
            }

            let res = if let Some(dst_root) = new_dir.as_any().downcast_ref::<Self>() {
                match Self::resolve_layer_for_service(dst_root, &layer.service, &layer.aname).await
                {
                    Ok(Some((dst_fid, attached_here))) => {
                        let out = src_fid
                            .rename_at(old_name, dst_fid.as_ref(), new_name)
                            .await;
                        if attached_here {
                            let _ = dst_fid.clunk().await;
                        }
                        out
                    }
                    Ok(None) => Err(Error::cross_dev()),
                    Err(e) => Err(e),
                }
            } else {
                src_fid.rename_at(old_name, new_dir, new_name).await
            };
            let _ = src_fid.clunk().await;
            return res;
        }

        Err(Error::not_found(format!("missing {old_name}")))
    }
}

#[async_trait]
impl Fid for RootDirFid {
    fn qid(&self) -> Qid {
        self.state.try_lock().map_or_else(
            |_| self.ns.synthetic_dir_qid("/"),
            |g| {
                g.delegated
                    .as_ref()
                    .map_or_else(|| self.ns.synthetic_dir_qid(&g.path), |d| d.qid())
            },
        )
    }

    async fn clone_fid(&self) -> Result<Arc<dyn Fid>> {
        let (path, delegated) = {
            let g = self.state.lock().await;
            (g.path.clone(), g.delegated.clone())
        };
        let cloned_del = match delegated {
            Some(d) => Some(d.clone_fid().await?),
            None => None,
        };
        Ok(Arc::new(Self {
            ns: Arc::clone(&self.ns),
            uname: self.uname.clone(),
            n_uname: self.n_uname,
            root_bound: self.root_bound.clone(),
            state: Mutex::new(NsDirState {
                path,
                open: None,
                delegated: cloned_del,
            }),
        }))
    }

    async fn walk(&self, wnames: &[String]) -> Result<(Vec<Qid>, Option<Arc<dyn Fid>>)> {
        if let Some(d) = self.delegated_fid().await {
            return d.walk(wnames).await;
        }
        let clone = self.clone_fid().await?;
        if wnames.is_empty() {
            return Ok((Vec::new(), Some(clone)));
        }

        let mut cur_path = self.state.lock().await.path.clone();
        let mut qids = Vec::with_capacity(wnames.len());

        for (idx, component) in wnames.iter().enumerate() {
            let step = match self.walk_single(&cur_path, component).await {
                Ok(f) => f,
                Err(err) => {
                    return if idx == 0 { Err(err) } else { Ok((qids, None)) };
                }
            };
            qids.push(step.qid());

            if let Some(root_dir) = step.as_any().downcast_ref::<Self>() {
                cur_path = root_dir.state.lock().await.path.clone();
                if idx.saturating_add(1) == wnames.len() {
                    return Ok((qids, Some(step)));
                }
            } else {
                let rest = wnames.get(idx.saturating_add(1)..).unwrap_or(&[]);
                if rest.is_empty() {
                    return Ok((qids, Some(step)));
                }
                let Ok((mut sub_qids, sub_dest)) = step.walk(rest).await else {
                    let _ = step.clunk().await;
                    return Ok((qids, None));
                };
                if sub_dest.is_some() {
                    let _ = step.clunk().await;
                }
                qids.append(&mut sub_qids);
                return Ok((qids, sub_dest));
            }
        }
        Ok((qids, None))
    }

    async fn open(&self, flags: OpenFlags) -> Result<(Qid, u32)> {
        if let Some(d) = self.delegated_fid().await {
            return d.open(flags).await;
        }
        let mut g = self.state.lock().await;
        if g.open.is_some() {
            return Err(Error::invalid("fid already open"));
        }
        validate_open_dir(true, flags)?;
        let qid = self.ns.synthetic_dir_qid(&g.path);
        g.open = Some(flags);
        drop(g);
        Ok((qid, 65_536))
    }

    async fn create(
        &self,
        name: &str,
        flags: OpenFlags,
        perm: u32,
        dm_bits: u32,
        extension: Option<&str>,
    ) -> Result<(Qid, u32)> {
        if let Some(d) = self.delegated_fid().await {
            return d.create(name, flags, perm, dm_bits, extension).await;
        }
        let dir_path = self.state.lock().await.path.clone();
        let mut last_err = None;
        for layer in self.ns.layers_at(&dir_path).await {
            if !layer.create {
                continue;
            }
            let fid = layer
                .service
                .attach(&layer.aname, &self.uname, self.n_uname)
                .await?;
            match fid.create(name, flags, perm, dm_bits, extension).await {
                Ok(res) => {
                    let mut g = self.state.lock().await;
                    g.delegated = Some(fid);
                    g.open = Some(flags);
                    drop(g);
                    return Ok(res);
                }
                Err(err) => {
                    let _ = fid.clunk().await;
                    if err.is_declined() {
                        last_err = Some(err);
                        continue;
                    }
                    return Err(err);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            Error::read_only("namespace directory does not allow direct creation")
        }))
    }

    async fn read(&self, offset: u64, count: u32) -> Result<Bytes> {
        if let Some(d) = self.delegated_fid().await {
            return d.read(offset, count).await;
        }
        Err(Error::is_dir("cannot read directory directly"))
    }

    async fn write(&self, offset: u64, data: &[u8]) -> Result<u32> {
        if let Some(d) = self.delegated_fid().await {
            return d.write(offset, data).await;
        }
        Err(Error::is_dir("cannot write directory"))
    }

    async fn clunk(&self) -> Result<()> {
        let delegated = {
            let mut g = self.state.lock().await;
            g.open = None;
            g.delegated.take()
        };
        if let Some(d) = delegated {
            return d.clunk().await;
        }
        Ok(())
    }

    async fn remove(&self) -> Result<()> {
        let delegated = {
            let mut g = self.state.lock().await;
            g.open = None;
            g.delegated.take()
        };
        if let Some(d) = delegated {
            return d.remove().await;
        }
        Err(Error::read_only("cannot remove namespace mount directory"))
    }

    async fn stat(&self) -> Result<Stat> {
        if let Some(d) = self.delegated_fid().await {
            return d.stat().await;
        }
        let path = self.state.lock().await.path.clone();
        let name = if path == "/" || path == self.root_bound {
            "/".to_owned()
        } else {
            path.rsplit('/').next().unwrap_or(&path).to_owned()
        };
        let writable = self.ns.layers_at(&path).await.iter().any(|l| l.create);
        let perm = if writable { 0o755 } else { 0o555 };
        Ok(Stat::new(name, self.ns.synthetic_dir_qid(&path), perm, 0))
    }

    async fn wstat(&self, changes: &StatChanges) -> Result<()> {
        if let Some(d) = self.delegated_fid().await {
            return d.wstat(changes).await;
        }
        if changes.name.is_some() || changes.size.is_some() {
            return Err(Error::read_only("namespace mount directory is read-only"));
        }
        Ok(())
    }

    async fn readdir(&self) -> Result<Vec<Stat>> {
        if let Some(d) = self.delegated_fid().await {
            return d.readdir().await;
        }
        let dir_path = self.state.lock().await.path.clone();
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();

        for (name, layers) in self.ns.visible_child_mounts(&dir_path).await {
            seen.insert(name.clone());
            let child_mount_path = join_ns_path(&dir_path, &name);
            let mut st = Stat::new(
                name.clone(),
                self.ns.synthetic_dir_qid(&child_mount_path),
                0o755,
                0,
            );
            if !self.ns.has_descendant_mount(&child_mount_path).await {
                if layers.len() > 1
                    && let Some(union) = self.ns.union_at(&child_mount_path).await
                    && let Ok(u_fid) = union.root_fid(&self.uname, self.n_uname, None).await
                {
                    if let Ok(mut inner_st) = u_fid.stat().await {
                        inner_st.name.clone_from(&name);
                        st = inner_st;
                    } else {
                        st.qid = u_fid.qid();
                    }
                    let _ = u_fid.clunk().await;
                } else if let Some(first) = layers.first()
                    && let Ok(attached) = first
                        .service
                        .attach(&first.aname, &self.uname, self.n_uname)
                        .await
                {
                    if let Ok(mut inner_st) = attached.stat().await {
                        inner_st.name.clone_from(&name);
                        if !first.create && !inner_st.qid.qtype.is_dir() {
                            inner_st.perm &= !0o222;
                        }
                        inner_st.qid = remap_mount_qid(&child_mount_path, inner_st.qid);
                        st = inner_st;
                    } else {
                        st.qid = remap_mount_qid(&child_mount_path, attached.qid());
                    }
                    let _ = attached.clunk().await;
                }
            }
            out.push(st);
        }

        for layer in self.ns.layers_at(&dir_path).await {
            if let Ok(attached) = layer
                .service
                .attach(&layer.aname, &self.uname, self.n_uname)
                .await
            {
                let _ = attached.open(OpenFlags::read_only()).await;
                if let Ok(entries) = attached.readdir().await {
                    for entry in entries {
                        if seen.insert(entry.name.clone()) {
                            out.push(entry);
                        }
                    }
                }
                let _ = attached.clunk().await;
            }
        }

        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    async fn mkdir(&self, name: &str, perm: u32) -> Result<Qid> {
        if let Some(d) = self.delegated_fid().await {
            return d.mkdir(name, perm).await;
        }
        let dir_path = self.state.lock().await.path.clone();
        let mut last_err = None;
        for layer in self.ns.layers_at(&dir_path).await {
            if !layer.create {
                continue;
            }
            let fid = layer
                .service
                .attach(&layer.aname, &self.uname, self.n_uname)
                .await?;
            match fid.mkdir(name, perm).await {
                Ok(q) => {
                    let _ = fid.clunk().await;
                    return Ok(q);
                }
                Err(err) => {
                    let _ = fid.clunk().await;
                    if err.is_declined() {
                        last_err = Some(err);
                        continue;
                    }
                    return Err(err);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| Error::read_only("cannot mkdir in namespace root")))
    }

    async fn symlink(&self, name: &str, target: &str) -> Result<Qid> {
        if let Some(d) = self.delegated_fid().await {
            return d.symlink(name, target).await;
        }
        let dir_path = self.state.lock().await.path.clone();
        for layer in self.ns.layers_at(&dir_path).await {
            if layer.create {
                let fid = layer
                    .service
                    .attach(&layer.aname, &self.uname, self.n_uname)
                    .await?;
                let res = fid.symlink(name, target).await;
                let _ = fid.clunk().await;
                return res;
            }
        }
        Err(Error::read_only("cannot symlink in namespace root"))
    }

    async fn unlink_at(&self, name: &str, is_dir: bool) -> Result<()> {
        if let Some(d) = self.delegated_fid().await {
            return d.unlink_at(name, is_dir).await;
        }
        let dir_path = self.state.lock().await.path.clone();
        for layer in self.ns.layers_at(&dir_path).await {
            let fid = layer
                .service
                .attach(&layer.aname, &self.uname, self.n_uname)
                .await?;
            let probe = fid.walk(&[name.to_owned()]).await;
            let exists = if let Ok((_, Some(t))) = probe {
                let _ = t.clunk().await;
                true
            } else {
                false
            };
            if !exists {
                let _ = fid.clunk().await;
                continue;
            }
            if !layer.create {
                let _ = fid.clunk().await;
                return Err(Error::read_only("read-only mount layer"));
            }
            let res = fid.unlink_at(name, is_dir).await;
            let _ = fid.clunk().await;
            return res;
        }
        Err(Error::not_found(format!("missing {name}")))
    }

    async fn rename_at(&self, old_name: &str, new_dir: &dyn Fid, new_name: &str) -> Result<()> {
        self.rename_union_entry(old_name, new_dir, new_name).await
    }

    async fn fsync(&self) -> Result<()> {
        if let Some(d) = self.delegated_fid().await {
            return d.fsync().await;
        }
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct MountedSubtreeFid {
    ns: Arc<NamespaceInner>,
    uname: String,
    n_uname: Option<u32>,
    mount_path: String,
    root_bound: String,
    layer_service: Arc<dyn Service>,
    layer_aname: String,
    depth: usize,
    inner: Arc<dyn Fid>,
}

impl MountedSubtreeFid {
    async fn rename_to_root_dir(
        &self,
        old_name: &str,
        dst_root: &RootDirFid,
        new_name: &str,
    ) -> Result<()> {
        if let Some(d) = dst_root.delegated_fid().await {
            return self.inner.rename_at(old_name, d.as_ref(), new_name).await;
        }
        let dst_path = dst_root.state.lock().await.path.clone();
        for layer in dst_root.ns.layers_at(&dst_path).await {
            let cand_fid = layer
                .service
                .attach(&layer.aname, &dst_root.uname, dst_root.n_uname)
                .await?;
            let res = self
                .inner
                .rename_at(old_name, cand_fid.as_ref(), new_name)
                .await;
            let _ = cand_fid.clunk().await;
            if let Err(ref e) = res
                && e.errno == crate::error::Errno::Exdev
            {
                continue;
            }
            return res;
        }
        Err(Error::cross_dev())
    }

    async fn rename_to_union_dir(
        &self,
        old_name: &str,
        dst_union: &UnionDirFid,
        new_name: &str,
    ) -> Result<()> {
        for cand in dst_union.union_service().layers() {
            if Arc::ptr_eq(&cand.service, &self.layer_service) && cand.aname == self.layer_aname {
                let dst_fid = walk_layer(
                    cand,
                    dst_union.rel_segments(),
                    dst_union.uname(),
                    dst_union.n_uname(),
                )
                .await?;
                let res = self
                    .inner
                    .rename_at(old_name, dst_fid.as_ref(), new_name)
                    .await;
                let _ = dst_fid.clunk().await;
                return res;
            }
        }
        Err(Error::cross_dev())
    }
}

#[async_trait]
impl Fid for MountedSubtreeFid {
    fn qid(&self) -> Qid {
        remap_mount_qid(&self.mount_path, self.inner.qid())
    }

    async fn clone_fid(&self) -> Result<Arc<dyn Fid>> {
        let cloned = self.inner.clone_fid().await?;
        Ok(Arc::new(Self {
            ns: Arc::clone(&self.ns),
            uname: self.uname.clone(),
            n_uname: self.n_uname,
            mount_path: self.mount_path.clone(),
            root_bound: self.root_bound.clone(),
            layer_service: Arc::clone(&self.layer_service),
            layer_aname: self.layer_aname.clone(),
            depth: self.depth,
            inner: cloned,
        }))
    }

    async fn walk(&self, wnames: &[String]) -> Result<(Vec<Qid>, Option<Arc<dyn Fid>>)> {
        if wnames.is_empty() {
            let clone = self.clone_fid().await?;
            return Ok((Vec::new(), Some(clone)));
        }

        if self.depth == 0
            && wnames.first().is_some_and(|w| w == "..")
            && self.mount_path != self.root_bound
        {
            let up_dir: Arc<dyn Fid> = Arc::new(RootDirFid {
                ns: Arc::clone(&self.ns),
                uname: self.uname.clone(),
                n_uname: self.n_uname,
                root_bound: self.root_bound.clone(),
                state: Mutex::new(NsDirState {
                    path: parent_path(&self.mount_path).to_owned(),
                    open: None,
                    delegated: None,
                }),
            });
            let rest = wnames.get(1..).unwrap_or(&[]);
            if rest.is_empty() {
                return Ok((vec![up_dir.qid()], Some(up_dir)));
            }
            let Ok((mut rest_qids, dest)) = up_dir.walk(rest).await else {
                return Ok((vec![up_dir.qid()], None));
            };
            let mut qids = Vec::with_capacity(1_usize.saturating_add(rest_qids.len()));
            qids.push(up_dir.qid());
            qids.append(&mut rest_qids);
            return Ok((qids, dest));
        }

        if self.depth == 1
            && wnames.first().is_some_and(|w| w == "..")
            && self.ns.layers_at(&self.mount_path).await.len() > 1
        {
            let up_dir: Arc<dyn Fid> = Arc::new(RootDirFid {
                ns: Arc::clone(&self.ns),
                uname: self.uname.clone(),
                n_uname: self.n_uname,
                root_bound: self.root_bound.clone(),
                state: Mutex::new(NsDirState {
                    path: self.mount_path.clone(),
                    open: None,
                    delegated: None,
                }),
            });
            let rest = wnames.get(1..).unwrap_or(&[]);
            if rest.is_empty() {
                return Ok((vec![up_dir.qid()], Some(up_dir)));
            }
            let Ok((mut rest_qids, dest)) = up_dir.walk(rest).await else {
                return Ok((vec![up_dir.qid()], None));
            };
            let mut qids = Vec::with_capacity(1_usize.saturating_add(rest_qids.len()));
            qids.push(up_dir.qid());
            qids.append(&mut rest_qids);
            return Ok((qids, dest));
        }

        let mut new_depth = self.depth;
        for w in wnames {
            if w == ".." {
                new_depth = new_depth.saturating_sub(1);
            } else if w != "." {
                new_depth = new_depth.saturating_add(1);
            }
        }
        let (qids, opt_fid) = self.inner.walk(wnames).await?;
        let remapped: Vec<Qid> = qids
            .into_iter()
            .map(|q| remap_mount_qid(&self.mount_path, q))
            .collect();
        let wrapped = opt_fid.map(|inner| {
            let fid: Arc<dyn Fid> = Arc::new(Self {
                ns: Arc::clone(&self.ns),
                uname: self.uname.clone(),
                n_uname: self.n_uname,
                mount_path: self.mount_path.clone(),
                root_bound: self.root_bound.clone(),
                layer_service: Arc::clone(&self.layer_service),
                layer_aname: self.layer_aname.clone(),
                depth: new_depth,
                inner,
            });
            fid
        });
        Ok((remapped, wrapped))
    }

    async fn open(&self, flags: OpenFlags) -> Result<(Qid, u32)> {
        let (qid, iounit) = self.inner.open(flags).await?;
        Ok((remap_mount_qid(&self.mount_path, qid), iounit))
    }

    async fn create(
        &self,
        name: &str,
        flags: OpenFlags,
        perm: u32,
        dm_bits: u32,
        extension: Option<&str>,
    ) -> Result<(Qid, u32)> {
        let (qid, iounit) = self
            .inner
            .create(name, flags, perm, dm_bits, extension)
            .await?;
        Ok((remap_mount_qid(&self.mount_path, qid), iounit))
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
        let mut st = self.inner.stat().await?;
        st.qid = remap_mount_qid(&self.mount_path, st.qid);
        if self.depth == 0 && self.mount_path != "/" {
            st.name = self
                .mount_path
                .rsplit('/')
                .next()
                .unwrap_or(&st.name)
                .to_owned();
        }
        Ok(st)
    }

    async fn wstat(&self, changes: &StatChanges) -> Result<()> {
        self.inner.wstat(changes).await
    }

    async fn readdir(&self) -> Result<Vec<Stat>> {
        let mut stats = self.inner.readdir().await?;
        for st in &mut stats {
            st.qid = remap_mount_qid(&self.mount_path, st.qid);
        }
        Ok(stats)
    }

    async fn mkdir(&self, name: &str, perm: u32) -> Result<Qid> {
        let q = self.inner.mkdir(name, perm).await?;
        Ok(remap_mount_qid(&self.mount_path, q))
    }

    async fn symlink(&self, name: &str, target: &str) -> Result<Qid> {
        let q = self.inner.symlink(name, target).await?;
        Ok(remap_mount_qid(&self.mount_path, q))
    }

    async fn readlink(&self) -> Result<String> {
        self.inner.readlink().await
    }

    async fn unlink_at(&self, name: &str, is_dir: bool) -> Result<()> {
        self.inner.unlink_at(name, is_dir).await
    }

    async fn rename_at(&self, old_name: &str, new_dir: &dyn Fid, new_name: &str) -> Result<()> {
        if let Some(dst_root) = new_dir.as_any().downcast_ref::<RootDirFid>() {
            return self.rename_to_root_dir(old_name, dst_root, new_name).await;
        }
        if let Some(dst_union) = new_dir.as_any().downcast_ref::<UnionDirFid>() {
            return self
                .rename_to_union_dir(old_name, dst_union, new_name)
                .await;
        }
        self.inner.rename_at(old_name, new_dir, new_name).await
    }

    async fn fsync(&self) -> Result<()> {
        self.inner.fsync().await
    }

    fn as_any(&self) -> &dyn Any {
        self.inner.as_any()
    }
}

fn remap_mount_qid(mount_path: &str, qid: Qid) -> Qid {
    if mount_path == "/" {
        qid
    } else {
        Qid {
            qtype: qid.qtype,
            version: qid.version,
            path: qid_path(mount_path, &qid.path.to_string()),
        }
    }
}

fn normalize_mount_path(path: &str) -> Result<String> {
    let owned = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    check_path(&owned).map_err(Error::invalid)?;
    Ok(owned)
}

fn join_ns_path(dir: &str, name: &str) -> String {
    if dir == "/" {
        format!("/{name}")
    } else {
        format!("{dir}/{name}")
    }
}
