use std::any::Any;
use std::collections::BTreeSet;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::Mutex;

use crate::dotfs::{DotFsBackend, DotFsService, UnionDotFsBackend, UnionLayerBackend};
use crate::error::{Error, Result};
use crate::service::{Fid, Service, SubtreeService};
use crate::types::{OpenFlags, Qid, Stat, StatChanges, StatFs, is_valid_component, qid_path};

/// One layer in an ordered union mount or service stack.
#[derive(Clone)]
pub struct UnionLayer {
    pub service: Arc<dyn Service>,
    pub aname: String,
    pub create: bool,
    pub hidden: bool,
    pub label: String,
}

/// Standalone union [`Service`] composing ordered [`UnionLayer`]s with unified `/.fs/`.
pub struct UnionService {
    id: String,
    layers: Vec<UnionLayer>,
    dotfs: Option<Arc<DotFsService>>,
}

impl UnionService {
    /// Construct a standalone union service over `layers`.
    #[must_use]
    pub fn new(id: impl Into<String>, layers: Vec<UnionLayer>) -> Arc<Self> {
        let id_str = id.into();
        let dotfs_layers: Vec<UnionLayerBackend> = layers
            .iter()
            .filter_map(|layer| {
                layer
                    .service
                    .dotfs_backend(&layer.aname)
                    .map(|backend| UnionLayerBackend {
                        backend,
                        writable: layer.create,
                    })
            })
            .collect();
        let dotfs = if dotfs_layers.is_empty() {
            None
        } else {
            let backend: Arc<dyn DotFsBackend> = Arc::new(UnionDotFsBackend::new(dotfs_layers));
            Some(DotFsService::new(format!("{id_str}:dotfs"), backend))
        };
        Arc::new(Self {
            id: id_str,
            layers,
            dotfs,
        })
    }

    #[must_use]
    pub fn layers(&self) -> &[UnionLayer] {
        &self.layers
    }

    #[must_use]
    pub const fn dotfs_service(&self) -> Option<&Arc<DotFsService>> {
        self.dotfs.as_ref()
    }

    /// Attach and return the root [`Fid`] for this union mount.
    ///
    /// # Errors
    /// Returns an error if underlying union state initialization fails.
    pub async fn root_fid(
        self: &Arc<Self>,
        uname: &str,
        n_uname: Option<u32>,
        parent_hook: Option<Arc<dyn UnionParentHook>>,
    ) -> Result<Arc<dyn Fid>> {
        let qid = attach_first_dir_qid(&self.layers, uname, n_uname, &self.id).await;
        Ok(Arc::new(UnionDirFid {
            union: Arc::clone(self),
            uname: uname.to_owned(),
            n_uname,
            rel: Vec::new(),
            qid,
            parent_hook,
            state: Mutex::new(UnionDirState {
                open: None,
                delegated: None,
            }),
        }))
    }
}

#[async_trait]
impl Service for UnionService {
    async fn attach(&self, aname: &str, uname: &str, n_uname: Option<u32>) -> Result<Arc<dyn Fid>> {
        if !aname.trim().is_empty() {
            return Err(Error::not_found(format!(
                "union service does not support aname {aname:?}"
            )));
        }
        let qid = attach_first_dir_qid(&self.layers, uname, n_uname, &self.id).await;
        Ok(Arc::new(UnionDirFid {
            union: Arc::new(Self {
                id: self.id.clone(),
                layers: self.layers.clone(),
                dotfs: self.dotfs.clone(),
            }),
            uname: uname.to_owned(),
            n_uname,
            rel: Vec::new(),
            qid,
            parent_hook: None,
            state: Mutex::new(UnionDirState {
                open: None,
                delegated: None,
            }),
        }))
    }

    async fn statfs(&self) -> Result<StatFs> {
        if let Some(first) = self.layers.first() {
            return first.service.statfs().await;
        }
        Ok(StatFs::default())
    }

    fn dotfs_backend(&self, _aname: &str) -> Option<Arc<dyn DotFsBackend>> {
        let dotfs_layers: Vec<UnionLayerBackend> = self
            .layers
            .iter()
            .filter_map(|layer| {
                layer
                    .service
                    .dotfs_backend(&layer.aname)
                    .map(|backend| UnionLayerBackend {
                        backend,
                        writable: layer.create,
                    })
            })
            .collect();
        if dotfs_layers.is_empty() {
            None
        } else {
            Some(Arc::new(UnionDotFsBackend::new(dotfs_layers)))
        }
    }

    async fn bind_target(
        &self,
        _aname: &str,
        subpath: &[String],
    ) -> Option<Result<Arc<dyn Service>>> {
        if subpath.is_empty() {
            return Some(Ok(Arc::new(Self {
                id: self.id.clone(),
                layers: self.layers.clone(),
                dotfs: self.dotfs.clone(),
            })));
        }
        let mut sub_layers = Vec::new();
        for layer in &self.layers {
            if let Some(Ok(svc)) = layer.service.bind_target(&layer.aname, subpath).await {
                sub_layers.push(UnionLayer {
                    service: svc,
                    aname: String::new(),
                    create: layer.create,
                    hidden: layer.hidden,
                    label: layer.label.clone(),
                });
            } else if path_exists_in_layer(layer, subpath).await {
                let svc: Arc<dyn Service> = Arc::new(SubtreeService::new(
                    Arc::clone(&layer.service),
                    layer.aname.clone(),
                    subpath.to_vec(),
                ));
                sub_layers.push(UnionLayer {
                    service: svc,
                    aname: String::new(),
                    create: layer.create,
                    hidden: layer.hidden,
                    label: layer.label.clone(),
                });
            }
        }
        if sub_layers.is_empty() {
            return Some(Err(Error::not_found(format!(
                "missing union subpath {}",
                subpath.join("/")
            ))));
        }
        if let [single] = sub_layers.as_slice() {
            return Some(Ok(Arc::clone(&single.service)));
        }
        Some(Ok(Self::new(
            format!("{}:{}", self.id, subpath.join("/")),
            sub_layers,
        )))
    }
}

/// Optional callback letting a mounted union root walk `".."` back to its parent namespace dir.
#[async_trait]
pub trait UnionParentHook: Send + Sync + 'static {
    async fn parent_fid(&self, uname: &str, n_uname: Option<u32>) -> Result<Arc<dyn Fid>>;
    fn root_name(&self) -> Option<&str>;
}

struct UnionDirState {
    open: Option<OpenFlags>,
    delegated: Option<Arc<dyn Fid>>,
}

pub(crate) struct UnionDirFid {
    union: Arc<UnionService>,
    uname: String,
    n_uname: Option<u32>,
    rel: Vec<String>,
    qid: Qid,
    parent_hook: Option<Arc<dyn UnionParentHook>>,
    state: Mutex<UnionDirState>,
}

impl UnionDirFid {
    pub(crate) const fn union_service(&self) -> &Arc<UnionService> {
        &self.union
    }

    pub(crate) fn rel_segments(&self) -> &[String] {
        &self.rel
    }

    pub(crate) fn uname(&self) -> &str {
        &self.uname
    }

    pub(crate) const fn n_uname(&self) -> Option<u32> {
        self.n_uname
    }

    async fn delegated_fid(&self) -> Option<Arc<dyn Fid>> {
        self.state.lock().await.delegated.clone()
    }

    async fn walk_into_dotfs(&self, rest: &[String]) -> Result<(Vec<Qid>, Option<Arc<dyn Fid>>)> {
        let Some(dotfs) = &self.union.dotfs else {
            return Err(Error::not_found(".fs"));
        };
        let root = dotfs.root_fid_for_user(&self.uname);
        let mut qids = vec![root.qid()];
        if rest.is_empty() {
            return Ok((qids, Some(root)));
        }
        let Ok((mut sub_qids, dest)) = root.walk(rest).await else {
            return Ok((qids, None));
        };
        qids.append(&mut sub_qids);
        Ok((qids, dest))
    }

    async fn step_one(&self, cur_rel: &[String], name: &str) -> Result<UnionStep> {
        if name == "." {
            return Ok(UnionStep::Dir(
                cur_rel.to_vec(),
                dir_qid_for_rel(&self.union, cur_rel, &self.uname, self.n_uname).await,
            ));
        }
        if name == ".." {
            if cur_rel.is_empty() {
                if let Some(hook) = &self.parent_hook {
                    let parent = hook.parent_fid(&self.uname, self.n_uname).await?;
                    return Ok(UnionStep::External(parent));
                }
                return Ok(UnionStep::Dir(Vec::new(), self.qid));
            }
            let up_end = cur_rel.len().saturating_sub(1);
            let up = cur_rel.get(..up_end).unwrap_or(&[]).to_vec();
            let q = dir_qid_for_rel(&self.union, &up, &self.uname, self.n_uname).await;
            return Ok(UnionStep::Dir(up, q));
        }
        if cur_rel.is_empty() && name == ".fs" && self.union.dotfs.is_some() {
            return Ok(UnionStep::DotFs);
        }
        if !is_valid_component(name) {
            return Err(Error::not_found(format!("invalid component {name:?}")));
        }
        let mut probe = Vec::with_capacity(cur_rel.len().saturating_add(1));
        probe.extend_from_slice(cur_rel);
        probe.push(name.to_owned());

        let mut last_err = None;
        for layer in &self.union.layers {
            match walk_layer(layer, &probe, &self.uname, self.n_uname).await {
                Ok(dest) => {
                    let qid = dest.qid();
                    if qid.qtype.is_dir() {
                        let _ = dest.clunk().await;
                        return Ok(UnionStep::Dir(probe, qid));
                    }
                    let file_fid: Arc<dyn Fid> = Arc::new(UnionFileFid {
                        union: Arc::clone(&self.union),
                        uname: self.uname.clone(),
                        n_uname: self.n_uname,
                        parent_rel: cur_rel.to_vec(),
                        parent_qid: dir_qid_for_rel(
                            &self.union,
                            cur_rel,
                            &self.uname,
                            self.n_uname,
                        )
                        .await,
                        parent_hook: self.parent_hook.clone(),
                        inner: dest,
                    });
                    return Ok(UnionStep::File(file_fid));
                }
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| Error::not_found(format!("missing {name}"))))
    }
}

enum UnionStep {
    Dir(Vec<String>, Qid),
    File(Arc<dyn Fid>),
    DotFs,
    External(Arc<dyn Fid>),
}

#[async_trait]
impl Fid for UnionDirFid {
    fn qid(&self) -> Qid {
        if let Ok(g) = self.state.try_lock()
            && let Some(ref d) = g.delegated
        {
            return d.qid();
        }
        self.qid
    }

    async fn clone_fid(&self) -> Result<Arc<dyn Fid>> {
        let delegated = {
            let g = self.state.lock().await;
            if g.open.is_some() {
                drop(g);
                return Err(Error::invalid("cannot clone open fid"));
            }
            g.delegated.clone()
        };
        let cloned_del = match delegated {
            Some(d) => Some(d.clone_fid().await?),
            None => None,
        };
        Ok(Arc::new(Self {
            union: Arc::clone(&self.union),
            uname: self.uname.clone(),
            n_uname: self.n_uname,
            rel: self.rel.clone(),
            qid: self.qid,
            parent_hook: self.parent_hook.clone(),
            state: Mutex::new(UnionDirState {
                open: None,
                delegated: cloned_del,
            }),
        }))
    }

    async fn walk(&self, wnames: &[String]) -> Result<(Vec<Qid>, Option<Arc<dyn Fid>>)> {
        if let Some(d) = self.delegated_fid().await {
            return d.walk(wnames).await;
        }
        if wnames.is_empty() {
            return Ok((Vec::new(), Some(self.clone_fid().await?)));
        }
        let mut cur_rel = self.rel.clone();
        let mut cur_qid = self.qid;
        let mut qids = Vec::with_capacity(wnames.len());
        for (idx, name) in wnames.iter().enumerate() {
            match self.step_one(&cur_rel, name).await {
                Ok(UnionStep::Dir(next_rel, next_qid)) => {
                    cur_rel = next_rel;
                    cur_qid = next_qid;
                    qids.push(next_qid);
                }
                Ok(UnionStep::DotFs) => {
                    let rest = wnames.get(idx.saturating_add(1)..).unwrap_or(&[]);
                    let (mut sub_qids, dest) = self.walk_into_dotfs(rest).await?;
                    qids.append(&mut sub_qids);
                    return Ok((qids, dest));
                }
                Ok(UnionStep::File(file_fid) | UnionStep::External(file_fid)) => {
                    qids.push(file_fid.qid());
                    let rest = wnames.get(idx.saturating_add(1)..).unwrap_or(&[]);
                    if rest.is_empty() {
                        return Ok((qids, Some(file_fid)));
                    }
                    let Ok((mut sub_qids, dest)) = file_fid.walk(rest).await else {
                        let _ = file_fid.clunk().await;
                        return Ok((qids, None));
                    };
                    let _ = file_fid.clunk().await;
                    qids.append(&mut sub_qids);
                    return Ok((qids, dest));
                }
                Err(err) => {
                    return if idx == 0 { Err(err) } else { Ok((qids, None)) };
                }
            }
        }
        Ok((
            qids,
            Some(Arc::new(Self {
                union: Arc::clone(&self.union),
                uname: self.uname.clone(),
                n_uname: self.n_uname,
                rel: cur_rel,
                qid: cur_qid,
                parent_hook: self.parent_hook.clone(),
                state: Mutex::new(UnionDirState {
                    open: None,
                    delegated: None,
                }),
            })),
        ))
    }

    async fn open(&self, flags: OpenFlags) -> Result<(Qid, u32)> {
        if let Some(d) = self.delegated_fid().await {
            return d.open(flags).await;
        }
        let mut g = self.state.lock().await;
        if g.open.is_some() {
            return Err(Error::invalid("fid already open"));
        }
        crate::service::validate_open_dir(true, flags)?;
        g.open = Some(flags);
        drop(g);
        Ok((self.qid, 65_536))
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
        let mut last_err = None;
        for layer in &self.union.layers {
            if !layer.create {
                continue;
            }
            let Ok(dir_fid) = walk_layer(layer, &self.rel, &self.uname, self.n_uname).await else {
                continue;
            };
            match dir_fid.create(name, flags, perm, dm_bits, extension).await {
                Ok(res) => {
                    let mut g = self.state.lock().await;
                    g.delegated = Some(dir_fid);
                    g.open = Some(flags);
                    drop(g);
                    return Ok(res);
                }
                Err(err) => {
                    let _ = dir_fid.clunk().await;
                    if err.is_declined() {
                        last_err = Some(err);
                        continue;
                    }
                    return Err(err);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| Error::read_only("no writable union layer accepts create")))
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
        if let Some(d) = {
            let mut g = self.state.lock().await;
            g.open = None;
            g.delegated.take()
        } {
            return d.remove().await;
        }
        if self.rel.is_empty() {
            return Err(Error::perm("cannot remove union mount root"));
        }
        let parent_end = self.rel.len().saturating_sub(1);
        let parent_rel = self.rel.get(..parent_end).unwrap_or(&[]);
        let Some(name) = self.rel.last() else {
            return Err(Error::invalid("missing directory name"));
        };
        unlink_in_layers(
            &self.union.layers,
            parent_rel,
            name,
            true,
            &self.uname,
            self.n_uname,
        )
        .await
    }

    async fn stat(&self) -> Result<Stat> {
        if let Some(d) = self.delegated_fid().await {
            return d.stat().await;
        }
        for layer in &self.union.layers {
            if let Ok(fid) = walk_layer(layer, &self.rel, &self.uname, self.n_uname).await {
                let st_res = fid.stat().await;
                let _ = fid.clunk().await;
                if let Ok(mut st) = st_res {
                    if self.rel.is_empty()
                        && let Some(hook) = &self.parent_hook
                        && let Some(name) = hook.root_name()
                    {
                        name.clone_into(&mut st.name);
                    }
                    return Ok(st);
                }
            }
        }
        Err(Error::not_found(format!(
            "missing directory {}",
            self.rel.join("/")
        )))
    }

    async fn wstat(&self, changes: &StatChanges) -> Result<()> {
        if let Some(d) = self.delegated_fid().await {
            return d.wstat(changes).await;
        }
        for layer in &self.union.layers {
            if let Ok(fid) = walk_layer(layer, &self.rel, &self.uname, self.n_uname).await {
                let res = fid.wstat(changes).await;
                let _ = fid.clunk().await;
                return res;
            }
        }
        Err(Error::not_found("missing directory for wstat"))
    }

    async fn readdir(&self) -> Result<Vec<Stat>> {
        if let Some(d) = self.delegated_fid().await {
            return d.readdir().await;
        }
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for layer in &self.union.layers {
            let Ok(fid) = walk_layer(layer, &self.rel, &self.uname, self.n_uname).await else {
                continue;
            };
            let _ = fid.open(OpenFlags::read_only()).await;
            if let Ok(entries) = fid.readdir().await {
                for entry in entries {
                    if seen.insert(entry.name.clone()) {
                        out.push(entry);
                    }
                }
            }
            let _ = fid.clunk().await;
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    async fn mkdir(&self, name: &str, perm: u32) -> Result<Qid> {
        if let Some(d) = self.delegated_fid().await {
            return d.mkdir(name, perm).await;
        }
        let mut last_err = None;
        for layer in &self.union.layers {
            if !layer.create {
                continue;
            }
            let Ok(dir_fid) = walk_layer(layer, &self.rel, &self.uname, self.n_uname).await else {
                continue;
            };
            match dir_fid.mkdir(name, perm).await {
                Ok(qid) => {
                    let _ = dir_fid.clunk().await;
                    return Ok(qid);
                }
                Err(err) => {
                    let _ = dir_fid.clunk().await;
                    if err.is_declined() {
                        last_err = Some(err);
                        continue;
                    }
                    return Err(err);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| Error::read_only("no writable union layer accepts mkdir")))
    }

    async fn symlink(&self, name: &str, target: &str) -> Result<Qid> {
        if let Some(d) = self.delegated_fid().await {
            return d.symlink(name, target).await;
        }
        let mut last_err = None;
        for layer in &self.union.layers {
            if !layer.create {
                continue;
            }
            let Ok(dir_fid) = walk_layer(layer, &self.rel, &self.uname, self.n_uname).await else {
                continue;
            };
            match dir_fid.symlink(name, target).await {
                Ok(qid) => {
                    let _ = dir_fid.clunk().await;
                    return Ok(qid);
                }
                Err(err) => {
                    let _ = dir_fid.clunk().await;
                    if err.is_declined() {
                        last_err = Some(err);
                        continue;
                    }
                    return Err(err);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| Error::read_only("no writable union layer accepts symlink")))
    }

    async fn unlink_at(&self, name: &str, is_dir: bool) -> Result<()> {
        if let Some(d) = self.delegated_fid().await {
            return d.unlink_at(name, is_dir).await;
        }
        unlink_in_layers(
            &self.union.layers,
            &self.rel,
            name,
            is_dir,
            &self.uname,
            self.n_uname,
        )
        .await
    }

    async fn rename_at(&self, old_name: &str, new_dir: &dyn Fid, new_name: &str) -> Result<()> {
        if let Some(d) = self.delegated_fid().await {
            return d.rename_at(old_name, new_dir, new_name).await;
        }

        for layer in &self.union.layers {
            let Ok(src_dir) = walk_layer(layer, &self.rel, &self.uname, self.n_uname).await else {
                continue;
            };
            let Ok((_, Some(probe))) = src_dir.walk(&[old_name.to_owned()]).await else {
                let _ = src_dir.clunk().await;
                continue;
            };
            let _ = probe.clunk().await;

            let res = if let Some(dst_union) = new_dir.as_any().downcast_ref::<Self>() {
                match find_matching_dst_fid(
                    layer,
                    &dst_union.union.layers,
                    &dst_union.rel,
                    &dst_union.uname,
                    dst_union.n_uname,
                )
                .await
                {
                    Ok(Some(dst_fid)) => {
                        let out = src_dir
                            .rename_at(old_name, dst_fid.as_ref(), new_name)
                            .await;
                        let _ = dst_fid.clunk().await;
                        out
                    }
                    Ok(None) => Err(Error::cross_dev()),
                    Err(e) => Err(e),
                }
            } else {
                src_dir.rename_at(old_name, new_dir, new_name).await
            };
            let _ = src_dir.clunk().await;
            return res;
        }
        Err(Error::not_found(format!("missing {old_name}")))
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

struct UnionFileFid {
    union: Arc<UnionService>,
    uname: String,
    n_uname: Option<u32>,
    parent_rel: Vec<String>,
    parent_qid: Qid,
    parent_hook: Option<Arc<dyn UnionParentHook>>,
    inner: Arc<dyn Fid>,
}

#[async_trait]
impl Fid for UnionFileFid {
    fn qid(&self) -> Qid {
        self.inner.qid()
    }

    async fn clone_fid(&self) -> Result<Arc<dyn Fid>> {
        let cloned = self.inner.clone_fid().await?;
        Ok(Arc::new(Self {
            union: Arc::clone(&self.union),
            uname: self.uname.clone(),
            n_uname: self.n_uname,
            parent_rel: self.parent_rel.clone(),
            parent_qid: self.parent_qid,
            parent_hook: self.parent_hook.clone(),
            inner: cloned,
        }))
    }

    async fn walk(&self, wnames: &[String]) -> Result<(Vec<Qid>, Option<Arc<dyn Fid>>)> {
        if wnames.is_empty() {
            return Ok((Vec::new(), Some(self.clone_fid().await?)));
        }
        if wnames.first().is_some_and(|w| w == "..") {
            let parent_fid: Arc<dyn Fid> = Arc::new(UnionDirFid {
                union: Arc::clone(&self.union),
                uname: self.uname.clone(),
                n_uname: self.n_uname,
                rel: self.parent_rel.clone(),
                qid: self.parent_qid,
                parent_hook: self.parent_hook.clone(),
                state: Mutex::new(UnionDirState {
                    open: None,
                    delegated: None,
                }),
            });
            let rest = wnames.get(1..).unwrap_or(&[]);
            if rest.is_empty() {
                return Ok((vec![self.parent_qid], Some(parent_fid)));
            }
            let Ok((mut sub_qids, dest)) = parent_fid.walk(rest).await else {
                return Ok((vec![self.parent_qid], None));
            };
            let mut qids = Vec::with_capacity(1_usize.saturating_add(sub_qids.len()));
            qids.push(self.parent_qid);
            qids.append(&mut sub_qids);
            return Ok((qids, dest));
        }
        self.inner.walk(wnames).await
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

    async fn fsync(&self) -> Result<()> {
        self.inner.fsync().await
    }

    fn as_any(&self) -> &dyn Any {
        self.inner.as_any()
    }
}

pub(crate) async fn walk_layer(
    layer: &UnionLayer,
    rel: &[String],
    uname: &str,
    n_uname: Option<u32>,
) -> Result<Arc<dyn Fid>> {
    let root = layer.service.attach(&layer.aname, uname, n_uname).await?;
    if rel.is_empty() {
        return Ok(root);
    }
    let walked = root.walk(rel).await;
    let _ = root.clunk().await;
    let (_, dest) = walked?;
    dest.ok_or_else(|| Error::not_found(format!("missing {}", rel.join("/"))))
}

async fn path_exists_in_layer(layer: &UnionLayer, subpath: &[String]) -> bool {
    match walk_layer(layer, subpath, "ns", None).await {
        Ok(fid) => {
            let _ = fid.clunk().await;
            true
        }
        Err(_) => false,
    }
}

async fn attach_first_dir_qid(
    layers: &[UnionLayer],
    uname: &str,
    n_uname: Option<u32>,
    fallback_id: &str,
) -> Qid {
    for layer in layers {
        if let Ok(fid) = layer.service.attach(&layer.aname, uname, n_uname).await {
            let q = fid.qid();
            let _ = fid.clunk().await;
            return q;
        }
    }
    Qid::dir(qid_path(fallback_id, "/"), 0)
}

async fn dir_qid_for_rel(
    union: &Arc<UnionService>,
    rel: &[String],
    uname: &str,
    n_uname: Option<u32>,
) -> Qid {
    for layer in &union.layers {
        if let Ok(fid) = walk_layer(layer, rel, uname, n_uname).await {
            let q = fid.qid();
            let _ = fid.clunk().await;
            return q;
        }
    }
    let key = if rel.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", rel.join("/"))
    };
    Qid::dir(qid_path(&union.id, &key), 0)
}

async fn unlink_in_layers(
    layers: &[UnionLayer],
    parent_rel: &[String],
    name: &str,
    is_dir: bool,
    uname: &str,
    n_uname: Option<u32>,
) -> Result<()> {
    if is_dir {
        rmdir_in_layers(layers, parent_rel, name, uname, n_uname).await
    } else {
        unlink_file_in_layers(layers, parent_rel, name, uname, n_uname).await
    }
}

async fn unlink_file_in_layers(
    layers: &[UnionLayer],
    parent_rel: &[String],
    name: &str,
    uname: &str,
    n_uname: Option<u32>,
) -> Result<()> {
    for layer in layers {
        let Ok(parent_fid) = walk_layer(layer, parent_rel, uname, n_uname).await else {
            continue;
        };
        let Ok((_, Some(probe))) = parent_fid.walk(&[name.to_owned()]).await else {
            let _ = parent_fid.clunk().await;
            continue;
        };
        let _ = probe.clunk().await;
        if !layer.create {
            let _ = parent_fid.clunk().await;
            return Err(Error::read_only(format!(
                "cannot unlink `{name}` on read-only layer"
            )));
        }
        let res = parent_fid.unlink_at(name, false).await;
        let _ = parent_fid.clunk().await;
        return res;
    }
    Err(Error::not_found(format!(
        "missing {}/{name}",
        parent_rel.join("/")
    )))
}

async fn rmdir_in_layers(
    layers: &[UnionLayer],
    parent_rel: &[String],
    name: &str,
    uname: &str,
    n_uname: Option<u32>,
) -> Result<()> {
    let mut found_any = false;
    for layer in layers {
        let Ok(parent_fid) = walk_layer(layer, parent_rel, uname, n_uname).await else {
            continue;
        };
        let Ok((_, Some(probe))) = parent_fid.walk(&[name.to_owned()]).await else {
            let _ = parent_fid.clunk().await;
            continue;
        };
        found_any = true;
        if probe.qid().qtype.is_dir()
            && probe.open(OpenFlags::read_only()).await.is_ok()
            && let Ok(entries) = probe.readdir().await
            && !entries.is_empty()
        {
            let _ = probe.clunk().await;
            let _ = parent_fid.clunk().await;
            return Err(Error::not_empty(format!("directory `{name}` is not empty")));
        }
        let _ = probe.clunk().await;
        let _ = parent_fid.clunk().await;
    }
    if !found_any {
        return Err(Error::not_found(format!(
            "missing {}/{name}",
            parent_rel.join("/")
        )));
    }

    let mut removed = false;
    for layer in layers {
        let Ok(parent_fid) = walk_layer(layer, parent_rel, uname, n_uname).await else {
            continue;
        };
        let Ok((_, Some(probe))) = parent_fid.walk(&[name.to_owned()]).await else {
            let _ = parent_fid.clunk().await;
            continue;
        };
        let _ = probe.clunk().await;
        if !layer.create {
            let _ = parent_fid.clunk().await;
            return Err(Error::read_only(format!(
                "cannot rmdir `{name}` on read-only layer"
            )));
        }
        let res = parent_fid.unlink_at(name, true).await;
        let _ = parent_fid.clunk().await;
        res?;
        removed = true;
    }
    if removed {
        Ok(())
    } else {
        Err(Error::not_found(format!("missing {name}")))
    }
}

async fn find_matching_dst_fid(
    src_layer: &UnionLayer,
    dst_layers: &[UnionLayer],
    dst_rel: &[String],
    uname: &str,
    n_uname: Option<u32>,
) -> Result<Option<Arc<dyn Fid>>> {
    for cand in dst_layers {
        if Arc::ptr_eq(&cand.service, &src_layer.service)
            && cand.aname == src_layer.aname
            && let Ok(fid) = walk_layer(cand, dst_rel, uname, n_uname).await
        {
            return Ok(Some(fid));
        }
    }
    Ok(None)
}
