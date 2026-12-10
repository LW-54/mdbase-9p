use std::any::Any;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::{Mutex, RwLock};

use crate::error::{Errno, Error, Result};
use crate::namespace::{BindMode, BindOptions, Namespace};
use crate::service::{Fid, Service, validate_open_dir};
use crate::types::{OpenFlags, Qid, Stat, StatChanges, is_valid_component, qid_path};

const MAX_INCLUDE_DEPTH: usize = 16;
const SRV_NS_ID: &str = "false9-srv";
const CTL_NS_ID: &str = "false9-ctl";
const CTL_HELP_BANNER: &[u8] =
    b"ctl: write namespace(6) directives (`mount`, `bind`, `unmount`, `. <path>`, `srv <name> <addr>`, `clear`)\n";

/// Dials an external 9P server endpoint (e.g., `unix:/tmp/foo.sock` or `tcp:127.0.0.1:5641`).
#[async_trait]
pub trait SrvDialer: Send + Sync + 'static {
    /// Connect to `addr` and return a proxy [`Service`].
    ///
    /// # Errors
    /// Returns an error if dialing or 9P `Tversion` negotiation fails.
    async fn dial_srv(&self, addr: &str) -> Result<Arc<dyn Service>>;
}

/// Optional fallback source reader used during `. <path>` imports (for built-in default `_9p/*` files).
pub trait NamespaceFallback: Send + Sync {
    fn read_fallback(&self, ns_path: &str) -> Option<String>;
}

/// One registered service entry inside `/srv`.
#[derive(Clone)]
pub struct SrvEntry {
    pub name: String,
    pub service: Arc<dyn Service>,
    pub description: String,
}

/// Plan 9 `/srv` (`srv(3)`) service registry.
#[derive(Default)]
pub struct SrvRegistry {
    entries: RwLock<BTreeMap<String, SrvEntry>>,
    dialer: RwLock<Option<Arc<dyn SrvDialer>>>,
}

impl SrvRegistry {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub async fn set_dialer(&self, dialer: Arc<dyn SrvDialer>) {
        *self.dialer.write().await = Some(dialer);
    }

    /// Register or replace a service posted as `/srv/<name>`.
    ///
    /// # Errors
    /// Returns `Einval` if `name` is not a valid filename component.
    pub async fn register(
        &self,
        name: impl Into<String>,
        service: Arc<dyn Service>,
        description: impl Into<String>,
    ) -> Result<()> {
        let name = name.into();
        if !is_valid_component(&name) {
            return Err(Error::invalid(format!("invalid /srv name {name:?}")));
        }
        let desc = description.into();
        let entry = SrvEntry {
            name: name.clone(),
            service,
            description: desc,
        };
        self.entries.write().await.insert(name, entry);
        Ok(())
    }

    pub async fn unregister(&self, name: &str) -> bool {
        self.entries.write().await.remove(name).is_some()
    }

    pub async fn get(&self, name: &str) -> Option<Arc<dyn Service>> {
        self.entries
            .read()
            .await
            .get(name)
            .map(|e| Arc::clone(&e.service))
    }

    /// Dial an external 9P address via the configured [`SrvDialer`] and post it as `/srv/<name>`.
    ///
    /// # Errors
    /// Returns an error if no dialer is installed, `name` is invalid, or dialing fails.
    pub async fn dial_and_register(&self, name: &str, addr: &str) -> Result<Arc<dyn Service>> {
        let dialer = self
            .dialer
            .read()
            .await
            .clone()
            .ok_or_else(|| Error::unsupported("external /srv dialer is not configured"))?;
        let svc = dialer.dial_srv(addr).await?;
        self.register(name, Arc::clone(&svc), format!("external 9P: {addr}"))
            .await?;
        Ok(svc)
    }

    pub async fn list(&self) -> Vec<SrvEntry> {
        self.entries.read().await.values().cloned().collect()
    }

    /// Construct a mountable [`Service`] representing `/srv`.
    #[must_use]
    pub fn service(self: &Arc<Self>) -> Arc<dyn Service> {
        Arc::new(SrvService {
            registry: Arc::clone(self),
        })
    }
}

struct SrvService {
    registry: Arc<SrvRegistry>,
}

#[async_trait]
impl Service for SrvService {
    async fn attach(
        &self,
        aname: &str,
        _uname: &str,
        _n_uname: Option<u32>,
    ) -> Result<Arc<dyn Fid>> {
        if !aname.trim().is_empty() {
            return Err(Error::not_found(format!(
                "/srv does not take aname {aname:?}"
            )));
        }
        Ok(Arc::new(SrvFid {
            registry: Arc::clone(&self.registry),
            node: SrvNode::Root,
            open: Mutex::new(None),
        }))
    }

    async fn bind_target(
        &self,
        _aname: &str,
        subpath: &[String],
    ) -> Option<Result<Arc<dyn Service>>> {
        let srv_name = subpath.first()?.as_str();
        let service = self.registry.get(srv_name).await?;
        let tail = subpath.get(1..).unwrap_or(&[]);
        if tail.is_empty() {
            return Some(Ok(service));
        }
        if let Some(res) = service.bind_target("", tail).await {
            return Some(res);
        }
        Some(Ok(Arc::new(crate::service::SubtreeService::new(
            service,
            String::new(),
            tail.to_vec(),
        ))))
    }
}

#[derive(Clone)]
enum SrvNode {
    Root,
    Entry(String),
}

struct SrvFid {
    registry: Arc<SrvRegistry>,
    node: SrvNode,
    open: Mutex<Option<Vec<u8>>>,
}

#[async_trait]
impl Fid for SrvFid {
    fn qid(&self) -> Qid {
        match &self.node {
            SrvNode::Root => Qid::dir(qid_path(SRV_NS_ID, "/srv"), 1),
            SrvNode::Entry(name) => Qid::file(qid_path(SRV_NS_ID, &format!("/srv/{name}")), 1),
        }
    }

    async fn clone_fid(&self) -> Result<Arc<dyn Fid>> {
        Ok(Arc::new(Self {
            registry: Arc::clone(&self.registry),
            node: self.node.clone(),
            open: Mutex::new(None),
        }))
    }

    async fn walk(&self, wnames: &[String]) -> Result<(Vec<Qid>, Option<Arc<dyn Fid>>)> {
        if wnames.is_empty() {
            return Ok((Vec::new(), Some(self.clone_fid().await?)));
        }
        let mut node = self.node.clone();
        let mut qids = Vec::with_capacity(wnames.len());
        for (idx, w) in wnames.iter().enumerate() {
            let next = match (&node, w.as_str()) {
                (SrvNode::Root, "." | "..") | (SrvNode::Entry(_), "..") => SrvNode::Root,
                (SrvNode::Root, name) => {
                    if self.registry.get(name).await.is_some() {
                        SrvNode::Entry(name.to_owned())
                    } else {
                        let err = Error::not_found(format!("unknown /srv/{name}"));
                        return if idx == 0 { Err(err) } else { Ok((qids, None)) };
                    }
                }
                (SrvNode::Entry(n), ".") => SrvNode::Entry(n.clone()),
                (SrvNode::Entry(_), _) => {
                    let err = Error::not_dir("cannot walk inside /srv file");
                    return if idx == 0 { Err(err) } else { Ok((qids, None)) };
                }
            };
            node = next;
            qids.push(self_qid_for_srv_node(&node));
        }
        Ok((
            qids,
            Some(Arc::new(Self {
                registry: Arc::clone(&self.registry),
                node,
                open: Mutex::new(None),
            })),
        ))
    }

    async fn open(&self, flags: OpenFlags) -> Result<(Qid, u32)> {
        let is_dir = matches!(self.node, SrvNode::Root);
        validate_open_dir(is_dir, flags)?;
        if !is_dir && flags.can_write() {
            return Err(Error::read_only("/srv entries are read-only descriptors"));
        }
        let snapshot = match &self.node {
            SrvNode::Root => Vec::new(),
            SrvNode::Entry(name) => {
                let list = self.registry.list().await;
                let entry = list
                    .into_iter()
                    .find(|e| e.name == *name)
                    .ok_or_else(|| Error::not_found(format!("missing /srv/{name}")))?;
                format!("/srv/{}: {}\n", entry.name, entry.description).into_bytes()
            }
        };
        *self.open.lock().await = Some(snapshot);
        Ok((self.qid(), 65_536))
    }

    async fn create(
        &self,
        _name: &str,
        _flags: OpenFlags,
        _perm: u32,
        _dm_bits: u32,
        _extension: Option<&str>,
    ) -> Result<(Qid, u32)> {
        Err(Error::read_only(
            "use /ctl `srv <name> <addr>` to post services",
        ))
    }

    async fn read(&self, offset: u64, count: u32) -> Result<Bytes> {
        if matches!(self.node, SrvNode::Root) {
            return Err(Error::is_dir("cannot read /srv directory"));
        }
        let guard = self.open.lock().await;
        let result = guard.as_ref().map_or_else(
            || Err(Error::invalid("fid is not open")),
            |data| Ok(slice_bytes(data, offset, count)),
        );
        drop(guard);
        result
    }

    async fn write(&self, _offset: u64, _data: &[u8]) -> Result<u32> {
        Err(Error::read_only("/srv entries are read-only"))
    }

    async fn clunk(&self) -> Result<()> {
        *self.open.lock().await = None;
        Ok(())
    }

    async fn remove(&self) -> Result<()> {
        Err(Error::read_only("cannot remove /srv entry"))
    }

    async fn stat(&self) -> Result<Stat> {
        match &self.node {
            SrvNode::Root => Ok(Stat::new("srv", self.qid(), 0o555, 0)),
            SrvNode::Entry(name) => {
                let list = self.registry.list().await;
                let entry = list
                    .into_iter()
                    .find(|e| e.name == *name)
                    .ok_or_else(|| Error::not_found(format!("missing /srv/{name}")))?;
                let len = u64::try_from(
                    entry
                        .description
                        .len()
                        .saturating_add(entry.name.len())
                        .saturating_add(8),
                )
                .unwrap_or(u64::MAX);
                Ok(Stat::new(name.clone(), self.qid(), 0o444, len))
            }
        }
    }

    async fn wstat(&self, _changes: &StatChanges) -> Result<()> {
        Err(Error::read_only("/srv is read-only"))
    }

    async fn readdir(&self) -> Result<Vec<Stat>> {
        if !matches!(self.node, SrvNode::Root) {
            return Err(Error::not_dir("not a directory"));
        }
        let mut out = Vec::new();
        for entry in self.registry.list().await {
            let len = u64::try_from(
                entry
                    .description
                    .len()
                    .saturating_add(entry.name.len())
                    .saturating_add(8),
            )
            .unwrap_or(u64::MAX);
            out.push(Stat::new(
                entry.name.clone(),
                self_qid_for_srv_node(&SrvNode::Entry(entry.name)),
                0o444,
                len,
            ));
        }
        Ok(out)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

fn self_qid_for_srv_node(node: &SrvNode) -> Qid {
    match node {
        SrvNode::Root => Qid::dir(qid_path(SRV_NS_ID, "/srv"), 1),
        SrvNode::Entry(name) => Qid::file(qid_path(SRV_NS_ID, &format!("/srv/{name}")), 1),
    }
}

/// Root `/ctl` and `/ns` namespace control service implementing Plan 9 `namespace(6)`.
pub struct NsCtlService {
    ns: Arc<Namespace>,
    srv: Arc<SrvRegistry>,
    fallback: RwLock<Option<Arc<dyn NamespaceFallback>>>,
    vars: RwLock<BTreeMap<String, String>>,
}

impl NsCtlService {
    #[must_use]
    pub fn new(ns: Arc<Namespace>, srv: Arc<SrvRegistry>) -> Arc<Self> {
        Arc::new(Self {
            ns,
            srv,
            fallback: RwLock::new(None),
            vars: RwLock::new(BTreeMap::new()),
        })
    }

    pub async fn set_fallback(&self, fb: Arc<dyn NamespaceFallback>) {
        *self.fallback.write().await = Some(fb);
    }

    pub async fn set_var(&self, key: impl Into<String>, val: impl Into<String>) {
        self.vars.write().await.insert(key.into(), val.into());
    }

    async fn format_ns(&self) -> Vec<u8> {
        let mounts = self.ns.snapshot_mounts().await;
        let mut out = String::new();
        for m in mounts {
            let flag = match (m.mode, m.create) {
                (BindMode::Replace, true) => " -c",
                (BindMode::Replace, false) => "",
                (BindMode::Before, true) => " -bc",
                (BindMode::Before, false) => " -b",
                (BindMode::After, true) => " -ac",
                (BindMode::After, false) => " -a",
            };
            let _ = writeln!(out, "bind{flag} {} {}", m.label, m.target);
        }
        out.into_bytes()
    }
}

#[async_trait]
impl Service for NsCtlService {
    async fn attach(
        &self,
        aname: &str,
        _uname: &str,
        _n_uname: Option<u32>,
    ) -> Result<Arc<dyn Fid>> {
        if !aname.trim().is_empty() {
            return Err(Error::not_found("nsctl does not support aname"));
        }
        Ok(Arc::new(NsCtlFid {
            svc: Arc::new(Self {
                ns: Arc::clone(&self.ns),
                srv: Arc::clone(&self.srv),
                fallback: RwLock::new(self.fallback.read().await.clone()),
                vars: RwLock::new(self.vars.read().await.clone()),
            }),
            node: NsCtlNode::Root,
            state: Mutex::new(NsCtlFidState {
                open: false,
                read_buf: Vec::new(),
                pending_line: String::new(),
                reply_buf: Vec::new(),
            }),
        }))
    }
}

#[derive(Clone, Copy)]
enum NsCtlNode {
    Root,
    Ctl,
    Ns,
}

struct NsCtlFidState {
    open: bool,
    read_buf: Vec<u8>,
    pending_line: String,
    reply_buf: Vec<u8>,
}

struct NsCtlFid {
    svc: Arc<NsCtlService>,
    node: NsCtlNode,
    state: Mutex<NsCtlFidState>,
}

impl NsCtlFid {
    async fn run_line(&self, line: &str) -> Result<String> {
        let vars = self.svc.vars.read().await.clone();
        let fb = self.svc.fallback.read().await.clone();
        eval_namespace_script(&self.svc.ns, &self.svc.srv, line, &vars, fb.as_deref()).await?;
        Ok(format!("ok {line}\n"))
    }
}

#[async_trait]
impl Fid for NsCtlFid {
    fn qid(&self) -> Qid {
        match self.node {
            NsCtlNode::Root => Qid::dir(qid_path(CTL_NS_ID, "/"), 1),
            NsCtlNode::Ctl => Qid::file(qid_path(CTL_NS_ID, "/ctl"), 1),
            NsCtlNode::Ns => Qid::file(qid_path(CTL_NS_ID, "/ns"), 1),
        }
    }

    async fn clone_fid(&self) -> Result<Arc<dyn Fid>> {
        Ok(Arc::new(Self {
            svc: Arc::clone(&self.svc),
            node: self.node,
            state: Mutex::new(NsCtlFidState {
                open: false,
                read_buf: Vec::new(),
                pending_line: String::new(),
                reply_buf: Vec::new(),
            }),
        }))
    }

    async fn walk(&self, wnames: &[String]) -> Result<(Vec<Qid>, Option<Arc<dyn Fid>>)> {
        if wnames.is_empty() {
            return Ok((Vec::new(), Some(self.clone_fid().await?)));
        }
        let mut node = self.node;
        let mut qids = Vec::with_capacity(wnames.len());
        for (idx, w) in wnames.iter().enumerate() {
            let next = match (node, w.as_str()) {
                (NsCtlNode::Root, "." | "..") | (NsCtlNode::Ctl | NsCtlNode::Ns, "..") => {
                    NsCtlNode::Root
                }
                (NsCtlNode::Root, "ctl") => NsCtlNode::Ctl,
                (NsCtlNode::Root, "ns") => NsCtlNode::Ns,
                (NsCtlNode::Root, _) => {
                    let err = Error::not_found(format!("missing {w}"));
                    return if idx == 0 { Err(err) } else { Ok((qids, None)) };
                }
                (n, ".") => n,
                (_, _) => {
                    let err = Error::not_dir("cannot walk inside ctl/ns file");
                    return if idx == 0 { Err(err) } else { Ok((qids, None)) };
                }
            };
            node = next;
            qids.push(qid_for_nsctl_node(node));
        }
        Ok((
            qids,
            Some(Arc::new(Self {
                svc: Arc::clone(&self.svc),
                node,
                state: Mutex::new(NsCtlFidState {
                    open: false,
                    read_buf: Vec::new(),
                    pending_line: String::new(),
                    reply_buf: Vec::new(),
                }),
            })),
        ))
    }

    async fn open(&self, flags: OpenFlags) -> Result<(Qid, u32)> {
        let is_dir = matches!(self.node, NsCtlNode::Root);
        validate_open_dir(is_dir, flags)?;
        if matches!(self.node, NsCtlNode::Ns) && flags.can_write() {
            return Err(Error::read_only("/ns is read-only"));
        }
        let buf = match self.node {
            NsCtlNode::Root => Vec::new(),
            NsCtlNode::Ns => self.svc.format_ns().await,
            NsCtlNode::Ctl => CTL_HELP_BANNER.to_vec(),
        };
        let mut st = self.state.lock().await;
        st.open = true;
        st.read_buf.clone_from(&buf);
        st.reply_buf = buf;
        st.pending_line.clear();
        drop(st);
        Ok((self.qid(), 65_536))
    }

    async fn create(
        &self,
        _name: &str,
        _flags: OpenFlags,
        _perm: u32,
        _dm_bits: u32,
        _extension: Option<&str>,
    ) -> Result<(Qid, u32)> {
        Err(Error::declined("nsctl does not handle file creation"))
    }

    async fn read(&self, offset: u64, count: u32) -> Result<Bytes> {
        if matches!(self.node, NsCtlNode::Root) {
            return Err(Error::is_dir("cannot read root dir"));
        }
        let st = self.state.lock().await;
        if !st.open {
            drop(st);
            return Err(Error::invalid("fid is not open"));
        }
        let out = match self.node {
            NsCtlNode::Ns => slice_bytes(&st.read_buf, offset, count),
            NsCtlNode::Ctl => slice_bytes(&st.reply_buf, offset, count),
            NsCtlNode::Root => Bytes::new(),
        };
        drop(st);
        Ok(out)
    }

    async fn write(&self, _offset: u64, data: &[u8]) -> Result<u32> {
        if !matches!(self.node, NsCtlNode::Ctl) {
            return Err(Error::read_only("target is read-only"));
        }
        let text =
            std::str::from_utf8(data).map_err(|_| Error::invalid("/ctl commands must be UTF-8"))?;
        let complete = {
            let mut st = self.state.lock().await;
            if !st.open {
                drop(st);
                return Err(Error::invalid("fid is not open"));
            }
            st.pending_line.push_str(text);
            let mut lines = Vec::new();
            while let Some(pos) = st.pending_line.find('\n') {
                let line: String = st.pending_line.drain(..=pos).collect();
                let trimmed = line.trim();
                if !trimmed.is_empty() && !trimmed.starts_with('#') {
                    lines.push(trimmed.to_owned());
                }
            }
            drop(st);
            lines
        };
        let mut combined_reply = String::new();
        for line in complete {
            combined_reply.push_str(&self.run_line(&line).await?);
        }
        if !combined_reply.is_empty() {
            self.state.lock().await.reply_buf = combined_reply.into_bytes();
        }
        u32::try_from(data.len()).map_err(|_| Error::invalid("write size overflow"))
    }

    async fn clunk(&self) -> Result<()> {
        let trailing = {
            let mut st = self.state.lock().await;
            st.open = false;
            std::mem::take(&mut st.pending_line)
        };
        let trimmed = trailing.trim();
        if matches!(self.node, NsCtlNode::Ctl) && !trimmed.is_empty() && !trimmed.starts_with('#') {
            let _ = self.run_line(trimmed).await?;
        }
        Ok(())
    }

    async fn remove(&self) -> Result<()> {
        Err(Error::read_only("cannot remove /ctl or /ns"))
    }

    async fn stat(&self) -> Result<Stat> {
        match self.node {
            NsCtlNode::Root => Ok(Stat::new("/", self.qid(), 0o555, 0)),
            NsCtlNode::Ctl => {
                let len = u64::try_from(CTL_HELP_BANNER.len()).unwrap_or(0);
                Ok(Stat::new("ctl", self.qid(), 0o666, len))
            }
            NsCtlNode::Ns => {
                let len = u64::try_from(self.svc.format_ns().await.len()).unwrap_or(0);
                Ok(Stat::new("ns", self.qid(), 0o444, len))
            }
        }
    }

    async fn wstat(&self, changes: &StatChanges) -> Result<()> {
        if matches!(self.node, NsCtlNode::Ctl)
            && changes.name.is_none()
            && changes.size.unwrap_or(0) == 0
        {
            return Ok(());
        }
        Err(Error::read_only("/ctl and /ns metadata is read-only"))
    }

    async fn readdir(&self) -> Result<Vec<Stat>> {
        if !matches!(self.node, NsCtlNode::Root) {
            return Err(Error::not_dir("not a directory"));
        }
        let ctl_len = u64::try_from(CTL_HELP_BANNER.len()).unwrap_or(0);
        let ns_len = u64::try_from(self.svc.format_ns().await.len()).unwrap_or(0);
        Ok(vec![
            Stat::new("ctl", qid_for_nsctl_node(NsCtlNode::Ctl), 0o666, ctl_len),
            Stat::new("ns", qid_for_nsctl_node(NsCtlNode::Ns), 0o444, ns_len),
        ])
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

fn qid_for_nsctl_node(node: NsCtlNode) -> Qid {
    match node {
        NsCtlNode::Root => Qid::dir(qid_path(CTL_NS_ID, "/"), 1),
        NsCtlNode::Ctl => Qid::file(qid_path(CTL_NS_ID, "/ctl"), 1),
        NsCtlNode::Ns => Qid::file(qid_path(CTL_NS_ID, "/ns"), 1),
    }
}

/// Evaluate a Plan 9 `namespace(6)` script (`mount`, `bind`, `unmount`, `cd`, `clear`, `. <path>`, `srv`).
///
/// # Errors
/// Returns an error on invalid syntax, unknown `/srv` service, missing mount/bind source, or include cycles.
pub async fn eval_namespace_script(
    ns: &Arc<Namespace>,
    srv: &Arc<SrvRegistry>,
    script: &str,
    vars: &BTreeMap<String, String>,
    fallback: Option<&dyn NamespaceFallback>,
) -> Result<()> {
    let mut cwd = "/".to_owned();
    eval_script_inner(ns, srv, script, vars, fallback, &mut cwd, 0).await
}

fn eval_script_inner<'a>(
    ns: &'a Arc<Namespace>,
    srv: &'a Arc<SrvRegistry>,
    script: &'a str,
    vars: &'a BTreeMap<String, String>,
    fallback: Option<&'a dyn NamespaceFallback>,
    cwd: &'a mut String,
    depth: usize,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
    Box::pin(async move {
        if depth >= MAX_INCLUDE_DEPTH {
            return Err(Error::new(
                Errno::Eloop,
                "namespace include `. <path>` recursion limit exceeded",
            ));
        }
        for raw_line in script.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let tokens = tokenize_ns_line(trimmed, vars)?;
            let Some(op) = tokens.first().map(String::as_str) else {
                continue;
            };
            let rest = tokens.get(1..).unwrap_or(&[]);
            match op {
                "mount" => exec_mount(ns, srv, cwd, rest).await?,
                "bind" => exec_bind(ns, cwd, rest).await?,
                "unmount" => exec_unmount(ns, cwd, rest).await?,
                "cd" => exec_cd(cwd, rest)?,
                "clear" => ns.clear_visible().await,
                "srv" => exec_srv(srv, rest).await?,
                "." => {
                    let Some(inc_arg) = rest.first() else {
                        return Err(Error::invalid("`.` requires a path"));
                    };
                    let inc_path = resolve_rel_path(cwd, inc_arg);
                    let included = read_ns_file_or_fallback(ns, &inc_path, fallback).await?;
                    eval_script_inner(
                        ns,
                        srv,
                        &included,
                        vars,
                        fallback,
                        cwd,
                        depth.saturating_add(1),
                    )
                    .await?;
                }
                other => {
                    return Err(Error::invalid(format!(
                        "unknown namespace(6) directive {other:?}"
                    )));
                }
            }
        }
        Ok(())
    })
}

async fn exec_mount(
    ns: &Arc<Namespace>,
    srv: &Arc<SrvRegistry>,
    cwd: &str,
    args: &[String],
) -> Result<()> {
    let (opts, rest) = parse_bind_flags(args)?;
    let (Some(srv_arg), Some(target_arg)) = (rest.first(), rest.get(1)) else {
        return Err(Error::invalid(
            "`mount` requires <servename> <mountpoint> [aname]",
        ));
    };
    let srv_name = srv_arg.strip_prefix("/srv/").unwrap_or(srv_arg.as_str());
    let service = srv
        .get(srv_name)
        .await
        .ok_or_else(|| Error::not_found(format!("unknown /srv service {srv_arg:?}")))?;
    let target = resolve_rel_path(cwd, target_arg);
    let spec = rest.get(2..).map_or_else(String::new, |s| s.join(" "));
    let label = if spec.is_empty() {
        format!("/srv/{srv_name}")
    } else {
        format!("/srv/{srv_name} {spec}")
    };
    ns.mount_service(&target, service, spec, label, opts).await
}

async fn exec_bind(ns: &Arc<Namespace>, cwd: &str, args: &[String]) -> Result<()> {
    let (opts, rest) = parse_bind_flags(args)?;
    let (Some(src_arg), Some(dst_arg)) = (rest.first(), rest.get(1)) else {
        return Err(Error::invalid("`bind` requires <source> <target>"));
    };
    let src = resolve_rel_path(cwd, src_arg);
    let dst = resolve_rel_path(cwd, dst_arg);
    ns.bind_path(&src, &dst, opts).await
}

async fn exec_unmount(ns: &Arc<Namespace>, cwd: &str, args: &[String]) -> Result<()> {
    match args {
        [old_arg] => {
            let old = resolve_rel_path(cwd, old_arg);
            ns.unmount(None, &old).await
        }
        [new_arg, old_arg] => {
            let new_src = resolve_rel_path(cwd, new_arg);
            let old = resolve_rel_path(cwd, old_arg);
            ns.unmount(Some(&new_src), &old).await
        }
        _ => Err(Error::invalid("`unmount` takes [<new>] <old>")),
    }
}

fn exec_cd(cwd: &mut String, args: &[String]) -> Result<()> {
    let Some(dir_arg) = args.first() else {
        return Err(Error::invalid("`cd` requires a directory"));
    };
    *cwd = resolve_rel_path(cwd, dir_arg);
    Ok(())
}

async fn exec_srv(srv: &Arc<SrvRegistry>, args: &[String]) -> Result<()> {
    let (Some(name), Some(addr)) = (args.first(), args.get(1)) else {
        return Err(Error::invalid("`srv` requires <name> <addr>"));
    };
    let _ = srv.dial_and_register(name, addr).await?;
    Ok(())
}

async fn read_ns_file_or_fallback(
    ns: &Arc<Namespace>,
    path: &str,
    fallback: Option<&dyn NamespaceFallback>,
) -> Result<String> {
    let comps: Vec<String> = path
        .trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if let Ok(root) = ns.attach("", "ns", None).await {
        let walked = root.walk(&comps).await;
        let _ = root.clunk().await;
        if let Ok((_, Some(fid))) = walked {
            let res = read_whole_fid(fid.as_ref()).await;
            let _ = fid.clunk().await;
            if let Ok(bytes) = res {
                return String::from_utf8(bytes)
                    .map_err(|_| Error::invalid(format!("non-UTF-8 namespace file {path:?}")));
            }
        }
    }
    if let Some(fb) = fallback
        && let Some(content) = fb.read_fallback(path)
    {
        return Ok(content);
    }
    Err(Error::not_found(format!(
        "missing namespace include {path:?}"
    )))
}

async fn read_whole_fid(fid: &dyn crate::service::Fid) -> Result<Vec<u8>> {
    fid.open(OpenFlags::read_only()).await?;
    let mut out = Vec::new();
    let mut off = 0_u64;
    loop {
        let chunk = fid.read(off, 65_536).await?;
        if chunk.is_empty() {
            break;
        }
        off = off.saturating_add(u64::try_from(chunk.len()).unwrap_or(0));
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn parse_bind_flags(args: &[String]) -> Result<(BindOptions, &[String])> {
    let mut opts = BindOptions::replace();
    let mut idx = 0_usize;
    while let Some(arg) = args.get(idx) {
        if !arg.starts_with('-') || arg.len() == 1 {
            break;
        }
        for ch in arg.chars().skip(1) {
            match ch {
                'a' => opts.mode = BindMode::After,
                'b' => opts.mode = BindMode::Before,
                'c' => opts.create = true,
                'C' => {
                    opts.mode = BindMode::Replace;
                    opts.create = true;
                }
                'r' => opts.mode = BindMode::Replace,
                other => {
                    return Err(Error::invalid(format!(
                        "unknown bind/mount flag `-{other}`"
                    )));
                }
            }
        }
        idx = idx.saturating_add(1);
    }
    Ok((opts, args.get(idx..).unwrap_or(&[])))
}

fn tokenize_ns_line(line: &str, vars: &BTreeMap<String, String>) -> Result<Vec<String>> {
    let expanded = expand_vars(line, vars);
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    for ch in expanded.chars() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                cur.push(ch);
            }
            continue;
        }
        match ch {
            '\'' | '"' => {
                quote = Some(ch);
                in_token = true;
            }
            ' ' | '\t' => {
                if in_token {
                    out.push(std::mem::take(&mut cur));
                    in_token = false;
                }
            }
            other => {
                cur.push(other);
                in_token = true;
            }
        }
    }
    if quote.is_some() {
        return Err(Error::invalid("unterminated quote in namespace directive"));
    }
    if in_token {
        out.push(cur);
    }
    Ok(out)
}

fn expand_vars(input: &str, vars: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '$' {
            out.push(ch);
            continue;
        }
        let mut name = String::new();
        while let Some(&next) = chars.peek() {
            if next.is_ascii_alphanumeric() || next == '_' {
                name.push(next);
                let _ = chars.next();
            } else {
                break;
            }
        }
        if name.is_empty() {
            out.push('$');
        } else if let Some(val) = vars.get(&name) {
            out.push_str(val);
        }
    }
    out
}

fn resolve_rel_path(cwd: &str, raw: &str) -> String {
    let mut parts: Vec<&str> = if raw.starts_with('/') {
        Vec::new()
    } else {
        cwd.trim_start_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect()
    };
    for comp in raw.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                let _ = parts.pop();
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", parts.join("/"))
    }
}

fn slice_bytes(buf: &[u8], offset: u64, count: u32) -> Bytes {
    let Ok(off) = usize::try_from(offset) else {
        return Bytes::new();
    };
    if off >= buf.len() {
        return Bytes::new();
    }
    let end = off
        .saturating_add(usize::try_from(count).unwrap_or(usize::MAX))
        .min(buf.len());
    Bytes::copy_from_slice(buf.get(off..end).unwrap_or(&[]))
}
