//! Collection-specific `/.mdbase/` control, status, diagnostics, rejected buffers,
//! and conflict holds service.

use std::any::Any;
use std::sync::{Arc, Mutex as StdMutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::Bytes;
use false9::dotfs::compare_paths;
use false9::{
    Error, Fid, OpenFlags, Qid, Result as F9Result, Service, Stat, StatChanges, StatFs,
    is_valid_component, qid_path, validate_open_dir,
};
use tokio::sync::Mutex;

use crate::store::CollectionStore;

const MDBASE_NS: &str = "mdbase-ctl";

const CTL_HELP: &str = "\
mdbase ctl commands:
  sync            Pull incremental remote changes
  hydrate         Force full collection reload
  reconnect       Reconnect transport and sync
  clear-errors    Clear buffered diagnostic errors
  clear-rejected  Clear rejected buffer directory
  release-holds   Clear active conflict holds
";

/// Service mounted (walk-only) at `/.mdbase`.
pub struct MdbaseCtlService {
    store: Arc<CollectionStore>,
}

impl MdbaseCtlService {
    /// Construct a new `/.mdbase` service bound to `store`.
    #[must_use]
    pub fn new(store: Arc<CollectionStore>) -> Arc<Self> {
        Arc::new(Self { store })
    }
}

#[async_trait]
impl Service for MdbaseCtlService {
    async fn attach(
        &self,
        _aname: &str,
        _uname: &str,
        _n_uname: Option<u32>,
    ) -> F9Result<Arc<dyn Fid>> {
        let qid = MdbaseNode::Root.qid();
        Ok(Arc::new(MdbaseCtlFid::new(
            Arc::clone(&self.store),
            MdbaseNode::Root,
            qid,
        )))
    }

    async fn statfs(&self) -> F9Result<StatFs> {
        Ok(StatFs {
            bsize: 4096,
            blocks: 1024,
            bfree: 512,
            bavail: 512,
            files: 64,
            ffree: 64,
            namelen: 255,
            fsid: 0x4D44_4243,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum MdbaseNode {
    Root,
    Status,
    Ctl,
    Errors,
    RejectedDir,
    RejectedFile(String),
    HoldsDir,
    HoldFile(String),
}

impl MdbaseNode {
    const fn is_dir(&self) -> bool {
        matches!(self, Self::Root | Self::RejectedDir | Self::HoldsDir)
    }

    const fn name(&self) -> &str {
        match self {
            Self::Root => ".mdbase",
            Self::Status => "status",
            Self::Ctl => "ctl",
            Self::Errors => "errors",
            Self::RejectedDir => "rejected",
            Self::RejectedFile(n) | Self::HoldFile(n) => n.as_str(),
            Self::HoldsDir => "holds",
        }
    }

    fn qid(&self) -> Qid {
        match self {
            Self::Root => Qid::dir(qid_path(MDBASE_NS, "mdbase:root"), 1),
            Self::Status => Qid::file(qid_path(MDBASE_NS, "mdbase:status"), 1),
            Self::Ctl => Qid::file(qid_path(MDBASE_NS, "mdbase:ctl"), 1),
            Self::Errors => Qid::file(qid_path(MDBASE_NS, "mdbase:errors"), 1),
            Self::RejectedDir => Qid::dir(qid_path(MDBASE_NS, "mdbase:rejected"), 1),
            Self::RejectedFile(n) => {
                Qid::file(qid_path(MDBASE_NS, &format!("mdbase:rejected:{n}")), 1)
            }
            Self::HoldsDir => Qid::dir(qid_path(MDBASE_NS, "mdbase:holds"), 1),
            Self::HoldFile(n) => Qid::file(qid_path(MDBASE_NS, &format!("mdbase:holds:{n}")), 1),
        }
    }
}

struct MdbaseFidState {
    node: MdbaseNode,
    opened: bool,
    writable: bool,
    snapshot: Vec<u8>,
    ctl_reply: Vec<u8>,
    cmd_buf: Vec<u8>,
}

/// Fid for entries under `/.mdbase`.
pub struct MdbaseCtlFid {
    store: Arc<CollectionStore>,
    qid: StdMutex<Qid>,
    state: Mutex<MdbaseFidState>,
}

impl MdbaseCtlFid {
    fn new(store: Arc<CollectionStore>, node: MdbaseNode, qid: Qid) -> Self {
        Self {
            store,
            qid: StdMutex::new(qid),
            state: Mutex::new(MdbaseFidState {
                node,
                opened: false,
                writable: false,
                snapshot: Vec::new(),
                ctl_reply: CTL_HELP.as_bytes().to_vec(),
                cmd_buf: Vec::new(),
            }),
        }
    }

    async fn render_node_bytes(&self, node: &MdbaseNode, ctl_reply: &[u8]) -> F9Result<Vec<u8>> {
        match node {
            MdbaseNode::Root | MdbaseNode::RejectedDir | MdbaseNode::HoldsDir => {
                Err(Error::is_dir("cannot read a directory"))
            }
            MdbaseNode::Status => {
                let status = self.store.status().await;
                let json =
                    serde_json::to_string_pretty(&status).unwrap_or_else(|_| "{}".to_owned());
                Ok(format!("{json}\n").into_bytes())
            }
            MdbaseNode::Ctl => Ok(ctl_reply.to_vec()),
            MdbaseNode::Errors => {
                let json = self.store.errors_json().await;
                Ok(format!("{json}\n").into_bytes())
            }
            MdbaseNode::RejectedFile(name) => {
                let Some(entry) = self.store.get_rejected(name).await else {
                    return Err(Error::not_found(name.clone()));
                };
                Ok(entry.content.to_vec())
            }
            MdbaseNode::HoldFile(name) => {
                let Some(entry) = self.store.get_hold(name).await else {
                    return Err(Error::not_found(name.clone()));
                };
                Ok(entry.local_content.to_vec())
            }
        }
    }

    async fn step_node(&self, cur: &MdbaseNode, name: &str) -> Option<MdbaseNode> {
        if name == "." {
            return Some(cur.clone());
        }
        if name == ".." {
            return Some(match cur {
                MdbaseNode::Root
                | MdbaseNode::Status
                | MdbaseNode::Ctl
                | MdbaseNode::Errors
                | MdbaseNode::RejectedDir
                | MdbaseNode::HoldsDir => MdbaseNode::Root,
                MdbaseNode::RejectedFile(_) => MdbaseNode::RejectedDir,
                MdbaseNode::HoldFile(_) => MdbaseNode::HoldsDir,
            });
        }
        match cur {
            MdbaseNode::Root => match name {
                "status" => Some(MdbaseNode::Status),
                "ctl" => Some(MdbaseNode::Ctl),
                "errors" => Some(MdbaseNode::Errors),
                "rejected" => Some(MdbaseNode::RejectedDir),
                "holds" => Some(MdbaseNode::HoldsDir),
                _ => None,
            },
            MdbaseNode::RejectedDir => self
                .store
                .get_rejected(name)
                .await
                .map(|_| MdbaseNode::RejectedFile(name.to_owned())),
            MdbaseNode::HoldsDir => self
                .store
                .get_hold(name)
                .await
                .map(|_| MdbaseNode::HoldFile(name.to_owned())),
            _ => None,
        }
    }
}

#[async_trait]
impl Fid for MdbaseCtlFid {
    fn qid(&self) -> Qid {
        *self.qid.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn clone_fid(&self) -> F9Result<Arc<dyn Fid>> {
        let node = {
            let st = self.state.lock().await;
            if st.opened {
                drop(st);
                return Err(Error::invalid("cannot clone an open fid"));
            }
            st.node.clone()
        };
        Ok(Arc::new(Self::new(
            Arc::clone(&self.store),
            node,
            self.qid(),
        )))
    }

    async fn walk(&self, wnames: &[String]) -> F9Result<(Vec<Qid>, Option<Arc<dyn Fid>>)> {
        let start_node = {
            let st = self.state.lock().await;
            if st.opened {
                drop(st);
                return Err(Error::invalid("cannot walk from an open fid"));
            }
            st.node.clone()
        };
        if wnames.is_empty() {
            return Ok((Vec::new(), Some(self.clone_fid().await?)));
        }

        let mut cur = start_node;
        let mut qids = Vec::with_capacity(wnames.len());
        for (idx, name) in wnames.iter().enumerate() {
            if !cur.is_dir() {
                if idx == 0 {
                    return Err(Error::not_dir("cannot walk through a file"));
                }
                return Ok((qids, None));
            }
            if let Some(next) = self.step_node(&cur, name).await {
                qids.push(next.qid());
                cur = next;
            } else {
                if idx == 0 {
                    return Err(Error::not_found(name.clone()));
                }
                return Ok((qids, None));
            }
        }
        let qid = cur.qid();
        Ok((
            qids,
            Some(Arc::new(Self::new(Arc::clone(&self.store), cur, qid))),
        ))
    }

    async fn open(&self, flags: OpenFlags) -> F9Result<(Qid, u32)> {
        let node = {
            let st = self.state.lock().await;
            if st.opened {
                drop(st);
                return Err(Error::invalid("fid already open"));
            }
            st.node.clone()
        };

        if node.is_dir() {
            validate_open_dir(true, flags)?;
            let qid = node.qid();
            let mut st = self.state.lock().await;
            st.opened = true;
            drop(st);
            return Ok((qid, 0));
        }

        let wants_write = flags.can_write() || flags.trunc();
        if wants_write && !matches!(node, MdbaseNode::Ctl) {
            return Err(Error::read_only(format!(
                "`/.mdbase/{}` is read-only",
                node.name()
            )));
        }

        let ctl_reply = {
            let st = self.state.lock().await;
            st.ctl_reply.clone()
        };
        let bytes = if matches!(node, MdbaseNode::Ctl) {
            ctl_reply
        } else {
            self.render_node_bytes(&node, &ctl_reply).await?
        };
        let qid = node.qid();
        let mut st = self.state.lock().await;
        st.opened = true;
        st.writable = wants_write;
        st.snapshot = bytes;
        st.cmd_buf.clear();
        drop(st);
        Ok((qid, 0))
    }

    async fn create(
        &self,
        _name: &str,
        _flags: OpenFlags,
        _perm: u32,
        _dm_bits: u32,
        _extension: Option<&str>,
    ) -> F9Result<(Qid, u32)> {
        Err(Error::read_only("cannot create files under /.mdbase"))
    }

    async fn read(&self, offset: u64, count: u32) -> F9Result<Bytes> {
        let (opened, node, snapshot, ctl_reply) = {
            let st = self.state.lock().await;
            (
                st.opened,
                st.node.clone(),
                st.snapshot.clone(),
                st.ctl_reply.clone(),
            )
        };
        if !opened {
            return Err(Error::invalid("fid is not open"));
        }
        if node.is_dir() {
            return Err(Error::is_dir("use readdir on directory"));
        }
        let data = if matches!(node, MdbaseNode::Ctl) {
            ctl_reply
        } else {
            snapshot
        };
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        if start >= data.len() {
            return Ok(Bytes::new());
        }
        let max_len = usize::try_from(count).unwrap_or(usize::MAX);
        let end = start.saturating_add(max_len).min(data.len());
        Ok(Bytes::copy_from_slice(data.get(start..end).unwrap_or(&[])))
    }

    async fn write(&self, offset: u64, data: &[u8]) -> F9Result<u32> {
        let cmd_text = {
            let mut st = self.state.lock().await;
            if !st.opened || !st.writable {
                drop(st);
                return Err(Error::perm("fid is not writable"));
            }
            if !matches!(st.node, MdbaseNode::Ctl) {
                drop(st);
                return Err(Error::read_only("file is read-only"));
            }
            if offset == 0 {
                st.cmd_buf.clear();
            }
            st.cmd_buf.extend_from_slice(data);
            let Ok(parsed) = std::str::from_utf8(&st.cmd_buf) else {
                drop(st);
                return Err(Error::invalid("ctl command must be valid UTF-8"));
            };
            let text = parsed.to_owned();
            st.cmd_buf.clear();
            drop(st);
            text
        };

        let reply = self
            .store
            .apply_mdbase_ctl(&cmd_text)
            .await
            .map_err(Error::from)?;
        {
            let mut st = self.state.lock().await;
            st.ctl_reply = reply.into_bytes();
        }
        u32::try_from(data.len()).map_err(|_| Error::invalid("write count exceeds u32"))
    }

    async fn clunk(&self) -> F9Result<()> {
        Ok(())
    }

    async fn remove(&self) -> F9Result<()> {
        let node = {
            let st = self.state.lock().await;
            st.node.clone()
        };
        match node {
            MdbaseNode::RejectedFile(name) => {
                if self.store.remove_rejected(&name).await {
                    Ok(())
                } else {
                    Err(Error::not_found(name))
                }
            }
            MdbaseNode::HoldFile(name) => {
                if self.store.remove_hold(&name).await {
                    Ok(())
                } else {
                    Err(Error::not_found(name))
                }
            }
            _ => Err(Error::read_only("cannot remove /.mdbase entry")),
        }
    }

    async fn stat(&self) -> F9Result<Stat> {
        let (node, ctl_reply) = {
            let st = self.state.lock().await;
            (st.node.clone(), st.ctl_reply.clone())
        };
        let now = now_epoch_sec();
        if node.is_dir() {
            return Ok(build_stat(node.name(), node.qid(), 0o555, 0, true, now));
        }
        let len = self
            .render_node_bytes(&node, &ctl_reply)
            .await
            .map_or(0, |b| u64::try_from(b.len()).unwrap_or(u64::MAX));
        let perm = if matches!(node, MdbaseNode::Ctl) {
            0o644
        } else {
            0o444
        };
        Ok(build_stat(node.name(), node.qid(), perm, len, false, now))
    }

    async fn wstat(&self, changes: &StatChanges) -> F9Result<()> {
        let node = {
            let st = self.state.lock().await;
            st.node.clone()
        };
        if matches!(node, MdbaseNode::Ctl) && changes.size == Some(0) {
            return Ok(());
        }
        if changes.name.is_some() || changes.size.is_some() {
            return Err(Error::read_only("/.mdbase entries are read-only"));
        }
        Ok(())
    }

    async fn readdir(&self) -> F9Result<Vec<Stat>> {
        let (opened, node, ctl_reply) = {
            let st = self.state.lock().await;
            (st.opened, st.node.clone(), st.ctl_reply.clone())
        };
        if !opened {
            return Err(Error::invalid("directory fid is not open"));
        }
        let now = now_epoch_sec();
        let mut stats = Vec::new();
        match node {
            MdbaseNode::Root => {
                for child in [
                    MdbaseNode::Status,
                    MdbaseNode::Ctl,
                    MdbaseNode::Errors,
                    MdbaseNode::RejectedDir,
                    MdbaseNode::HoldsDir,
                ] {
                    let is_dir = child.is_dir();
                    let len = if is_dir {
                        0
                    } else {
                        self.render_node_bytes(&child, &ctl_reply)
                            .await
                            .map_or(0, |b| u64::try_from(b.len()).unwrap_or(u64::MAX))
                    };
                    let perm = if is_dir {
                        0o555
                    } else if matches!(child, MdbaseNode::Ctl) {
                        0o644
                    } else {
                        0o444
                    };
                    stats.push(build_stat(
                        child.name(),
                        child.qid(),
                        perm,
                        len,
                        is_dir,
                        now,
                    ));
                }
            }
            MdbaseNode::RejectedDir => {
                for entry in self.store.list_rejected().await {
                    let child = MdbaseNode::RejectedFile(entry.safe_name.clone());
                    let len = u64::try_from(entry.content.len()).unwrap_or(u64::MAX);
                    stats.push(build_stat(
                        &entry.safe_name,
                        child.qid(),
                        0o444,
                        len,
                        false,
                        now,
                    ));
                }
            }
            MdbaseNode::HoldsDir => {
                for entry in self.store.list_holds().await {
                    let child = MdbaseNode::HoldFile(entry.safe_name.clone());
                    let len = u64::try_from(entry.local_content.len()).unwrap_or(u64::MAX);
                    stats.push(build_stat(
                        &entry.safe_name,
                        child.qid(),
                        0o444,
                        len,
                        false,
                        now,
                    ));
                }
            }
            _ => return Err(Error::not_dir("readdir requires a directory fid")),
        }
        stats.sort_by(|a, b| compare_paths(&a.name, &b.name));
        Ok(stats)
    }

    async fn unlink_at(&self, name: &str, _is_dir: bool) -> F9Result<()> {
        if !is_valid_component(name) {
            return Err(Error::invalid("invalid filename"));
        }
        let node = {
            let st = self.state.lock().await;
            st.node.clone()
        };
        match node {
            MdbaseNode::RejectedDir => {
                if self.store.remove_rejected(name).await {
                    Ok(())
                } else {
                    Err(Error::not_found(name.to_owned()))
                }
            }
            MdbaseNode::HoldsDir => {
                if self.store.remove_hold(name).await {
                    Ok(())
                } else {
                    Err(Error::not_found(name.to_owned()))
                }
            }
            _ => Err(Error::read_only("cannot unlink /.mdbase entry")),
        }
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

fn build_stat(name: &str, qid: Qid, perm: u32, size: u64, is_dir: bool, now: u64) -> Stat {
    let mut stat = Stat::new(name, qid, perm, size);
    stat.atime_sec = now;
    stat.mtime_sec = now;
    stat.ctime_sec = now;
    stat.nlink = if is_dir { 2 } else { 1 };
    "mdbase".clone_into(&mut stat.uname);
    "mdbase".clone_into(&mut stat.gname);
    "mdbase".clone_into(&mut stat.muid);
    stat
}

fn now_epoch_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
