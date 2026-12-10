//! `/srv/mdbase`: 1-to-1 Plan 9 service over `CollectionStore` and `mdbn_core::StateView`.
//!
//! Exposes composable record facets (`records/{source,body,frontmatter,id}`),
//! `resources`, `files`, `catalog`, operational status/control/diagnostics, and
//! an atomic multi-op transaction directory `tx/{clone,<id>/{ctl,ops}}`.

use std::any::Any;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::Bytes;
use false9::dotfs::{
    Base, CtlReply, DotFsBackend, DotFsCaps, DotFsService, EventLog, Flags, IndexEntry,
    compare_paths,
};
use false9::{
    DMDIR, DMTMP, Error, Fid, OpenFlags, Qid, Result as F9Result, Service, Stat, StatChanges,
    StatFs, SubtreeService, is_valid_component, qid_path, validate_open_dir,
};
use mdbase_connect_client::types::{
    DataMap, Delete, Op, Rename, Text, Update, Value as WireValue, parse_uuid_b16,
};
use mdbn_core::doc::Document as CoreDocument;
use mdbn_core::ids::Uuid as CoreUuid;
use mdbn_core::state::StateView as _;
use serde::Deserialize;
use tokio::sync::Mutex;

use crate::provenance::{PortalHub, PortalScope};
use crate::store::{
    CollectionStore, RawEntryKind, RawStatInfo, RecordFacet, core_map_to_json, core_value_to_wire,
    json_to_core_value, normalize_dir_path,
};

const MAX_FILE_SIZE: u64 = 64 * 1024 * 1024;
const MDBASE_NS: &str = "mdbase-srv";

const CTL_HELP: &str = "\
mdbase ctl commands:
  sync            Pull incremental remote changes
  hydrate         Force full collection reload
  reconnect       Reconnect transport and sync
  clear-errors    Clear buffered diagnostic errors
  clear-rejected  Clear rejected buffer directory
  release-holds   Clear active conflict holds
";

/// Which storage facet a [`MdbaseFacetService`] exposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FacetKind {
    RecordsSource,
    RecordsBody,
    RecordsFrontmatter,
    Resources,
    Files,
}

impl FacetKind {
    const fn ns_id(self) -> &'static str {
        match self {
            Self::RecordsSource => "mdbase-records-source",
            Self::RecordsBody => "mdbase-records-body",
            Self::RecordsFrontmatter => "mdbase-records-frontmatter",
            Self::Resources => "mdbase-resources",
            Self::Files => "mdbase-files",
        }
    }

    const fn dotfs_ns(self) -> &'static str {
        match self {
            Self::RecordsSource => "mdbase-records-source-dotfs",
            Self::RecordsBody => "mdbase-records-body-dotfs",
            Self::RecordsFrontmatter => "mdbase-records-frontmatter-dotfs",
            Self::Resources => "mdbase-resources-dotfs",
            Self::Files => "mdbase-files-dotfs",
        }
    }

    const fn record_facet(self) -> Option<RecordFacet> {
        match self {
            Self::RecordsSource => Some(RecordFacet::Source),
            Self::RecordsBody => Some(RecordFacet::Body),
            Self::RecordsFrontmatter => Some(RecordFacet::Frontmatter),
            Self::Resources | Self::Files => None,
        }
    }

    const fn is_read_only(self) -> bool {
        matches!(self, Self::Resources)
    }
}

/// Service mounted at `/srv/mdbase`.
pub struct MdbaseService {
    store: Arc<CollectionStore>,
    portal_hub: Arc<PortalHub>,
    tx_mgr: Arc<TxManager>,
}

impl MdbaseService {
    /// Construct `/srv/mdbase` backed by `store`.
    #[must_use]
    pub fn new(store: Arc<CollectionStore>, portal_hub: Arc<PortalHub>) -> Arc<Self> {
        Arc::new(Self {
            store,
            portal_hub,
            tx_mgr: Arc::new(TxManager::default()),
        })
    }

    /// Construct a standalone facet [`Service`] (e.g. `records/source`, `resources`, `files`).
    #[must_use]
    pub fn facet_service(&self, kind: FacetKind) -> Arc<MdbaseFacetService> {
        MdbaseFacetService::new(Arc::clone(&self.store), Arc::clone(&self.portal_hub), kind)
    }
}

#[async_trait]
impl Service for MdbaseService {
    async fn attach(
        &self,
        aname: &str,
        uname: &str,
        n_uname: Option<u32>,
    ) -> F9Result<Arc<dyn Fid>> {
        let trimmed = aname.trim().trim_matches('/');
        if !trimmed.is_empty() {
            let parts: Vec<String> = trimmed.split('/').map(ToOwned::to_owned).collect();
            if let Some(res) = self.bind_target("", &parts).await {
                let svc = res?;
                return svc.attach("", uname, n_uname).await;
            }
        }
        Ok(Arc::new(MdbaseFid::new(
            Arc::clone(&self.store),
            Arc::clone(&self.portal_hub),
            Arc::clone(&self.tx_mgr),
            MdbaseNode::Root,
            uname.to_owned(),
            n_uname,
        )))
    }

    async fn statfs(&self) -> F9Result<StatFs> {
        Ok(collection_statfs(&self.store).await)
    }

    async fn bind_target(
        &self,
        _aname: &str,
        subpath: &[String],
    ) -> Option<F9Result<Arc<dyn Service>>> {
        let first = subpath.first().map(String::as_str)?;
        match first {
            "records" => {
                let sub = subpath.get(1).map(String::as_str)?;
                let kind = match sub {
                    "source" => FacetKind::RecordsSource,
                    "body" => FacetKind::RecordsBody,
                    "frontmatter" => FacetKind::RecordsFrontmatter,
                    _ => return None,
                };
                let facet_svc: Arc<dyn Service> = self.facet_service(kind);
                let tail = subpath.get(2..).unwrap_or(&[]);
                if tail.is_empty() {
                    Some(Ok(facet_svc))
                } else {
                    Some(Ok(Arc::new(SubtreeService::new(
                        facet_svc,
                        String::new(),
                        tail.to_vec(),
                    ))))
                }
            }
            "resources" => Some(Ok(wrap_optional_subtree(
                self.facet_service(FacetKind::Resources),
                subpath.get(1..).unwrap_or(&[]),
            ))),
            "files" => Some(Ok(wrap_optional_subtree(
                self.facet_service(FacetKind::Files),
                subpath.get(1..).unwrap_or(&[]),
            ))),
            _ => None,
        }
    }
}

fn wrap_optional_subtree(svc: Arc<dyn Service>, tail: &[String]) -> Arc<dyn Service> {
    if tail.is_empty() {
        svc
    } else {
        Arc::new(SubtreeService::new(svc, String::new(), tail.to_vec()))
    }
}

async fn collection_statfs(store: &CollectionStore) -> StatFs {
    let status = store.status().await;
    let files = u64::try_from(
        status
            .record_count
            .saturating_add(status.file_count)
            .saturating_add(status.resource_count),
    )
    .unwrap_or(0);
    StatFs {
        bsize: 4096,
        blocks: 1_048_576,
        bfree: 524_288,
        bavail: 524_288,
        files,
        ffree: 1_000_000,
        namelen: 255,
        fsid: 0x4D44_4253,
    }
}

// ---------------------------------------------------------------------------
// Control / ID / Catalog / Diagnostics / Tx tree inside /srv/mdbase
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum MdbaseNode {
    Root,
    RecordsDir,
    RecordIdDir,
    RecordUuidDir(String),
    RecordUuidField(String, &'static str),
    CatalogDir,
    CatalogFile(&'static str),
    Status,
    Ctl,
    Errors,
    RejectedDir,
    RejectedFile(String),
    HoldsDir,
    HoldFile(String),
    TxDir,
    TxClone,
    TxSessionDir(u64),
    TxCtl(u64),
    TxOps(u64),
}

impl MdbaseNode {
    const fn is_dir(&self) -> bool {
        matches!(
            self,
            Self::Root
                | Self::RecordsDir
                | Self::RecordIdDir
                | Self::RecordUuidDir(_)
                | Self::CatalogDir
                | Self::RejectedDir
                | Self::HoldsDir
                | Self::TxDir
                | Self::TxSessionDir(_)
        )
    }

    fn name(&self) -> String {
        match self {
            Self::Root => "/".to_owned(),
            Self::RecordsDir => "records".to_owned(),
            Self::RecordIdDir => "id".to_owned(),
            Self::RecordUuidDir(id) | Self::RejectedFile(id) | Self::HoldFile(id) => id.clone(),
            Self::RecordUuidField(_, field) | Self::CatalogFile(field) => (*field).to_owned(),
            Self::CatalogDir => "catalog".to_owned(),
            Self::Status => "status".to_owned(),
            Self::Ctl | Self::TxCtl(_) => "ctl".to_owned(),
            Self::Errors => "errors".to_owned(),
            Self::RejectedDir => "rejected".to_owned(),
            Self::HoldsDir => "holds".to_owned(),
            Self::TxDir => "tx".to_owned(),
            Self::TxClone => "clone".to_owned(),
            Self::TxSessionDir(id) => id.to_string(),
            Self::TxOps(_) => "ops".to_owned(),
        }
    }

    fn qid(&self) -> Qid {
        let key = match self {
            Self::Root => "root".to_owned(),
            Self::RecordsDir => "records".to_owned(),
            Self::RecordIdDir => "records:id".to_owned(),
            Self::RecordUuidDir(id) => format!("records:id:{id}"),
            Self::RecordUuidField(id, f) => format!("records:id:{id}:{f}"),
            Self::CatalogDir => "catalog".to_owned(),
            Self::CatalogFile(f) => format!("catalog:{f}"),
            Self::Status => "status".to_owned(),
            Self::Ctl => "ctl".to_owned(),
            Self::Errors => "errors".to_owned(),
            Self::RejectedDir => "rejected".to_owned(),
            Self::RejectedFile(n) => format!("rejected:{n}"),
            Self::HoldsDir => "holds".to_owned(),
            Self::HoldFile(n) => format!("holds:{n}"),
            Self::TxDir => "tx".to_owned(),
            Self::TxClone => "tx:clone".to_owned(),
            Self::TxSessionDir(id) => format!("tx:{id}"),
            Self::TxCtl(id) => format!("tx:{id}:ctl"),
            Self::TxOps(id) => format!("tx:{id}:ops"),
        };
        let path = qid_path(MDBASE_NS, &key);
        if self.is_dir() {
            Qid::dir(path, 1)
        } else {
            Qid::file(path, 1)
        }
    }

    fn perm(&self) -> u32 {
        match self {
            Self::Ctl
            | Self::TxClone
            | Self::TxCtl(_)
            | Self::TxOps(_)
            | Self::RecordUuidField(_, "source" | "body" | "frontmatter") => 0o644,
            _ if self.is_dir() => 0o555,
            _ => 0o444,
        }
    }
}

#[derive(Default)]
struct TxSession {
    ops: Vec<Op>,
    reply: Vec<u8>,
}

#[derive(Default)]
struct TxManager {
    next_id: AtomicU64,
    sessions: Mutex<BTreeMap<u64, TxSession>>,
}

impl TxManager {
    async fn create_session(&self) -> u64 {
        let id = self
            .next_id
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        let mut map = self.sessions.lock().await;
        map.insert(
            id,
            TxSession {
                ops: Vec::new(),
                reply: format!("{id}\n").into_bytes(),
            },
        );
        drop(map);
        id
    }

    async fn has_session(&self, id: u64) -> bool {
        let map = self.sessions.lock().await;
        map.contains_key(&id)
    }

    async fn session_ids(&self) -> Vec<u64> {
        let map = self.sessions.lock().await;
        map.keys().copied().collect()
    }

    async fn read_ctl(&self, id: u64) -> Option<Vec<u8>> {
        let map = self.sessions.lock().await;
        map.get(&id).map(|s| s.reply.clone())
    }

    async fn read_ops(&self, id: u64) -> Option<Vec<u8>> {
        let map = self.sessions.lock().await;
        let sess = map.get(&id)?;
        let out = format!("{} queued ops\n", sess.ops.len()).into_bytes();
        drop(map);
        Some(out)
    }

    async fn append_ops(&self, id: u64, ops: Vec<Op>) -> F9Result<()> {
        let mut map = self.sessions.lock().await;
        let Some(sess) = map.get_mut(&id) else {
            drop(map);
            return Err(Error::not_found(format!("unknown tx {id}")));
        };
        sess.ops.extend(ops);
        drop(map);
        Ok(())
    }

    async fn take_ops(&self, id: u64) -> Option<Vec<Op>> {
        let mut map = self.sessions.lock().await;
        let sess = map.get_mut(&id)?;
        let ops = std::mem::take(&mut sess.ops);
        drop(map);
        Some(ops)
    }

    async fn set_reply(&self, id: u64, reply: Vec<u8>) {
        let mut map = self.sessions.lock().await;
        if let Some(sess) = map.get_mut(&id) {
            sess.reply = reply;
        }
    }
}

struct MdbaseFidState {
    node: MdbaseNode,
    opened: bool,
    writable: bool,
    snapshot: Vec<u8>,
    write_buf: Vec<u8>,
    ctl_reply: Vec<u8>,
}

struct MdbaseFid {
    store: Arc<CollectionStore>,
    portal_hub: Arc<PortalHub>,
    tx_mgr: Arc<TxManager>,
    uname: String,
    n_uname: Option<u32>,
    qid: StdMutex<Qid>,
    state: Mutex<MdbaseFidState>,
}

impl MdbaseFid {
    fn new(
        store: Arc<CollectionStore>,
        portal_hub: Arc<PortalHub>,
        tx_mgr: Arc<TxManager>,
        node: MdbaseNode,
        uname: String,
        n_uname: Option<u32>,
    ) -> Self {
        let qid = node.qid();
        Self {
            store,
            portal_hub,
            tx_mgr,
            uname,
            n_uname,
            qid: StdMutex::new(qid),
            state: Mutex::new(MdbaseFidState {
                node,
                opened: false,
                writable: false,
                snapshot: Vec::new(),
                write_buf: Vec::new(),
                ctl_reply: CTL_HELP.as_bytes().to_vec(),
            }),
        }
    }

    fn set_qid(&self, qid: Qid) {
        *self.qid.lock().unwrap_or_else(PoisonError::into_inner) = qid;
    }

    async fn resolve_record_id(&self, id_str: &str) -> Option<(String, String)> {
        let target_b16 = parse_uuid_b16(id_str).ok()?;
        let core_uuid = CoreUuid(target_b16.0);
        self.store
            .with_state(|st| {
                st.entries.iter().find_map(|(path, e)| match &e.kind {
                    RawEntryKind::Record {
                        record_id, source, ..
                    } if *record_id == core_uuid => Some((path.clone(), (**source).to_owned())),
                    _ => None,
                })
            })
            .await
    }

    async fn render_node_bytes(&self, node: &MdbaseNode, ctl_reply: &[u8]) -> F9Result<Vec<u8>> {
        match node {
            n if n.is_dir() => Err(Error::is_dir("cannot read a directory")),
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
            MdbaseNode::RejectedFile(name) => self
                .store
                .get_rejected(name)
                .await
                .map(|e| e.content.to_vec())
                .ok_or_else(|| Error::not_found(name.clone())),
            MdbaseNode::HoldFile(name) => self
                .store
                .get_hold(name)
                .await
                .map(|e| e.local_content.to_vec())
                .ok_or_else(|| Error::not_found(name.clone())),
            MdbaseNode::CatalogFile("mdbase.yaml") => Ok(self
                .store
                .read_bytes("mdbase.yaml")
                .await
                .map_or_else(|_| Vec::new(), |(b, _)| b.to_vec())),
            MdbaseNode::CatalogFile("types.json") => {
                let cat = self.store.catalog().await;
                let vals: Vec<serde_json::Value> = cat
                    .types()
                    .iter()
                    .map(|t| {
                        serde_json::json!({
                            "name": t.name,
                            "version": t.version,
                        })
                    })
                    .collect();
                let txt = serde_json::to_string_pretty(&vals).unwrap_or_else(|_| "[]".to_owned());
                Ok(format!("{txt}\n").into_bytes())
            }
            MdbaseNode::CatalogFile("contracts.json") => {
                let cat = self.store.catalog().await;
                let contracts: Vec<serde_json::Value> = cat
                    .contracts()
                    .iter()
                    .map(|c| {
                        serde_json::json!({
                            "id": c.id,
                            "version": c.version.to_string(),
                        })
                    })
                    .collect();
                let txt =
                    serde_json::to_string_pretty(&contracts).unwrap_or_else(|_| "[]".to_owned());
                Ok(format!("{txt}\n").into_bytes())
            }
            MdbaseNode::RecordUuidField(id_str, field) => {
                self.render_uuid_field(id_str, field).await
            }
            MdbaseNode::TxClone => Ok(Vec::new()),
            MdbaseNode::TxCtl(id) => self
                .tx_mgr
                .read_ctl(*id)
                .await
                .ok_or_else(|| Error::not_found(format!("tx {id}"))),
            MdbaseNode::TxOps(id) => self
                .tx_mgr
                .read_ops(*id)
                .await
                .ok_or_else(|| Error::not_found(format!("tx {id}"))),
            _ => Err(Error::not_found("missing /srv/mdbase node")),
        }
    }

    async fn render_uuid_field(&self, id_str: &str, field: &str) -> F9Result<Vec<u8>> {
        let Some((path, source)) = self.resolve_record_id(id_str).await else {
            return Err(Error::not_found(format!("unknown record id {id_str}")));
        };
        match field {
            "source" => {
                let (b, _) = self
                    .store
                    .read_record_facet(&path, RecordFacet::Source)
                    .await
                    .map_err(Error::from)?;
                Ok(b.to_vec())
            }
            "body" => {
                let (b, _) = self
                    .store
                    .read_record_facet(&path, RecordFacet::Body)
                    .await
                    .map_err(Error::from)?;
                Ok(b.to_vec())
            }
            "frontmatter" => {
                let (b, _) = self
                    .store
                    .read_record_facet(&path, RecordFacet::Frontmatter)
                    .await
                    .map_err(Error::from)?;
                Ok(b.to_vec())
            }
            "path" => Ok(format!("{path}\n").into_bytes()),
            "types" => {
                let cat = self.store.catalog().await;
                let doc = CoreDocument::parse_at(&path, &source);
                let mem = cat.membership(&path, doc.frontmatter());
                let out = if mem.types.is_empty() {
                    String::new()
                } else {
                    format!("{}\n", mem.types.join("\n"))
                };
                Ok(out.into_bytes())
            }
            "effective.json" => {
                let cat = self.store.catalog().await;
                let doc = CoreDocument::parse_at(&path, &source);
                let mem = cat.membership(&path, doc.frontmatter());
                let eff = cat.effective_frontmatter(&mem.types, doc.frontmatter());
                let json = core_map_to_json(&eff);
                let txt = serde_json::to_string_pretty(&json).unwrap_or_else(|_| "{}".to_owned());
                Ok(format!("{txt}\n").into_bytes())
            }
            _ => Err(Error::not_found(field.to_owned())),
        }
    }

    async fn step_node(&self, cur: &MdbaseNode, name: &str) -> Option<MdbaseNode> {
        if name == "." {
            return Some(cur.clone());
        }
        if name == ".." {
            return Some(step_parent_node(cur));
        }
        match cur {
            MdbaseNode::Root => match name {
                "records" => Some(MdbaseNode::RecordsDir),
                "catalog" => Some(MdbaseNode::CatalogDir),
                "status" => Some(MdbaseNode::Status),
                "ctl" => Some(MdbaseNode::Ctl),
                "errors" => Some(MdbaseNode::Errors),
                "rejected" => Some(MdbaseNode::RejectedDir),
                "holds" => Some(MdbaseNode::HoldsDir),
                "tx" => Some(MdbaseNode::TxDir),
                _ => None,
            },
            MdbaseNode::RecordsDir => match name {
                "id" => Some(MdbaseNode::RecordIdDir),
                _ => None,
            },
            MdbaseNode::RecordIdDir => {
                let _ = self.resolve_record_id(name).await?;
                Some(MdbaseNode::RecordUuidDir(name.to_owned()))
            }
            MdbaseNode::RecordUuidDir(id) => match name {
                "source" => Some(MdbaseNode::RecordUuidField(id.clone(), "source")),
                "body" => Some(MdbaseNode::RecordUuidField(id.clone(), "body")),
                "frontmatter" => Some(MdbaseNode::RecordUuidField(id.clone(), "frontmatter")),
                "path" => Some(MdbaseNode::RecordUuidField(id.clone(), "path")),
                "types" => Some(MdbaseNode::RecordUuidField(id.clone(), "types")),
                "effective.json" => Some(MdbaseNode::RecordUuidField(id.clone(), "effective.json")),
                _ => None,
            },
            MdbaseNode::CatalogDir => match name {
                "mdbase.yaml" => Some(MdbaseNode::CatalogFile("mdbase.yaml")),
                "types.json" => Some(MdbaseNode::CatalogFile("types.json")),
                "contracts.json" => Some(MdbaseNode::CatalogFile("contracts.json")),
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
            MdbaseNode::TxDir => {
                if name == "clone" {
                    Some(MdbaseNode::TxClone)
                } else if let Ok(id) = name.parse::<u64>()
                    && self.tx_mgr.has_session(id).await
                {
                    Some(MdbaseNode::TxSessionDir(id))
                } else {
                    None
                }
            }
            MdbaseNode::TxSessionDir(id) => match name {
                "ctl" => Some(MdbaseNode::TxCtl(*id)),
                "ops" => Some(MdbaseNode::TxOps(*id)),
                _ => None,
            },
            _ => None,
        }
    }

    async fn walk_facet(
        &self,
        facet_kind: FacetKind,
        rest: &[String],
    ) -> F9Result<(Vec<Qid>, Option<Arc<dyn Fid>>)> {
        let facet_svc = MdbaseFacetService::new(
            Arc::clone(&self.store),
            Arc::clone(&self.portal_hub),
            facet_kind,
        );
        let root = facet_svc.attach("", &self.uname, self.n_uname).await?;
        let mut qids = vec![root.qid()];
        if rest.is_empty() {
            return Ok((qids, Some(root)));
        }
        let Ok((mut sub_qids, dest)) = root.walk(rest).await else {
            let _ = root.clunk().await;
            return Ok((qids, None));
        };
        let _ = root.clunk().await;
        qids.append(&mut sub_qids);
        Ok((qids, dest))
    }

    async fn flush_uuid_write(&self, id_str: &str, field: &str, data: &[u8]) -> F9Result<()> {
        let Some((path, _)) = self.resolve_record_id(id_str).await else {
            return Err(Error::not_found(format!("unknown record id {id_str}")));
        };
        let text = std::str::from_utf8(data).map_err(|_| Error::invalid("invalid UTF-8"))?;
        match field {
            "source" => {
                let _ = self
                    .store
                    .write_file(&path, None, Bytes::copy_from_slice(data))
                    .await
                    .map_err(Error::from)?;
            }
            "body" => {
                let _ = self
                    .store
                    .write_record_body(&path, text)
                    .await
                    .map_err(Error::from)?;
            }
            "frontmatter" => {
                let _ = self
                    .store
                    .write_record_frontmatter(&path, text)
                    .await
                    .map_err(Error::from)?;
            }
            _ => return Err(Error::read_only("field is read-only")),
        }
        Ok(())
    }
}

fn step_parent_node(cur: &MdbaseNode) -> MdbaseNode {
    match cur {
        MdbaseNode::Root
        | MdbaseNode::RecordsDir
        | MdbaseNode::CatalogDir
        | MdbaseNode::Status
        | MdbaseNode::Ctl
        | MdbaseNode::Errors
        | MdbaseNode::RejectedDir
        | MdbaseNode::HoldsDir
        | MdbaseNode::TxDir => MdbaseNode::Root,
        MdbaseNode::RecordIdDir => MdbaseNode::RecordsDir,
        MdbaseNode::RecordUuidDir(_) => MdbaseNode::RecordIdDir,
        MdbaseNode::RecordUuidField(id, _) => MdbaseNode::RecordUuidDir(id.clone()),
        MdbaseNode::CatalogFile(_) => MdbaseNode::CatalogDir,
        MdbaseNode::RejectedFile(_) => MdbaseNode::RejectedDir,
        MdbaseNode::HoldFile(_) => MdbaseNode::HoldsDir,
        MdbaseNode::TxClone | MdbaseNode::TxSessionDir(_) => MdbaseNode::TxDir,
        MdbaseNode::TxCtl(id) | MdbaseNode::TxOps(id) => MdbaseNode::TxSessionDir(*id),
    }
}

#[async_trait]
impl Fid for MdbaseFid {
    fn qid(&self) -> Qid {
        *self.qid.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn clone_fid(&self) -> F9Result<Arc<dyn Fid>> {
        let st = self.state.lock().await;
        if st.opened {
            drop(st);
            return Err(Error::invalid("cannot clone an open fid"));
        }
        let node = st.node.clone();
        drop(st);
        Ok(Arc::new(Self::new(
            Arc::clone(&self.store),
            Arc::clone(&self.portal_hub),
            Arc::clone(&self.tx_mgr),
            node,
            self.uname.clone(),
            self.n_uname,
        )))
    }

    async fn walk(&self, wnames: &[String]) -> F9Result<(Vec<Qid>, Option<Arc<dyn Fid>>)> {
        let start = {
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

        let mut cur = start;
        let mut qids = Vec::with_capacity(wnames.len());
        for (idx, w) in wnames.iter().enumerate() {
            let facet_opt = match (&cur, w.as_str()) {
                (MdbaseNode::Root, "resources") => Some(FacetKind::Resources),
                (MdbaseNode::Root, "files") => Some(FacetKind::Files),
                (MdbaseNode::RecordsDir, "source") => Some(FacetKind::RecordsSource),
                (MdbaseNode::RecordsDir, "body") => Some(FacetKind::RecordsBody),
                (MdbaseNode::RecordsDir, "frontmatter") => Some(FacetKind::RecordsFrontmatter),
                _ => None,
            };
            if let Some(facet) = facet_opt {
                let rest = wnames.get(idx.saturating_add(1)..).unwrap_or(&[]);
                let (mut sub_qids, dest) = self.walk_facet(facet, rest).await?;
                qids.append(&mut sub_qids);
                return Ok((qids, dest));
            }
            if !cur.is_dir() {
                let err = Error::not_dir("cannot walk through a file");
                return if idx == 0 { Err(err) } else { Ok((qids, None)) };
            }
            if let Some(next) = self.step_node(&cur, w).await {
                qids.push(next.qid());
                cur = next;
            } else {
                let err = Error::not_found(w.clone());
                return if idx == 0 { Err(err) } else { Ok((qids, None)) };
            }
        }
        Ok((
            qids,
            Some(Arc::new(Self::new(
                Arc::clone(&self.store),
                Arc::clone(&self.portal_hub),
                Arc::clone(&self.tx_mgr),
                cur,
                self.uname.clone(),
                self.n_uname,
            ))),
        ))
    }

    async fn open(&self, flags: OpenFlags) -> F9Result<(Qid, u32)> {
        let (node, ctl_reply) = {
            let st = self.state.lock().await;
            if st.opened {
                drop(st);
                return Err(Error::invalid("fid is already open"));
            }
            (st.node.clone(), st.ctl_reply.clone())
        };
        if node.is_dir() {
            validate_open_dir(true, flags)?;
            let mut st = self.state.lock().await;
            st.opened = true;
            drop(st);
            return Ok((node.qid(), 0));
        }

        let writable = matches!(
            node,
            MdbaseNode::Ctl
                | MdbaseNode::TxClone
                | MdbaseNode::TxCtl(_)
                | MdbaseNode::TxOps(_)
                | MdbaseNode::RecordUuidField(_, "source" | "body" | "frontmatter")
        );
        if (flags.can_write() || flags.trunc()) && !writable {
            return Err(Error::read_only("node in /srv/mdbase is read-only"));
        }

        let (actual_node, snapshot) = if matches!(node, MdbaseNode::TxClone) {
            let id = self.tx_mgr.create_session().await;
            let new_node = MdbaseNode::TxCtl(id);
            let snap = format!("{id}\n").into_bytes();
            (new_node, snap)
        } else {
            let snap = if flags.trunc() {
                Vec::new()
            } else {
                self.render_node_bytes(&node, &ctl_reply).await?
            };
            (node, snap)
        };
        let qid = actual_node.qid();
        self.set_qid(qid);
        let mut st = self.state.lock().await;
        st.node = actual_node;
        st.opened = true;
        st.writable = writable && flags.can_write();
        st.snapshot = if flags.trunc() {
            Vec::new()
        } else {
            snapshot.clone()
        };
        st.write_buf = if flags.trunc() { Vec::new() } else { snapshot };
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
        Err(Error::read_only("cannot create files in /srv/mdbase root"))
    }

    async fn read(&self, offset: u64, count: u32) -> F9Result<Bytes> {
        let st = self.state.lock().await;
        if !st.opened {
            drop(st);
            return Err(Error::invalid("fid is not open"));
        }
        if st.node.is_dir() {
            drop(st);
            return Err(Error::is_dir("cannot read a directory"));
        }
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        if start >= st.snapshot.len() {
            drop(st);
            return Ok(Bytes::new());
        }
        let max = usize::try_from(count).unwrap_or(usize::MAX);
        let end = start.saturating_add(max).min(st.snapshot.len());
        let out = Bytes::copy_from_slice(st.snapshot.get(start..end).unwrap_or(&[]));
        drop(st);
        Ok(out)
    }

    async fn write(&self, offset: u64, data: &[u8]) -> F9Result<u32> {
        let (node, writable) = {
            let st = self.state.lock().await;
            if !st.opened {
                drop(st);
                return Err(Error::invalid("fid is not open"));
            }
            if st.node.is_dir() {
                drop(st);
                return Err(Error::is_dir("cannot write to directory"));
            }
            (st.node.clone(), st.writable)
        };
        if !writable {
            return Err(Error::perm("fid not open for writing"));
        }

        match node {
            MdbaseNode::Ctl => {
                let text =
                    std::str::from_utf8(data).map_err(|_| Error::invalid("invalid UTF-8"))?;
                let reply = self
                    .store
                    .apply_mdbase_ctl(text)
                    .await
                    .map_err(Error::from)?;
                let mut st = self.state.lock().await;
                st.ctl_reply = reply.clone().into_bytes();
                st.snapshot = reply.into_bytes();
                drop(st);
            }
            MdbaseNode::TxCtl(id) => {
                let text =
                    std::str::from_utf8(data).map_err(|_| Error::invalid("invalid UTF-8"))?;
                let reply = self.exec_tx_ctl(id, text).await?;
                let mut st = self.state.lock().await;
                st.snapshot = reply;
                drop(st);
            }
            MdbaseNode::TxOps(id) => {
                let text =
                    std::str::from_utf8(data).map_err(|_| Error::invalid("invalid UTF-8"))?;
                let ops = parse_tx_ops(&self.store, text).await?;
                self.tx_mgr.append_ops(id, ops).await?;
            }
            MdbaseNode::RecordUuidField(..) => {
                let start = usize::try_from(offset).unwrap_or(usize::MAX);
                let end = start.saturating_add(data.len());
                let mut st = self.state.lock().await;
                if end > st.write_buf.len() {
                    st.write_buf.resize(end, 0);
                }
                if let Some(dst) = st.write_buf.get_mut(start..end) {
                    dst.copy_from_slice(data);
                }
                drop(st);
            }
            _ => return Err(Error::read_only("node is read-only")),
        }
        Ok(u32::try_from(data.len()).unwrap_or(u32::MAX))
    }

    async fn clunk(&self) -> F9Result<()> {
        let (opened, writable, node, buf) = {
            let mut st = self.state.lock().await;
            let res = (
                st.opened,
                st.writable,
                st.node.clone(),
                st.write_buf.clone(),
            );
            st.opened = false;
            drop(st);
            res
        };
        if opened
            && writable
            && let MdbaseNode::RecordUuidField(id, field) = node
        {
            self.flush_uuid_write(&id, field, &buf).await?;
        }
        Ok(())
    }

    async fn remove(&self) -> F9Result<()> {
        Err(Error::read_only("cannot remove node directly"))
    }

    async fn stat(&self) -> F9Result<Stat> {
        let (node, ctl_reply) = {
            let st = self.state.lock().await;
            (st.node.clone(), st.ctl_reply.clone())
        };
        let is_dir = node.is_dir();
        let size = if is_dir {
            0
        } else {
            self.render_node_bytes(&node, &ctl_reply)
                .await
                .map_or(0, |b| u64::try_from(b.len()).unwrap_or(u64::MAX))
        };
        Ok(make_stat(
            &node.name(),
            node.qid(),
            node.perm(),
            size,
            is_dir,
            now_epoch_sec(),
        ))
    }

    async fn wstat(&self, changes: &StatChanges) -> F9Result<()> {
        let node = self.state.lock().await.node.clone();
        let accepts_zero = matches!(
            node,
            MdbaseNode::Ctl
                | MdbaseNode::TxCtl(_)
                | MdbaseNode::TxOps(_)
                | MdbaseNode::RecordUuidField(_, "source" | "body" | "frontmatter")
        );
        if accepts_zero && changes.size == Some(0) && changes.name.is_none() {
            let mut st = self.state.lock().await;
            st.write_buf.clear();
            drop(st);
            return Ok(());
        }
        if changes.size.is_some() || changes.name.is_some() {
            return Err(Error::read_only("node metadata cannot be modified"));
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
        self.readdir_node(&node, &ctl_reply).await
    }

    async fn unlink_at(&self, name: &str, _is_dir: bool) -> F9Result<()> {
        if !is_valid_component(name) {
            return Err(Error::invalid("invalid filename"));
        }
        let node = self.state.lock().await.node.clone();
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
            _ => Err(Error::read_only("cannot unlink /srv/mdbase entry")),
        }
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl MdbaseFid {
    async fn exec_tx_ctl(&self, tx_id: u64, raw: &str) -> F9Result<Vec<u8>> {
        let cmd = raw.trim();
        let mut out = String::new();
        for line in cmd.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            match trimmed {
                "commit" => {
                    let ops = self
                        .tx_mgr
                        .take_ops(tx_id)
                        .await
                        .ok_or_else(|| Error::not_found(format!("tx {tx_id}")))?;
                    let count = ops.len();
                    let _ = self
                        .store
                        .submit_mutation_ops(ops)
                        .await
                        .map_err(Error::from)?;
                    let line_out = format!("committed {count} ops\n");
                    out.push_str(&line_out);
                }
                "abort" | "clear" => {
                    let _ = self.tx_mgr.take_ops(tx_id).await;
                    out.push_str("aborted\n");
                }
                _ => {
                    return Err(Error::invalid(format!(
                        "unknown tx ctl command `{trimmed}` (expected commit or abort)"
                    )));
                }
            }
        }
        let bytes = out.into_bytes();
        self.tx_mgr.set_reply(tx_id, bytes.clone()).await;
        Ok(bytes)
    }

    async fn readdir_node(&self, node: &MdbaseNode, ctl_reply: &[u8]) -> F9Result<Vec<Stat>> {
        let now = now_epoch_sec();
        let mut stats = Vec::new();
        match node {
            MdbaseNode::Root => self.readdir_root(ctl_reply, now, &mut stats).await,
            MdbaseNode::RecordsDir => {
                for (name, ns) in [
                    ("source", FacetKind::RecordsSource.ns_id()),
                    ("body", FacetKind::RecordsBody.ns_id()),
                    ("frontmatter", FacetKind::RecordsFrontmatter.ns_id()),
                ] {
                    stats.push(make_stat(
                        name,
                        Qid::dir(qid_path(ns, "dir:"), 1),
                        0o755,
                        0,
                        true,
                        now,
                    ));
                }
                stats.push(make_stat(
                    "id",
                    MdbaseNode::RecordIdDir.qid(),
                    0o555,
                    0,
                    true,
                    now,
                ));
            }
            MdbaseNode::RecordIdDir => self.readdir_record_ids(now, &mut stats).await,
            MdbaseNode::RecordUuidDir(id_str) => {
                for field in [
                    "source",
                    "body",
                    "frontmatter",
                    "path",
                    "types",
                    "effective.json",
                ] {
                    let n = MdbaseNode::RecordUuidField(id_str.clone(), field);
                    let len = self
                        .render_uuid_field(id_str, field)
                        .await
                        .map_or(0, |b| u64::try_from(b.len()).unwrap_or(u64::MAX));
                    stats.push(make_stat(field, n.qid(), n.perm(), len, false, now));
                }
            }
            MdbaseNode::CatalogDir
            | MdbaseNode::RejectedDir
            | MdbaseNode::HoldsDir
            | MdbaseNode::TxDir
            | MdbaseNode::TxSessionDir(_) => {
                self.readdir_meta_dir(node, ctl_reply, now, &mut stats)
                    .await;
            }
            _ => return Err(Error::not_dir("readdir requires a directory fid")),
        }
        stats.sort_by(|a, b| compare_paths(&a.name, &b.name));
        Ok(stats)
    }

    async fn readdir_root(&self, ctl_reply: &[u8], now: u64, stats: &mut Vec<Stat>) {
        stats.push(make_stat(
            "records",
            MdbaseNode::RecordsDir.qid(),
            0o555,
            0,
            true,
            now,
        ));
        stats.push(make_stat(
            "resources",
            Qid::dir(qid_path(FacetKind::Resources.ns_id(), "dir:"), 1),
            0o555,
            0,
            true,
            now,
        ));
        stats.push(make_stat(
            "files",
            Qid::dir(qid_path(FacetKind::Files.ns_id(), "dir:"), 1),
            0o755,
            0,
            true,
            now,
        ));
        for child in [
            MdbaseNode::CatalogDir,
            MdbaseNode::Status,
            MdbaseNode::Ctl,
            MdbaseNode::Errors,
            MdbaseNode::RejectedDir,
            MdbaseNode::HoldsDir,
            MdbaseNode::TxDir,
        ] {
            let is_dir = child.is_dir();
            let size = if is_dir {
                0
            } else {
                self.render_node_bytes(&child, ctl_reply)
                    .await
                    .map_or(0, |b| u64::try_from(b.len()).unwrap_or(u64::MAX))
            };
            stats.push(make_stat(
                &child.name(),
                child.qid(),
                child.perm(),
                size,
                is_dir,
                now,
            ));
        }
    }

    async fn readdir_record_ids(&self, now: u64, stats: &mut Vec<Stat>) {
        let ids: Vec<String> = self
            .store
            .with_state(|st| {
                st.entries
                    .values()
                    .filter_map(|e| match e.kind {
                        RawEntryKind::Record { remote_id, .. } => Some(remote_id.to_uuid_string()),
                        _ => None,
                    })
                    .collect()
            })
            .await;
        for id_str in ids {
            let n = MdbaseNode::RecordUuidDir(id_str.clone());
            stats.push(make_stat(&id_str, n.qid(), 0o555, 0, true, now));
        }
    }

    async fn readdir_meta_dir(
        &self,
        node: &MdbaseNode,
        ctl_reply: &[u8],
        now: u64,
        stats: &mut Vec<Stat>,
    ) {
        match node {
            MdbaseNode::CatalogDir => {
                for fname in ["mdbase.yaml", "types.json", "contracts.json"] {
                    let n = MdbaseNode::CatalogFile(fname);
                    let len = self
                        .render_node_bytes(&n, ctl_reply)
                        .await
                        .map_or(0, |b| u64::try_from(b.len()).unwrap_or(u64::MAX));
                    stats.push(make_stat(fname, n.qid(), 0o444, len, false, now));
                }
            }
            MdbaseNode::RejectedDir => {
                for entry in self.store.list_rejected().await {
                    let n = MdbaseNode::RejectedFile(entry.safe_name.clone());
                    let len = u64::try_from(entry.content.len()).unwrap_or(u64::MAX);
                    stats.push(make_stat(&entry.safe_name, n.qid(), 0o444, len, false, now));
                }
            }
            MdbaseNode::HoldsDir => {
                for entry in self.store.list_holds().await {
                    let n = MdbaseNode::HoldFile(entry.safe_name.clone());
                    let len = u64::try_from(entry.local_content.len()).unwrap_or(u64::MAX);
                    stats.push(make_stat(&entry.safe_name, n.qid(), 0o444, len, false, now));
                }
            }
            MdbaseNode::TxDir => {
                let clone = MdbaseNode::TxClone;
                stats.push(make_stat("clone", clone.qid(), clone.perm(), 0, false, now));
                for id in self.tx_mgr.session_ids().await {
                    let n = MdbaseNode::TxSessionDir(id);
                    stats.push(make_stat(&id.to_string(), n.qid(), 0o555, 0, true, now));
                }
            }
            MdbaseNode::TxSessionDir(id) => {
                for child in [MdbaseNode::TxCtl(*id), MdbaseNode::TxOps(*id)] {
                    let len = self
                        .render_node_bytes(&child, ctl_reply)
                        .await
                        .map_or(0, |b| u64::try_from(b.len()).unwrap_or(u64::MAX));
                    stats.push(make_stat(
                        &child.name(),
                        child.qid(),
                        child.perm(),
                        len,
                        false,
                        now,
                    ));
                }
            }
            _ => {}
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum JsonTxOp {
    Patch {
        path: String,
        #[serde(default)]
        set: serde_json::Map<String, serde_json::Value>,
        #[serde(default)]
        unset: Vec<String>,
        body: Option<String>,
    },
    Rename {
        from: String,
        to: String,
    },
    Delete {
        path: String,
    },
}

async fn parse_tx_ops(store: &CollectionStore, raw: &str) -> F9Result<Vec<Op>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('[')
        && let Ok(items) = serde_json::from_str::<Vec<JsonTxOp>>(trimmed)
    {
        return convert_json_tx_ops(store, items).await;
    }
    if trimmed.starts_with('{') {
        let mut parsed = Vec::new();
        for line in trimmed.lines() {
            let l = line.trim();
            if l.is_empty() {
                continue;
            }
            let item: JsonTxOp = serde_json::from_str(l)
                .map_err(|e| Error::invalid(format!("invalid JSON tx op: {e}")))?;
            parsed.push(item);
        }
        return convert_json_tx_ops(store, parsed).await;
    }

    let mut ops = Vec::new();
    for line in trimmed.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        ops.push(parse_line_tx_op(store, l).await?);
    }
    Ok(ops)
}

async fn convert_json_tx_ops(store: &CollectionStore, items: Vec<JsonTxOp>) -> F9Result<Vec<Op>> {
    let mut ops = Vec::with_capacity(items.len());
    for item in items {
        match item {
            JsonTxOp::Patch {
                path,
                set,
                unset,
                body,
            } => {
                let Some((remote_id, revision, _)) = store.record_meta_at(&path).await else {
                    return Err(Error::not_found(path));
                };
                let patch_entries: Vec<(String, WireValue)> = set
                    .into_iter()
                    .map(|(k, v)| (k, core_value_to_wire(&json_to_core_value(&v))))
                    .collect();
                ops.push(Op::Update(Update {
                    id: remote_id,
                    patch: (!patch_entries.is_empty()).then_some(DataMap(patch_entries)),
                    unset: (!unset.is_empty()).then_some(unset),
                    add: None,
                    remove: None,
                    body: body.map(Text::Inline),
                    body_edits: None,
                    body_base: None,
                    body_base_text: None,
                    base: None,
                    if_revision: Some(revision),
                    update_refs: None,
                }));
            }
            JsonTxOp::Rename { from, to } => {
                let Some((remote_id, revision, _)) = store.record_meta_at(&from).await else {
                    return Err(Error::not_found(from));
                };
                ops.push(Op::Rename(Rename {
                    id: remote_id,
                    from,
                    to,
                    update_refs: true,
                    if_revision: Some(revision),
                }));
            }
            JsonTxOp::Delete { path } => {
                let Some((remote_id, revision, _)) = store.record_meta_at(&path).await else {
                    return Err(Error::not_found(path));
                };
                ops.push(Op::Delete(Delete {
                    id: remote_id,
                    base_revision: Some(revision),
                    if_revision: None,
                }));
            }
        }
    }
    Ok(ops)
}

async fn parse_line_tx_op(store: &CollectionStore, line: &str) -> F9Result<Op> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    let Some(cmd) = parts.first().copied() else {
        return Err(Error::invalid("empty tx line"));
    };
    match cmd {
        "patch" => {
            let Some(path) = parts.get(1).copied() else {
                return Err(Error::invalid("patch requires <path> <k=v>..."));
            };
            let Some((remote_id, revision, _)) = store.record_meta_at(path).await else {
                return Err(Error::not_found(path.to_owned()));
            };
            let rest_str = line
                .strip_prefix("patch")
                .unwrap_or("")
                .trim_start()
                .strip_prefix(path)
                .unwrap_or("")
                .trim();
            let mut entries = Vec::new();
            for kv in rest_str.split_whitespace() {
                let Some((k, raw_v)) = kv.split_once('=') else {
                    return Err(Error::invalid(format!("expected key=value, got `{kv}`")));
                };
                let parsed: serde_json::Value = serde_json::from_str(raw_v)
                    .unwrap_or_else(|_| serde_json::Value::String(raw_v.to_owned()));
                entries.push((
                    k.to_owned(),
                    core_value_to_wire(&json_to_core_value(&parsed)),
                ));
            }
            Ok(Op::Update(Update {
                id: remote_id,
                patch: Some(DataMap(entries)),
                unset: None,
                add: None,
                remove: None,
                body: None,
                body_edits: None,
                body_base: None,
                body_base_text: None,
                base: None,
                if_revision: Some(revision),
                update_refs: None,
            }))
        }
        "unset" => {
            let (Some(path), Some(key)) = (parts.get(1).copied(), parts.get(2).copied()) else {
                return Err(Error::invalid("unset requires <path> <field>"));
            };
            let Some((remote_id, revision, _)) = store.record_meta_at(path).await else {
                return Err(Error::not_found(path.to_owned()));
            };
            Ok(Op::Update(Update {
                id: remote_id,
                patch: None,
                unset: Some(vec![key.to_owned()]),
                add: None,
                remove: None,
                body: None,
                body_edits: None,
                body_base: None,
                body_base_text: None,
                base: None,
                if_revision: Some(revision),
                update_refs: None,
            }))
        }
        "rm" => {
            let Some(path) = parts.get(1).copied() else {
                return Err(Error::invalid("rm requires <path>"));
            };
            let Some((remote_id, revision, _)) = store.record_meta_at(path).await else {
                return Err(Error::not_found(path.to_owned()));
            };
            Ok(Op::Delete(Delete {
                id: remote_id,
                base_revision: Some(revision),
                if_revision: None,
            }))
        }
        "mv" => {
            let (Some(from), Some(to)) = (parts.get(1).copied(), parts.get(2).copied()) else {
                return Err(Error::invalid("mv requires <from> <to>"));
            };
            let Some((remote_id, revision, _)) = store.record_meta_at(from).await else {
                return Err(Error::not_found(from.to_owned()));
            };
            Ok(Op::Rename(Rename {
                id: remote_id,
                from: from.to_owned(),
                to: to.to_owned(),
                update_refs: true,
                if_revision: Some(revision),
            }))
        }
        other => Err(Error::invalid(format!("unknown tx op `{other}`"))),
    }
}

// ---------------------------------------------------------------------------
// Composable Facet Service (records/source, records/body, records/frontmatter, resources, files)
// ---------------------------------------------------------------------------

/// Composable 9P [`Service`] exposing one storage facet of a [`CollectionStore`].
pub struct MdbaseFacetService {
    store: Arc<CollectionStore>,
    portal_hub: Arc<PortalHub>,
    kind: FacetKind,
    dotfs: Arc<DotFsService>,
}

impl MdbaseFacetService {
    /// Construct a facet service bound to `store`.
    #[must_use]
    pub fn new(
        store: Arc<CollectionStore>,
        portal_hub: Arc<PortalHub>,
        kind: FacetKind,
    ) -> Arc<Self> {
        let backend: Arc<dyn DotFsBackend> = Arc::new(FacetDotFsBackend {
            store: Arc::clone(&store),
            kind,
        });
        let dotfs = DotFsService::new(kind.dotfs_ns(), backend);
        Arc::new(Self {
            store,
            portal_hub,
            kind,
            dotfs,
        })
    }

    fn clone_arc(&self) -> Arc<Self> {
        Arc::new(Self {
            store: Arc::clone(&self.store),
            portal_hub: Arc::clone(&self.portal_hub),
            kind: self.kind,
            dotfs: Arc::clone(&self.dotfs),
        })
    }

    fn qid_dir(&self, path: &str, version: u64) -> Qid {
        Qid::dir(
            qid_path(self.kind.ns_id(), &format!("dir:{path}")),
            low32(version),
        )
    }

    fn qid_file(&self, path: &str, version: u64) -> Qid {
        Qid::file(
            qid_path(self.kind.ns_id(), &format!("file:{path}")),
            low32(version),
        )
    }

    async fn has_dir_in_facet(&self, dir: &str) -> bool {
        let Ok(norm) = normalize_dir_path(dir) else {
            return false;
        };
        if norm.is_empty() {
            return true;
        }
        let prefix = format!("{norm}/");
        self.store
            .with_state(|st| match self.kind {
                FacetKind::Resources => st.entries.iter().any(|(p, e)| {
                    matches!(e.kind, RawEntryKind::Resource { .. }) && p.starts_with(&prefix)
                }),
                FacetKind::RecordsBody | FacetKind::RecordsFrontmatter => {
                    st.entries.iter().any(|(p, e)| {
                        matches!(e.kind, RawEntryKind::Record { .. }) && p.starts_with(&prefix)
                    }) || st.has_dir(&norm)
                }
                FacetKind::RecordsSource | FacetKind::Files => st.has_dir(&norm),
            })
            .await
    }

    async fn has_file_in_facet(&self, rel: &str) -> bool {
        if self.kind != FacetKind::Resources
            && !matches!(
                self.kind,
                FacetKind::RecordsBody | FacetKind::RecordsFrontmatter
            )
            && self.store.staging().contains(rel)
        {
            return true;
        }
        self.store
            .with_state(|st| {
                let Some(entry) = st.entries.get(rel) else {
                    return false;
                };
                entry_belongs_to_facet(&entry.kind, self.kind, rel, &st.mem_state.catalog())
            })
            .await
    }

    async fn stat_in_facet(&self, path: &str) -> F9Result<RawStatInfo> {
        if let Some(facet) = self.kind.record_facet() {
            if !path.is_empty()
                && !self.has_file_in_facet(path).await
                && !self.has_dir_in_facet(path).await
            {
                return Err(Error::not_found(path.to_owned()));
            }
            return self
                .store
                .stat_record_facet(path, facet)
                .await
                .map_err(Error::from);
        }
        if !path.is_empty()
            && !self.has_file_in_facet(path).await
            && !self.has_dir_in_facet(path).await
        {
            return Err(Error::not_found(path.to_owned()));
        }
        self.store.stat_path(path).await.map_err(Error::from)
    }

    async fn read_in_facet(&self, path: &str) -> F9Result<(Bytes, RawStatInfo)> {
        if let Some(facet) = self.kind.record_facet() {
            return self
                .store
                .read_record_facet(path, facet)
                .await
                .map_err(Error::from);
        }
        self.store.read_bytes(path).await.map_err(Error::from)
    }

    async fn write_in_facet(&self, path: &str, data: Vec<u8>) -> F9Result<RawStatInfo> {
        match self.kind {
            FacetKind::Resources => Err(Error::read_only("resources are read-only")),
            FacetKind::RecordsSource | FacetKind::Files => self
                .store
                .write_file(path, None, Bytes::from(data))
                .await
                .map_err(Error::from),
            FacetKind::RecordsBody => {
                let text =
                    String::from_utf8(data).map_err(|_| Error::invalid("invalid UTF-8 body"))?;
                self.store
                    .write_record_body(path, &text)
                    .await
                    .map_err(Error::from)
            }
            FacetKind::RecordsFrontmatter => {
                let text = String::from_utf8(data)
                    .map_err(|_| Error::invalid("invalid UTF-8 frontmatter"))?;
                self.store
                    .write_record_frontmatter(path, &text)
                    .await
                    .map_err(Error::from)
            }
        }
    }
}

fn entry_belongs_to_facet(
    kind: &RawEntryKind,
    facet: FacetKind,
    rel: &str,
    catalog: &mdbn_core::types::Catalog,
) -> bool {
    match facet {
        FacetKind::RecordsSource | FacetKind::RecordsBody | FacetKind::RecordsFrontmatter => {
            matches!(kind, RawEntryKind::Record { .. })
                || (matches!(kind, RawEntryKind::PendingCreate) && catalog.is_record_path(rel))
        }
        FacetKind::Resources => matches!(kind, RawEntryKind::Resource { .. }),
        FacetKind::Files => {
            matches!(kind, RawEntryKind::File { .. })
                || (matches!(kind, RawEntryKind::PendingCreate)
                    && !catalog.is_record_path(rel)
                    && !catalog.is_resource_path(rel))
        }
    }
}

#[async_trait]
impl Service for MdbaseFacetService {
    async fn attach(
        &self,
        _aname: &str,
        uname: &str,
        _n_uname: Option<u32>,
    ) -> F9Result<Arc<dyn Fid>> {
        let info = self.stat_in_facet("").await?;
        let qid = self.qid_dir("", info.version);
        Ok(Arc::new(FacetFid::new_dir(
            self.clone_arc(),
            uname.to_owned(),
            String::new(),
            qid,
        )))
    }

    async fn statfs(&self) -> F9Result<StatFs> {
        Ok(collection_statfs(&self.store).await)
    }

    fn dotfs_backend(&self, _aname: &str) -> Option<Arc<dyn DotFsBackend>> {
        Some(Arc::new(FacetDotFsBackend {
            store: Arc::clone(&self.store),
            kind: self.kind,
        }))
    }

    async fn bind_target(
        &self,
        _aname: &str,
        subpath: &[String],
    ) -> Option<F9Result<Arc<dyn Service>>> {
        if subpath.is_empty() {
            return Some(Ok(self.clone_arc()));
        }
        Some(Ok(Arc::new(SubtreeService::new(
            self.clone_arc(),
            String::new(),
            subpath.to_vec(),
        ))))
    }
}

#[derive(Clone, Copy)]
enum FacetOpenMode {
    Closed,
    Open {
        flags: OpenFlags,
        dirty: bool,
        staged_tmp: bool,
    },
}

struct FacetFidState {
    path: String,
    is_dir: bool,
    mode: FacetOpenMode,
    buffer: Vec<u8>,
}

struct FacetFid {
    svc: Arc<MdbaseFacetService>,
    uname: String,
    qid: StdMutex<Qid>,
    state: Mutex<FacetFidState>,
}

impl FacetFid {
    fn new_dir(svc: Arc<MdbaseFacetService>, uname: String, path: String, qid: Qid) -> Self {
        Self {
            svc,
            uname,
            qid: StdMutex::new(qid),
            state: Mutex::new(FacetFidState {
                path,
                is_dir: true,
                mode: FacetOpenMode::Closed,
                buffer: Vec::new(),
            }),
        }
    }

    fn new_file(svc: Arc<MdbaseFacetService>, uname: String, path: String, qid: Qid) -> Self {
        Self {
            svc,
            uname,
            qid: StdMutex::new(qid),
            state: Mutex::new(FacetFidState {
                path,
                is_dir: false,
                mode: FacetOpenMode::Closed,
                buffer: Vec::new(),
            }),
        }
    }

    fn set_qid(&self, qid: Qid) {
        *self.qid.lock().unwrap_or_else(PoisonError::into_inner) = qid;
    }

    async fn flush_dirty(&self, is_clunk: bool) -> F9Result<()> {
        let (path, is_dir, snap, data) = {
            let mut st = self.state.lock().await;
            let snap = st.mode;
            if let FacetOpenMode::Open {
                dirty: true,
                staged_tmp: false,
                flags,
            } = st.mode
            {
                st.mode = FacetOpenMode::Open {
                    flags,
                    dirty: false,
                    staged_tmp: false,
                };
            }
            let out = (st.path.clone(), st.is_dir, snap, st.buffer.clone());
            drop(st);
            out
        };

        let FacetOpenMode::Open {
            flags,
            dirty,
            staged_tmp,
        } = snap
        else {
            return Ok(());
        };
        if is_dir {
            return Ok(());
        }
        if staged_tmp {
            let staging = self.svc.store.staging();
            if is_clunk && flags.rclose() {
                staging.remove(&path);
            } else if dirty {
                staging.replace_bytes(&path, data).map_err(Error::from)?;
            }
            return Ok(());
        }
        if flags.rclose() && is_clunk {
            let _ = self.svc.store.delete_path(&path, None, false).await;
            return Ok(());
        }
        if !dirty {
            return Ok(());
        }
        if data.is_empty() && is_clunk {
            let is_pending = self
                .svc
                .store
                .with_state(|st| st.pending_empty_creates.contains(&path))
                .await;
            if is_pending {
                self.svc.store.finalize_pending_empty_create(&path).await;
                return Ok(());
            }
        }
        let stat = self.svc.write_in_facet(&path, data).await?;
        self.set_qid(self.svc.qid_file(&path, stat.version));
        Ok(())
    }

    async fn try_walk_special(
        &self,
        cur_path: &str,
        w: &str,
        rest: &[String],
        qids: &mut Vec<Qid>,
        is_first: bool,
    ) -> Option<F9Result<Option<Arc<dyn Fid>>>> {
        if w == ".fs" && cur_path.is_empty() {
            let dotfs_root = self.svc.dotfs.root_fid_for_user(&self.uname);
            qids.push(dotfs_root.qid());
            if rest.is_empty() {
                return Some(Ok(Some(dotfs_root)));
            }
            let Ok((mut sub_qids, dest)) = dotfs_root.walk(rest).await else {
                let _ = dotfs_root.clunk().await;
                return Some(Ok(None));
            };
            let _ = dotfs_root.clunk().await;
            qids.append(&mut sub_qids);
            return Some(Ok(dest));
        }
        if PortalHub::is_portal_name(w) {
            let scope = PortalScope {
                dir_prefix: cur_path.to_owned(),
                over_service: self.svc.clone_arc(),
            };
            match self.svc.portal_hub.walk_portal(w, rest, &scope).await {
                Some(Ok((mut portal_qids, dest))) => {
                    qids.append(&mut portal_qids);
                    return Some(Ok(dest));
                }
                Some(Err(err)) => {
                    return Some(if is_first { Err(err) } else { Ok(None) });
                }
                None => {}
            }
        }
        None
    }

    async fn resolve_walk_child(&self, cur_path: &str, name: &str) -> Option<(Qid, String, bool)> {
        let next = join_rel(cur_path, name);
        if self.svc.has_file_in_facet(&next).await {
            if let Some(staged) = self.svc.store.staging().stat(&next) {
                return Some((staged.qid, next, false));
            }
            if let Ok(info) = self.svc.stat_in_facet(&next).await {
                return Some((self.svc.qid_file(&next, info.version), next, false));
            }
        }
        if self.svc.has_dir_in_facet(&next).await
            && let Ok(info) = self.svc.stat_in_facet(&next).await
        {
            return Some((self.svc.qid_dir(&next, info.version), next, true));
        }
        None
    }

    async fn open_file_fid(&self, path: &str, flags: OpenFlags) -> F9Result<(Qid, u32)> {
        let wants_write = flags.can_write() || flags.trunc();
        if wants_write && self.svc.kind.is_read_only() {
            return Err(Error::read_only(format!("resource `{path}` is read-only")));
        }

        if self.svc.kind != FacetKind::Resources
            && let Some((bytes, qid)) = self.svc.store.staging().read_all(path)
        {
            self.set_qid(qid);
            let mut st = self.state.lock().await;
            st.mode = FacetOpenMode::Open {
                flags,
                dirty: flags.trunc(),
                staged_tmp: true,
            };
            st.buffer = if flags.trunc() {
                Vec::new()
            } else {
                bytes.to_vec()
            };
            drop(st);
            return Ok((qid, 0));
        }

        let (bytes, info) = self.svc.read_in_facet(path).await?;
        if flags.trunc() {
            self.svc
                .store
                .truncate_zero(path)
                .await
                .map_err(Error::from)?;
        }
        let qid = self.svc.qid_file(path, info.version);
        self.set_qid(qid);
        let mut st = self.state.lock().await;
        st.mode = FacetOpenMode::Open {
            flags,
            dirty: flags.trunc(),
            staged_tmp: false,
        };
        if flags.trunc() {
            st.buffer.clear();
        } else {
            st.buffer = bytes.to_vec();
        }
        drop(st);
        Ok((qid, 0))
    }

    async fn create_dir_fid(
        &self,
        child: String,
        flags: OpenFlags,
        perm: u32,
    ) -> F9Result<(Qid, u32)> {
        let info = self
            .svc
            .store
            .mkdir(&child, perm & 0o777)
            .await
            .map_err(Error::from)?;
        let qid = self.svc.qid_dir(&child, info.version);
        self.set_qid(qid);
        let mut st = self.state.lock().await;
        st.path = child;
        st.is_dir = true;
        st.mode = FacetOpenMode::Open {
            flags,
            dirty: false,
            staged_tmp: false,
        };
        drop(st);
        Ok((qid, 0))
    }

    async fn create_file_fid(
        &self,
        child: String,
        flags: OpenFlags,
        perm: u32,
        is_tmp: bool,
    ) -> F9Result<(Qid, u32)> {
        let cat = self.svc.store.catalog().await;
        if cat.is_resource_path(&child) {
            return Err(Error::read_only(format!(
                "resource `{child}` cannot be created via VFS"
            )));
        }
        let is_rec = cat.is_record_path(&child);
        drop(cat);
        if !is_tmp {
            match self.svc.kind {
                FacetKind::RecordsSource
                | FacetKind::RecordsBody
                | FacetKind::RecordsFrontmatter
                    if !is_rec =>
                {
                    return Err(Error::declined(format!("`{child}` is not a record path")));
                }
                FacetKind::Files if is_rec => {
                    return Err(Error::declined(format!(
                        "`{child}` belongs to records layer"
                    )));
                }
                _ => {}
            }
        }
        if is_tmp {
            let qid = self
                .svc
                .store
                .staging()
                .create(&child, perm)
                .map_err(Error::from)?;
            self.set_qid(qid);
            let mut st = self.state.lock().await;
            st.path = child;
            st.is_dir = false;
            st.mode = FacetOpenMode::Open {
                flags,
                dirty: false,
                staged_tmp: true,
            };
            st.buffer.clear();
            drop(st);
            return Ok((qid, 0));
        }
        if self.svc.store.staging().contains(&child) {
            return Err(Error::exists(child));
        }
        let info = self
            .svc
            .store
            .create_empty(&child, perm & 0o777)
            .await
            .map_err(Error::from)?;
        let qid = self.svc.qid_file(&child, info.version);
        self.set_qid(qid);
        let mut st = self.state.lock().await;
        st.path = child;
        st.is_dir = false;
        st.mode = FacetOpenMode::Open {
            flags,
            dirty: true,
            staged_tmp: false,
        };
        st.buffer.clear();
        drop(st);
        Ok((qid, 0))
    }
}

#[async_trait]
impl Fid for FacetFid {
    fn qid(&self) -> Qid {
        *self.qid.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn clone_fid(&self) -> F9Result<Arc<dyn Fid>> {
        let st = self.state.lock().await;
        if !matches!(st.mode, FacetOpenMode::Closed) {
            drop(st);
            return Err(Error::invalid("cannot clone an open fid"));
        }
        let path = st.path.clone();
        let is_dir = st.is_dir;
        drop(st);
        let qid = self.qid();
        Ok(if is_dir {
            Arc::new(Self::new_dir(
                Arc::clone(&self.svc),
                self.uname.clone(),
                path,
                qid,
            ))
        } else {
            Arc::new(Self::new_file(
                Arc::clone(&self.svc),
                self.uname.clone(),
                path,
                qid,
            ))
        })
    }

    async fn walk(&self, wnames: &[String]) -> F9Result<(Vec<Qid>, Option<Arc<dyn Fid>>)> {
        let (mut cur_path, mut cur_is_dir) = {
            let st = self.state.lock().await;
            if !matches!(st.mode, FacetOpenMode::Closed) {
                drop(st);
                return Err(Error::invalid("cannot walk an open fid"));
            }
            (st.path.clone(), st.is_dir)
        };
        if wnames.is_empty() {
            return Ok((Vec::new(), Some(self.clone_fid().await?)));
        }

        let mut qids = Vec::with_capacity(wnames.len());
        for (idx, w) in wnames.iter().enumerate() {
            if !cur_is_dir {
                let err = Error::not_dir("cannot walk inside a file");
                return if idx == 0 { Err(err) } else { Ok((qids, None)) };
            }
            let rest = wnames.get(idx.saturating_add(1)..).unwrap_or(&[]);
            if let Some(res) = self
                .try_walk_special(&cur_path, w, rest, &mut qids, idx == 0)
                .await
            {
                return res.map(|dest| (qids, dest));
            }
            if w == "." || w == ".." {
                if w == ".." {
                    let parent_len = rel_parent(&cur_path).len();
                    cur_path.truncate(parent_len);
                    cur_is_dir = true;
                }
                let info = self.svc.stat_in_facet(&cur_path).await?;
                qids.push(self.svc.qid_dir(&cur_path, info.version));
                continue;
            }
            if !is_valid_component(w) || w == ".fs" {
                let err = Error::invalid(format!("invalid path component `{w}`"));
                return if idx == 0 { Err(err) } else { Ok((qids, None)) };
            }
            let Some((child_qid, next, next_is_dir)) = self.resolve_walk_child(&cur_path, w).await
            else {
                let err = Error::not_found(join_rel(&cur_path, w));
                return if idx == 0 { Err(err) } else { Ok((qids, None)) };
            };
            qids.push(child_qid);
            cur_path = next;
            cur_is_dir = next_is_dir;
        }
        let Some(&last_qid) = qids.last() else {
            return Err(Error::not_found("empty walk"));
        };
        let target: Arc<dyn Fid> = if cur_is_dir {
            Arc::new(Self::new_dir(
                Arc::clone(&self.svc),
                self.uname.clone(),
                cur_path,
                last_qid,
            ))
        } else {
            Arc::new(Self::new_file(
                Arc::clone(&self.svc),
                self.uname.clone(),
                cur_path,
                last_qid,
            ))
        };
        Ok((qids, Some(target)))
    }

    async fn open(&self, flags: OpenFlags) -> F9Result<(Qid, u32)> {
        let (path, is_dir) = {
            let st = self.state.lock().await;
            if !matches!(st.mode, FacetOpenMode::Closed) {
                drop(st);
                return Err(Error::invalid("fid is already open"));
            }
            (st.path.clone(), st.is_dir)
        };
        if is_dir {
            validate_open_dir(true, flags)?;
            let info = self.svc.stat_in_facet(&path).await?;
            let qid = self.svc.qid_dir(&path, info.version);
            self.set_qid(qid);
            let mut st = self.state.lock().await;
            st.mode = FacetOpenMode::Open {
                flags,
                dirty: false,
                staged_tmp: false,
            };
            drop(st);
            return Ok((qid, 0));
        }
        self.open_file_fid(&path, flags).await
    }

    async fn create(
        &self,
        name: &str,
        flags: OpenFlags,
        perm: u32,
        dm_bits: u32,
        _extension: Option<&str>,
    ) -> F9Result<(Qid, u32)> {
        if !is_valid_component(name) || name == ".fs" {
            return Err(Error::invalid(format!("invalid filename `{name}`")));
        }
        if self.svc.kind.is_read_only() {
            return Err(Error::read_only("resources mount is read-only"));
        }
        let dir_path = {
            let st = self.state.lock().await;
            if !matches!(st.mode, FacetOpenMode::Closed) {
                drop(st);
                return Err(Error::invalid("cannot create using an already-open fid"));
            }
            if !st.is_dir {
                drop(st);
                return Err(Error::not_dir("create requires a directory fid"));
            }
            st.path.clone()
        };
        let child = join_rel(&dir_path, name);
        if (dm_bits & DMDIR) != 0 {
            self.create_dir_fid(child, flags, perm).await
        } else {
            self.create_file_fid(child, flags, perm, (dm_bits & DMTMP) != 0)
                .await
        }
    }

    async fn read(&self, offset: u64, count: u32) -> F9Result<Bytes> {
        let st = self.state.lock().await;
        let FacetOpenMode::Open { flags, .. } = st.mode else {
            drop(st);
            return Err(Error::invalid("fid is not open"));
        };
        if st.is_dir {
            drop(st);
            return Err(Error::is_dir("use readdir to read a directory"));
        }
        if !flags.can_read() {
            drop(st);
            return Err(Error::perm("fid not open for reading"));
        }
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        if start >= st.buffer.len() {
            drop(st);
            return Ok(Bytes::new());
        }
        let end = start
            .saturating_add(usize::try_from(count).unwrap_or(usize::MAX))
            .min(st.buffer.len());
        let out = Bytes::copy_from_slice(st.buffer.get(start..end).unwrap_or(&[]));
        drop(st);
        Ok(out)
    }

    async fn write(&self, offset: u64, data: &[u8]) -> F9Result<u32> {
        if self.svc.kind.is_read_only() {
            return Err(Error::read_only("resources mount is read-only"));
        }
        let mut st = self.state.lock().await;
        let FacetOpenMode::Open {
            flags, staged_tmp, ..
        } = st.mode
        else {
            drop(st);
            return Err(Error::invalid("fid is not open"));
        };
        if st.is_dir {
            drop(st);
            return Err(Error::is_dir("cannot write to directory"));
        }
        if !flags.can_write() && !flags.trunc() {
            drop(st);
            return Err(Error::perm("fid not open for writing"));
        }
        let start = if flags.append() {
            u64::try_from(st.buffer.len()).unwrap_or(u64::MAX)
        } else {
            offset
        };
        let data_u64 = u64::try_from(data.len()).unwrap_or(u64::MAX);
        let Some(end_u64) = start.checked_add(data_u64) else {
            drop(st);
            return Err(Error::file_too_big("write offset overflow"));
        };
        if end_u64 > MAX_FILE_SIZE {
            drop(st);
            return Err(Error::file_too_big("file exceeds 64 MiB collection limit"));
        }
        let start_u = usize::try_from(start).map_err(|_| Error::file_too_big("offset overflow"))?;
        let end_u = usize::try_from(end_u64).map_err(|_| Error::file_too_big("size overflow"))?;
        if end_u > st.buffer.len() {
            st.buffer.resize(end_u, 0);
        }
        if let Some(dst) = st.buffer.get_mut(start_u..end_u) {
            dst.copy_from_slice(data);
        }
        st.mode = FacetOpenMode::Open {
            flags,
            dirty: true,
            staged_tmp,
        };
        if staged_tmp {
            let p = st.path.clone();
            let buf = st.buffer.clone();
            drop(st);
            self.svc
                .store
                .staging()
                .replace_bytes(&p, buf)
                .map_err(Error::from)?;
        } else {
            drop(st);
        }
        Ok(u32::try_from(data.len()).unwrap_or(u32::MAX))
    }

    async fn fsync(&self) -> F9Result<()> {
        self.flush_dirty(false).await
    }

    async fn clunk(&self) -> F9Result<()> {
        let res = self.flush_dirty(true).await;
        let mut st = self.state.lock().await;
        st.mode = FacetOpenMode::Closed;
        st.buffer.clear();
        drop(st);
        res
    }

    async fn remove(&self) -> F9Result<()> {
        if self.svc.kind.is_read_only() {
            return Err(Error::read_only("resources mount is read-only"));
        }
        let (path, is_dir) = {
            let mut st = self.state.lock().await;
            st.mode = FacetOpenMode::Closed;
            st.buffer.clear();
            (st.path.clone(), st.is_dir)
        };
        if path.is_empty() {
            return Err(Error::perm("cannot remove facet root"));
        }
        if !is_dir && self.svc.store.staging().remove(&path) {
            return Ok(());
        }
        self.svc
            .store
            .delete_path(&path, None, false)
            .await
            .map_err(Error::from)
    }

    async fn stat(&self) -> F9Result<Stat> {
        let (path, is_dir, mode_snap, buf_len) = {
            let st = self.state.lock().await;
            (st.path.clone(), st.is_dir, st.mode, st.buffer.len())
        };
        let is_dirty = matches!(mode_snap, FacetOpenMode::Open { dirty: true, .. });
        let is_staged = matches!(
            mode_snap,
            FacetOpenMode::Open {
                staged_tmp: true,
                ..
            }
        );
        if !is_dir
            && (is_staged || self.svc.store.staging().contains(&path))
            && let Some(mut st) = self.svc.store.staging().stat(&path)
        {
            if is_dirty {
                st.size = u64::try_from(buf_len).unwrap_or(u64::MAX);
            }
            return Ok(st);
        }
        let mut info = self.svc.stat_in_facet(&path).await?;
        if !info.is_dir && is_dirty {
            info.size = u64::try_from(buf_len).unwrap_or(u64::MAX);
        }
        let qid = if info.is_dir {
            self.svc.qid_dir(&info.path, info.version)
        } else {
            self.svc.qid_file(&info.path, info.version)
        };
        self.set_qid(qid);
        let name = if info.path.is_empty() {
            "/".to_owned()
        } else {
            info.path
                .rsplit('/')
                .next()
                .unwrap_or(&info.path)
                .to_owned()
        };
        let sec = u64::try_from(info.mtime_sec.max(0)).unwrap_or(0);
        Ok(make_stat_ns(
            &name,
            qid,
            info.mode & 0o7777,
            if info.is_dir { 0 } else { info.size },
            info.is_dir,
            sec,
            info.mtime_nsec,
        ))
    }

    async fn wstat(&self, changes: &StatChanges) -> F9Result<()> {
        if self.svc.kind.is_read_only() {
            return Err(Error::read_only("resources mount is read-only"));
        }
        let (path, is_dir, is_staged) = {
            let st = self.state.lock().await;
            (
                st.path.clone(),
                st.is_dir,
                matches!(
                    st.mode,
                    FacetOpenMode::Open {
                        staged_tmp: true,
                        ..
                    }
                ),
            )
        };
        if let Some(sz) = changes.size {
            if is_dir {
                return Err(Error::is_dir("cannot truncate a directory"));
            }
            if sz != 0 {
                return Err(Error::unsupported(
                    "only wstat(size = 0) truncate supported",
                ));
            }
            {
                let mut st = self.state.lock().await;
                st.buffer.clear();
                if let FacetOpenMode::Open { flags, .. } = st.mode {
                    st.mode = FacetOpenMode::Open {
                        flags,
                        dirty: true,
                        staged_tmp: is_staged,
                    };
                }
            }
            if is_staged {
                self.svc
                    .store
                    .staging()
                    .replace_bytes(&path, Vec::new())
                    .map_err(Error::from)?;
            } else {
                self.svc
                    .store
                    .truncate_zero(&path)
                    .await
                    .map_err(Error::from)?;
            }
        }
        if let Some(ref new_name) = changes.name {
            if !is_valid_component(new_name) || new_name == ".fs" {
                return Err(Error::invalid("invalid target name"));
            }
            let target_path = join_rel(rel_parent(&path), new_name);
            if let Some(staged_bytes) = self.svc.store.staging().take(&path) {
                let stat = self
                    .svc
                    .write_in_facet(&target_path, staged_bytes.to_vec())
                    .await?;
                self.set_qid(self.svc.qid_file(&target_path, stat.version));
                let mut st = self.state.lock().await;
                st.path = target_path;
                if let FacetOpenMode::Open { flags, dirty, .. } = st.mode {
                    st.mode = FacetOpenMode::Open {
                        flags,
                        dirty,
                        staged_tmp: false,
                    };
                }
                drop(st);
            } else {
                let stat = self
                    .svc
                    .store
                    .rename_path(&path, &target_path, None)
                    .await
                    .map_err(Error::from)?;
                let qid = if is_dir {
                    self.svc.qid_dir(&target_path, stat.version)
                } else {
                    self.svc.qid_file(&target_path, stat.version)
                };
                self.set_qid(qid);
                let mut st = self.state.lock().await;
                st.path = target_path;
                drop(st);
            }
        }
        Ok(())
    }

    async fn readdir(&self) -> F9Result<Vec<Stat>> {
        let (dir_path, is_dir, mode_snap) = {
            let st = self.state.lock().await;
            (st.path.clone(), st.is_dir, st.mode)
        };
        if !is_dir {
            return Err(Error::not_dir("readdir requires a directory fid"));
        }
        if matches!(mode_snap, FacetOpenMode::Closed) {
            return Err(Error::invalid("directory fid is not open"));
        }

        let norm_dir = normalize_dir_path(&dir_path).map_err(Error::from)?;
        let prefix = if norm_dir.is_empty() {
            String::new()
        } else {
            format!("{norm_dir}/")
        };
        let mut child_dirs = BTreeSet::new();
        let mut file_names = BTreeSet::new();

        self.svc
            .store
            .with_state(|st| {
                let cat = st.mem_state.catalog();
                for (path, entry) in &st.entries {
                    let Some(rest) = path.strip_prefix(&prefix) else {
                        continue;
                    };
                    let belongs = entry_belongs_to_facet(&entry.kind, self.svc.kind, path, &cat);
                    if let Some((seg, _)) = rest.split_once('/') {
                        if !seg.is_empty() && (self.svc.kind != FacetKind::Resources || belongs) {
                            child_dirs.insert(seg.to_owned());
                        }
                    } else if !rest.is_empty() && belongs {
                        file_names.insert(rest.to_owned());
                    }
                }
                if self.svc.kind != FacetKind::Resources {
                    for vdir in &st.virtual_dirs {
                        if let Some(rest) = vdir.strip_prefix(&prefix) {
                            let seg = rest.split_once('/').map_or(rest, |(a, _)| a);
                            if !seg.is_empty() {
                                child_dirs.insert(seg.to_owned());
                            }
                        }
                    }
                }
            })
            .await;

        let mut stats = Vec::new();
        for d in child_dirs {
            let full = join_rel(&norm_dir, &d);
            if let Ok(info) = self.svc.stat_in_facet(&full).await {
                let sec = u64::try_from(info.mtime_sec.max(0)).unwrap_or(0);
                stats.push(make_stat_ns(
                    &d,
                    self.svc.qid_dir(&full, info.version),
                    info.mode & 0o7777,
                    0,
                    true,
                    sec,
                    info.mtime_nsec,
                ));
            }
        }
        let mut seen = BTreeSet::new();
        for name in file_names {
            seen.insert(name.clone());
            let full = join_rel(&norm_dir, &name);
            if let Ok(info) = self.svc.stat_in_facet(&full).await {
                let sec = u64::try_from(info.mtime_sec.max(0)).unwrap_or(0);
                stats.push(make_stat_ns(
                    &name,
                    self.svc.qid_file(&full, info.version),
                    info.mode & 0o7777,
                    info.size,
                    false,
                    sec,
                    info.mtime_nsec,
                ));
            }
        }
        if self.svc.kind != FacetKind::Resources
            && !matches!(
                self.svc.kind,
                FacetKind::RecordsBody | FacetKind::RecordsFrontmatter
            )
        {
            for staged in self.svc.store.staging().list_dir(&norm_dir) {
                if !seen.contains(&staged.name) {
                    stats.push(staged);
                }
            }
        }
        stats.sort_by(|a, b| compare_paths(&a.name, &b.name));
        Ok(stats)
    }

    async fn mkdir(&self, name: &str, mode: u32) -> F9Result<Qid> {
        if self.svc.kind.is_read_only() {
            return Err(Error::read_only("resources mount is read-only"));
        }
        if !is_valid_component(name) || name == ".fs" {
            return Err(Error::invalid(format!("invalid directory `{name}`")));
        }
        let (dir_path, is_dir) = {
            let st = self.state.lock().await;
            (st.path.clone(), st.is_dir)
        };
        if !is_dir {
            return Err(Error::not_dir("mkdir requires a directory fid"));
        }
        let target = join_rel(&dir_path, name);
        let info = self
            .svc
            .store
            .mkdir(&target, mode & 0o777)
            .await
            .map_err(Error::from)?;
        Ok(self.svc.qid_dir(&target, info.version))
    }

    async fn unlink_at(&self, name: &str, is_dir_flag: bool) -> F9Result<()> {
        if self.svc.kind.is_read_only() {
            return Err(Error::read_only("resources mount is read-only"));
        }
        if !is_valid_component(name) || name == ".fs" {
            return Err(Error::invalid("invalid filename"));
        }
        let (dir_path, is_dir) = {
            let st = self.state.lock().await;
            (st.path.clone(), st.is_dir)
        };
        if !is_dir {
            return Err(Error::not_dir("unlink_at requires a directory fid"));
        }
        let target = join_rel(&dir_path, name);
        if self.svc.store.staging().remove(&target) {
            return Ok(());
        }
        let info = self.svc.stat_in_facet(&target).await?;
        if is_dir_flag && !info.is_dir {
            return Err(Error::not_dir(target));
        }
        if !is_dir_flag && info.is_dir {
            return Err(Error::is_dir(target));
        }
        self.svc
            .store
            .delete_path(&target, None, false)
            .await
            .map_err(Error::from)
    }

    async fn rename_at(&self, old_name: &str, new_dir: &dyn Fid, new_name: &str) -> F9Result<()> {
        if self.svc.kind.is_read_only() {
            return Err(Error::read_only("resources mount is read-only"));
        }
        let Some(target_dir) = new_dir.as_any().downcast_ref::<Self>() else {
            return Err(Error::cross_dev());
        };
        if !Arc::ptr_eq(&self.svc.store, &target_dir.svc.store) {
            return Err(Error::cross_dev());
        }
        if !is_valid_component(old_name)
            || !is_valid_component(new_name)
            || old_name == ".fs"
            || new_name == ".fs"
        {
            return Err(Error::invalid("invalid rename component"));
        }
        let (old_dir, old_is_dir) = {
            let st = self.state.lock().await;
            (st.path.clone(), st.is_dir)
        };
        let (dst_dir, dst_is_dir) = {
            let st = target_dir.state.lock().await;
            (st.path.clone(), st.is_dir)
        };
        if !old_is_dir || !dst_is_dir {
            return Err(Error::not_dir("rename_at requires directory fids"));
        }
        let old_path = join_rel(&old_dir, old_name);
        let new_path = join_rel(&dst_dir, new_name);
        if let Some(staged_bytes) = self.svc.store.staging().take(&old_path) {
            let _ = target_dir
                .svc
                .write_in_facet(&new_path, staged_bytes.to_vec())
                .await?;
            return Ok(());
        }
        self.svc
            .store
            .rename_path(&old_path, &new_path, None)
            .await
            .map_err(Error::from)?;
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

// ---------------------------------------------------------------------------
// DotFsBackend per Facet
// ---------------------------------------------------------------------------

struct FacetDotFsBackend {
    store: Arc<CollectionStore>,
    kind: FacetKind,
}

#[async_trait]
impl DotFsBackend for FacetDotFsBackend {
    fn capabilities(&self) -> DotFsCaps {
        match self.kind {
            FacetKind::RecordsSource | FacetKind::Files => DotFsCaps::full_sync(),
            FacetKind::RecordsBody | FacetKind::RecordsFrontmatter | FacetKind::Resources => {
                DotFsCaps::watchable_readonly()
            }
        }
    }

    fn event_log(&self) -> &Arc<EventLog> {
        self.store.raw_event_log()
    }

    async fn snapshot(&self) -> F9Result<(u64, Vec<IndexEntry>)> {
        let kind = self.kind;
        let (seq, out) = self
            .store
            .dotfs_snapshot_facet(
                kind != FacetKind::Resources,
                kind.record_facet(),
                |entry_kind, rel, cat| entry_belongs_to_facet(entry_kind, kind, rel, cat),
            )
            .await;
        Ok((seq, out))
    }

    async fn stat_entry(&self, path: &str) -> F9Result<Option<IndexEntry>> {
        let Some(mut entry) = self.store.dotfs_stat_entry(path).await else {
            return Ok(None);
        };
        if entry.entry_type == false9::dotfs::IndexEntryType::Dir {
            if self.kind == FacetKind::Resources {
                return Ok(None);
            }
            return Ok(Some(entry));
        }
        let rel = path.trim_matches('/');
        let belongs = self
            .store
            .with_state(|st| {
                let cat = st.mem_state.catalog();
                st.entries
                    .get(rel)
                    .is_some_and(|e| entry_belongs_to_facet(&e.kind, self.kind, rel, &cat))
            })
            .await;
        if !belongs {
            return Ok(None);
        }
        if let Some(facet) = self.kind.record_facet()
            && facet != RecordFacet::Source
            && let Ok(stat) = self.store.stat_record_facet(rel, facet).await
        {
            entry.length = stat.size;
            entry.hash = stat.b3;
        }
        Ok(Some(entry))
    }

    fn accepts_path(&self, path: &str, is_dir: bool) -> bool {
        let rel = path.trim_matches('/');
        if rel.is_empty() {
            return is_dir;
        }
        let matches_record = std::path::Path::new(rel).extension().is_some_and(|ext| {
            ext.eq_ignore_ascii_case("md")
                || ext.eq_ignore_ascii_case("markdown")
                || ext.eq_ignore_ascii_case("base")
        });
        let matches_resource =
            rel == "mdbase.yaml" || rel.starts_with("_types/") || rel.starts_with("_contracts/");
        match self.kind {
            FacetKind::Resources => !is_dir && matches_resource,
            FacetKind::RecordsSource | FacetKind::RecordsBody | FacetKind::RecordsFrontmatter => {
                is_dir || (!matches_resource && matches_record)
            }
            FacetKind::Files => is_dir || (!matches_resource && !matches_record),
        }
    }

    async fn ctl_mkdir(&self, path: &str, base: Base, dev: Option<&str>) -> CtlReply {
        if self.kind.is_read_only() {
            return CtlReply::Denied("mount layer is read-only".to_owned());
        }
        self.store.dotfs_ctl_mkdir(path, base, dev).await
    }

    async fn ctl_rm(&self, path: &str, base: Base, dev: Option<&str>) -> CtlReply {
        if self.kind.is_read_only() {
            return CtlReply::Denied("mount layer is read-only".to_owned());
        }
        self.store.dotfs_ctl_rm(path, base, dev).await
    }

    async fn ctl_rmtree(&self, path: &str, base: Base, dev: Option<&str>) -> CtlReply {
        if self.kind.is_read_only() {
            return CtlReply::Denied("mount layer is read-only".to_owned());
        }
        self.store.dotfs_ctl_rmtree(path, base, dev).await
    }

    async fn ctl_mv(
        &self,
        src: &str,
        dst: &str,
        base: Base,
        to_base: Base,
        dev: Option<&str>,
    ) -> CtlReply {
        if self.kind.is_read_only() {
            return CtlReply::Denied("mount layer is read-only".to_owned());
        }
        self.store.dotfs_ctl_mv(src, dst, base, to_base, dev).await
    }

    async fn ctl_cp(&self, src: &str, dst: &str, to_base: Base, dev: Option<&str>) -> CtlReply {
        if self.kind.is_read_only() {
            return CtlReply::Denied("mount layer is read-only".to_owned());
        }
        self.store.dotfs_ctl_cp(src, dst, to_base, dev).await
    }

    async fn ctl_flags(&self, path: &str, flags: Flags, dev: Option<&str>) -> CtlReply {
        if self.kind.is_read_only() {
            return CtlReply::Denied("mount layer is read-only".to_owned());
        }
        self.store.dotfs_ctl_flags(path, flags, dev).await
    }

    async fn ctl_commit_bytes(
        &self,
        data: Bytes,
        hash: String,
        path: &str,
        base: u64,
        mtime: i64,
        mode: u32,
        dev: Option<&str>,
    ) -> CtlReply {
        if self.kind.is_read_only() {
            return CtlReply::Denied("mount layer is read-only".to_owned());
        }
        self.store
            .dotfs_ctl_commit_bytes(data, hash, path, base, mtime, mode, dev)
            .await
    }

    async fn ctl_lookup_hash(&self, hash: &str) -> Option<Bytes> {
        self.store.ctl_lookup_hash(hash).await
    }
}

fn make_stat(name: &str, qid: Qid, perm: u32, size: u64, is_dir: bool, sec: u64) -> Stat {
    let mut stat = Stat::new(name, qid, perm, size);
    stat.atime_sec = sec;
    stat.mtime_sec = sec;
    stat.ctime_sec = sec;
    stat.nlink = if is_dir { 2 } else { 1 };
    "mdbase".clone_into(&mut stat.uname);
    "mdbase".clone_into(&mut stat.gname);
    "mdbase".clone_into(&mut stat.muid);
    stat
}

fn make_stat_ns(
    name: &str,
    qid: Qid,
    perm: u32,
    size: u64,
    is_dir: bool,
    sec: u64,
    nsec: u64,
) -> Stat {
    let mut stat = make_stat(name, qid, perm, size, is_dir, sec);
    stat.mtime_nsec = nsec;
    stat.ctime_nsec = nsec;
    stat
}

fn join_rel(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_owned()
    } else {
        format!("{dir}/{name}")
    }
}

fn rel_parent(rel: &str) -> &str {
    rel.rsplit_once('/').map_or("", |(p, _)| p)
}

fn low32(v: u64) -> u32 {
    u32::try_from(v & u64::from(u32::MAX)).unwrap_or(0)
}

fn now_epoch_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
