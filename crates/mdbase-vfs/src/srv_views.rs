//! `/srv/views`: Saved-view execution server for `obsidian.base` (`.base`) and
//! `mdbase.view` records with `@over` composability, editable `@table.md`, and
//! invertible grouped directories.

use std::any::Any;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, PoisonError, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::Bytes;
use false9::dotfs::{
    DotFsBackend, DotFsCaps, DotFsService, EventLog, EventRecord, Flags, IndexEntry,
    IndexEntryType, b3_hash, compare_paths,
};
use false9::{
    DMDIR, Error, Fid, Namespace, OpenFlags, Qid, Result as F9Result, Service, Stat, StatChanges,
    StatFs, SubtreeService, is_valid_component, qid_path, validate_open_dir,
};
use mdbase_connect_client::types::{B16, B32};
use mdbn_core::doc::Document as CoreDocument;
use mdbn_core::intent::OpClock;
use mdbn_core::query::{
    FieldRef, Query, QueryEnv, Selection, compile as compile_query, execute as execute_query,
};
use mdbn_core::state::{MemState, StateView as _};
use mdbn_core::value::{Map as CoreMap, Value as CoreValue};
use mdbn_core::views::bases::{
    AdmittedBasesView, BASES_CONTRACT, BaseFields, BaseRecord, BaseView, BasesDisplayCell,
    BasesLinkMemo, BasesLinks, BasesTimezone, Bindings, CapturedClock, CapturedFile,
    CapturedFileBindings, FileTimeAvailability, NullOrder, OrderingCapture, PropertySelector,
    RuntimeValue, StringOrder, TypedSortRow, WorkBudget, capture_source_tags, classify_base_record,
    order_typed_rows,
};
use serde_json::{Map as JsonMap, Value as JsonValue};
use tokio::sync::{Mutex, RwLock};
use tokio::task::JoinHandle;

use crate::provenance::{PortalHub, PortalScope};
use crate::srv_mdbase::{FacetKind, MdbaseFacetService};
use crate::srv_query::{
    TableColumn, TableRowData, commit_markdown_table_edit, create_grouped_record,
    encode_group_segment, move_record_across_groups, parse_markdown_table, render_markdown_table,
};
use crate::store::{
    CollectionStore, RawEntryKind, core_map_to_json, core_value_to_json, to_dotfs_path,
};

const VIEWS_NS: &str = "mdbase-views-srv";
const VIEWS_DOTFS_NS: &str = "mdbase-views-dotfs";
const MAX_VIEW_FILE_SIZE: u64 = 16 * 1024 * 1024;
const DEFAULT_BASE_ORDER_COLS: usize = 6;

type ViewsTreeCacheEntry = (Option<Vec<String>>, Arc<ViewsTreeService>);

/// `/srv/views` Plan 9 saved-view service (`obsidian.base` and `mdbase.view`).
pub struct ViewsService {
    store: Arc<CollectionStore>,
    ns: RwLock<Option<Weak<Namespace>>>,
    portal_hub: Arc<PortalHub>,
    trees: Arc<Mutex<Vec<ViewsTreeCacheEntry>>>,
}

impl ViewsService {
    /// Construct `/srv/views` bound to `store` and `portal_hub`.
    #[must_use]
    pub fn new(store: Arc<CollectionStore>, portal_hub: Arc<PortalHub>) -> Arc<Self> {
        Arc::new(Self {
            store,
            ns: RwLock::new(None),
            portal_hub,
            trees: Arc::new(Mutex::new(Vec::new())),
        })
    }

    /// Bind parent [`Namespace`] so `@over/<mount_path>/@@` resolves live services.
    pub async fn set_namespace(&self, ns: &Arc<Namespace>) {
        *self.ns.write().await = Some(Arc::downgrade(ns));
    }

    async fn resolve_over(&self, segments: Option<&[String]>) -> F9Result<Arc<dyn Service>> {
        let Some(segs) = segments else {
            return Ok(MdbaseFacetService::new(
                Arc::clone(&self.store),
                Arc::clone(&self.portal_hub),
                FacetKind::RecordsSource,
            ));
        };
        if segs.is_empty() {
            return Err(Error::invalid("empty @over mount path"));
        }
        let joined = segs.join("/");
        let ns_opt = self.ns.read().await.as_ref().and_then(Weak::upgrade);
        if let Some(ns) = ns_opt
            && let Some(resolved) =
                crate::resolve_valid_over_target(&ns, &format!("/{joined}")).await
        {
            return Ok(resolved);
        }
        if joined.ends_with("records/body") {
            return Ok(MdbaseFacetService::new(
                Arc::clone(&self.store),
                Arc::clone(&self.portal_hub),
                FacetKind::RecordsBody,
            ));
        }
        if joined.ends_with("records/source") || joined == "raw" {
            return Ok(MdbaseFacetService::new(
                Arc::clone(&self.store),
                Arc::clone(&self.portal_hub),
                FacetKind::RecordsSource,
            ));
        }
        Err(Error::not_found(format!("cannot resolve @over/{joined}")))
    }

    async fn build_tree(&self, over_segments: Option<&[String]>) -> F9Result<Arc<dyn Service>> {
        let key = over_segments.map(<[String]>::to_vec);
        let cached = {
            let guard = self.trees.lock().await;
            guard
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, tree)| Arc::clone(tree))
        };
        if let Some(tree) = cached {
            tree.ensure_fresh(false).await?;
            return Ok(tree.into_shared_service());
        }

        let over = self.resolve_over(over_segments).await?;
        let tree = ViewsTreeService::new(&self.store, over, Arc::clone(&self.portal_hub));
        tree.ensure_fresh(false).await?;
        let out = {
            let mut guard = self.trees.lock().await;
            if let Some((_, existing)) = guard.iter().find(|(k, _)| *k == key) {
                Arc::clone(existing)
            } else {
                if guard.len() >= 64 {
                    let _ = guard.remove(0);
                }
                guard.push((key, Arc::clone(&tree)));
                tree
            }
        };
        Ok(out.into_shared_service())
    }
}

#[async_trait]
impl Service for ViewsService {
    async fn attach(
        &self,
        aname: &str,
        uname: &str,
        n_uname: Option<u32>,
    ) -> F9Result<Arc<dyn Fid>> {
        let trimmed = aname.trim().trim_matches('/');
        if trimmed.is_empty() {
            let tree = self.build_tree(None).await?;
            return tree.attach("", uname, n_uname).await;
        }
        let parts: Vec<String> = trimmed.split('/').map(ToOwned::to_owned).collect();
        if let Some(res) = self.bind_target("", &parts).await {
            return res?.attach("", uname, n_uname).await;
        }
        let tree = self.build_tree(None).await?;
        tree.attach(trimmed, uname, n_uname).await
    }

    async fn statfs(&self) -> F9Result<StatFs> {
        Ok(StatFs::default())
    }

    async fn bind_target(
        &self,
        _aname: &str,
        subpath: &[String],
    ) -> Option<F9Result<Arc<dyn Service>>> {
        if subpath.first().is_some_and(|s| s == "@over") {
            let rest = subpath.get(1..).unwrap_or(&[]);
            let Some(seal_pos) = rest.iter().position(|s| s == "@@") else {
                return Some(Err(Error::invalid("@over in /srv/views requires `@@`")));
            };
            let over_segs = rest.get(..seal_pos).unwrap_or(&[]);
            let tail = rest.get(seal_pos.saturating_add(1)..).unwrap_or(&[]);
            let tree = match self.build_tree(Some(over_segs)).await {
                Ok(t) => t,
                Err(e) => return Some(Err(e)),
            };
            let wrapped = if tail.is_empty() {
                tree
            } else {
                Arc::new(SubtreeService::new(tree, String::new(), tail.to_vec()))
            };
            return Some(Ok(wrapped));
        }

        let tree = match self.build_tree(None).await {
            Ok(t) => t,
            Err(e) => return Some(Err(e)),
        };
        if subpath.is_empty() {
            Some(Ok(tree))
        } else {
            Some(Ok(Arc::new(SubtreeService::new(
                tree,
                String::new(),
                subpath.to_vec(),
            ))))
        }
    }
}

// ---------------------------------------------------------------------------
// Saved View Execution + Snapshot Tree
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct ExecutedView {
    dir_path: String,
    group_field: Option<Vec<String>>,
    table_cols: Vec<TableColumn>,
    table_rows: Vec<TableRowData>,
    table_md_bytes: Bytes,
    view_json_bytes: Bytes,
    grouped_files: Vec<(Vec<String>, String, String, u64, i64)>,
}

#[derive(Clone)]
enum ViewNodeEntry {
    NavDir,
    ViewRoot {
        has_group: bool,
    },
    GroupDir {
        view_dir: String,
        group_field: Option<Vec<String>>,
        group_value: CoreValue,
    },
    ViewJson {
        bytes: Bytes,
    },
    TableMd {
        cols: Vec<TableColumn>,
        rows: Vec<TableRowData>,
        bytes: Bytes,
    },
    RecordFile {
        view_dir: String,
        raw_path: String,
        size: u64,
        mtime: i64,
    },
}

struct ViewsSnapshot {
    initialized: bool,
    nodes: BTreeMap<String, ViewNodeEntry>,
    versions: BTreeMap<String, u64>,
    extra_groups: BTreeSet<(String, String)>,
}

impl Default for ViewsSnapshot {
    fn default() -> Self {
        let mut versions = BTreeMap::new();
        versions.insert(String::new(), 1);
        Self {
            initialized: false,
            nodes: BTreeMap::new(),
            versions,
            extra_groups: BTreeSet::new(),
        }
    }
}

struct ViewsTreeService {
    store: Arc<CollectionStore>,
    over_service: Arc<dyn Service>,
    portal_hub: Arc<PortalHub>,
    event_log: Arc<EventLog>,
    snapshot: Mutex<ViewsSnapshot>,
    refresh_lock: Mutex<()>,
    dirty: AtomicBool,
    last_store_seq: AtomicU64,
    watcher_task: StdMutex<Option<JoinHandle<()>>>,
}

impl Drop for ViewsTreeService {
    fn drop(&mut self) {
        let handle = self
            .watcher_task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(h) = handle {
            h.abort();
        }
    }
}

impl ViewsTreeService {
    fn new(
        store: &Arc<CollectionStore>,
        over_service: Arc<dyn Service>,
        portal_hub: Arc<PortalHub>,
    ) -> Arc<Self> {
        let svc = Arc::new(Self {
            store: Arc::clone(store),
            over_service,
            portal_hub,
            event_log: Arc::new(EventLog::new(16_384)),
            snapshot: Mutex::new(ViewsSnapshot::default()),
            refresh_lock: Mutex::new(()),
            dirty: AtomicBool::new(true),
            last_store_seq: AtomicU64::new(0),
            watcher_task: StdMutex::new(None),
        });
        if tokio::runtime::Handle::try_current().is_ok() {
            let mut rx = store.subscribe_changes();
            let weak = Arc::downgrade(&svc);
            let task = tokio::spawn(async move {
                while let Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) =
                    rx.recv().await
                {
                    if let Some(strong) = weak.upgrade() {
                        strong.dirty.store(true, Ordering::Release);
                        let _ = strong.ensure_fresh(true).await;
                    } else {
                        break;
                    }
                }
            });
            *svc.watcher_task
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(task);
        }
        svc
    }

    fn into_shared_service(self: Arc<Self>) -> Arc<dyn Service> {
        Arc::new(SharedViewsTree(self))
    }

    fn qid_for(&self, rel: &str, is_dir: bool, ver: u64) -> Qid {
        let _ = self;
        let path = qid_path(
            VIEWS_NS,
            &format!("{}:{rel}", if is_dir { "d" } else { "f" }),
        );
        if is_dir {
            Qid::dir(path, low32(ver))
        } else {
            Qid::file(path, low32(ver))
        }
    }

    async fn ensure_fresh(&self, force: bool) -> F9Result<()> {
        let cur_seq = self.store.raw_event_log().current_seq();
        if !force
            && !self.dirty.load(Ordering::Acquire)
            && self.last_store_seq.load(Ordering::Acquire) == cur_seq
            && self.snapshot.lock().await.initialized
        {
            return Ok(());
        }
        let _guard = self.refresh_lock.lock().await;
        let target_seq = self.store.raw_event_log().current_seq();
        if !force
            && !self.dirty.load(Ordering::Acquire)
            && self.last_store_seq.load(Ordering::Acquire) == target_seq
            && self.snapshot.lock().await.initialized
        {
            return Ok(());
        }
        let over_sizes = collect_over_sizes(self.over_service.as_ref())
            .await
            .unwrap_or_default();
        let views = self
            .store
            .with_state(|st| evaluate_all_views(&st.mem_state, &st.entries, &over_sizes))
            .await;

        let mut snap = self.snapshot.lock().await;
        let emit_events = snap.initialized;
        let extra_groups = snap.extra_groups.clone();
        let next_nodes = build_views_nodes(views, &extra_groups);
        let old_nodes = snap.nodes.clone();

        for p in old_nodes.keys() {
            if !next_nodes.contains_key(p) && emit_events {
                let _ = self.event_log.push_with(|seq| EventRecord::Del {
                    seq,
                    path: to_dotfs_path(p),
                    dev: None,
                });
                snap.versions.remove(p);
            }
        }
        for (p, node) in &next_nodes {
            let old_ver = snap.versions.get(p).copied().unwrap_or(0);
            if (old_ver == 0 || !old_nodes.contains_key(p)) && emit_events {
                let idx_entry = view_node_to_index_entry(p, node, old_ver.max(1));
                let seq = self.event_log.push_with(|seq| {
                    let mut e = idx_entry.clone();
                    e.version = seq;
                    EventRecord::Put {
                        seq,
                        entry: e,
                        dev: None,
                    }
                });
                snap.versions.insert(p.clone(), seq);
            } else {
                snap.versions.entry(p.clone()).or_insert(1);
            }
        }
        snap.nodes = next_nodes;
        snap.initialized = true;
        self.last_store_seq.store(target_seq, Ordering::Release);
        self.dirty.store(false, Ordering::Release);
        drop(snap);
        Ok(())
    }
}

fn build_views_nodes(
    views: Vec<ExecutedView>,
    extra_groups: &BTreeSet<(String, String)>,
) -> BTreeMap<String, ViewNodeEntry> {
    let mut nodes = BTreeMap::new();
    nodes.insert(String::new(), ViewNodeEntry::NavDir);

    for v in views {
        ensure_nav_dirs(&mut nodes, rel_parent(&v.dir_path));
        nodes.insert(
            v.dir_path.clone(),
            ViewNodeEntry::ViewRoot {
                has_group: v.group_field.is_some(),
            },
        );
        nodes.insert(
            join_rel(&v.dir_path, "@view.json"),
            ViewNodeEntry::ViewJson {
                bytes: v.view_json_bytes,
            },
        );
        nodes.insert(
            join_rel(&v.dir_path, "@table.md"),
            ViewNodeEntry::TableMd {
                cols: v.table_cols,
                rows: v.table_rows,
                bytes: v.table_md_bytes,
            },
        );

        for (vd, seg) in extra_groups {
            if *vd == v.dir_path {
                nodes.entry(join_rel(&v.dir_path, seg)).or_insert_with(|| {
                    ViewNodeEntry::GroupDir {
                        view_dir: v.dir_path.clone(),
                        group_field: v.group_field.clone(),
                        group_value: crate::srv_query::decode_group_segment(seg),
                    }
                });
            }
        }

        for (group_segs, raw_path, gval_str, size, mtime) in v.grouped_files {
            if group_segs.is_empty() {
                let leaf = disambiguate_leaf(
                    &nodes,
                    &v.dir_path,
                    raw_path.rsplit('/').next().unwrap_or(&raw_path),
                );
                nodes.insert(
                    join_rel(&v.dir_path, &leaf),
                    ViewNodeEntry::RecordFile {
                        view_dir: v.dir_path.clone(),
                        raw_path,
                        size,
                        mtime,
                    },
                );
            } else {
                let seg = group_segs.first().cloned().unwrap_or_default();
                let group_dir = join_rel(&v.dir_path, &seg);
                let gval = crate::srv_query::decode_group_segment(&gval_str);
                nodes
                    .entry(group_dir.clone())
                    .or_insert_with(|| ViewNodeEntry::GroupDir {
                        view_dir: v.dir_path.clone(),
                        group_field: v.group_field.clone(),
                        group_value: gval,
                    });
                let leaf = disambiguate_leaf(
                    &nodes,
                    &group_dir,
                    raw_path.rsplit('/').next().unwrap_or(&raw_path),
                );
                nodes.insert(
                    join_rel(&group_dir, &leaf),
                    ViewNodeEntry::RecordFile {
                        view_dir: v.dir_path.clone(),
                        raw_path,
                        size,
                        mtime,
                    },
                );
            }
        }
    }
    nodes
}

fn ensure_nav_dirs(nodes: &mut BTreeMap<String, ViewNodeEntry>, dir: &str) {
    let mut cur = dir;
    while !cur.is_empty() {
        nodes.entry(cur.to_owned()).or_insert(ViewNodeEntry::NavDir);
        cur = rel_parent(cur);
    }
}

fn disambiguate_leaf(nodes: &BTreeMap<String, ViewNodeEntry>, dir_rel: &str, leaf: &str) -> String {
    let first = join_rel(dir_rel, leaf);
    if !nodes.contains_key(&first) {
        return leaf.to_owned();
    }
    for n in 2_usize..=1000 {
        let cand = if let Some((s, e)) = leaf.rsplit_once('.') {
            format!("{s}-{n}.{e}")
        } else {
            format!("{leaf}-{n}")
        };
        if !nodes.contains_key(&join_rel(dir_rel, &cand)) {
            return cand;
        }
    }
    leaf.to_owned()
}

// ---------------------------------------------------------------------------
// Discovery + Execution for `mdbase.view` and `obsidian.base`
// ---------------------------------------------------------------------------

fn evaluate_all_views(
    mem: &MemState,
    entries: &BTreeMap<String, crate::store::RawEntry>,
    over_sizes: &BTreeMap<String, (u64, i64)>,
) -> Vec<ExecutedView> {
    let catalog = mem.catalog();
    let now_ms = i64::try_from(now_epoch_ms()).unwrap_or(i64::MAX);
    let env =
        QueryEnv::capture(now_ms, None, &catalog, None, || "UTC".to_owned()).unwrap_or_else(|_| {
            QueryEnv {
                now_ms,
                tz: "UTC".to_owned(),
                today: "1970-01-01".to_owned(),
            }
        });
    let op_clock = env.op_clock();
    let mut out = Vec::new();
    let mut seen_dirs = BTreeSet::new();

    for (path, entry) in entries {
        let is_base_ext = is_base_path(path);
        let src_owned: String = match &entry.kind {
            RawEntryKind::Record { source, .. } => source.as_ref().to_owned(),
            RawEntryKind::Resource { source } if is_base_ext => source.as_ref().to_owned(),
            RawEntryKind::File {
                inline_bytes: Some(b),
                ..
            } if is_base_ext => String::from_utf8_lossy(b).into_owned(),
            _ => continue,
        };
        let parsed_doc = parse_yaml_or_md_doc(path, &src_owned);
        let mut budget = WorkBudget::new();
        let classified_opt = if matches!(entry.kind, RawEntryKind::Record { .. }) {
            let doc_strict = CoreDocument::parse_at(path, &src_owned);
            let mut b2 = WorkBudget::new();
            match classify_base_record(&catalog, path, &doc_strict, &op_clock, &mut b2) {
                Ok(BaseRecord::Base(db)) => {
                    let stem = strip_view_ext(path);
                    for (vi, bv) in db.views.iter().enumerate() {
                        let slug = sanitize_slug(bv.name, vi);
                        let dir_path = join_rel(&stem, &slug);
                        if seen_dirs.insert(dir_path.clone())
                            && let Some(ev) = execute_base_view(
                                mem,
                                entries,
                                over_sizes,
                                &dir_path,
                                path,
                                &db.fields,
                                bv,
                                &mut budget,
                            )
                        {
                            out.push(ev);
                        }
                    }
                    true
                }
                _ => false,
            }
        } else {
            false
        };

        if !classified_opt && is_base_ext {
            collect_standalone_base_views(
                mem,
                entries,
                over_sizes,
                path,
                &parsed_doc,
                &mut seen_dirs,
                &mut out,
            );
            continue;
        }

        if !classified_opt && is_mdbase_view_record(&catalog, path, &parsed_doc, &op_clock) {
            let dir_path = strip_view_ext(path);
            if seen_dirs.insert(dir_path.clone())
                && let Some(ev) = execute_mdbase_view(
                    mem,
                    entries,
                    over_sizes,
                    &dir_path,
                    path,
                    &parsed_doc,
                    &env,
                )
            {
                out.push(ev);
            }
        }
    }

    out
}

fn is_base_path(path: &str) -> bool {
    std::path::Path::new(path)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("base"))
}

fn parse_yaml_or_md_doc(path: &str, src: &str) -> CoreDocument {
    if is_base_path(path) || src.trim_start().starts_with("---") {
        CoreDocument::parse_at(path, src)
    } else {
        let wrapped = format!("---\n{src}\n---\n");
        CoreDocument::parse_at(path, &wrapped)
    }
}

fn strip_view_ext(path: &str) -> String {
    path.strip_suffix(".view.md").map_or_else(
        || {
            path.strip_suffix(".base").map_or_else(
                || path.strip_suffix(".md").unwrap_or(path).to_owned(),
                ToOwned::to_owned,
            )
        },
        ToOwned::to_owned,
    )
}

fn sanitize_slug(name: Option<&str>, index: usize) -> String {
    let raw = name.unwrap_or("").trim();
    if raw.is_empty() {
        return format!("view-{index}");
    }
    let clean: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = clean.trim_matches('-');
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        format!("view-{index}")
    } else {
        trimmed.to_owned()
    }
}

fn collect_standalone_base_views(
    mem: &MemState,
    entries: &BTreeMap<String, crate::store::RawEntry>,
    over_sizes: &BTreeMap<String, (u64, i64)>,
    source_path: &str,
    doc: &CoreDocument,
    seen_dirs: &mut BTreeSet<String>,
    out: &mut Vec<ExecutedView>,
) {
    let fm = doc.frontmatter();
    let Some(views_val) = fm.get("views") else {
        return;
    };
    let Some(views_list) = views_val.as_list() else {
        return;
    };
    let fields = BaseFields {
        filters: fm.get("filters"),
        formulas: fm.get("formulas"),
        properties: fm.get("properties"),
        views: views_val,
    };
    let stem = strip_view_ext(source_path);
    let mut budget = WorkBudget::new();
    for (idx, item) in views_list.iter().enumerate() {
        let Some(raw) = item.as_map() else {
            continue;
        };
        let vtype = raw
            .get("type")
            .and_then(CoreValue::as_str)
            .unwrap_or("table");
        let name = raw.get("name").and_then(CoreValue::as_str);
        let bv = BaseView {
            index: u32::try_from(idx).unwrap_or(0),
            view_type: vtype,
            name,
            raw,
        };
        let slug = sanitize_slug(name, idx);
        let dir_path = join_rel(&stem, &slug);
        if seen_dirs.insert(dir_path.clone())
            && let Some(ev) = execute_base_view(
                mem,
                entries,
                over_sizes,
                &dir_path,
                source_path,
                &fields,
                &bv,
                &mut budget,
            )
        {
            out.push(ev);
        }
    }
}

fn is_mdbase_view_record(
    catalog: &mdbn_core::types::Catalog,
    path: &str,
    doc: &CoreDocument,
    clock: &OpClock,
) -> bool {
    let fm = doc.frontmatter();
    if !matches!(fm.get("query"), Some(CoreValue::Map(_))) {
        return false;
    }
    let m = catalog.membership_at(path, fm, Some(clock));
    let has_contract = catalog
        .implementations()
        .iter()
        .any(|imp| imp.contract == "mdbase.view" && m.types.iter().any(|t| t == &imp.type_name));
    if has_contract {
        return true;
    }
    m.types.iter().any(|t| t == "view") || path.ends_with(".view.md") || path.starts_with("_views/")
}

fn execute_mdbase_view(
    mem: &MemState,
    entries: &BTreeMap<String, crate::store::RawEntry>,
    over_sizes: &BTreeMap<String, (u64, i64)>,
    dir_path: &str,
    source_path: &str,
    doc: &CoreDocument,
    env: &QueryEnv,
) -> Option<ExecutedView> {
    let q_val = doc.frontmatter().get("query")?;
    let query = Query::from_value(q_val).ok()?;
    let catalog = mem.catalog();
    let plan = compile_query(&query, &catalog).ok()?;
    let page = execute_query(&plan, mem, env).ok()?;

    let group_term = query.group_by.first();
    let group_field = group_term.and_then(|t| match &t.field {
        FieldRef::Effective(p) | FieldRef::Persisted(p) => Some(p.clone()),
        _ => None,
    });

    let cols = build_mdbase_view_columns(&query, entries, mem, &page.ids);
    let mut table_rows = Vec::with_capacity(page.ids.len());
    let mut grouped_files = Vec::with_capacity(page.ids.len());
    let mut json_rows = Vec::with_capacity(page.ids.len());

    for (idx, cid) in page.ids.iter().enumerate() {
        let Some(rec) = mem.record(cid) else {
            continue;
        };
        let rdoc = CoreDocument::parse_at(&rec.path, &*rec.source);
        let fm = rdoc.frontmatter();
        let types = catalog.membership(&rec.path, fm).types;
        let vals = catalog.record_values(&rec.path, &types, fm);
        let eff = catalog.effective_frontmatter(&types, &vals);
        let Some((remote_id, rev, mtime_default)) = record_entry_meta(entries, &rec.path) else {
            continue;
        };
        let (size, mtime) = over_sizes
            .get(&rec.path)
            .copied()
            .unwrap_or_else(|| (u64::try_from(rec.source.len()).unwrap_or(0), mtime_default));

        let sel_map = page.values.get(idx).cloned().unwrap_or_default();
        let cells = collect_mdbase_cells(&query, &cols, &rec.path, &eff, &sel_map);
        table_rows.push(TableRowData {
            rec_id: remote_id,
            revision: rev,
            path: rec.path.clone(),
            source: (*rec.source).to_owned(),
            cells,
        });

        let g_segs = if let Some(gt) = group_term {
            let gval = match &gt.field {
                FieldRef::Effective(p) => lookup_nested_core(&eff, p),
                FieldRef::Persisted(p) => lookup_nested_core(&vals, p),
                FieldRef::Path => Some(CoreValue::Text(rec.path.clone())),
                _ => None,
            }
            .unwrap_or(CoreValue::Null);
            let seg = encode_group_segment(&gval);
            (vec![seg.clone()], seg)
        } else {
            (Vec::new(), String::new())
        };
        grouped_files.push((g_segs.0, rec.path.clone(), g_segs.1, size, mtime));

        let mut jrow = JsonMap::new();
        jrow.insert(
            "id".to_owned(),
            JsonValue::String(mdbn_core::ids::Uuid(remote_id.0).to_string()),
        );
        jrow.insert("path".to_owned(), JsonValue::String(rec.path));
        jrow.insert("values".to_owned(), core_map_to_json(&eff));
        json_rows.push(JsonValue::Object(jrow));
    }

    let md = render_markdown_table(&cols, &table_rows);
    let view_json = serialize_view_json(
        "mdbase.view",
        source_path,
        dir_path,
        "view",
        &cols,
        json_rows,
    );
    Some(ExecutedView {
        dir_path: dir_path.to_owned(),
        group_field,
        table_cols: cols,
        table_rows,
        table_md_bytes: Bytes::from(md.into_bytes()),
        view_json_bytes: Bytes::from(view_json),
        grouped_files,
    })
}

fn build_mdbase_view_columns(
    query: &Query,
    _entries: &BTreeMap<String, crate::store::RawEntry>,
    mem: &MemState,
    ids: &[mdbn_core::ids::RecordId],
) -> Vec<TableColumn> {
    let mut cols = vec![TableColumn {
        header: "path".to_owned(),
        writable_path: None,
    }];
    if !query.select.is_empty() {
        for s in &query.select {
            match s {
                Selection::Field(f) => cols.push(TableColumn {
                    header: format_field_ref(f),
                    writable_path: match f {
                        FieldRef::Effective(p) | FieldRef::Persisted(p) => Some(p.clone()),
                        _ => None,
                    },
                }),
                Selection::Expr { name, .. } => cols.push(TableColumn {
                    header: name.clone(),
                    writable_path: None,
                }),
            }
        }
        return cols;
    }
    let catalog = mem.catalog();
    let mut keys = BTreeSet::new();
    for id in ids {
        if let Some(rec) = mem.record(id) {
            let doc = CoreDocument::parse_at(&rec.path, &*rec.source);
            let types = catalog.membership(&rec.path, doc.frontmatter()).types;
            let vals = catalog.record_values(&rec.path, &types, doc.frontmatter());
            let eff = catalog.effective_frontmatter(&types, &vals);
            for (k, _) in eff.iter() {
                keys.insert(k.to_owned());
            }
        }
    }
    for k in keys.into_iter().take(DEFAULT_BASE_ORDER_COLS) {
        cols.push(TableColumn {
            header: k.clone(),
            writable_path: Some(vec![k]),
        });
    }
    cols
}

fn collect_mdbase_cells(
    query: &Query,
    cols: &[TableColumn],
    path: &str,
    eff: &CoreMap,
    sel_map: &CoreMap,
) -> Vec<CoreValue> {
    let mut cells = Vec::with_capacity(cols.len());
    cells.push(CoreValue::Text(path.to_owned()));
    for c in cols.iter().skip(1) {
        let v = if !query.select.is_empty() {
            sel_map.get(&c.header).cloned().unwrap_or(CoreValue::Null)
        } else if let Some(ref wp) = c.writable_path {
            lookup_nested_core(eff, wp).unwrap_or(CoreValue::Null)
        } else {
            CoreValue::Null
        };
        cells.push(v);
    }
    cells
}

#[allow(clippy::too_many_arguments)]
fn execute_base_view(
    mem: &MemState,
    entries: &BTreeMap<String, crate::store::RawEntry>,
    over_sizes: &BTreeMap<String, (u64, i64)>,
    dir_path: &str,
    source_path: &str,
    fields: &BaseFields<'_>,
    view: &BaseView<'_>,
    budget: &mut WorkBudget,
) -> Option<ExecutedView> {
    let _ = BASES_CONTRACT;
    let synthesized_map;
    let effective_raw = if view.raw.get("order").is_some() {
        view.raw
    } else {
        synthesized_map = synthesize_base_order(fields, view.raw, mem);
        &synthesized_map
    };
    let effective_view = BaseView {
        index: view.index,
        view_type: view.view_type,
        name: view.name,
        raw: effective_raw,
    };
    let times = FileTimeAvailability {
        created: false,
        modified: true,
        tags: true,
    };
    let admitted = AdmittedBasesView::compile(fields, &effective_view, times, budget).ok()?;
    let matched = collect_base_matches(mem, entries, source_path, &admitted);
    let ordered = order_base_indices(&matched, &admitted);
    let table_cols = build_base_columns(&admitted);
    let (table_rows, grouped_files, json_rows) = collect_base_rows(
        &matched,
        ordered,
        admitted
            .limit()
            .and_then(|l| usize::try_from(l).ok())
            .unwrap_or(usize::MAX),
        entries,
        over_sizes,
        &table_cols,
    );
    let group_field = effective_raw
        .get("groupBy")
        .and_then(|gv| {
            gv.as_str()
                .or_else(|| gv.get("property").and_then(CoreValue::as_str))
        })
        .and_then(|s| PropertySelector::parse(s).ok())
        .and_then(|sel| match sel {
            PropertySelector::Note(k) => Some(vec![k]),
            _ => None,
        });
    let md = render_markdown_table(&table_cols, &table_rows);
    let view_json = serialize_view_json(
        "obsidian.base",
        source_path,
        dir_path,
        view.view_type,
        &table_cols,
        json_rows,
    );
    Some(ExecutedView {
        dir_path: dir_path.to_owned(),
        group_field,
        table_cols,
        table_rows,
        table_md_bytes: Bytes::from(md.into_bytes()),
        view_json_bytes: Bytes::from(view_json),
        grouped_files,
    })
}

fn collect_base_matches(
    mem: &MemState,
    entries: &BTreeMap<String, crate::store::RawEntry>,
    source_path: &str,
    admitted: &AdmittedBasesView,
) -> Vec<(
    mdbn_core::state::StoredRecord,
    mdbn_core::views::bases::BasesProjectedRow,
)> {
    let link_memo = BasesLinkMemo::default();
    let bases_links = BasesLinks::new(mem, &link_memo);
    let now_ms = i64::try_from(now_epoch_ms()).unwrap_or(i64::MAX);
    let mut clock_budget = WorkBudget::new();
    let clock = BasesTimezone::capture("UTC", &mut clock_budget)
        .ok()
        .and_then(|z| CapturedClock::new(now_ms, z, &mut clock_budget).ok());
    let mut matched = Vec::new();
    for id in mem.record_ids() {
        let Some(rec) = mem.record(&id) else {
            continue;
        };
        if rec.path == source_path {
            continue;
        }
        let doc = CoreDocument::parse_at(&rec.path, &*rec.source);
        let mut row_budget = WorkBudget::new();
        let modified_ms = entries
            .get(&rec.path)
            .map_or(now_ms, |e| e.mtime_sec.saturating_mul(1000));
        let Ok(cap_file) = CapturedFile::new(
            &rec.path,
            Some(u64::try_from(rec.source.len()).unwrap_or(0)),
            None,
            Some(modified_ms),
            &mut row_budget,
        ) else {
            continue;
        };
        let tags = capture_source_tags(&doc, &mut row_budget).ok().flatten();
        let Ok(fb) = CapturedFileBindings::capture(&cap_file, tags.as_ref(), &mut row_budget)
        else {
            continue;
        };
        let mut bindings = Bindings::raw(doc.frontmatter())
            .with_file(fb)
            .with_links(bases_links);
        if let Some(c) = clock {
            bindings = bindings.with_clock(c);
        }
        if let Ok(Some(proj)) = admitted.project(bindings, &mut row_budget, &|| false) {
            matched.push((rec, proj));
        }
    }
    matched
}

fn order_base_indices(
    matched: &[(
        mdbn_core::state::StoredRecord,
        mdbn_core::views::bases::BasesProjectedRow,
    )],
    admitted: &AdmittedBasesView,
) -> Vec<usize> {
    let dirs = admitted.sort_directions();
    if dirs.is_empty() {
        return (0..matched.len()).collect();
    }
    let typed_rows: Vec<TypedSortRow<'_>> = matched
        .iter()
        .map(|(_, p)| TypedSortRow { keys: &p.sort })
        .collect();
    let mut sort_budget = WorkBudget::new();
    let cap = OrderingCapture {
        nulls: NullOrder::Last,
        strings: StringOrder::Utf16,
    };
    order_typed_rows(&typed_rows, &dirs, cap, &mut sort_budget)
        .unwrap_or_else(|_| (0..matched.len()).collect())
}

fn build_base_columns(admitted: &AdmittedBasesView) -> Vec<TableColumn> {
    let mut table_cols = vec![TableColumn {
        header: "path".to_owned(),
        writable_path: None,
    }];
    for col in admitted.columns() {
        let (h, wp) = match col {
            PropertySelector::Note(k) => (k.clone(), Some(vec![k.clone()])),
            PropertySelector::Formula(k) => (format!("formula.{k}"), None),
            PropertySelector::File(k) => (format!("file.{k}"), None),
        };
        table_cols.push(TableColumn {
            header: h,
            writable_path: wp,
        });
    }
    table_cols
}

type BaseRowsTuple = (
    Vec<TableRowData>,
    Vec<(Vec<String>, String, String, u64, i64)>,
    Vec<JsonValue>,
);

fn collect_base_rows(
    matched: &[(
        mdbn_core::state::StoredRecord,
        mdbn_core::views::bases::BasesProjectedRow,
    )],
    ordered: Vec<usize>,
    limit: usize,
    entries: &BTreeMap<String, crate::store::RawEntry>,
    over_sizes: &BTreeMap<String, (u64, i64)>,
    table_cols: &[TableColumn],
) -> BaseRowsTuple {
    let mut table_rows = Vec::new();
    let mut grouped_files = Vec::new();
    let mut json_rows = Vec::new();
    for idx in ordered.into_iter().take(limit) {
        let Some((rec, proj)) = matched.get(idx) else {
            continue;
        };
        let Some((remote_id, rev, mtime_default)) = record_entry_meta(entries, &rec.path) else {
            continue;
        };
        let (size, mtime) = over_sizes
            .get(&rec.path)
            .copied()
            .unwrap_or_else(|| (u64::try_from(rec.source.len()).unwrap_or(0), mtime_default));
        let mut cells = Vec::with_capacity(table_cols.len());
        cells.push(CoreValue::Text(rec.path.clone()));
        let mut val_json = JsonMap::new();
        for (ci, disp) in proj.cells.iter().enumerate() {
            let cv = match disp {
                BasesDisplayCell::Value(rv) => runtime_to_core(rv),
                BasesDisplayCell::Unavailable { detail, .. } => {
                    CoreValue::Text(format!("<unavailable:{detail}>"))
                }
            };
            if let Some(col_def) = table_cols.get(ci.saturating_add(1)) {
                val_json.insert(col_def.header.clone(), core_value_to_json(&cv));
            }
            cells.push(cv);
        }
        table_rows.push(TableRowData {
            rec_id: remote_id,
            revision: rev,
            path: rec.path.clone(),
            source: (*rec.source).to_owned(),
            cells,
        });
        let g_segs = proj.group.as_ref().map_or_else(
            || (Vec::new(), String::new()),
            |gval_rv| {
                let cv = runtime_to_core(gval_rv);
                let seg = encode_group_segment(&cv);
                (vec![seg.clone()], seg)
            },
        );
        grouped_files.push((g_segs.0, rec.path.clone(), g_segs.1, size, mtime));
        let mut jrow = JsonMap::new();
        jrow.insert(
            "id".to_owned(),
            JsonValue::String(mdbn_core::ids::Uuid(remote_id.0).to_string()),
        );
        jrow.insert("path".to_owned(), JsonValue::String(rec.path.clone()));
        jrow.insert("values".to_owned(), JsonValue::Object(val_json));
        json_rows.push(JsonValue::Object(jrow));
    }
    (table_rows, grouped_files, json_rows)
}

fn synthesize_base_order(fields: &BaseFields<'_>, raw: &CoreMap, mem: &MemState) -> CoreMap {
    let mut copy = raw.clone();
    let mut order_list = Vec::new();
    if let Some(CoreValue::Map(pm)) = fields.properties {
        for (k, _) in pm.iter() {
            order_list.push(CoreValue::Text(k.to_owned()));
        }
    }
    if order_list.is_empty() {
        let mut keys = BTreeSet::new();
        for id in mem.record_ids() {
            if let Some(rec) = mem.record(&id) {
                let doc = CoreDocument::parse_at(&rec.path, &*rec.source);
                for (k, _) in doc.frontmatter().iter() {
                    keys.insert(k.to_owned());
                }
            }
        }
        for k in keys.into_iter().take(DEFAULT_BASE_ORDER_COLS) {
            order_list.push(CoreValue::Text(k));
        }
    }
    if order_list.is_empty() {
        order_list.push(CoreValue::Text("file.name".to_owned()));
    }
    copy.insert("order", CoreValue::List(order_list));
    copy
}

fn runtime_to_core(rv: &RuntimeValue) -> CoreValue {
    match rv {
        RuntimeValue::Error(msg) => CoreValue::Text(format!("<err: {msg}>")),
        other => other.to_plain(),
    }
}

fn serialize_view_json(
    kind: &str,
    source_path: &str,
    dir_path: &str,
    view_type: &str,
    cols: &[TableColumn],
    rows: Vec<JsonValue>,
) -> Vec<u8> {
    let mut root = JsonMap::new();
    root.insert("kind".to_owned(), JsonValue::String(kind.to_owned()));
    root.insert(
        "source".to_owned(),
        JsonValue::String(source_path.to_owned()),
    );
    root.insert(
        "view_dir".to_owned(),
        JsonValue::String(dir_path.to_owned()),
    );
    root.insert(
        "view_type".to_owned(),
        JsonValue::String(view_type.to_owned()),
    );
    root.insert(
        "columns".to_owned(),
        JsonValue::Array(
            cols.iter()
                .map(|c| JsonValue::String(c.header.clone()))
                .collect(),
        ),
    );
    root.insert(
        "total_count".to_owned(),
        JsonValue::Number(serde_json::Number::from(rows.len())),
    );
    root.insert("rows".to_owned(), JsonValue::Array(rows));
    serde_json::to_vec_pretty(&JsonValue::Object(root)).unwrap_or_else(|_| b"{}".to_vec())
}

fn record_entry_meta(
    entries: &BTreeMap<String, crate::store::RawEntry>,
    path: &str,
) -> Option<(B16, B32, i64)> {
    entries.get(path).and_then(|e| match &e.kind {
        RawEntryKind::Record {
            remote_id,
            revision,
            ..
        } => Some((*remote_id, *revision, e.mtime_sec)),
        _ => None,
    })
}

fn format_field_ref(f: &FieldRef) -> String {
    match f {
        FieldRef::Path => "path".to_owned(),
        FieldRef::File(n) => format!("file.{n}"),
        FieldRef::Types => "types".to_owned(),
        FieldRef::Effective(p) | FieldRef::Persisted(p) => p.join("."),
        FieldRef::Projection(n) => format!("projection.{n}"),
    }
}

fn lookup_nested_core(map: &CoreMap, path: &[String]) -> Option<CoreValue> {
    let (head, tail) = path.split_first()?;
    let mut cur = map.get(head)?;
    for seg in tail {
        cur = cur.get(seg)?;
    }
    Some(cur.clone())
}

// ---------------------------------------------------------------------------
// SharedViewsTree + DotFs + Fid
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct SharedViewsTree(Arc<ViewsTreeService>);

#[async_trait]
impl Service for SharedViewsTree {
    async fn attach(
        &self,
        aname: &str,
        uname: &str,
        _n_uname: Option<u32>,
    ) -> F9Result<Arc<dyn Fid>> {
        self.0.ensure_fresh(false).await?;
        let snap = self.0.snapshot.lock().await;
        let ver = snap.versions.get("").copied().unwrap_or(1);
        drop(snap);
        let root_fid: Arc<dyn Fid> = Arc::new(ViewsTreeFid::new(
            Arc::clone(&self.0),
            uname.to_owned(),
            String::new(),
            true,
            self.0.qid_for("", true, ver),
        ));
        let trimmed = aname.trim().trim_matches('/');
        if trimmed.is_empty() {
            return Ok(root_fid);
        }
        let comps: Vec<String> = trimmed.split('/').map(ToOwned::to_owned).collect();
        let (_, dest) = root_fid.walk(&comps).await?;
        let _ = root_fid.clunk().await;
        dest.ok_or_else(|| Error::not_found(trimmed.to_owned()))
    }

    async fn statfs(&self) -> F9Result<StatFs> {
        self.0.over_service.statfs().await
    }

    fn dotfs_backend(&self, _aname: &str) -> Option<Arc<dyn DotFsBackend>> {
        Some(Arc::new(SharedViewsDotFs(Arc::clone(&self.0))))
    }

    async fn bind_target(
        &self,
        _aname: &str,
        subpath: &[String],
    ) -> Option<F9Result<Arc<dyn Service>>> {
        if subpath.is_empty() {
            return Some(Ok(Arc::new(Self(Arc::clone(&self.0)))));
        }
        Some(Ok(Arc::new(SubtreeService::new(
            Arc::new(Self(Arc::clone(&self.0))),
            String::new(),
            subpath.to_vec(),
        ))))
    }
}

struct SharedViewsDotFs(Arc<ViewsTreeService>);

#[async_trait]
impl DotFsBackend for SharedViewsDotFs {
    fn capabilities(&self) -> DotFsCaps {
        DotFsCaps::watchable_readonly()
    }

    fn event_log(&self) -> &Arc<EventLog> {
        &self.0.event_log
    }

    async fn snapshot(&self) -> F9Result<(u64, Vec<IndexEntry>)> {
        self.0.ensure_fresh(false).await?;
        let snap = self.0.snapshot.lock().await;
        let seq = self.0.event_log.current_seq();
        let mut out = Vec::new();
        for (path, entry) in &snap.nodes {
            let ver = snap.versions.get(path).copied().unwrap_or(1);
            out.push(view_node_to_index_entry(path, entry, ver));
        }
        drop(snap);
        out.sort_by(|a, b| compare_paths(&a.path, &b.path));
        Ok((seq, out))
    }

    async fn stat_entry(&self, path: &str) -> F9Result<Option<IndexEntry>> {
        self.0.ensure_fresh(false).await?;
        let rel = path.trim_matches('/');
        let snap = self.0.snapshot.lock().await;
        let out = snap.nodes.get(rel).map(|entry| {
            let ver = snap.versions.get(rel).copied().unwrap_or(1);
            view_node_to_index_entry(rel, entry, ver)
        });
        drop(snap);
        Ok(out)
    }
}

fn view_node_to_index_entry(path: &str, node: &ViewNodeEntry, ver: u64) -> IndexEntry {
    match node {
        ViewNodeEntry::NavDir | ViewNodeEntry::ViewRoot { .. } | ViewNodeEntry::GroupDir { .. } => {
            IndexEntry {
                path: to_dotfs_path(path),
                entry_type: IndexEntryType::Dir,
                mode: 0o755,
                length: 0,
                mtime: now_epoch_sec_i64(),
                version: ver,
                hash: None,
                flags: Flags::empty(),
                target: None,
            }
        }
        ViewNodeEntry::ViewJson { bytes } => IndexEntry {
            path: to_dotfs_path(path),
            entry_type: IndexEntryType::File,
            mode: 0o444,
            length: u64::try_from(bytes.len()).unwrap_or(0),
            mtime: now_epoch_sec_i64(),
            version: ver,
            hash: Some(b3_hash(bytes)),
            flags: Flags::empty(),
            target: None,
        },
        ViewNodeEntry::TableMd { bytes, .. } => IndexEntry {
            path: to_dotfs_path(path),
            entry_type: IndexEntryType::File,
            mode: 0o644,
            length: u64::try_from(bytes.len()).unwrap_or(0),
            mtime: now_epoch_sec_i64(),
            version: ver,
            hash: Some(b3_hash(bytes)),
            flags: Flags::empty(),
            target: None,
        },
        ViewNodeEntry::RecordFile { size, mtime, .. } => IndexEntry {
            path: to_dotfs_path(path),
            entry_type: IndexEntryType::File,
            mode: 0o644,
            length: *size,
            mtime: *mtime,
            version: ver,
            hash: None,
            flags: Flags::empty(),
            target: None,
        },
    }
}

enum ViewsOpenState {
    Dir,
    ReadOnly(Bytes),
    Table {
        flags: OpenFlags,
        dirty: bool,
        cols: Vec<TableColumn>,
        rows: Vec<TableRowData>,
        base_text: String,
        buffer: Vec<u8>,
    },
    Delegated {
        fid: Arc<dyn Fid>,
    },
}

struct ViewsTreeFid {
    tree: Arc<ViewsTreeService>,
    uname: String,
    path: StdMutex<String>,
    is_dir: AtomicBool,
    qid: StdMutex<Qid>,
    open: Mutex<Option<ViewsOpenState>>,
}

impl ViewsTreeFid {
    fn new(
        tree: Arc<ViewsTreeService>,
        uname: String,
        path: String,
        is_dir: bool,
        qid: Qid,
    ) -> Self {
        Self {
            tree,
            uname,
            path: StdMutex::new(path),
            is_dir: AtomicBool::new(is_dir),
            qid: StdMutex::new(qid),
            open: Mutex::new(None),
        }
    }

    fn cur_path(&self) -> String {
        self.path
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set_qid(&self, qid: Qid) {
        *self.qid.lock().unwrap_or_else(PoisonError::into_inner) = qid;
    }

    async fn flush_if_table(&self) -> F9Result<()> {
        let mut g = self.open.lock().await;
        let Some(ViewsOpenState::Table {
            dirty,
            cols,
            rows,
            base_text,
            buffer,
            ..
        }) = g.as_mut()
        else {
            drop(g);
            return Ok(());
        };
        if !*dirty {
            drop(g);
            return Ok(());
        }
        *dirty = false;
        let edited_text = String::from_utf8(buffer.clone())
            .map_err(|_| Error::invalid("non-UTF8 write to @table.md"))?;
        let cols_c = cols.clone();
        let rows_c = rows.clone();
        let base_c = base_text.clone();
        drop(g);

        commit_markdown_table_edit(&self.tree.store, &cols_c, &rows_c, &base_c, &edited_text)
            .await?;
        let _ = parse_markdown_table(&base_c);
        self.tree.dirty.store(true, Ordering::Release);
        let _ = self.tree.ensure_fresh(true).await;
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
            let backend: Arc<dyn DotFsBackend> = Arc::new(SharedViewsDotFs(Arc::clone(&self.tree)));
            let dotfs = DotFsService::new(VIEWS_DOTFS_NS, backend);
            let dot_fid = dotfs.root_fid_for_user(&self.uname);
            qids.push(dot_fid.qid());
            if rest.is_empty() {
                return Some(Ok(Some(dot_fid)));
            }
            let Ok((mut tail, dest)) = dot_fid.walk(rest).await else {
                let _ = dot_fid.clunk().await;
                return Some(Ok(None));
            };
            let _ = dot_fid.clunk().await;
            qids.append(&mut tail);
            return Some(Ok(dest));
        }
        if PortalHub::is_portal_name(w) {
            let scope = PortalScope {
                dir_prefix: String::new(),
                over_service: Arc::new(SharedViewsTree(Arc::clone(&self.tree))),
            };
            match self.tree.portal_hub.walk_portal(w, rest, &scope).await {
                Some(Ok((mut portal_qids, dest))) => {
                    qids.append(&mut portal_qids);
                    return Some(Ok(dest));
                }
                Some(Err(err)) => return Some(if is_first { Err(err) } else { Ok(None) }),
                None => {}
            }
        }
        None
    }
}

#[async_trait]
impl Fid for ViewsTreeFid {
    fn qid(&self) -> Qid {
        *self.qid.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn clone_fid(&self) -> F9Result<Arc<dyn Fid>> {
        if self.open.lock().await.is_some() {
            return Err(Error::invalid("cannot clone an open fid"));
        }
        Ok(Arc::new(Self::new(
            Arc::clone(&self.tree),
            self.uname.clone(),
            self.cur_path(),
            self.is_dir.load(Ordering::Acquire),
            self.qid(),
        )))
    }

    async fn walk(&self, wnames: &[String]) -> F9Result<(Vec<Qid>, Option<Arc<dyn Fid>>)> {
        if self.open.lock().await.is_some() {
            return Err(Error::invalid("cannot walk from an open fid"));
        }
        if wnames.is_empty() {
            return Ok((Vec::new(), Some(self.clone_fid().await?)));
        }
        self.tree.ensure_fresh(false).await?;
        let mut cur_path = self.cur_path();
        let mut cur_is_dir = self.is_dir.load(Ordering::Acquire);
        let mut qids = Vec::with_capacity(wnames.len());

        for (idx, w) in wnames.iter().enumerate() {
            if !cur_is_dir {
                let err = Error::not_dir("cannot walk through a file");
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
                    cur_path = rel_parent(&cur_path).to_owned();
                    cur_is_dir = true;
                }
                let ver = self
                    .tree
                    .snapshot
                    .lock()
                    .await
                    .versions
                    .get(&cur_path)
                    .copied()
                    .unwrap_or(1);
                qids.push(self.tree.qid_for(&cur_path, cur_is_dir, ver));
                continue;
            }
            let next = join_rel(&cur_path, w);
            let snap = self.tree.snapshot.lock().await;
            let found = snap.nodes.get(&next).map(|entry| {
                let is_dir = matches!(
                    entry,
                    ViewNodeEntry::NavDir
                        | ViewNodeEntry::ViewRoot { .. }
                        | ViewNodeEntry::GroupDir { .. }
                );
                let ver = snap.versions.get(&next).copied().unwrap_or(1);
                (is_dir, ver)
            });
            drop(snap);
            let Some((is_dir, ver)) = found else {
                let err = Error::not_found(format!("missing view path `{next}`"));
                return if idx == 0 { Err(err) } else { Ok((qids, None)) };
            };
            qids.push(self.tree.qid_for(&next, is_dir, ver));
            cur_path = next;
            cur_is_dir = is_dir;
        }

        let last = qids.last().copied().unwrap_or_else(|| self.qid());
        Ok((
            qids,
            Some(Arc::new(Self::new(
                Arc::clone(&self.tree),
                self.uname.clone(),
                cur_path,
                cur_is_dir,
                last,
            ))),
        ))
    }

    async fn open(&self, flags: OpenFlags) -> F9Result<(Qid, u32)> {
        if self.open.lock().await.is_some() {
            return Err(Error::invalid("fid is already open"));
        }
        let path = self.cur_path();
        self.tree.ensure_fresh(false).await?;
        let snap = self.tree.snapshot.lock().await;
        let entry = snap
            .nodes
            .get(&path)
            .cloned()
            .ok_or_else(|| Error::not_found(path.clone()))?;
        let ver = snap.versions.get(&path).copied().unwrap_or(1);
        drop(snap);

        match entry {
            ViewNodeEntry::NavDir
            | ViewNodeEntry::ViewRoot { .. }
            | ViewNodeEntry::GroupDir { .. } => {
                validate_open_dir(true, flags)?;
                let qid = self.tree.qid_for(&path, true, ver);
                self.set_qid(qid);
                *self.open.lock().await = Some(ViewsOpenState::Dir);
                Ok((qid, 0))
            }
            ViewNodeEntry::ViewJson { bytes } => {
                if flags.can_write() || flags.trunc() {
                    return Err(Error::read_only("@view.json is read-only"));
                }
                let qid = self.tree.qid_for(&path, false, ver);
                self.set_qid(qid);
                *self.open.lock().await = Some(ViewsOpenState::ReadOnly(bytes));
                Ok((qid, 0))
            }
            ViewNodeEntry::TableMd {
                cols, rows, bytes, ..
            } => {
                let qid = self.tree.qid_for(&path, false, ver);
                self.set_qid(qid);
                let base_text = String::from_utf8_lossy(&bytes).into_owned();
                let buffer = if flags.trunc() {
                    Vec::new()
                } else {
                    bytes.to_vec()
                };
                *self.open.lock().await = Some(ViewsOpenState::Table {
                    flags,
                    dirty: flags.trunc(),
                    cols,
                    rows,
                    base_text,
                    buffer,
                });
                Ok((qid, 0))
            }
            ViewNodeEntry::RecordFile { raw_path, .. } => {
                let child =
                    walk_open_over(self.tree.over_service.as_ref(), &raw_path, flags).await?;
                let qid = self.tree.qid_for(&path, false, ver);
                self.set_qid(qid);
                *self.open.lock().await = Some(ViewsOpenState::Delegated { fid: child });
                Ok((qid, 0))
            }
        }
    }

    async fn create(
        &self,
        name: &str,
        flags: OpenFlags,
        perm: u32,
        dm_bits: u32,
        _extension: Option<&str>,
    ) -> F9Result<(Qid, u32)> {
        if !self.is_dir.load(Ordering::Acquire) {
            return Err(Error::not_dir("create requires a directory"));
        }
        if !is_valid_component(name) || name == ".fs" || PortalHub::is_portal_name(name) {
            return Err(Error::invalid(format!("invalid create name `{name}`")));
        }
        let dir = self.cur_path();
        if (dm_bits & DMDIR) != 0 {
            let qid = self.mkdir(name, perm).await?;
            let next = join_rel(&dir, name);
            *self.path.lock().unwrap_or_else(PoisonError::into_inner) = next;
            self.is_dir.store(true, Ordering::Release);
            self.set_qid(qid);
            *self.open.lock().await = Some(ViewsOpenState::Dir);
            return Ok((qid, 0));
        }

        let snap = self.tree.snapshot.lock().await;
        let assignments = match snap.nodes.get(&dir) {
            Some(ViewNodeEntry::GroupDir {
                group_field: Some(fp),
                group_value,
                ..
            }) => vec![(fp.clone(), group_value.clone())],
            _ => {
                return Err(Error::unsupported(
                    "create is only supported in grouped view directories",
                ));
            }
        };
        drop(snap);

        let raw_target = name.to_owned();
        create_grouped_record(&self.tree.store, &raw_target, None, &assignments).await?;
        self.tree.dirty.store(true, Ordering::Release);
        let _ = self.tree.ensure_fresh(true).await;
        let child = walk_open_over(self.tree.over_service.as_ref(), &raw_target, flags).await?;
        let next = join_rel(&dir, name);
        let qid = self.tree.qid_for(&next, false, 1);
        *self.path.lock().unwrap_or_else(PoisonError::into_inner) = next;
        self.is_dir.store(false, Ordering::Release);
        self.set_qid(qid);
        *self.open.lock().await = Some(ViewsOpenState::Delegated { fid: child });
        Ok((qid, 0))
    }

    async fn read(&self, offset: u64, count: u32) -> F9Result<Bytes> {
        let child_opt = {
            let guard = self.open.lock().await;
            match guard.as_ref() {
                Some(ViewsOpenState::Delegated { fid }) => Some(Arc::clone(fid)),
                Some(ViewsOpenState::Dir) => {
                    drop(guard);
                    return Err(Error::is_dir("cannot read directory"));
                }
                Some(ViewsOpenState::ReadOnly(bytes)) => {
                    let b = slice_bytes(bytes, offset, count);
                    drop(guard);
                    return Ok(b);
                }
                Some(ViewsOpenState::Table { flags, buffer, .. }) => {
                    if !flags.can_read() {
                        drop(guard);
                        return Err(Error::perm("table not open for reading"));
                    }
                    let b = slice_bytes(buffer, offset, count);
                    drop(guard);
                    return Ok(b);
                }
                None => {
                    drop(guard);
                    return Err(Error::invalid("fid is not open"));
                }
            }
        };
        if let Some(child) = child_opt {
            return child.read(offset, count).await;
        }
        Err(Error::invalid("unreachable"))
    }

    async fn write(&self, offset: u64, data: &[u8]) -> F9Result<u32> {
        let mut guard = self.open.lock().await;
        match guard.as_mut() {
            Some(ViewsOpenState::Delegated { fid }) => {
                let child = Arc::clone(fid);
                drop(guard);
                return child.write(offset, data).await;
            }
            Some(ViewsOpenState::Table {
                flags,
                dirty,
                buffer,
                ..
            }) => {
                if !flags.can_write() && !flags.trunc() {
                    drop(guard);
                    return Err(Error::perm("table not open for writing"));
                }
                let start = if flags.append() {
                    u64::try_from(buffer.len()).unwrap_or(u64::MAX)
                } else {
                    offset
                };
                let end_u64 = start
                    .checked_add(u64::try_from(data.len()).unwrap_or(u64::MAX))
                    .ok_or_else(|| Error::file_too_big("offset overflow"))?;
                if end_u64 > MAX_VIEW_FILE_SIZE {
                    drop(guard);
                    return Err(Error::file_too_big("table exceeds 16 MiB"));
                }
                let s = usize::try_from(start).map_err(|_| Error::file_too_big("offset"))?;
                let e = usize::try_from(end_u64).map_err(|_| Error::file_too_big("size"))?;
                if e > buffer.len() {
                    buffer.resize(e, 0);
                }
                if let Some(dst) = buffer.get_mut(s..e) {
                    dst.copy_from_slice(data);
                }
                *dirty = true;
                drop(guard);
                Ok(u32::try_from(data.len()).unwrap_or(u32::MAX))
            }
            Some(ViewsOpenState::ReadOnly(_)) => {
                drop(guard);
                Err(Error::read_only("@view.json is read-only"))
            }
            Some(ViewsOpenState::Dir) => {
                drop(guard);
                Err(Error::is_dir("cannot write to directory"))
            }
            None => {
                drop(guard);
                Err(Error::invalid("fid is not open"))
            }
        }
    }

    async fn fsync(&self) -> F9Result<()> {
        let child_opt = {
            let guard = self.open.lock().await;
            match guard.as_ref() {
                Some(ViewsOpenState::Delegated { fid }) => Some(Arc::clone(fid)),
                _ => None,
            }
        };
        if let Some(child) = child_opt {
            child.fsync().await?;
            self.tree.dirty.store(true, Ordering::Release);
            let _ = self.tree.ensure_fresh(true).await;
            return Ok(());
        }
        self.flush_if_table().await
    }

    async fn clunk(&self) -> F9Result<()> {
        let flush_res = self.flush_if_table().await;
        let state = self.open.lock().await.take();
        if let Some(ViewsOpenState::Delegated { fid }) = state {
            let res = fid.clunk().await;
            self.tree.dirty.store(true, Ordering::Release);
            let _ = self.tree.ensure_fresh(true).await;
            return res;
        }
        flush_res
    }

    async fn remove(&self) -> F9Result<()> {
        let path = self.cur_path();
        let taken = self.open.lock().await.take();
        if let Some(ViewsOpenState::Delegated { fid }) = taken {
            let res = fid.remove().await;
            let _ = fid.clunk().await;
            self.tree.dirty.store(true, Ordering::Release);
            let _ = self.tree.ensure_fresh(true).await;
            return res;
        }
        let snap = self.tree.snapshot.lock().await;
        let entry = snap.nodes.get(&path).cloned();
        drop(snap);
        match entry {
            Some(ViewNodeEntry::RecordFile { raw_path, .. }) => {
                unlink_over(self.tree.over_service.as_ref(), &raw_path).await?;
                self.tree.dirty.store(true, Ordering::Release);
                let _ = self.tree.ensure_fresh(true).await;
                Ok(())
            }
            Some(ViewNodeEntry::GroupDir { view_dir, .. }) => {
                let seg = path.rsplit('/').next().unwrap_or(&path).to_owned();
                self.tree
                    .snapshot
                    .lock()
                    .await
                    .extra_groups
                    .remove(&(view_dir, seg));
                self.tree.dirty.store(true, Ordering::Release);
                let _ = self.tree.ensure_fresh(true).await;
                Ok(())
            }
            _ => Err(Error::read_only("cannot remove synthetic view entry")),
        }
    }

    async fn stat(&self) -> F9Result<Stat> {
        let path = self.cur_path();
        self.tree.ensure_fresh(false).await?;
        let snap = self.tree.snapshot.lock().await;
        let entry = snap
            .nodes
            .get(&path)
            .cloned()
            .ok_or_else(|| Error::not_found(path.clone()))?;
        let ver = snap.versions.get(&path).copied().unwrap_or(1);
        drop(snap);
        let name = if path.is_empty() {
            "/".to_owned()
        } else {
            path.rsplit('/').next().unwrap_or(&path).to_owned()
        };
        let now = now_epoch_sec();
        match entry {
            ViewNodeEntry::NavDir
            | ViewNodeEntry::ViewRoot { .. }
            | ViewNodeEntry::GroupDir { .. } => {
                let q = self.tree.qid_for(&path, true, ver);
                self.set_qid(q);
                Ok(make_stat(&name, q, 0o755, 0, true, now))
            }
            ViewNodeEntry::ViewJson { bytes } => {
                let q = self.tree.qid_for(&path, false, ver);
                self.set_qid(q);
                Ok(make_stat(
                    &name,
                    q,
                    0o444,
                    u64::try_from(bytes.len()).unwrap_or(0),
                    false,
                    now,
                ))
            }
            ViewNodeEntry::TableMd { bytes, .. } => {
                let q = self.tree.qid_for(&path, false, ver);
                self.set_qid(q);
                Ok(make_stat(
                    &name,
                    q,
                    0o644,
                    u64::try_from(bytes.len()).unwrap_or(0),
                    false,
                    now,
                ))
            }
            ViewNodeEntry::RecordFile { size, mtime, .. } => {
                let q = self.tree.qid_for(&path, false, ver);
                self.set_qid(q);
                let sec = u64::try_from(mtime.max(0)).unwrap_or(0);
                Ok(make_stat(&name, q, 0o644, size, false, sec))
            }
        }
    }

    async fn wstat(&self, changes: &StatChanges) -> F9Result<()> {
        let child_opt = {
            let guard = self.open.lock().await;
            match guard.as_ref() {
                Some(ViewsOpenState::Delegated { fid }) => Some(Arc::clone(fid)),
                _ => None,
            }
        };
        if let Some(child) = child_opt {
            return child.wstat(changes).await;
        }
        if changes.size == Some(0) {
            let mut g = self.open.lock().await;
            if let Some(ViewsOpenState::Table { buffer, dirty, .. }) = g.as_mut() {
                buffer.clear();
                *dirty = true;
            }
            drop(g);
            return Ok(());
        }
        Ok(())
    }

    async fn readdir(&self) -> F9Result<Vec<Stat>> {
        if !self.is_dir.load(Ordering::Acquire) {
            return Err(Error::not_dir("readdir requires a directory"));
        }
        if self.open.lock().await.is_none() {
            return Err(Error::invalid("directory is not open"));
        }
        let dir = self.cur_path();
        self.tree.ensure_fresh(false).await?;
        let prefix = if dir.is_empty() {
            String::new()
        } else {
            format!("{dir}/")
        };
        let snap = self.tree.snapshot.lock().await;
        let now = now_epoch_sec();
        let mut out = Vec::new();
        for (path, entry) in &snap.nodes {
            if path.is_empty() {
                continue;
            }
            let Some(rest) = path.strip_prefix(&prefix) else {
                continue;
            };
            if rest.is_empty() || rest.contains('/') {
                continue;
            }
            let ver = snap.versions.get(path).copied().unwrap_or(1);
            let st = match entry {
                ViewNodeEntry::NavDir
                | ViewNodeEntry::ViewRoot { .. }
                | ViewNodeEntry::GroupDir { .. } => make_stat(
                    rest,
                    self.tree.qid_for(path, true, ver),
                    0o755,
                    0,
                    true,
                    now,
                ),
                ViewNodeEntry::ViewJson { bytes } => make_stat(
                    rest,
                    self.tree.qid_for(path, false, ver),
                    0o444,
                    u64::try_from(bytes.len()).unwrap_or(0),
                    false,
                    now,
                ),
                ViewNodeEntry::TableMd { bytes, .. } => make_stat(
                    rest,
                    self.tree.qid_for(path, false, ver),
                    0o644,
                    u64::try_from(bytes.len()).unwrap_or(0),
                    false,
                    now,
                ),
                ViewNodeEntry::RecordFile { size, mtime, .. } => make_stat(
                    rest,
                    self.tree.qid_for(path, false, ver),
                    0o644,
                    *size,
                    false,
                    u64::try_from((*mtime).max(0)).unwrap_or(0),
                ),
            };
            out.push(st);
        }
        drop(snap);
        out.sort_by(|a, b| compare_paths(&a.name, &b.name));
        Ok(out)
    }

    async fn mkdir(&self, name: &str, _mode: u32) -> F9Result<Qid> {
        if !is_valid_component(name) || name.starts_with('@') || name == ".fs" {
            return Err(Error::invalid(format!("invalid view directory `{name}`")));
        }
        let dir = self.cur_path();
        let snap = self.tree.snapshot.lock().await;
        let is_grouped_view = matches!(
            snap.nodes.get(&dir),
            Some(ViewNodeEntry::ViewRoot { has_group: true })
        );
        drop(snap);
        if !is_grouped_view {
            return Err(Error::unsupported(
                "mkdir is only supported inside a grouped view directory",
            ));
        }
        self.tree
            .snapshot
            .lock()
            .await
            .extra_groups
            .insert((dir.clone(), name.to_owned()));
        self.tree.dirty.store(true, Ordering::Release);
        self.tree.ensure_fresh(true).await?;
        let next = join_rel(&dir, name);
        let ver = self
            .tree
            .snapshot
            .lock()
            .await
            .versions
            .get(&next)
            .copied()
            .unwrap_or(1);
        Ok(self.tree.qid_for(&next, true, ver))
    }

    async fn unlink_at(&self, name: &str, _is_dir: bool) -> F9Result<()> {
        let path = join_rel(&self.cur_path(), name);
        let snap = self.tree.snapshot.lock().await;
        let entry = snap.nodes.get(&path).cloned();
        drop(snap);
        match entry {
            Some(ViewNodeEntry::RecordFile { raw_path, .. }) => {
                unlink_over(self.tree.over_service.as_ref(), &raw_path).await?;
                self.tree.dirty.store(true, Ordering::Release);
                let _ = self.tree.ensure_fresh(true).await;
                Ok(())
            }
            Some(ViewNodeEntry::GroupDir { view_dir, .. }) => {
                self.tree
                    .snapshot
                    .lock()
                    .await
                    .extra_groups
                    .remove(&(view_dir, name.to_owned()));
                self.tree.dirty.store(true, Ordering::Release);
                let _ = self.tree.ensure_fresh(true).await;
                Ok(())
            }
            _ => Err(Error::read_only("cannot unlink synthetic view file")),
        }
    }

    async fn rename_at(&self, old_name: &str, new_dir: &dyn Fid, new_name: &str) -> F9Result<()> {
        let Some(dst) = new_dir.as_any().downcast_ref::<Self>() else {
            return Err(Error::cross_dev());
        };
        if !Arc::ptr_eq(&self.tree, &dst.tree) {
            return Err(Error::cross_dev());
        }
        let src_path = join_rel(&self.cur_path(), old_name);
        let dst_dir = dst.cur_path();
        let snap = self.tree.snapshot.lock().await;
        let src_entry = snap.nodes.get(&src_path).cloned();
        let dst_entry = snap.nodes.get(&dst_dir).cloned();
        drop(snap);

        let Some(ViewNodeEntry::RecordFile {
            view_dir: src_view,
            raw_path,
            ..
        }) = src_entry
        else {
            return Err(Error::not_found(format!("missing record `{src_path}`")));
        };
        let Some(ViewNodeEntry::GroupDir {
            view_dir: dst_view,
            group_field: Some(fp),
            group_value,
        }) = dst_entry
        else {
            return Err(Error::unsupported(
                "cross-group mv requires destination directory bound to a writable note group field",
            ));
        };
        if src_view != dst_view {
            return Err(Error::cross_dev());
        }

        move_record_across_groups(&self.tree.store, &raw_path, new_name, &[(fp, group_value)])
            .await?;
        self.tree.dirty.store(true, Ordering::Release);
        let _ = self.tree.ensure_fresh(true).await;
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

// ---------------------------------------------------------------------------
// Over-service Delegation Helpers
// ---------------------------------------------------------------------------

async fn walk_rel(root: &Arc<dyn Fid>, path: &str) -> F9Result<Arc<dyn Fid>> {
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        return root.clone_fid().await;
    }
    let comps: Vec<String> = trimmed.split('/').map(ToOwned::to_owned).collect();
    let (_, dest) = root.walk(&comps).await?;
    dest.ok_or_else(|| Error::not_found(path.to_owned()))
}

async fn walk_open_over(svc: &dyn Service, path: &str, flags: OpenFlags) -> F9Result<Arc<dyn Fid>> {
    let root = svc.attach("", "views", None).await?;
    let fid = match walk_rel(&root, path).await {
        Ok(f) => f,
        Err(e) => {
            let _ = root.clunk().await;
            return Err(e);
        }
    };
    let _ = root.clunk().await;
    if let Err(e) = fid.open(flags).await {
        let _ = fid.clunk().await;
        return Err(e);
    }
    Ok(fid)
}

async fn unlink_over(svc: &dyn Service, path: &str) -> F9Result<()> {
    let root = svc.attach("", "views", None).await?;
    let res = async {
        let target = walk_rel(&root, path).await?;
        let rm = target.remove().await;
        let _ = target.clunk().await;
        rm
    }
    .await;
    let _ = root.clunk().await;
    res
}

async fn collect_over_sizes(svc: &dyn Service) -> F9Result<BTreeMap<String, (u64, i64)>> {
    const MAX_COLLECT_DEPTH: usize = 32;
    let root = svc.attach("", "views", None).await?;
    let root_qid = root.qid();
    if !root_qid.qtype.is_dir() {
        let _ = root.clunk().await;
        return Ok(BTreeMap::new());
    }
    let mut out = BTreeMap::new();
    let mut stack = vec![(
        root,
        String::new(),
        0_usize,
        std::collections::BTreeSet::from([root_qid.path]),
    )];
    let mut first_err: Option<Error> = None;

    while let Some((dir_fid, prefix, depth, ancestors)) = stack.pop() {
        if first_err.is_some() {
            let _ = dir_fid.clunk().await;
            continue;
        }
        let dir_res: F9Result<()> = async {
            let cloned = dir_fid.clone_fid().await?;
            let rd = async {
                cloned.open(OpenFlags::read_only()).await?;
                cloned.readdir().await
            }
            .await;
            let _ = cloned.clunk().await;
            for st in rd? {
                if st.name == ".fs" || st.name.starts_with('@') {
                    continue;
                }
                let rel = join_rel(&prefix, &st.name);
                if st.qid.qtype.is_dir() {
                    if depth < MAX_COLLECT_DEPTH
                        && !ancestors.contains(&st.qid.path)
                        && let Ok((_, Some(sub))) = dir_fid.walk(&[st.name]).await
                    {
                        let sub_qpath = sub.qid().path;
                        if ancestors.contains(&sub_qpath) {
                            let _ = sub.clunk().await;
                        } else {
                            let mut next_anc = ancestors.clone();
                            next_anc.insert(sub_qpath);
                            stack.push((sub, rel, depth.saturating_add(1), next_anc));
                        }
                    }
                } else {
                    let mtime = i64::try_from(st.mtime_sec).unwrap_or(0);
                    out.insert(rel, (st.size, mtime));
                }
            }
            Ok(())
        }
        .await;
        let _ = dir_fid.clunk().await;
        if let Err(err) = dir_res {
            first_err = Some(err);
        }
    }
    if let Some(err) = first_err {
        return Err(err);
    }
    Ok(out)
}

fn slice_bytes(buf: &[u8], offset: u64, count: u32) -> Bytes {
    let start = usize::try_from(offset).unwrap_or(usize::MAX);
    if start >= buf.len() {
        return Bytes::new();
    }
    let end = start
        .saturating_add(usize::try_from(count).unwrap_or(usize::MAX))
        .min(buf.len());
    Bytes::copy_from_slice(buf.get(start..end).unwrap_or(&[]))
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

fn now_epoch_sec_i64() -> i64 {
    i64::try_from(now_epoch_sec()).unwrap_or(i64::MAX)
}

fn now_epoch_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis())
}
