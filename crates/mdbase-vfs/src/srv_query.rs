//! `/srv/query`: Relational Plan 9 walk-combinator query service (Spec 11).
//!
//! Walk combinators before `@@`:
//! - `@over/<ns_path...>`
//! - `@in/<folder...>`
//! - `@type/<type_name>`
//! - `@by/<field>/<value>`
//! - `@where/<cel_expr>`
//! - `@links/<source_or_target>`
//! - `@backlinks/<target_path>`
//! - `@order/<[-|+]field[:asc|:desc]>`
//! - `@group/<field>`
//! - `@select/<cols_csv>`
//! - `@limit/<n>`, `@offset/<n>`, `@rank`, `@flat`
//! - `@@` seals the combinator chain into a live query directory containing
//!   `@table.md` (editable via atomic `Op::Update`), `@results.json`, and matched
//!   files (or invertible `<group>/` directories).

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
    DMDIR, Errno, Error, Fid, Namespace, OpenFlags, Qid, Result as F9Result, Service, Stat,
    StatChanges, StatFs, SubtreeService, is_valid_component, qid_path, validate_open_dir,
};
use mdbase_connect_client::types::{
    B16, B32, Create, DataMap, Op, Rename, Update, Value as WireValue, new_uuid_v7,
};
use mdbn_core::cel;
use mdbn_core::doc::Document as CoreDocument;
use mdbn_core::ids::RecordId as CoreRecordId;
use mdbn_core::links::{record_links, resolve as resolve_link};
use mdbn_core::paths::path_key;
use mdbn_core::query::{
    Direction, FieldRef, FrontmatterMode, OrderTerm, Query, QueryEnv, QueryPage, Selection,
    compile as compile_query, execute as execute_query, parse_field_ref,
};
use mdbn_core::state::{PathHolder, StateView as _};
use mdbn_core::value::{Map as CoreMap, Value as CoreValue};
use percent_encoding::percent_decode_str;
use serde_json::{Map as JsonMap, Value as JsonValue};
use tokio::sync::{Mutex, RwLock};
use tokio::task::JoinHandle;

use crate::provenance::{PortalHub, PortalScope};
use crate::srv_mdbase::{FacetKind, MdbaseFacetService};
use crate::store::{
    CollectionStore, RawEntryKind, core_map_to_json, core_value_to_wire, json_to_core_value,
    to_dotfs_path,
};

const QUERY_BUILD_NS: &str = "mdbase-query-build";
const QUERY_TREE_NS: &str = "mdbase-query-tree";
const QUERY_DOTFS_NS: &str = "mdbase-query-dotfs";
const MAX_QUERY_FILE_SIZE: u64 = 16 * 1024 * 1024;
const MAX_AUTO_TABLE_COLS: usize = 10;

type SealedTreeCacheEntry = (Option<Arc<dyn Service>>, Vec<String>, Arc<QueryTreeService>);

fn same_opt_service(a: Option<&Arc<dyn Service>>, b: Option<&Arc<dyn Service>>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => Arc::ptr_eq(x, y),
        _ => false,
    }
}

/// Top-level `/srv/query` combinator factory service.
pub struct QueryService {
    store: Arc<CollectionStore>,
    ns: RwLock<Option<Weak<Namespace>>>,
    portal_hub: Arc<PortalHub>,
    sealed_cache: Arc<Mutex<Vec<SealedTreeCacheEntry>>>,
}

impl QueryService {
    /// Construct `/srv/query` bound to `store` and `portal_hub`.
    #[must_use]
    pub fn new(store: Arc<CollectionStore>, portal_hub: Arc<PortalHub>) -> Arc<Self> {
        Arc::new(Self {
            store,
            ns: RwLock::new(None),
            portal_hub,
            sealed_cache: Arc::new(Mutex::new(Vec::new())),
        })
    }

    /// Bind parent [`Namespace`] so `@over/<ns_path>` resolves live services.
    pub async fn set_namespace(&self, ns: &Arc<Namespace>) {
        *self.ns.write().await = Some(Arc::downgrade(ns));
    }

    /// Open a pre-scoped query builder fid entered via a walk-only `@q` portal.
    pub(crate) fn open_scoped_fid(self: &Arc<Self>, scope: &PortalScope) -> Arc<dyn Fid> {
        let pinned_over = Some(Arc::clone(&scope.over_service));
        let qid = query_builder_qid(true, &scope.dir_prefix, &[]);
        Arc::new(QueryBuilderFid {
            svc: Arc::clone(self),
            pinned_over,
            dir_prefix: scope.dir_prefix.clone(),
            segments: Vec::new(),
            uname: "portal".to_owned(),
            n_uname: None,
            qid,
        })
    }

    async fn resolve_over(
        &self,
        segments: Option<&[String]>,
        pinned: Option<&Arc<dyn Service>>,
    ) -> F9Result<Arc<dyn Service>> {
        if let Some(svc) = pinned {
            return Ok(Arc::clone(svc));
        }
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
        if let Some(ns) = ns_opt {
            let source_path = format!("/{joined}");
            if let Some(resolved) = crate::resolve_valid_over_target(&ns, &source_path).await {
                return Ok(resolved);
            }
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

    async fn seal_tree(&self, builder: QueryBuilderState) -> F9Result<Arc<dyn Service>> {
        let pinned_key = builder.pinned_over.clone();
        let trail_key = builder.trail.clone();
        let cached = {
            let cache = self.sealed_cache.lock().await;
            cache
                .iter()
                .find(|(pinned, trail, _)| {
                    same_opt_service(pinned.as_ref(), pinned_key.as_ref()) && *trail == trail_key
                })
                .map(|(_, _, tree)| Arc::clone(tree))
        };
        if let Some(tree) = cached {
            tree.ensure_fresh(false).await?;
            return Ok(tree.into_shared_service());
        }

        let over_service = self
            .resolve_over(
                builder.over_segments.as_deref(),
                builder.pinned_over.as_ref(),
            )
            .await?;
        let over_root_qpath = match over_service.attach("", "qid-seed", None).await {
            Ok(probe) => {
                let qp = probe.qid().path;
                let _ = probe.clunk().await;
                qp
            }
            Err(_) => 0,
        };
        let qid_ns = format!(
            "{QUERY_TREE_NS}:{over_root_qpath:016x}:{}:{}",
            u8::from(pinned_key.is_some()),
            trail_key.join("/")
        );
        let spec = builder.into_spec();
        let tree = QueryTreeService::new(
            &self.store,
            over_service,
            spec,
            Arc::clone(&self.portal_hub),
            qid_ns,
        );
        tree.ensure_fresh(false).await?;
        let out_tree = {
            let mut cache = self.sealed_cache.lock().await;
            if let Some((_, _, existing)) = cache.iter().find(|(pinned, trail, _)| {
                same_opt_service(pinned.as_ref(), pinned_key.as_ref()) && *trail == trail_key
            }) {
                Arc::clone(existing)
            } else {
                if cache.len() >= 128 {
                    let _ = cache.remove(0);
                }
                cache.push((pinned_key, trail_key, Arc::clone(&tree)));
                tree
            }
        };
        Ok(out_tree.into_shared_service())
    }
}

#[async_trait]
impl Service for QueryService {
    async fn attach(
        &self,
        aname: &str,
        uname: &str,
        n_uname: Option<u32>,
    ) -> F9Result<Arc<dyn Fid>> {
        let root_fid: Arc<dyn Fid> = Arc::new(QueryBuilderFid {
            svc: Arc::new(Self {
                store: Arc::clone(&self.store),
                ns: RwLock::new(self.ns.read().await.clone()),
                portal_hub: Arc::clone(&self.portal_hub),
                sealed_cache: Arc::clone(&self.sealed_cache),
            }),
            pinned_over: None,
            dir_prefix: String::new(),
            segments: Vec::new(),
            uname: uname.to_owned(),
            n_uname,
            qid: query_builder_qid(false, "", &[]),
        });
        let trimmed = aname.trim().trim_matches('/');
        if trimmed.is_empty() {
            return Ok(root_fid);
        }
        let comps: Vec<String> = trimmed.split('/').map(ToOwned::to_owned).collect();
        let (_, dest) = root_fid.walk(&comps).await?;
        let _ = root_fid.clunk().await;
        dest.ok_or_else(|| Error::not_found(format!("invalid query aname `{trimmed}`")))
    }

    async fn statfs(&self) -> F9Result<StatFs> {
        Ok(StatFs::default())
    }

    async fn bind_target(
        &self,
        _aname: &str,
        subpath: &[String],
    ) -> Option<F9Result<Arc<dyn Service>>> {
        if subpath.is_empty() {
            return None;
        }
        let mut builder = QueryBuilderState::default();
        let mut seal_idx = None;
        for (idx, seg) in subpath.iter().enumerate() {
            if seg == "@@" {
                if let Err(err) = builder.finish_active() {
                    return Some(Err(err));
                }
                seal_idx = Some(idx);
                break;
            }
            if let Err(err) = builder.push_segment(seg) {
                return Some(Err(err));
            }
        }
        if let Err(err) = builder.finish_active() {
            return Some(Err(err));
        }
        let sealed = match self.seal_tree(builder).await {
            Ok(s) => s,
            Err(e) => return Some(Err(e)),
        };
        let tail = seal_idx.map_or(&[][..], |idx| {
            subpath.get(idx.saturating_add(1)..).unwrap_or(&[])
        });
        let result: Arc<dyn Service> = if tail.is_empty() {
            sealed
        } else {
            Arc::new(SubtreeService::new(sealed, String::new(), tail.to_vec()))
        };
        Some(Ok(result))
    }
}

// ---------------------------------------------------------------------------
// Query Builder State + Combinators
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum PartialQueryOp {
    Over,
    In,
    Type,
    ByField,
    ByValue(String),
    Where,
    Links,
    Backlinks,
    Order,
    Group,
    Select,
    Limit,
    Offset,
}

#[derive(Clone, Default)]
struct QueryBuilderState {
    over_segments: Option<Vec<String>>,
    pinned_over: Option<Arc<dyn Service>>,
    trail: Vec<String>,
    in_folders: Vec<String>,
    in_acc: Vec<String>,
    types: Vec<String>,
    where_terms: Vec<String>,
    links_queries: Vec<String>,
    backlinks_targets: Vec<String>,
    orders: Vec<OrderTerm>,
    groups: Vec<OrderTerm>,
    selects: Vec<Selection>,
    limit: Option<u64>,
    offset: u64,
    rank: bool,
    flat: bool,
    active_op: Option<PartialQueryOp>,
}

impl QueryBuilderState {
    fn finish_active(&mut self) -> F9Result<()> {
        let Some(active) = self.active_op.take() else {
            return Ok(());
        };
        match active {
            PartialQueryOp::Over => {
                if self.over_segments.as_ref().is_none_or(Vec::is_empty) {
                    return Err(Error::invalid("@over requires a mount path"));
                }
            }
            PartialQueryOp::In => {
                if self.in_acc.is_empty() {
                    return Err(Error::invalid("@in requires a folder path"));
                }
                let joined = self.in_acc.join("/");
                self.in_acc.clear();
                self.in_folders.push(joined);
            }
            PartialQueryOp::Type => return Err(Error::invalid("@type requires a type name")),
            PartialQueryOp::ByField => return Err(Error::invalid("@by requires <field>/<value>")),
            PartialQueryOp::ByValue(field) => {
                return Err(Error::invalid(format!("@by/{field} requires a value")));
            }
            PartialQueryOp::Where => return Err(Error::invalid("@where requires a CEL predicate")),
            PartialQueryOp::Links => return Err(Error::invalid("@links requires a source/target")),
            PartialQueryOp::Backlinks => {
                return Err(Error::invalid("@backlinks requires a target path"));
            }
            PartialQueryOp::Order => return Err(Error::invalid("@order requires a field spec")),
            PartialQueryOp::Group => return Err(Error::invalid("@group requires a field name")),
            PartialQueryOp::Select => {
                return Err(Error::invalid("@select requires column specifications"));
            }
            PartialQueryOp::Limit => return Err(Error::invalid("@limit requires an integer")),
            PartialQueryOp::Offset => return Err(Error::invalid("@offset requires an integer")),
        }
        Ok(())
    }

    fn push_segment(&mut self, raw_seg: &str) -> F9Result<()> {
        if raw_seg == "." {
            return Ok(());
        }
        if let Some(op) = parse_op_keyword(raw_seg) {
            self.finish_active()?;
            match op {
                OpKind::Over => {
                    self.over_segments = Some(Vec::new());
                    self.active_op = Some(PartialQueryOp::Over);
                }
                OpKind::In => {
                    self.in_acc.clear();
                    self.active_op = Some(PartialQueryOp::In);
                }
                OpKind::Rank => self.rank = true,
                OpKind::Flat => self.flat = true,
                OpKind::Active(p) => self.active_op = Some(p),
            }
            self.trail.push(raw_seg.to_owned());
            return Ok(());
        }

        let decoded = decode_component(raw_seg);
        let Some(active) = self.active_op.take() else {
            return Err(Error::invalid(format!(
                "unexpected query component `{raw_seg}` before `@op` or `@@`"
            )));
        };
        self.apply_arg(active, raw_seg, &decoded)?;
        self.trail.push(raw_seg.to_owned());
        Ok(())
    }

    fn apply_arg(&mut self, active: PartialQueryOp, raw: &str, decoded: &str) -> F9Result<()> {
        if raw.starts_with('.') {
            return Err(Error::invalid(format!(
                "invalid query argument segment `{raw}`"
            )));
        }
        match active {
            PartialQueryOp::Over => {
                if raw.starts_with('.') {
                    return Err(Error::invalid(format!("invalid @over segment `{raw}`")));
                }
                if let Some(ref mut segs) = self.over_segments {
                    segs.push(raw.to_owned());
                }
                self.active_op = Some(PartialQueryOp::Over);
            }
            PartialQueryOp::In => {
                if raw.starts_with('.') {
                    return Err(Error::invalid(format!("invalid @in segment `{raw}`")));
                }
                self.in_acc.push(decoded.to_owned());
                self.active_op = Some(PartialQueryOp::In);
            }
            PartialQueryOp::Type => {
                if raw.starts_with('.') || decoded.trim().is_empty() {
                    return Err(Error::invalid(format!("invalid @type `{decoded}`")));
                }
                self.types.push(decoded.to_owned());
            }
            PartialQueryOp::ByField => {
                if parse_field_ref(decoded).is_none() {
                    return Err(Error::invalid(format!("invalid @by field `{decoded}`")));
                }
                self.active_op = Some(PartialQueryOp::ByValue(decoded.to_owned()));
            }
            PartialQueryOp::ByValue(field) => {
                if raw.starts_with('.') {
                    return Err(Error::invalid(format!("invalid @by value segment `{raw}`")));
                }
                let lit = cel_literal_from_arg(decoded);
                self.where_terms.push(format!("{field} == {lit}"));
            }
            PartialQueryOp::Where => {
                let _ = cel::compile(decoded.trim())
                    .map_err(|e| Error::invalid(format!("invalid @where CEL `{decoded}`: {e}")))?;
                self.where_terms.push(decoded.to_owned());
            }
            PartialQueryOp::Links => {
                if raw.starts_with('.') || decoded.trim().is_empty() {
                    return Err(Error::invalid(format!("invalid link target `{decoded}`")));
                }
                self.links_queries.push(decoded.to_owned());
            }
            PartialQueryOp::Backlinks => {
                if raw.starts_with('.') || decoded.trim().is_empty() {
                    return Err(Error::invalid(format!("invalid link target `{decoded}`")));
                }
                self.backlinks_targets.push(decoded.to_owned());
            }
            PartialQueryOp::Order => self.orders.push(parse_order_arg(decoded)?),
            PartialQueryOp::Group => {
                let term = parse_order_arg(decoded)?;
                self.groups.push(term);
            }
            PartialQueryOp::Select => self.selects.extend(parse_select_arg(decoded)?),
            PartialQueryOp::Limit => {
                let n = decoded
                    .parse::<u64>()
                    .map_err(|_| Error::invalid(format!("invalid @limit `{decoded}`")))?;
                self.limit = Some(n);
            }
            PartialQueryOp::Offset => {
                let n = decoded
                    .parse::<u64>()
                    .map_err(|_| Error::invalid(format!("invalid @offset `{decoded}`")))?;
                self.offset = n;
            }
        }
        Ok(())
    }

    fn into_spec(self) -> QuerySpec {
        let mut group_raw_paths = Vec::with_capacity(self.groups.len());
        for g in &self.groups {
            match &g.field {
                FieldRef::Effective(fp) | FieldRef::Persisted(fp) => {
                    group_raw_paths.push(Some(fp.clone()));
                }
                _ => group_raw_paths.push(None),
            }
        }
        QuerySpec {
            in_folders: self.in_folders,
            types: self.types,
            where_terms: self.where_terms,
            links_queries: self.links_queries,
            backlinks_targets: self.backlinks_targets,
            orders: self.orders,
            groups: self.groups,
            group_raw_paths,
            selects: self.selects,
            limit: self.limit,
            offset: self.offset,
            rank: self.rank,
            flat: self.flat,
        }
    }
}

enum OpKind {
    Over,
    In,
    Rank,
    Flat,
    Active(PartialQueryOp),
}

fn parse_op_keyword(seg: &str) -> Option<OpKind> {
    match seg {
        "@over" => Some(OpKind::Over),
        "@in" => Some(OpKind::In),
        "@rank" => Some(OpKind::Rank),
        "@flat" => Some(OpKind::Flat),
        "@type" => Some(OpKind::Active(PartialQueryOp::Type)),
        "@by" => Some(OpKind::Active(PartialQueryOp::ByField)),
        "@where" => Some(OpKind::Active(PartialQueryOp::Where)),
        "@links" => Some(OpKind::Active(PartialQueryOp::Links)),
        "@backlinks" => Some(OpKind::Active(PartialQueryOp::Backlinks)),
        "@order" => Some(OpKind::Active(PartialQueryOp::Order)),
        "@group" => Some(OpKind::Active(PartialQueryOp::Group)),
        "@select" => Some(OpKind::Active(PartialQueryOp::Select)),
        "@limit" => Some(OpKind::Active(PartialQueryOp::Limit)),
        "@offset" => Some(OpKind::Active(PartialQueryOp::Offset)),
        _ => None,
    }
}

fn decode_component(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().into_owned()
}

fn cel_literal_from_arg(arg: &str) -> String {
    let trimmed = arg.trim();
    if trimmed == "true" || trimmed == "false" || trimmed == "null" {
        return trimmed.to_owned();
    }
    if trimmed.parse::<i64>().is_ok() || trimmed.parse::<f64>().is_ok() {
        return trimmed.to_owned();
    }
    if trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2 {
        return trimmed.to_owned();
    }
    serde_json::to_string(trimmed).unwrap_or_else(|_| format!("{trimmed:?}"))
}

fn parse_order_arg(spec: &str) -> F9Result<OrderTerm> {
    let s = spec.trim();
    let (raw_field, direction) = s.strip_prefix('-').map_or_else(
        || {
            s.strip_prefix('+').map_or_else(
                || {
                    s.strip_suffix(":desc").map_or_else(
                        || {
                            s.strip_suffix(":asc")
                                .map_or((s, Direction::Asc), |r| (r, Direction::Asc))
                        },
                        |r| (r, Direction::Desc),
                    )
                },
                |r| (r, Direction::Asc),
            )
        },
        |r| (r, Direction::Desc),
    );
    let field = parse_field_ref(raw_field)
        .ok_or_else(|| Error::invalid(format!("invalid field ref `{raw_field}`")))?;
    Ok(OrderTerm { field, direction })
}

fn parse_select_arg(spec: &str) -> F9Result<Vec<Selection>> {
    let mut out = Vec::new();
    for item in spec.split(',') {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((name, expr)) = trimmed.split_once('=') {
            let clean_name = name.trim();
            let clean_expr = expr.trim();
            if clean_name.is_empty() || clean_name.starts_with('.') || clean_expr.is_empty() {
                return Err(Error::invalid(format!("invalid @select `{trimmed}`")));
            }
            let _ = cel::compile(clean_expr)
                .map_err(|e| Error::invalid(format!("invalid @select CEL `{clean_expr}`: {e}")))?;
            out.push(Selection::Expr {
                name: clean_name.to_owned(),
                expr: clean_expr.to_owned(),
                label: None,
            });
        } else {
            let f = parse_field_ref(trimmed)
                .ok_or_else(|| Error::invalid(format!("invalid select field `{trimmed}`")))?;
            out.push(Selection::Field(f));
        }
    }
    if out.is_empty() {
        return Err(Error::invalid("empty @select"));
    }
    Ok(out)
}

const QUERY_ROOT_OPS: &[&str] = &[
    "@@",
    "@backlinks",
    "@by",
    "@flat",
    "@group",
    "@in",
    "@limit",
    "@links",
    "@offset",
    "@order",
    "@over",
    "@rank",
    "@select",
    "@type",
    "@where",
];

fn encode_query_component(s: &str) -> String {
    if s == "." {
        return "%2E".to_owned();
    }
    if s == ".." {
        return "%2E%2E".to_owned();
    }
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if out.is_empty() && ch == '.' {
            out.push_str("%2E");
            continue;
        }
        let cp = u32::from(ch);
        if matches!(ch, '/' | '%' | '@' | '\0') || cp < 0x20 || cp == 0x7F {
            use std::fmt::Write as _;
            let _ = write!(out, "%{cp:02X}");
        } else {
            out.push(ch);
        }
    }
    out
}

fn query_builder_qid(pinned: bool, dir_prefix: &str, segs: &[String]) -> Qid {
    let mut key = if pinned {
        format!("portal:{dir_prefix}")
    } else {
        "root".to_owned()
    };
    for seg in segs {
        key.push('/');
        key.push_str(seg);
    }
    Qid::dir(qid_path(QUERY_BUILD_NS, &key), 1)
}

fn map_builder_walk_err(err: Error) -> Error {
    if err.errno == Errno::Einval {
        Error::not_found(err.message)
    } else {
        err
    }
}

struct QueryBuilderFid {
    svc: Arc<QueryService>,
    pinned_over: Option<Arc<dyn Service>>,
    dir_prefix: String,
    segments: Vec<String>,
    uname: String,
    n_uname: Option<u32>,
    qid: Qid,
}

impl QueryBuilderFid {
    fn trail_qid(&self, segs: &[String]) -> Qid {
        query_builder_qid(self.pinned_over.is_some(), &self.dir_prefix, segs)
    }

    fn rebuild_state(&self, segs: &[String]) -> F9Result<QueryBuilderState> {
        let mut st = QueryBuilderState {
            pinned_over: self.pinned_over.clone(),
            ..QueryBuilderState::default()
        };
        if !self.dir_prefix.is_empty() {
            st.in_folders.push(self.dir_prefix.clone());
            st.trail.push(format!("@scope:{}", self.dir_prefix));
        }
        for seg in segs {
            st.push_segment(seg)?;
        }
        Ok(st)
    }

    async fn collect_type_suggestions(&self) -> Vec<String> {
        let types: BTreeSet<String> = self
            .svc
            .store
            .with_state(|st| {
                let mut set = BTreeSet::new();
                let cat = st.mem_state.catalog();
                for t in cat.types() {
                    if !t.name.is_empty() {
                        set.insert(t.name.clone());
                    }
                }
                for id in st.mem_state.record_ids() {
                    if let Some(rec) = st.mem_state.record(&id) {
                        let doc = CoreDocument::parse_at(&rec.path, &*rec.source);
                        for t in cat.membership(&rec.path, doc.frontmatter()).types {
                            if !t.is_empty() {
                                set.insert(t);
                            }
                        }
                    }
                }
                set
            })
            .await;
        types
            .into_iter()
            .take(64)
            .map(|t| encode_query_component(&t))
            .collect()
    }

    async fn collect_field_suggestions(&self, op: &PartialQueryOp) -> Vec<String> {
        let include_file_meta = matches!(op, PartialQueryOp::Order | PartialQueryOp::Select);
        let allow_group_file = matches!(op, PartialQueryOp::Group);
        let raw_fields: BTreeSet<String> = self
            .svc
            .store
            .with_state(|st| {
                let mut set = BTreeSet::new();
                let cat = st.mem_state.catalog();
                for td in cat.types() {
                    let schema_val = td.schema_value();
                    if let Some(props) = schema_val.get("properties").and_then(|v| v.as_map()) {
                        for (k, _) in props.iter() {
                            set.insert(k.to_owned());
                        }
                    }
                    for (k, _) in td.read_defaults.iter() {
                        set.insert(k.to_owned());
                    }
                    for k in td.link_fields.keys() {
                        set.insert(k.clone());
                    }
                }
                for id in st.mem_state.record_ids() {
                    if let Some(rec) = st.mem_state.record(&id) {
                        let doc = CoreDocument::parse_at(&rec.path, &*rec.source);
                        for (k, _) in doc.frontmatter().iter() {
                            set.insert(k.to_owned());
                        }
                    }
                }
                set
            })
            .await;
        let mut out = BTreeSet::new();
        for f in raw_fields {
            if !f.is_empty() && parse_field_ref(&f).is_some() {
                out.insert(f);
            }
        }
        if include_file_meta || allow_group_file {
            out.insert("file.folder".to_owned());
            out.insert("file.ext".to_owned());
            out.insert("file.name".to_owned());
        }
        if include_file_meta {
            out.insert("file.mtime".to_owned());
        }
        out.into_iter()
            .take(64)
            .map(|s| encode_query_component(&s))
            .collect()
    }

    async fn collect_by_value_suggestions(&self, field: &str) -> Vec<String> {
        let field_owned = field.to_owned();
        let vals: BTreeSet<String> = self
            .svc
            .store
            .with_state(move |st| {
                let mut set = BTreeSet::new();
                let cat = st.mem_state.catalog();
                let path_parts: Vec<String> =
                    field_owned.split('.').map(ToOwned::to_owned).collect();
                for id in st.mem_state.record_ids() {
                    let Some(rec) = st.mem_state.record(&id) else {
                        continue;
                    };
                    let doc = CoreDocument::parse_at(&rec.path, &*rec.source);
                    let types = cat.membership(&rec.path, doc.frontmatter()).types;
                    let raw = cat.record_values(&rec.path, &types, doc.frontmatter());
                    let eff = cat.effective_frontmatter(&types, &raw);
                    if let Some(val) = lookup_nested_core_opt(&eff, &path_parts)
                        && let Some(s) = scalar_suggestion_string(val)
                    {
                        set.insert(s);
                    }
                }
                set
            })
            .await;
        vals.into_iter()
            .take(64)
            .map(|v| encode_query_component(&v))
            .collect()
    }

    async fn collect_folder_suggestions(&self, prefix_segs: &[String]) -> Vec<String> {
        let prefix = if prefix_segs.is_empty() {
            String::new()
        } else {
            format!("{}/", prefix_segs.join("/"))
        };
        let dirs: BTreeSet<String> = self
            .svc
            .store
            .with_state(move |st| {
                let mut set = BTreeSet::new();
                for p in st.entries.keys() {
                    if let Some(rest) = p.strip_prefix(&prefix)
                        && let Some((seg, _)) = rest.split_once('/')
                        && !seg.is_empty()
                    {
                        set.insert(seg.to_owned());
                    }
                }
                for vdir in &st.virtual_dirs {
                    if let Some(rest) = vdir.strip_prefix(&prefix)
                        && !rest.is_empty()
                    {
                        let seg = rest.split('/').next().unwrap_or(rest);
                        if !seg.is_empty() {
                            set.insert(seg.to_owned());
                        }
                    }
                }
                set
            })
            .await;
        dirs.into_iter()
            .take(64)
            .map(|d| encode_query_component(&d))
            .collect()
    }

    async fn collect_over_suggestions(&self, over_segs: &[String]) -> (Vec<String>, bool) {
        let mut suggestions = BTreeSet::new();
        let mut can_finish = false;
        let ns_opt = self.svc.ns.read().await.as_ref().and_then(Weak::upgrade);
        let cur_prefix = if over_segs.is_empty() {
            "/".to_owned()
        } else {
            format!("/{}", over_segs.join("/"))
        };
        let child_prefix = if over_segs.is_empty() {
            "/".to_owned()
        } else {
            format!("{cur_prefix}/")
        };

        if let Some(ns) = ns_opt {
            for mount in ns.snapshot_mounts().await {
                if crate::resolve_valid_over_target(&ns, &mount.target)
                    .await
                    .is_none()
                {
                    continue;
                }
                if let Some(rest) = mount.target.strip_prefix(&child_prefix)
                    && !rest.is_empty()
                    && let Some(seg) = rest.split('/').next()
                    && !seg.is_empty()
                {
                    suggestions.insert(seg.to_owned());
                }
            }
            if !over_segs.is_empty()
                && let Some(resolved) = crate::resolve_valid_over_target(&ns, &cur_prefix).await
            {
                can_finish = true;
                if let Ok(root) = resolved.attach("", "query-ls", None).await {
                    if root.open(OpenFlags::read_only()).await.is_ok()
                        && let Ok(entries) = root.readdir().await
                    {
                        for st in entries {
                            if st.qid.qtype.is_dir()
                                && st.name != ".fs"
                                && !st.name.starts_with('@')
                            {
                                suggestions.insert(st.name);
                            }
                        }
                    }
                    let _ = root.clunk().await;
                }
            }
            return (suggestions.into_iter().collect(), can_finish);
        }

        match over_segs {
            [] => {
                suggestions.insert("n".to_owned());
                suggestions.insert("raw".to_owned());
            }
            [a] if a == "n" => {
                suggestions.insert("mdbase".to_owned());
            }
            [a, b] if a == "n" && b == "mdbase" => {
                suggestions.insert("records".to_owned());
                suggestions.insert("files".to_owned());
                suggestions.insert("resources".to_owned());
            }
            [a, b, c] if a == "n" && b == "mdbase" && c == "records" => {
                suggestions.insert("body".to_owned());
                suggestions.insert("source".to_owned());
                suggestions.insert("frontmatter".to_owned());
            }
            _ => {
                can_finish = true;
            }
        }
        (suggestions.into_iter().collect(), can_finish)
    }

    async fn collect_record_path_suggestions(&self) -> Vec<String> {
        let paths: Vec<String> = self
            .svc
            .store
            .with_state(|st| {
                st.entries
                    .iter()
                    .filter(|(_, e)| matches!(e.kind, RawEntryKind::Record { .. }))
                    .map(|(p, _)| p.clone())
                    .take(64)
                    .collect()
            })
            .await;
        paths
            .into_iter()
            .map(|p| encode_query_component(&p))
            .collect()
    }

    async fn readdir_entries(&self, state: &QueryBuilderState) -> Vec<String> {
        match &state.active_op {
            None => QUERY_ROOT_OPS.iter().map(|s| (*s).to_owned()).collect(),
            Some(PartialQueryOp::Type) => self.collect_type_suggestions().await,
            Some(
                op @ (PartialQueryOp::ByField
                | PartialQueryOp::Group
                | PartialQueryOp::Order
                | PartialQueryOp::Select),
            ) => self.collect_field_suggestions(op).await,
            Some(PartialQueryOp::ByValue(field)) => self.collect_by_value_suggestions(field).await,
            Some(PartialQueryOp::In) => {
                let mut entries = self.collect_folder_suggestions(&state.in_acc).await;
                if !state.in_acc.is_empty() {
                    entries.extend(QUERY_ROOT_OPS.iter().map(|s| (*s).to_owned()));
                }
                entries
            }
            Some(PartialQueryOp::Over) => {
                let over_segs = state.over_segments.as_deref().unwrap_or(&[]);
                let (mut entries, can_finish) = self.collect_over_suggestions(over_segs).await;
                if can_finish {
                    entries.extend(QUERY_ROOT_OPS.iter().map(|s| (*s).to_owned()));
                }
                entries
            }
            Some(PartialQueryOp::Links | PartialQueryOp::Backlinks) => {
                self.collect_record_path_suggestions().await
            }
            Some(PartialQueryOp::Limit) => {
                vec![
                    "10".to_owned(),
                    "25".to_owned(),
                    "50".to_owned(),
                    "100".to_owned(),
                ]
            }
            Some(PartialQueryOp::Offset) => {
                vec![
                    "0".to_owned(),
                    "10".to_owned(),
                    "25".to_owned(),
                    "50".to_owned(),
                ]
            }
            Some(PartialQueryOp::Where) => Vec::new(),
        }
    }

    async fn validate_walk_state(&self, state: &QueryBuilderState) -> F9Result<()> {
        if matches!(state.active_op, Some(PartialQueryOp::Over))
            && let Some(ref over_segs) = state.over_segments
            && !over_segs.is_empty()
        {
            let (suggestions, can_finish) = self.collect_over_suggestions(over_segs).await;
            if !can_finish && suggestions.is_empty() {
                return Err(Error::not_found(format!(
                    "no @over target at /{}",
                    over_segs.join("/")
                )));
            }
        }
        Ok(())
    }
}

fn scalar_suggestion_string(val: &CoreValue) -> Option<String> {
    match val {
        CoreValue::Null => Some("null".to_owned()),
        CoreValue::Bool(b) => Some(b.to_string()),
        CoreValue::Int(i) => Some(i.to_string()),
        CoreValue::Float(f) => Some(f.to_string()),
        CoreValue::Text(s) if !s.is_empty() && s.len() <= 80 && !s.contains('\n') => {
            Some(s.clone())
        }
        _ => None,
    }
}

fn lookup_nested_core_opt<'a>(map: &'a CoreMap, path: &[String]) -> Option<&'a CoreValue> {
    let (head, tail) = path.split_first()?;
    let mut cur = map.get(head)?;
    for seg in tail {
        cur = match cur {
            CoreValue::Map(sub) => sub.get(seg)?,
            _ => return None,
        };
    }
    Some(cur)
}

#[async_trait]
impl Fid for QueryBuilderFid {
    fn qid(&self) -> Qid {
        self.qid
    }

    async fn clone_fid(&self) -> F9Result<Arc<dyn Fid>> {
        Ok(Arc::new(Self {
            svc: Arc::clone(&self.svc),
            pinned_over: self.pinned_over.clone(),
            dir_prefix: self.dir_prefix.clone(),
            segments: self.segments.clone(),
            uname: self.uname.clone(),
            n_uname: self.n_uname,
            qid: self.qid,
        }))
    }

    async fn walk(&self, wnames: &[String]) -> F9Result<(Vec<Qid>, Option<Arc<dyn Fid>>)> {
        if wnames.is_empty() {
            return Ok((Vec::new(), Some(self.clone_fid().await?)));
        }
        let mut cur_segs = self.segments.clone();
        let mut next = self
            .rebuild_state(&cur_segs)
            .map_err(map_builder_walk_err)?;
        let mut qids = Vec::with_capacity(wnames.len());
        for (idx, w) in wnames.iter().enumerate() {
            if w == "." {
                qids.push(self.trail_qid(&cur_segs));
                continue;
            }
            if w == ".." {
                let _ = cur_segs.pop();
                next = self
                    .rebuild_state(&cur_segs)
                    .map_err(map_builder_walk_err)?;
                qids.push(self.trail_qid(&cur_segs));
                continue;
            }
            if w == "@@" {
                if let Err(err) = next.finish_active() {
                    let mapped = map_builder_walk_err(err);
                    return if idx == 0 {
                        Err(mapped)
                    } else {
                        Ok((qids, None))
                    };
                }
                let sealed = match self.svc.seal_tree(next).await {
                    Ok(s) => s,
                    Err(err) => {
                        let mapped = map_builder_walk_err(err);
                        return if idx == 0 {
                            Err(mapped)
                        } else {
                            Ok((qids, None))
                        };
                    }
                };
                let sealed_root = match sealed.attach("", &self.uname, self.n_uname).await {
                    Ok(f) => f,
                    Err(err) => return if idx == 0 { Err(err) } else { Ok((qids, None)) },
                };
                qids.push(sealed_root.qid());
                let rest = wnames.get(idx.saturating_add(1)..).unwrap_or(&[]);
                if rest.is_empty() {
                    return Ok((qids, Some(sealed_root)));
                }
                let Ok((mut tail_qids, dest)) = sealed_root.walk(rest).await else {
                    let _ = sealed_root.clunk().await;
                    return Ok((qids, None));
                };
                let _ = sealed_root.clunk().await;
                qids.append(&mut tail_qids);
                return Ok((qids, dest));
            }
            if let Err(err) = next.push_segment(w) {
                let mapped = map_builder_walk_err(err);
                return if idx == 0 {
                    Err(mapped)
                } else {
                    Ok((qids, None))
                };
            }
            if let Err(err) = self.validate_walk_state(&next).await {
                let mapped = map_builder_walk_err(err);
                return if idx == 0 {
                    Err(mapped)
                } else {
                    Ok((qids, None))
                };
            }
            cur_segs.push(w.clone());
            qids.push(self.trail_qid(&cur_segs));
        }

        let last = qids.last().copied().unwrap_or(self.qid);
        Ok((
            qids,
            Some(Arc::new(Self {
                svc: Arc::clone(&self.svc),
                pinned_over: self.pinned_over.clone(),
                dir_prefix: self.dir_prefix.clone(),
                segments: cur_segs,
                uname: self.uname.clone(),
                n_uname: self.n_uname,
                qid: last,
            })),
        ))
    }

    async fn open(&self, flags: OpenFlags) -> F9Result<(Qid, u32)> {
        validate_open_dir(true, flags)?;
        Ok((self.qid, 0))
    }

    async fn create(
        &self,
        _name: &str,
        _flags: OpenFlags,
        _perm: u32,
        _dm_bits: u32,
        _extension: Option<&str>,
    ) -> F9Result<(Qid, u32)> {
        Err(Error::read_only("walk to @@ before creating files"))
    }

    async fn read(&self, _offset: u64, _count: u32) -> F9Result<Bytes> {
        Err(Error::is_dir("cannot read query builder directory"))
    }

    async fn write(&self, _offset: u64, _data: &[u8]) -> F9Result<u32> {
        Err(Error::is_dir("cannot write query builder directory"))
    }

    async fn clunk(&self) -> F9Result<()> {
        Ok(())
    }

    async fn remove(&self) -> F9Result<()> {
        Err(Error::read_only("cannot remove query builder directory"))
    }

    async fn stat(&self) -> F9Result<Stat> {
        let name = self.segments.last().map_or("q", String::as_str);
        Ok(make_stat(name, self.qid, 0o555, 0, true, now_epoch_sec()))
    }

    async fn wstat(&self, _changes: &StatChanges) -> F9Result<()> {
        Err(Error::read_only("query builder metadata is read-only"))
    }

    async fn readdir(&self) -> F9Result<Vec<Stat>> {
        let state = self.rebuild_state(&self.segments)?;
        let names = self.readdir_entries(&state).await;
        let now = now_epoch_sec();
        let mut out = Vec::with_capacity(names.len());
        let mut seen = BTreeSet::new();
        for name in names {
            if !seen.insert(name.clone()) {
                continue;
            }
            let mut child_segs = self.segments.clone();
            child_segs.push(name.clone());
            let qid = self.trail_qid(&child_segs);
            out.push(make_stat(&name, qid, 0o555, 0, true, now));
        }
        out.sort_by(|a, b| compare_paths(&a.name, &b.name));
        Ok(out)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

pub(crate) fn is_query_builder_fid(fid: &dyn Fid) -> bool {
    fid.as_any().is::<QueryBuilderFid>()
}

// ---------------------------------------------------------------------------
// Query Evaluation + Snapshot Structures
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct QuerySpec {
    in_folders: Vec<String>,
    types: Vec<String>,
    where_terms: Vec<String>,
    links_queries: Vec<String>,
    backlinks_targets: Vec<String>,
    orders: Vec<OrderTerm>,
    groups: Vec<OrderTerm>,
    group_raw_paths: Vec<Option<Vec<String>>>,
    selects: Vec<Selection>,
    limit: Option<u64>,
    offset: u64,
    rank: bool,
    flat: bool,
}

#[derive(Clone)]
pub(crate) struct TableColumn {
    pub(crate) header: String,
    pub(crate) writable_path: Option<Vec<String>>,
}

#[derive(Clone)]
pub(crate) struct TableRowData {
    pub(crate) rec_id: B16,
    pub(crate) revision: B32,
    pub(crate) path: String,
    pub(crate) source: String,
    pub(crate) cells: Vec<CoreValue>,
}

#[derive(Clone)]
struct MatchedRecordInfo {
    path: String,
    source: String,
    group_keys: Vec<CoreValue>,
    size: u64,
    mtime: i64,
}

#[derive(Clone)]
enum QueryNodeEntry {
    Dir {
        group_assignments: Vec<(Vec<String>, CoreValue)>,
    },
    ResultJson,
    TableMd,
    RecordFile {
        raw_path: String,
        group_assignments: Vec<(Vec<String>, CoreValue)>,
        size: u64,
        mtime: i64,
    },
}

struct QuerySnapshot {
    initialized: bool,
    nodes: BTreeMap<String, QueryNodeEntry>,
    table_cols: Vec<TableColumn>,
    table_rows: Vec<TableRowData>,
    table_md_bytes: Bytes,
    results_json_bytes: Bytes,
    versions: BTreeMap<String, u64>,
    extra_groups: BTreeSet<Vec<String>>,
}

impl Default for QuerySnapshot {
    fn default() -> Self {
        let mut versions = BTreeMap::new();
        versions.insert(String::new(), 1);
        Self {
            initialized: false,
            nodes: BTreeMap::new(),
            table_cols: Vec::new(),
            table_rows: Vec::new(),
            table_md_bytes: Bytes::new(),
            results_json_bytes: Bytes::new(),
            versions,
            extra_groups: BTreeSet::new(),
        }
    }
}

struct QueryTreeService {
    store: Arc<CollectionStore>,
    over_service: Arc<dyn Service>,
    spec: QuerySpec,
    portal_hub: Arc<PortalHub>,
    qid_ns: String,
    event_log: Arc<EventLog>,
    snapshot: Mutex<QuerySnapshot>,
    refresh_lock: Mutex<()>,
    dirty: AtomicBool,
    last_store_seq: AtomicU64,
    watcher_task: StdMutex<Option<JoinHandle<()>>>,
}

impl Drop for QueryTreeService {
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

impl QueryTreeService {
    fn new(
        store: &Arc<CollectionStore>,
        over_service: Arc<dyn Service>,
        spec: QuerySpec,
        portal_hub: Arc<PortalHub>,
        qid_ns: String,
    ) -> Arc<Self> {
        let svc = Arc::new(Self {
            store: Arc::clone(store),
            over_service,
            spec,
            portal_hub,
            qid_ns,
            event_log: Arc::new(EventLog::new(16_384)),
            snapshot: Mutex::new(QuerySnapshot::default()),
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
        Arc::new(SharedQueryTree(self))
    }

    fn qid_for(&self, rel: &str, is_dir: bool, ver: u64) -> Qid {
        let path = qid_path(
            &self.qid_ns,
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
        let over_sizes = collect_service_sizes(self.over_service.as_ref())
            .await
            .unwrap_or_default();
        let eval_data = self.evaluate_snapshot(&over_sizes).await?;

        let mut snap = self.snapshot.lock().await;
        let emit_events = snap.initialized;
        let extra_groups = snap.extra_groups.clone();
        let next_nodes = build_query_tree_nodes(&self.spec, &eval_data.rows, &extra_groups);
        let old_nodes = snap.nodes.clone();

        update_dotfs_diff(
            &self.event_log,
            emit_events,
            &old_nodes,
            &next_nodes,
            &mut snap.versions,
            &eval_data,
        );
        snap.nodes = next_nodes;
        snap.table_cols = eval_data.table_cols;
        snap.table_rows = eval_data.table_rows;
        snap.table_md_bytes = eval_data.table_md_bytes;
        snap.results_json_bytes = eval_data.results_json_bytes;
        snap.initialized = true;
        self.last_store_seq.store(target_seq, Ordering::Release);
        self.dirty.store(false, Ordering::Release);
        drop(snap);
        Ok(())
    }

    async fn evaluate_snapshot(
        &self,
        over_sizes: &BTreeMap<String, (u64, i64)>,
    ) -> F9Result<EvaluatedQueryData> {
        let spec = self.spec.clone();
        let sizes = over_sizes.clone();
        self.store
            .with_state(|st| run_spec_in_state(&st.mem_state, &st.entries, &spec, &sizes))
            .await
    }
}

struct EvaluatedQueryData {
    rows: Vec<MatchedRecordInfo>,
    table_cols: Vec<TableColumn>,
    table_rows: Vec<TableRowData>,
    table_md_bytes: Bytes,
    results_json_bytes: Bytes,
}

fn run_spec_in_state(
    mem: &mdbn_core::state::MemState,
    entries: &BTreeMap<String, crate::store::RawEntry>,
    spec: &QuerySpec,
    over_sizes: &BTreeMap<String, (u64, i64)>,
) -> F9Result<EvaluatedQueryData> {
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

    let mut outgoing_filter: Option<BTreeSet<CoreRecordId>> = None;
    let mut extra_wheres = spec.where_terms.clone();
    for f in &spec.in_folders {
        let lit = cel_literal_from_arg(f);
        extra_wheres.push(format!("file.inFolder({lit})"));
    }
    for link_arg in &spec.links_queries {
        if let Some(ids) = find_outgoing_targets(mem, link_arg) {
            outgoing_filter = Some(match outgoing_filter {
                Some(prev) => prev.intersection(&ids).copied().collect(),
                None => ids,
            });
        } else {
            let expr = build_has_link_cel(mem, link_arg);
            extra_wheres.push(expr);
        }
    }
    for back_arg in &spec.backlinks_targets {
        extra_wheres.push(build_has_link_cel(mem, back_arg));
    }

    let combined_where = if extra_wheres.is_empty() {
        None
    } else if extra_wheres.len() == 1 {
        extra_wheres.first().cloned()
    } else {
        Some(
            extra_wheres
                .iter()
                .map(|w| format!("({w})"))
                .collect::<Vec<_>>()
                .join(" && "),
        )
    };

    let has_post_filter = outgoing_filter.is_some();
    let query = Query {
        types: spec.types.clone(),
        where_: combined_where,
        projections: Vec::new(),
        select: spec.selects.clone(),
        order_by: spec.orders.clone(),
        group_by: spec.groups.clone(),
        limit: if has_post_filter { None } else { spec.limit },
        offset: if has_post_filter { 0 } else { spec.offset },
        include_body: false,
        frontmatter_mode: FrontmatterMode::Effective,
        ..Query::default()
    };

    let plan = compile_query(&query, &catalog)
        .map_err(|e| Error::invalid(format!("query compile error: {}", e.message)))?;
    let mut page = execute_query(&plan, mem, &env)
        .map_err(|e| Error::invalid(format!("query execution error: {}", e.message)))?;

    if let Some(ref allowed) = outgoing_filter {
        let mut kept_ids = Vec::new();
        let mut kept_vals = Vec::new();
        for (id, vals) in page.ids.into_iter().zip(page.values) {
            if allowed.contains(&id) {
                kept_ids.push(id);
                kept_vals.push(vals);
            }
        }
        let total = kept_ids.len();
        let start = usize::try_from(spec.offset)
            .unwrap_or(usize::MAX)
            .min(total);
        let end = spec.limit.map_or(total, |l| {
            start
                .saturating_add(usize::try_from(l).unwrap_or(usize::MAX))
                .min(total)
        });
        page.ids = kept_ids.get(start..end).unwrap_or(&[]).to_vec();
        page.values = kept_vals.get(start..end).unwrap_or(&[]).to_vec();
        page.total_count = u64::try_from(total).unwrap_or(u64::MAX);
        page.has_more = end < total;
    }

    Ok(build_evaluated_data(
        mem, entries, spec, &page, &catalog, over_sizes,
    ))
}

fn collect_table_row_cells(
    spec: &QuerySpec,
    table_cols: &[TableColumn],
    path: &str,
    types: &[String],
    vals: &CoreMap,
    eff: &CoreMap,
    sel_map: &CoreMap,
) -> Vec<CoreValue> {
    let mut cells = Vec::with_capacity(table_cols.len());
    cells.push(CoreValue::Text(path.to_owned()));
    for col in table_cols.iter().skip(1) {
        let val = if spec.selects.is_empty() {
            col.writable_path.as_ref().map_or_else(
                || {
                    extract_field_ref(
                        &parse_field_ref(&col.header).unwrap_or(FieldRef::Path),
                        path,
                        types,
                        vals,
                        eff,
                    )
                },
                |fp| lookup_nested(eff, fp).unwrap_or(CoreValue::Null),
            )
        } else {
            sel_map.get(&col.header).cloned().unwrap_or(CoreValue::Null)
        };
        cells.push(val);
    }
    cells
}

struct RawQueryRowData {
    remote_id: B16,
    revision: B32,
    stored: mdbn_core::state::StoredRecord,
    types: Vec<String>,
    vals: CoreMap,
    eff: CoreMap,
    sel_map: CoreMap,
    group_keys: Vec<CoreValue>,
    size: u64,
    mtime: i64,
}

fn collect_raw_query_rows(
    mem: &mdbn_core::state::MemState,
    entries: &BTreeMap<String, crate::store::RawEntry>,
    spec: &QuerySpec,
    page: &QueryPage,
    catalog: &mdbn_core::types::Catalog,
    over_sizes: &BTreeMap<String, (u64, i64)>,
) -> (Vec<RawQueryRowData>, BTreeSet<String>) {
    let mut raw_rows = Vec::with_capacity(page.ids.len());
    let mut auto_keys = BTreeSet::new();

    for (idx, core_id) in page.ids.iter().enumerate() {
        let Some(stored) = mem.record(core_id) else {
            continue;
        };
        let doc = CoreDocument::parse_at(&stored.path, stored.source.as_ref());
        let fm = doc.frontmatter();
        let types = catalog.membership(&stored.path, fm).types;
        let vals = catalog.record_values(&stored.path, &types, fm);
        let eff = catalog.effective_frontmatter(&types, &vals);
        if spec.selects.is_empty() {
            for (k, _) in eff.iter() {
                auto_keys.insert(k.to_owned());
            }
        }
        let meta = entries.get(&stored.path).and_then(|e| match &e.kind {
            RawEntryKind::Record {
                remote_id,
                revision,
                ..
            } => Some((*remote_id, *revision, e.mtime_sec)),
            _ => None,
        });
        let Some((remote_id, revision, entry_mtime)) = meta else {
            continue;
        };
        let sel_map = page.values.get(idx).cloned().unwrap_or_default();
        let mut group_keys = Vec::with_capacity(spec.groups.len());
        for g in &spec.groups {
            group_keys.push(extract_field_ref(
                &g.field,
                &stored.path,
                &types,
                &vals,
                &eff,
            ));
        }
        let (size, mtime) = over_sizes
            .get(&stored.path)
            .copied()
            .unwrap_or_else(|| (u64::try_from(stored.source.len()).unwrap_or(0), entry_mtime));
        raw_rows.push(RawQueryRowData {
            remote_id,
            revision,
            stored,
            types,
            vals,
            eff,
            sel_map,
            group_keys,
            size,
            mtime,
        });
    }

    (raw_rows, auto_keys)
}

fn build_evaluated_data(
    mem: &mdbn_core::state::MemState,
    entries: &BTreeMap<String, crate::store::RawEntry>,
    spec: &QuerySpec,
    page: &QueryPage,
    catalog: &mdbn_core::types::Catalog,
    over_sizes: &BTreeMap<String, (u64, i64)>,
) -> EvaluatedQueryData {
    let (raw_rows, auto_keys) =
        collect_raw_query_rows(mem, entries, spec, page, catalog, over_sizes);
    let table_cols = build_table_columns(spec, &auto_keys);
    let mut rows = Vec::with_capacity(raw_rows.len());
    let mut table_rows = Vec::with_capacity(raw_rows.len());
    let mut json_rows = Vec::with_capacity(raw_rows.len());

    for row in raw_rows {
        let cells = collect_table_row_cells(
            spec,
            &table_cols,
            &row.stored.path,
            &row.types,
            &row.vals,
            &row.eff,
            &row.sel_map,
        );

        let mut jrow = JsonMap::new();
        jrow.insert(
            "id".to_owned(),
            JsonValue::String(mdbn_core::ids::Uuid(row.remote_id.0).to_string()),
        );
        jrow.insert(
            "path".to_owned(),
            JsonValue::String(row.stored.path.clone()),
        );
        let values_json = if spec.selects.is_empty() {
            core_map_to_json(&row.eff)
        } else {
            core_map_to_json(&row.sel_map)
        };
        jrow.insert("values".to_owned(), values_json);
        json_rows.push(JsonValue::Object(jrow));

        rows.push(MatchedRecordInfo {
            path: row.stored.path.clone(),
            source: row.stored.source.as_ref().to_owned(),
            group_keys: row.group_keys,
            size: row.size,
            mtime: row.mtime,
        });
        table_rows.push(TableRowData {
            rec_id: row.remote_id,
            revision: row.revision,
            path: row.stored.path,
            source: row.stored.source.as_ref().to_owned(),
            cells,
        });
    }

    let md = render_markdown_table(&table_cols, &table_rows);
    let results_json = serialize_results_json(page, json_rows);
    EvaluatedQueryData {
        rows,
        table_cols,
        table_rows,
        table_md_bytes: Bytes::from(md.into_bytes()),
        results_json_bytes: Bytes::from(results_json),
    }
}

fn build_table_columns(spec: &QuerySpec, auto_keys: &BTreeSet<String>) -> Vec<TableColumn> {
    let mut cols = vec![TableColumn {
        header: "path".to_owned(),
        writable_path: None,
    }];
    if !spec.selects.is_empty() {
        for sel in &spec.selects {
            match sel {
                Selection::Field(f) => {
                    let h = field_ref_header(f);
                    let wp = match f {
                        FieldRef::Effective(p) | FieldRef::Persisted(p) => Some(p.clone()),
                        _ => None,
                    };
                    cols.push(TableColumn {
                        header: h,
                        writable_path: wp,
                    });
                }
                Selection::Expr { name, .. } => cols.push(TableColumn {
                    header: name.clone(),
                    writable_path: None,
                }),
            }
        }
        return cols;
    }

    let mut seen = BTreeSet::new();
    seen.insert("path".to_owned());
    for g in &spec.groups {
        let h = field_ref_header(&g.field);
        if seen.insert(h.clone()) {
            let wp = match &g.field {
                FieldRef::Effective(p) | FieldRef::Persisted(p) => Some(p.clone()),
                _ => None,
            };
            cols.push(TableColumn {
                header: h,
                writable_path: wp,
            });
        }
    }
    for k in auto_keys {
        if cols.len() > MAX_AUTO_TABLE_COLS {
            break;
        }
        if seen.insert(k.clone()) {
            cols.push(TableColumn {
                header: k.clone(),
                writable_path: Some(vec![k.clone()]),
            });
        }
    }
    cols
}

fn field_ref_header(f: &FieldRef) -> String {
    match f {
        FieldRef::Path => "path".to_owned(),
        FieldRef::File(n) => format!("file.{n}"),
        FieldRef::Types => "types".to_owned(),
        FieldRef::Effective(p) | FieldRef::Persisted(p) => p.join("."),
        FieldRef::Projection(n) => format!("projection.{n}"),
    }
}

fn extract_field_ref(
    field: &FieldRef,
    path: &str,
    types: &[String],
    persisted: &CoreMap,
    effective: &CoreMap,
) -> CoreValue {
    match field {
        FieldRef::Path => CoreValue::Text(path.to_owned()),
        FieldRef::Types => CoreValue::List(types.iter().cloned().map(CoreValue::Text).collect()),
        FieldRef::Effective(fp) => lookup_nested(effective, fp).unwrap_or(CoreValue::Null),
        FieldRef::Persisted(fp) => lookup_nested(persisted, fp).unwrap_or(CoreValue::Null),
        FieldRef::File(name) => extract_file_meta(name, path),
        FieldRef::Projection(_) => CoreValue::Null,
    }
}

fn extract_file_meta(name: &str, path: &str) -> CoreValue {
    let (folder, fname) = path.rsplit_once('/').unwrap_or(("", path));
    let (basename, ext) = fname.rsplit_once('.').unwrap_or((fname, ""));
    match name {
        "path" => CoreValue::Text(path.to_owned()),
        "name" => CoreValue::Text(fname.to_owned()),
        "basename" => CoreValue::Text(basename.to_owned()),
        "folder" => CoreValue::Text(folder.to_owned()),
        "ext" => CoreValue::Text(ext.to_owned()),
        _ => CoreValue::Null,
    }
}

fn lookup_nested(map: &CoreMap, path: &[String]) -> Option<CoreValue> {
    let (head, tail) = path.split_first()?;
    let mut cur = map.get(head)?;
    for seg in tail {
        cur = cur.get(seg)?;
    }
    Some(cur.clone())
}

fn serialize_results_json(page: &QueryPage, rows: Vec<JsonValue>) -> Vec<u8> {
    let mut root = JsonMap::new();
    root.insert(
        "total_count".to_owned(),
        JsonValue::Number(serde_json::Number::from(page.total_count)),
    );
    root.insert("has_more".to_owned(), JsonValue::Bool(page.has_more));
    root.insert("rows".to_owned(), JsonValue::Array(rows));
    if let Some(ref groups) = page.groups {
        let jgroups: Vec<JsonValue> = groups
            .iter()
            .map(|g| {
                let mut m = JsonMap::new();
                m.insert("values".to_owned(), core_map_to_json(&g.values));
                m.insert(
                    "count".to_owned(),
                    JsonValue::Number(serde_json::Number::from(g.count)),
                );
                m.insert("summaries".to_owned(), core_map_to_json(&g.summaries));
                JsonValue::Object(m)
            })
            .collect();
        root.insert("groups".to_owned(), JsonValue::Array(jgroups));
    }
    serde_json::to_vec_pretty(&JsonValue::Object(root)).unwrap_or_else(|_| b"{}".to_vec())
}

fn find_outgoing_targets(
    mem: &mdbn_core::state::MemState,
    arg: &str,
) -> Option<BTreeSet<CoreRecordId>> {
    let clean = arg.trim().trim_matches('/');
    let rec = [clean.to_owned(), format!("{clean}.md")]
        .into_iter()
        .find_map(|candidate| match mem.at_path_key(&path_key(&candidate)) {
            Some(PathHolder::Record(id)) => mem.record(&id),
            _ => None,
        })?;
    let cat = mem.catalog();
    let parsed = record_links(&cat, &rec.path, &rec.source);
    let mut out = BTreeSet::new();
    for link in parsed {
        if let mdbn_core::links::Resolution::Record(id) = resolve_link(&link, &rec.path, mem) {
            out.insert(id);
        }
    }
    Some(out)
}

fn build_has_link_cel(mem: &mdbn_core::state::MemState, arg: &str) -> String {
    let clean = arg.trim();
    if let Some(rec) = [
        clean.trim_matches('/').to_owned(),
        format!("{}.md", clean.trim_matches('/')),
    ]
    .into_iter()
    .find_map(|c| match mem.at_path_key(&path_key(&c)) {
        Some(PathHolder::Record(id)) => mem.record(&id),
        _ => None,
    }) {
        let rooted = format!("/{}", rec.path);
        let lit = cel_literal_from_arg(&rooted);
        return format!("file.hasLink(link({lit}))");
    }
    let is_md_ext = std::path::Path::new(clean)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("md"));
    let link_arg = if clean.starts_with("[[") || clean.contains('/') || is_md_ext {
        clean.to_owned()
    } else {
        format!("[[{clean}]]")
    };
    let lit = cel_literal_from_arg(&link_arg);
    format!("file.hasLink(link({lit}))")
}

// ---------------------------------------------------------------------------
// Tree Construction + DotFs Diff
// ---------------------------------------------------------------------------

fn build_query_tree_nodes(
    spec: &QuerySpec,
    rows: &[MatchedRecordInfo],
    extra_groups: &BTreeSet<Vec<String>>,
) -> BTreeMap<String, QueryNodeEntry> {
    let mut nodes = BTreeMap::new();
    nodes.insert(
        String::new(),
        QueryNodeEntry::Dir {
            group_assignments: Vec::new(),
        },
    );
    nodes.insert("@results.json".to_owned(), QueryNodeEntry::ResultJson);
    nodes.insert("@table.md".to_owned(), QueryNodeEntry::TableMd);

    for extra in extra_groups {
        ensure_group_dir_chain(&mut nodes, extra, &spec.group_raw_paths, rows);
    }

    if spec.groups.is_empty() {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for r in rows {
            let base = r.path.rsplit('/').next().unwrap_or(&r.path).to_owned();
            let entry = counts.entry(base).or_default();
            *entry = entry.saturating_add(1);
        }
        for (idx, r) in rows.iter().enumerate() {
            let base = r.path.rsplit('/').next().unwrap_or(&r.path);
            let mut leaf = if counts.get(base).copied().unwrap_or(0) > 1 && !spec.flat {
                r.path.replace('/', "__")
            } else {
                base.to_owned()
            };
            if spec.rank {
                leaf = format!("{:03}-{leaf}", idx.saturating_add(1));
            }
            let final_leaf = disambiguate_leaf(&nodes, "", &leaf);
            nodes.insert(
                final_leaf,
                QueryNodeEntry::RecordFile {
                    raw_path: r.path.clone(),
                    group_assignments: Vec::new(),
                    size: r.size,
                    mtime: r.mtime,
                },
            );
        }
        return nodes;
    }

    for (idx, r) in rows.iter().enumerate() {
        let mut dir_segs = Vec::with_capacity(r.group_keys.len());
        let mut assignments = Vec::new();
        for (gi, gval) in r.group_keys.iter().enumerate() {
            dir_segs.push(encode_group_segment(gval));
            if let Some(Some(fp)) = spec.group_raw_paths.get(gi) {
                assignments.push((fp.clone(), gval.clone()));
            }
        }
        ensure_group_dir_chain_with_vals(
            &mut nodes,
            &dir_segs,
            &spec.group_raw_paths,
            &r.group_keys,
        );
        let dir_rel = dir_segs.join("/");
        let base = r.path.rsplit('/').next().unwrap_or(&r.path);
        let mut leaf = if spec.rank {
            format!("{:03}-{base}", idx.saturating_add(1))
        } else {
            base.to_owned()
        };
        leaf = disambiguate_leaf(&nodes, &dir_rel, &leaf);
        let full = join_rel(&dir_rel, &leaf);
        nodes.insert(
            full,
            QueryNodeEntry::RecordFile {
                raw_path: r.path.clone(),
                group_assignments: assignments,
                size: r.size,
                mtime: r.mtime,
            },
        );
    }
    nodes
}

fn ensure_group_dir_chain(
    nodes: &mut BTreeMap<String, QueryNodeEntry>,
    segs: &[String],
    raw_paths: &[Option<Vec<String>>],
    _rows: &[MatchedRecordInfo],
) {
    let vals: Vec<CoreValue> = segs.iter().map(|s| decode_group_segment(s)).collect();
    ensure_group_dir_chain_with_vals(nodes, segs, raw_paths, &vals);
}

fn ensure_group_dir_chain_with_vals(
    nodes: &mut BTreeMap<String, QueryNodeEntry>,
    segs: &[String],
    raw_paths: &[Option<Vec<String>>],
    vals: &[CoreValue],
) {
    let mut cur_path = String::new();
    let mut acc_assign = Vec::new();
    for (idx, seg) in segs.iter().enumerate() {
        cur_path = join_rel(&cur_path, seg);
        if let Some(Some(fp)) = raw_paths.get(idx)
            && let Some(val) = vals.get(idx)
        {
            acc_assign.push((fp.clone(), val.clone()));
        }
        nodes
            .entry(cur_path.clone())
            .or_insert_with(|| QueryNodeEntry::Dir {
                group_assignments: acc_assign.clone(),
            });
    }
}

fn disambiguate_leaf(
    nodes: &BTreeMap<String, QueryNodeEntry>,
    dir_rel: &str,
    leaf: &str,
) -> String {
    let first = join_rel(dir_rel, leaf);
    if !nodes.contains_key(&first) {
        return leaf.to_owned();
    }
    for n in 2_usize..=1000 {
        let candidate = if let Some((stem, ext)) = leaf.rsplit_once('.') {
            format!("{stem}-{n}.{ext}")
        } else {
            format!("{leaf}-{n}")
        };
        if !nodes.contains_key(&join_rel(dir_rel, &candidate)) {
            return candidate;
        }
    }
    leaf.to_owned()
}

fn update_dotfs_diff(
    event_log: &Arc<EventLog>,
    emit_events: bool,
    old_nodes: &BTreeMap<String, QueryNodeEntry>,
    next_nodes: &BTreeMap<String, QueryNodeEntry>,
    versions: &mut BTreeMap<String, u64>,
    eval_data: &EvaluatedQueryData,
) {
    for path in old_nodes.keys() {
        if !next_nodes.contains_key(path) && emit_events {
            let _ = event_log.push_with(|seq| EventRecord::Del {
                seq,
                path: to_dotfs_path(path),
                dev: None,
            });
            versions.remove(path);
        }
    }
    for (path, entry) in next_nodes {
        let new_hash = match entry {
            QueryNodeEntry::Dir { .. } => None,
            QueryNodeEntry::ResultJson => Some(b3_hash(&eval_data.results_json_bytes)),
            QueryNodeEntry::TableMd => Some(b3_hash(&eval_data.table_md_bytes)),
            QueryNodeEntry::RecordFile { raw_path, .. } => {
                let src = eval_data
                    .rows
                    .iter()
                    .find(|r| r.path == *raw_path)
                    .map_or("", |r| r.source.as_str());
                Some(b3_hash(&Bytes::copy_from_slice(src.as_bytes())))
            }
        };
        let old_ver = versions.get(path).copied().unwrap_or(0);
        let changed = old_ver == 0
            || !old_nodes.contains_key(path)
            || matches!(entry, QueryNodeEntry::TableMd | QueryNodeEntry::ResultJson);
        if changed && emit_events {
            let idx_entry = node_to_index_entry(path, entry, new_hash, eval_data, old_ver.max(1));
            let seq = event_log.push_with(|seq| {
                let mut e = idx_entry.clone();
                e.version = seq;
                EventRecord::Put {
                    seq,
                    entry: e,
                    dev: None,
                }
            });
            versions.insert(path.clone(), seq);
        } else {
            versions.entry(path.clone()).or_insert(1);
        }
    }
}

fn node_to_index_entry(
    path: &str,
    entry: &QueryNodeEntry,
    hash: Option<String>,
    eval_data: &EvaluatedQueryData,
    ver: u64,
) -> IndexEntry {
    match entry {
        QueryNodeEntry::Dir { .. } => IndexEntry {
            path: to_dotfs_path(path),
            entry_type: IndexEntryType::Dir,
            mode: 0o755,
            length: 0,
            mtime: now_epoch_sec_i64(),
            version: ver,
            hash: None,
            flags: Flags::empty(),
            target: None,
        },
        QueryNodeEntry::ResultJson => IndexEntry {
            path: to_dotfs_path(path),
            entry_type: IndexEntryType::File,
            mode: 0o444,
            length: u64::try_from(eval_data.results_json_bytes.len()).unwrap_or(0),
            mtime: now_epoch_sec_i64(),
            version: ver,
            hash,
            flags: Flags::empty(),
            target: None,
        },
        QueryNodeEntry::TableMd => IndexEntry {
            path: to_dotfs_path(path),
            entry_type: IndexEntryType::File,
            mode: 0o644,
            length: u64::try_from(eval_data.table_md_bytes.len()).unwrap_or(0),
            mtime: now_epoch_sec_i64(),
            version: ver,
            hash,
            flags: Flags::empty(),
            target: None,
        },
        QueryNodeEntry::RecordFile { size, mtime, .. } => IndexEntry {
            path: to_dotfs_path(path),
            entry_type: IndexEntryType::File,
            mode: 0o644,
            length: *size,
            mtime: *mtime,
            version: ver,
            hash,
            flags: Flags::empty(),
            target: None,
        },
    }
}

// ---------------------------------------------------------------------------
// Shared Editable Markdown Table + Invertible Group Helpers
// ---------------------------------------------------------------------------

pub(crate) fn render_markdown_table(cols: &[TableColumn], rows: &[TableRowData]) -> String {
    let mut out = String::new();
    out.push('|');
    for col in cols {
        out.push(' ');
        out.push_str(&escape_md_cell(&col.header));
        out.push_str(" |");
    }
    out.push('\n');
    out.push('|');
    for _ in cols {
        out.push_str(" --- |");
    }
    out.push('\n');
    for row in rows {
        out.push('|');
        for (idx, cell) in row.cells.iter().enumerate() {
            let _ = idx;
            out.push(' ');
            out.push_str(&escape_md_cell(&format_cell_value(cell)));
            out.push_str(" |");
        }
        out.push('\n');
    }
    out
}

fn escape_md_cell(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '|' => out.push_str("\\|"),
            '\n' | '\r' => out.push(' '),
            other => out.push(other),
        }
    }
    out
}

fn format_cell_value(v: &CoreValue) -> String {
    match v {
        CoreValue::Null => String::new(),
        CoreValue::Bool(b) => b.to_string(),
        CoreValue::Int(i) => i.to_string(),
        CoreValue::Float(f) => f.to_string(),
        CoreValue::Text(s) => s.clone(),
        CoreValue::List(_) | CoreValue::Map(_) => v.to_json(),
    }
}

pub(crate) fn parse_markdown_table(src: &str) -> F9Result<(Vec<String>, Vec<Vec<String>>)> {
    let mut non_empty = Vec::new();
    for line in src.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() && trimmed.starts_with('|') {
            non_empty.push(trimmed);
        }
    }
    if non_empty.len() < 2 {
        return Err(Error::invalid(
            "markdown table requires header and separator lines",
        ));
    }
    let headers = parse_md_row(non_empty.first().copied().unwrap_or(""));
    if headers.is_empty() {
        return Err(Error::invalid("empty table header row"));
    }
    let mut rows = Vec::new();
    for line in non_empty.iter().skip(2) {
        let cells = parse_md_row(line);
        if cells.len() != headers.len() {
            return Err(Error::invalid(format!(
                "table row column count {} != header count {}",
                cells.len(),
                headers.len()
            )));
        }
        rows.push(cells);
    }
    Ok((headers, rows))
}

fn parse_md_row(line: &str) -> Vec<String> {
    let trimmed = line.trim().strip_prefix('|').unwrap_or(line);
    let inner = trimmed.strip_suffix('|').unwrap_or(trimmed);
    let mut cells = Vec::new();
    let mut cur = String::new();
    let mut escaped = false;
    for ch in inner.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '|' {
            cells.push(cur.trim().to_owned());
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    cells.push(cur.trim().to_owned());
    cells
}

pub(crate) async fn commit_markdown_table_edit(
    store: &CollectionStore,
    cols: &[TableColumn],
    rows: &[TableRowData],
    base_text: &str,
    edited_text: &str,
) -> F9Result<()> {
    let (base_headers, base_rows) = parse_markdown_table(base_text)?;
    let (new_headers, new_rows) = parse_markdown_table(edited_text)?;
    if base_headers != new_headers || new_headers.len() != cols.len() {
        return Err(Error::invalid(
            "cannot add, remove, or reorder table columns",
        ));
    }

    let base_by_path: BTreeMap<String, Vec<String>> = base_rows
        .into_iter()
        .filter_map(|r| r.first().cloned().map(|p| (p, r)))
        .collect();
    let orig_by_path: BTreeMap<&str, &TableRowData> =
        rows.iter().map(|r| (r.path.as_str(), r)).collect();

    let mut ops = Vec::new();
    for new_row in new_rows {
        let Some(row_path) = new_row.first() else {
            continue;
        };
        let Some(old_row) = base_by_path.get(row_path) else {
            return Err(Error::invalid(format!(
                "unknown record path `{row_path}` in @table.md"
            )));
        };
        let Some(orig) = orig_by_path.get(row_path.as_str()) else {
            return Err(Error::not_found(format!("missing record `{row_path}`")));
        };
        let mut patches = Vec::new();
        for (ci, (new_cell, old_cell)) in new_row.iter().zip(old_row.iter()).enumerate() {
            if new_cell == old_cell {
                continue;
            }
            let Some(col) = cols.get(ci) else {
                continue;
            };
            let Some(ref fp) = col.writable_path else {
                return Err(Error::invalid(format!(
                    "table column `{}` is read-only",
                    col.header
                )));
            };
            let old_typed = orig.cells.get(ci).unwrap_or(&CoreValue::Null);
            let typed = coerce_cell_value(old_typed, new_cell);
            patches.push((fp.clone(), typed));
        }
        if !patches.is_empty() {
            let dm = build_datamap_patch(&orig.source, row_path, &patches)?;
            if !dm.is_empty() {
                ops.push(Op::Update(Update {
                    id: orig.rec_id,
                    patch: Some(DataMap(dm)),
                    unset: None,
                    add: None,
                    remove: None,
                    body: None,
                    body_edits: None,
                    body_base: None,
                    body_base_text: None,
                    base: None,
                    if_revision: Some(orig.revision),
                    update_refs: None,
                }));
            }
        }
    }

    if !ops.is_empty() {
        store.submit_mutation_ops(ops).await.map_err(Error::from)?;
    }
    Ok(())
}

pub(crate) fn coerce_cell_value(old: &CoreValue, cell: &str) -> CoreValue {
    let t = cell.trim();
    match old {
        CoreValue::Text(_) => {
            if t.is_empty() {
                CoreValue::Null
            } else {
                CoreValue::Text(cell.to_owned())
            }
        }
        CoreValue::Bool(_) => match t {
            "true" => CoreValue::Bool(true),
            "false" => CoreValue::Bool(false),
            "" | "null" => CoreValue::Null,
            _ => CoreValue::Text(cell.to_owned()),
        },
        CoreValue::Int(_) => t
            .parse::<i64>()
            .map(CoreValue::Int)
            .or_else(|_| t.parse::<f64>().ok().and_then(CoreValue::float).ok_or(()))
            .unwrap_or_else(|()| {
                if t.is_empty() || t == "null" {
                    CoreValue::Null
                } else {
                    CoreValue::Text(cell.to_owned())
                }
            }),
        CoreValue::Float(_) => t
            .parse::<f64>()
            .ok()
            .and_then(CoreValue::float)
            .unwrap_or_else(|| {
                if t.is_empty() || t == "null" {
                    CoreValue::Null
                } else {
                    CoreValue::Text(cell.to_owned())
                }
            }),
        CoreValue::List(_) | CoreValue::Map(_) => serde_json::from_str::<JsonValue>(t).map_or_else(
            |_| CoreValue::Text(cell.to_owned()),
            |jv| json_to_core_value(&jv),
        ),
        CoreValue::Null => {
            if t.is_empty() || t == "null" {
                CoreValue::Null
            } else if t == "true" {
                CoreValue::Bool(true)
            } else if t == "false" {
                CoreValue::Bool(false)
            } else if let Ok(i) = t.parse::<i64>() {
                CoreValue::Int(i)
            } else if let Ok(f) = t.parse::<f64>()
                && let Some(v) = CoreValue::float(f)
            {
                v
            } else if (t.starts_with('[') || t.starts_with('{'))
                && let Ok(jv) = serde_json::from_str::<JsonValue>(t)
            {
                json_to_core_value(&jv)
            } else {
                CoreValue::Text(cell.to_owned())
            }
        }
    }
}

pub(crate) fn build_datamap_patch(
    source: &str,
    path: &str,
    edits: &[(Vec<String>, CoreValue)],
) -> F9Result<Vec<(String, WireValue)>> {
    let doc = CoreDocument::parse_at(path, source);
    let mut fm = doc.frontmatter().clone();
    let mut touched_tops = BTreeSet::new();
    for (fp, val) in edits {
        let Some((top, tail)) = fp.split_first() else {
            continue;
        };
        touched_tops.insert(top.clone());
        if tail.is_empty() {
            fm.insert(top.clone(), val.clone());
        } else {
            let mut sub = match fm.get(top) {
                Some(CoreValue::Map(m)) => m.clone(),
                None | Some(CoreValue::Null) => CoreMap::new(),
                _ => {
                    return Err(Error::invalid(format!(
                        "frontmatter field `{top}` is not a mapping"
                    )));
                }
            };
            insert_nested_map(&mut sub, tail, val.clone())?;
            fm.insert(top.clone(), CoreValue::Map(sub));
        }
    }
    let mut out = Vec::new();
    for top in touched_tops {
        if let Some(v) = fm.get(&top) {
            out.push((top, core_value_to_wire(v)));
        }
    }
    Ok(out)
}

fn insert_nested_map(map: &mut CoreMap, tail: &[String], val: CoreValue) -> F9Result<()> {
    let Some((head, rest)) = tail.split_first() else {
        return Ok(());
    };
    if rest.is_empty() {
        map.insert(head.clone(), val);
        return Ok(());
    }
    let mut sub = match map.get(head) {
        Some(CoreValue::Map(m)) => m.clone(),
        None | Some(CoreValue::Null) => CoreMap::new(),
        _ => {
            return Err(Error::invalid(format!(
                "nested field `{head}` is not a mapping"
            )));
        }
    };
    insert_nested_map(&mut sub, rest, val)?;
    map.insert(head.clone(), CoreValue::Map(sub));
    Ok(())
}

pub(crate) fn encode_group_segment(val: &CoreValue) -> String {
    let raw = match val {
        CoreValue::Null => "_null".to_owned(),
        CoreValue::Bool(b) => b.to_string(),
        CoreValue::Int(i) => i.to_string(),
        CoreValue::Float(f) => f.to_string(),
        CoreValue::Text(s) => {
            if s.is_empty() {
                "_empty".to_owned()
            } else {
                s.clone()
            }
        }
        other => other.to_json(),
    };
    raw.replace('/', "%2F")
}

pub(crate) fn decode_group_segment(seg: &str) -> CoreValue {
    let decoded = decode_component(seg);
    if decoded == "_null" {
        CoreValue::Null
    } else if decoded == "_empty" {
        CoreValue::Text(String::new())
    } else if decoded == "true" {
        CoreValue::Bool(true)
    } else if decoded == "false" {
        CoreValue::Bool(false)
    } else if let Ok(i) = decoded.parse::<i64>() {
        CoreValue::Int(i)
    } else if let Ok(f) = decoded.parse::<f64>()
        && let Some(cv) = CoreValue::float(f)
    {
        cv
    } else {
        CoreValue::Text(decoded)
    }
}

pub(crate) async fn move_record_across_groups(
    store: &CollectionStore,
    rec_path: &str,
    new_leaf_name: &str,
    assignments: &[(Vec<String>, CoreValue)],
) -> F9Result<()> {
    let Some((remote_id, rev, src)) = store.record_meta_at(rec_path).await else {
        return Err(Error::not_found(format!("missing record `{rec_path}`")));
    };
    let mut ops = Vec::new();
    let dm = build_datamap_patch(&src, rec_path, assignments)?;
    if !dm.is_empty() {
        ops.push(Op::Update(Update {
            id: remote_id,
            patch: Some(DataMap(dm)),
            unset: None,
            add: None,
            remove: None,
            body: None,
            body_edits: None,
            body_base: None,
            body_base_text: None,
            base: None,
            if_revision: Some(rev),
            update_refs: None,
        }));
    }
    let old_leaf = rec_path.rsplit('/').next().unwrap_or(rec_path);
    if new_leaf_name != old_leaf {
        let new_rec_path = join_rel(rel_parent(rec_path), new_leaf_name);
        ops.push(Op::Rename(Rename {
            id: remote_id,
            from: rec_path.to_owned(),
            to: new_rec_path,
            update_refs: true,
            if_revision: ops.is_empty().then_some(rev),
        }));
    }
    if !ops.is_empty() {
        store.submit_mutation_ops(ops).await.map_err(Error::from)?;
    }
    Ok(())
}

pub(crate) async fn create_grouped_record(
    store: &CollectionStore,
    target_rel: &str,
    type_hint: Option<&str>,
    assignments: &[(Vec<String>, CoreValue)],
) -> F9Result<()> {
    let mut fm_map = CoreMap::new();
    for (fp, val) in assignments {
        let Some((top, tail)) = fp.split_first() else {
            continue;
        };
        if tail.is_empty() {
            fm_map.insert(top.clone(), val.clone());
        } else {
            let mut sub = CoreMap::new();
            insert_nested_map(&mut sub, tail, val.clone())?;
            fm_map.insert(top.clone(), CoreValue::Map(sub));
        }
    }
    let dm_pairs: Vec<(String, WireValue)> = fm_map
        .iter()
        .map(|(k, v)| (k.to_owned(), core_value_to_wire(v)))
        .collect();
    let op = Op::Create(Create {
        id: new_uuid_v7(),
        path: Some(target_rel.to_owned()),
        type_name: type_hint.map(ToOwned::to_owned),
        frontmatter: (!dm_pairs.is_empty()).then_some(DataMap(dm_pairs)),
        body: Some(mdbase_connect_client::types::Text::Inline(String::new())),
        document: None,
    });
    store
        .submit_mutation_ops(vec![op])
        .await
        .map_err(Error::from)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// SharedQueryTree + DotFs + Sealed Tree Fid
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct SharedQueryTree(Arc<QueryTreeService>);

#[async_trait]
impl Service for SharedQueryTree {
    async fn attach(
        &self,
        aname: &str,
        uname: &str,
        _n_uname: Option<u32>,
    ) -> F9Result<Arc<dyn Fid>> {
        self.0.ensure_fresh(false).await?;
        let snap = self.0.snapshot.lock().await;
        let root_ver = snap.versions.get("").copied().unwrap_or(1);
        drop(snap);
        let root_fid: Arc<dyn Fid> = Arc::new(QueryTreeFid::new(
            Arc::clone(&self.0),
            uname.to_owned(),
            String::new(),
            true,
            self.0.qid_for("", true, root_ver),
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
        Some(Arc::new(SharedQueryDotFs(Arc::clone(&self.0))))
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

struct SharedQueryDotFs(Arc<QueryTreeService>);

#[async_trait]
impl DotFsBackend for SharedQueryDotFs {
    fn capabilities(&self) -> DotFsCaps {
        DotFsCaps::watchable_readonly()
    }

    fn event_log(&self) -> &Arc<EventLog> {
        &self.0.event_log
    }

    async fn snapshot(&self) -> F9Result<(u64, Vec<IndexEntry>)> {
        self.0.ensure_fresh(false).await?;
        let over_sizes = collect_service_sizes(self.0.over_service.as_ref())
            .await
            .unwrap_or_default();
        let eval_data = self.0.evaluate_snapshot(&over_sizes).await?;
        let snap = self.0.snapshot.lock().await;
        let seq = self.0.event_log.current_seq();
        let mut out = Vec::new();
        for (path, entry) in &snap.nodes {
            let ver = snap.versions.get(path).copied().unwrap_or(1);
            out.push(node_to_index_entry(path, entry, None, &eval_data, ver));
        }
        drop(snap);
        out.sort_by(|a, b| compare_paths(&a.path, &b.path));
        Ok((seq, out))
    }

    async fn stat_entry(&self, path: &str) -> F9Result<Option<IndexEntry>> {
        self.0.ensure_fresh(false).await?;
        let rel = path.trim_matches('/');
        let over_sizes = collect_service_sizes(self.0.over_service.as_ref())
            .await
            .unwrap_or_default();
        let eval_data = self.0.evaluate_snapshot(&over_sizes).await?;
        let snap = self.0.snapshot.lock().await;
        let out = snap.nodes.get(rel).map(|entry| {
            let ver = snap.versions.get(rel).copied().unwrap_or(1);
            node_to_index_entry(rel, entry, None, &eval_data, ver)
        });
        drop(snap);
        Ok(out)
    }
}

enum QueryOpenState {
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

type GroupCreateBinding = (String, Vec<(Vec<String>, CoreValue)>);

struct QueryTreeFid {
    tree: Arc<QueryTreeService>,
    uname: String,
    path: StdMutex<String>,
    is_dir: AtomicBool,
    qid: StdMutex<Qid>,
    open: Mutex<Option<QueryOpenState>>,
    pending_group: Mutex<Option<GroupCreateBinding>>,
}

impl QueryTreeFid {
    fn new(
        tree: Arc<QueryTreeService>,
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
            pending_group: Mutex::new(None),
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
        let Some(QueryOpenState::Table {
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
        self.tree.dirty.store(true, Ordering::Release);
        let _ = self.tree.ensure_fresh(true).await;
        Ok(())
    }

    async fn apply_pending_group(&self, take: bool) -> F9Result<()> {
        let binding = {
            let mut g = self.pending_group.lock().await;
            if take { g.take() } else { g.clone() }
        };
        let Some((raw_target, assignments)) = binding else {
            return Ok(());
        };
        if !assignments.is_empty() {
            let leaf = raw_target.rsplit('/').next().unwrap_or(&raw_target);
            move_record_across_groups(&self.tree.store, &raw_target, leaf, &assignments).await?;
        }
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
            let backend: Arc<dyn DotFsBackend> = Arc::new(SharedQueryDotFs(Arc::clone(&self.tree)));
            let dotfs = DotFsService::new(QUERY_DOTFS_NS, backend);
            let dot_fid = dotfs.root_fid_for_user(&self.uname);
            qids.push(dot_fid.qid());
            if rest.is_empty() {
                return Some(Ok(Some(dot_fid)));
            }
            let Ok((mut tail_qids, dest)) = dot_fid.walk(rest).await else {
                let _ = dot_fid.clunk().await;
                return Some(Ok(None));
            };
            let _ = dot_fid.clunk().await;
            qids.append(&mut tail_qids);
            return Some(Ok(dest));
        }
        if PortalHub::is_portal_name(w) {
            let scope = PortalScope {
                dir_prefix: String::new(),
                over_service: Arc::new(SharedQueryTree(Arc::clone(&self.tree))),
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
impl Fid for QueryTreeFid {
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
                let is_dir = matches!(entry, QueryNodeEntry::Dir { .. });
                let ver = snap.versions.get(&next).copied().unwrap_or(1);
                (is_dir, ver)
            });
            drop(snap);
            let Some((is_dir, ver)) = found else {
                let err = Error::not_found(format!("missing path `{next}`"));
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
        let table_bytes = snap.table_md_bytes.clone();
        let json_bytes = snap.results_json_bytes.clone();
        let cols = snap.table_cols.clone();
        let rows = snap.table_rows.clone();
        drop(snap);

        match entry {
            QueryNodeEntry::Dir { .. } => {
                validate_open_dir(true, flags)?;
                let qid = self.tree.qid_for(&path, true, ver);
                self.set_qid(qid);
                *self.open.lock().await = Some(QueryOpenState::Dir);
                Ok((qid, 0))
            }
            QueryNodeEntry::ResultJson => {
                if flags.can_write() || flags.trunc() {
                    return Err(Error::read_only("@results.json is read-only"));
                }
                let qid = self.tree.qid_for(&path, false, ver);
                self.set_qid(qid);
                *self.open.lock().await = Some(QueryOpenState::ReadOnly(json_bytes));
                Ok((qid, 0))
            }
            QueryNodeEntry::TableMd => {
                let qid = self.tree.qid_for(&path, false, ver);
                self.set_qid(qid);
                let base_text = String::from_utf8_lossy(&table_bytes).into_owned();
                let buf = if flags.trunc() {
                    Vec::new()
                } else {
                    table_bytes.to_vec()
                };
                *self.open.lock().await = Some(QueryOpenState::Table {
                    flags,
                    dirty: flags.trunc(),
                    cols,
                    rows,
                    base_text,
                    buffer: buf,
                });
                Ok((qid, 0))
            }
            QueryNodeEntry::RecordFile { raw_path, .. } => {
                let child =
                    walk_open_service(self.tree.over_service.as_ref(), &raw_path, flags).await?;
                let qid = self.tree.qid_for(&path, false, ver);
                self.set_qid(qid);
                *self.open.lock().await = Some(QueryOpenState::Delegated { fid: child });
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
            *self.open.lock().await = Some(QueryOpenState::Dir);
            return Ok((qid, 0));
        }

        let snap = self.tree.snapshot.lock().await;
        let assignments = match snap.nodes.get(&dir) {
            Some(QueryNodeEntry::Dir { group_assignments }) => group_assignments.clone(),
            _ => Vec::new(),
        };
        drop(snap);

        let folder_prefix = self.tree.spec.in_folders.first().map_or("", String::as_str);
        let raw_target = join_rel(folder_prefix, name);
        let type_hint = (self.tree.spec.types.len() == 1)
            .then(|| self.tree.spec.types.first().map(String::as_str))
            .flatten();
        if assignments.is_empty() && type_hint.is_none() {
            let (dir_fid, file_name) =
                walk_parent_for_create(self.tree.over_service.as_ref(), &raw_target).await?;
            let create_res = dir_fid.create(&file_name, flags, perm, 0, None).await;
            if create_res.is_err() {
                let _ = dir_fid.clunk().await;
            }
            let (over_qid, _) = create_res?;
            self.tree.dirty.store(true, Ordering::Release);
            let _ = self.tree.ensure_fresh(true).await;
            let next = join_rel(&dir, name);
            *self.path.lock().unwrap_or_else(PoisonError::into_inner) = next;
            self.is_dir.store(false, Ordering::Release);
            self.set_qid(over_qid);
            *self.open.lock().await = Some(QueryOpenState::Delegated { fid: dir_fid });
            return Ok((over_qid, 0));
        }

        create_grouped_record(&self.tree.store, &raw_target, type_hint, &assignments).await?;
        self.tree.dirty.store(true, Ordering::Release);
        let _ = self.tree.ensure_fresh(true).await;
        let child = walk_open_service(self.tree.over_service.as_ref(), &raw_target, flags).await?;
        let next = join_rel(&dir, name);
        let qid = self.tree.qid_for(&next, false, 1);
        *self.path.lock().unwrap_or_else(PoisonError::into_inner) = next;
        self.is_dir.store(false, Ordering::Release);
        self.set_qid(qid);
        *self.pending_group.lock().await = Some((raw_target, assignments));
        *self.open.lock().await = Some(QueryOpenState::Delegated { fid: child });
        Ok((qid, 0))
    }

    async fn read(&self, offset: u64, count: u32) -> F9Result<Bytes> {
        let delegated_opt = {
            let guard = self.open.lock().await;
            match guard.as_ref() {
                Some(QueryOpenState::Delegated { fid }) => Some(Arc::clone(fid)),
                Some(QueryOpenState::Dir) => {
                    drop(guard);
                    return Err(Error::is_dir("cannot read directory"));
                }
                Some(QueryOpenState::ReadOnly(bytes)) => {
                    let b = slice_bytes(bytes, offset, count);
                    drop(guard);
                    return Ok(b);
                }
                Some(QueryOpenState::Table { flags, buffer, .. }) => {
                    if !flags.can_read() {
                        drop(guard);
                        return Err(Error::perm("fid not open for reading"));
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
        if let Some(fid) = delegated_opt {
            return fid.read(offset, count).await;
        }
        Err(Error::invalid("unreachable"))
    }

    async fn write(&self, offset: u64, data: &[u8]) -> F9Result<u32> {
        let mut guard = self.open.lock().await;
        match guard.as_mut() {
            Some(QueryOpenState::Delegated { fid }) => {
                let child = Arc::clone(fid);
                drop(guard);
                return child.write(offset, data).await;
            }
            Some(QueryOpenState::Table {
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
                    .ok_or_else(|| Error::file_too_big("write offset overflow"))?;
                if end_u64 > MAX_QUERY_FILE_SIZE {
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
            Some(QueryOpenState::ReadOnly(_)) => {
                drop(guard);
                Err(Error::read_only("@results.json is read-only"))
            }
            Some(QueryOpenState::Dir) => {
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
                Some(QueryOpenState::Delegated { fid }) => Some(Arc::clone(fid)),
                _ => None,
            }
        };
        if let Some(child) = child_opt {
            child.fsync().await?;
            self.apply_pending_group(false).await?;
            self.tree.dirty.store(true, Ordering::Release);
            let _ = self.tree.ensure_fresh(true).await;
            return Ok(());
        }
        self.flush_if_table().await
    }

    async fn clunk(&self) -> F9Result<()> {
        let flush_res = self.flush_if_table().await;
        let state = self.open.lock().await.take();
        if let Some(QueryOpenState::Delegated { fid }) = state {
            let res = fid.clunk().await;
            if res.is_ok() {
                if let Err(err) = self.apply_pending_group(true).await {
                    self.tree.dirty.store(true, Ordering::Release);
                    let _ = self.tree.ensure_fresh(true).await;
                    return Err(err);
                }
            } else {
                *self.pending_group.lock().await = None;
            }
            self.tree.dirty.store(true, Ordering::Release);
            let _ = self.tree.ensure_fresh(true).await;
            return res;
        }
        *self.pending_group.lock().await = None;
        flush_res
    }

    async fn remove(&self) -> F9Result<()> {
        *self.pending_group.lock().await = None;
        let path = self.cur_path();
        let taken = self.open.lock().await.take();
        if let Some(QueryOpenState::Delegated { fid }) = taken {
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
            Some(QueryNodeEntry::RecordFile { raw_path, .. }) => {
                unlink_on_service(self.tree.over_service.as_ref(), &raw_path).await?;
                self.tree.dirty.store(true, Ordering::Release);
                let _ = self.tree.ensure_fresh(true).await;
                Ok(())
            }
            Some(QueryNodeEntry::Dir { .. }) if !path.is_empty() => {
                self.tree
                    .snapshot
                    .lock()
                    .await
                    .extra_groups
                    .remove(&path.split('/').map(ToOwned::to_owned).collect::<Vec<_>>());
                self.tree.dirty.store(true, Ordering::Release);
                let _ = self.tree.ensure_fresh(true).await;
                Ok(())
            }
            _ => Err(Error::read_only("cannot remove synthetic query entry")),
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
        let t_len = u64::try_from(snap.table_md_bytes.len()).unwrap_or(0);
        let j_len = u64::try_from(snap.results_json_bytes.len()).unwrap_or(0);
        drop(snap);
        let name = if path.is_empty() {
            "/".to_owned()
        } else {
            path.rsplit('/').next().unwrap_or(&path).to_owned()
        };
        let now = now_epoch_sec();
        match entry {
            QueryNodeEntry::Dir { .. } => {
                let q = self.tree.qid_for(&path, true, ver);
                self.set_qid(q);
                Ok(make_stat(&name, q, 0o755, 0, true, now))
            }
            QueryNodeEntry::ResultJson => {
                let q = self.tree.qid_for(&path, false, ver);
                self.set_qid(q);
                Ok(make_stat(&name, q, 0o444, j_len, false, now))
            }
            QueryNodeEntry::TableMd => {
                let q = self.tree.qid_for(&path, false, ver);
                self.set_qid(q);
                Ok(make_stat(&name, q, 0o644, t_len, false, now))
            }
            QueryNodeEntry::RecordFile { size, mtime, .. } => {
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
                Some(QueryOpenState::Delegated { fid }) => Some(Arc::clone(fid)),
                _ => None,
            }
        };
        if let Some(child) = child_opt {
            return child.wstat(changes).await;
        }
        if changes.size == Some(0) {
            let mut g = self.open.lock().await;
            if let Some(QueryOpenState::Table { buffer, dirty, .. }) = g.as_mut() {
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
        let t_len = u64::try_from(snap.table_md_bytes.len()).unwrap_or(0);
        let j_len = u64::try_from(snap.results_json_bytes.len()).unwrap_or(0);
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
                QueryNodeEntry::Dir { .. } => make_stat(
                    rest,
                    self.tree.qid_for(path, true, ver),
                    0o755,
                    0,
                    true,
                    now,
                ),
                QueryNodeEntry::ResultJson => make_stat(
                    rest,
                    self.tree.qid_for(path, false, ver),
                    0o444,
                    j_len,
                    false,
                    now,
                ),
                QueryNodeEntry::TableMd => make_stat(
                    rest,
                    self.tree.qid_for(path, false, ver),
                    0o644,
                    t_len,
                    false,
                    now,
                ),
                QueryNodeEntry::RecordFile { size, mtime, .. } => make_stat(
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
        if self.tree.spec.groups.is_empty() {
            return Err(Error::unsupported("mkdir in query requires @group"));
        }
        if !is_valid_component(name) || name.starts_with('@') || name == ".fs" {
            return Err(Error::invalid(format!("invalid group directory `{name}`")));
        }
        let dir = self.cur_path();
        let next = join_rel(&dir, name);
        let segs: Vec<String> = next.split('/').map(ToOwned::to_owned).collect();
        if segs.len() > self.tree.spec.groups.len() {
            return Err(Error::invalid("group directory exceeds @group depth"));
        }
        self.tree.snapshot.lock().await.extra_groups.insert(segs);
        self.tree.dirty.store(true, Ordering::Release);
        self.tree.ensure_fresh(true).await?;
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
            Some(QueryNodeEntry::RecordFile { raw_path, .. }) => {
                unlink_on_service(self.tree.over_service.as_ref(), &raw_path).await?;
                self.tree.dirty.store(true, Ordering::Release);
                let _ = self.tree.ensure_fresh(true).await;
                Ok(())
            }
            Some(QueryNodeEntry::Dir { .. }) => {
                self.tree
                    .snapshot
                    .lock()
                    .await
                    .extra_groups
                    .remove(&path.split('/').map(ToOwned::to_owned).collect::<Vec<_>>());
                self.tree.dirty.store(true, Ordering::Release);
                let _ = self.tree.ensure_fresh(true).await;
                Ok(())
            }
            _ => Err(Error::read_only("cannot unlink synthetic query file")),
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

        let Some(QueryNodeEntry::RecordFile {
            raw_path,
            group_assignments: old_assign,
            ..
        }) = src_entry
        else {
            return Err(Error::not_found(format!("missing record `{src_path}`")));
        };
        let Some(QueryNodeEntry::Dir {
            group_assignments: new_assign,
        }) = dst_entry
        else {
            return Err(Error::not_dir("destination is not a query directory"));
        };

        if !self.tree.spec.groups.is_empty() && new_assign.len() < self.tree.spec.groups.len() {
            return Err(Error::invalid(
                "destination directory does not bind all @group levels",
            ));
        }

        if new_assign == old_assign {
            let old_leaf = raw_path.rsplit('/').next().unwrap_or(&raw_path);
            if new_name != old_leaf {
                let dst_raw = join_rel(rel_parent(&raw_path), new_name);
                rename_on_service(self.tree.over_service.as_ref(), &raw_path, &dst_raw).await?;
            }
        } else {
            move_record_across_groups(&self.tree.store, &raw_path, new_name, &new_assign).await?;
        }
        self.tree.dirty.store(true, Ordering::Release);
        let _ = self.tree.ensure_fresh(true).await;
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

// ---------------------------------------------------------------------------
// Backing Service Helpers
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

async fn walk_open_service(
    svc: &dyn Service,
    path: &str,
    flags: OpenFlags,
) -> F9Result<Arc<dyn Fid>> {
    let root = svc.attach("", "query", None).await?;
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

async fn walk_parent_for_create(svc: &dyn Service, rel: &str) -> F9Result<(Arc<dyn Fid>, String)> {
    let root = svc.attach("", "query", None).await?;
    let parent = rel_parent(rel);
    let leaf = rel.rsplit('/').next().unwrap_or(rel).to_owned();
    let mut cur = root;
    if !parent.is_empty() {
        for seg in parent.split('/').filter(|s| !s.is_empty()) {
            if let Ok((_, Some(next))) = cur.walk(&[seg.to_owned()]).await {
                let _ = cur.clunk().await;
                cur = next;
            } else {
                let mk = cur.mkdir(seg, 0o755).await;
                if let Err(e) = mk {
                    let _ = cur.clunk().await;
                    return Err(e);
                }
                let next = match cur.walk(&[seg.to_owned()]).await {
                    Ok((_, Some(f))) => f,
                    Ok((_, None)) => {
                        let _ = cur.clunk().await;
                        return Err(Error::not_found(seg.to_owned()));
                    }
                    Err(e) => {
                        let _ = cur.clunk().await;
                        return Err(e);
                    }
                };
                let _ = cur.clunk().await;
                cur = next;
            }
        }
    }
    Ok((cur, leaf))
}

async fn unlink_on_service(svc: &dyn Service, path: &str) -> F9Result<()> {
    let root = svc.attach("", "query", None).await?;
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

async fn rename_on_service(svc: &dyn Service, old_path: &str, new_path: &str) -> F9Result<()> {
    let old_leaf = old_path.rsplit('/').next().unwrap_or(old_path);
    let new_leaf = new_path.rsplit('/').next().unwrap_or(new_path);
    let root = svc.attach("", "query", None).await?;
    let res = async {
        let old_dir = walk_rel(&root, rel_parent(old_path)).await?;
        let new_dir = walk_rel(&root, rel_parent(new_path)).await;
        let out = match new_dir {
            Ok(dst) => {
                let mv = old_dir.rename_at(old_leaf, dst.as_ref(), new_leaf).await;
                let _ = dst.clunk().await;
                mv
            }
            Err(e) => Err(e),
        };
        let _ = old_dir.clunk().await;
        out
    }
    .await;
    let _ = root.clunk().await;
    res
}

async fn collect_service_sizes(svc: &dyn Service) -> F9Result<BTreeMap<String, (u64, i64)>> {
    const MAX_COLLECT_DEPTH: usize = 32;
    let root = svc.attach("", "query", None).await?;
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
        BTreeSet::from([root_qid.path]),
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
