//! `/srv/structex`: Bidirectional structural-regexp & CEL span transducer.
//!
//! Composes over any `9P` service (`@over/<mount_path>`) using Pike `sam`/`structex`
//! combinators (`@rule/<path>`, `@x`, `@y`, `@n`, `@g`, `@v`, `@cel`, `@file`, `@slice`,
//! sealed by `@@`). Default `/inline` is body-only, seamless, pure native CEL with
//! atomic multi-record `Op::Update` write-back and reactive `9p-dotfs` events.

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
use false9::structex::{
    HoleEval, HoleEvaluator, SpanProgram, SpanReplace, invert_inline_edit, parse_structex,
    project_inline, project_subfiles,
};
use false9::{
    DMDIR, Errno, Error, Fid, Namespace, OpenFlags, Qid, Result as F9Result, Service, Stat,
    StatChanges, StatFs, SubtreeService, is_valid_component, qid_path, validate_open_dir,
};
use mdbase_connect_client::types::{B32, BodyEdit, DataMap, Op, Text, Update, Value as WireValue};
use mdbn_core::cel::{self, CelValue, ast::Expr as CelExpr};
use mdbn_core::doc::Document as CoreDocument;
use mdbn_core::ids::{Hash, RecordId};
use mdbn_core::links::CelLinks;
use mdbn_core::state::StateView as _;
use mdbn_core::value::{Map as CoreMap, Value as CoreValue};
use percent_encoding::percent_decode_str;
use tokio::sync::{Mutex, RwLock};
use tokio::task::JoinHandle;

use crate::provenance::{PortalHub, PortalScope};
use crate::srv_mdbase::{FacetKind, MdbaseFacetService};
use crate::store::{
    CollectionStore, RawEntryKind, core_value_to_wire, json_to_core_value, to_dotfs_path,
};

/// Starter `/_9p/sx/inline.sx` Pike + CEL program: skips `CommonMark` fenced/inline code
/// and escaped `\<\{`, then evaluates `<{ ... }>` holes using native mdbase CEL.
pub const DEFAULT_INLINE_SX: &str = r"y/(?m)^(?:```|~~~)[^\n]*\n[\s\S]*?^(?:```|~~~)[ \t]*$|`[^`\n]+`|\\<\{/ x/<\{((?:[^}]|\}[^>])+)\}>/ cel($1)";

const SX_BUILD_NS: &str = "mdbase-structex-build";
const SX_TREE_NS: &str = "mdbase-structex-tree";
const SX_DOTFS_NS: &str = "mdbase-structex-dotfs";
const MAX_SX_FILE_SIZE: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OverBacking {
    BodyFacet,
    SourceFacet,
    Generic,
}

type SealedSxCacheEntry = (
    Option<Arc<dyn Service>>,
    Vec<String>,
    Arc<StructexTreeService>,
);

fn same_opt_service(a: Option<&Arc<dyn Service>>, b: Option<&Arc<dyn Service>>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => Arc::ptr_eq(x, y),
        _ => false,
    }
}

/// Top-level combinator factory mounted at `/srv/structex`.
pub struct StructexService {
    store: Arc<CollectionStore>,
    ns: RwLock<Option<Weak<Namespace>>>,
    portal_hub: Arc<PortalHub>,
    sealed_cache: Arc<Mutex<Vec<SealedSxCacheEntry>>>,
}

impl StructexService {
    /// Construct `/srv/structex` bound to `store` and `portal_hub`.
    #[must_use]
    pub fn new(store: Arc<CollectionStore>, portal_hub: Arc<PortalHub>) -> Arc<Self> {
        Arc::new(Self {
            store,
            ns: RwLock::new(None),
            portal_hub,
            sealed_cache: Arc::new(Mutex::new(Vec::new())),
        })
    }

    /// Bind the parent [`Namespace`] so `@over/<mount_path>` resolves live services.
    pub async fn set_namespace(&self, ns: &Arc<Namespace>) {
        *self.ns.write().await = Some(Arc::downgrade(ns));
    }

    /// Open an already-scoped builder fid entered via a walk-only `@sx` portal.
    pub(crate) fn open_scoped_fid(self: &Arc<Self>, scope: &PortalScope) -> Arc<dyn Fid> {
        let pinned_over = Some(Arc::clone(&scope.over_service));
        let qid = sx_builder_qid(true, &scope.dir_prefix, &[]);
        Arc::new(SxBuilderFid {
            svc: Arc::clone(self),
            pinned_over,
            dir_prefix: scope.dir_prefix.clone(),
            segments: Vec::new(),
            uname: "portal".to_owned(),
            n_uname: None,
            qid: StdMutex::new(qid),
        })
    }

    async fn resolve_over(
        &self,
        segments: Option<&[String]>,
        pinned: Option<&Arc<dyn Service>>,
    ) -> F9Result<(Arc<dyn Service>, OverBacking)> {
        if let Some(svc) = pinned {
            return Ok((Arc::clone(svc), OverBacking::Generic));
        }
        let Some(segs) = segments else {
            let body_svc: Arc<dyn Service> = MdbaseFacetService::new(
                Arc::clone(&self.store),
                Arc::clone(&self.portal_hub),
                FacetKind::RecordsBody,
            );
            return Ok((body_svc, OverBacking::BodyFacet));
        };
        if segs.is_empty() {
            return Err(Error::invalid("empty @over mount path"));
        }
        let joined = segs.join("/");
        let backing = if joined.ends_with("records/body") {
            OverBacking::BodyFacet
        } else if joined.ends_with("records/source") || joined == "raw" {
            OverBacking::SourceFacet
        } else {
            OverBacking::Generic
        };

        let ns_opt = self.ns.read().await.as_ref().and_then(Weak::upgrade);
        if let Some(ns) = ns_opt {
            let source_path = format!("/{joined}");
            if let Some(resolved) = crate::resolve_valid_over_target(&ns, &source_path).await {
                return Ok((resolved, backing));
            }
        }
        // Fallback for direct `/n/mdbase/records/{body,source}` before namespace binding.
        if backing == OverBacking::BodyFacet {
            return Ok((
                MdbaseFacetService::new(
                    Arc::clone(&self.store),
                    Arc::clone(&self.portal_hub),
                    FacetKind::RecordsBody,
                ),
                OverBacking::BodyFacet,
            ));
        }
        if joined.ends_with("records/source") {
            return Ok((
                MdbaseFacetService::new(
                    Arc::clone(&self.store),
                    Arc::clone(&self.portal_hub),
                    FacetKind::RecordsSource,
                ),
                OverBacking::SourceFacet,
            ));
        }
        Err(Error::not_found(format!("cannot resolve @over/{joined}")))
    }

    async fn load_program(&self, builder: &SxBuilderState) -> F9Result<SpanProgram> {
        if let Some(ref rule_path) = builder.rule_path {
            let source = load_sx_rule(&self.store, rule_path).await?;
            return parse_structex(&source);
        }
        if !builder.ops.is_empty() {
            let source = builder.ops.join(" ");
            return parse_structex(&source);
        }
        parse_structex(DEFAULT_INLINE_SX)
    }

    async fn seal_tree(
        self: &Arc<Self>,
        builder: SxBuilderState,
    ) -> F9Result<Arc<StructexTreeService>> {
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
            return Ok(tree);
        }

        let (over_svc, mut backing) = self
            .resolve_over(
                builder.over_segments.as_deref(),
                builder.pinned_over.as_ref(),
            )
            .await?;
        let scoped_over: Arc<dyn Service> = if builder.dir_prefix.is_empty() {
            over_svc
        } else {
            backing = OverBacking::Generic;
            let subs: Vec<String> = builder
                .dir_prefix
                .split('/')
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect();
            Arc::new(SubtreeService::new(over_svc, String::new(), subs))
        };
        let over_root_qpath = match scoped_over.attach("", "qid-seed", None).await {
            Ok(probe) => {
                let qp = probe.qid().path;
                let _ = probe.clunk().await;
                qp
            }
            Err(_) => 0,
        };
        let qid_ns = format!(
            "{SX_TREE_NS}:{over_root_qpath:016x}:{}:{}",
            u8::from(pinned_key.is_some()),
            trail_key.join("/")
        );
        let program = self.load_program(&builder).await?;
        let tree = StructexTreeService::new(
            &self.store,
            scoped_over,
            backing,
            builder.rule_path,
            Arc::new(program),
            Arc::clone(&self.portal_hub),
            qid_ns,
        );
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
        Ok(out_tree)
    }
}

#[async_trait]
impl Service for StructexService {
    async fn attach(
        &self,
        aname: &str,
        uname: &str,
        n_uname: Option<u32>,
    ) -> F9Result<Arc<dyn Fid>> {
        let root_fid: Arc<dyn Fid> = Arc::new(SxBuilderFid {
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
            qid: StdMutex::new(sx_builder_qid(false, "", &[])),
        });
        let trimmed = aname.trim().trim_matches('/');
        if trimmed.is_empty() {
            return Ok(root_fid);
        }
        let comps: Vec<String> = trimmed.split('/').map(ToOwned::to_owned).collect();
        let (_, dest) = root_fid.walk(&comps).await?;
        let _ = root_fid.clunk().await;
        dest.ok_or_else(|| Error::not_found(format!("invalid structex aname `{trimmed}`")))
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
        let mut builder = SxBuilderState::default();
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
        let svc_copy = Arc::new(Self {
            store: Arc::clone(&self.store),
            ns: RwLock::new(self.ns.read().await.clone()),
            portal_hub: Arc::clone(&self.portal_hub),
            sealed_cache: Arc::clone(&self.sealed_cache),
        });
        let sealed = match svc_copy.seal_tree(builder).await {
            Ok(s) => s.into_shared_service(),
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

async fn load_sx_rule(store: &CollectionStore, rel_path: &str) -> F9Result<String> {
    match store.read_bytes(rel_path).await {
        Ok((bytes, _)) => {
            let txt = std::str::from_utf8(&bytes).map_err(|_| Error::invalid("non-UTF8 rule"))?;
            Ok(txt.trim().to_owned())
        }
        Err(_) if rel_path == "_9p/sx/inline.sx" => Ok(DEFAULT_INLINE_SX.to_owned()),
        Err(err) => Err(Error::from(err)),
    }
}

#[derive(Clone, Debug)]
enum PartialSxOp {
    Over,
    Rule,
    Regex { cmd: &'static str },
    Cel { has_capture: bool },
    File { name: Option<String> },
}

#[derive(Clone, Default)]
struct SxBuilderState {
    over_segments: Option<Vec<String>>,
    pinned_over: Option<Arc<dyn Service>>,
    dir_prefix: String,
    rule_path: Option<String>,
    ops: Vec<String>,
    trail: Vec<String>,
    active_op: Option<PartialSxOp>,
}

impl SxBuilderState {
    fn finish_active(&mut self) -> F9Result<()> {
        let Some(active) = self.active_op.take() else {
            return Ok(());
        };
        match active {
            PartialSxOp::Over => {
                if self.over_segments.as_ref().is_none_or(Vec::is_empty) {
                    return Err(Error::invalid("@over requires at least one path segment"));
                }
            }
            PartialSxOp::Rule => {
                return Err(Error::invalid("@rule requires a collection rule path"));
            }
            PartialSxOp::Regex { cmd } => {
                return Err(Error::invalid(format!(
                    "@{cmd} requires a pattern argument"
                )));
            }
            PartialSxOp::Cel { has_capture } => {
                if !has_capture {
                    self.ops.push("cel($1)".to_owned());
                }
            }
            PartialSxOp::File { name: None } => {
                return Err(Error::invalid("@file requires a filename template"));
            }
            PartialSxOp::File { name: Some(tpl) } => {
                self.ops.push(format!("file({tpl:?})"));
            }
        }
        Ok(())
    }

    fn push_segment(&mut self, raw_seg: &str) -> F9Result<()> {
        if raw_seg == "." {
            return Ok(());
        }
        if is_sx_operator(raw_seg) {
            self.finish_active()?;
            match raw_seg {
                "@over" => {
                    self.over_segments = Some(Vec::new());
                    self.active_op = Some(PartialSxOp::Over);
                }
                "@rule" => self.active_op = Some(PartialSxOp::Rule),
                "@x" => self.active_op = Some(PartialSxOp::Regex { cmd: "x" }),
                "@y" => self.active_op = Some(PartialSxOp::Regex { cmd: "y" }),
                "@n" => self.active_op = Some(PartialSxOp::Regex { cmd: "n" }),
                "@g" => self.active_op = Some(PartialSxOp::Regex { cmd: "g" }),
                "@v" => self.active_op = Some(PartialSxOp::Regex { cmd: "v" }),
                "@cel" => self.active_op = Some(PartialSxOp::Cel { has_capture: false }),
                "@file" => self.active_op = Some(PartialSxOp::File { name: None }),
                "@slice" => {
                    self.ops.push("slice".to_owned());
                    self.active_op = None;
                }
                _ => {
                    return Err(Error::invalid(format!(
                        "unknown structex combinator `{raw_seg}`"
                    )));
                }
            }
            self.trail.push(raw_seg.to_owned());
            return Ok(());
        }

        let decoded = decode_component(raw_seg);
        let Some(ref mut active) = self.active_op else {
            return Err(Error::invalid(format!(
                "unexpected structex component `{raw_seg}` before `@op` or `@@`"
            )));
        };
        match active {
            PartialSxOp::Over => {
                if raw_seg.starts_with('.') {
                    return Err(Error::invalid(format!("invalid @over segment `{raw_seg}`")));
                }
                if let Some(ref mut segs) = self.over_segments {
                    segs.push(raw_seg.to_owned());
                }
            }
            PartialSxOp::Rule => {
                if raw_seg.starts_with('.') || decoded.trim_matches('/').is_empty() {
                    return Err(Error::invalid(format!("invalid @rule `{decoded}`")));
                }
                self.rule_path = Some(decoded.trim_matches('/').to_owned());
                self.active_op = None;
            }
            PartialSxOp::Regex { cmd } => {
                if raw_seg.starts_with('.')
                    && raw_seg
                        .chars()
                        .nth(1)
                        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    return Err(Error::invalid(format!("dotfile probe `{raw_seg}`")));
                }
                let escaped = escape_slash_delims(&decoded);
                let stmt = format!("{cmd}/{escaped}/");
                let _ = parse_structex(&stmt)?;
                self.ops.push(stmt);
                self.active_op = None;
            }
            PartialSxOp::Cel { has_capture } => {
                let valid_cap = decoded
                    .strip_prefix('$')
                    .is_some_and(|d| !d.is_empty() && d.parse::<usize>().is_ok());
                if !valid_cap {
                    return Err(Error::invalid(format!("invalid @cel capture `{decoded}`")));
                }
                self.ops.push(format!("cel({decoded})"));
                *has_capture = true;
                self.active_op = None;
            }
            PartialSxOp::File { name } => {
                if let Some(tpl) = name.as_deref() {
                    let stmt = format!("file({tpl:?}, {decoded})");
                    let _ = parse_structex(&stmt)?;
                    let _ = name.take();
                    self.ops.push(stmt);
                    self.active_op = None;
                } else {
                    if raw_seg.starts_with('.') || decoded.is_empty() {
                        return Err(Error::invalid(format!(
                            "invalid @file template `{decoded}`"
                        )));
                    }
                    *name = Some(decoded);
                }
            }
        }
        self.trail.push(raw_seg.to_owned());
        Ok(())
    }
}

fn is_sx_operator(s: &str) -> bool {
    matches!(
        s,
        "@over" | "@rule" | "@x" | "@y" | "@n" | "@g" | "@v" | "@cel" | "@file" | "@slice"
    )
}

fn decode_component(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().into_owned()
}

fn escape_slash_delims(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch == '/' {
            out.push_str("\\/");
        } else {
            out.push(ch);
        }
    }
    out
}

const SX_ROOT_OPS: &[&str] = &[
    "@@", "@cel", "@file", "@g", "@n", "@over", "@rule", "@slice", "@v", "@x", "@y",
];
const SX_FOLLOW_OPS: &[&str] = &[
    "@@", "@cel", "@file", "@g", "@n", "@rule", "@slice", "@v", "@x", "@y",
];

fn encode_builder_component(s: &str) -> String {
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

fn sx_builder_qid(pinned: bool, dir_prefix: &str, segs: &[String]) -> Qid {
    let mut key = if pinned {
        format!("portal:{dir_prefix}")
    } else {
        "root".to_owned()
    };
    for seg in segs {
        key.push('/');
        key.push_str(seg);
    }
    Qid::dir(qid_path(SX_BUILD_NS, &key), 1)
}

fn map_builder_walk_err(err: Error) -> Error {
    if err.errno == Errno::Einval {
        Error::not_found(err.message)
    } else {
        err
    }
}

struct SxBuilderFid {
    svc: Arc<StructexService>,
    pinned_over: Option<Arc<dyn Service>>,
    dir_prefix: String,
    segments: Vec<String>,
    uname: String,
    n_uname: Option<u32>,
    qid: StdMutex<Qid>,
}

impl SxBuilderFid {
    fn trail_qid(&self, segs: &[String]) -> Qid {
        sx_builder_qid(self.pinned_over.is_some(), &self.dir_prefix, segs)
    }

    fn rebuild_state(&self, segs: &[String]) -> F9Result<SxBuilderState> {
        let mut st = SxBuilderState {
            pinned_over: self.pinned_over.clone(),
            dir_prefix: self.dir_prefix.clone(),
            ..SxBuilderState::default()
        };
        if !self.dir_prefix.is_empty() {
            st.trail.push(format!("@scope:{}", self.dir_prefix));
        }
        for seg in segs {
            st.push_segment(seg)?;
        }
        Ok(st)
    }

    async fn collect_rule_suggestions(&self) -> Vec<String> {
        let mut names = BTreeSet::new();
        names.insert(encode_builder_component("_9p/sx/inline.sx"));
        let found: Vec<String> = self
            .svc
            .store
            .with_state(|st| {
                st.entries
                    .keys()
                    .filter(|p| {
                        std::path::Path::new(p)
                            .extension()
                            .is_some_and(|e| e.eq_ignore_ascii_case("sx"))
                    })
                    .cloned()
                    .collect()
            })
            .await;
        for path in found {
            names.insert(encode_builder_component(&path));
        }
        names.into_iter().collect()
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
                if let Ok(root) = resolved.attach("", "structex-ls", None).await {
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

    async fn readdir_entries(&self, state: &SxBuilderState) -> Vec<String> {
        match &state.active_op {
            None => SX_ROOT_OPS.iter().map(|s| (*s).to_owned()).collect(),
            Some(PartialSxOp::Rule) => self.collect_rule_suggestions().await,
            Some(PartialSxOp::Over) => {
                let over_segs = state.over_segments.as_deref().unwrap_or(&[]);
                let (mut entries, can_finish) = self.collect_over_suggestions(over_segs).await;
                if can_finish {
                    entries.extend(SX_FOLLOW_OPS.iter().map(|s| (*s).to_owned()));
                }
                entries
            }
            Some(PartialSxOp::Cel { has_capture: false }) => {
                let mut out: Vec<String> = SX_ROOT_OPS.iter().map(|s| (*s).to_owned()).collect();
                out.push("$1".to_owned());
                out.push("$2".to_owned());
                out
            }
            Some(PartialSxOp::File { name: Some(_) }) => {
                SX_ROOT_OPS.iter().map(|s| (*s).to_owned()).collect()
            }
            Some(
                PartialSxOp::Regex { .. }
                | PartialSxOp::File { name: None }
                | PartialSxOp::Cel { has_capture: true },
            ) => Vec::new(),
        }
    }

    async fn validate_walk_state(&self, state: &SxBuilderState) -> F9Result<()> {
        if matches!(state.active_op, Some(PartialSxOp::Over))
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
        if let Some(ref rule_path) = state.rule_path {
            let _ = load_sx_rule(&self.svc.store, rule_path)
                .await
                .map_err(map_builder_walk_err)?;
        }
        Ok(())
    }
}

#[async_trait]
impl Fid for SxBuilderFid {
    fn qid(&self) -> Qid {
        *self.qid.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn clone_fid(&self) -> F9Result<Arc<dyn Fid>> {
        Ok(Arc::new(Self {
            svc: Arc::clone(&self.svc),
            pinned_over: self.pinned_over.clone(),
            dir_prefix: self.dir_prefix.clone(),
            segments: self.segments.clone(),
            uname: self.uname.clone(),
            n_uname: self.n_uname,
            qid: StdMutex::new(self.qid()),
        }))
    }

    async fn walk(&self, wnames: &[String]) -> F9Result<(Vec<Qid>, Option<Arc<dyn Fid>>)> {
        if wnames.is_empty() {
            return Ok((Vec::new(), Some(self.clone_fid().await?)));
        }
        let mut cur_segs = self.segments.clone();
        let mut builder = self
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
                builder = self
                    .rebuild_state(&cur_segs)
                    .map_err(map_builder_walk_err)?;
                qids.push(self.trail_qid(&cur_segs));
                continue;
            }
            if w == "@@" {
                if let Err(err) = builder.finish_active() {
                    let mapped = map_builder_walk_err(err);
                    return if idx == 0 {
                        Err(mapped)
                    } else {
                        Ok((qids, None))
                    };
                }
                let sealed = match self.svc.seal_tree(builder).await {
                    Ok(s) => s.into_shared_service(),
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
                let Ok((mut sub_qids, dest)) = sealed_root.walk(rest).await else {
                    let _ = sealed_root.clunk().await;
                    return Ok((qids, None));
                };
                let _ = sealed_root.clunk().await;
                qids.append(&mut sub_qids);
                return Ok((qids, dest));
            }
            if let Err(err) = builder.push_segment(w) {
                let mapped = map_builder_walk_err(err);
                return if idx == 0 {
                    Err(mapped)
                } else {
                    Ok((qids, None))
                };
            }
            if let Err(err) = self.validate_walk_state(&builder).await {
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

        let last_qid = qids.last().copied().unwrap_or_else(|| self.qid());
        Ok((
            qids,
            Some(Arc::new(Self {
                svc: Arc::clone(&self.svc),
                pinned_over: self.pinned_over.clone(),
                dir_prefix: self.dir_prefix.clone(),
                segments: cur_segs,
                uname: self.uname.clone(),
                n_uname: self.n_uname,
                qid: StdMutex::new(last_qid),
            })),
        ))
    }

    async fn open(&self, flags: OpenFlags) -> F9Result<(Qid, u32)> {
        validate_open_dir(true, flags)?;
        Ok((self.qid(), 0))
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
        Err(Error::is_dir("cannot read structex builder directory"))
    }

    async fn write(&self, _offset: u64, _data: &[u8]) -> F9Result<u32> {
        Err(Error::is_dir("cannot write structex builder directory"))
    }

    async fn clunk(&self) -> F9Result<()> {
        Ok(())
    }

    async fn remove(&self) -> F9Result<()> {
        Err(Error::read_only("cannot remove structex builder"))
    }

    async fn stat(&self) -> F9Result<Stat> {
        let now = now_epoch_sec();
        let name = self.segments.last().map_or("sx", String::as_str);
        Ok(make_stat(name, self.qid(), 0o555, 0, true, now))
    }

    async fn wstat(&self, _changes: &StatChanges) -> F9Result<()> {
        Err(Error::read_only("structex builder is read-only"))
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

pub(crate) fn is_sx_builder_fid(fid: &dyn Fid) -> bool {
    fid.as_any().is::<SxBuilderFid>()
}

// ---------------------------------------------------------------------------
// Sealed Structex Tree Service (e.g. /inline or subfile projection)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct CachedProjNode {
    path: String,
    is_dir: bool,
    mode: u32,
    mtime: i64,
    version: u64,
    b3: Option<String>,
    size: u64,
    rendered: Option<Bytes>,
    raw_source: Option<String>,
}

struct StructexIndex {
    initialized: bool,
    entries: BTreeMap<String, CachedProjNode>,
    dir_versions: BTreeMap<String, u64>,
}

impl Default for StructexIndex {
    fn default() -> Self {
        let mut dir_versions = BTreeMap::new();
        dir_versions.insert(String::new(), 1);
        Self {
            initialized: false,
            entries: BTreeMap::new(),
            dir_versions,
        }
    }
}

/// Sealed, composable `false9::Service` projecting an underlying service through a
/// Pike `SpanProgram` with reactive `/.fs/` events and invertible edits.
pub struct StructexTreeService {
    store: Arc<CollectionStore>,
    over_service: Arc<dyn Service>,
    backing: OverBacking,
    rule_path: Option<String>,
    program: RwLock<Arc<SpanProgram>>,
    portal_hub: Arc<PortalHub>,
    qid_ns: String,
    event_log: Arc<EventLog>,
    index: Mutex<StructexIndex>,
    refresh_lock: Mutex<()>,
    dirty: AtomicBool,
    last_store_seq: AtomicU64,
    watcher_task: StdMutex<Option<JoinHandle<()>>>,
    transient_files: Mutex<BTreeMap<String, TransientSxFile>>,
}

#[derive(Clone)]
struct TransientSxFile {
    bytes: Bytes,
    mode: u32,
    mtime: i64,
    version: u64,
}

impl Drop for StructexTreeService {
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

impl StructexTreeService {
    fn new(
        store: &Arc<CollectionStore>,
        over_service: Arc<dyn Service>,
        backing: OverBacking,
        rule_path: Option<String>,
        program: Arc<SpanProgram>,
        portal_hub: Arc<PortalHub>,
        qid_ns: String,
    ) -> Arc<Self> {
        let svc = Arc::new(Self {
            store: Arc::clone(store),
            over_service,
            backing,
            rule_path,
            program: RwLock::new(program),
            portal_hub,
            qid_ns,
            event_log: Arc::new(EventLog::new(16_384)),
            index: Mutex::new(StructexIndex::default()),
            refresh_lock: Mutex::new(()),
            dirty: AtomicBool::new(true),
            last_store_seq: AtomicU64::new(0),
            watcher_task: StdMutex::new(None),
            transient_files: Mutex::new(BTreeMap::new()),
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
                        let _ = strong.ensure_index_fresh(true).await;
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

    fn qid_dir(&self, path: &str, version: u64) -> Qid {
        Qid::dir(
            qid_path(&self.qid_ns, &format!("dir:{path}")),
            low32(version),
        )
    }

    fn qid_file(&self, path: &str, version: u64) -> Qid {
        Qid::file(
            qid_path(&self.qid_ns, &format!("file:{path}")),
            low32(version),
        )
    }

    async fn current_program(&self) -> Arc<SpanProgram> {
        self.program.read().await.clone()
    }

    async fn ensure_index_fresh(&self, force: bool) -> F9Result<()> {
        let cur_seq = self.store.raw_event_log().current_seq();
        if !force
            && !self.dirty.load(Ordering::Acquire)
            && self.last_store_seq.load(Ordering::Acquire) == cur_seq
            && self.index.lock().await.initialized
        {
            return Ok(());
        }
        let _refresh_guard = self.refresh_lock.lock().await;
        let target_seq = self.store.raw_event_log().current_seq();
        if !force
            && !self.dirty.load(Ordering::Acquire)
            && self.last_store_seq.load(Ordering::Acquire) == target_seq
            && self.index.lock().await.initialized
        {
            return Ok(());
        }
        if let Some(ref rule_path) = self.rule_path
            && let Ok(spec) = load_sx_rule(&self.store, rule_path).await
            && let Ok(parsed) = parse_structex(&spec)
        {
            *self.program.write().await = Arc::new(parsed);
        }
        let program = self.current_program().await;
        let snapshot_nodes = self.build_live_nodes(&program).await?;

        let mut idx = self.index.lock().await;
        let emit_events = idx.initialized;
        let old_entries = idx.entries.clone();
        let mut next_entries: BTreeMap<String, CachedProjNode> = BTreeMap::new();

        for (path, old) in &old_entries {
            if !snapshot_nodes.contains_key(path) && emit_events {
                let _ = self.event_log.push_with(|seq| EventRecord::Del {
                    seq,
                    path: to_dotfs_path(path),
                    dev: None,
                });
            }
            let _ = old;
        }

        for (path, mut node) in snapshot_nodes {
            let changed = match old_entries.get(&path) {
                None => true,
                Some(old) => {
                    old.is_dir != node.is_dir || old.b3 != node.b3 || old.size != node.size
                }
            };
            if changed {
                if emit_events || node.version == 0 {
                    let dot_path = to_dotfs_path(&path);
                    let idx_entry = IndexEntry {
                        path: dot_path,
                        entry_type: if node.is_dir {
                            IndexEntryType::Dir
                        } else {
                            IndexEntryType::File
                        },
                        mode: node.mode,
                        length: if node.is_dir { 0 } else { node.size },
                        mtime: node.mtime,
                        version: 1,
                        hash: node.b3.clone(),
                        flags: Flags::empty(),
                        target: None,
                    };
                    let seq = self.event_log.push_with(|seq| {
                        let mut item = idx_entry.clone();
                        item.version = seq;
                        EventRecord::Put {
                            seq,
                            entry: item,
                            dev: None,
                        }
                    });
                    node.version = seq;
                    if node.is_dir {
                        idx.dir_versions.insert(path.clone(), seq);
                    }
                } else if node.is_dir {
                    let prev_ver = idx.dir_versions.get(&path).copied().unwrap_or(1);
                    node.version = prev_ver;
                }
            } else if let Some(old) = old_entries.get(&path) {
                node.version = old.version;
            }
            next_entries.insert(path, node);
        }

        idx.entries = next_entries;
        idx.initialized = true;
        self.last_store_seq.store(target_seq, Ordering::Release);
        self.dirty.store(false, Ordering::Release);
        drop(idx);
        Ok(())
    }

    async fn build_live_nodes(
        &self,
        program: &SpanProgram,
    ) -> F9Result<BTreeMap<String, CachedProjNode>> {
        let raw_items = collect_service_tree(self.over_service.as_ref()).await?;
        let mut out: BTreeMap<String, CachedProjNode> = BTreeMap::new();
        out.insert(
            String::new(),
            CachedProjNode {
                path: String::new(),
                is_dir: true,
                mode: 0o755,
                mtime: now_epoch_sec_i64(),
                version: 1,
                b3: None,
                size: 0,
                rendered: None,
                raw_source: None,
            },
        );

        let is_subfile = program_has_subfile(program);
        for item in raw_items {
            if item.is_dir {
                ensure_cached_dir_chain(&mut out, &item.path, item.mtime, item.mode);
                continue;
            }
            if is_subfile && is_projectable_text_path(&item.path) {
                let raw_text = String::from_utf8_lossy(&item.bytes).into_owned();
                let slices = project_subfiles(program, &raw_text);
                if !slices.is_empty() {
                    ensure_cached_dir_chain(&mut out, &item.path, item.mtime, 0o755);
                    for s in slices {
                        let sub_rel =
                            format!("{}/{}", item.path, s.rel_path.trim_start_matches('/'));
                        ensure_cached_dir_chain(&mut out, rel_parent(&sub_rel), item.mtime, 0o755);
                        let bytes = Bytes::copy_from_slice(s.content.as_bytes());
                        out.insert(
                            sub_rel.clone(),
                            CachedProjNode {
                                path: sub_rel,
                                is_dir: false,
                                mode: item.mode & 0o777,
                                mtime: item.mtime,
                                version: item.version,
                                b3: Some(b3_hash(&bytes)),
                                size: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                                rendered: Some(bytes),
                                raw_source: Some(raw_text.clone()),
                            },
                        );
                    }
                    continue;
                }
            }

            if is_projectable_text_path(&item.path)
                && let Ok(raw_text) = std::str::from_utf8(&item.bytes)
            {
                let lens = CelHoleLens::new(&self.store, &item.path);
                let proj = project_inline(program, raw_text, &lens).await?;
                let rendered = Bytes::copy_from_slice(proj.rendered.as_bytes());
                ensure_cached_dir_chain(&mut out, rel_parent(&item.path), item.mtime, 0o755);
                out.insert(
                    item.path.clone(),
                    CachedProjNode {
                        path: item.path,
                        is_dir: false,
                        mode: item.mode & 0o777,
                        mtime: item.mtime,
                        version: item.version,
                        b3: Some(b3_hash(&rendered)),
                        size: u64::try_from(rendered.len()).unwrap_or(u64::MAX),
                        rendered: Some(rendered),
                        raw_source: Some(raw_text.to_owned()),
                    },
                );
                continue;
            }

            ensure_cached_dir_chain(&mut out, rel_parent(&item.path), item.mtime, 0o755);
            out.insert(
                item.path.clone(),
                CachedProjNode {
                    path: item.path,
                    is_dir: false,
                    mode: item.mode & 0o777,
                    mtime: item.mtime,
                    version: item.version,
                    b3: Some(b3_hash(&item.bytes)),
                    size: u64::try_from(item.bytes.len()).unwrap_or(u64::MAX),
                    rendered: Some(item.bytes),
                    raw_source: None,
                },
            );
        }
        self.merge_transient_files(&mut out).await;
        Ok(out)
    }

    async fn merge_transient_files(&self, out: &mut BTreeMap<String, CachedProjNode>) {
        let transients: Vec<(String, TransientSxFile)> = {
            let guard = self.transient_files.lock().await;
            guard.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
        };
        for (path, item) in transients {
            if out.contains_key(&path) {
                continue;
            }
            ensure_cached_dir_chain(out, rel_parent(&path), item.mtime, 0o755);
            out.insert(
                path.clone(),
                CachedProjNode {
                    path,
                    is_dir: false,
                    mode: item.mode & 0o777,
                    mtime: item.mtime,
                    version: item.version,
                    b3: Some(b3_hash(&item.bytes)),
                    size: u64::try_from(item.bytes.len()).unwrap_or(u64::MAX),
                    rendered: Some(item.bytes),
                    raw_source: None,
                },
            );
        }
    }

    async fn read_projected_entry(&self, rel: &str) -> F9Result<CachedProjNode> {
        self.ensure_index_fresh(false).await?;
        let idx = self.index.lock().await;
        idx.entries
            .get(rel)
            .cloned()
            .ok_or_else(|| Error::not_found(rel.to_owned()))
    }
}

fn ensure_cached_dir_chain(
    out: &mut BTreeMap<String, CachedProjNode>,
    dir: &str,
    mtime: i64,
    mode: u32,
) {
    let mut cur = dir;
    while !cur.is_empty() {
        if !out.contains_key(cur) {
            out.insert(
                cur.to_owned(),
                CachedProjNode {
                    path: cur.to_owned(),
                    is_dir: true,
                    mode: mode & 0o7777,
                    mtime,
                    version: 1,
                    b3: None,
                    size: 0,
                    rendered: None,
                    raw_source: None,
                },
            );
        }
        cur = rel_parent(cur);
    }
}

fn is_projectable_text_path(path: &str) -> bool {
    std::path::Path::new(path)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("md") || ext.eq_ignore_ascii_case("markdown"))
}

fn program_has_subfile(prog: &SpanProgram) -> bool {
    match prog {
        SpanProgram::Subfile { .. } => true,
        SpanProgram::LoopMatch { body, .. }
        | SpanProgram::LoopComplement { body, .. }
        | SpanProgram::NarrowFirst { body, .. }
        | SpanProgram::GuardMatch { body, .. }
        | SpanProgram::GuardNotMatch { body, .. } => program_has_subfile(body),
        SpanProgram::Block(items) => items.iter().any(program_has_subfile),
        SpanProgram::Cel { .. } | SpanProgram::Slice | SpanProgram::Identity => false,
    }
}

struct CollectedRawItem {
    path: String,
    is_dir: bool,
    mode: u32,
    mtime: i64,
    version: u64,
    bytes: Bytes,
}

async fn read_collected_file_bytes(dir_fid: &Arc<dyn Fid>, name: &str) -> Option<Bytes> {
    let Ok((_, Some(file_fid))) = dir_fid.walk(&[name.to_owned()]).await else {
        return None;
    };
    let read_res = async {
        file_fid.open(OpenFlags::read_only()).await?;
        let mut acc = Vec::new();
        let mut off = 0_u64;
        loop {
            let chunk = file_fid.read(off, 262_144).await?;
            if chunk.is_empty() {
                break;
            }
            off = off.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
            acc.extend_from_slice(&chunk);
        }
        Ok::<Bytes, Error>(Bytes::from(acc))
    }
    .await;
    let _ = file_fid.clunk().await;
    read_res.ok()
}

async fn collect_service_tree(svc: &dyn Service) -> F9Result<Vec<CollectedRawItem>> {
    const MAX_COLLECT_DEPTH: usize = 32;
    let root = svc.attach("", "structex", None).await?;
    let root_qid = root.qid();
    if !root_qid.qtype.is_dir() {
        let _ = root.clunk().await;
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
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
                let mtime = i64::try_from(st.mtime_sec).unwrap_or(0);
                let version = u64::from(st.qid.version).max(1);
                if st.qid.qtype.is_dir() {
                    out.push(CollectedRawItem {
                        path: rel.clone(),
                        is_dir: true,
                        mode: st.perm & 0o7777,
                        mtime,
                        version,
                        bytes: Bytes::new(),
                    });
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
                } else if let Some(bytes) = read_collected_file_bytes(&dir_fid, &st.name).await {
                    out.push(CollectedRawItem {
                        path: rel,
                        is_dir: false,
                        mode: st.perm & 0o7777,
                        mtime,
                        version,
                        bytes,
                    });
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

#[async_trait]
impl Service for StructexTreeService {
    async fn attach(
        &self,
        _aname: &str,
        _uname: &str,
        _n_uname: Option<u32>,
    ) -> F9Result<Arc<dyn Fid>> {
        Err(Error::unsupported(
            "attach StructexTreeService via SharedStructexTree",
        ))
    }

    async fn statfs(&self) -> F9Result<StatFs> {
        self.over_service.statfs().await
    }
}

/// Shared handle wrapper over [`StructexTreeService`] implementing [`Service`] and [`DotFsBackend`].
#[derive(Clone)]
pub struct SharedStructexTree(Arc<StructexTreeService>);

impl StructexTreeService {
    /// Wrap an `Arc<StructexTreeService>` in a shared handle for mounting/binding.
    #[must_use]
    pub fn into_shared_service(self: Arc<Self>) -> Arc<dyn Service> {
        Arc::new(SharedStructexTree(self))
    }
}

#[async_trait]
impl Service for SharedStructexTree {
    async fn attach(
        &self,
        aname: &str,
        uname: &str,
        _n_uname: Option<u32>,
    ) -> F9Result<Arc<dyn Fid>> {
        self.0.ensure_index_fresh(false).await?;
        let root_node = self.0.read_projected_entry("").await?;
        let root_fid: Arc<dyn Fid> = Arc::new(StructexTreeFid::new(
            Arc::clone(&self.0),
            uname.to_owned(),
            String::new(),
            true,
            self.0.qid_dir("", root_node.version),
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
        Some(Arc::new(SharedStructexDotFs(Arc::clone(&self.0))))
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

struct SharedStructexDotFs(Arc<StructexTreeService>);

#[async_trait]
impl DotFsBackend for SharedStructexDotFs {
    fn capabilities(&self) -> DotFsCaps {
        DotFsCaps::watchable_readonly()
    }

    fn event_log(&self) -> &Arc<EventLog> {
        &self.0.event_log
    }

    async fn snapshot(&self) -> F9Result<(u64, Vec<IndexEntry>)> {
        self.0.ensure_index_fresh(false).await?;
        let idx = self.0.index.lock().await;
        let seq = self.0.event_log.current_seq();
        let mut out: Vec<IndexEntry> = idx
            .entries
            .values()
            .map(|n| IndexEntry {
                path: to_dotfs_path(&n.path),
                entry_type: if n.is_dir {
                    IndexEntryType::Dir
                } else {
                    IndexEntryType::File
                },
                mode: n.mode & 0o7777,
                length: if n.is_dir { 0 } else { n.size },
                mtime: n.mtime,
                version: n.version,
                hash: n.b3.clone(),
                flags: Flags::empty(),
                target: None,
            })
            .collect();
        drop(idx);
        out.sort_by(|a, b| compare_paths(&a.path, &b.path));
        Ok((seq, out))
    }

    async fn stat_entry(&self, path: &str) -> F9Result<Option<IndexEntry>> {
        self.0.ensure_index_fresh(false).await?;
        let rel = path.trim_matches('/');
        let idx = self.0.index.lock().await;
        let out = idx.entries.get(rel).map(|n| IndexEntry {
            path: to_dotfs_path(&n.path),
            entry_type: if n.is_dir {
                IndexEntryType::Dir
            } else {
                IndexEntryType::File
            },
            mode: n.mode & 0o7777,
            length: if n.is_dir { 0 } else { n.size },
            mtime: n.mtime,
            version: n.version,
            hash: n.b3.clone(),
            flags: Flags::empty(),
            target: None,
        });
        drop(idx);
        Ok(out)
    }
}

struct SxTreeOpen {
    flags: OpenFlags,
    dirty: bool,
    base_raw: String,
    buffer: Vec<u8>,
}

struct StructexTreeFid {
    tree: Arc<StructexTreeService>,
    uname: String,
    path: StdMutex<String>,
    is_dir: AtomicBool,
    qid: StdMutex<Qid>,
    open: Mutex<Option<SxTreeOpen>>,
}

impl StructexTreeFid {
    fn new(
        tree: Arc<StructexTreeService>,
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

    async fn flush_dirty(&self) -> F9Result<()> {
        let open_snap = {
            let mut g = self.open.lock().await;
            let Some(ref mut st) = *g else {
                drop(g);
                return Ok(());
            };
            if !st.dirty {
                drop(g);
                return Ok(());
            }
            st.dirty = false;
            let snap = (st.base_raw.clone(), st.buffer.clone());
            drop(g);
            snap
        };
        let path = self.cur_path();
        if self.is_dir.load(Ordering::Acquire) {
            return Ok(());
        }
        let program = self.tree.current_program().await;
        let (base_raw, new_bytes) = open_snap;

        {
            let mut guard = self.tree.transient_files.lock().await;
            if let Some(entry) = guard.get_mut(&path) {
                entry.bytes = Bytes::from(new_bytes);
                entry.mtime = now_epoch_sec_i64();
                entry.version = entry.version.saturating_add(1);
                drop(guard);
                self.tree.dirty.store(true, Ordering::Release);
                let _ = self.tree.ensure_index_fresh(true).await;
                return Ok(());
            }
        }

        if program_has_subfile(&program)
            && let Some((parent_file, sub_rel)) = find_subfile_parent(&self.tree, &path).await
        {
            let edited_sub = String::from_utf8(new_bytes)
                .map_err(|_| Error::invalid("invalid UTF-8 in subfile edit"))?;
            self.write_back_subfile(&parent_file, &sub_rel, &edited_sub, &program)
                .await?;
            self.tree.dirty.store(true, Ordering::Release);
            let _ = self.tree.ensure_index_fresh(true).await;
            self.refresh_open_base_raw(&path).await;
            return Ok(());
        }

        if is_projectable_text_path(&path) {
            let edited_text = String::from_utf8(new_bytes)
                .map_err(|_| Error::invalid("invalid UTF-8 in inline edit"))?;
            self.write_back_inline(&path, &base_raw, &edited_text, &program)
                .await?;
        } else {
            write_service_file(self.tree.over_service.as_ref(), &path, &new_bytes).await?;
        }
        self.tree.dirty.store(true, Ordering::Release);
        let _ = self.tree.ensure_index_fresh(true).await;
        self.refresh_open_base_raw(&path).await;
        Ok(())
    }

    async fn refresh_open_base_raw(&self, path: &str) {
        if let Ok(node) = self.tree.read_projected_entry(path).await
            && let Some(new_raw) = node.raw_source
        {
            let mut g = self.open.lock().await;
            if let Some(ref mut st) = *g
                && !st.dirty
            {
                st.base_raw = new_raw;
            }
        }
    }

    async fn rename_entry_path(&self, old_path: &str, new_path: &str) -> F9Result<()> {
        if old_path == new_path {
            return Ok(());
        }
        let transient_opt = self
            .tree
            .transient_files
            .lock()
            .await
            .get(old_path)
            .cloned();
        if let Some(mut item) = transient_opt {
            if is_projectable_text_path(new_path) {
                let edited_text = String::from_utf8(item.bytes.to_vec())
                    .map_err(|_| Error::invalid("invalid UTF-8 in inline rename"))?;
                let program = self.tree.current_program().await;
                if let Ok(existing) = self.tree.read_projected_entry(new_path).await {
                    if existing.is_dir {
                        return Err(Error::is_dir("cannot overwrite directory"));
                    }
                    let base_raw = existing.raw_source.unwrap_or_default();
                    self.write_back_inline(new_path, &base_raw, &edited_text, &program)
                        .await?;
                } else {
                    let new_leaf = new_path.rsplit('/').next().unwrap_or(new_path);
                    create_empty_service_file(
                        self.tree.over_service.as_ref(),
                        rel_parent(new_path),
                        new_leaf,
                        item.mode,
                        0,
                    )
                    .await?;
                    self.tree.dirty.store(true, Ordering::Release);
                    let _ = self.tree.ensure_index_fresh(true).await;
                    if !edited_text.is_empty() {
                        let base_raw = self
                            .tree
                            .read_projected_entry(new_path)
                            .await
                            .ok()
                            .and_then(|n| n.raw_source)
                            .unwrap_or_default();
                        self.write_back_inline(new_path, &base_raw, &edited_text, &program)
                            .await?;
                    }
                }
                self.tree.transient_files.lock().await.remove(old_path);
                return Ok(());
            }
            item.mtime = now_epoch_sec_i64();
            item.version = item.version.saturating_add(1);
            let mut guard = self.tree.transient_files.lock().await;
            guard.remove(old_path);
            guard.insert(new_path.to_owned(), item);
            drop(guard);
            return Ok(());
        }
        self.tree.transient_files.lock().await.remove(new_path);
        rename_service_path(self.tree.over_service.as_ref(), old_path, new_path).await
    }

    async fn write_back_subfile(
        &self,
        parent_file: &str,
        sub_rel: &str,
        edited_sub: &str,
        program: &SpanProgram,
    ) -> F9Result<()> {
        let raw_bytes = read_service_file(self.tree.over_service.as_ref(), parent_file).await?;
        let raw_str = String::from_utf8(raw_bytes.to_vec())
            .map_err(|_| Error::invalid("backing file is not UTF-8"))?;
        let slices = project_subfiles(program, &raw_str);
        let Some(slice) = slices
            .into_iter()
            .find(|s| s.rel_path.trim_start_matches('/') == sub_rel)
        else {
            return Err(Error::not_found(format!("missing subfile `{sub_rel}`")));
        };
        let mut updated = raw_str;
        updated.replace_range(slice.write_start..slice.write_end, edited_sub);
        write_service_file(
            self.tree.over_service.as_ref(),
            parent_file,
            updated.as_bytes(),
        )
        .await
    }

    async fn write_back_inline(
        &self,
        path: &str,
        base_raw: &str,
        edited_text: &str,
        program: &SpanProgram,
    ) -> F9Result<()> {
        let lens = CelHoleLens::new(&self.tree.store, path);
        let base_proj = project_inline(program, base_raw, &lens).await?;
        let aligned = invert_inline_edit(&base_proj, edited_text)?;
        if aligned.is_empty() {
            return Ok(());
        }

        // Collect all cross-record and self-record hole updates into batched per-record patches.
        let mut patches_by_record: BTreeMap<RecordId, Vec<(Vec<String>, CoreValue)>> =
            BTreeMap::new();
        for hu in &aligned.hole_updates {
            let compiled = cel::compile(hu.expr.trim())
                .map_err(|e| Error::invalid(format!("invalid hole CEL `{}`: {e}", hu.expr)))?;
            let Some((target, old_val)) = lens
                .resolve_hole_target_async(compiled.ast(), hu.expr.trim())
                .await?
            else {
                return Err(Error::invalid(format!(
                    "hole expression `<{{ {} }}>` is not invertible",
                    hu.expr
                )));
            };
            let typed_val = coerce_hole_edit_value(&old_val, &hu.new_rendered);
            let (rec_id, field_path) = match target {
                HoleTarget::SelfField(fp) => (lens.self_record_id_async().await?, fp),
                HoleTarget::OtherField {
                    target_id,
                    field_path,
                } => (target_id, field_path),
            };
            patches_by_record
                .entry(rec_id)
                .or_default()
                .push((field_path, typed_val));
        }

        let self_rec_meta = self.tree.store.record_meta_at(path).await;
        let self_core_id = self_rec_meta
            .as_ref()
            .map(|(id, _, _)| mdbn_core::ids::Uuid(id.0));

        if let Some((self_id, self_rev, self_src)) = self_rec_meta
            && self.tree.backing == OverBacking::BodyFacet
        {
            let mut ops = Vec::new();
            let self_patches = self_core_id
                .and_then(|cid| patches_by_record.remove(&cid))
                .unwrap_or_default();

            if !aligned.raw_edits.is_empty() || !self_patches.is_empty() {
                let patch_dm = build_patch_datamap(&self_src, path, &self_patches)?;
                let body_edits = to_unicode_body_edits(base_raw, &aligned.raw_edits);
                let has_body_edits = !body_edits.is_empty();
                ops.push(Op::Update(Update {
                    id: self_id,
                    patch: (!patch_dm.is_empty()).then_some(DataMap(patch_dm)),
                    unset: None,
                    add: None,
                    remove: None,
                    body: None,
                    body_edits: has_body_edits.then_some(body_edits),
                    body_base: has_body_edits.then(|| B32(Hash::of(base_raw.as_bytes()).0)),
                    body_base_text: has_body_edits.then(|| Text::Inline(base_raw.to_owned())),
                    base: None,
                    if_revision: Some(self_rev),
                    update_refs: None,
                }));
            }

            append_other_record_ops(&self.tree.store, patches_by_record, &mut ops).await?;
            if !ops.is_empty() {
                self.tree
                    .store
                    .submit_mutation_ops(ops)
                    .await
                    .map_err(Error::from)?;
            }
            return Ok(());
        }

        // Generic backing (e.g. stacked views or custom service over `/raw` / RamFs):
        let mut ops = Vec::new();
        append_other_record_ops(&self.tree.store, patches_by_record, &mut ops).await?;
        if !ops.is_empty() {
            self.tree
                .store
                .submit_mutation_ops(ops)
                .await
                .map_err(Error::from)?;
        }
        if !aligned.raw_edits.is_empty() {
            let updated_raw = apply_span_replaces(base_raw, &aligned.raw_edits);
            write_service_file(
                self.tree.over_service.as_ref(),
                path,
                updated_raw.as_bytes(),
            )
            .await?;
        }
        Ok(())
    }
}

async fn find_subfile_parent(tree: &StructexTreeService, path: &str) -> Option<(String, String)> {
    let items = collect_service_tree(tree.over_service.as_ref())
        .await
        .ok()?;
    for item in items {
        if !item.is_dir
            && let Some(rest) = path.strip_prefix(&item.path)
            && let Some(sub) = rest.strip_prefix('/')
        {
            return Some((item.path, sub.to_owned()));
        }
    }
    None
}

async fn append_other_record_ops(
    store: &CollectionStore,
    patches_by_record: BTreeMap<RecordId, Vec<(Vec<String>, CoreValue)>>,
    ops: &mut Vec<Op>,
) -> F9Result<()> {
    for (rec_id, edits) in patches_by_record {
        let meta = store
            .with_state(|st| {
                st.entries.iter().find_map(|(p, e)| match &e.kind {
                    RawEntryKind::Record {
                        record_id,
                        remote_id,
                        revision,
                        source,
                    } if *record_id == rec_id => {
                        Some((p.clone(), *remote_id, *revision, (**source).to_owned()))
                    }
                    _ => None,
                })
            })
            .await;
        let Some((rec_path, remote_id, revision, source)) = meta else {
            return Err(Error::not_found(format!(
                "referenced record `{rec_id}` no longer exists"
            )));
        };
        let dm = build_patch_datamap(&source, &rec_path, &edits)?;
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
                if_revision: Some(revision),
                update_refs: None,
            }));
        }
    }
    Ok(())
}

fn build_patch_datamap(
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
            insert_nested_core(&mut sub, tail, val.clone())?;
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

fn insert_nested_core(map: &mut CoreMap, tail: &[String], val: CoreValue) -> F9Result<()> {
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
    insert_nested_core(&mut sub, rest, val)?;
    map.insert(head.clone(), CoreValue::Map(sub));
    Ok(())
}

fn to_unicode_body_edits(base: &str, spans: &[SpanReplace]) -> Vec<BodyEdit> {
    let mut edits: Vec<BodyEdit> = spans
        .iter()
        .map(|rep| BodyEdit {
            start: byte_offset_to_scalar(base, rep.start),
            end: byte_offset_to_scalar(base, rep.end),
            insert: rep.replacement.clone(),
        })
        .collect();
    edits.sort_by_key(|ed| (ed.start, ed.end));
    let mut coalesced: Vec<BodyEdit> = Vec::with_capacity(edits.len());
    for ed in edits {
        if let Some(prev) = coalesced.last_mut()
            && ed.start <= prev.end
        {
            prev.end = prev.end.max(ed.end);
            prev.insert.push_str(&ed.insert);
            continue;
        }
        coalesced.push(ed);
    }
    coalesced
}

fn byte_offset_to_scalar(s: &str, byte_off: usize) -> u64 {
    let clamped = byte_off.min(s.len());
    let prefix = s.get(..clamped).unwrap_or(s);
    u64::try_from(prefix.chars().count()).unwrap_or(u64::MAX)
}

fn apply_span_replaces(base: &str, spans: &[SpanReplace]) -> String {
    let mut out = base.to_owned();
    for rep in spans.iter().rev() {
        if rep.start <= rep.end && rep.end <= out.len() {
            out.replace_range(rep.start..rep.end, &rep.replacement);
        }
    }
    out
}

#[async_trait]
impl Fid for StructexTreeFid {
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
        self.tree.ensure_index_fresh(false).await?;
        let mut cur_path = self.cur_path();
        let mut cur_is_dir = self.is_dir.load(Ordering::Acquire);
        let mut qids = Vec::with_capacity(wnames.len());

        for (idx, w) in wnames.iter().enumerate() {
            if !cur_is_dir {
                let err = Error::not_dir("cannot walk through a file");
                return if idx == 0 { Err(err) } else { Ok((qids, None)) };
            }
            if w == ".fs" && cur_path.is_empty() {
                let dotfs_backend: Arc<dyn DotFsBackend> =
                    Arc::new(SharedStructexDotFs(Arc::clone(&self.tree)));
                let dotfs_svc = DotFsService::new(SX_DOTFS_NS, dotfs_backend);
                let dotfs_root = dotfs_svc.root_fid_for_user(&self.uname);
                qids.push(dotfs_root.qid());
                let rest = wnames.get(idx.saturating_add(1)..).unwrap_or(&[]);
                if rest.is_empty() {
                    return Ok((qids, Some(dotfs_root)));
                }
                let Ok((mut tail_qids, dest)) = dotfs_root.walk(rest).await else {
                    let _ = dotfs_root.clunk().await;
                    return Ok((qids, None));
                };
                let _ = dotfs_root.clunk().await;
                qids.append(&mut tail_qids);
                return Ok((qids, dest));
            }
            if PortalHub::is_portal_name(w) {
                let rest = wnames.get(idx.saturating_add(1)..).unwrap_or(&[]);
                let scope = PortalScope {
                    dir_prefix: cur_path.clone(),
                    over_service: Arc::new(SharedStructexTree(Arc::clone(&self.tree))),
                };
                match self.tree.portal_hub.walk_portal(w, rest, &scope).await {
                    Some(Ok((mut portal_qids, dest))) => {
                        qids.append(&mut portal_qids);
                        return Ok((qids, dest));
                    }
                    Some(Err(err)) => {
                        return if idx == 0 { Err(err) } else { Ok((qids, None)) };
                    }
                    None => {}
                }
            }

            if w == "." {
                let node = self.tree.read_projected_entry(&cur_path).await?;
                qids.push(self.tree.qid_dir(&cur_path, node.version));
                continue;
            }
            if w == ".." {
                cur_path = rel_parent(&cur_path).to_owned();
                cur_is_dir = true;
                let node = self.tree.read_projected_entry(&cur_path).await?;
                qids.push(self.tree.qid_dir(&cur_path, node.version));
                continue;
            }
            if !is_valid_component(w) || w == ".fs" {
                let err = Error::invalid(format!("invalid path component `{w}`"));
                return if idx == 0 { Err(err) } else { Ok((qids, None)) };
            }
            let next = join_rel(&cur_path, w);
            match self.tree.read_projected_entry(&next).await {
                Ok(node) => {
                    let qid = if node.is_dir {
                        self.tree.qid_dir(&next, node.version)
                    } else {
                        self.tree.qid_file(&next, node.version)
                    };
                    qids.push(qid);
                    cur_path = next;
                    cur_is_dir = node.is_dir;
                }
                Err(err) => {
                    return if idx == 0 { Err(err) } else { Ok((qids, None)) };
                }
            }
        }
        let last_qid = qids.last().copied().unwrap_or_else(|| self.qid());
        Ok((
            qids,
            Some(Arc::new(Self::new(
                Arc::clone(&self.tree),
                self.uname.clone(),
                cur_path,
                cur_is_dir,
                last_qid,
            ))),
        ))
    }

    async fn open(&self, flags: OpenFlags) -> F9Result<(Qid, u32)> {
        if self.open.lock().await.is_some() {
            return Err(Error::invalid("fid is already open"));
        }
        let path = self.cur_path();
        self.tree.ensure_index_fresh(false).await?;
        let node = self.tree.read_projected_entry(&path).await?;
        if node.is_dir {
            validate_open_dir(true, flags)?;
            let qid = self.tree.qid_dir(&path, node.version);
            self.set_qid(qid);
            *self.open.lock().await = Some(SxTreeOpen {
                flags,
                dirty: false,
                base_raw: String::new(),
                buffer: Vec::new(),
            });
            return Ok((qid, 0));
        }

        let raw_str = node.raw_source.unwrap_or_default();
        let buffer = if flags.trunc() {
            Vec::new()
        } else {
            node.rendered.map_or_else(Vec::new, |b| b.to_vec())
        };
        let qid = self.tree.qid_file(&path, node.version);
        self.set_qid(qid);
        *self.open.lock().await = Some(SxTreeOpen {
            flags,
            dirty: flags.trunc(),
            base_raw: raw_str,
            buffer,
        });
        Ok((qid, 0))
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
            return Err(Error::not_dir("create requires a directory fid"));
        }
        let dir = self.cur_path();
        if (dm_bits & DMDIR) != 0 {
            mkdir_service_path(self.tree.over_service.as_ref(), &dir, name, perm).await?;
            self.tree.dirty.store(true, Ordering::Release);
            let _ = self.tree.ensure_index_fresh(true).await;
            let next = join_rel(&dir, name);
            let node = self.tree.read_projected_entry(&next).await?;
            let qid = self.tree.qid_dir(&next, node.version);
            *self.path.lock().unwrap_or_else(PoisonError::into_inner) = next;
            self.is_dir.store(true, Ordering::Release);
            self.set_qid(qid);
            *self.open.lock().await = Some(SxTreeOpen {
                flags,
                dirty: false,
                base_raw: String::new(),
                buffer: Vec::new(),
            });
            return Ok((qid, 0));
        }

        let next = join_rel(&dir, name);
        let transient_ver = match create_empty_service_file(
            self.tree.over_service.as_ref(),
            &dir,
            name,
            perm,
            dm_bits,
        )
        .await
        {
            Ok(()) => None,
            Err(err) if err.is_declined() && !is_projectable_text_path(&next) => {
                let mut guard = self.tree.transient_files.lock().await;
                let prev_ver = guard.get(&next).map_or(0, |old| old.version);
                let next_ver = prev_ver.saturating_add(1);
                guard.insert(
                    next.clone(),
                    TransientSxFile {
                        bytes: Bytes::new(),
                        mode: perm & 0o777,
                        mtime: now_epoch_sec_i64(),
                        version: next_ver,
                    },
                );
                drop(guard);
                Some(next_ver)
            }
            Err(err) => return Err(err),
        };
        self.tree.dirty.store(true, Ordering::Release);
        let _ = self.tree.ensure_index_fresh(true).await;
        let ver = if let Some(v) = transient_ver {
            v
        } else {
            self.tree
                .read_projected_entry(&next)
                .await
                .map_or(1, |n| n.version)
        };
        let qid = self.tree.qid_file(&next, ver);
        *self.path.lock().unwrap_or_else(PoisonError::into_inner) = next;
        self.is_dir.store(false, Ordering::Release);
        self.set_qid(qid);
        *self.open.lock().await = Some(SxTreeOpen {
            flags,
            dirty: true,
            base_raw: String::new(),
            buffer: Vec::new(),
        });
        Ok((qid, 0))
    }

    async fn read(&self, offset: u64, count: u32) -> F9Result<Bytes> {
        let guard = self.open.lock().await;
        let Some(ref st) = *guard else {
            drop(guard);
            return Err(Error::invalid("fid is not open"));
        };
        if self.is_dir.load(Ordering::Acquire) {
            drop(guard);
            return Err(Error::is_dir("cannot read directory"));
        }
        if !st.flags.can_read() {
            drop(guard);
            return Err(Error::perm("fid not open for reading"));
        }
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        if start >= st.buffer.len() {
            drop(guard);
            return Ok(Bytes::new());
        }
        let end = start
            .saturating_add(usize::try_from(count).unwrap_or(usize::MAX))
            .min(st.buffer.len());
        let out = Bytes::copy_from_slice(st.buffer.get(start..end).unwrap_or(&[]));
        drop(guard);
        Ok(out)
    }

    async fn write(&self, offset: u64, data: &[u8]) -> F9Result<u32> {
        let mut guard = self.open.lock().await;
        let Some(ref mut st) = *guard else {
            drop(guard);
            return Err(Error::invalid("fid is not open"));
        };
        if self.is_dir.load(Ordering::Acquire) {
            drop(guard);
            return Err(Error::is_dir("cannot write to directory"));
        }
        if !st.flags.can_write() && !st.flags.trunc() {
            drop(guard);
            return Err(Error::perm("fid not open for writing"));
        }
        let start = if st.flags.append() {
            u64::try_from(st.buffer.len()).unwrap_or(u64::MAX)
        } else {
            offset
        };
        let end_u64 = start
            .checked_add(u64::try_from(data.len()).unwrap_or(u64::MAX))
            .ok_or_else(|| Error::file_too_big("write offset overflow"))?;
        if end_u64 > MAX_SX_FILE_SIZE {
            drop(guard);
            return Err(Error::file_too_big("write exceeds 64 MiB limit"));
        }
        let s = usize::try_from(start).map_err(|_| Error::file_too_big("offset overflow"))?;
        let e = usize::try_from(end_u64).map_err(|_| Error::file_too_big("size overflow"))?;
        if e > st.buffer.len() {
            st.buffer.resize(e, 0);
        }
        if let Some(dst) = st.buffer.get_mut(s..e) {
            dst.copy_from_slice(data);
        }
        st.dirty = true;
        drop(guard);
        Ok(u32::try_from(data.len()).unwrap_or(u32::MAX))
    }

    async fn fsync(&self) -> F9Result<()> {
        self.flush_dirty().await
    }

    async fn clunk(&self) -> F9Result<()> {
        let res = self.flush_dirty().await;
        *self.open.lock().await = None;
        res
    }

    async fn remove(&self) -> F9Result<()> {
        let path = self.cur_path();
        *self.open.lock().await = None;
        let removed_transient = self
            .tree
            .transient_files
            .lock()
            .await
            .remove(&path)
            .is_some();
        if !removed_transient {
            unlink_service_path(self.tree.over_service.as_ref(), &path).await?;
        }
        self.tree.dirty.store(true, Ordering::Release);
        let _ = self.tree.ensure_index_fresh(true).await;
        Ok(())
    }

    async fn stat(&self) -> F9Result<Stat> {
        let path = self.cur_path();
        self.tree.ensure_index_fresh(false).await?;
        let node = self.tree.read_projected_entry(&path).await?;
        let dirty_len = {
            let g = self.open.lock().await;
            g.as_ref()
                .filter(|st| st.dirty)
                .map(|st| u64::try_from(st.buffer.len()).unwrap_or(u64::MAX))
        };
        let qid = if node.is_dir {
            self.tree.qid_dir(&path, node.version)
        } else {
            self.tree.qid_file(&path, node.version)
        };
        self.set_qid(qid);
        let name = if path.is_empty() {
            "/".to_owned()
        } else {
            path.rsplit('/').next().unwrap_or(&path).to_owned()
        };
        let sec = u64::try_from(node.mtime.max(0)).unwrap_or(0);
        let size = if node.is_dir {
            0
        } else {
            dirty_len.unwrap_or(node.size)
        };
        Ok(make_stat(
            &name,
            qid,
            node.mode & 0o7777,
            size,
            node.is_dir,
            sec,
        ))
    }

    async fn wstat(&self, changes: &StatChanges) -> F9Result<()> {
        if changes.size == Some(0) && !self.is_dir.load(Ordering::Acquire) {
            let mut g = self.open.lock().await;
            if let Some(ref mut st) = *g {
                st.buffer.clear();
                st.dirty = true;
            }
            drop(g);
            return Ok(());
        }
        if let Some(ref new_name) = changes.name {
            let old_path = self.cur_path();
            let dst_path = join_rel(rel_parent(&old_path), new_name);
            self.rename_entry_path(&old_path, &dst_path).await?;
            *self.path.lock().unwrap_or_else(PoisonError::into_inner) = dst_path;
            self.tree.dirty.store(true, Ordering::Release);
            let _ = self.tree.ensure_index_fresh(true).await;
            return Ok(());
        }
        Ok(())
    }

    async fn readdir(&self) -> F9Result<Vec<Stat>> {
        if !self.is_dir.load(Ordering::Acquire) {
            return Err(Error::not_dir("readdir requires a directory fid"));
        }
        if self.open.lock().await.is_none() {
            return Err(Error::invalid("directory fid is not open"));
        }
        let dir = self.cur_path();
        self.tree.ensure_index_fresh(false).await?;
        let prefix = if dir.is_empty() {
            String::new()
        } else {
            format!("{dir}/")
        };
        let idx = self.tree.index.lock().await;
        let mut out = Vec::new();
        for (path, node) in &idx.entries {
            if path.is_empty() {
                continue;
            }
            let Some(rest) = path.strip_prefix(&prefix) else {
                continue;
            };
            if rest.is_empty() || rest.contains('/') {
                continue;
            }
            let qid = if node.is_dir {
                self.tree.qid_dir(path, node.version)
            } else {
                self.tree.qid_file(path, node.version)
            };
            let sec = u64::try_from(node.mtime.max(0)).unwrap_or(0);
            out.push(make_stat(
                rest,
                qid,
                node.mode & 0o7777,
                if node.is_dir { 0 } else { node.size },
                node.is_dir,
                sec,
            ));
        }
        drop(idx);
        out.sort_by(|a, b| compare_paths(&a.name, &b.name));
        Ok(out)
    }

    async fn mkdir(&self, name: &str, mode: u32) -> F9Result<Qid> {
        let dir = self.cur_path();
        mkdir_service_path(self.tree.over_service.as_ref(), &dir, name, mode).await?;
        self.tree.dirty.store(true, Ordering::Release);
        let _ = self.tree.ensure_index_fresh(true).await;
        let next = join_rel(&dir, name);
        let ver = self
            .tree
            .read_projected_entry(&next)
            .await
            .map_or(1, |n| n.version);
        Ok(self.tree.qid_dir(&next, ver))
    }

    async fn unlink_at(&self, name: &str, _is_dir: bool) -> F9Result<()> {
        let path = join_rel(&self.cur_path(), name);
        let removed_transient = self
            .tree
            .transient_files
            .lock()
            .await
            .remove(&path)
            .is_some();
        if !removed_transient {
            unlink_service_path(self.tree.over_service.as_ref(), &path).await?;
        }
        self.tree.dirty.store(true, Ordering::Release);
        let _ = self.tree.ensure_index_fresh(true).await;
        Ok(())
    }

    async fn rename_at(&self, old_name: &str, new_dir: &dyn Fid, new_name: &str) -> F9Result<()> {
        let Some(dst) = new_dir.as_any().downcast_ref::<Self>() else {
            return Err(Error::cross_dev());
        };
        if !Arc::ptr_eq(&self.tree, &dst.tree) {
            return Err(Error::cross_dev());
        }
        let old_path = join_rel(&self.cur_path(), old_name);
        let new_path = join_rel(&dst.cur_path(), new_name);
        self.rename_entry_path(&old_path, &new_path).await?;
        self.tree.dirty.store(true, Ordering::Release);
        let _ = self.tree.ensure_index_fresh(true).await;
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

// ---------------------------------------------------------------------------
// Native mdbase CEL Evaluator + L-value Invertibility Analysis
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum HoleTarget {
    SelfField(Vec<String>),
    OtherField {
        target_id: RecordId,
        field_path: Vec<String>,
    },
}

struct CelHoleLens<'a> {
    store: &'a CollectionStore,
    record_path: String,
}

impl<'a> CelHoleLens<'a> {
    fn new(store: &'a CollectionStore, record_path: &str) -> Self {
        Self {
            store,
            record_path: record_path.to_owned(),
        }
    }

    async fn self_record_id_async(&self) -> F9Result<RecordId> {
        let rec_path = self.record_path.clone();
        self.store
            .with_state(|st| {
                st.mem_state
                    .at_path_key(&mdbn_core::paths::path_key(&rec_path))
                    .and_then(|holder| match holder {
                        mdbn_core::state::PathHolder::Record(id) => Some(id),
                        mdbn_core::state::PathHolder::File(_) => None,
                    })
                    .ok_or_else(|| Error::not_found(format!("no record at `{rec_path}`")))
            })
            .await
    }

    async fn eval_hole_and_target(
        &self,
        expr: &str,
    ) -> F9Result<(HoleEval, Option<(HoleTarget, CelValue)>)> {
        let trimmed = expr.trim().to_owned();
        let compiled = match cel::compile(&trimmed) {
            Ok(prog) => prog,
            Err(err) => {
                return Ok((
                    HoleEval {
                        rendered: format!("<err: {err}>"),
                        editable: false,
                    },
                    None,
                ));
            }
        };
        let rec_path = self.record_path.clone();
        let eval_out = self
            .store
            .with_state(|st| eval_compiled_in_state(&st.mem_state, &rec_path, &compiled, true))
            .await;
        match eval_out {
            Ok((val, target)) => Ok((
                HoleEval {
                    rendered: render_cel_value(&val),
                    editable: target.is_some(),
                },
                target.map(|t| (t, val)),
            )),
            Err(err) => Ok((
                HoleEval {
                    rendered: format!("<err: {err}>"),
                    editable: false,
                },
                None,
            )),
        }
    }

    async fn resolve_hole_target_async(
        &self,
        ast: &CelExpr,
        expr: &str,
    ) -> F9Result<Option<(HoleTarget, CelValue)>> {
        let trimmed = expr.trim().to_owned();
        let Ok(compiled) = cel::compile(&trimmed) else {
            return Ok(None);
        };
        let rec_path = self.record_path.clone();
        let res: Result<Option<(HoleTarget, CelValue)>, String> = self
            .store
            .with_state(|st| {
                let (val, target) =
                    eval_compiled_in_state(&st.mem_state, &rec_path, &compiled, false)?;
                if target.is_some() {
                    return Ok(target.map(|t| (t, val)));
                }
                let links = CelLinks::new(&st.mem_state);
                let (raw_map, eff_map, body_str) = load_record_maps(&st.mem_state, &rec_path);
                let file_cel =
                    CelValue::from_value(&links.file_value(&rec_path, &raw_map, &body_str));
                let mut act = cel::record_activation(&raw_map, &eff_map, file_cel);
                act.with_links(&links);
                let resolved = resolve_lvalue_from_ast(ast, &st.mem_state, &act);
                Ok(resolved.map(|t| (t, val)))
            })
            .await;
        Ok(res.ok().flatten())
    }
}

#[async_trait]
impl HoleEvaluator for CelHoleLens<'_> {
    async fn eval_hole(&self, expr: &str) -> F9Result<HoleEval> {
        let (hole, _) = self.eval_hole_and_target(expr).await?;
        Ok(hole)
    }
}

fn load_record_maps(
    mem: &mdbn_core::state::MemState,
    rec_path: &str,
) -> (CoreMap, CoreMap, String) {
    let key = mdbn_core::paths::path_key(rec_path);
    let Some(mdbn_core::state::PathHolder::Record(id)) = mem.at_path_key(&key) else {
        return (CoreMap::new(), CoreMap::new(), String::new());
    };
    let Some(rec) = mem.record(&id) else {
        return (CoreMap::new(), CoreMap::new(), String::new());
    };
    let doc = CoreDocument::parse_at(&rec.path, &*rec.source);
    let fm = doc.frontmatter();
    let catalog = mem.catalog();
    let types = catalog.membership(&rec.path, fm).types;
    let raw_map = catalog.record_values(&rec.path, &types, fm);
    let eff_map = catalog.effective_frontmatter(&types, &raw_map);
    (raw_map, eff_map, doc.body().to_owned())
}

fn eval_compiled_in_state(
    mem: &mdbn_core::state::MemState,
    rec_path: &str,
    program: &cel::Program,
    resolve_target: bool,
) -> Result<(CelValue, Option<HoleTarget>), String> {
    let links = CelLinks::new(mem);
    let (raw_map, eff_map, body_str) = load_record_maps(mem, rec_path);
    let file_cel = CelValue::from_value(&links.file_value(rec_path, &raw_map, &body_str));
    let mut act = cel::record_activation(&raw_map, &eff_map, file_cel);
    act.with_links(&links);
    let val = program.evaluate(&act).map_err(|e| e.to_string())?;
    let target = if resolve_target {
        resolve_lvalue_from_ast(program.ast(), mem, &act)
    } else {
        None
    };
    Ok((val, target))
}

fn resolve_lvalue_from_ast(
    expr: &CelExpr,
    mem: &mdbn_core::state::MemState,
    act: &cel::Activation<'_>,
) -> Option<HoleTarget> {
    let mut tail_fields = Vec::new();
    let mut cursor = expr;
    while let CelExpr::Select {
        operand,
        field,
        test: false,
        optional: false,
    } = cursor
    {
        tail_fields.push(field.clone());
        cursor = operand.as_ref();
    }
    tail_fields.reverse();

    match cursor {
        CelExpr::Ident(base) => {
            if matches!(base.as_str(), "file" | "this") {
                return None;
            }
            if matches!(base.as_str(), "record" | "raw") {
                if tail_fields.is_empty() {
                    return None;
                }
                return Some(HoleTarget::SelfField(tail_fields));
            }
            let mut path = vec![base.clone()];
            path.extend(tail_fields);
            Some(HoleTarget::SelfField(path))
        }
        CelExpr::Call { func, .. } if func == "asFile" => {
            if tail_fields.is_empty() {
                return None;
            }
            let target_src = cel_expr_to_source(cursor)?;
            let sub_prog = cel::compile(&target_src).ok()?;
            let CelValue::Map(rec_map) = sub_prog.evaluate(act).ok()? else {
                return None;
            };
            let origin = rec_map.origin()?;
            let holder = mem.at_path_key(&mdbn_core::paths::path_key(origin))?;
            let mdbn_core::state::PathHolder::Record(target_id) = holder else {
                return None;
            };
            let trimmed = strip_record_prefix(tail_fields)?;
            Some(HoleTarget::OtherField {
                target_id,
                field_path: trimmed,
            })
        }
        _ => None,
    }
}

fn strip_record_prefix(mut fields: Vec<String>) -> Option<Vec<String>> {
    if fields.first().is_some_and(|s| s == "file") {
        return None;
    }
    if fields.first().is_some_and(|s| s == "record" || s == "raw") {
        let _ = fields.remove(0);
    }
    (!fields.is_empty()).then_some(fields)
}

fn cel_expr_to_source(expr: &CelExpr) -> Option<String> {
    match expr {
        CelExpr::Ident(s) => Some(s.clone()),
        CelExpr::Lit(CelValue::String(s)) => serde_json::to_string(&**s).ok(),
        CelExpr::Lit(CelValue::Int(i)) => Some(i.to_string()),
        CelExpr::Lit(CelValue::Uint(u)) => Some(format!("{u}u")),
        CelExpr::Lit(CelValue::Bool(b)) => Some(b.to_string()),
        CelExpr::Select {
            operand,
            field,
            test: false,
            optional: false,
        } => Some(format!("{}.{field}", cel_expr_to_source(operand)?)),
        CelExpr::Call { target, func, args } => {
            let rendered_args: Vec<String> =
                args.iter().map(cel_expr_to_source).collect::<Option<_>>()?;
            target.as_ref().map_or_else(
                || Some(format!("{func}({})", rendered_args.join(", "))),
                |recv| {
                    Some(format!(
                        "{}.{func}({})",
                        cel_expr_to_source(recv)?,
                        rendered_args.join(", ")
                    ))
                },
            )
        }
        _ => None,
    }
}

fn render_cel_value(val: &CelValue) -> String {
    match val {
        CelValue::Null | CelValue::Optional(None) => "null".to_owned(),
        CelValue::Bool(b) => b.to_string(),
        CelValue::Int(i) => i.to_string(),
        CelValue::Uint(u) => u.to_string(),
        CelValue::String(s) => s.to_string(),
        CelValue::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
        CelValue::Optional(Some(inner)) => render_cel_value(inner),
        CelValue::Timestamp(_) | CelValue::Duration(_) => val.to_value().map_or_else(
            || val.type_name().to_owned(),
            |v| match v {
                CoreValue::Text(s) => s,
                other => other.to_json(),
            },
        ),
        CelValue::Double(f) => val
            .to_value()
            .map_or_else(|| f.to_string(), |v| v.to_json()),
        CelValue::List(_) | CelValue::Map(_) => val
            .to_value()
            .map_or_else(|| val.type_name().to_owned(), |v| v.to_json()),
    }
}

fn coerce_hole_edit_value(old: &CelValue, rendered: &str) -> CoreValue {
    match old {
        CelValue::Optional(Some(inner)) => coerce_hole_edit_value(inner, rendered),
        CelValue::String(_)
        | CelValue::Timestamp(_)
        | CelValue::Duration(_)
        | CelValue::Bytes(_) => CoreValue::Text(rendered.to_owned()),
        CelValue::Bool(_) => match rendered.trim() {
            "true" => CoreValue::Bool(true),
            "false" => CoreValue::Bool(false),
            _ => CoreValue::Text(rendered.to_owned()),
        },
        CelValue::Int(_) | CelValue::Uint(_) => rendered
            .trim()
            .parse::<i64>()
            .map(CoreValue::Int)
            .or_else(|_| {
                rendered
                    .trim()
                    .parse::<f64>()
                    .ok()
                    .and_then(CoreValue::float)
                    .ok_or(())
            })
            .unwrap_or_else(|()| CoreValue::Text(rendered.to_owned())),
        CelValue::Double(_) => rendered
            .trim()
            .parse::<f64>()
            .ok()
            .and_then(CoreValue::float)
            .unwrap_or_else(|| CoreValue::Text(rendered.to_owned())),
        CelValue::List(_) | CelValue::Map(_) => serde_json::from_str::<serde_json::Value>(rendered)
            .map_or_else(
                |_| CoreValue::Text(rendered.to_owned()),
                |jv| json_to_core_value(&jv),
            ),
        CelValue::Null | CelValue::Optional(None) => {
            let t = rendered.trim();
            if t.is_empty() || t == "null" {
                CoreValue::Null
            } else if t == "true" {
                CoreValue::Bool(true)
            } else if t == "false" {
                CoreValue::Bool(false)
            } else if let Ok(i) = t.parse::<i64>() {
                CoreValue::Int(i)
            } else if let Ok(f) = t.parse::<f64>()
                && let Some(cv) = CoreValue::float(f)
            {
                cv
            } else {
                CoreValue::Text(rendered.to_owned())
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 9P Service I/O + Stat / Path Helpers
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

async fn read_service_file(svc: &dyn Service, path: &str) -> F9Result<Bytes> {
    let root = svc.attach("", "structex", None).await?;
    let res = async {
        let fid = walk_rel(&root, path).await?;
        let r = async {
            fid.open(OpenFlags::read_only()).await?;
            let mut acc = Vec::new();
            let mut off = 0_u64;
            loop {
                let chunk = fid.read(off, 262_144).await?;
                if chunk.is_empty() {
                    break;
                }
                off = off.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
                acc.extend_from_slice(&chunk);
            }
            Ok::<Bytes, Error>(Bytes::from(acc))
        }
        .await;
        let _ = fid.clunk().await;
        r
    }
    .await;
    let _ = root.clunk().await;
    res
}

async fn write_service_file(svc: &dyn Service, path: &str, data: &[u8]) -> F9Result<()> {
    let root = svc.attach("", "structex", None).await?;
    let res = async {
        let fid = walk_rel(&root, path).await?;
        let w = async {
            fid.open(OpenFlags::write_only().with_truncate(true))
                .await?;
            let mut off = 0_u64;
            for chunk in data.chunks(262_144) {
                let n = fid.write(off, chunk).await?;
                if n == 0 && !chunk.is_empty() {
                    return Err(Error::io("short write on backing service"));
                }
                off = off.saturating_add(u64::from(n));
            }
            fid.fsync().await?;
            Ok(())
        }
        .await;
        let clunk_res = fid.clunk().await;
        w?;
        clunk_res
    }
    .await;
    let _ = root.clunk().await;
    res
}

async fn create_empty_service_file(
    svc: &dyn Service,
    dir: &str,
    name: &str,
    perm: u32,
    dm_bits: u32,
) -> F9Result<()> {
    let root = svc.attach("", "structex", None).await?;
    let res = async {
        let dir_fid = walk_rel(&root, dir).await?;
        let cr: F9Result<()> = async {
            dir_fid
                .create(
                    name,
                    OpenFlags::write_only().with_truncate(true),
                    perm,
                    dm_bits,
                    None,
                )
                .await?;
            Ok(())
        }
        .await;
        let clunk_res = dir_fid.clunk().await;
        cr?;
        clunk_res
    }
    .await;
    let _ = root.clunk().await;
    res
}

async fn mkdir_service_path(svc: &dyn Service, dir: &str, name: &str, perm: u32) -> F9Result<()> {
    let root = svc.attach("", "structex", None).await?;
    let res = async {
        let dir_fid = walk_rel(&root, dir).await?;
        let mk = dir_fid.mkdir(name, perm).await;
        let _ = dir_fid.clunk().await;
        mk.map(|_| ())
    }
    .await;
    let _ = root.clunk().await;
    res
}

async fn unlink_service_path(svc: &dyn Service, path: &str) -> F9Result<()> {
    let root = svc.attach("", "structex", None).await?;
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

async fn rename_service_path(svc: &dyn Service, old_path: &str, new_path: &str) -> F9Result<()> {
    let old_leaf = old_path.rsplit('/').next().unwrap_or(old_path);
    let new_leaf = new_path.rsplit('/').next().unwrap_or(new_path);
    let root = svc.attach("", "structex", None).await?;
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
