use std::sync::Arc;

use async_trait::async_trait;
use regex_automata::Input;
use regex_automata::meta::Regex;

use crate::error::{Error, Result};

const MAX_AST_DEPTH: usize = 64;
const MAX_DIFF_CELLS: usize = 4_000_000;

/// Parsed Pike `sam` / `structex` bidirectional span program.
#[derive(Debug, Clone)]
pub enum SpanProgram {
    LoopMatch {
        pattern: String,
        regex: Arc<Regex>,
        body: Box<Self>,
    },
    LoopComplement {
        pattern: String,
        regex: Arc<Regex>,
        body: Box<Self>,
    },
    NarrowFirst {
        pattern: String,
        regex: Arc<Regex>,
        body: Box<Self>,
    },
    GuardMatch {
        pattern: String,
        regex: Arc<Regex>,
        body: Box<Self>,
    },
    GuardNotMatch {
        pattern: String,
        regex: Arc<Regex>,
        body: Box<Self>,
    },
    Block(Vec<Self>),
    Cel {
        capture: usize,
    },
    Subfile {
        name_template: String,
        capture: Option<usize>,
        body: Box<Self>,
    },
    Slice,
    Identity,
}

/// Evaluation result returned by [`HoleEvaluator`] for one matched expression hole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoleEval {
    pub rendered: String,
    pub editable: bool,
}

/// Domain evaluator plugging expression evaluation (e.g., `mdbase` CEL) into `structex`.
#[async_trait]
pub trait HoleEvaluator: Send + Sync {
    /// Evaluate `expr` captured from a `cel(...)` hole.
    ///
    /// # Errors
    /// Returns an error if evaluation fails fatally (recoverable cell errors can render marker text with `editable: false`).
    async fn eval_hole(&self, expr: &str) -> Result<HoleEval>;
}

/// Contiguous partition segment linking raw byte offsets and rendered byte offsets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectedSegment {
    Literal {
        raw_start: usize,
        raw_end: usize,
        render_start: usize,
        render_end: usize,
    },
    Hole {
        raw_start: usize,
        raw_end: usize,
        render_start: usize,
        render_end: usize,
        expr: String,
        rendered_value: String,
        editable: bool,
    },
}

impl ProjectedSegment {
    #[must_use]
    pub const fn render_range(&self) -> (usize, usize) {
        match self {
            Self::Literal {
                render_start,
                render_end,
                ..
            }
            | Self::Hole {
                render_start,
                render_end,
                ..
            } => (*render_start, *render_end),
        }
    }

    #[must_use]
    pub const fn raw_range(&self) -> (usize, usize) {
        match self {
            Self::Literal {
                raw_start, raw_end, ..
            }
            | Self::Hole {
                raw_start, raw_end, ..
            } => (*raw_start, *raw_end),
        }
    }
}

/// Complete bidirectional inline projection mapping raw text <-> rendered text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectedDocument {
    pub raw: String,
    pub rendered: String,
    pub segments: Vec<ProjectedSegment>,
}

/// One edited hole emitted by [`invert_inline_edit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoleUpdate {
    pub expr: String,
    pub old_rendered: String,
    pub new_rendered: String,
    pub raw_start: usize,
    pub raw_end: usize,
}

/// One byte-range edit to raw literal source bytes emitted by [`invert_inline_edit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpanReplace {
    pub start: usize,
    pub end: usize,
    pub replacement: String,
}

/// Reversible inverse-edit plan produced by [`invert_inline_edit`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AlignedEdit {
    pub hole_updates: Vec<HoleUpdate>,
    pub raw_edits: Vec<SpanReplace>,
}

impl AlignedEdit {
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.hole_updates.is_empty() && self.raw_edits.is_empty()
    }
}

/// Virtual subfile slice produced by [`project_subfiles`] (`file(...)` directives).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubfileSlice {
    pub rel_path: String,
    pub raw_start: usize,
    pub raw_end: usize,
    pub write_start: usize,
    pub write_end: usize,
    pub content: String,
}

/// Parse a `structex` program string (`x/re/`, `y/re/`, `n/re/`, `g/re/`, `v/re/`, `{ ; }`, `cel`, `file`, `slice`).
///
/// # Errors
/// Returns `Einval` on syntax errors or invalid regex patterns.
pub fn parse_structex(source: &str) -> Result<SpanProgram> {
    let mut parser = Parser {
        src: source,
        pos: 0,
        depth: 0,
    };
    parser.skip_ws();
    if parser.at_end() {
        return Ok(SpanProgram::Identity);
    }
    let prog = parser.parse_stmt()?;
    parser.skip_ws();
    if !parser.at_end() {
        return Err(Error::invalid(format!(
            "unexpected trailing structex syntax near {:?}",
            parser.rest()
        )));
    }
    Ok(prog)
}

struct Parser<'a> {
    src: &'a str,
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn rest(&self) -> &'a str {
        self.src.get(self.pos..).unwrap_or("")
    }

    const fn at_end(&self) -> bool {
        self.pos >= self.src.len()
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn skip_ws(&mut self) {
        loop {
            while let Some(ch) = self.peek() {
                if ch.is_whitespace() {
                    self.pos = self.pos.saturating_add(ch.len_utf8());
                } else {
                    break;
                }
            }
            if self.peek() == Some('#') {
                while let Some(ch) = self.peek() {
                    self.pos = self.pos.saturating_add(ch.len_utf8());
                    if ch == '\n' {
                        break;
                    }
                }
                continue;
            }
            break;
        }
    }

    fn parse_stmt(&mut self) -> Result<SpanProgram> {
        self.depth = self.depth.saturating_add(1);
        if self.depth > MAX_AST_DEPTH {
            return Err(Error::invalid("structex nesting exceeds depth limit"));
        }
        self.skip_ws();
        let res = match self.peek() {
            Some('{') => self.parse_block(),
            Some('x' | 'y' | 'n' | 'g' | 'v') if self.looks_like_regex_op() => {
                self.parse_regex_op()
            }
            _ => self.parse_action(),
        };
        self.depth = self.depth.saturating_sub(1);
        res
    }

    fn looks_like_regex_op(&self) -> bool {
        let mut chars = self.rest().chars();
        let _op = chars.next();
        chars
            .find(|c| !c.is_whitespace())
            .is_some_and(|d| !d.is_ascii_alphanumeric() && d != '_')
    }

    fn parse_block(&mut self) -> Result<SpanProgram> {
        self.pos = self.pos.saturating_add(1); // consume '{'
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() == Some('}') {
                self.pos = self.pos.saturating_add(1);
                break;
            }
            items.push(self.parse_stmt()?);
            self.skip_ws();
            match self.peek() {
                Some(';') => {
                    self.pos = self.pos.saturating_add(1);
                }
                Some('}') => {
                    self.pos = self.pos.saturating_add(1);
                    break;
                }
                _ => {
                    return Err(Error::invalid(
                        "expected `;` or `}` inside structex `{ ... }`",
                    ));
                }
            }
        }
        Ok(SpanProgram::Block(items))
    }

    fn parse_regex_op(&mut self) -> Result<SpanProgram> {
        let Some(op) = self.peek() else {
            return Err(Error::invalid("unexpected EOF"));
        };
        self.pos = self.pos.saturating_add(op.len_utf8());
        self.skip_ws();
        let pattern = self.parse_delimited()?;
        let regex = Arc::new(
            Regex::new(&pattern)
                .map_err(|e| Error::invalid(format!("invalid structex regex `{pattern}`: {e}")))?,
        );
        self.skip_ws();
        let body = match self.peek() {
            None | Some(';' | '}') => Box::new(SpanProgram::Identity),
            Some(_) => Box::new(self.parse_stmt()?),
        };
        Ok(match op {
            'x' => SpanProgram::LoopMatch {
                pattern,
                regex,
                body,
            },
            'y' => SpanProgram::LoopComplement {
                pattern,
                regex,
                body,
            },
            'n' => SpanProgram::NarrowFirst {
                pattern,
                regex,
                body,
            },
            'g' => SpanProgram::GuardMatch {
                pattern,
                regex,
                body,
            },
            'v' => SpanProgram::GuardNotMatch {
                pattern,
                regex,
                body,
            },
            _ => SpanProgram::Identity,
        })
    }

    fn parse_delimited(&mut self) -> Result<String> {
        let Some(delim) = self.peek() else {
            return Err(Error::invalid("expected regex delimiter"));
        };
        self.pos = self.pos.saturating_add(delim.len_utf8());
        let mut pat = String::new();
        let mut escaped = false;
        while let Some(ch) = self.peek() {
            self.pos = self.pos.saturating_add(ch.len_utf8());
            if escaped {
                if ch != delim {
                    pat.push('\\');
                }
                pat.push(ch);
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == delim {
                return Ok(pat);
            }
            pat.push(ch);
        }
        Err(Error::invalid(format!(
            "unterminated structex regex delimiter `{delim}`"
        )))
    }

    fn parse_action(&mut self) -> Result<SpanProgram> {
        let ident = self.take_ident();
        match ident.as_str() {
            "cel" => self.parse_cel_args(),
            "file" => self.parse_file_args(),
            "slice" => Ok(SpanProgram::Slice),
            "id" | "keep" => Ok(SpanProgram::Identity),
            other => Err(Error::invalid(format!("unknown structex action `{other}`"))),
        }
    }

    fn take_ident(&mut self) -> String {
        let mut out = String::new();
        while let Some(ch) = self.peek() {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                out.push(ch);
                self.pos = self.pos.saturating_add(ch.len_utf8());
            } else {
                break;
            }
        }
        out
    }

    fn parse_cel_args(&mut self) -> Result<SpanProgram> {
        self.skip_ws();
        if self.peek() != Some('(') {
            return Ok(SpanProgram::Cel { capture: 1 });
        }
        self.pos = self.pos.saturating_add(1);
        self.skip_ws();
        let cap = if self.peek() == Some('$') {
            self.pos = self.pos.saturating_add(1);
            let digits = self.take_ident();
            digits
                .parse::<usize>()
                .map_err(|_| Error::invalid(format!("bad capture index `${digits}`")))?
        } else {
            1_usize
        };
        self.skip_ws();
        if self.peek() != Some(')') {
            return Err(Error::invalid("expected `)` after `cel(...)`"));
        }
        self.pos = self.pos.saturating_add(1);
        Ok(SpanProgram::Cel { capture: cap })
    }

    fn parse_file_args(&mut self) -> Result<SpanProgram> {
        self.skip_ws();
        if self.peek() != Some('(') {
            return Err(Error::invalid("`file` requires `(\"name\")`"));
        }
        self.pos = self.pos.saturating_add(1);
        self.skip_ws();
        let name_template = self.parse_delimited()?;
        self.skip_ws();
        let mut capture = None;
        let mut body = Box::new(SpanProgram::Identity);
        if self.peek() == Some(',') {
            self.pos = self.pos.saturating_add(1);
            self.skip_ws();
            if self.peek() == Some('$') {
                self.pos = self.pos.saturating_add(1);
                let digits = self.take_ident();
                let num = digits
                    .parse::<usize>()
                    .map_err(|_| Error::invalid(format!("bad file capture `${digits}`")))?;
                capture = Some(num);
            } else {
                body = Box::new(self.parse_stmt()?);
            }
            self.skip_ws();
        }
        if self.peek() != Some(')') {
            return Err(Error::invalid("expected `)` after `file(...)`"));
        }
        self.pos = self.pos.saturating_add(1);
        Ok(SpanProgram::Subfile {
            name_template,
            capture,
            body,
        })
    }
}

/// Evaluate `program` over `raw` as an inline editable projection (`Lit`/`Hole` segment partition).
///
/// # Errors
/// Returns an error if regex matching or `HoleEvaluator` fails.
pub async fn project_inline(
    program: &SpanProgram,
    raw: &str,
    eval: &dyn HoleEvaluator,
) -> Result<ProjectedDocument> {
    let mut rendered = String::with_capacity(raw.len());
    let mut segments = Vec::new();
    let initial_caps = vec![raw.to_owned()];
    eval_inline_node(
        program,
        raw,
        0,
        raw.len(),
        &initial_caps,
        eval,
        &mut rendered,
        &mut segments,
    )
    .await?;
    Ok(ProjectedDocument {
        raw: raw.to_owned(),
        rendered,
        segments,
    })
}

fn push_literal_segment(
    raw: &str,
    raw_start: usize,
    raw_end: usize,
    rendered: &mut String,
    segments: &mut Vec<ProjectedSegment>,
) {
    if raw_start >= raw_end {
        return;
    }
    let slice = raw.get(raw_start..raw_end).unwrap_or("");
    let render_start = rendered.len();
    rendered.push_str(slice);
    let render_end = rendered.len();
    if let Some(ProjectedSegment::Literal {
        raw_end: prev_raw_end,
        render_end: prev_rend_end,
        ..
    }) = segments.last_mut()
        && *prev_raw_end == raw_start
        && *prev_rend_end == render_start
    {
        *prev_raw_end = raw_end;
        *prev_rend_end = render_end;
        return;
    }
    segments.push(ProjectedSegment::Literal {
        raw_start,
        raw_end,
        render_start,
        render_end,
    });
}

#[allow(clippy::too_many_arguments)]
fn eval_inline_node<'a>(
    program: &'a SpanProgram,
    raw: &'a str,
    raw_start: usize,
    raw_end: usize,
    caps: &'a [String],
    eval: &'a dyn HoleEvaluator,
    rendered: &'a mut String,
    segments: &'a mut Vec<ProjectedSegment>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
    Box::pin(async move {
        let dot = raw.get(raw_start..raw_end).unwrap_or("");
        match program {
            SpanProgram::Identity | SpanProgram::Slice | SpanProgram::Subfile { .. } => {
                push_literal_segment(raw, raw_start, raw_end, rendered, segments);
            }
            SpanProgram::Cel { capture } => {
                let expr = caps
                    .get(*capture)
                    .or_else(|| caps.first())
                    .map_or(dot, String::as_str);
                let out = eval.eval_hole(expr).await?;
                let render_start = rendered.len();
                rendered.push_str(&out.rendered);
                let render_end = rendered.len();
                segments.push(ProjectedSegment::Hole {
                    raw_start,
                    raw_end,
                    render_start,
                    render_end,
                    expr: expr.to_owned(),
                    rendered_value: out.rendered,
                    editable: out.editable,
                });
            }
            SpanProgram::LoopMatch { regex, body, .. } => {
                eval_loop_match(
                    regex, body, raw, raw_start, raw_end, eval, rendered, segments,
                )
                .await?;
            }
            SpanProgram::LoopComplement { regex, body, .. } => {
                eval_loop_complement(
                    regex, body, raw, raw_start, raw_end, eval, rendered, segments,
                )
                .await?;
            }
            SpanProgram::NarrowFirst { regex, body, .. } => {
                let matches = collect_matches(regex, dot);
                if let Some((ms, me, mcaps)) = matches.into_iter().next() {
                    let abs_s = raw_start.saturating_add(ms);
                    let abs_e = raw_start.saturating_add(me);
                    push_literal_segment(raw, raw_start, abs_s, rendered, segments);
                    eval_inline_node(body, raw, abs_s, abs_e, &mcaps, eval, rendered, segments)
                        .await?;
                    push_literal_segment(raw, abs_e, raw_end, rendered, segments);
                } else {
                    push_literal_segment(raw, raw_start, raw_end, rendered, segments);
                }
            }
            SpanProgram::GuardMatch { regex, body, .. } => {
                if regex.is_match(dot) {
                    eval_inline_node(
                        body, raw, raw_start, raw_end, caps, eval, rendered, segments,
                    )
                    .await?;
                } else {
                    push_literal_segment(raw, raw_start, raw_end, rendered, segments);
                }
            }
            SpanProgram::GuardNotMatch { regex, body, .. } => {
                if regex.is_match(dot) {
                    push_literal_segment(raw, raw_start, raw_end, rendered, segments);
                } else {
                    eval_inline_node(
                        body, raw, raw_start, raw_end, caps, eval, rendered, segments,
                    )
                    .await?;
                }
            }
            SpanProgram::Block(items) => {
                if let Some(first) = items.first() {
                    eval_inline_node(
                        first, raw, raw_start, raw_end, caps, eval, rendered, segments,
                    )
                    .await?;
                } else {
                    push_literal_segment(raw, raw_start, raw_end, rendered, segments);
                }
            }
        }
        Ok(())
    })
}

#[allow(clippy::too_many_arguments)]
async fn eval_loop_match(
    regex: &Regex,
    body: &SpanProgram,
    raw: &str,
    raw_start: usize,
    raw_end: usize,
    eval: &dyn HoleEvaluator,
    rendered: &mut String,
    segments: &mut Vec<ProjectedSegment>,
) -> Result<()> {
    let dot = raw.get(raw_start..raw_end).unwrap_or("");
    let matches = collect_matches(regex, dot);
    let mut cursor = raw_start;
    for (ms, me, mcaps) in matches {
        let abs_s = raw_start.saturating_add(ms);
        let abs_e = raw_start.saturating_add(me);
        if abs_s > cursor {
            push_literal_segment(raw, cursor, abs_s, rendered, segments);
        }
        eval_inline_node(body, raw, abs_s, abs_e, &mcaps, eval, rendered, segments).await?;
        cursor = abs_e;
    }
    if cursor < raw_end {
        push_literal_segment(raw, cursor, raw_end, rendered, segments);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn eval_loop_complement(
    regex: &Regex,
    body: &SpanProgram,
    raw: &str,
    raw_start: usize,
    raw_end: usize,
    eval: &dyn HoleEvaluator,
    rendered: &mut String,
    segments: &mut Vec<ProjectedSegment>,
) -> Result<()> {
    let dot = raw.get(raw_start..raw_end).unwrap_or("");
    let matches = collect_matches(regex, dot);
    let mut cursor = raw_start;
    for (ms, me, _mcaps) in matches {
        let abs_s = raw_start.saturating_add(ms);
        let abs_e = raw_start.saturating_add(me);
        if abs_s > cursor {
            let gap = vec![raw.get(cursor..abs_s).unwrap_or("").to_owned()];
            eval_inline_node(body, raw, cursor, abs_s, &gap, eval, rendered, segments).await?;
        }
        push_literal_segment(raw, abs_s, abs_e, rendered, segments);
        cursor = abs_e;
    }
    if cursor < raw_end {
        let gap = vec![raw.get(cursor..raw_end).unwrap_or("").to_owned()];
        eval_inline_node(body, raw, cursor, raw_end, &gap, eval, rendered, segments).await?;
    }
    Ok(())
}

fn collect_matches(regex: &Regex, dot: &str) -> Vec<(usize, usize, Vec<String>)> {
    let mut out = Vec::new();
    for caps in regex.captures_iter(Input::new(dot)) {
        let Some(full) = caps.get_match() else {
            continue;
        };
        let mut group_strings = Vec::with_capacity(caps.group_len());
        for g in 0..caps.group_len() {
            let s = caps
                .get_group(g)
                .and_then(|sp| dot.get(sp.start..sp.end))
                .unwrap_or("");
            group_strings.push(s.to_owned());
        }
        out.push((full.start(), full.end(), group_strings));
    }
    out
}

/// Evaluate `program` into virtual subfile slices (`{ ...; file("name") }`).
#[must_use]
pub fn project_subfiles(program: &SpanProgram, raw: &str) -> Vec<SubfileSlice> {
    let mut out = Vec::new();
    let caps = vec![raw.to_owned()];
    collect_subfiles(program, raw, 0, raw.len(), &caps, &mut out);
    out
}

fn collect_subfiles(
    program: &SpanProgram,
    raw: &str,
    raw_start: usize,
    raw_end: usize,
    caps: &[String],
    out: &mut Vec<SubfileSlice>,
) {
    let dot = raw.get(raw_start..raw_end).unwrap_or("");
    match program {
        SpanProgram::Subfile {
            name_template,
            capture,
            body,
        } => {
            let rel_path = expand_subfile_template(name_template, caps, out.len());
            let (ws, we, content) = capture.map_or_else(
                || (raw_start, raw_end, dot.to_owned()),
                |idx| {
                    let cap_str = caps.get(idx).map_or(dot, String::as_str);
                    // Locate exact capture span within dot if possible, else replace whole span.
                    dot.find(cap_str).map_or_else(
                        || (raw_start, raw_end, cap_str.to_owned()),
                        |pos| {
                            let abs_s = raw_start.saturating_add(pos);
                            let abs_e = abs_s.saturating_add(cap_str.len());
                            (abs_s, abs_e, cap_str.to_owned())
                        },
                    )
                },
            );
            let _ = body;
            out.push(SubfileSlice {
                rel_path,
                raw_start,
                raw_end,
                write_start: ws,
                write_end: we,
                content,
            });
        }
        SpanProgram::Block(items) => {
            for item in items {
                collect_subfiles(item, raw, raw_start, raw_end, caps, out);
            }
        }
        SpanProgram::LoopMatch { regex, body, .. } => {
            for (ms, me, mcaps) in collect_matches(regex, dot) {
                collect_subfiles(
                    body,
                    raw,
                    raw_start.saturating_add(ms),
                    raw_start.saturating_add(me),
                    &mcaps,
                    out,
                );
            }
        }
        SpanProgram::LoopComplement { regex, body, .. } => {
            let mut cursor = raw_start;
            for (ms, me, _) in collect_matches(regex, dot) {
                let abs_s = raw_start.saturating_add(ms);
                let abs_e = raw_start.saturating_add(me);
                if abs_s > cursor {
                    let gap = vec![raw.get(cursor..abs_s).unwrap_or("").to_owned()];
                    collect_subfiles(body, raw, cursor, abs_s, &gap, out);
                }
                cursor = abs_e;
            }
            if cursor < raw_end {
                let gap = vec![raw.get(cursor..raw_end).unwrap_or("").to_owned()];
                collect_subfiles(body, raw, cursor, raw_end, &gap, out);
            }
        }
        SpanProgram::NarrowFirst { regex, body, .. } => {
            if let Some((ms, me, mcaps)) = collect_matches(regex, dot).into_iter().next() {
                collect_subfiles(
                    body,
                    raw,
                    raw_start.saturating_add(ms),
                    raw_start.saturating_add(me),
                    &mcaps,
                    out,
                );
            }
        }
        SpanProgram::GuardMatch { regex, body, .. } if regex.is_match(dot) => {
            collect_subfiles(body, raw, raw_start, raw_end, caps, out);
        }
        SpanProgram::GuardNotMatch { regex, body, .. } if !regex.is_match(dot) => {
            collect_subfiles(body, raw, raw_start, raw_end, caps, out);
        }
        _ => {}
    }
}

fn expand_subfile_template(tpl: &str, caps: &[String], index: usize) -> String {
    let mut out = tpl.replace("$#", &index.saturating_add(1).to_string());
    for idx in (0..caps.len()).rev() {
        let needle = format!("${idx}");
        if let Some(val) = caps.get(idx) {
            let sanitized = val.trim().replace(['/', '\\', '\0'], "-");
            out = out.replace(&needle, &sanitized);
        }
    }
    out
}

/// Invert an edit to a [`ProjectedDocument`] back into typed `HoleUpdate`s and literal `SpanReplace`s.
///
/// Enforces strict `GetPut` when `edited == proj.rendered` and rejects boundary-crossing or ambiguous
/// edits safely with `Einval`.
///
/// # Errors
/// Returns `Einval` if edits cross a literal/hole boundary, mutate a read-only hole, or are ambiguous.
pub fn invert_inline_edit(proj: &ProjectedDocument, edited: &str) -> Result<AlignedEdit> {
    if edited == proj.rendered {
        return Ok(AlignedEdit::default());
    }
    if proj
        .segments
        .iter()
        .all(|s| matches!(s, ProjectedSegment::Literal { .. }))
    {
        return Ok(AlignedEdit {
            hole_updates: Vec::new(),
            raw_edits: vec![SpanReplace {
                start: 0,
                end: proj.raw.len(),
                replacement: edited.to_owned(),
            }],
        });
    }

    let hunks = compute_byte_diff(&proj.rendered, edited)?;
    let mut edits_per_hole: Vec<Vec<SpanReplace>> = vec![Vec::new(); proj.segments.len()];
    let mut raw_edits = Vec::new();

    for hunk in hunks {
        classify_diff_hunk(proj, &hunk, &mut edits_per_hole, &mut raw_edits)?;
    }

    let hole_updates = materialize_hole_updates(&proj.segments, &edits_per_hole)?;
    Ok(AlignedEdit {
        hole_updates,
        raw_edits,
    })
}

fn classify_diff_hunk(
    proj: &ProjectedDocument,
    hunk: &SpanReplace,
    edits_per_hole: &mut [Vec<SpanReplace>],
    raw_edits: &mut Vec<SpanReplace>,
) -> Result<()> {
    if hunk.start == hunk.end {
        return classify_pure_insert(proj, hunk, edits_per_hole, raw_edits);
    }

    let mut matching = Vec::new();
    for (idx, seg) in proj.segments.iter().enumerate() {
        let (rs, re) = seg.render_range();
        if rs < hunk.end && hunk.start < re {
            matching.push(idx);
        }
    }
    if matching.len() != 1 {
        return Err(Error::invalid(
            "edit crosses transclusion boundary between literal prose and expression slot",
        ));
    }
    let seg_idx = matching.into_iter().next().unwrap_or(0);
    let Some(seg) = proj.segments.get(seg_idx) else {
        return Err(Error::invalid("missing segment during inversion"));
    };
    match seg {
        ProjectedSegment::Literal {
            raw_start,
            render_start,
            ..
        } => {
            let off_s = hunk.start.saturating_sub(*render_start);
            let off_e = hunk.end.saturating_sub(*render_start);
            raw_edits.push(SpanReplace {
                start: raw_start.saturating_add(off_s),
                end: raw_start.saturating_add(off_e),
                replacement: hunk.replacement.clone(),
            });
        }
        ProjectedSegment::Hole {
            render_start,
            editable,
            expr,
            ..
        } => {
            if !*editable {
                return Err(Error::invalid(format!(
                    "cannot write to non-invertible expression `<{{ {expr} }}>`"
                )));
            }
            if let Some(bucket) = edits_per_hole.get_mut(seg_idx) {
                bucket.push(SpanReplace {
                    start: hunk.start.saturating_sub(*render_start),
                    end: hunk.end.saturating_sub(*render_start),
                    replacement: hunk.replacement.clone(),
                });
            }
        }
    }
    Ok(())
}

fn classify_pure_insert(
    proj: &ProjectedDocument,
    hunk: &SpanReplace,
    edits_per_hole: &mut [Vec<SpanReplace>],
    raw_edits: &mut Vec<SpanReplace>,
) -> Result<()> {
    let pos = hunk.start;
    let is_newline_insert = hunk.replacement.starts_with('\n') || hunk.replacement.ends_with('\n');

    // 1. Check strict interior of a segment first.
    for (idx, seg) in proj.segments.iter().enumerate() {
        let (rs, re) = seg.render_range();
        if rs < pos && pos < re {
            return assign_insert_to_seg(
                seg,
                idx,
                pos,
                &hunk.replacement,
                edits_per_hole,
                raw_edits,
            );
        }
    }

    // 2. Check zero-width editable hole at `pos`.
    if !is_newline_insert {
        let zero_holes: Vec<usize> = proj
            .segments
            .iter()
            .enumerate()
            .filter_map(|(i, s)| match s {
                ProjectedSegment::Hole {
                    render_start,
                    render_end,
                    editable: true,
                    ..
                } if *render_start == pos && *render_end == pos => Some(i),
                _ => None,
            })
            .collect();
        if zero_holes.len() == 1
            && let Some(&idx) = zero_holes.first()
            && let Some(seg) = proj.segments.get(idx)
        {
            return assign_insert_to_seg(
                seg,
                idx,
                pos,
                &hunk.replacement,
                edits_per_hole,
                raw_edits,
            );
        }
    }

    // 3. Collect segments touching `pos` on left/right seams.
    let mut touching_lit = None;
    let mut touching_editable_hole = None;
    for (idx, seg) in proj.segments.iter().enumerate() {
        let (rs, re) = seg.render_range();
        if rs == pos || re == pos {
            match seg {
                ProjectedSegment::Literal { .. } => touching_lit = Some(idx),
                ProjectedSegment::Hole { editable: true, .. } => touching_editable_hole = Some(idx),
                ProjectedSegment::Hole {
                    editable: false, ..
                } => {}
            }
        }
    }

    if let (Some(lit_idx), None) = (touching_lit, touching_editable_hole)
        && let Some(seg) = proj.segments.get(lit_idx)
    {
        return assign_insert_to_seg(
            seg,
            lit_idx,
            pos,
            &hunk.replacement,
            edits_per_hole,
            raw_edits,
        );
    }

    if is_newline_insert
        && let Some(lit_idx) = touching_lit
        && let Some(seg) = proj.segments.get(lit_idx)
    {
        return assign_insert_to_seg(
            seg,
            lit_idx,
            pos,
            &hunk.replacement,
            edits_per_hole,
            raw_edits,
        );
    }

    Err(Error::invalid(
        "ambiguous insertion at transclusion boundary",
    ))
}

fn assign_insert_to_seg(
    seg: &ProjectedSegment,
    seg_idx: usize,
    pos: usize,
    replacement: &str,
    edits_per_hole: &mut [Vec<SpanReplace>],
    raw_edits: &mut Vec<SpanReplace>,
) -> Result<()> {
    match seg {
        ProjectedSegment::Literal {
            raw_start,
            render_start,
            ..
        } => {
            let raw_pos = raw_start.saturating_add(pos.saturating_sub(*render_start));
            raw_edits.push(SpanReplace {
                start: raw_pos,
                end: raw_pos,
                replacement: replacement.to_owned(),
            });
        }
        ProjectedSegment::Hole {
            render_start,
            editable,
            expr,
            ..
        } => {
            if !*editable {
                return Err(Error::invalid(format!(
                    "cannot insert inside non-invertible expression `<{{ {expr} }}>`"
                )));
            }
            if let Some(bucket) = edits_per_hole.get_mut(seg_idx) {
                let rel = pos.saturating_sub(*render_start);
                bucket.push(SpanReplace {
                    start: rel,
                    end: rel,
                    replacement: replacement.to_owned(),
                });
            }
        }
    }
    Ok(())
}

fn materialize_hole_updates(
    segments: &[ProjectedSegment],
    edits_per_hole: &[Vec<SpanReplace>],
) -> Result<Vec<HoleUpdate>> {
    let mut updates = Vec::new();
    for (seg, hunks) in segments.iter().zip(edits_per_hole.iter()) {
        if hunks.is_empty() {
            continue;
        }
        let ProjectedSegment::Hole {
            raw_start,
            raw_end,
            expr,
            rendered_value,
            ..
        } = seg
        else {
            continue;
        };
        let mut sorted = hunks.clone();
        sorted.sort_by(|a, b| a.start.cmp(&b.start).then(a.end.cmp(&b.end)));
        let new_rendered = apply_sorted_replacements(rendered_value, &sorted)?;
        if new_rendered != *rendered_value {
            updates.push(HoleUpdate {
                expr: expr.clone(),
                old_rendered: rendered_value.clone(),
                new_rendered,
                raw_start: *raw_start,
                raw_end: *raw_end,
            });
        }
    }
    Ok(updates)
}

fn apply_sorted_replacements(base: &str, hunks: &[SpanReplace]) -> Result<String> {
    let mut out = String::new();
    let mut cursor = 0_usize;
    for h in hunks {
        if h.start < cursor || h.end > base.len() || h.start > h.end {
            return Err(Error::invalid("overlapping replacement hunks"));
        }
        out.push_str(base.get(cursor..h.start).unwrap_or(""));
        out.push_str(&h.replacement);
        cursor = h.end;
    }
    out.push_str(base.get(cursor..).unwrap_or(""));
    Ok(out)
}

fn compute_byte_diff(base: &str, edited: &str) -> Result<Vec<SpanReplace>> {
    let base_bytes = base.as_bytes();
    let edit_bytes = edited.as_bytes();

    // Trim matching UTF-8-aligned prefix and suffix first for O(1) untouched flanks.
    let mut prefix = 0_usize;
    let min_len = base_bytes.len().min(edit_bytes.len());
    while prefix < min_len && base_bytes.get(prefix) == edit_bytes.get(prefix) {
        prefix = prefix.saturating_add(1);
    }
    while prefix > 0 && (!base.is_char_boundary(prefix) || !edited.is_char_boundary(prefix)) {
        prefix = prefix.saturating_sub(1);
    }

    let mut suffix = 0_usize;
    while suffix < base_bytes.len().saturating_sub(prefix)
        && suffix < edit_bytes.len().saturating_sub(prefix)
        && base_bytes.get(base_bytes.len().saturating_sub(suffix.saturating_add(1)))
            == edit_bytes.get(edit_bytes.len().saturating_sub(suffix.saturating_add(1)))
    {
        suffix = suffix.saturating_add(1);
    }
    while suffix > 0
        && (!base.is_char_boundary(base_bytes.len().saturating_sub(suffix))
            || !edited.is_char_boundary(edit_bytes.len().saturating_sub(suffix)))
    {
        suffix = suffix.saturating_sub(1);
    }

    let mid_base = base
        .get(prefix..base.len().saturating_sub(suffix))
        .unwrap_or("");
    let mid_edit = edited
        .get(prefix..edited.len().saturating_sub(suffix))
        .unwrap_or("");

    let mut mid_hunks = diff_lines_and_chars(mid_base, mid_edit)?;
    for h in &mut mid_hunks {
        h.start = h.start.saturating_add(prefix);
        h.end = h.end.saturating_add(prefix);
    }
    Ok(mid_hunks)
}

fn diff_lines_and_chars(base: &str, edited: &str) -> Result<Vec<SpanReplace>> {
    let base_lines = split_with_offsets(base, '\n');
    let edit_lines = split_with_offsets(edited, '\n');
    let lcs = compute_lcs_indices(&base_lines, &edit_lines, |a, b| a.text == b.text)?;

    let mut out = Vec::new();
    let mut bi = 0_usize;
    let mut ei = 0_usize;
    for (match_b, match_e) in lcs
        .into_iter()
        .chain(std::iter::once((base_lines.len(), edit_lines.len())))
    {
        if bi < match_b || ei < match_e {
            let b_start = base_lines.get(bi).map_or(base.len(), |s| s.start);
            let b_end = base_lines.get(match_b).map_or(base.len(), |s| s.start);
            let e_start = edit_lines.get(ei).map_or(edited.len(), |s| s.start);
            let e_end = edit_lines.get(match_e).map_or(edited.len(), |s| s.start);
            let b_sub = base.get(b_start..b_end).unwrap_or("");
            let e_sub = edited.get(e_start..e_end).unwrap_or("");
            let sub_hunks = diff_tokens_region(b_sub, e_sub);
            for mut sh in sub_hunks {
                sh.start = sh.start.saturating_add(b_start);
                sh.end = sh.end.saturating_add(b_start);
                out.push(sh);
            }
        }
        bi = match_b.saturating_add(1);
        ei = match_e.saturating_add(1);
    }
    Ok(coalesce_adjacent_hunks(out))
}

fn diff_tokens_region(base: &str, edited: &str) -> Vec<SpanReplace> {
    if base == edited {
        return Vec::new();
    }
    if base.is_empty() || edited.is_empty() {
        return vec![SpanReplace {
            start: 0,
            end: base.len(),
            replacement: edited.to_owned(),
        }];
    }
    let b_toks = split_tokens(base);
    let e_toks = split_tokens(edited);
    let Ok(lcs) = compute_lcs_indices(&b_toks, &e_toks, |a, b| a.text == b.text) else {
        return vec![SpanReplace {
            start: 0,
            end: base.len(),
            replacement: edited.to_owned(),
        }];
    };

    let mut hunks = Vec::new();
    let mut bi = 0_usize;
    let mut ei = 0_usize;
    for (mb, me) in lcs
        .into_iter()
        .chain(std::iter::once((b_toks.len(), e_toks.len())))
    {
        if bi < mb || ei < me {
            let b_start = b_toks.get(bi).map_or(base.len(), |t| t.start);
            let b_end = b_toks.get(mb).map_or(base.len(), |t| t.start);
            let e_start = e_toks.get(ei).map_or(edited.len(), |t| t.start);
            let e_end = e_toks.get(me).map_or(edited.len(), |t| t.start);
            hunks.push(SpanReplace {
                start: b_start,
                end: b_end,
                replacement: edited.get(e_start..e_end).unwrap_or("").to_owned(),
            });
        }
        bi = mb.saturating_add(1);
        ei = me.saturating_add(1);
    }
    hunks
}

fn coalesce_adjacent_hunks(hunks: Vec<SpanReplace>) -> Vec<SpanReplace> {
    let mut out: Vec<SpanReplace> = Vec::with_capacity(hunks.len());
    for h in hunks {
        if let Some(prev) = out.last_mut()
            && prev.end == h.start
        {
            prev.end = h.end;
            prev.replacement.push_str(&h.replacement);
            continue;
        }
        out.push(h);
    }
    out
}

struct LineSlice<'a> {
    start: usize,
    text: &'a str,
}

fn split_with_offsets(s: &str, delim: char) -> Vec<LineSlice<'_>> {
    if s.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut start = 0_usize;
    for (idx, ch) in s.char_indices() {
        if ch == delim {
            let end = idx.saturating_add(ch.len_utf8());
            out.push(LineSlice {
                start,
                text: s.get(start..end).unwrap_or(""),
            });
            start = end;
        }
    }
    if start < s.len() {
        out.push(LineSlice {
            start,
            text: s.get(start..).unwrap_or(""),
        });
    }
    out
}

fn split_tokens(s: &str) -> Vec<LineSlice<'_>> {
    let mut out = Vec::new();
    let mut idx = 0_usize;
    while let Some(ch) = s.get(idx..).and_then(|sub| sub.chars().next()) {
        let start = idx;
        if ch.is_alphanumeric() || ch == '_' || ch == '-' {
            while let Some(c) = s.get(idx..).and_then(|sub| sub.chars().next()) {
                if c.is_alphanumeric() || c == '_' || c == '-' {
                    idx = idx.saturating_add(c.len_utf8());
                } else {
                    break;
                }
            }
        } else if ch == ' ' || ch == '\t' {
            while let Some(c) = s.get(idx..).and_then(|sub| sub.chars().next()) {
                if c == ' ' || c == '\t' {
                    idx = idx.saturating_add(c.len_utf8());
                } else {
                    break;
                }
            }
        } else {
            idx = idx.saturating_add(ch.len_utf8());
        }
        out.push(LineSlice {
            start,
            text: s.get(start..idx).unwrap_or(""),
        });
    }
    out
}

fn compute_lcs_indices<T, F>(seq_a: &[T], seq_b: &[T], eq: F) -> Result<Vec<(usize, usize)>>
where
    F: Fn(&T, &T) -> bool,
{
    let len_a = seq_a.len();
    let len_b = seq_b.len();
    if len_a == 0 || len_b == 0 {
        return Ok(Vec::new());
    }
    let cells = len_a
        .checked_mul(len_b)
        .ok_or_else(|| Error::invalid("diff size overflow"))?;
    if cells > MAX_DIFF_CELLS {
        return Err(Error::invalid("diff region exceeds matrix budget"));
    }
    let cols = len_b.saturating_add(1);
    let rows = len_a.saturating_add(1);
    let mut dp = vec![0_u32; rows.saturating_mul(cols)];

    for row in (0..len_a).rev() {
        for col in (0..len_b).rev() {
            let val = if let (Some(item_a), Some(item_b)) = (seq_a.get(row), seq_b.get(col))
                && eq(item_a, item_b)
            {
                let next_idx = row
                    .saturating_add(1)
                    .saturating_mul(cols)
                    .saturating_add(col.saturating_add(1));
                dp.get(next_idx).copied().unwrap_or(0).saturating_add(1)
            } else {
                let down = dp
                    .get(
                        row.saturating_add(1)
                            .saturating_mul(cols)
                            .saturating_add(col),
                    )
                    .copied()
                    .unwrap_or(0);
                let right = dp
                    .get(
                        row.saturating_mul(cols)
                            .saturating_add(col.saturating_add(1)),
                    )
                    .copied()
                    .unwrap_or(0);
                down.max(right)
            };
            let cell_idx = row.saturating_mul(cols).saturating_add(col);
            if let Some(slot) = dp.get_mut(cell_idx) {
                *slot = val;
            }
        }
    }

    let mut pairs = Vec::new();
    let mut row = 0_usize;
    let mut col = 0_usize;
    while row < len_a && col < len_b {
        if let (Some(item_a), Some(item_b)) = (seq_a.get(row), seq_b.get(col))
            && eq(item_a, item_b)
        {
            pairs.push((row, col));
            row = row.saturating_add(1);
            col = col.saturating_add(1);
            continue;
        }
        let down = dp
            .get(
                row.saturating_add(1)
                    .saturating_mul(cols)
                    .saturating_add(col),
            )
            .copied()
            .unwrap_or(0);
        let right = dp
            .get(
                row.saturating_mul(cols)
                    .saturating_add(col.saturating_add(1)),
            )
            .copied()
            .unwrap_or(0);
        if down >= right {
            row = row.saturating_add(1);
        } else {
            col = col.saturating_add(1);
        }
    }
    Ok(pairs)
}
