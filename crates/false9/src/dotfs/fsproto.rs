use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::fmt::Write as _;

/// Maximum command/event line length defined by `fsproto`.
pub const MAX_LINE_LEN: usize = 1 << 20;

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// Return whether byte `b` must be percent-escaped in `9p-dotfs` fields.
#[must_use]
pub const fn needs_escape(b: u8) -> bool {
    b <= b' ' || b >= 0x7f || b == b'%'
}

/// Percent-escape every byte of `s` outside printable ASCII plus `' '` and `'%'` using uppercase hex.
#[must_use]
pub fn escape_path(s: &str) -> String {
    let bytes = crate::types::f9str_to_bytes(s);
    if !bytes.iter().any(|&b| needs_escape(b)) {
        return s.to_owned();
    }
    let mut out = String::with_capacity(bytes.len());
    for &b in &bytes {
        if needs_escape(b) {
            out.push('%');
            let hi = usize::from(b >> 4);
            let lo = usize::from(b & 0x0f);
            out.push(char::from(*HEX_UPPER.get(hi).unwrap_or(&b'0')));
            out.push(char::from(*HEX_UPPER.get(lo).unwrap_or(&b'0')));
        } else {
            out.push(char::from(b));
        }
    }
    out
}

const fn unhex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.saturating_sub(b'0')),
        b'a'..=b'f' => Some(b.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(b.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}

/// Reverse [`escape_path`], rejecting malformed escapes or unescaped bytes that require escaping.
///
/// # Errors
/// Returns a syntax error message on malformed escapes or unescaped bytes.
pub fn unescape_path(s: &str) -> Result<String, String> {
    let bytes = s.as_bytes();
    let mut has_pct = false;
    for &b in bytes {
        if b == b'%' {
            has_pct = true;
        } else if needs_escape(b) {
            return Err(format!("unescaped byte {b:#04x} in {s:?}"));
        }
    }
    if !has_pct {
        return Ok(s.to_owned());
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0_usize;
    while let Some(&b) = bytes.get(idx) {
        if b != b'%' {
            out.push(b);
            idx = idx.saturating_add(1);
            continue;
        }
        let Some(&hi_b) = idx.checked_add(1).and_then(|i| bytes.get(i)) else {
            return Err(format!("truncated escape in {s:?}"));
        };
        let Some(&lo_b) = idx.checked_add(2).and_then(|i| bytes.get(i)) else {
            return Err(format!("truncated escape in {s:?}"));
        };
        let Some(hi) = unhex(hi_b) else {
            return Err(format!("bad escape in {s:?}"));
        };
        let Some(lo) = unhex(lo_b) else {
            return Err(format!("bad escape in {s:?}"));
        };
        out.push((hi << 4) | lo);
        idx = idx.saturating_add(3);
    }
    Ok(crate::types::bytes_to_f9str(&out))
}

/// Encode a free-form field (`"-"` for empty, `"%2D"` for literal `"-"`).
#[must_use]
pub fn enc_field(s: &str) -> String {
    if s.is_empty() {
        "-".to_owned()
    } else if s == "-" {
        "%2D".to_owned()
    } else {
        escape_path(s)
    }
}

/// Decode a free-form field encoded via [`enc_field`].
///
/// # Errors
/// Returns a syntax error message if decoding fails.
pub fn dec_field(s: &str) -> Result<String, String> {
    if s == "-" {
        Ok(String::new())
    } else {
        unescape_path(s)
    }
}

/// Validate a protocol path: `"/"` or slash-separated non-empty components without `.`, `..`, or `\0`.
///
/// # Errors
/// Returns a syntax error message if the path is invalid.
pub fn check_path(p: &str) -> Result<(), String> {
    if p == "/" {
        return Ok(());
    }
    let Some(rest) = p.strip_prefix('/') else {
        return Err(format!("path {p:?} is not absolute"));
    };
    if p.contains('\0') {
        return Err(format!("path {p:?} contains NUL"));
    }
    for comp in rest.split('/') {
        if comp.is_empty() || comp == "." || comp == ".." {
            return Err(format!("path {p:?} has invalid component"));
        }
    }
    Ok(())
}

/// Return whether any path component in `p` equals `".fs"`.
#[must_use]
pub fn has_fs_component(p: &str) -> bool {
    p.split('/').any(|comp| comp == ".fs")
}

/// Compare two unescaped paths by raw byte order (as required by `9p-dotfs`).
#[must_use]
pub fn compare_paths(a: &str, b: &str) -> Ordering {
    crate::types::f9str_to_bytes(a).cmp(&crate::types::f9str_to_bytes(b))
}

/// Return whether `p` is equal to `dir` or strictly inside `dir`.
#[must_use]
pub fn within_path(p: &str, dir: &str) -> bool {
    if dir == "/" {
        return p.starts_with('/');
    }
    p == dir || (p.starts_with(dir) && p.as_bytes().get(dir.len()).copied() == Some(b'/'))
}

/// Rebase `p` from under `dir` to the same relative location under `to`.
#[must_use]
pub fn rebase_path(p: &str, dir: &str, to: &str) -> String {
    if !within_path(p, dir) {
        return p.to_owned();
    }
    let rest = if dir == "/" {
        p
    } else {
        p.strip_prefix(dir).unwrap_or("")
    };
    if to == "/" {
        if rest.is_empty() {
            "/".to_owned()
        } else {
            rest.to_owned()
        }
    } else {
        format!("{to}{rest}")
    }
}

/// Return parent directory path (`"/"` for `"/"` and top-level children).
#[must_use]
pub fn parent_path(p: &str) -> &str {
    match p.rsplit_once('/') {
        Some(("", _)) | None => "/",
        Some((dir, _)) => dir,
    }
}

/// Compute `b3:<hex>` BLAKE3-256 content hash for `data`.
#[must_use]
pub fn b3_hash(data: &[u8]) -> String {
    format!("b3:{}", blake3::hash(data).to_hex())
}

/// Validate `<algo>:<even-lowercase-hex>` hash grammar.
#[must_use]
pub fn check_hash(s: &str) -> bool {
    let Some((algo, digest)) = s.split_once(':') else {
        return false;
    };
    !algo.is_empty()
        && !digest.is_empty()
        && digest.len().is_multiple_of(2)
        && algo
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validate a staging file name under `/.fs/stage/`.
///
/// # Errors
/// Returns a syntax error message if empty, `.`, `..`, or contains `/` or `\0`.
pub fn check_stage_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(format!("bad stage name {name:?}"));
    }
    Ok(())
}

/// Set of `9p-dotfs` entry flags (`p`, `r`, `i`, etc.). Empty encodes as `"-"`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Flags(String);

impl Flags {
    #[must_use]
    pub const fn empty() -> Self {
        Self(String::new())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn has(&self, flag: char) -> bool {
        self.0.contains(flag)
    }

    #[must_use]
    pub fn encode(&self) -> &str {
        if self.0.is_empty() { "-" } else { &self.0 }
    }

    /// Parse and normalize flags (`"-"` or lowercase ASCII letters).
    ///
    /// # Errors
    /// Returns a syntax error message if non-lowercase characters are present.
    pub fn parse(s: &str) -> Result<Self, String> {
        if s == "-" {
            return Ok(Self::empty());
        }
        let mut chars = BTreeSet::new();
        for ch in s.chars() {
            if !ch.is_ascii_lowercase() {
                return Err(format!("bad flags {s:?}"));
            }
            chars.insert(ch);
        }
        Ok(Self(chars.into_iter().collect()))
    }
}

/// Index line entry type (`d`, `f`, `l`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexEntryType {
    Dir,
    File,
    Symlink,
}

impl IndexEntryType {
    #[must_use]
    pub const fn code(self) -> char {
        match self {
            Self::Dir => 'd',
            Self::File => 'f',
            Self::Symlink => 'l',
        }
    }
}

/// One record inside `/.fs/index`, `/.fs/ctl stat`, or `put` events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexEntry {
    pub path: String,
    pub entry_type: IndexEntryType,
    pub mode: u32,
    pub length: u64,
    pub mtime: i64,
    pub version: u64,
    pub hash: Option<String>,
    pub flags: Flags,
    pub target: Option<String>,
}

impl IndexEntry {
    #[must_use]
    pub fn encode_line(&self) -> String {
        let mut out = String::with_capacity(64);
        let perm = self.mode & 0o7777;
        let hash_field = self.hash.as_deref().unwrap_or("-");
        let _ = write!(
            out,
            "{} {} {:04o} {} {} {} {} {}",
            escape_path(&self.path),
            self.entry_type.code(),
            perm,
            self.length,
            self.mtime,
            self.version,
            hash_field,
            self.flags.encode()
        );
        if self.entry_type == IndexEntryType::Symlink {
            let target = self.target.as_deref().unwrap_or("");
            out.push(' ');
            out.push_str(&enc_field(target));
        }
        out
    }
}

/// Stream event record emitted by `/.fs/events`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventRecord {
    Seq {
        seq: u64,
    },
    Put {
        seq: u64,
        entry: IndexEntry,
        dev: Option<String>,
    },
    Del {
        seq: u64,
        path: String,
        dev: Option<String>,
    },
    Mv {
        seq: u64,
        from: String,
        to: String,
        dev: Option<String>,
    },
    Flags {
        seq: u64,
        path: String,
        flags: Flags,
        dev: Option<String>,
    },
    Reset {
        seq: u64,
    },
}

impl EventRecord {
    #[must_use]
    pub const fn seq(&self) -> u64 {
        match self {
            Self::Seq { seq }
            | Self::Put { seq, .. }
            | Self::Del { seq, .. }
            | Self::Mv { seq, .. }
            | Self::Flags { seq, .. }
            | Self::Reset { seq } => *seq,
        }
    }

    #[must_use]
    pub const fn with_seq(mut self, new_seq: u64) -> Self {
        match &mut self {
            Self::Seq { seq }
            | Self::Put { seq, .. }
            | Self::Del { seq, .. }
            | Self::Mv { seq, .. }
            | Self::Flags { seq, .. }
            | Self::Reset { seq } => *seq = new_seq,
        }
        self
    }

    #[must_use]
    pub fn primary_path(&self) -> Option<&str> {
        match self {
            Self::Put { entry, .. } => Some(&entry.path),
            Self::Del { path, .. } | Self::Flags { path, .. } => Some(path),
            Self::Mv { from, .. } => Some(from),
            Self::Seq { .. } | Self::Reset { .. } => None,
        }
    }

    #[must_use]
    pub fn secondary_path(&self) -> Option<&str> {
        match self {
            Self::Mv { to, .. } => Some(to),
            _ => None,
        }
    }

    #[must_use]
    pub fn matches_filters(&self, filters: &[String]) -> bool {
        if filters.is_empty() {
            return true;
        }
        match self {
            Self::Seq { .. } | Self::Reset { .. } => true,
            Self::Put { entry, .. } => filters.iter().any(|f| within_path(&entry.path, f)),
            Self::Del { path, .. } | Self::Flags { path, .. } => {
                filters.iter().any(|f| within_path(path, f))
            }
            Self::Mv { from, to, .. } => filters
                .iter()
                .any(|f| within_path(from, f) || within_path(to, f)),
        }
    }

    #[must_use]
    pub fn encode_line(&self) -> String {
        let mut out = match self {
            Self::Seq { seq } => return format!("seq {seq}"),
            Self::Put { seq, entry, .. } => format!("{seq} put {}", entry.encode_line()),
            Self::Del { seq, path, .. } => format!("{seq} del {}", escape_path(path)),
            Self::Mv { seq, from, to, .. } => {
                format!("{seq} mv {} {}", escape_path(from), escape_path(to))
            }
            Self::Flags {
                seq, path, flags, ..
            } => {
                format!("{seq} flags {} {}", escape_path(path), flags.encode())
            }
            Self::Reset { seq } => return format!("{seq} reset"),
        };
        let dev = match self {
            Self::Put { dev, .. }
            | Self::Del { dev, .. }
            | Self::Mv { dev, .. }
            | Self::Flags { dev, .. } => dev.as_deref(),
            Self::Seq { .. } | Self::Reset { .. } => None,
        };
        if let Some(d) = dev.filter(|s| !s.is_empty()) {
            let _ = write!(out, " dev={}", escape_path(d));
        }
        out
    }
}

/// Conditional CAS base version (`"-"` = unconditional, `At(0)` = must not exist).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Base {
    #[default]
    Any,
    At(u64),
}

impl Base {
    #[must_use]
    pub const fn matches(self, current: u64) -> bool {
        match self {
            Self::Any => true,
            Self::At(expected) => expected == current,
        }
    }

    #[must_use]
    pub const fn explicit(self) -> Option<u64> {
        match self {
            Self::Any => None,
            Self::At(v) => Some(v),
        }
    }
}

fn parse_base(s: &str) -> Result<Base, String> {
    if s == "-" {
        Ok(Base::Any)
    } else {
        s.parse::<u64>()
            .map(Base::At)
            .map_err(|_| format!("bad base {s:?}"))
    }
}

fn split_fields(raw_line: &str) -> Result<Vec<&str>, String> {
    let line = raw_line.strip_suffix('\n').unwrap_or(raw_line);
    if line.is_empty() {
        return Err("empty line".to_owned());
    }
    if line.len() > MAX_LINE_LEN {
        return Err(format!("line exceeds {MAX_LINE_LEN} bytes"));
    }
    if line.contains('\n') {
        return Err("embedded newline".to_owned());
    }
    let fields: Vec<&str> = line.split(' ').collect();
    if fields.iter().any(|f| f.is_empty()) {
        return Err("empty field".to_owned());
    }
    Ok(fields)
}

fn parse_path_field(field: &str) -> Result<String, String> {
    let path = unescape_path(field)?;
    check_path(&path)?;
    Ok(path)
}

fn parse_mode(field: &str) -> Result<u32, String> {
    u32::from_str_radix(field, 8)
        .map(|m| m & 0o7777)
        .map_err(|_| format!("bad mode {field:?}"))
}

fn valid_attr_key(k: &str) -> bool {
    !k.is_empty()
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Parsed `/.fs/ctl` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CtlCommand {
    Caps,
    Hello {
        device: String,
    },
    Stat {
        path: String,
    },
    Mkdir {
        path: String,
        base: Base,
    },
    Rm {
        path: String,
        base: Base,
    },
    Rmtree {
        path: String,
        base: Base,
    },
    Mv {
        from: String,
        to: String,
        base: Base,
        to_base: Base,
    },
    Cp {
        from: String,
        to: String,
        to_base: Base,
    },
    Flags {
        path: String,
        flags: Flags,
    },
    Commit {
        stage: String,
        path: String,
        base: u64,
        mtime: i64,
        mode: u32,
        hash: Option<String>,
    },
    CommitHash {
        hash: String,
        path: String,
        base: u64,
        mtime: i64,
        mode: u32,
    },
    Abort {
        stage: String,
    },
}

impl CtlCommand {
    /// Parse a single `/.fs/ctl` command line.
    ///
    /// # Errors
    /// Returns a human-readable syntax error reason for `invalid msg=<reason>` replies.
    pub fn parse(raw_line: &str) -> Result<Self, String> {
        let fields = split_fields(raw_line)?;
        let cmd = *fields.first().ok_or_else(|| "empty command".to_owned())?;
        match cmd {
            "caps" => {
                if fields.len() > 1 {
                    return Err("caps takes no positional arguments".to_owned());
                }
                Ok(Self::Caps)
            }
            "hello" => Self::parse_hello(&fields),
            "stat" => {
                let raw = fields.get(1).ok_or_else(|| "stat needs path".to_owned())?;
                if fields.len() > 2 {
                    return Err("too many arguments for stat".to_owned());
                }
                Ok(Self::Stat {
                    path: parse_path_field(raw)?,
                })
            }
            "mkdir" => {
                let (path, base) = parse_path_opt_base(&fields, "mkdir")?;
                Ok(Self::Mkdir { path, base })
            }
            "rm" => {
                let (path, base) = parse_path_opt_base(&fields, "rm")?;
                Ok(Self::Rm { path, base })
            }
            "rmtree" => {
                let (path, base) = parse_path_opt_base(&fields, "rmtree")?;
                Ok(Self::Rmtree { path, base })
            }
            "mv" => Self::parse_mv(&fields),
            "cp" => Self::parse_cp(&fields),
            "flags" => Self::parse_flags(&fields),
            "commit" => Self::parse_commit(&fields),
            "commit-hash" => Self::parse_commit_hash(&fields),
            "abort" => {
                let raw_stage = fields
                    .get(1)
                    .ok_or_else(|| "abort needs stage".to_owned())?;
                if fields.len() > 2 {
                    return Err("too many arguments for abort".to_owned());
                }
                let stage = dec_field(raw_stage)?;
                check_stage_name(&stage)?;
                Ok(Self::Abort { stage })
            }
            other => Err(format!("unknown command {other:?}")),
        }
    }

    fn parse_hello(fields: &[&str]) -> Result<Self, String> {
        let raw = fields
            .get(1)
            .ok_or_else(|| "hello needs device".to_owned())?;
        if fields.len() > 2
            && fields
                .get(2..)
                .is_some_and(|rest| rest.iter().any(|s| !s.contains('=')))
        {
            return Err("unexpected extra field in hello".to_owned());
        }
        Ok(Self::Hello {
            device: dec_field(raw)?,
        })
    }

    fn parse_mv(fields: &[&str]) -> Result<Self, String> {
        let raw_from = fields
            .get(1)
            .ok_or_else(|| "mv needs from and to".to_owned())?;
        let raw_to = fields.get(2).ok_or_else(|| "mv needs to".to_owned())?;
        if fields.len() > 5 {
            return Err("too many arguments for mv".to_owned());
        }
        Ok(Self::Mv {
            from: parse_path_field(raw_from)?,
            to: parse_path_field(raw_to)?,
            base: fields.get(3).map_or(Ok(Base::Any), |b| parse_base(b))?,
            to_base: fields.get(4).map_or(Ok(Base::Any), |b| parse_base(b))?,
        })
    }

    fn parse_cp(fields: &[&str]) -> Result<Self, String> {
        let raw_from = fields
            .get(1)
            .ok_or_else(|| "cp needs from and to".to_owned())?;
        let raw_to = fields.get(2).ok_or_else(|| "cp needs to".to_owned())?;
        if fields.len() > 4 {
            return Err("too many arguments for cp".to_owned());
        }
        Ok(Self::Cp {
            from: parse_path_field(raw_from)?,
            to: parse_path_field(raw_to)?,
            to_base: fields.get(3).map_or(Ok(Base::Any), |b| parse_base(b))?,
        })
    }

    fn parse_flags(fields: &[&str]) -> Result<Self, String> {
        let raw_path = fields.get(1).ok_or_else(|| "flags needs path".to_owned())?;
        let raw_flags = fields
            .get(2)
            .ok_or_else(|| "flags needs value".to_owned())?;
        if fields.len() > 3 {
            return Err("too many arguments for flags".to_owned());
        }
        Ok(Self::Flags {
            path: parse_path_field(raw_path)?,
            flags: Flags::parse(raw_flags)?,
        })
    }

    fn parse_commit(fields: &[&str]) -> Result<Self, String> {
        let (Some(&raw_stage), Some(&raw_path), Some(&raw_base), Some(&raw_mtime), Some(&raw_mode)) = (
            fields.get(1),
            fields.get(2),
            fields.get(3),
            fields.get(4),
            fields.get(5),
        ) else {
            return Err("commit needs 5 arguments".to_owned());
        };
        let stage = dec_field(raw_stage)?;
        check_stage_name(&stage)?;
        let path = parse_path_field(raw_path)?;
        let Base::At(base) = parse_base(raw_base)? else {
            return Err("commit requires an explicit base version".to_owned());
        };
        let mtime = raw_mtime
            .parse::<i64>()
            .map_err(|_| format!("bad mtime {raw_mtime:?}"))?;
        let mode = parse_mode(raw_mode)?;
        let mut hash = None;
        for &extra in fields.get(6..).unwrap_or(&[]) {
            let Some((k, v)) = extra.split_once('=') else {
                continue;
            };
            if !valid_attr_key(k) {
                return Err(format!("bad attr key {k:?}"));
            }
            let val = unescape_path(v)?;
            if k == "hash" {
                if !check_hash(&val) {
                    return Err(format!("bad hash {val:?}"));
                }
                hash = Some(val);
            }
        }
        Ok(Self::Commit {
            stage,
            path,
            base,
            mtime,
            mode,
            hash,
        })
    }

    fn parse_commit_hash(fields: &[&str]) -> Result<Self, String> {
        let (Some(&raw_hash), Some(&raw_path), Some(&raw_base), Some(&raw_mtime), Some(&raw_mode)) = (
            fields.get(1),
            fields.get(2),
            fields.get(3),
            fields.get(4),
            fields.get(5),
        ) else {
            return Err("commit-hash needs 5 arguments".to_owned());
        };
        if !check_hash(raw_hash) {
            return Err(format!("bad hash {raw_hash:?}"));
        }
        let path = parse_path_field(raw_path)?;
        let Base::At(base) = parse_base(raw_base)? else {
            return Err("commit-hash requires an explicit base version".to_owned());
        };
        let mtime = raw_mtime
            .parse::<i64>()
            .map_err(|_| format!("bad mtime {raw_mtime:?}"))?;
        let mode = parse_mode(raw_mode)?;
        Ok(Self::CommitHash {
            hash: raw_hash.to_owned(),
            path,
            base,
            mtime,
            mode,
        })
    }
}

/// Reply returned by `/.fs/ctl`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CtlReply {
    Ok,
    OkVersion(u64),
    OkVersionHash(u64, String),
    OkCaps(Vec<&'static str>),
    OkEntry(IndexEntry),
    Conflict { version: u64, msg: Option<String> },
    Missing(String),
    Denied(String),
    Invalid(String),
}

impl CtlReply {
    #[must_use]
    pub fn encode(&self) -> String {
        match self {
            Self::Ok => "ok".to_owned(),
            Self::OkVersion(v) => format!("ok {v}"),
            Self::OkVersionHash(v, h) => {
                let hash_part = if h.is_empty() { "-" } else { h.as_str() };
                format!("ok {v} {hash_part}")
            }
            Self::OkCaps(caps) => {
                let mut s = "ok".to_owned();
                for c in caps {
                    s.push(' ');
                    s.push_str(c);
                }
                s
            }
            Self::OkEntry(entry) => format!("ok {}", entry.encode_line()),
            Self::Conflict { version, msg } => {
                msg.as_deref().filter(|s| !s.is_empty()).map_or_else(
                    || format!("conflict {version}"),
                    |m| format!("conflict {version} msg={}", escape_path(m)),
                )
            }
            Self::Missing(msg) => encode_err_status("missing", msg),
            Self::Denied(msg) => encode_err_status("denied", msg),
            Self::Invalid(msg) => encode_err_status("invalid", msg),
        }
    }
}

fn parse_path_opt_base(fields: &[&str], cmd: &str) -> Result<(String, Base), String> {
    let raw_path = fields.get(1).ok_or_else(|| format!("{cmd} needs path"))?;
    if fields.len() > 3 {
        return Err(format!("too many arguments for {cmd}"));
    }
    let path = parse_path_field(raw_path)?;
    let base = fields.get(2).map_or(Ok(Base::Any), |b| parse_base(b))?;
    Ok((path, base))
}

fn encode_err_status(status: &str, msg: &str) -> String {
    if msg.is_empty() {
        status.to_owned()
    } else {
        format!("{status} msg={}", escape_path(msg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_roundtrip_all_classes() {
        let samples = ["/", "/a b", "/a%b", "/-", "/café/naïve\tname\n", "/~tilde"];
        for s in samples {
            let esc = escape_path(s);
            let dec = unescape_path(&esc).unwrap();
            assert_eq!(dec, s);
        }
        assert_eq!(enc_field(""), "-");
        assert_eq!(enc_field("-"), "%2D");
        assert_eq!(dec_field("-").unwrap(), "");
        assert_eq!(dec_field("%2D").unwrap(), "-");
    }

    #[test]
    fn path_ordering_matches_unescaped_bytes() {
        let mut paths = ["/a/c", "/a-", "/a b", "/a", "/B", "/"];
        paths.sort_by(|a, b| compare_paths(a, b));
        assert_eq!(paths, ["/", "/B", "/a", "/a b", "/a-", "/a/c"]);
    }
}
