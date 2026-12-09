use crate::error::{Error, Result};

/// Plan 9 directory mode bit.
pub const DMDIR: u32 = 0x8000_0000;
/// Plan 9 append-only mode bit.
pub const DMAPPEND: u32 = 0x4000_0000;
/// Plan 9 exclusive-use mode bit.
pub const DMEXCL: u32 = 0x2000_0000;
/// Plan 9 mounted channel mode bit.
pub const DMMOUNT: u32 = 0x1000_0000;
/// Plan 9 auth file mode bit.
pub const DMAUTH: u32 = 0x0800_0000;
/// Plan 9 temporary (non-backed-up) mode bit.
pub const DMTMP: u32 = 0x0400_0000;
/// `9P2000.u` / `.L` symlink extension mode bit.
pub const DMSYMLINK: u32 = 0x0200_0000;

/// POSIX `S_IFMT` file type mask.
pub const S_IFMT: u32 = 0o170_000;
/// POSIX directory file type bits.
pub const S_IFDIR: u32 = 0o040_000;
/// POSIX regular file type bits.
pub const S_IFREG: u32 = 0o100_000;
/// POSIX symbolic link file type bits.
pub const S_IFLNK: u32 = 0o120_000;

/// Plan 9 `Qid.type` bitflags (`intro(5)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct QType(pub u8);

impl QType {
    pub const FILE: Self = Self(0x00);
    pub const SYMLINK: Self = Self(0x02);
    pub const TMP: Self = Self(0x04);
    pub const AUTH: Self = Self(0x08);
    pub const MOUNT: Self = Self(0x10);
    pub const EXCL: Self = Self(0x20);
    pub const APPEND: Self = Self(0x40);
    pub const DIR: Self = Self(0x80);

    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    pub const fn is_dir(self) -> bool {
        self.contains(Self::DIR)
    }

    #[must_use]
    pub const fn is_symlink(self) -> bool {
        self.contains(Self::SYMLINK)
    }

    #[must_use]
    pub const fn is_tmp(self) -> bool {
        self.contains(Self::TMP)
    }

    #[must_use]
    pub const fn to_dm_bits(self) -> u32 {
        u32::from_be_bytes([self.0, 0, 0, 0])
    }

    #[must_use]
    pub const fn to_s_ifmt(self) -> u32 {
        if self.is_dir() {
            S_IFDIR
        } else if self.is_symlink() {
            S_IFLNK
        } else {
            S_IFREG
        }
    }

    /// Standard Linux `d_type` byte used in `Treaddir` / `Rreaddir`.
    #[must_use]
    pub const fn to_dirent_type(self) -> u8 {
        if self.is_dir() {
            4 // DT_DIR
        } else if self.is_symlink() {
            10 // DT_LNK
        } else {
            8 // DT_REG
        }
    }
}

/// Server-unique file identifier (`Qid`, `intro(5)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Qid {
    pub qtype: QType,
    pub version: u32,
    pub path: u64,
}

impl Qid {
    #[must_use]
    pub const fn dir(path: u64, version: u32) -> Self {
        Self {
            qtype: QType::DIR,
            version,
            path,
        }
    }

    #[must_use]
    pub const fn file(path: u64, version: u32) -> Self {
        Self {
            qtype: QType::FILE,
            version,
            path,
        }
    }

    #[must_use]
    pub const fn symlink(path: u64, version: u32) -> Self {
        Self {
            qtype: QType::SYMLINK,
            version,
            path,
        }
    }

    #[must_use]
    pub const fn tmp(path: u64, version: u32) -> Self {
        Self {
            qtype: QType::TMP,
            version,
            path,
        }
    }
}

/// Derive a stable 64-bit `Qid.path` using BLAKE3 over `(namespace, key)`.
#[must_use]
pub fn qid_path(namespace: &str, key: &str) -> u64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(namespace.as_bytes());
    hasher.update(b"\0");
    hasher.update(key.as_bytes());
    let digest = hasher.finalize();
    let hash_bytes = digest.as_bytes();
    let mut out = [0_u8; 8];
    for (dst, &src) in out.iter_mut().zip(hash_bytes.iter()) {
        *dst = src;
    }
    u64::from_le_bytes(out)
}

/// Access mode requested when opening or creating a fid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenAccess {
    RdOnly,
    WrOnly,
    RdWr,
    Exec,
}

/// Protocol-unified open flags covering both `9P2000` `mode` and `9P2000.L` `flags`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenFlags {
    pub access: OpenAccess,
    bits: u16,
}

impl OpenFlags {
    const TRUNC: u16 = 1 << 0;
    const RCLOSE: u16 = 1 << 1;
    const APPEND: u16 = 1 << 2;
    const EXCL: u16 = 1 << 3;
    const DIRECTORY: u16 = 1 << 4;
    const NOFOLLOW: u16 = 1 << 5;

    #[must_use]
    pub const fn new(access: OpenAccess) -> Self {
        Self { access, bits: 0 }
    }

    #[must_use]
    pub const fn read_only() -> Self {
        Self::new(OpenAccess::RdOnly)
    }

    #[must_use]
    pub const fn write_only() -> Self {
        Self::new(OpenAccess::WrOnly)
    }

    #[must_use]
    pub const fn read_write() -> Self {
        Self::new(OpenAccess::RdWr)
    }

    #[must_use]
    pub const fn with_truncate(mut self, enabled: bool) -> Self {
        if enabled {
            self.bits |= Self::TRUNC;
        } else {
            self.bits &= !Self::TRUNC;
        }
        self
    }

    #[must_use]
    pub const fn with_rclose(mut self, enabled: bool) -> Self {
        if enabled {
            self.bits |= Self::RCLOSE;
        } else {
            self.bits &= !Self::RCLOSE;
        }
        self
    }

    #[must_use]
    pub const fn with_append(mut self, enabled: bool) -> Self {
        if enabled {
            self.bits |= Self::APPEND;
        } else {
            self.bits &= !Self::APPEND;
        }
        self
    }

    #[must_use]
    pub const fn with_excl(mut self, enabled: bool) -> Self {
        if enabled {
            self.bits |= Self::EXCL;
        } else {
            self.bits &= !Self::EXCL;
        }
        self
    }

    #[must_use]
    pub const fn can_read(self) -> bool {
        matches!(
            self.access,
            OpenAccess::RdOnly | OpenAccess::RdWr | OpenAccess::Exec
        )
    }

    #[must_use]
    pub const fn can_write(self) -> bool {
        matches!(self.access, OpenAccess::WrOnly | OpenAccess::RdWr)
    }

    #[must_use]
    pub const fn trunc(self) -> bool {
        (self.bits & Self::TRUNC) != 0
    }

    #[must_use]
    pub const fn rclose(self) -> bool {
        (self.bits & Self::RCLOSE) != 0
    }

    #[must_use]
    pub const fn append(self) -> bool {
        (self.bits & Self::APPEND) != 0
    }

    #[must_use]
    pub const fn excl(self) -> bool {
        (self.bits & Self::EXCL) != 0
    }

    #[must_use]
    pub const fn directory(self) -> bool {
        (self.bits & Self::DIRECTORY) != 0
    }

    #[must_use]
    pub const fn nofollow(self) -> bool {
        (self.bits & Self::NOFOLLOW) != 0
    }

    /// Decode Plan 9 `9P2000` `Topen` / `Tcreate` 8-bit mode.
    ///
    /// # Errors
    /// Returns [`Error`] with `Einval` if the access bits (`0..=3`) or unknown flags are invalid.
    pub fn from_9p(mode: u8) -> Result<Self> {
        // Known bits: access 0..3, OTRUNC=0x10, ORCLOSE=0x40.
        if (mode & !0x53) != 0 {
            return Err(Error::invalid("unsupported 9P open mode flags"));
        }
        let access = match mode & 0x03 {
            1 => OpenAccess::WrOnly,
            2 => OpenAccess::RdWr,
            3 => OpenAccess::Exec,
            _ => OpenAccess::RdOnly,
        };
        let mut bits = 0_u16;
        if (mode & 0x10) != 0 {
            bits |= Self::TRUNC;
        }
        if (mode & 0x40) != 0 {
            bits |= Self::RCLOSE;
        }
        Ok(Self { access, bits })
    }

    /// Decode Linux `9P2000.L` `Tlopen` / `Tlcreate` 32-bit flags.
    #[must_use]
    pub const fn from_9p_l(flags: u32) -> Self {
        let access = match flags & 0x03 {
            1 => OpenAccess::WrOnly,
            2 => OpenAccess::RdWr,
            _ => OpenAccess::RdOnly,
        };
        let mut bits = 0_u16;
        if (flags & 0o00_1000) != 0 {
            bits |= Self::TRUNC;
        }
        if (flags & 0o00_2000) != 0 {
            bits |= Self::APPEND;
        }
        if (flags & 0o00_0200) != 0 {
            bits |= Self::EXCL;
        }
        if (flags & 0o20_0000) != 0 {
            bits |= Self::DIRECTORY;
        }
        if (flags & 0o40_0000) != 0 {
            bits |= Self::NOFOLLOW;
        }
        Self { access, bits }
    }
}

/// Complete file/directory/symlink metadata translated to both `9P2000` `stat(5)` and `9P2000.L` `getattr`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stat {
    pub qid: Qid,
    pub name: String,
    pub perm: u32,
    pub size: u64,
    pub atime_sec: u64,
    pub atime_nsec: u64,
    pub mtime_sec: u64,
    pub mtime_nsec: u64,
    pub ctime_sec: u64,
    pub ctime_nsec: u64,
    pub nlink: u64,
    pub uid_num: u32,
    pub gid_num: u32,
    pub uname: String,
    pub gname: String,
    pub muid: String,
    pub symlink_target: Option<String>,
}

impl Stat {
    #[must_use]
    pub fn new(name: impl Into<String>, qid: Qid, perm: u32, size: u64) -> Self {
        Self {
            qid,
            name: name.into(),
            perm: perm & 0o7777,
            size,
            atime_sec: 0,
            atime_nsec: 0,
            mtime_sec: 0,
            mtime_nsec: 0,
            ctime_sec: 0,
            ctime_nsec: 0,
            nlink: if qid.qtype.is_dir() { 2 } else { 1 },
            uid_num: 1000,
            gid_num: 1000,
            uname: "user".to_owned(),
            gname: "user".to_owned(),
            muid: "user".to_owned(),
            symlink_target: None,
        }
    }

    #[must_use]
    pub const fn plan9_mode(&self) -> u32 {
        self.qid.qtype.to_dm_bits() | (self.perm & 0o777)
    }

    #[must_use]
    pub const fn posix_mode(&self) -> u32 {
        self.qid.qtype.to_s_ifmt() | (self.perm & 0o7777)
    }
}

/// Timestamp update specification in `wstat` / `Tsetattr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeChange {
    Now,
    Set { sec: u64, nsec: u64 },
}

/// Metadata mutation request combining Plan 9 `Twstat` and Linux `Tsetattr`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatChanges {
    pub perm: Option<u32>,
    pub uid_num: Option<u32>,
    pub gid_num: Option<u32>,
    pub uname: Option<String>,
    pub gname: Option<String>,
    pub size: Option<u64>,
    pub atime: Option<TimeChange>,
    pub mtime: Option<TimeChange>,
    pub ctime_now: bool,
    pub name: Option<String>,
}

/// Filesystem capacity metrics returned for `9P2000.L` `Tstatfs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatFs {
    pub bsize: u32,
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    pub namelen: u32,
    pub fsid: u64,
}

impl Default for StatFs {
    fn default() -> Self {
        Self {
            bsize: 4096,
            blocks: 1_048_576,
            bfree: 1_048_576,
            bavail: 1_048_576,
            files: 1_000_000,
            ffree: 999_000,
            namelen: 255,
            fsid: 0x6639_5F30_3030_3031,
        }
    }
}

/// Return whether a single path component is invalid in 9P (`""`, `"."`, `".."`, `/`, `\0`).
#[must_use]
pub fn is_valid_component(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains('/') && !name.contains('\0')
}

const F9_PUA_BASE: u32 = 0xF700;
const F9_PUA_START: char = '\u{F700}';
const F9_PUA_END: char = '\u{F7FF}';

fn pua_escape_byte(byte: u8) -> char {
    char::from_u32(F9_PUA_BASE | u32::from(byte)).unwrap_or('\u{FFFD}')
}

/// Bijectively map arbitrary raw wire/path bytes into a Rust `String`.
///
/// Valid UTF-8 sequences (outside `U+F700..=U+F7FF`) pass through verbatim; raw non-UTF-8
/// bytes (and UTF-8 bytes of literal `U+F700..=U+F7FF` scalar values) are escaped bytewise into
/// `U+F700..=U+F7FF` so arbitrary byte names survive `String`-typed interfaces and round-trip
/// losslessly via [`f9str_to_bytes`].
#[must_use]
pub fn bytes_to_f9str(raw: &[u8]) -> String {
    if let Ok(valid) = std::str::from_utf8(raw)
        && !valid
            .chars()
            .any(|ch| (F9_PUA_START..=F9_PUA_END).contains(&ch))
    {
        return valid.to_owned();
    }
    let mut out = String::with_capacity(raw.len());
    let mut utf8_buf = [0_u8; 4];
    for chunk in raw.utf8_chunks() {
        for ch in chunk.valid().chars() {
            if (F9_PUA_START..=F9_PUA_END).contains(&ch) {
                for &b in ch.encode_utf8(&mut utf8_buf).as_bytes() {
                    out.push(pua_escape_byte(b));
                }
            } else {
                out.push(ch);
            }
        }
        for &b in chunk.invalid() {
            out.push(pua_escape_byte(b));
        }
    }
    out
}

/// Decode a [`String`] produced by [`bytes_to_f9str`] back to exact raw wire/path bytes.
#[must_use]
pub fn f9str_to_bytes(s: &str) -> Vec<u8> {
    if !s
        .chars()
        .any(|ch| (F9_PUA_START..=F9_PUA_END).contains(&ch))
    {
        return s.as_bytes().to_vec();
    }
    let mut out = Vec::with_capacity(s.len());
    let mut utf8_buf = [0_u8; 4];
    for ch in s.chars() {
        if (F9_PUA_START..=F9_PUA_END).contains(&ch) {
            if let Ok(raw_b) = u8::try_from(u32::from(ch) & 0xFF) {
                out.push(raw_b);
            }
        } else {
            out.extend_from_slice(ch.encode_utf8(&mut utf8_buf).as_bytes());
        }
    }
    out
}
