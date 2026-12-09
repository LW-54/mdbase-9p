use crate::qid::Qid;

/// Access mode for opening a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OpenAccess {
    #[default]
    None,
    ReadOnly,
    WriteOnly,
    ReadWrite,
}

/// File opening mode flags independent of OS libc constants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OpenFlags {
    pub access: OpenAccess,
    pub truncate: bool,
    pub append: bool,
}

impl OpenFlags {
    #[must_use]
    pub const fn read_only() -> Self {
        Self {
            access: OpenAccess::ReadOnly,
            truncate: false,
            append: false,
        }
    }

    #[must_use]
    pub const fn write_only() -> Self {
        Self {
            access: OpenAccess::WriteOnly,
            truncate: false,
            append: false,
        }
    }

    #[must_use]
    pub const fn read_write() -> Self {
        Self {
            access: OpenAccess::ReadWrite,
            truncate: false,
            append: false,
        }
    }

    #[must_use]
    pub const fn with_truncate(mut self, truncate: bool) -> Self {
        self.truncate = truncate;
        self
    }

    #[must_use]
    pub const fn with_append(mut self, append: bool) -> Self {
        self.append = append;
        self
    }

    #[must_use]
    pub const fn can_read(self) -> bool {
        matches!(self.access, OpenAccess::ReadOnly | OpenAccess::ReadWrite)
    }

    #[must_use]
    pub const fn can_write(self) -> bool {
        matches!(self.access, OpenAccess::WriteOnly | OpenAccess::ReadWrite)
    }
}

/// Optional metadata modifications from `setattr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SetAttr {
    pub size: Option<u64>,
    pub mode: Option<u32>,
    pub mtime_ns: Option<i64>,
}

/// File attributes exposed by `mdbase-vfs` namespaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryAttr {
    pub qid: Qid,
    pub mode: u32,
    pub nlink: u64,
    pub size: u64,
    pub atime_ns: i64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
}

/// Single entry inside a directory listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    pub name: String,
    pub qid: Qid,
}

/// Filesystem capacity summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsStats {
    pub bsize: u32,
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    pub namelen: u32,
}
