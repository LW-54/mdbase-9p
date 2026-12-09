use mdbase_vfs::{EntryAttr, OpenAccess, OpenFlags, Qid, QidKind, SetAttr, VfsError};
use nix::libc;
use rs9p::error::{self, errno};
use rs9p::fcall::{QId, QIdType, SetAttr as Rs9pSetAttr, SetAttrMask, Stat, Time};

#[must_use]
pub const fn vfs_err_to_rs9p(err: &VfsError) -> rs9p::Error {
    let code = match err {
        VfsError::NotFound => errno::ENOENT,
        VfsError::AlreadyExists => errno::EEXIST,
        VfsError::IsDir => errno::EISDIR,
        VfsError::NotDir => errno::ENOTDIR,
        VfsError::NotEmpty => errno::ENOTEMPTY,
        VfsError::PermissionDenied(_) => errno::EACCES,
        VfsError::ReadOnly => errno::EROFS,
        VfsError::InvalidInput(_) | VfsError::ValidationFailed(_) => errno::EINVAL,
        VfsError::Conflict(_) | VfsError::Busy => errno::EBUSY,
        VfsError::Unavailable(_) => errno::EAGAIN,
        VfsError::Unsupported => errno::EOPNOTSUPP,
        VfsError::Io(_) => errno::EIO,
    };
    error::Error::No(code)
}

#[must_use]
pub const fn qid_to_rs9p(q: Qid) -> QId {
    let typ = match q.kind {
        QidKind::Dir => QIdType::DIR,
        QidKind::File => QIdType::FILE,
        QidKind::Tmp => QIdType::TMP,
    };
    QId {
        typ,
        version: q.version,
        path: q.path,
    }
}

#[must_use]
pub const fn attr_to_rs9p_stat(attr: &EntryAttr, uid: u32, gid: u32) -> Stat {
    let file_type_bits: u32 = match attr.qid.kind {
        QidKind::Dir => 0o040_000,
        QidKind::File | QidKind::Tmp => 0o100_000,
    };
    let mode = file_type_bits | (attr.mode & 0o7777);
    Stat {
        mode,
        uid,
        gid,
        nlink: attr.nlink,
        rdev: 0,
        size: attr.size,
        blksize: 4096,
        blocks: attr.size.div_ceil(512),
        atime: ns_to_time(attr.atime_ns),
        mtime: ns_to_time(attr.mtime_ns),
        ctime: ns_to_time(attr.ctime_ns),
    }
}

#[must_use]
pub const fn rs9p_flags_to_open_flags(flags: u32) -> OpenFlags {
    // Strip O_DIRECT and kernel-only flags cleanly.
    let accmode = libc::O_ACCMODE.cast_unsigned();
    let rdonly = libc::O_RDONLY.cast_unsigned();
    let wronly = libc::O_WRONLY.cast_unsigned();
    let rdwr = libc::O_RDWR.cast_unsigned();
    let trunc = libc::O_TRUNC.cast_unsigned();
    let append = libc::O_APPEND.cast_unsigned();

    let raw_access = flags & accmode;
    let access = if raw_access == rdwr {
        OpenAccess::ReadWrite
    } else if raw_access == wronly {
        OpenAccess::WriteOnly
    } else if raw_access == rdonly {
        OpenAccess::ReadOnly
    } else {
        OpenAccess::None
    };

    OpenFlags {
        access,
        truncate: (flags & trunc) != 0,
        append: (flags & append) != 0,
    }
}

#[must_use]
pub fn rs9p_setattr_to_vfs(valid: SetAttrMask, stat: &Rs9pSetAttr) -> SetAttr {
    let mtime_ns = valid.contains(SetAttrMask::MTIME_SET).then(|| {
        let sec = i64::try_from(stat.mtime.sec).unwrap_or(i64::MAX);
        let nsec = i64::try_from(stat.mtime.nsec).unwrap_or(0);
        sec.saturating_mul(1_000_000_000).saturating_add(nsec)
    });
    SetAttr {
        size: valid.contains(SetAttrMask::SIZE).then_some(stat.size),
        mode: valid.contains(SetAttrMask::MODE).then_some(stat.mode),
        mtime_ns,
    }
}

const fn ns_to_time(ns: i64) -> Time {
    if ns <= 0 {
        return Time { sec: 0, nsec: 0 };
    }
    let unsigned = ns.cast_unsigned();
    Time {
        sec: unsigned / 1_000_000_000,
        nsec: unsigned % 1_000_000_000,
    }
}
