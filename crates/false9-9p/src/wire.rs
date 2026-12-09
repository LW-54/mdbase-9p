use bytes::{Buf, BufMut, Bytes, BytesMut};
use false9::{QType, Qid, Stat, StatChanges, StatFs, TimeChange};

pub const NOTAG: u16 = 0xFFFF;
pub const NOFID: u32 = 0xFFFF_FFFF;
pub const NONUNAME: u32 = 0xFFFF_FFFF;
pub const DEFAULT_MSIZE: u32 = 1_048_576;
pub const MIN_MSIZE: u32 = 256;
pub const MAX_WALK_ELEMS: u16 = 16;

// Don't-touch sentinels in 9P2000 Stat/Twstat.
const DONT_TOUCH_U32: u32 = 0xFFFF_FFFF;
const DONT_TOUCH_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;

// `9P2000.L` setattr valid bits.
pub const P9_SETATTR_MODE: u32 = 0x0000_0001;
pub const P9_SETATTR_UID: u32 = 0x0000_0002;
pub const P9_SETATTR_GID: u32 = 0x0000_0004;
pub const P9_SETATTR_SIZE: u32 = 0x0000_0008;
pub const P9_SETATTR_ATIME: u32 = 0x0000_0010;
pub const P9_SETATTR_MTIME: u32 = 0x0000_0020;
pub const P9_SETATTR_CTIME: u32 = 0x0000_0040;
pub const P9_SETATTR_ATIME_SET: u32 = 0x0000_0080;
pub const P9_SETATTR_MTIME_SET: u32 = 0x0000_0100;

pub const P9_STATS_BASIC: u64 = 0x0000_07FF;
pub const P9_LOCK_SUCCESS: u8 = 0;
pub const P9_LOCK_TYPE_UNLCK: u8 = 2;
pub const AT_REMOVEDIR: u32 = 0x0200;

// Protocol opcodes.
pub const RLERROR: u8 = 7;
pub const TSTATFS: u8 = 8;
pub const RSTATFS: u8 = 9;
pub const TLOPEN: u8 = 12;
pub const RLOPEN: u8 = 13;
pub const TLCREATE: u8 = 14;
pub const RLCREATE: u8 = 15;
pub const TSYMLINK: u8 = 16;
pub const RSYMLINK: u8 = 17;
pub const TMKNOD: u8 = 18;
pub const TRENAME: u8 = 20;
pub const RRENAME: u8 = 21;
pub const TREADLINK: u8 = 22;
pub const RREADLINK: u8 = 23;
pub const TGETATTR: u8 = 24;
pub const RGETATTR: u8 = 25;
pub const TSETATTR: u8 = 26;
pub const RSETATTR: u8 = 27;
pub const TXATTRWALK: u8 = 30;
pub const TXATTRCREATE: u8 = 32;
pub const TREADDIR: u8 = 40;
pub const RREADDIR: u8 = 41;
pub const TFSYNC: u8 = 50;
pub const RFSYNC: u8 = 51;
pub const TLOCK: u8 = 52;
pub const RLOCK: u8 = 53;
pub const TGETLOCK: u8 = 54;
pub const RGETLOCK: u8 = 55;
pub const TLINK: u8 = 70;
pub const TMKDIR: u8 = 72;
pub const RMKDIR: u8 = 73;
pub const TRENAMEAT: u8 = 74;
pub const RRENAMEAT: u8 = 75;
pub const TUNLINKAT: u8 = 76;
pub const RUNLINKAT: u8 = 77;

pub const TVERSION: u8 = 100;
pub const RVERSION: u8 = 101;
pub const TAUTH: u8 = 102;
pub const TATTACH: u8 = 104;
pub const RATTACH: u8 = 105;
pub const RERROR: u8 = 107;
pub const TFLUSH: u8 = 108;
pub const RFLUSH: u8 = 109;
pub const TWALK: u8 = 110;
pub const RWALK: u8 = 111;
pub const TOPEN: u8 = 112;
pub const ROPEN: u8 = 113;
pub const TCREATE: u8 = 114;
pub const RCREATE: u8 = 115;
pub const TREAD: u8 = 116;
pub const RREAD: u8 = 117;
pub const TWRITE: u8 = 118;
pub const RWRITE: u8 = 119;
pub const TCLUNK: u8 = 120;
pub const RCLUNK: u8 = 121;
pub const TREMOVE: u8 = 122;
pub const RREMOVE: u8 = 123;
pub const TSTAT: u8 = 124;
pub const RSTAT: u8 = 125;
pub const TWSTAT: u8 = 126;
pub const RWSTAT: u8 = 127;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    Unnegotiated,
    P9,
    L,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireError(pub String);

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for WireError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestFrame {
    pub msg_type: u8,
    pub tag: u16,
    pub msg: Request,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    Version {
        msize: u32,
        version: String,
    },
    Auth {
        afid: u32,
        uname: String,
        aname: String,
    },
    Attach {
        fid: u32,
        afid: u32,
        uname: String,
        aname: String,
        n_uname: Option<u32>,
    },
    Flush {
        oldtag: u16,
    },
    Walk {
        fid: u32,
        newfid: u32,
        wnames: Vec<String>,
    },
    Open {
        fid: u32,
        mode: u8,
    },
    Create {
        fid: u32,
        name: String,
        perm: u32,
        mode: u8,
    },
    Read {
        fid: u32,
        offset: u64,
        count: u32,
    },
    Write {
        fid: u32,
        offset: u64,
        data: Bytes,
    },
    Clunk {
        fid: u32,
    },
    Remove {
        fid: u32,
    },
    Stat {
        fid: u32,
    },
    Wstat {
        fid: u32,
        changes: StatChanges,
    },

    // `9P2000.L` requests.
    Statfs {
        fid: u32,
    },
    Lopen {
        fid: u32,
        flags: u32,
    },
    Lcreate {
        fid: u32,
        name: String,
        flags: u32,
        mode: u32,
        gid: u32,
    },
    Symlink {
        fid: u32,
        name: String,
        symtgt: String,
        gid: u32,
    },
    Mknod {
        dfid: u32,
        name: String,
        mode: u32,
        major: u32,
        minor: u32,
        gid: u32,
    },
    Rename {
        fid: u32,
        dfid: u32,
        name: String,
    },
    Readlink {
        fid: u32,
    },
    Getattr {
        fid: u32,
        request_mask: u64,
    },
    Setattr {
        fid: u32,
        changes: StatChanges,
    },
    Xattrwalk {
        fid: u32,
        newfid: u32,
        name: String,
    },
    Xattrcreate {
        fid: u32,
        name: String,
        attr_size: u64,
        flags: u32,
    },
    Readdir {
        fid: u32,
        offset: u64,
        count: u32,
    },
    Fsync {
        fid: u32,
    },
    Lock {
        fid: u32,
        lock_type: u8,
        flags: u32,
        start: u64,
        length: u64,
        proc_id: u32,
        client_id: String,
    },
    Getlock {
        fid: u32,
        lock_type: u8,
        start: u64,
        length: u64,
        proc_id: u32,
        client_id: String,
    },
    Link {
        dfid: u32,
        fid: u32,
        name: String,
    },
    Mkdir {
        dfid: u32,
        name: String,
        mode: u32,
        gid: u32,
    },
    Renameat {
        olddirfid: u32,
        oldname: String,
        newdirfid: u32,
        newname: String,
    },
    Unlinkat {
        dirfd: u32,
        name: String,
        flags: u32,
    },
    Unknown(u8),
}

struct Cursor {
    buf: Bytes,
}

impl Cursor {
    fn u8(&mut self) -> Result<u8, WireError> {
        if self.buf.remaining() < 1 {
            return Err(WireError("truncated u8".to_owned()));
        }
        Ok(self.buf.get_u8())
    }

    fn u16(&mut self) -> Result<u16, WireError> {
        if self.buf.remaining() < 2 {
            return Err(WireError("truncated u16".to_owned()));
        }
        Ok(self.buf.get_u16_le())
    }

    fn u32(&mut self) -> Result<u32, WireError> {
        if self.buf.remaining() < 4 {
            return Err(WireError("truncated u32".to_owned()));
        }
        Ok(self.buf.get_u32_le())
    }

    fn u64(&mut self) -> Result<u64, WireError> {
        if self.buf.remaining() < 8 {
            return Err(WireError("truncated u64".to_owned()));
        }
        Ok(self.buf.get_u64_le())
    }

    fn bytes(&mut self, len: usize) -> Result<Bytes, WireError> {
        if self.buf.remaining() < len {
            return Err(WireError("truncated byte slice".to_owned()));
        }
        Ok(self.buf.split_to(len))
    }

    fn string(&mut self) -> Result<String, WireError> {
        let len = usize::from(self.u16()?);
        let raw = self.bytes(len)?;
        Ok(false9::bytes_to_f9str(&raw))
    }

    fn qid_skip(&mut self) -> Result<(), WireError> {
        let _ = self.bytes(13)?;
        Ok(())
    }

    fn finish(&self) -> Result<(), WireError> {
        if self.buf.remaining() != 0 {
            return Err(WireError("trailing bytes in message".to_owned()));
        }
        Ok(())
    }
}

/// Decode a complete 9P frame (including 4-byte length header) according to the negotiated dialect.
///
/// # Errors
/// Returns [`WireError`] on truncated or malformed fields.
pub fn decode_request(frame: Bytes, dialect: Dialect) -> Result<RequestFrame, WireError> {
    if frame.len() < 7 {
        return Err(WireError("9P frame shorter than 7-byte header".to_owned()));
    }
    let mut c = Cursor { buf: frame };
    let declared_size =
        usize::try_from(c.u32()?).map_err(|_| WireError("size overflow".to_owned()))?;
    if declared_size != c.buf.remaining().saturating_add(4) {
        return Err(WireError("9P frame length mismatch".to_owned()));
    }
    let msg_type = c.u8()?;
    let tag = c.u16()?;

    let msg = if msg_type >= TVERSION {
        decode_9p2000(msg_type, dialect, &mut c)?
    } else if dialect == Dialect::L {
        decode_9p2000_l(msg_type, &mut c)?
    } else {
        Request::Unknown(msg_type)
    };

    Ok(RequestFrame { msg_type, tag, msg })
}

fn decode_9p2000(msg_type: u8, dialect: Dialect, c: &mut Cursor) -> Result<Request, WireError> {
    let msg = match msg_type {
        TVERSION => {
            let msize = c.u32()?;
            let version = c.string()?;
            c.finish()?;
            Request::Version { msize, version }
        }
        TAUTH => {
            let afid = c.u32()?;
            let uname = c.string()?;
            let aname = c.string()?;
            if dialect == Dialect::L {
                let _ = c.u32()?;
            }
            c.finish()?;
            Request::Auth { afid, uname, aname }
        }
        TATTACH => decode_attach(dialect, c)?,
        TFLUSH => {
            let oldtag = c.u16()?;
            c.finish()?;
            Request::Flush { oldtag }
        }
        TWALK => decode_walk(c)?,
        TOPEN => {
            let fid = c.u32()?;
            let mode = c.u8()?;
            c.finish()?;
            Request::Open { fid, mode }
        }
        TCREATE => {
            let fid = c.u32()?;
            let name = c.string()?;
            let perm = c.u32()?;
            let mode = c.u8()?;
            c.finish()?;
            Request::Create {
                fid,
                name,
                perm,
                mode,
            }
        }
        TREAD => {
            let fid = c.u32()?;
            let offset = c.u64()?;
            let count = c.u32()?;
            c.finish()?;
            Request::Read { fid, offset, count }
        }
        TWRITE => {
            let fid = c.u32()?;
            let offset = c.u64()?;
            let count =
                usize::try_from(c.u32()?).map_err(|_| WireError("count overflow".to_owned()))?;
            let data = c.bytes(count)?;
            c.finish()?;
            Request::Write { fid, offset, data }
        }
        TCLUNK | TREMOVE | TSTAT => {
            let fid = c.u32()?;
            c.finish()?;
            match msg_type {
                TCLUNK => Request::Clunk { fid },
                TREMOVE => Request::Remove { fid },
                _ => Request::Stat { fid },
            }
        }
        TWSTAT => {
            let fid = c.u32()?;
            let changes = decode_wstat(c)?;
            c.finish()?;
            Request::Wstat { fid, changes }
        }
        other => Request::Unknown(other),
    };
    Ok(msg)
}

fn decode_attach(dialect: Dialect, c: &mut Cursor) -> Result<Request, WireError> {
    let fid = c.u32()?;
    let afid = c.u32()?;
    let uname = c.string()?;
    let aname = c.string()?;
    let n_uname = if dialect == Dialect::L {
        let raw = c.u32()?;
        (raw != NONUNAME).then_some(raw)
    } else {
        None
    };
    c.finish()?;
    Ok(Request::Attach {
        fid,
        afid,
        uname,
        aname,
        n_uname,
    })
}

fn decode_walk(c: &mut Cursor) -> Result<Request, WireError> {
    let fid = c.u32()?;
    let newfid = c.u32()?;
    let nwname = c.u16()?;
    if nwname > MAX_WALK_ELEMS {
        return Err(WireError("too many walk elements".to_owned()));
    }
    let mut wnames = Vec::with_capacity(usize::from(nwname));
    for _ in 0..nwname {
        wnames.push(c.string()?);
    }
    c.finish()?;
    Ok(Request::Walk {
        fid,
        newfid,
        wnames,
    })
}

fn decode_9p2000_l(msg_type: u8, c: &mut Cursor) -> Result<Request, WireError> {
    let msg = match msg_type {
        TSTATFS | TREADLINK => {
            let fid = c.u32()?;
            c.finish()?;
            if msg_type == TSTATFS {
                Request::Statfs { fid }
            } else {
                Request::Readlink { fid }
            }
        }
        TFSYNC => {
            let fid = c.u32()?;
            let _datasync = if c.buf.remaining() == 4 { c.u32()? } else { 0 };
            c.finish()?;
            Request::Fsync { fid }
        }
        TLOPEN => {
            let fid = c.u32()?;
            let flags = c.u32()?;
            c.finish()?;
            Request::Lopen { fid, flags }
        }
        TLCREATE => {
            let fid = c.u32()?;
            let name = c.string()?;
            let flags = c.u32()?;
            let mode = c.u32()?;
            let gid = c.u32()?;
            c.finish()?;
            Request::Lcreate {
                fid,
                name,
                flags,
                mode,
                gid,
            }
        }
        TSYMLINK => {
            let fid = c.u32()?;
            let name = c.string()?;
            let symtgt = c.string()?;
            let gid = c.u32()?;
            c.finish()?;
            Request::Symlink {
                fid,
                name,
                symtgt,
                gid,
            }
        }
        TMKNOD => decode_mknod(c)?,
        TRENAME => {
            let fid = c.u32()?;
            let dfid = c.u32()?;
            let name = c.string()?;
            c.finish()?;
            Request::Rename { fid, dfid, name }
        }
        TGETATTR => {
            let fid = c.u32()?;
            let request_mask = c.u64()?;
            c.finish()?;
            Request::Getattr { fid, request_mask }
        }
        TSETATTR => decode_setattr(c)?,
        TXATTRWALK | TXATTRCREATE => decode_xattr(msg_type, c)?,
        TREADDIR => {
            let fid = c.u32()?;
            let offset = c.u64()?;
            let count = c.u32()?;
            c.finish()?;
            Request::Readdir { fid, offset, count }
        }
        TLOCK => decode_lock(c)?,
        TGETLOCK => decode_getlock(c)?,
        TLINK => {
            let dfid = c.u32()?;
            let fid = c.u32()?;
            let name = c.string()?;
            c.finish()?;
            Request::Link { dfid, fid, name }
        }
        TMKDIR | TRENAMEAT | TUNLINKAT => decode_dir_ops_l(msg_type, c)?,
        other => Request::Unknown(other),
    };
    Ok(msg)
}

fn decode_dir_ops_l(msg_type: u8, c: &mut Cursor) -> Result<Request, WireError> {
    match msg_type {
        TMKDIR => {
            let dfid = c.u32()?;
            let name = c.string()?;
            let mode = c.u32()?;
            let gid = c.u32()?;
            c.finish()?;
            Ok(Request::Mkdir {
                dfid,
                name,
                mode,
                gid,
            })
        }
        TRENAMEAT => {
            let olddirfid = c.u32()?;
            let oldname = c.string()?;
            let newdirfid = c.u32()?;
            let newname = c.string()?;
            c.finish()?;
            Ok(Request::Renameat {
                olddirfid,
                oldname,
                newdirfid,
                newname,
            })
        }
        _ => {
            let dirfd = c.u32()?;
            let name = c.string()?;
            let flags = c.u32()?;
            c.finish()?;
            Ok(Request::Unlinkat { dirfd, name, flags })
        }
    }
}

fn decode_mknod(c: &mut Cursor) -> Result<Request, WireError> {
    let dfid = c.u32()?;
    let name = c.string()?;
    let mode = c.u32()?;
    let major = c.u32()?;
    let minor = c.u32()?;
    let gid = c.u32()?;
    c.finish()?;
    Ok(Request::Mknod {
        dfid,
        name,
        mode,
        major,
        minor,
        gid,
    })
}

fn decode_xattr(msg_type: u8, c: &mut Cursor) -> Result<Request, WireError> {
    let fid = c.u32()?;
    if msg_type == TXATTRWALK {
        let newfid = c.u32()?;
        let name = c.string()?;
        c.finish()?;
        Ok(Request::Xattrwalk { fid, newfid, name })
    } else {
        let name = c.string()?;
        let attr_size = c.u64()?;
        let flags = c.u32()?;
        c.finish()?;
        Ok(Request::Xattrcreate {
            fid,
            name,
            attr_size,
            flags,
        })
    }
}

fn decode_lock(c: &mut Cursor) -> Result<Request, WireError> {
    let fid = c.u32()?;
    let lock_type = c.u8()?;
    let flags = c.u32()?;
    let start = c.u64()?;
    let length = c.u64()?;
    let proc_id = c.u32()?;
    let client_id = c.string()?;
    c.finish()?;
    Ok(Request::Lock {
        fid,
        lock_type,
        flags,
        start,
        length,
        proc_id,
        client_id,
    })
}

fn decode_getlock(c: &mut Cursor) -> Result<Request, WireError> {
    let fid = c.u32()?;
    let lock_type = c.u8()?;
    let start = c.u64()?;
    let length = c.u64()?;
    let proc_id = c.u32()?;
    let client_id = c.string()?;
    c.finish()?;
    Ok(Request::Getlock {
        fid,
        lock_type,
        start,
        length,
        proc_id,
        client_id,
    })
}

fn decode_wstat(c: &mut Cursor) -> Result<StatChanges, WireError> {
    let outer_len = usize::from(c.u16()?);
    let inner_buf = c.bytes(outer_len)?;
    let mut sc = Cursor { buf: inner_buf };
    let inner_size = usize::from(sc.u16()?);
    if inner_size != sc.buf.remaining() {
        return Err(WireError("stat size mismatch in Twstat".to_owned()));
    }
    let _type = sc.u16()?;
    let _dev = sc.u32()?;
    sc.qid_skip()?;
    let mode = sc.u32()?;
    let atime = sc.u32()?;
    let mtime = sc.u32()?;
    let length = sc.u64()?;
    let name = sc.string()?;
    let uid = sc.string()?;
    let gid = sc.string()?;
    let _muid = sc.string()?;
    sc.finish()?;

    Ok(StatChanges {
        perm: (mode != DONT_TOUCH_U32).then_some(mode & 0o777),
        uid_num: None,
        gid_num: None,
        uname: (!uid.is_empty()).then_some(uid),
        gname: (!gid.is_empty()).then_some(gid),
        size: (length != DONT_TOUCH_U64).then_some(length),
        atime: (atime != DONT_TOUCH_U32).then_some(TimeChange::Set {
            sec: u64::from(atime),
            nsec: 0,
        }),
        mtime: (mtime != DONT_TOUCH_U32).then_some(TimeChange::Set {
            sec: u64::from(mtime),
            nsec: 0,
        }),
        ctime_now: false,
        name: (!name.is_empty()).then_some(name),
    })
}

fn decode_setattr(c: &mut Cursor) -> Result<Request, WireError> {
    let fid = c.u32()?;
    let valid = c.u32()?;
    let mode = c.u32()?;
    let uid = c.u32()?;
    let gid = c.u32()?;
    let size = c.u64()?;
    let a_sec = c.u64()?;
    let a_ns = c.u64()?;
    let m_sec = c.u64()?;
    let m_ns = c.u64()?;
    c.finish()?;

    let atime = if (valid & P9_SETATTR_ATIME_SET) != 0 {
        Some(TimeChange::Set {
            sec: a_sec,
            nsec: a_ns,
        })
    } else if (valid & P9_SETATTR_ATIME) != 0 {
        Some(TimeChange::Now)
    } else {
        None
    };

    let mtime = if (valid & P9_SETATTR_MTIME_SET) != 0 {
        Some(TimeChange::Set {
            sec: m_sec,
            nsec: m_ns,
        })
    } else if (valid & P9_SETATTR_MTIME) != 0 {
        Some(TimeChange::Now)
    } else {
        None
    };

    Ok(Request::Setattr {
        fid,
        changes: StatChanges {
            perm: ((valid & P9_SETATTR_MODE) != 0).then_some(mode & 0o7777),
            uid_num: ((valid & P9_SETATTR_UID) != 0).then_some(uid),
            gid_num: ((valid & P9_SETATTR_GID) != 0).then_some(gid),
            uname: None,
            gname: None,
            size: ((valid & P9_SETATTR_SIZE) != 0).then_some(size),
            atime,
            mtime,
            ctime_now: (valid & P9_SETATTR_CTIME) != 0,
            name: None,
        },
    })
}

fn start_frame(msg_type: u8, tag: u16, cap: usize) -> BytesMut {
    let mut b = BytesMut::with_capacity(cap.saturating_add(7));
    b.put_u32_le(0);
    b.put_u8(msg_type);
    b.put_u16_le(tag);
    b
}

fn finish_frame(mut b: BytesMut) -> Bytes {
    let len = u32::try_from(b.len()).unwrap_or(u32::MAX);
    let bytes = len.to_le_bytes();
    for (dst, src) in b.iter_mut().zip(bytes) {
        *dst = src;
    }
    b.freeze()
}

fn put_str(b: &mut BytesMut, s: &str) {
    let raw = false9::f9str_to_bytes(s);
    let slice = raw.get(..usize::from(u16::MAX)).unwrap_or(&raw);
    let len = u16::try_from(slice.len()).unwrap_or(u16::MAX);
    b.put_u16_le(len);
    b.put_slice(slice);
}

fn put_qid(b: &mut BytesMut, qid: Qid) {
    b.put_u8(qid.qtype.bits());
    b.put_u32_le(qid.version);
    b.put_u64_le(qid.path);
}

/// Encode a single `9P2000` `Stat` machine-independent directory entry (starting with `size[2]`).
#[must_use]
pub fn encode_stat_9p(st: &Stat) -> Bytes {
    let mut inner = BytesMut::with_capacity(96);
    inner.put_u16_le(0); // type
    inner.put_u32_le(0); // dev
    put_qid(&mut inner, st.qid);
    inner.put_u32_le(st.plan9_mode());
    inner.put_u32_le(u32::try_from(st.atime_sec).unwrap_or(u32::MAX));
    inner.put_u32_le(u32::try_from(st.mtime_sec).unwrap_or(u32::MAX));
    inner.put_u64_le(st.size);
    put_str(&mut inner, &st.name);
    put_str(&mut inner, &st.uname);
    put_str(&mut inner, &st.gname);
    put_str(&mut inner, &st.muid);

    let inner_len = u16::try_from(inner.len()).unwrap_or(u16::MAX);
    let mut out = BytesMut::with_capacity(inner.len().saturating_add(2));
    out.put_u16_le(inner_len);
    out.extend_from_slice(&inner);
    out.freeze()
}

/// Encode a single `9P2000.L` directory entry (`qid[13] offset[8] type[1] name[s]`).
#[must_use]
pub fn encode_dirent_9p_l(qid: Qid, next_offset: u64, name: &str) -> Bytes {
    let mut out = BytesMut::with_capacity(24_usize.saturating_add(name.len()));
    put_qid(&mut out, qid);
    out.put_u64_le(next_offset);
    out.put_u8(qid.qtype.to_dirent_type());
    put_str(&mut out, name);
    out.freeze()
}

#[must_use]
pub fn encode_rversion(tag: u16, msize: u32, version: &str) -> Bytes {
    let mut b = start_frame(RVERSION, tag, 16);
    b.put_u32_le(msize);
    put_str(&mut b, version);
    finish_frame(b)
}

#[must_use]
pub fn encode_rattach(tag: u16, qid: Qid) -> Bytes {
    let mut b = start_frame(RATTACH, tag, 13);
    put_qid(&mut b, qid);
    finish_frame(b)
}

#[must_use]
pub fn encode_rerror(tag: u16, message: &str) -> Bytes {
    let mut b = start_frame(RERROR, tag, message.len().saturating_add(2));
    put_str(&mut b, message);
    finish_frame(b)
}

#[must_use]
pub fn encode_rlerror(tag: u16, ecode: u32) -> Bytes {
    let mut b = start_frame(RLERROR, tag, 4);
    b.put_u32_le(ecode);
    finish_frame(b)
}

#[must_use]
pub fn encode_rflush(tag: u16) -> Bytes {
    finish_frame(start_frame(RFLUSH, tag, 0))
}

#[must_use]
pub fn encode_rwalk(tag: u16, qids: &[Qid]) -> Bytes {
    let mut b = start_frame(
        RWALK,
        tag,
        2_usize.saturating_add(qids.len().saturating_mul(13)),
    );
    let nwqid = u16::try_from(qids.len()).unwrap_or(u16::MAX);
    b.put_u16_le(nwqid);
    for &q in qids {
        put_qid(&mut b, q);
    }
    finish_frame(b)
}

#[must_use]
pub fn encode_ropen_or_create(msg_type: u8, tag: u16, qid: Qid, iounit: u32) -> Bytes {
    let mut b = start_frame(msg_type, tag, 17);
    put_qid(&mut b, qid);
    b.put_u32_le(iounit);
    finish_frame(b)
}

#[must_use]
pub fn encode_rread_or_readdir(msg_type: u8, tag: u16, data: &[u8]) -> Bytes {
    let mut b = start_frame(msg_type, tag, 4_usize.saturating_add(data.len()));
    b.put_u32_le(u32::try_from(data.len()).unwrap_or(u32::MAX));
    b.put_slice(data);
    finish_frame(b)
}

#[must_use]
pub fn encode_rwrite(tag: u16, count: u32) -> Bytes {
    let mut b = start_frame(RWRITE, tag, 4);
    b.put_u32_le(count);
    finish_frame(b)
}

#[must_use]
pub fn encode_empty_ok(msg_type: u8, tag: u16) -> Bytes {
    finish_frame(start_frame(msg_type, tag, 0))
}

#[must_use]
pub fn encode_rstat(tag: u16, st: &Stat) -> Bytes {
    let stat_bytes = encode_stat_9p(st);
    let mut b = start_frame(RSTAT, tag, 2_usize.saturating_add(stat_bytes.len()));
    b.put_u16_le(u16::try_from(stat_bytes.len()).unwrap_or(u16::MAX));
    b.put_slice(&stat_bytes);
    finish_frame(b)
}

#[must_use]
pub fn encode_rstatfs(tag: u16, fs: &StatFs) -> Bytes {
    let mut b = start_frame(RSTATFS, tag, 60);
    b.put_u32_le(0x0102_1997); // V9FS_MAGIC
    b.put_u32_le(fs.bsize);
    b.put_u64_le(fs.blocks);
    b.put_u64_le(fs.bfree);
    b.put_u64_le(fs.bavail);
    b.put_u64_le(fs.files);
    b.put_u64_le(fs.ffree);
    b.put_u64_le(fs.fsid);
    b.put_u32_le(fs.namelen);
    finish_frame(b)
}

#[must_use]
pub fn encode_rqid(msg_type: u8, tag: u16, qid: Qid) -> Bytes {
    let mut b = start_frame(msg_type, tag, 13);
    put_qid(&mut b, qid);
    finish_frame(b)
}

#[must_use]
pub fn encode_rreadlink(tag: u16, target: &str) -> Bytes {
    let mut b = start_frame(RREADLINK, tag, 2_usize.saturating_add(target.len()));
    put_str(&mut b, target);
    finish_frame(b)
}

#[must_use]
pub fn encode_rgetattr(tag: u16, st: &Stat) -> Bytes {
    let mut b = start_frame(RGETATTR, tag, 137);
    b.put_u64_le(P9_STATS_BASIC);
    put_qid(&mut b, st.qid);
    b.put_u32_le(st.posix_mode());
    b.put_u32_le(st.uid_num);
    b.put_u32_le(st.gid_num);
    b.put_u64_le(st.nlink);
    b.put_u64_le(0); // rdev
    b.put_u64_le(st.size);
    b.put_u64_le(4096); // blksize
    b.put_u64_le(st.size.div_ceil(512)); // blocks
    b.put_u64_le(st.atime_sec);
    b.put_u64_le(st.atime_nsec);
    b.put_u64_le(st.mtime_sec);
    b.put_u64_le(st.mtime_nsec);
    b.put_u64_le(st.ctime_sec);
    b.put_u64_le(st.ctime_nsec);
    b.put_u64_le(0); // btime_sec
    b.put_u64_le(0); // btime_nsec
    b.put_u64_le(u64::from(st.qid.version)); // gen
    b.put_u64_le(u64::from(st.qid.version)); // data_version
    finish_frame(b)
}

#[must_use]
pub fn encode_rlock(tag: u16, status: u8) -> Bytes {
    let mut b = start_frame(RLOCK, tag, 1);
    b.put_u8(status);
    finish_frame(b)
}

#[must_use]
pub fn encode_rgetlock(
    tag: u16,
    lock_type: u8,
    start: u64,
    length: u64,
    proc_id: u32,
    client_id: &str,
) -> Bytes {
    let mut b = start_frame(RGETLOCK, tag, 23_usize.saturating_add(client_id.len()));
    b.put_u8(lock_type);
    b.put_u64_le(start);
    b.put_u64_le(length);
    b.put_u32_le(proc_id);
    put_str(&mut b, client_id);
    finish_frame(b)
}

/// Safe `QType` helper used in `Rstat` assertions.
#[must_use]
pub const fn qtype_dir() -> QType {
    QType::DIR
}
