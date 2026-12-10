use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use false9::dotfs::{b3_hash, unescape_path};
use false9::{DMTMP, Fid, OpenFlags, RamFs, Service};
use false9_9p::serve_stream;
use false9_9p::wire::{
    NONUNAME, P9_SETATTR_SIZE, P9_STATS_BASIC, RATTACH, RCLUNK, RFSYNC, RGETATTR, RLCREATE,
    RLERROR, RLOPEN, RMKDIR, RREAD, RREADDIR, RREADLINK, RRENAMEAT, RSETATTR, RSYMLINK, RUNLINKAT,
    RVERSION, RWALK, RWRITE, TATTACH, TCLUNK, TFSYNC, TGETATTR, TLCREATE, TLOPEN, TMKDIR, TREAD,
    TREADDIR, TREADLINK, TRENAMEAT, TSETATTR, TSYMLINK, TUNLINKAT, TVERSION, TWALK, TWRITE,
};
use mdbase_connect_client::mock::MockReplica;
use mdbase_connect_client::types::{Include, RecordTarget, Value as WireValue};
use mdbase_vfs::{MdbaseVfs, VfsConfig};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream, ReadHalf, WriteHalf};
use tokio::task::JoinHandle;

const MSIZE: u32 = 65_536;
const VERSION_TAG: u16 = 0xFFFF;
const ROOT_FID: u32 = 1;
const O_RDONLY: u32 = 0;
const O_RDWR: u32 = 2;
const O_TRUNC: u32 = 0o1000;
const AT_REMOVEDIR: u32 = 0x0200;
const INVALID_MARKER: &str = "INVALID_TEST_MARKER";

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    const fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_usize(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        let denom = u64::try_from(bound).unwrap_or(1);
        let rem = self.next_u64().checked_rem(denom).unwrap_or(0);
        usize::try_from(rem).unwrap_or(0)
    }

    fn gen_range_u64(&mut self, lo: u64, hi_excl: u64) -> u64 {
        if hi_excl <= lo {
            return lo;
        }
        let span = hi_excl.saturating_sub(lo);
        let rem = self.next_u64().checked_rem(span).unwrap_or(0);
        lo.saturating_add(rem)
    }

    fn gen_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            let byte = u8::try_from(self.next_u64() & 0xFF).unwrap_or(0);
            out.push(byte);
        }
        out
    }

    fn gen_ascii_tag(&mut self, len: usize) -> String {
        const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
        let mut out = String::with_capacity(len);
        for _ in 0..len {
            let idx = self.gen_usize(ALPHABET.len());
            if let Some(ch) = ALPHABET.get(idx).copied() {
                out.push(char::from(ch));
            }
        }
        out
    }
}

#[derive(Debug)]
enum WireErr {
    Rlerror(u32),
    Proto(String),
}

impl WireErr {
    const fn rlerror(&self) -> Option<u32> {
        match self {
            Self::Rlerror(code) => Some(*code),
            Self::Proto(_) => None,
        }
    }
}

impl fmt::Display for WireErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rlerror(code) => write!(f, "Rlerror({code})"),
            Self::Proto(msg) => write!(f, "{msg}"),
        }
    }
}

impl From<String> for WireErr {
    fn from(value: String) -> Self {
        Self::Proto(value)
    }
}

fn put_u16(buf: &mut Vec<u8>, val: u16) {
    buf.extend_from_slice(&val.to_le_bytes());
}

fn put_u32(buf: &mut Vec<u8>, val: u32) {
    buf.extend_from_slice(&val.to_le_bytes());
}

fn put_u64(buf: &mut Vec<u8>, val: u64) {
    buf.extend_from_slice(&val.to_le_bytes());
}

fn put_str(buf: &mut Vec<u8>, s: &str) -> Result<(), String> {
    let len = u16::try_from(s.len()).map_err(|e| format!("string too long: {e}"))?;
    put_u16(buf, len);
    buf.extend_from_slice(s.as_bytes());
    Ok(())
}

struct WireCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> WireCursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    const fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn take_slice(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "cursor overflow".to_owned())?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| "truncated wire payload".to_owned())?;
        self.pos = end;
        Ok(slice)
    }

    fn take_u8(&mut self) -> Result<u8, String> {
        self.take_slice(1)?
            .first()
            .copied()
            .ok_or_else(|| "missing u8".to_owned())
    }

    fn take_u16(&mut self) -> Result<u16, String> {
        let s = self.take_slice(2)?;
        let arr: [u8; 2] = s.try_into().map_err(|e| format!("u16 decode: {e}"))?;
        Ok(u16::from_le_bytes(arr))
    }

    fn take_u32(&mut self) -> Result<u32, String> {
        let s = self.take_slice(4)?;
        let arr: [u8; 4] = s.try_into().map_err(|e| format!("u32 decode: {e}"))?;
        Ok(u32::from_le_bytes(arr))
    }

    fn take_u64(&mut self) -> Result<u64, String> {
        let s = self.take_slice(8)?;
        let arr: [u8; 8] = s.try_into().map_err(|e| format!("u64 decode: {e}"))?;
        Ok(u64::from_le_bytes(arr))
    }

    fn take_qid(&mut self) -> Result<(u8, u32, u64), String> {
        let qtype = self.take_u8()?;
        let vers = self.take_u32()?;
        let path = self.take_u64()?;
        Ok((qtype, vers, path))
    }

    fn take_str(&mut self) -> Result<String, String> {
        let len = usize::from(self.take_u16()?);
        let bytes = self.take_slice(len)?;
        String::from_utf8(bytes.to_vec()).map_err(|e| format!("utf8 decode: {e}"))
    }
}

struct P9LClient {
    reader: ReadHalf<DuplexStream>,
    writer: WriteHalf<DuplexStream>,
    next_tag: u16,
    next_fid: u32,
    server: JoinHandle<()>,
}

impl Drop for P9LClient {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl P9LClient {
    async fn connect(service: Arc<dyn Service>, aname: &str) -> Result<Self, String> {
        let (client_stream, server_stream) = tokio::io::duplex(262_144);
        let (srv_r, srv_w) = tokio::io::split(server_stream);
        let (cli_r, cli_w) = tokio::io::split(client_stream);
        let server = tokio::spawn(async move {
            let _ = serve_stream(srv_r, srv_w, service, None).await;
        });

        let mut cli = Self {
            reader: cli_r,
            writer: cli_w,
            next_tag: 1,
            next_fid: ROOT_FID.saturating_add(1),
            server,
        };
        cli.negotiate_version().await?;
        cli.attach(aname).await?;
        Ok(cli)
    }

    async fn negotiate_version(&mut self) -> Result<(), String> {
        let mut body = Vec::new();
        put_u32(&mut body, MSIZE);
        put_str(&mut body, "9P2000.L")?;
        let (rtype, payload) = self
            .raw_rpc(TVERSION, VERSION_TAG, &body)
            .await
            .map_err(|e| format!("Tversion failed: {e}"))?;
        if rtype != RVERSION {
            return Err(format!("expected Rversion, got {rtype}"));
        }
        let mut cur = WireCursor::new(&payload);
        let _srv_msize = cur.take_u32()?;
        let proto = cur.take_str()?;
        if proto != "9P2000.L" {
            return Err(format!("unexpected protocol `{proto}`"));
        }
        Ok(())
    }

    async fn attach(&mut self, aname: &str) -> Result<(), String> {
        let tag = self.alloc_tag();
        let mut body = Vec::new();
        put_u32(&mut body, ROOT_FID);
        put_u32(&mut body, u32::MAX);
        put_str(&mut body, "sim")?;
        put_str(&mut body, aname)?;
        put_u32(&mut body, NONUNAME);
        let (rtype, _) = self
            .raw_rpc(TATTACH, tag, &body)
            .await
            .map_err(|e| format!("Tattach failed: {e}"))?;
        if rtype != RATTACH {
            return Err(format!("expected Rattach, got {rtype}"));
        }
        Ok(())
    }

    const fn alloc_tag(&mut self) -> u16 {
        let tag = self.next_tag;
        self.next_tag = if self.next_tag >= 0xFFFE {
            1
        } else {
            self.next_tag.saturating_add(1)
        };
        tag
    }

    fn alloc_fid(&mut self) -> Result<u32, String> {
        let fid = self.next_fid;
        match self.next_fid.checked_add(1) {
            Some(next) => {
                self.next_fid = next;
                Ok(fid)
            }
            None => Err("fid space exhausted".to_owned()),
        }
    }

    async fn raw_rpc(&mut self, typ: u8, tag: u16, body: &[u8]) -> Result<(u8, Vec<u8>), WireErr> {
        let total = u32::try_from(7_usize.saturating_add(body.len()))
            .map_err(|e| WireErr::Proto(format!("frame length overflow: {e}")))?;
        let mut frame = Vec::with_capacity(usize::try_from(total).unwrap_or(64));
        put_u32(&mut frame, total);
        frame.push(typ);
        put_u16(&mut frame, tag);
        frame.extend_from_slice(body);
        self.writer
            .write_all(&frame)
            .await
            .map_err(|e| WireErr::Proto(format!("wire write error: {e}")))?;

        let mut hdr = [0_u8; 7];
        self.reader
            .read_exact(&mut hdr)
            .await
            .map_err(|e| WireErr::Proto(format!("wire header read error: {e}")))?;
        let mut hcur = WireCursor::new(&hdr);
        let rlen = hcur.take_u32()?;
        let rtype = hcur.take_u8()?;
        let rtag = hcur.take_u16()?;
        if rtag != tag {
            return Err(WireErr::Proto(format!(
                "tag mismatch: sent {tag}, got {rtag}"
            )));
        }
        let body_len = usize::try_from(rlen.saturating_sub(7))
            .map_err(|e| WireErr::Proto(format!("invalid reply len: {e}")))?;
        let mut payload = vec![0_u8; body_len];
        self.reader
            .read_exact(&mut payload)
            .await
            .map_err(|e| WireErr::Proto(format!("wire payload read error: {e}")))?;
        if rtype == RLERROR {
            let mut ecur = WireCursor::new(&payload);
            let errno = ecur.take_u32()?;
            return Err(WireErr::Rlerror(errno));
        }
        Ok((rtype, payload))
    }

    async fn rpc_expect(
        &mut self,
        req_type: u8,
        expected_rtype: u8,
        body: &[u8],
    ) -> Result<Vec<u8>, WireErr> {
        let tag = self.alloc_tag();
        let (rtype, payload) = self.raw_rpc(req_type, tag, body).await?;
        if rtype != expected_rtype {
            return Err(WireErr::Proto(format!(
                "unexpected reply type: expected {expected_rtype}, got {rtype}"
            )));
        }
        Ok(payload)
    }

    async fn walk(&mut self, from_fid: u32, names: &[&str]) -> Result<u32, WireErr> {
        let new_fid = self.alloc_fid()?;
        let nwname = u16::try_from(names.len())
            .map_err(|e| WireErr::Proto(format!("too many walk names: {e}")))?;
        let mut body = Vec::new();
        put_u32(&mut body, from_fid);
        put_u32(&mut body, new_fid);
        put_u16(&mut body, nwname);
        for name in names {
            put_str(&mut body, name)?;
        }
        let payload = self.rpc_expect(TWALK, RWALK, &body).await?;
        let mut cur = WireCursor::new(&payload);
        let nqid = cur.take_u16()?;
        for _ in 0..nqid {
            let _ = cur.take_qid()?;
        }
        if usize::from(nqid) != names.len() {
            return Err(WireErr::Rlerror(2));
        }
        Ok(new_fid)
    }

    async fn walk_path(&mut self, path: &str) -> Result<u32, WireErr> {
        let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        self.walk(ROOT_FID, &segs).await
    }

    async fn clunk(&mut self, fid: u32) -> Result<(), WireErr> {
        let mut body = Vec::with_capacity(4);
        put_u32(&mut body, fid);
        let _ = self.rpc_expect(TCLUNK, RCLUNK, &body).await?;
        Ok(())
    }

    async fn mkdir(&mut self, dfid: u32, name: &str, mode: u32) -> Result<(), WireErr> {
        let mut body = Vec::new();
        put_u32(&mut body, dfid);
        put_str(&mut body, name)?;
        put_u32(&mut body, mode);
        put_u32(&mut body, 0);
        let _ = self.rpc_expect(TMKDIR, RMKDIR, &body).await?;
        Ok(())
    }

    async fn lcreate(
        &mut self,
        fid: u32,
        name: &str,
        flags: u32,
        mode: u32,
    ) -> Result<(), WireErr> {
        let mut body = Vec::new();
        put_u32(&mut body, fid);
        put_str(&mut body, name)?;
        put_u32(&mut body, flags);
        put_u32(&mut body, mode);
        put_u32(&mut body, 0);
        let _ = self.rpc_expect(TLCREATE, RLCREATE, &body).await?;
        Ok(())
    }

    async fn lopen(&mut self, fid: u32, flags: u32) -> Result<(), WireErr> {
        let mut body = Vec::with_capacity(8);
        put_u32(&mut body, fid);
        put_u32(&mut body, flags);
        let _ = self.rpc_expect(TLOPEN, RLOPEN, &body).await?;
        Ok(())
    }

    async fn write_all(&mut self, fid: u32, mut offset: u64, data: &[u8]) -> Result<(), WireErr> {
        if data.is_empty() {
            return Ok(());
        }
        let mut pos = 0_usize;
        while pos < data.len() {
            let end = pos.saturating_add(16_384).min(data.len());
            let chunk = data
                .get(pos..end)
                .ok_or_else(|| WireErr::Proto("chunk slice out of bounds".to_owned()))?;
            let count = u32::try_from(chunk.len())
                .map_err(|e| WireErr::Proto(format!("write count overflow: {e}")))?;
            let mut body = Vec::with_capacity(16_usize.saturating_add(chunk.len()));
            put_u32(&mut body, fid);
            put_u64(&mut body, offset);
            put_u32(&mut body, count);
            body.extend_from_slice(chunk);
            let payload = self.rpc_expect(TWRITE, RWRITE, &body).await?;
            let mut cur = WireCursor::new(&payload);
            let written = cur.take_u32()?;
            if written == 0 {
                return Err(WireErr::Proto("short 0-byte Rwrite".to_owned()));
            }
            let step = usize::try_from(written)
                .map_err(|e| WireErr::Proto(format!("written overflow: {e}")))?;
            pos = pos.saturating_add(step);
            offset = offset.saturating_add(u64::from(written));
        }
        Ok(())
    }

    async fn read_slice(&mut self, fid: u32, offset: u64, count: u32) -> Result<Vec<u8>, WireErr> {
        let mut body = Vec::with_capacity(16);
        put_u32(&mut body, fid);
        put_u64(&mut body, offset);
        put_u32(&mut body, count);
        let payload = self.rpc_expect(TREAD, RREAD, &body).await?;
        let mut cur = WireCursor::new(&payload);
        let n = usize::try_from(cur.take_u32()?)
            .map_err(|e| WireErr::Proto(format!("read count overflow: {e}")))?;
        let bytes = cur.take_slice(n)?;
        Ok(bytes.to_vec())
    }

    async fn read_to_end(&mut self, fid: u32, chunk: u32) -> Result<Vec<u8>, WireErr> {
        let mut out = Vec::new();
        let mut off = 0_u64;
        loop {
            let part = self.read_slice(fid, off, chunk).await?;
            if part.is_empty() {
                break;
            }
            off = off.saturating_add(u64::try_from(part.len()).unwrap_or(u64::MAX));
            out.extend_from_slice(&part);
        }
        Ok(out)
    }

    async fn truncate(&mut self, fid: u32, size: u64) -> Result<(), WireErr> {
        let mut body = Vec::with_capacity(64);
        put_u32(&mut body, fid);
        put_u32(&mut body, P9_SETATTR_SIZE);
        put_u32(&mut body, 0);
        put_u32(&mut body, 0);
        put_u32(&mut body, 0);
        put_u64(&mut body, size);
        put_u64(&mut body, 0);
        put_u64(&mut body, 0);
        put_u64(&mut body, 0);
        put_u64(&mut body, 0);
        let _ = self.rpc_expect(TSETATTR, RSETATTR, &body).await?;
        Ok(())
    }

    async fn getattr_size_vers(&mut self, fid: u32) -> Result<(u64, u32), WireErr> {
        let mut body = Vec::with_capacity(12);
        put_u32(&mut body, fid);
        put_u64(&mut body, P9_STATS_BASIC);
        let payload = self.rpc_expect(TGETATTR, RGETATTR, &body).await?;
        let mut cur = WireCursor::new(&payload);
        let _valid = cur.take_u64()?;
        let (_qtype, vers, _qpath) = cur.take_qid()?;
        let _mode = cur.take_u32()?;
        let _uid = cur.take_u32()?;
        let _gid = cur.take_u32()?;
        let _nlink = cur.take_u64()?;
        let _rdev = cur.take_u64()?;
        let size = cur.take_u64()?;
        Ok((size, vers))
    }

    async fn getattr_size_vers_mtime(
        &mut self,
        fid: u32,
    ) -> Result<(u64, u32, (u64, u64)), WireErr> {
        let mut body = Vec::with_capacity(12);
        put_u32(&mut body, fid);
        put_u64(&mut body, P9_STATS_BASIC);
        let payload = self.rpc_expect(TGETATTR, RGETATTR, &body).await?;
        let mut cur = WireCursor::new(&payload);
        let _valid = cur.take_u64()?;
        let (_qtype, vers, _qpath) = cur.take_qid()?;
        let _mode = cur.take_u32()?;
        let _uid = cur.take_u32()?;
        let _gid = cur.take_u32()?;
        let _nlink = cur.take_u64()?;
        let _rdev = cur.take_u64()?;
        let size = cur.take_u64()?;
        let _blksize = cur.take_u64()?;
        let _blocks = cur.take_u64()?;
        let _atime_sec = cur.take_u64()?;
        let _atime_nsec = cur.take_u64()?;
        let sec = cur.take_u64()?;
        let nanos = cur.take_u64()?;
        Ok((size, vers, (sec, nanos)))
    }

    async fn getattr_qid(&mut self, fid: u32) -> Result<(u8, u32, u64), WireErr> {
        let mut body = Vec::with_capacity(12);
        put_u32(&mut body, fid);
        put_u64(&mut body, P9_STATS_BASIC);
        let payload = self.rpc_expect(TGETATTR, RGETATTR, &body).await?;
        let mut cur = WireCursor::new(&payload);
        let _valid = cur.take_u64()?;
        Ok(cur.take_qid()?)
    }

    async fn symlink(&mut self, dfid: u32, name: &str, target: &str) -> Result<(), WireErr> {
        let mut body = Vec::new();
        put_u32(&mut body, dfid);
        put_str(&mut body, name)?;
        put_str(&mut body, target)?;
        put_u32(&mut body, 0);
        let _ = self.rpc_expect(TSYMLINK, RSYMLINK, &body).await?;
        Ok(())
    }

    async fn readlink(&mut self, fid: u32) -> Result<String, WireErr> {
        let mut body = Vec::with_capacity(4);
        put_u32(&mut body, fid);
        let payload = self.rpc_expect(TREADLINK, RREADLINK, &body).await?;
        let mut cur = WireCursor::new(&payload);
        Ok(cur.take_str()?)
    }

    async fn rename_at(
        &mut self,
        old_dfid: u32,
        old_name: &str,
        new_dfid: u32,
        new_name: &str,
    ) -> Result<(), WireErr> {
        let mut body = Vec::new();
        put_u32(&mut body, old_dfid);
        put_str(&mut body, old_name)?;
        put_u32(&mut body, new_dfid);
        put_str(&mut body, new_name)?;
        let _ = self.rpc_expect(TRENAMEAT, RRENAMEAT, &body).await?;
        Ok(())
    }

    async fn unlink_at(&mut self, dfid: u32, name: &str, is_dir: bool) -> Result<(), WireErr> {
        let mut body = Vec::new();
        put_u32(&mut body, dfid);
        put_str(&mut body, name)?;
        put_u32(&mut body, if is_dir { AT_REMOVEDIR } else { 0 });
        let _ = self.rpc_expect(TUNLINKAT, RUNLINKAT, &body).await?;
        Ok(())
    }

    async fn readdir_names(
        &mut self,
        fid: u32,
        page_count: u32,
    ) -> Result<BTreeSet<String>, WireErr> {
        let mut out = BTreeSet::new();
        let mut offset = 0_u64;
        loop {
            let mut body = Vec::with_capacity(16);
            put_u32(&mut body, fid);
            put_u64(&mut body, offset);
            put_u32(&mut body, page_count);
            let payload = self.rpc_expect(TREADDIR, RREADDIR, &body).await?;
            let mut cur = WireCursor::new(&payload);
            let byte_count = usize::try_from(cur.take_u32()?)
                .map_err(|e| WireErr::Proto(format!("readdir count overflow: {e}")))?;
            if byte_count == 0 {
                break;
            }
            let data = cur.take_slice(byte_count)?;
            let mut dcur = WireCursor::new(data);
            while dcur.remaining() > 0 {
                let _qid = dcur.take_qid()?;
                offset = dcur.take_u64()?;
                let _dtype = dcur.take_u8()?;
                let name = dcur.take_str()?;
                if name != "." && name != ".." {
                    out.insert(name);
                }
            }
        }
        Ok(out)
    }

    async fn fsync(&mut self, fid: u32, datasync: u32) -> Result<(), WireErr> {
        let mut body = Vec::with_capacity(8);
        put_u32(&mut body, fid);
        put_u32(&mut body, datasync);
        let _ = self.rpc_expect(TFSYNC, RFSYNC, &body).await?;
        Ok(())
    }
}

#[derive(Default)]
struct RamFsOracle {
    dirs: BTreeSet<String>,
    files: BTreeMap<String, Vec<u8>>,
    symlinks: BTreeMap<String, String>,
}

impl RamFsOracle {
    fn new() -> Self {
        let mut dirs = BTreeSet::new();
        dirs.insert(String::new());
        Self {
            dirs,
            files: BTreeMap::new(),
            symlinks: BTreeMap::new(),
        }
    }

    fn path_exists(&self, path: &str) -> bool {
        self.dirs.contains(path)
            || self.files.contains_key(path)
            || self.symlinks.contains_key(path)
    }

    fn dir_children(&self, dir: &str) -> BTreeSet<String> {
        let prefix = if dir.is_empty() {
            String::new()
        } else {
            format!("{dir}/")
        };
        let mut children = BTreeSet::new();
        for p in self
            .dirs
            .iter()
            .filter(|d| !d.is_empty())
            .chain(self.files.keys())
            .chain(self.symlinks.keys())
        {
            if let Some(rest) = p.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                children.insert(rest.to_owned());
            }
        }
        children
    }

    fn dir_is_empty(&self, dir: &str) -> bool {
        if dir.is_empty() {
            return self.files.is_empty()
                && self.symlinks.is_empty()
                && self.dirs.iter().all(String::is_empty);
        }
        self.dir_children(dir).is_empty()
    }

    fn depth(path: &str) -> usize {
        if path.is_empty() {
            0
        } else {
            path.split('/').count()
        }
    }

    fn join(dir: &str, name: &str) -> String {
        if dir.is_empty() {
            name.to_owned()
        } else {
            format!("{dir}/{name}")
        }
    }

    fn split_parent(path: &str) -> (&str, &str) {
        path.rsplit_once('/').unwrap_or(("", path))
    }

    fn write_sparse(buf: &mut Vec<u8>, offset: u64, data: &[u8]) -> Result<(), String> {
        let off = usize::try_from(offset).map_err(|e| format!("offset overflow: {e}"))?;
        let end = off
            .checked_add(data.len())
            .ok_or_else(|| "write end overflow".to_owned())?;
        if end > buf.len() {
            buf.resize(end, 0);
        }
        let target = buf
            .get_mut(off..end)
            .ok_or_else(|| "write slice missing".to_owned())?;
        target.copy_from_slice(data);
        Ok(())
    }

    fn rename_entry(&mut self, old_path: &str, new_path: &str) -> Result<(), String> {
        if let Some(data) = self.files.remove(old_path) {
            self.symlinks.remove(new_path);
            self.files.insert(new_path.to_owned(), data);
            return Ok(());
        }
        if let Some(target) = self.symlinks.remove(old_path) {
            self.files.remove(new_path);
            self.symlinks.insert(new_path.to_owned(), target);
            return Ok(());
        }
        if self.dirs.remove(old_path) {
            self.dirs.insert(new_path.to_owned());
            let prefix = format!("{old_path}/");
            let subdirs: Vec<String> = self
                .dirs
                .iter()
                .filter(|d| d.starts_with(&prefix))
                .cloned()
                .collect();
            for d in subdirs {
                self.dirs.remove(&d);
                if let Some(suffix) = d.strip_prefix(&prefix) {
                    self.dirs.insert(format!("{new_path}/{suffix}"));
                }
            }
            let subfiles: Vec<(String, Vec<u8>)> = self
                .files
                .iter()
                .filter(|(p, _)| p.starts_with(&prefix))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            for (p, data) in subfiles {
                self.files.remove(&p);
                if let Some(suffix) = p.strip_prefix(&prefix) {
                    self.files.insert(format!("{new_path}/{suffix}"), data);
                }
            }
            let sublinks: Vec<(String, String)> = self
                .symlinks
                .iter()
                .filter(|(p, _)| p.starts_with(&prefix))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            for (p, target) in sublinks {
                self.symlinks.remove(&p);
                if let Some(suffix) = p.strip_prefix(&prefix) {
                    self.symlinks.insert(format!("{new_path}/{suffix}"), target);
                }
            }
            return Ok(());
        }
        Err(format!("missing oracle path `{old_path}` for rename"))
    }
}

async fn ram_sim_mkdir(
    cli: &mut P9LClient,
    oracle: &mut RamFsOracle,
    rng: &mut SplitMix64,
    step: usize,
) -> Result<(), String> {
    let dir_list: Vec<String> = oracle
        .dirs
        .iter()
        .filter(|d| RamFsOracle::depth(d) < 3)
        .cloned()
        .collect();
    let idx = rng.gen_usize(dir_list.len());
    let Some(parent) = dir_list.get(idx).cloned() else {
        return Ok(());
    };
    let name = format!("d{step}_{}", rng.gen_ascii_tag(4));
    let full = RamFsOracle::join(&parent, &name);
    if oracle.path_exists(&full) {
        return Ok(());
    }
    let dfid = cli
        .walk_path(&parent)
        .await
        .map_err(|e| format!("mkdir walk: {e}"))?;
    let res = cli.mkdir(dfid, &name, 0o755).await;
    let _ = cli.clunk(dfid).await;
    res.map_err(|e| format!("mkdir `{full}` failed: {e}"))?;
    oracle.dirs.insert(full);
    Ok(())
}

async fn ram_sim_create_file(
    cli: &mut P9LClient,
    oracle: &mut RamFsOracle,
    rng: &mut SplitMix64,
    step: usize,
) -> Result<(), String> {
    let dir_list: Vec<String> = oracle.dirs.iter().cloned().collect();
    let Some(parent) = dir_list.get(rng.gen_usize(dir_list.len())).cloned() else {
        return Ok(());
    };
    let name = format!("f{step}_{}.bin", rng.gen_ascii_tag(4));
    let full = RamFsOracle::join(&parent, &name);
    if oracle.path_exists(&full) {
        return Ok(());
    }
    let len = rng.gen_usize(3_500);
    let data = rng.gen_bytes(len);
    let fid = cli
        .walk_path(&parent)
        .await
        .map_err(|e| format!("create walk: {e}"))?;
    let create_res = cli.lcreate(fid, &name, O_RDWR, 0o644).await;
    if create_res.is_ok() {
        let wr = cli.write_all(fid, 0, &data).await;
        let sync = if wr.is_ok() {
            cli.fsync(fid, 0).await
        } else {
            Ok(())
        };
        let _ = cli.clunk(fid).await;
        wr.map_err(|e| format!("initial write failed: {e}"))?;
        sync.map_err(|e| format!("initial fsync failed: {e}"))?;
    } else {
        let _ = cli.clunk(fid).await;
        return Err(format!("lcreate `{full}` failed"));
    }
    oracle.files.insert(full, data);
    Ok(())
}

async fn ram_sim_fsx_write_and_read(
    cli: &mut P9LClient,
    oracle: &mut RamFsOracle,
    rng: &mut SplitMix64,
) -> Result<(), String> {
    let file_keys: Vec<String> = oracle.files.keys().cloned().collect();
    let Some(path) = file_keys.get(rng.gen_usize(file_keys.len())).cloned() else {
        return Ok(());
    };
    let offset = rng.gen_range_u64(0, 98_304);
    let write_len = 1_usize.saturating_add(rng.gen_usize(2_048));
    let payload = rng.gen_bytes(write_len);

    let fid = cli
        .walk_path(&path)
        .await
        .map_err(|e| format!("fsx walk `{path}`: {e}"))?;
    let res = async {
        cli.lopen(fid, O_RDWR).await?;
        cli.write_all(fid, offset, &payload).await?;
        cli.fsync(fid, 0).await?;
        if let Some(entry) = oracle.files.get_mut(&path) {
            RamFsOracle::write_sparse(entry, offset, &payload)?;
        }
        let expected = oracle
            .files
            .get(&path)
            .ok_or_else(|| WireErr::Proto("missing oracle file".to_owned()))?;
        let total = u64::try_from(expected.len()).unwrap_or(0);
        let (wire_size, _) = cli.getattr_size_vers(fid).await?;
        if wire_size != total {
            return Err(WireErr::Proto(format!(
                "size mismatch on `{path}`: wire={wire_size}, oracle={total}"
            )));
        }
        let read_off = rng.gen_range_u64(0, total.saturating_add(128));
        let want_count = 1_usize.saturating_add(rng.gen_usize(4_096));
        let got = cli
            .read_slice(fid, read_off, u32::try_from(want_count).unwrap_or(4_096))
            .await?;
        let roff = usize::try_from(read_off).unwrap_or(usize::MAX);
        let expected_slice = if roff >= expected.len() {
            &[]
        } else {
            let rend = roff.saturating_add(want_count).min(expected.len());
            expected.get(roff..rend).unwrap_or(&[])
        };
        if got.as_slice() != expected_slice {
            return Err(WireErr::Proto(format!(
                "fsx slice mismatch on `{path}` at off={read_off} len={want_count}"
            )));
        }
        Ok(())
    }
    .await;
    let _ = cli.clunk(fid).await;
    res.map_err(|e| format!("fsx write/read failed: {e}"))
}

async fn ram_sim_truncate(
    cli: &mut P9LClient,
    oracle: &mut RamFsOracle,
    rng: &mut SplitMix64,
) -> Result<(), String> {
    let file_keys: Vec<String> = oracle.files.keys().cloned().collect();
    let Some(path) = file_keys.get(rng.gen_usize(file_keys.len())).cloned() else {
        return Ok(());
    };
    let new_size = if rng.gen_usize(2) == 0 {
        0
    } else {
        rng.gen_range_u64(0, 65_536)
    };
    let fid = cli
        .walk_path(&path)
        .await
        .map_err(|e| format!("trunc walk: {e}"))?;
    let res = cli.truncate(fid, new_size).await;
    let _ = cli.clunk(fid).await;
    res.map_err(|e| format!("truncate `{path}` to {new_size} failed: {e}"))?;
    if let Some(buf) = oracle.files.get_mut(&path) {
        let len = usize::try_from(new_size).map_err(|e| format!("trunc len: {e}"))?;
        buf.resize(len, 0);
    }
    Ok(())
}

async fn ram_sim_symlink(
    cli: &mut P9LClient,
    oracle: &mut RamFsOracle,
    rng: &mut SplitMix64,
    step: usize,
) -> Result<(), String> {
    let dir_list: Vec<String> = oracle.dirs.iter().cloned().collect();
    let Some(parent) = dir_list.get(rng.gen_usize(dir_list.len())).cloned() else {
        return Ok(());
    };
    let name = format!("lnk{step}_{}", rng.gen_ascii_tag(3));
    let full = RamFsOracle::join(&parent, &name);
    if oracle.path_exists(&full) {
        return Ok(());
    }
    let target = format!("../notes/target_{}.md", rng.gen_ascii_tag(5));
    let dfid = cli
        .walk_path(&parent)
        .await
        .map_err(|e| format!("sym walk: {e}"))?;
    let mk_res = cli.symlink(dfid, &name, &target).await;
    let _ = cli.clunk(dfid).await;
    mk_res.map_err(|e| format!("symlink `{full}` failed: {e}"))?;

    let lfid = cli
        .walk_path(&full)
        .await
        .map_err(|e| format!("readlink walk: {e}"))?;
    let got_res = cli.readlink(lfid).await;
    let _ = cli.clunk(lfid).await;
    let got = got_res.map_err(|e| format!("readlink failed: {e}"))?;
    if got != target {
        return Err(format!(
            "readlink mismatch on `{full}`: got `{got}`, want `{target}`"
        ));
    }
    oracle.symlinks.insert(full, target);
    Ok(())
}

async fn ram_sim_rename(
    cli: &mut P9LClient,
    oracle: &mut RamFsOracle,
    rng: &mut SplitMix64,
    step: usize,
) -> Result<(), String> {
    let mut candidates: Vec<String> = oracle.files.keys().cloned().collect();
    candidates.extend(oracle.symlinks.keys().cloned());
    candidates.extend(oracle.dirs.iter().filter(|d| !d.is_empty()).cloned());
    let Some(old_path) = candidates.get(rng.gen_usize(candidates.len())).cloned() else {
        return Ok(());
    };
    let is_dir = oracle.dirs.contains(&old_path);
    let valid_dests: Vec<String> = oracle
        .dirs
        .iter()
        .filter(|d| !is_dir || (*d != &old_path && !d.starts_with(&format!("{old_path}/"))))
        .cloned()
        .collect();
    let Some(dst_dir) = valid_dests.get(rng.gen_usize(valid_dests.len())).cloned() else {
        return Ok(());
    };
    let new_name = format!("mv{step}_{}", rng.gen_ascii_tag(4));
    let new_path = RamFsOracle::join(&dst_dir, &new_name);
    if oracle.path_exists(&new_path) {
        return Ok(());
    }
    let (old_parent, old_base) = RamFsOracle::split_parent(&old_path);
    let old_dfid = cli
        .walk_path(old_parent)
        .await
        .map_err(|e| format!("mv old walk: {e}"))?;
    let new_dfid = cli
        .walk_path(&dst_dir)
        .await
        .map_err(|e| format!("mv new walk: {e}"))?;
    let res = cli.rename_at(old_dfid, old_base, new_dfid, &new_name).await;
    let _ = cli.clunk(old_dfid).await;
    let _ = cli.clunk(new_dfid).await;
    res.map_err(|e| format!("rename `{old_path}` -> `{new_path}` failed: {e}"))?;
    oracle.rename_entry(&old_path, &new_path)
}

async fn ram_sim_unlink(
    cli: &mut P9LClient,
    oracle: &mut RamFsOracle,
    rng: &mut SplitMix64,
) -> Result<(), String> {
    if rng.gen_usize(4) == 0 {
        let empty_dirs: Vec<String> = oracle
            .dirs
            .iter()
            .filter(|d| !d.is_empty())
            .cloned()
            .collect();
        let Some(dir) = empty_dirs.get(rng.gen_usize(empty_dirs.len())).cloned() else {
            return Ok(());
        };
        let (parent, name) = RamFsOracle::split_parent(&dir);
        let dfid = cli
            .walk_path(parent)
            .await
            .map_err(|e| format!("unlink dir walk: {e}"))?;
        let res = cli.unlink_at(dfid, name, true).await;
        let _ = cli.clunk(dfid).await;
        if oracle.dir_is_empty(&dir) {
            res.map_err(|e| format!("rmdir `{dir}` failed: {e}"))?;
            oracle.dirs.remove(&dir);
        } else {
            match res {
                Ok(()) => return Err(format!("non-empty dir `{dir}` unexpectedly removed")),
                Err(err) if err.rlerror().is_none() => {
                    return Err(format!(
                        "non-empty dir `{dir}` failed with protocol error: {err}"
                    ));
                }
                Err(_) => {}
            }
        }
        return Ok(());
    }
    let mut leaves: Vec<(String, bool)> = oracle.files.keys().map(|p| (p.clone(), false)).collect();
    leaves.extend(oracle.symlinks.keys().map(|p| (p.clone(), true)));
    let Some((path, is_link)) = leaves.get(rng.gen_usize(leaves.len())).cloned() else {
        return Ok(());
    };
    let (parent, name) = RamFsOracle::split_parent(&path);
    let dfid = cli
        .walk_path(parent)
        .await
        .map_err(|e| format!("unlink walk: {e}"))?;
    let res = cli.unlink_at(dfid, name, false).await;
    let _ = cli.clunk(dfid).await;
    res.map_err(|e| format!("unlink `{path}` failed: {e}"))?;
    if is_link {
        oracle.symlinks.remove(&path);
    } else {
        oracle.files.remove(&path);
    }
    Ok(())
}

async fn ram_sim_readdir_check(
    cli: &mut P9LClient,
    oracle: &RamFsOracle,
    rng: &mut SplitMix64,
) -> Result<(), String> {
    let dirs: Vec<String> = oracle.dirs.iter().cloned().collect();
    let Some(dir) = dirs.get(rng.gen_usize(dirs.len())).cloned() else {
        return Ok(());
    };
    let fid = cli
        .walk_path(&dir)
        .await
        .map_err(|e| format!("readdir walk: {e}"))?;
    let res = async {
        cli.lopen(fid, O_RDONLY).await?;
        cli.readdir_names(fid, 128).await
    }
    .await;
    let _ = cli.clunk(fid).await;
    let got = res.map_err(|e| format!("readdir `{dir}` failed: {e}"))?;
    let want = oracle.dir_children(&dir);
    if got != want {
        return Err(format!(
            "readdir `{dir}` mismatch: got={got:?}, want={want:?}"
        ));
    }
    Ok(())
}

struct ParsedRamFsIndex {
    seq: u64,
    dirs: BTreeSet<String>,
    files: BTreeMap<String, (u64, String)>,
    links: BTreeMap<String, String>,
}

fn parse_ramfs_index_text(text: &str, min_seq: u64) -> Result<ParsedRamFsIndex, String> {
    let mut lines = text.lines();
    let header = lines
        .next()
        .ok_or_else(|| "missing .fs/index header".to_owned())?;
    let seq = header
        .strip_prefix("fsindex 1 seq ")
        .ok_or_else(|| format!("bad header `{header}`"))?
        .parse::<u64>()
        .map_err(|e| format!("bad seq: {e}"))?;
    if seq < min_seq {
        return Err(format!("index seq regressed: {seq} < {min_seq}"));
    }

    let mut dirs = BTreeSet::new();
    let mut files = BTreeMap::new();
    let mut symlinks = BTreeMap::new();
    let mut last_unescaped: Option<String> = None;

    for line in lines {
        let parts: Vec<&str> = line.split(' ').collect();
        let path_tok = *parts.first().ok_or_else(|| "empty index line".to_owned())?;
        let typ_tok = *parts
            .get(1)
            .ok_or_else(|| "missing type token".to_owned())?;
        let len_tok = *parts.get(3).ok_or_else(|| "missing len token".to_owned())?;
        let hash_tok = *parts
            .get(6)
            .ok_or_else(|| "missing hash token".to_owned())?;

        let path_str =
            unescape_path(path_tok).map_err(|e| format!("unescape `{path_tok}`: {e}"))?;
        if let Some(prev) = &last_unescaped
            && path_str <= *prev
        {
            return Err("index not strictly sorted".to_owned());
        }
        last_unescaped = Some(path_str.clone());
        let rel = path_str.trim_start_matches('/').to_owned();
        if rel == ".fs" || rel.starts_with(".fs/") {
            return Err(format!(".fs leaked into index: `{path_str}`"));
        }

        match typ_tok {
            "d" => {
                dirs.insert(rel);
            }
            "f" => {
                let len = len_tok
                    .parse::<u64>()
                    .map_err(|e| format!("bad file len `{len_tok}`: {e}"))?;
                files.insert(rel, (len, hash_tok.to_owned()));
            }
            "l" => {
                let tgt_tok = *parts
                    .get(8)
                    .ok_or_else(|| "missing symlink target".to_owned())?;
                let tgt = unescape_path(tgt_tok).map_err(|e| format!("unescape target: {e}"))?;
                symlinks.insert(rel, tgt);
            }
            other => return Err(format!("unknown index type `{other}`")),
        }
    }

    Ok(ParsedRamFsIndex {
        seq,
        dirs,
        files,
        links: symlinks,
    })
}

async fn audit_ramfs_oracle_files(
    cli: &mut P9LClient,
    oracle: &RamFsOracle,
    parsed: &ParsedRamFsIndex,
) -> Result<(), String> {
    if parsed.dirs != oracle.dirs {
        return Err(format!(
            "dirs mismatch: idx={:?}, oracle={:?}",
            parsed.dirs, oracle.dirs
        ));
    }
    if parsed.links != oracle.symlinks {
        return Err("symlinks mismatch against .fs/index".to_owned());
    }
    if parsed.files.len() != oracle.files.len() {
        return Err("file count mismatch against .fs/index".to_owned());
    }
    for (path, data) in &oracle.files {
        let Some((len, hash)) = parsed.files.get(path) else {
            return Err(format!("missing `{path}` in .fs/index"));
        };
        let want_len = u64::try_from(data.len()).unwrap_or(0);
        let want_hash = b3_hash(data);
        if *len != want_len || *hash != want_hash {
            return Err(format!("digest mismatch for `{path}`"));
        }
        let fid = cli
            .walk_path(path)
            .await
            .map_err(|e| format!("audit walk: {e}"))?;
        let read_res = async {
            cli.lopen(fid, O_RDONLY).await?;
            cli.read_to_end(fid, 16_384).await
        }
        .await;
        let _ = cli.clunk(fid).await;
        let wire_bytes = read_res.map_err(|e| format!("audit read `{path}`: {e}"))?;
        if wire_bytes != *data {
            return Err(format!("full-read mismatch for `{path}`"));
        }
    }
    Ok(())
}

async fn audit_ramfs_events(
    cli: &mut P9LClient,
    prev_seq: u64,
    current_seq: u64,
) -> Result<(), String> {
    if current_seq <= prev_seq {
        return Ok(());
    }
    let ev_fid = cli
        .walk_path(".fs/events")
        .await
        .map_err(|e| format!("walk .fs/events: {e}"))?;
    let ev_res = async {
        cli.lopen(ev_fid, O_RDWR).await?;
        let cfg = format!("since {prev_seq}\n");
        cli.write_all(ev_fid, 0, cfg.as_bytes()).await?;
        cli.read_slice(ev_fid, 0, 65_536).await
    }
    .await;
    let _ = cli.clunk(ev_fid).await;
    let ev_bytes = ev_res.map_err(|e| format!("read .fs/events: {e}"))?;
    let ev_text = String::from_utf8(ev_bytes).map_err(|e| format!("events utf8: {e}"))?;
    let mut last_ev_seq = prev_seq;
    for line in ev_text.lines() {
        let mut toks = line.split_whitespace();
        let ev_seq = toks
            .next()
            .ok_or_else(|| "empty event line".to_owned())?
            .parse::<u64>()
            .map_err(|e| format!("bad event seq: {e}"))?;
        if ev_seq < last_ev_seq || ev_seq > current_seq {
            return Err(format!(
                "event seq out of bounds: {ev_seq} not in [{last_ev_seq}, {current_seq}]"
            ));
        }
        last_ev_seq = ev_seq;
    }
    Ok(())
}

async fn ram_sim_audit_oracle_and_dotfs(
    cli: &mut P9LClient,
    oracle: &RamFsOracle,
    prev_seq: &mut u64,
) -> Result<(), String> {
    let idx_fid = cli
        .walk_path(".fs/index")
        .await
        .map_err(|e| format!("walk .fs/index: {e}"))?;
    let idx_res = async {
        cli.lopen(idx_fid, O_RDONLY).await?;
        cli.read_to_end(idx_fid, 16_384).await
    }
    .await;
    let _ = cli.clunk(idx_fid).await;
    let raw = idx_res.map_err(|e| format!("read .fs/index: {e}"))?;
    let text = String::from_utf8(raw).map_err(|e| format!(".fs/index utf8: {e}"))?;
    let parsed = parse_ramfs_index_text(&text, *prev_seq)?;
    audit_ramfs_oracle_files(cli, oracle, &parsed).await?;
    audit_ramfs_events(cli, *prev_seq, parsed.seq).await?;
    *prev_seq = parsed.seq;
    Ok(())
}

async fn run_ramfs_seed(seed: u64) -> Result<(), String> {
    let ramfs = RamFs::new("sim-ramfs");
    let mut cli = P9LClient::connect(ramfs, "").await?;
    let mut oracle = RamFsOracle::new();
    let mut rng = SplitMix64::new(seed);
    let mut prev_seq = 0_u64;

    for step in 0..100_usize {
        let op = if oracle.files.is_empty() && step < 4 {
            1
        } else {
            rng.gen_usize(10)
        };
        match op {
            0 => ram_sim_mkdir(&mut cli, &mut oracle, &mut rng, step).await?,
            1 => ram_sim_create_file(&mut cli, &mut oracle, &mut rng, step).await?,
            2..=4 => ram_sim_fsx_write_and_read(&mut cli, &mut oracle, &mut rng).await?,
            5 => ram_sim_truncate(&mut cli, &mut oracle, &mut rng).await?,
            6 => ram_sim_symlink(&mut cli, &mut oracle, &mut rng, step).await?,
            7 => ram_sim_rename(&mut cli, &mut oracle, &mut rng, step).await?,
            8 => ram_sim_unlink(&mut cli, &mut oracle, &mut rng).await?,
            _ => ram_sim_readdir_check(&mut cli, &oracle, &mut rng).await?,
        }
        if step.checked_rem(25) == Some(24) {
            ram_sim_audit_oracle_and_dotfs(&mut cli, &oracle, &mut prev_seq).await?;
        }
    }

    ram_sim_audit_oracle_and_dotfs(&mut cli, &oracle, &mut prev_seq).await?;
    Ok(())
}

async fn walk_rel(root: &Arc<dyn Fid>, path: &str) -> Result<Arc<dyn Fid>, String> {
    if path.is_empty() {
        return root
            .clone_fid()
            .await
            .map_err(|e| format!("clone root failed: {e}"));
    }
    let segs: Vec<String> = path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    let (qids, dest) = root
        .walk(&segs)
        .await
        .map_err(|e| format!("walk `{path}` error: {e}"))?;
    if qids.len() != segs.len() {
        return Err(format!("partial walk `{path}`"));
    }
    dest.ok_or_else(|| format!("missing fid for `{path}`"))
}

async fn read_fid_all(root: &Arc<dyn Fid>, path: &str) -> Result<Vec<u8>, String> {
    let fid = walk_rel(root, path).await?;
    let res: false9::Result<Vec<u8>> = async {
        fid.open(OpenFlags::read_only()).await?;
        let mut out = Vec::new();
        let mut off = 0_u64;
        loop {
            let chunk = fid.read(off, 8_192).await?;
            if chunk.is_empty() {
                break;
            }
            off = off.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }
    .await;
    let _ = fid.clunk().await;
    res.map_err(|e| format!("read `{path}` failed: {e}"))
}

fn make_valid_note(rng: &mut SplitMix64, step: usize, prefix: &str) -> Vec<u8> {
    let tag = rng.gen_ascii_tag(6);
    let text = format!(
        "---\ntitle: \"{prefix} {step}\"\ntags:\n  - sim\n  - tag_{tag}\nstep: {step}\n---\nSimulation note body step={step} tag={tag}\n"
    );
    text.into_bytes()
}

struct MdbaseOracle {
    explicit_dirs: BTreeSet<String>,
    notes: BTreeMap<String, Vec<u8>>,
    bins: BTreeMap<String, Vec<u8>>,
    resources: BTreeSet<String>,
}

impl MdbaseOracle {
    fn all_writable_paths(&self) -> Vec<(String, bool)> {
        let mut out: Vec<(String, bool)> = self.notes.keys().map(|k| (k.clone(), true)).collect();
        out.extend(self.bins.keys().map(|k| (k.clone(), false)));
        out
    }

    fn active_writable_dirs(&self) -> Vec<String> {
        let mut dirs = self.explicit_dirs.clone();
        for p in self.notes.keys().chain(self.bins.keys()) {
            let mut cur = p.rsplit_once('/').map_or("", |(par, _)| par);
            while !cur.is_empty() {
                dirs.insert(cur.to_owned());
                cur = cur.rsplit_once('/').map_or("", |(par, _)| par);
            }
        }
        dirs.into_iter()
            .filter(|d| !d.is_empty() && !d.starts_with('_'))
            .collect()
    }

    fn has_path(&self, p: &str) -> bool {
        self.explicit_dirs.contains(p)
            || self.notes.contains_key(p)
            || self.bins.contains_key(p)
            || self.resources.contains(p)
            || self
                .notes
                .keys()
                .chain(self.bins.keys())
                .chain(self.resources.iter())
                .any(|k| k.starts_with(&format!("{p}/")))
    }
}

async fn mdbase_seed_oracle(
    client: &mdbase_connect_client::CollectionClient,
) -> Result<MdbaseOracle, String> {
    let include = Include {
        effective: Some(false),
        body: Some(false),
        document: Some(true),
        diagnostics: Some(false),
    };
    let recs = client
        .query_all(WireValue::Map(Vec::new()), include)
        .await
        .map_err(|e| format!("seed query_all: {e}"))?;
    let files = client
        .list_all_files(None)
        .await
        .map_err(|e| format!("seed list_all_files: {e}"))?;
    let resources = client
        .list_all_resources(None, false)
        .await
        .map_err(|e| format!("seed list_all_resources: {e}"))?;

    let mut oracle = MdbaseOracle {
        explicit_dirs: BTreeSet::new(),
        notes: BTreeMap::new(),
        bins: BTreeMap::new(),
        resources: BTreeSet::new(),
    };
    oracle.explicit_dirs.insert(String::new());

    for r in recs {
        let doc = r.document.unwrap_or_default().into_bytes();
        oracle.notes.insert(r.path, doc);
    }
    for f in files {
        let (_, bytes) = client
            .read_file(RecordTarget::Path(f.path.clone()), None, None)
            .await
            .map_err(|e| format!("seed read_file `{}`: {e}", f.path))?;
        oracle.bins.insert(f.path, bytes);
    }
    for res in resources {
        oracle.resources.insert(res.path);
    }
    Ok(oracle)
}

async fn mdbase_op_vim_dmtmp(
    raw: &Arc<dyn Fid>,
    oracle: &mut MdbaseOracle,
    rng: &mut SplitMix64,
    step: usize,
) -> Result<(), String> {
    let writable_dirs = oracle.active_writable_dirs();
    let dir = writable_dirs
        .get(rng.gen_usize(writable_dirs.len()))
        .map_or("", String::as_str);
    let name = format!("vim_{step}.md");
    let full = if dir.is_empty() {
        name.clone()
    } else {
        format!("{dir}/{name}")
    };
    if oracle.has_path(&full) {
        return Ok(());
    }
    let tmp = format!(".{name}.swp");
    let payload = make_valid_note(rng, step, "vim");
    let dfid = walk_rel(raw, dir).await?;

    let staged_fid = dfid
        .clone_fid()
        .await
        .map_err(|e| format!("vim clone dfid: {e}"))?;
    let st_res: false9::Result<()> = async {
        staged_fid
            .create(&tmp, OpenFlags::read_write(), 0o600, DMTMP, None)
            .await?;
        let mid = payload.len().checked_div(2).unwrap_or(0);
        let first = payload.get(..mid).unwrap_or(&[]);
        let second = payload.get(mid..).unwrap_or(&[]);
        staged_fid.write(0, first).await?;
        staged_fid
            .write(u64::try_from(first.len()).unwrap_or(0), second)
            .await?;
        Ok(())
    }
    .await;
    let _ = staged_fid.clunk().await;
    if let Err(err) = st_res {
        let _ = dfid.clunk().await;
        return Err(format!("vim DMTMP write failed: {err}"));
    }

    let mv_res = dfid.rename_at(&tmp, dfid.as_ref(), &name).await;
    let _ = dfid.clunk().await;
    mv_res.map_err(|e| format!("vim DMTMP rename_at `{full}` failed: {e}"))?;
    oracle.notes.insert(full, payload);
    Ok(())
}

async fn mdbase_op_helix_truncate(
    raw: &Arc<dyn Fid>,
    oracle: &mut MdbaseOracle,
    rng: &mut SplitMix64,
    step: usize,
) -> Result<(), String> {
    let paths = oracle.all_writable_paths();
    let Some((path, is_note)) = paths.get(rng.gen_usize(paths.len())).cloned() else {
        return Ok(());
    };
    let payload = if is_note {
        make_valid_note(rng, step, "helix")
    } else {
        let n = 16_usize.saturating_add(rng.gen_usize(512));
        rng.gen_bytes(n)
    };
    let fid = walk_rel(raw, &path).await?;
    let edit_res = async {
        fid.open(OpenFlags::read_write().with_truncate(true))
            .await?;
        fid.write(0, &payload).await?;
        Ok(())
    }
    .await;
    let clunk_res = fid.clunk().await;
    edit_res.map_err(|e: false9::Error| format!("helix open/write `{path}`: {e}"))?;
    clunk_res.map_err(|e| format!("helix clunk `{path}`: {e}"))?;
    if is_note {
        oracle.notes.insert(path, payload);
    } else {
        oracle.bins.insert(path, payload);
    }
    Ok(())
}

async fn mdbase_op_wanix_twophase(
    raw: &Arc<dyn Fid>,
    oracle: &mut MdbaseOracle,
    rng: &mut SplitMix64,
    step: usize,
) -> Result<(), String> {
    let writable_dirs = oracle.active_writable_dirs();
    let dir = writable_dirs
        .get(rng.gen_usize(writable_dirs.len()))
        .map_or("", String::as_str);
    let is_note = rng.gen_usize(2) == 0;
    let (name, payload) = if is_note {
        (
            format!("wanix_{step}.md"),
            make_valid_note(rng, step, "wanix"),
        )
    } else {
        let len = 32_usize.saturating_add(rng.gen_usize(256));
        (format!("wanix_{step}.bin"), rng.gen_bytes(len))
    };
    let full = if dir.is_empty() {
        name.clone()
    } else {
        format!("{dir}/{name}")
    };
    if oracle.has_path(&full) {
        return Ok(());
    }
    let cfid = walk_rel(raw, dir).await?;
    let c_res = cfid
        .create(&name, OpenFlags::read_write(), 0o644, 0, None)
        .await;
    let c_clunk = cfid.clunk().await;
    c_res.map_err(|e| format!("wanix phase1 create `{full}`: {e}"))?;
    c_clunk.map_err(|e| format!("wanix phase1 clunk `{full}`: {e}"))?;

    let wfid = walk_rel(raw, &full).await?;
    let w_res = async {
        wfid.open(OpenFlags::read_write()).await?;
        wfid.write(0, &payload).await?;
        Ok(())
    }
    .await;
    let w_clunk = wfid.clunk().await;
    w_res.map_err(|e: false9::Error| format!("wanix phase2 write `{full}`: {e}"))?;
    w_clunk.map_err(|e| format!("wanix phase2 clunk `{full}`: {e}"))?;
    if is_note {
        oracle.notes.insert(full, payload);
    } else {
        oracle.bins.insert(full, payload);
    }
    Ok(())
}

async fn mdbase_op_rejected_and_readonly(
    raw: &Arc<dyn Fid>,
    root: &Arc<dyn Fid>,
    oracle: &MdbaseOracle,
    rng: &mut SplitMix64,
    step: usize,
) -> Result<(), String> {
    // 1. Read-only resource guard check (`mdbase.yaml`).
    let ro_fid = walk_rel(raw, "mdbase.yaml").await?;
    let ro_res = ro_fid.open(OpenFlags::read_write()).await;
    let _ = ro_fid.clunk().await;
    if ro_res.is_ok() {
        return Err("mdbase.yaml unexpectedly allowed write open".to_owned());
    }

    // 2. Rejected note write preserves existing valid buffer & populates /.mdbase/rejected/.
    let note_keys: Vec<String> = oracle.notes.keys().cloned().collect();
    let Some(path) = note_keys.get(rng.gen_usize(note_keys.len())).cloned() else {
        return Ok(());
    };
    let bad_doc = format!("---\ntitle: \"bad {step}\"\n---\n{INVALID_MARKER}\n").into_bytes();
    let fid = walk_rel(raw, &path).await?;
    let open_res = fid.open(OpenFlags::read_write().with_truncate(true)).await;
    let write_res = if open_res.is_ok() {
        fid.write(0, &bad_doc).await
    } else {
        open_res.map(|_| 0)
    };
    let clunk_res = fid.clunk().await;
    if write_res.is_ok() && clunk_res.is_ok() {
        return Err(format!("invalid note `{path}` unexpectedly succeeded"));
    }

    let rej_dir = walk_rel(root, "n/mdbase/rejected").await?;
    let rej_res: false9::Result<Vec<false9::Stat>> = async {
        rej_dir.open(OpenFlags::read_only()).await?;
        rej_dir.readdir().await
    }
    .await;
    let _ = rej_dir.clunk().await;
    let entries = rej_res.map_err(|e| format!("readdir n/mdbase/rejected: {e}"))?;
    let saved_name = entries
        .iter()
        .find(|s| s.name != "." && s.name != "..")
        .map(|s| s.name.clone())
        .ok_or_else(|| "expected preserved buffer under /n/mdbase/rejected/".to_owned())?;
    let saved_bytes = read_fid_all(root, &format!("n/mdbase/rejected/{saved_name}")).await?;
    if !String::from_utf8_lossy(&saved_bytes).contains(INVALID_MARKER) {
        return Err("rejected buffer missing invalid payload".to_owned());
    }

    let ctl = walk_rel(root, "n/mdbase/ctl").await?;
    let ctl_res: false9::Result<()> = async {
        ctl.open(OpenFlags::write_only()).await?;
        ctl.write(0, b"clear-rejected\n").await?;
        Ok(())
    }
    .await;
    let _ = ctl.clunk().await;
    ctl_res.map_err(|e| format!("clear-rejected failed: {e}"))?;
    Ok(())
}

async fn mdbase_op_yazi_mv_or_rm(
    raw: &Arc<dyn Fid>,
    oracle: &mut MdbaseOracle,
    rng: &mut SplitMix64,
    step: usize,
) -> Result<(), String> {
    if rng.gen_usize(3) == 0 && oracle.explicit_dirs.len() < 6 {
        let dname = format!("folder_{step}");
        if !oracle.has_path(&dname) {
            let root_fid = walk_rel(raw, "").await?;
            let res = root_fid.mkdir(&dname, 0o755).await;
            let _ = root_fid.clunk().await;
            res.map_err(|e| format!("yazi mkdir `{dname}`: {e}"))?;
            oracle.explicit_dirs.insert(dname);
        }
        return Ok(());
    }
    let notes: Vec<String> = oracle.notes.keys().cloned().collect();
    if notes.len() <= 2 {
        return Ok(());
    }
    let Some(old_path) = notes.get(rng.gen_usize(notes.len())).cloned() else {
        return Ok(());
    };
    let (old_dir, old_name) = old_path.rsplit_once('/').unwrap_or(("", &old_path));
    if rng.gen_usize(3) == 0 {
        let dfid = walk_rel(raw, old_dir).await?;
        let rm_res = dfid.unlink_at(old_name, false).await;
        let _ = dfid.clunk().await;
        rm_res.map_err(|e| format!("yazi unlink `{old_path}`: {e}"))?;
        oracle.notes.remove(&old_path);
        return Ok(());
    }
    let dir_list = oracle.active_writable_dirs();
    let Some(dst_dir) = dir_list.get(rng.gen_usize(dir_list.len())).cloned() else {
        return Ok(());
    };
    let new_name = format!("yazi_mv_{step}.md");
    let new_path = format!("{dst_dir}/{new_name}");
    if oracle.has_path(&new_path) {
        return Ok(());
    }
    let old_dfid = walk_rel(raw, old_dir).await?;
    let new_dfid = walk_rel(raw, &dst_dir).await?;
    let mv_res = old_dfid
        .rename_at(old_name, new_dfid.as_ref(), &new_name)
        .await;
    let _ = old_dfid.clunk().await;
    let _ = new_dfid.clunk().await;
    mv_res.map_err(|e| format!("yazi rename `{old_path}` -> `{new_path}`: {e}"))?;
    if let Some(doc) = oracle.notes.remove(&old_path) {
        oracle.notes.insert(new_path, doc);
    }
    Ok(())
}

async fn mdbase_op_remote_mutation(
    replica: &MockReplica,
    vfs: &MdbaseVfs,
    raw: &Arc<dyn Fid>,
    oracle: &mut MdbaseOracle,
    rng: &mut SplitMix64,
    step: usize,
) -> Result<(), String> {
    let path = format!("notes/ext_{step}.md");
    if oracle.has_path(&path) {
        return Ok(());
    }
    let doc = String::from_utf8(make_valid_note(rng, step, "remote"))
        .map_err(|e| format!("remote utf8: {e}"))?;
    replica.put_record_external(&path, &doc).await;
    let _ = vfs.sync_once().await;
    for _ in 0..100 {
        if let Ok(fid) = walk_rel(raw, &path).await {
            let _ = fid.clunk().await;
            oracle.notes.insert(path, doc.into_bytes());
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    Err(format!(
        "timed out waiting for live_sync push of external record `{path}`"
    ))
}

async fn verify_mdbase_entries(
    raw: &Arc<dyn Fid>,
    ext_client: &mdbase_connect_client::CollectionClient,
    oracle: &MdbaseOracle,
) -> Result<(), String> {
    let include = Include {
        effective: Some(false),
        body: Some(false),
        document: Some(true),
        diagnostics: Some(false),
    };
    for (path, want_bytes) in &oracle.notes {
        let got_vfs = read_fid_all(raw, path).await?;
        if got_vfs != *want_bytes {
            return Err(format!(
                "note VFS mismatch at `{path}`: got={:?}, want={:?}",
                String::from_utf8_lossy(&got_vfs),
                String::from_utf8_lossy(want_bytes)
            ));
        }
        let remote = ext_client
            .get(RecordTarget::Path(path.clone()), include.clone())
            .await
            .map_err(|e| format!("remote get `{path}`: {e}"))?;
        let got_remote = remote.document.unwrap_or_default().into_bytes();
        if got_remote != *want_bytes {
            return Err(format!("note remote mismatch at `{path}`"));
        }
    }
    for (path, want_bytes) in &oracle.bins {
        let got_vfs = read_fid_all(raw, path).await?;
        if got_vfs != *want_bytes {
            return Err(format!("bin VFS mismatch at `{path}`"));
        }
        let (_, got_remote) = ext_client
            .read_file(RecordTarget::Path(path.clone()), None, None)
            .await
            .map_err(|e| format!("remote read_file `{path}`: {e}"))?;
        if got_remote != *want_bytes {
            return Err(format!("bin remote mismatch at `{path}`"));
        }
    }
    Ok(())
}

async fn verify_mdbase_convergence(
    vfs: &MdbaseVfs,
    raw: &Arc<dyn Fid>,
    ext_client: &mdbase_connect_client::CollectionClient,
    oracle: &MdbaseOracle,
) -> Result<(), String> {
    vfs.sync_once()
        .await
        .map_err(|e| format!("final sync_once: {e}"))?;
    verify_mdbase_entries(raw, ext_client, oracle).await?;

    let proj_map: BTreeMap<String, String> = vfs
        .store()
        .with_state(|st| {
            st.entries
                .iter()
                .filter(|&(_, e)| matches!(e.kind, mdbase_vfs::RawEntryKind::Record { .. }))
                .map(|(p, e)| (p.clone(), e.b3.clone()))
                .collect()
        })
        .await;
    for (path, want_bytes) in &oracle.notes {
        let Some(got_b3) = proj_map.get(path) else {
            return Err(format!("store records missing `{path}`"));
        };
        let want_b3 = b3_hash(want_bytes);
        if *got_b3 != want_b3 {
            return Err(format!(
                "store record hash mismatch for `{path}`: {got_b3} != {want_b3}"
            ));
        }
    }

    let idx_raw = read_fid_all(raw, ".fs/index").await?;
    let idx_text = String::from_utf8(idx_raw).map_err(|e| format!("raw .fs/index utf8: {e}"))?;
    let mut seen_hashes = BTreeMap::new();
    for line in idx_text.lines().skip(1) {
        let parts: Vec<&str> = line.split(' ').collect();
        let path_tok = *parts.first().ok_or_else(|| "empty index line".to_owned())?;
        let typ_tok = *parts.get(1).ok_or_else(|| "missing typ".to_owned())?;
        let hash_tok = *parts.get(6).ok_or_else(|| "missing hash".to_owned())?;
        let p = unescape_path(path_tok).map_err(|e| format!("unescape: {e}"))?;
        if typ_tok == "f" {
            seen_hashes.insert(p.trim_start_matches('/').to_owned(), hash_tok.to_owned());
        }
    }
    for (path, bytes) in oracle.notes.iter().chain(oracle.bins.iter()) {
        let want_h = b3_hash(bytes);
        let Some(got_h) = seen_hashes.get(path) else {
            return Err(format!("/raw/.fs/index missing `{path}`"));
        };
        if *got_h != want_h {
            return Err(format!("/raw/.fs/index hash mismatch on `{path}`"));
        }
    }
    Ok(())
}

async fn run_mdbase_seed(seed: u64) -> Result<(), String> {
    let replica = MockReplica::demo();
    let vfs_client = replica
        .connect()
        .await
        .map_err(|e| format!("vfs client connect: {e}"))?;
    let ext_client = replica
        .connect()
        .await
        .map_err(|e| format!("ext client connect: {e}"))?;

    let vfs = MdbaseVfs::connect_and_hydrate(vfs_client)
        .await
        .map_err(|e| format!("hydrate failed: {e}"))?;
    let live = vfs.spawn_live_sync(Duration::from_millis(25));
    let svc = vfs.service();
    let root = svc
        .attach("", "alice", Some(1000))
        .await
        .map_err(|e| format!("attach root: {e}"))?;
    let raw = svc
        .attach("raw", "alice", Some(1000))
        .await
        .map_err(|e| format!("attach raw: {e}"))?;

    let mut oracle = mdbase_seed_oracle(&ext_client).await?;
    let mut rng = SplitMix64::new(seed);

    for step in 0..50_usize {
        match rng.gen_usize(7) {
            0 => mdbase_op_vim_dmtmp(&raw, &mut oracle, &mut rng, step).await?,
            1 => mdbase_op_helix_truncate(&raw, &mut oracle, &mut rng, step).await?,
            2 => mdbase_op_wanix_twophase(&raw, &mut oracle, &mut rng, step).await?,
            3 => mdbase_op_rejected_and_readonly(&raw, &root, &oracle, &mut rng, step).await?,
            4..=5 => mdbase_op_yazi_mv_or_rm(&raw, &mut oracle, &mut rng, step).await?,
            _ => {
                mdbase_op_remote_mutation(&replica, &vfs, &raw, &mut oracle, &mut rng, step)
                    .await?;
            }
        }
    }

    verify_mdbase_convergence(&vfs, &raw, &ext_client, &oracle).await?;
    let _ = raw.clunk().await;
    let _ = root.clunk().await;
    live.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn ramfs_9p_wire_fsx_and_dotfs_differential_simulation() {
    for seed in [0x0F90_0001_u64, 0x0F90_0002_u64, 0x0F90_0003_u64] {
        let res = run_ramfs_seed(seed).await;
        assert!(res.is_ok(), "ramfs sim failed for seed {seed:#x}: {res:?}");
    }
}

#[tokio::test]
async fn mdbase_vfs_editor_and_file_manager_random_simulation() {
    for seed in [0xED17_0001_u64, 0xED17_0002_u64, 0xED17_0003_u64] {
        let res = run_mdbase_seed(seed).await;
        assert!(
            res.is_ok(),
            "mdbase-vfs sim failed for seed {seed:#x}: {res:?}"
        );
    }
}

async fn run_micro_save_flow() -> Result<(), String> {
    let replica = MockReplica::new();
    let client = replica
        .connect()
        .await
        .map_err(|e| format!("mock connect failed: {e}"))?;
    let vfs = MdbaseVfs::connect_and_hydrate(client)
        .await
        .map_err(|e| format!("hydrate failed: {e}"))?;
    let mut cli = P9LClient::connect(vfs.service(), "").await?;

    let initial = b"---\ntitle: Micro Save\n---\n\nFirst draft of test.md with extra padding.\n";
    let dir_fid = cli
        .walk_path("raw")
        .await
        .map_err(|e| format!("walk raw failed: {e}"))?;
    if let Err(err) = cli.lcreate(dir_fid, "test.md", O_RDWR, 0o644).await {
        let _ = cli.clunk(dir_fid).await;
        return Err(format!("lcreate raw/test.md failed: {err}"));
    }
    let step1 = async {
        cli.write_all(dir_fid, 0, initial).await?;
        cli.fsync(dir_fid, 0).await
    }
    .await;
    let clunk1 = cli.clunk(dir_fid).await;
    step1.map_err(|e| format!("initial create write/fsync failed: {e}"))?;
    clunk1.map_err(|e| format!("initial clunk failed: {e}"))?;

    let updated = b"---\ntitle: Micro Save\nstatus: saved\n---\n\nShort edit.\n";
    let edit_fid = cli
        .walk_path("raw/test.md")
        .await
        .map_err(|e| format!("walk raw/test.md for edit failed: {e}"))?;
    let step2 = async {
        cli.lopen(edit_fid, O_RDWR | O_TRUNC).await?;
        cli.write_all(edit_fid, 0, updated).await?;
        cli.fsync(edit_fid, 1).await
    }
    .await;
    let clunk2 = cli.clunk(edit_fid).await;
    step2.map_err(|e| format!("overwrite write/fsync(1) failed: {e}"))?;
    clunk2.map_err(|e| format!("edit clunk failed: {e}"))?;

    let read_fid = cli
        .walk_path("raw/test.md")
        .await
        .map_err(|e| format!("walk raw/test.md for read failed: {e}"))?;
    let wire_bytes = async {
        cli.lopen(read_fid, O_RDONLY).await?;
        cli.read_to_end(read_fid, 4096).await
    }
    .await;
    let _ = cli.clunk(read_fid).await;
    let wire_bytes = wire_bytes.map_err(|e| format!("9P readback failed: {e}"))?;
    if wire_bytes.as_slice() != updated {
        return Err(format!(
            "9P readback mismatch: got {:?}",
            String::from_utf8_lossy(&wire_bytes)
        ));
    }

    let ext = replica
        .connect()
        .await
        .map_err(|e| format!("ext connect failed: {e}"))?;
    let include = Include {
        effective: Some(false),
        body: Some(false),
        document: Some(true),
        diagnostics: Some(false),
    };
    let remote = ext
        .get(RecordTarget::Path("test.md".to_owned()), include)
        .await
        .map_err(|e| format!("remote get test.md failed: {e}"))?;
    let remote_doc = remote.document.unwrap_or_default();
    if remote_doc.as_bytes() != updated {
        return Err(format!("remote document mismatch: got {remote_doc:?}"));
    }
    Ok(())
}

#[tokio::test]
async fn micro_editor_9p2000l_save_with_linux_tfsync() {
    let res = run_micro_save_flow().await;
    assert!(res.is_ok(), "micro editor save flow failed: {res:?}");
}

async fn p9_read_path(cli: &mut P9LClient, path: &str) -> Result<Vec<u8>, String> {
    let fid = cli
        .walk_path(path)
        .await
        .map_err(|e| format!("walk {path}: {e}"))?;
    let res = async {
        cli.lopen(fid, O_RDONLY).await?;
        cli.read_to_end(fid, 65_536).await
    }
    .await;
    let _ = cli.clunk(fid).await;
    res.map_err(|e| format!("read {path}: {e}"))
}

async fn p9_getattr_path(
    cli: &mut P9LClient,
    path: &str,
) -> Result<(u64, u32, (u64, u64)), String> {
    let fid = cli
        .walk_path(path)
        .await
        .map_err(|e| format!("walk {path}: {e}"))?;
    let res = cli.getattr_size_vers_mtime(fid).await;
    let _ = cli.clunk(fid).await;
    res.map_err(|e| format!("getattr {path}: {e}"))
}

async fn verify_remote_create_and_rename(
    replica: &MockReplica,
    vfs: &MdbaseVfs,
    cli: &mut P9LClient,
) -> Result<(), String> {
    let (_s0, vers_before, mtime_before) = p9_getattr_path(cli, "raw").await?;
    let draft = "---\ntitle: Draft\n---\nhello\n";
    replica.put_record_external("Untitled.md", draft).await;
    if !vfs
        .sync_once()
        .await
        .map_err(|e| format!("sync1 failed: {e}"))?
    {
        return Err("sync1 expected changes after remote put".to_owned());
    }
    if p9_read_path(cli, "raw/Untitled.md").await? != draft.as_bytes() {
        return Err("raw/Untitled.md content mismatch".to_owned());
    }
    let (_s1, vers_after, mtime_after) = p9_getattr_path(cli, "raw").await?;
    if vers_after != vers_before || mtime_after <= mtime_before {
        return Err(format!(
            "/raw metadata mismatch: ({vers_before},{mtime_before:?}) -> ({vers_after},{mtime_after:?})"
        ));
    }

    replica
        .rename_record_external("Untitled.md", "notes/final.md")
        .await;
    vfs.sync_once()
        .await
        .map_err(|e| format!("sync2 failed: {e}"))?;
    if let Ok(ghost) = cli.walk_path("raw/Untitled.md").await {
        let _ = cli.clunk(ghost).await;
        return Err("stale ghost raw/Untitled.md survived".to_owned());
    }
    if p9_read_path(cli, "raw/notes/final.md").await? != draft.as_bytes() {
        return Err("raw/notes/final.md content mismatch".to_owned());
    }
    let idx = String::from_utf8(p9_read_path(cli, ".fs/index").await?)
        .map_err(|e| format!(".fs/index utf8: {e}"))?;
    if !idx.contains("/raw/notes ")
        || !idx.contains("/raw/notes/final.md ")
        || idx.contains("Untitled.md")
    {
        return Err(format!("unexpected /.fs/index after rename:\n{idx}"));
    }
    Ok(())
}

async fn verify_transient_error_and_hibernation_reset(
    replica: &MockReplica,
    vfs: &MdbaseVfs,
    cli: &mut P9LClient,
) -> Result<(), String> {
    let wip_dir = cli
        .walk_path("raw")
        .await
        .map_err(|e| format!("walk raw for wip: {e}"))?;
    let cr_res = cli.lcreate(wip_dir, "local-wip.md", O_RDWR, 0o644).await;
    let _ = cli.clunk(wip_dir).await;
    cr_res.map_err(|e| format!("lcreate raw/local-wip.md: {e}"))?;

    let (_sf, final_vers_before, _mf) = p9_getattr_path(cli, "raw/notes/final.md").await?;
    replica.fail_next_get_calls(1).await;
    replica
        .put_record_external("inbox/second.md", "---\n---\ntwo\n")
        .await;
    if vfs.sync_once().await.is_ok() {
        return Err("sync3 should fail on injected get error".to_owned());
    }
    if !vfs
        .sync_once()
        .await
        .map_err(|e| format!("sync3 retry failed: {e}"))?
    {
        return Err("sync3 retry expected changes after cursor preservation".to_owned());
    }
    if p9_read_path(cli, "raw/inbox/second.md").await? != b"---\n---\ntwo\n" {
        return Err("raw/inbox/second.md missing after retry".to_owned());
    }

    replica.rotate_instance_external().await;
    replica
        .put_record_external("after-wake.md", "---\n---\nwoke\n")
        .await;
    if !vfs
        .sync_once()
        .await
        .map_err(|e| format!("sync4 wake reset failed: {e}"))?
    {
        return Err("sync4 expected changes after DO wake reset".to_owned());
    }
    if p9_read_path(cli, "raw/after-wake.md").await? != b"---\n---\nwoke\n" {
        return Err("raw/after-wake.md missing after DO wake reset".to_owned());
    }
    let (_sf2, final_vers_after, _mf2) = p9_getattr_path(cli, "raw/notes/final.md").await?;
    if final_vers_after != final_vers_before {
        return Err(format!(
            "unchanged file Qid.version churned across DO reset: {final_vers_before} -> {final_vers_after}"
        ));
    }
    if !p9_read_path(cli, "raw/local-wip.md").await?.is_empty() {
        return Err("PendingCreate raw/local-wip.md should stay empty across DO reset".to_owned());
    }
    Ok(())
}

async fn run_remote_editor_sync_scenarios() -> Result<(), String> {
    let replica = MockReplica::new();
    let client = replica
        .connect()
        .await
        .map_err(|e| format!("mock connect failed: {e}"))?;
    let vfs = MdbaseVfs::connect_and_hydrate(client)
        .await
        .map_err(|e| format!("hydrate failed: {e}"))?;
    let mut cli = P9LClient::connect(vfs.service(), "").await?;
    verify_remote_create_and_rename(&replica, &vfs, &mut cli).await?;
    verify_transient_error_and_hibernation_reset(&replica, &vfs, &mut cli).await
}

#[tokio::test]
async fn remote_editor_new_file_rename_hibernation_reset_and_transient_error_over_9p() {
    let res = run_remote_editor_sync_scenarios().await;
    assert!(res.is_ok(), "remote editor sync scenarios failed: {res:?}");
}

async fn seed_inline_and_yazi_replica(replica: &MockReplica) {
    replica
        .put_record_external(
            "inline.md",
            "---\ntitle: Alpha\nstatus: draft\n---\n# <{ title }>\nStatus: <{ status }>\nBody line 1.\n",
        )
        .await;
    replica
        .put_record_external("plain.md", "---\ntags:\n  - note\n---\nPlain body text.\n")
        .await;
    replica
        .put_record_external(
            "tasks/t1.md",
            "---\ntype: task\nstatus: open\npriority: 1\n---\nFirst task\n",
        )
        .await;
    replica
        .put_record_external(
            "views/recent.base",
            "filters:\n  and:\n    - 'file.mtime != null'\n    - 'today() != null'\nviews:\n  - type: table\n    name: All\n    order:\n      - file.name\n",
        )
        .await;
}

async fn edit_existing_fid_overwrite(
    cli: &mut P9LClient,
    path: &str,
    first: &[u8],
    second: Option<&[u8]>,
) -> Result<(), String> {
    let fid = cli
        .walk_path(path)
        .await
        .map_err(|e| format!("walk {path}: {e}"))?;
    let res = async {
        cli.lopen(fid, O_RDWR).await?;
        cli.truncate(fid, 0).await?;
        cli.write_all(fid, 0, first).await?;
        cli.fsync(fid, 0).await?;
        if let Some(next_bytes) = second {
            cli.truncate(fid, 0).await?;
            cli.write_all(fid, 0, next_bytes).await?;
            cli.fsync(fid, 0).await?;
        }
        Ok::<(), WireErr>(())
    }
    .await;
    let clunk_res = cli.clunk(fid).await;
    res.map_err(|e| format!("edit {path}: {e}"))?;
    clunk_res.map_err(|e| format!("clunk {path}: {e}"))
}

async fn verify_inline_multi_fsync_and_plain(cli: &mut P9LClient) -> Result<(), String> {
    let initial = String::from_utf8(p9_read_path(cli, "inline/inline.md").await?)
        .map_err(|e| format!("inline/inline.md utf8: {e}"))?;
    if initial != "# Alpha\nStatus: draft\nBody line 1.\n" {
        return Err(format!("unexpected initial inline/inline.md: {initial:?}"));
    }

    edit_existing_fid_overwrite(
        cli,
        "inline/inline.md",
        b"# Beta\nStatus: active\nBody line 1 updated.\n",
        Some(b"# Gamma\nStatus: shipped\nBody line 2.\n"),
    )
    .await?;

    let after = String::from_utf8(p9_read_path(cli, "inline/inline.md").await?)
        .map_err(|e| format!("inline/inline.md after utf8: {e}"))?;
    if after != "# Gamma\nStatus: shipped\nBody line 2.\n" {
        return Err(format!("unexpected inline/inline.md after save: {after:?}"));
    }
    let raw_inline = String::from_utf8(p9_read_path(cli, "raw/inline.md").await?)
        .map_err(|e| format!("raw/inline.md utf8: {e}"))?;
    for expected in [
        "<{ title }>",
        "<{ status }>",
        "title: Gamma",
        "status: shipped",
        "Body line 2.",
    ] {
        if !raw_inline.contains(expected) {
            return Err(format!(
                "raw/inline.md missing {expected:?} after multi-fsync:\n{raw_inline}"
            ));
        }
    }

    edit_existing_fid_overwrite(cli, "inline/plain.md", b"Updated plain body.\n", None).await?;
    let raw_plain = String::from_utf8(p9_read_path(cli, "raw/plain.md").await?)
        .map_err(|e| format!("raw/plain.md utf8: {e}"))?;
    for expected in ["tags:", "- note", "Updated plain body."] {
        if !raw_plain.contains(expected) {
            return Err(format!(
                "raw/plain.md missing {expected:?} after inline save:\n{raw_plain}"
            ));
        }
    }
    Ok(())
}

async fn verify_inline_atomic_rename(cli: &mut P9LClient) -> Result<(), String> {
    let tmp_dir = cli
        .walk_path("inline")
        .await
        .map_err(|e| format!("walk inline for atomic tmp: {e}"))?;
    let create_res = async {
        cli.lcreate(tmp_dir, ".inline.md.tmp", O_RDWR, 0o644)
            .await?;
        cli.write_all(tmp_dir, 0, b"# Delta\nStatus: done\nAtomic save.\n")
            .await?;
        cli.fsync(tmp_dir, 0).await
    }
    .await;
    let clunk_tmp = cli.clunk(tmp_dir).await;
    create_res.map_err(|e| format!("create/write/fsync inline/.inline.md.tmp: {e}"))?;
    clunk_tmp.map_err(|e| format!("clunk inline/.inline.md.tmp: {e}"))?;

    let mv_dir = cli
        .walk_path("inline")
        .await
        .map_err(|e| format!("walk inline for rename_at: {e}"))?;
    let mv_res = cli
        .rename_at(mv_dir, ".inline.md.tmp", mv_dir, "inline.md")
        .await;
    let _ = cli.clunk(mv_dir).await;
    mv_res.map_err(|e| format!("rename_at .inline.md.tmp -> inline.md: {e}"))?;

    match cli.walk_path("inline/.inline.md.tmp").await {
        Err(WireErr::Rlerror(2)) => {}
        Ok(stale) => {
            let _ = cli.clunk(stale).await;
            return Err("inline/.inline.md.tmp still exists after rename_at".to_owned());
        }
        Err(other) => {
            return Err(format!(
                "unexpected error walking removed tmp file: {other:?}"
            ));
        }
    }

    let after = String::from_utf8(p9_read_path(cli, "inline/inline.md").await?)
        .map_err(|e| format!("inline/inline.md atomic utf8: {e}"))?;
    if after != "# Delta\nStatus: done\nAtomic save.\n" {
        return Err(format!(
            "unexpected inline/inline.md after rename: {after:?}"
        ));
    }
    let raw_inline = String::from_utf8(p9_read_path(cli, "raw/inline.md").await?)
        .map_err(|e| format!("raw/inline.md atomic utf8: {e}"))?;
    for expected in [
        "<{ title }>",
        "<{ status }>",
        "title: Delta",
        "status: done",
        "Atomic save.",
    ] {
        if !raw_inline.contains(expected) {
            return Err(format!(
                "raw/inline.md missing {expected:?} after atomic rename:\n{raw_inline}"
            ));
        }
    }
    Ok(())
}

async fn verify_views_base_file(cli: &mut P9LClient) -> Result<(), String> {
    let views_fid = cli
        .walk_path("views/views")
        .await
        .map_err(|e| format!("walk views/views: {e}"))?;
    let view_dirs = async {
        cli.lopen(views_fid, O_RDONLY).await?;
        cli.readdir_names(views_fid, 65_536).await
    }
    .await;
    let _ = cli.clunk(views_fid).await;
    let view_dirs = view_dirs.map_err(|e| format!("readdir views/views: {e}"))?;
    if !view_dirs.contains("recent") {
        return Err(format!("views/views missing recent: {view_dirs:?}"));
    }

    let table_path = "views/views/recent/All/@table.md";
    let body = String::from_utf8(p9_read_path(cli, table_path).await?)
        .map_err(|e| format!("{table_path} utf8: {e}"))?;
    if !body.contains("inline.md") {
        return Err(format!("{table_path} missing inline.md:\n{body}"));
    }
    Ok(())
}

async fn inspect_p9_dir_and_children(
    cli: &mut P9LClient,
    path: &str,
    ancestors: &BTreeSet<u64>,
) -> Result<(u64, Vec<String>), String> {
    let label = if path.is_empty() { "/" } else { path };
    let fid = cli
        .walk_path(path)
        .await
        .map_err(|e| format!("walk {label}: {e}"))?;
    let dir_res = async {
        let (qtype, _vers, qpath) = cli
            .getattr_qid(fid)
            .await
            .map_err(|e| format!("getattr {label}: {e}"))?;
        if (qtype & 0x80) == 0 {
            return Err(format!("{label} expected QTDIR, got qtype={qtype:#x}"));
        }
        if ancestors.contains(&qpath) {
            return Err(format!(
                "{label} Qid.path {qpath:#x} collides with ancestor trail {ancestors:?}"
            ));
        }
        match cli.walk(fid, &[".git"]).await {
            Err(WireErr::Rlerror(2)) => {}
            Ok(git_fid) => {
                let _ = cli.clunk(git_fid).await;
                return Err(format!("{label}/.git unexpectedly resolved"));
            }
            Err(other) => {
                return Err(format!("{label}/.git expected ENOENT (2), got {other:?}"));
            }
        }
        let dotdot = cli
            .walk(fid, &[".."])
            .await
            .map_err(|e| format!("{label}/.. walk failed: {e}"))?;
        let _ = cli.clunk(dotdot).await;
        cli.lopen(fid, O_RDONLY)
            .await
            .map_err(|e| format!("lopen {label}: {e}"))?;
        let names = cli
            .readdir_names(fid, 65_536)
            .await
            .map_err(|e| format!("readdir {label}: {e}"))?;
        Ok((qpath, names))
    }
    .await;
    let _ = cli.clunk(fid).await;
    let (qpath, names) = dir_res?;

    let walk_fid = cli
        .walk_path(path)
        .await
        .map_err(|e| format!("re-walk {label}: {e}"))?;
    let mut child_dirs = Vec::new();
    let check_children = async {
        for name in &names {
            let cfid = cli
                .walk(walk_fid, &[name.as_str()])
                .await
                .map_err(|e| format!("walk child {label}/{name}: {e}"))?;
            let qres = cli.getattr_qid(cfid).await;
            let _ = cli.clunk(cfid).await;
            let (cqtype, _cvers, cqpath) =
                qres.map_err(|e| format!("getattr child {label}/{name}: {e}"))?;
            if (cqtype & 0x80) != 0 {
                if cqpath == qpath || ancestors.contains(&cqpath) {
                    return Err(format!(
                        "child dir {label}/{name} qpath {cqpath:#x} collides with ancestor"
                    ));
                }
                let child_path = if path.is_empty() {
                    name.clone()
                } else {
                    format!("{path}/{name}")
                };
                child_dirs.push(child_path);
            }
        }
        Ok(())
    }
    .await;
    let _ = cli.clunk(walk_fid).await;
    check_children?;
    Ok((qpath, child_dirs))
}

async fn bind_sx_for_crawl(cli: &mut P9LClient) -> Result<(), String> {
    let ctl_fid = cli
        .walk_path("ctl")
        .await
        .map_err(|e| format!("walk ctl: {e}"))?;
    let res = async {
        cli.lopen(ctl_fid, O_RDWR).await?;
        cli.write_all(ctl_fid, 0, b"bind /srv/structex /sx\n").await
    }
    .await;
    let clunk_res = cli.clunk(ctl_fid).await;
    res.map_err(|e| format!("write ctl bind /srv/structex /sx: {e}"))?;
    clunk_res.map_err(|e| format!("clunk ctl: {e}"))
}

async fn verify_invalid_over_and_inline_over(cli: &mut P9LClient) -> Result<(), String> {
    for invalid_over in ["q/@over/q", "q/@over/srv", "q/@over/ctl", "q/@over/sx"] {
        match cli.walk_path(invalid_over).await {
            Err(WireErr::Rlerror(2)) => {}
            Ok(bad_fid) => {
                let _ = cli.clunk(bad_fid).await;
                return Err(format!("{invalid_over} unexpectedly resolved"));
            }
            Err(other) => {
                return Err(format!("{invalid_over} expected ENOENT (2), got {other:?}"));
            }
        }
    }

    let over_inline_fid = cli
        .walk_path("q/@over/inline/@@")
        .await
        .map_err(|e| format!("walk q/@over/inline/@@: {e}"))?;
    let over_names = async {
        cli.lopen(over_inline_fid, O_RDONLY).await?;
        cli.readdir_names(over_inline_fid, 65_536).await
    }
    .await;
    let _ = cli.clunk(over_inline_fid).await;
    let over_names = over_names.map_err(|e| format!("readdir q/@over/inline/@@: {e}"))?;
    if !over_names.contains("inline.md") {
        return Err(format!(
            "q/@over/inline/@@ missing inline.md: {over_names:?}"
        ));
    }
    Ok(())
}

async fn crawl_yazi_root_and_builders(cli: &mut P9LClient) -> Result<(), String> {
    let mut stack = vec![(String::new(), 0_usize, BTreeSet::new())];
    while let Some((dir_path, depth, ancestors)) = stack.pop() {
        let (qpath, child_dirs) = inspect_p9_dir_and_children(cli, &dir_path, &ancestors).await?;
        if depth < 3 {
            let mut next_ancestors = ancestors;
            next_ancestors.insert(qpath);
            for child in child_dirs {
                stack.push((child, depth.saturating_add(1), next_ancestors.clone()));
            }
        }
    }

    bind_sx_for_crawl(cli).await?;

    for builder_path in [
        "q",
        "q/@@",
        "q/@type",
        "q/@by",
        "q/@by/status",
        "q/@group",
        "q/@order",
        "q/@select",
        "q/@over",
        "q/@in",
        "q/@where",
        "q/@type/task",
        "q/@type/task/@@",
        "sx",
        "sx/@over",
        "sx/@rule",
        "sx/@x",
        "sx/@cel",
        "sx/@slice",
        "sx/@file",
        "raw/@sx",
        "raw/@q",
        "inline/@sx",
        "inline/@q",
    ] {
        let mut ancestors = BTreeSet::new();
        let root_fid = cli
            .walk_path("")
            .await
            .map_err(|e| format!("walk root for {builder_path}: {e}"))?;
        let rq = cli.getattr_qid(root_fid).await;
        let _ = cli.clunk(root_fid).await;
        let (_, _, root_qpath) = rq.map_err(|e| format!("getattr root: {e}"))?;
        ancestors.insert(root_qpath);

        let mut prefix = String::new();
        let segs: Vec<&str> = builder_path.split('/').collect();
        if let Some((_last, prefixes)) = segs.split_last() {
            for seg in prefixes {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(seg);
                let pfid = cli
                    .walk_path(&prefix)
                    .await
                    .map_err(|e| format!("walk ancestor {prefix}: {e}"))?;
                let pq = cli.getattr_qid(pfid).await;
                let _ = cli.clunk(pfid).await;
                let (_, _, pqpath) = pq.map_err(|e| format!("getattr ancestor {prefix}: {e}"))?;
                ancestors.insert(pqpath);
            }
        }
        let _ = inspect_p9_dir_and_children(cli, builder_path, &ancestors).await?;
    }

    verify_invalid_over_and_inline_over(cli).await
}

async fn run_micro_inline_and_yazi_crawl() -> Result<(), String> {
    let replica = MockReplica::new();
    seed_inline_and_yazi_replica(&replica).await;
    let client = replica
        .connect()
        .await
        .map_err(|e| format!("mock connect failed: {e}"))?;
    let vfs = MdbaseVfs::connect_and_hydrate_with_config(
        client,
        VfsConfig {
            init_9p: true,
            ..VfsConfig::default()
        },
    )
    .await
    .map_err(|e| format!("hydrate with init_9p failed: {e}"))?;
    let mut cli = P9LClient::connect(vfs.service(), "").await?;
    verify_inline_multi_fsync_and_plain(&mut cli).await?;
    verify_inline_atomic_rename(&mut cli).await?;
    verify_views_base_file(&mut cli).await?;
    crawl_yazi_root_and_builders(&mut cli).await
}

#[tokio::test]
async fn micro_inline_and_yazi_tree_crawl_9p2000l() {
    let res = run_micro_inline_and_yazi_crawl().await;
    assert!(
        res.is_ok(),
        "micro inline and yazi tree crawl failed: {res:?}"
    );
}
