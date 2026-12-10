use std::any::Any;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex as StdMutex, PoisonError};

use async_trait::async_trait;
use bytes::Bytes;
use false9::{
    Errno, Error, Fid, OpenFlags, QType, Qid, Result as F9Result, Service, SrvDialer, Stat,
    StatChanges, StatFs, SubtreeService, TimeChange,
};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::sync::{Mutex, oneshot};
use tokio::task::JoinHandle;

const VERSION_9P2000_L: &str = "9P2000.L";
const PREFERRED_MSIZE: u32 = 1_048_576;
const HEADER_LEN: usize = 7;
const IO_HEADER_OVERHEAD: u32 = 24;
const NOFID: u32 = u32::MAX;
const NOTAG: u16 = u16::MAX;
const NOUID: u32 = u32::MAX;
const AT_REMOVEDIR: u32 = 0x0200;

const RLERROR: u8 = 7;
const TSTATFS: u8 = 8;
const RSTATFS: u8 = 9;
const TLOPEN: u8 = 12;
const RLOPEN: u8 = 13;
const TLCREATE: u8 = 14;
const RLCREATE: u8 = 15;
const TSYMLINK: u8 = 16;
const RSYMLINK: u8 = 17;
const TREADLINK: u8 = 22;
const RREADLINK: u8 = 23;
const TGETATTR: u8 = 24;
const RGETATTR: u8 = 25;
const TSETATTR: u8 = 26;
const RSETATTR: u8 = 27;
const TREADDIR: u8 = 40;
const RREADDIR: u8 = 41;
const TFSYNC: u8 = 50;
const RFSYNC: u8 = 51;
const TMKDIR: u8 = 72;
const RMKDIR: u8 = 73;
const TRENAMEAT: u8 = 74;
const RRENAMEAT: u8 = 75;
const TUNLINKAT: u8 = 76;
const RUNLINKAT: u8 = 77;
const TVERSION: u8 = 100;
const RVERSION: u8 = 101;
const TATTACH: u8 = 104;
const RATTACH: u8 = 105;
const TWALK: u8 = 110;
const RWALK: u8 = 111;
const TREAD: u8 = 116;
const RREAD: u8 = 117;
const TWRITE: u8 = 118;
const RWRITE: u8 = 119;
const TCLUNK: u8 = 120;
const RCLUNK: u8 = 121;
const TREMOVE: u8 = 122;
const RREMOVE: u8 = 123;

const P9_STATS_BASIC: u64 = 0x0000_07ff;
const P9_SETATTR_MODE: u32 = 1 << 0;
const P9_SETATTR_UID: u32 = 1 << 1;
const P9_SETATTR_GID: u32 = 1 << 2;
const P9_SETATTR_SIZE: u32 = 1 << 3;
const P9_SETATTR_ATIME: u32 = 1 << 4;
const P9_SETATTR_MTIME: u32 = 1 << 5;
const P9_SETATTR_CTIME: u32 = 1 << 6;
const P9_SETATTR_ATIME_SET: u32 = 1 << 7;
const P9_SETATTR_MTIME_SET: u32 = 1 << 8;

type PendingMap = StdMutex<BTreeMap<u16, oneshot::Sender<F9Result<Vec<u8>>>>>;

struct ClientSession {
    msize: AtomicU32,
    next_fid: AtomicU32,
    next_tag: StdMutex<u16>,
    closed: AtomicBool,
    writer: Mutex<Box<dyn AsyncWrite + Send + Unpin>>,
    pending: Arc<PendingMap>,
    reader_task: StdMutex<Option<JoinHandle<()>>>,
}

impl Drop for ClientSession {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        let handle = self
            .reader_task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(handle) = handle {
            handle.abort();
        }
    }
}

impl ClientSession {
    async fn connect<S>(stream: S) -> F9Result<Arc<Self>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (reader, writer) = tokio::io::split(stream);
        let pending: Arc<PendingMap> = Arc::new(StdMutex::new(BTreeMap::new()));
        let session = Arc::new(Self {
            msize: AtomicU32::new(PREFERRED_MSIZE),
            next_fid: AtomicU32::new(1),
            next_tag: StdMutex::new(0),
            closed: AtomicBool::new(false),
            writer: Mutex::new(Box::new(writer)),
            pending: Arc::clone(&pending),
            reader_task: StdMutex::new(None),
        });

        let pending_bg = Arc::clone(&pending);
        let session_weak = Arc::downgrade(&session);
        let handle = tokio::spawn(async move {
            read_loop(reader, pending_bg).await;
            if let Some(s) = session_weak.upgrade() {
                s.closed.store(true, Ordering::Release);
            }
        });
        *session
            .reader_task
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(handle);

        let mut body = WireEnc::new();
        body.u32(PREFERRED_MSIZE);
        body.string(VERSION_9P2000_L)?;
        let (rtype, reply) = session.rpc(TVERSION, &body.into_vec()).await?;
        if rtype != RVERSION {
            return Err(Error::io(format!("unexpected Rversion type {rtype}")));
        }
        let mut dec = WireDec::new(&reply);
        let srv_msize = dec.u32()?;
        let proto = dec.string()?;
        if proto != VERSION_9P2000_L {
            return Err(Error::unsupported(format!(
                "remote 9P server speaks {proto:?}, expected {VERSION_9P2000_L:?}"
            )));
        }
        if srv_msize >= 4096 {
            session.msize.store(srv_msize, Ordering::Release);
        }
        Ok(session)
    }

    fn alloc_fid(&self) -> F9Result<u32> {
        let fid = self.next_fid.fetch_add(1, Ordering::AcqRel);
        if fid == NOFID {
            return Err(Error::invalid("client fid space exhausted"));
        }
        Ok(fid)
    }

    fn alloc_tag(&self, tx: oneshot::Sender<F9Result<Vec<u8>>>) -> F9Result<u16> {
        let mut guard = self.next_tag.lock().unwrap_or_else(PoisonError::into_inner);
        let mut pend = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        for _ in 0..usize::from(u16::MAX) {
            let candidate = *guard;
            *guard = candidate.wrapping_add(1);
            if candidate == NOTAG {
                continue;
            }
            if let std::collections::btree_map::Entry::Vacant(slot) = pend.entry(candidate) {
                slot.insert(tx);
                drop(pend);
                drop(guard);
                return Ok(candidate);
            }
        }
        drop(pend);
        drop(guard);
        Err(Error::io("no free 9P request tags"))
    }

    fn max_io_chunk(&self) -> u32 {
        self.msize
            .load(Ordering::Acquire)
            .saturating_sub(IO_HEADER_OVERHEAD)
            .max(1024)
    }

    async fn rpc(&self, msg_type: u8, body: &[u8]) -> F9Result<(u8, Vec<u8>)> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Error::io("9P session closed"));
        }
        let (tx, rx) = oneshot::channel();
        let tag = if msg_type == TVERSION {
            self.pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(NOTAG, tx);
            NOTAG
        } else {
            self.alloc_tag(tx)?
        };

        let total = u32::try_from(HEADER_LEN.saturating_add(body.len()))
            .map_err(|_| Error::invalid("9P request frame too large"))?;
        let mut frame = Vec::with_capacity(usize::try_from(total).unwrap_or(HEADER_LEN));
        frame.extend_from_slice(&total.to_le_bytes());
        frame.push(msg_type);
        frame.extend_from_slice(&tag.to_le_bytes());
        frame.extend_from_slice(body);

        let write_res = {
            let mut w = self.writer.lock().await;
            let res = w.write_all(&frame).await;
            if res.is_ok() {
                let _ = w.flush().await;
            }
            drop(w);
            res
        };
        if let Err(err) = write_res {
            let _ = self
                .pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&tag);
            self.closed.store(true, Ordering::Release);
            return Err(Error::io(format!("9P write failed: {err}")));
        }

        let raw = rx
            .await
            .map_err(|_| Error::io("9P session closed while awaiting reply"))??;
        let Some(&rtype) = raw.first() else {
            return Err(Error::io("empty 9P reply frame"));
        };
        let payload = raw.get(1..).unwrap_or(&[]).to_vec();
        if rtype == RLERROR {
            let mut dec = WireDec::new(&payload);
            let ecode = dec.u32()?;
            return Err(errno_to_error(ecode));
        }
        Ok((rtype, payload))
    }
}

async fn read_loop<R: AsyncRead + Unpin>(mut reader: R, pending: Arc<PendingMap>) {
    loop {
        let mut hdr = [0_u8; HEADER_LEN];
        if reader.read_exact(&mut hdr).await.is_err() {
            break;
        }
        let size_bytes = [
            *hdr.first().unwrap_or(&0),
            *hdr.get(1).unwrap_or(&0),
            *hdr.get(2).unwrap_or(&0),
            *hdr.get(3).unwrap_or(&0),
        ];
        let total = usize::try_from(u32::from_le_bytes(size_bytes)).unwrap_or(0);
        if !(HEADER_LEN..=64 * 1024 * 1024).contains(&total) {
            break;
        }
        let rtype = *hdr.get(4).unwrap_or(&0);
        let tag = u16::from_le_bytes([*hdr.get(5).unwrap_or(&0), *hdr.get(6).unwrap_or(&0)]);
        let body_len = total.saturating_sub(HEADER_LEN);
        let mut buf = vec![0_u8; body_len.saturating_add(1)];
        if let Some(first) = buf.first_mut() {
            *first = rtype;
        }
        if body_len > 0 {
            let Some(dest) = buf.get_mut(1..) else {
                break;
            };
            if reader.read_exact(dest).await.is_err() {
                break;
            }
        }
        let tx = pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&tag);
        if let Some(sender) = tx {
            let _ = sender.send(Ok(buf));
        }
    }

    let waiters = {
        let mut map = pending.lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::take(&mut *map)
    };
    for (_, tx) in waiters {
        let _ = tx.send(Err(Error::io("9P connection closed")));
    }
}

/// [`false9::Service`] forwarding operations to an external `9P2000.L` server.
pub struct Proxy9pService {
    session: Arc<ClientSession>,
    default_aname: String,
    session_id: u64,
}

static NEXT_PROXY_SESSION_ID: AtomicU32 = AtomicU32::new(1);

impl Proxy9pService {
    /// Wrap an arbitrary async byte stream carrying `9P2000.L`.
    ///
    /// # Errors
    /// Returns an error if `Tversion` / `Rversion` negotiation fails.
    pub async fn connect_stream<S>(
        stream: S,
        default_aname: impl Into<String>,
    ) -> F9Result<Arc<Self>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let session = ClientSession::connect(stream).await?;
        let sid = u64::from(NEXT_PROXY_SESSION_ID.fetch_add(1, Ordering::Relaxed));
        Ok(Arc::new(Self {
            session,
            default_aname: default_aname.into(),
            session_id: sid,
        }))
    }

    /// Dial a Unix domain socket serving `9P2000.L`.
    ///
    /// # Errors
    /// Returns an error if connecting or `Tversion` negotiation fails.
    #[cfg(unix)]
    pub async fn connect_unix(
        path: impl AsRef<Path>,
        default_aname: impl Into<String>,
    ) -> F9Result<Arc<Self>> {
        let stream = UnixStream::connect(path.as_ref())
            .await
            .map_err(|e| Error::io(format!("connect unix {}: {e}", path.as_ref().display())))?;
        Self::connect_stream(stream, default_aname).await
    }

    /// Dial a TCP address (`host:port`) serving `9P2000.L`.
    ///
    /// # Errors
    /// Returns an error if connecting or `Tversion` negotiation fails.
    pub async fn connect_tcp(addr: &str, default_aname: impl Into<String>) -> F9Result<Arc<Self>> {
        let stream = TcpStream::connect(addr)
            .await
            .map_err(|e| Error::io(format!("connect tcp {addr}: {e}")))?;
        let _ = stream.set_nodelay(true);
        Self::connect_stream(stream, default_aname).await
    }

    async fn attach_root(
        &self,
        aname: &str,
        uname: &str,
        n_uname: Option<u32>,
    ) -> F9Result<Arc<Proxy9pFid>> {
        let fid = self.session.alloc_fid()?;
        let chosen_aname = if aname.is_empty() {
            self.default_aname.as_str()
        } else {
            aname
        };
        let mut body = WireEnc::new();
        body.u32(fid);
        body.u32(NOFID);
        body.string(uname)?;
        body.string(chosen_aname)?;
        body.u32(n_uname.unwrap_or(NOUID));
        let (rtype, reply) = self.session.rpc(TATTACH, &body.into_vec()).await?;
        if rtype != RATTACH {
            return Err(Error::io(format!("unexpected Rattach type {rtype}")));
        }
        let mut dec = WireDec::new(&reply);
        let qid = dec.qid()?;
        Ok(Arc::new(Proxy9pFid {
            session: Arc::clone(&self.session),
            session_id: self.session_id,
            fid,
            qid: StdMutex::new(qid),
            clunked: AtomicBool::new(false),
            open_flags: Mutex::new(None),
        }))
    }
}

#[async_trait]
impl Service for Proxy9pService {
    async fn attach(
        &self,
        aname: &str,
        uname: &str,
        n_uname: Option<u32>,
    ) -> F9Result<Arc<dyn Fid>> {
        let fid = self.attach_root(aname, uname, n_uname).await?;
        Ok(fid)
    }

    async fn statfs(&self) -> F9Result<StatFs> {
        let root = self.attach_root("", "root", None).await?;
        let mut enc = WireEnc::new();
        enc.u32(root.fid);
        let res = self.session.rpc(TSTATFS, &enc.into_vec()).await;
        let _ = root.clunk().await;
        let (rtype, reply) = res?;
        if rtype != RSTATFS {
            return Err(Error::io(format!("unexpected Rstatfs type {rtype}")));
        }
        let mut dec = WireDec::new(&reply);
        let _ftype = dec.u32()?;
        let bsize = dec.u32()?;
        let blocks = dec.u64()?;
        let bfree = dec.u64()?;
        let bavail = dec.u64()?;
        let files = dec.u64()?;
        let ffree = dec.u64()?;
        let fsid = dec.u64()?;
        let namelen = dec.u32()?;
        Ok(StatFs {
            bsize,
            blocks,
            bfree,
            bavail,
            files,
            ffree,
            namelen,
            fsid,
        })
    }

    async fn bind_target(
        &self,
        aname: &str,
        subpath: &[String],
    ) -> Option<F9Result<Arc<dyn Service>>> {
        if subpath.is_empty() {
            return None;
        }
        let target_aname = if aname.is_empty() {
            self.default_aname.clone()
        } else {
            aname.to_owned()
        };
        let copy = Arc::new(Self {
            session: Arc::clone(&self.session),
            default_aname: target_aname.clone(),
            session_id: self.session_id,
        });
        Some(Ok(Arc::new(SubtreeService::new(
            copy,
            target_aname,
            subpath.to_vec(),
        ))))
    }
}

/// [`false9::SrvDialer`] supporting `unix:<path>` and `tcp:<host:port>` endpoints
/// (optionally suffixed with `?aname=<name>`).
pub struct Proxy9pDialer;

#[async_trait]
impl SrvDialer for Proxy9pDialer {
    async fn dial_srv(&self, addr: &str) -> F9Result<Arc<dyn Service>> {
        let (base, aname) = match addr.split_once('?') {
            Some((left, query)) => {
                let found = query
                    .split('&')
                    .find_map(|kv| kv.strip_prefix("aname="))
                    .unwrap_or("");
                (left, found.to_owned())
            }
            None => (addr, String::new()),
        };

        #[cfg(unix)]
        if let Some(raw_path) = base
            .strip_prefix("unix://")
            .or_else(|| base.strip_prefix("unix:"))
        {
            let svc = Proxy9pService::connect_unix(raw_path, aname).await?;
            return Ok(svc);
        }

        if let Some(host_port) = base
            .strip_prefix("tcp://")
            .or_else(|| base.strip_prefix("tcp:"))
        {
            let svc = Proxy9pService::connect_tcp(host_port, aname).await?;
            return Ok(svc);
        }

        Err(Error::invalid(format!(
            "unsupported /srv endpoint {addr:?} (expected unix:<path> or tcp:<host:port>)"
        )))
    }
}

struct Proxy9pFid {
    session: Arc<ClientSession>,
    session_id: u64,
    fid: u32,
    qid: StdMutex<Qid>,
    clunked: AtomicBool,
    open_flags: Mutex<Option<OpenFlags>>,
}

impl Proxy9pFid {
    fn set_qid(&self, qid: Qid) {
        *self.qid.lock().unwrap_or_else(PoisonError::into_inner) = qid;
    }

    async fn clone_raw(&self) -> F9Result<Arc<Self>> {
        let newfid = self.session.alloc_fid()?;
        let mut enc = WireEnc::new();
        enc.u32(self.fid);
        enc.u32(newfid);
        enc.u16(0);
        let (rtype, reply) = self.session.rpc(TWALK, &enc.into_vec()).await?;
        if rtype != RWALK {
            return Err(Error::io(format!("unexpected Rwalk type {rtype}")));
        }
        let mut dec = WireDec::new(&reply);
        let nwqid = dec.u16()?;
        if nwqid != 0 {
            return Err(Error::io("unexpected non-empty Rwalk on clone"));
        }
        Ok(Arc::new(Self {
            session: Arc::clone(&self.session),
            session_id: self.session_id,
            fid: newfid,
            qid: StdMutex::new(self.qid()),
            clunked: AtomicBool::new(false),
            open_flags: Mutex::new(None),
        }))
    }

    async fn stat_child(&self, name: &str, fallback_qid: Qid) -> Stat {
        if let Ok((_, Some(child_fid))) = self.walk_internal(&[name.to_owned()]).await {
            let getattr_res = child_fid.stat().await;
            let _ = child_fid.clunk().await;
            if let Ok(mut st) = getattr_res {
                name.clone_into(&mut st.name);
                return st;
            }
        }
        let perm = if fallback_qid.qtype.is_dir() {
            0o755
        } else if fallback_qid.qtype.is_symlink() {
            0o777
        } else {
            0o644
        };
        Stat::new(name, fallback_qid, perm, 0)
    }

    async fn walk_internal(&self, wnames: &[String]) -> F9Result<(Vec<Qid>, Option<Arc<Self>>)> {
        if wnames.is_empty() {
            return Ok((Vec::new(), Some(self.clone_raw().await?)));
        }
        let newfid = self.session.alloc_fid()?;
        let mut enc = WireEnc::new();
        enc.u32(self.fid);
        enc.u32(newfid);
        let count =
            u16::try_from(wnames.len()).map_err(|_| Error::invalid("too many walk components"))?;
        enc.u16(count);
        for w in wnames {
            enc.string(w)?;
        }
        let (rtype, reply) = self.session.rpc(TWALK, &enc.into_vec()).await?;
        if rtype != RWALK {
            return Err(Error::io(format!("unexpected Rwalk type {rtype}")));
        }
        let mut dec = WireDec::new(&reply);
        let nwqid = usize::from(dec.u16()?);
        let mut qids = Vec::with_capacity(nwqid);
        for _ in 0..nwqid {
            qids.push(dec.qid()?);
        }
        if qids.len() == wnames.len()
            && let Some(&last_qid) = qids.last()
        {
            return Ok((
                qids,
                Some(Arc::new(Self {
                    session: Arc::clone(&self.session),
                    session_id: self.session_id,
                    fid: newfid,
                    qid: StdMutex::new(last_qid),
                    clunked: AtomicBool::new(false),
                    open_flags: Mutex::new(None),
                })),
            ));
        }
        Ok((qids, None))
    }

    async fn getattr_raw(&self) -> F9Result<Stat> {
        let mut enc = WireEnc::new();
        enc.u32(self.fid);
        enc.u64(P9_STATS_BASIC);
        let (rtype, reply) = self.session.rpc(TGETATTR, &enc.into_vec()).await?;
        if rtype != RGETATTR {
            return Err(Error::io(format!("unexpected Rgetattr type {rtype}")));
        }
        decode_getattr(&reply)
    }

    async fn read_dirent_raw(
        session: &ClientSession,
        dir_fid: u32,
        offset: u64,
        count: u32,
    ) -> F9Result<Vec<(Qid, u64, String)>> {
        let mut enc = WireEnc::new();
        enc.u32(dir_fid);
        enc.u64(offset);
        enc.u32(count);
        let (rtype, reply) = session.rpc(TREADDIR, &enc.into_vec()).await?;
        if rtype != RREADDIR {
            return Err(Error::io(format!("unexpected Rreaddir type {rtype}")));
        }
        let mut dec = WireDec::new(&reply);
        let data = dec.bytes_with_u32_len()?;
        let mut sub = WireDec::new(data);
        let mut entries = Vec::new();
        while !sub.is_empty() {
            let qid = sub.qid()?;
            let next_off = sub.u64()?;
            let _dtype = sub.u8()?;
            let name = sub.string()?;
            entries.push((qid, next_off, name));
        }
        Ok(entries)
    }
}

#[async_trait]
impl Fid for Proxy9pFid {
    fn qid(&self) -> Qid {
        *self.qid.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn clone_fid(&self) -> F9Result<Arc<dyn Fid>> {
        let cloned = self.clone_raw().await?;
        Ok(cloned)
    }

    async fn walk(&self, wnames: &[String]) -> F9Result<(Vec<Qid>, Option<Arc<dyn Fid>>)> {
        let (qids, dest) = self.walk_internal(wnames).await?;
        Ok((qids, dest.map(into_dyn_fid)))
    }

    async fn open(&self, flags: OpenFlags) -> F9Result<(Qid, u32)> {
        let mut enc = WireEnc::new();
        enc.u32(self.fid);
        enc.u32(open_flags_to_9p_l(flags));
        let (rtype, reply) = self.session.rpc(TLOPEN, &enc.into_vec()).await?;
        if rtype != RLOPEN {
            return Err(Error::io(format!("unexpected Rlopen type {rtype}")));
        }
        let mut dec = WireDec::new(&reply);
        let qid = dec.qid()?;
        let iounit = dec.u32()?;
        self.set_qid(qid);
        let mut open_g = self.open_flags.lock().await;
        *open_g = Some(flags);
        drop(open_g);
        Ok((qid, iounit))
    }

    async fn create(
        &self,
        name: &str,
        flags: OpenFlags,
        perm: u32,
        _dm_bits: u32,
        _extension: Option<&str>,
    ) -> F9Result<(Qid, u32)> {
        let mut enc = WireEnc::new();
        enc.u32(self.fid);
        enc.string(name)?;
        enc.u32(open_flags_to_9p_l(flags));
        enc.u32(perm & 0o7777);
        enc.u32(1000);
        let (rtype, reply) = self.session.rpc(TLCREATE, &enc.into_vec()).await?;
        if rtype != RLCREATE {
            return Err(Error::io(format!("unexpected Rlcreate type {rtype}")));
        }
        let mut dec = WireDec::new(&reply);
        let qid = dec.qid()?;
        let iounit = dec.u32()?;
        self.set_qid(qid);
        let mut open_g = self.open_flags.lock().await;
        *open_g = Some(flags);
        drop(open_g);
        Ok((qid, iounit))
    }

    async fn read(&self, offset: u64, count: u32) -> F9Result<Bytes> {
        let max_chunk = self.session.max_io_chunk();
        let mut out = Vec::new();
        let mut remaining = count;
        let mut cur_off = offset;
        while remaining > 0 {
            let req = remaining.min(max_chunk);
            let mut enc = WireEnc::new();
            enc.u32(self.fid);
            enc.u64(cur_off);
            enc.u32(req);
            let (rtype, reply) = self.session.rpc(TREAD, &enc.into_vec()).await?;
            if rtype != RREAD {
                return Err(Error::io(format!("unexpected Rread type {rtype}")));
            }
            let mut dec = WireDec::new(&reply);
            let chunk = dec.bytes_with_u32_len()?;
            if chunk.is_empty() {
                break;
            }
            out.extend_from_slice(chunk);
            let n = u32::try_from(chunk.len()).unwrap_or(req);
            cur_off = cur_off.saturating_add(u64::from(n));
            remaining = remaining.saturating_sub(n);
            if n < req {
                break;
            }
        }
        Ok(Bytes::from(out))
    }

    async fn write(&self, offset: u64, data: &[u8]) -> F9Result<u32> {
        let max_chunk = usize::try_from(self.session.max_io_chunk()).unwrap_or(4096);
        let mut total_written = 0_u32;
        let mut cursor = 0_usize;
        while cursor < data.len() {
            let end = cursor.saturating_add(max_chunk).min(data.len());
            let slice = data.get(cursor..end).unwrap_or(&[]);
            let mut enc = WireEnc::new();
            enc.u32(self.fid);
            enc.u64(offset.saturating_add(u64::try_from(cursor).unwrap_or(u64::MAX)));
            let cnt = u32::try_from(slice.len())
                .map_err(|_| Error::invalid("write chunk size overflow"))?;
            enc.u32(cnt);
            enc.raw(slice);
            let (rtype, reply) = self.session.rpc(TWRITE, &enc.into_vec()).await?;
            if rtype != RWRITE {
                return Err(Error::io(format!("unexpected Rwrite type {rtype}")));
            }
            let mut dec = WireDec::new(&reply);
            let wrote = dec.u32()?;
            total_written = total_written.saturating_add(wrote);
            let wrote_usize = usize::try_from(wrote).unwrap_or(slice.len());
            if wrote_usize == 0 {
                break;
            }
            cursor = cursor.saturating_add(wrote_usize);
        }
        Ok(total_written)
    }

    async fn clunk(&self) -> F9Result<()> {
        if self.clunked.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let open_flags = {
            let mut g = self.open_flags.lock().await;
            g.take()
        };
        let use_remove = open_flags.is_some_and(OpenFlags::rclose);
        let (req_type, expect_type) = if use_remove {
            (TREMOVE, RREMOVE)
        } else {
            (TCLUNK, RCLUNK)
        };
        let mut enc = WireEnc::new();
        enc.u32(self.fid);
        let (rtype, _) = self.session.rpc(req_type, &enc.into_vec()).await?;
        if rtype != expect_type {
            return Err(Error::io(format!("unexpected clunk/remove reply {rtype}")));
        }
        Ok(())
    }

    async fn remove(&self) -> F9Result<()> {
        if self.clunked.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let mut g = self.open_flags.lock().await;
        *g = None;
        drop(g);
        let mut enc = WireEnc::new();
        enc.u32(self.fid);
        let (rtype, _) = self.session.rpc(TREMOVE, &enc.into_vec()).await?;
        if rtype != RREMOVE {
            return Err(Error::io(format!("unexpected Rremove type {rtype}")));
        }
        Ok(())
    }

    async fn stat(&self) -> F9Result<Stat> {
        self.getattr_raw().await
    }

    async fn wstat(&self, changes: &StatChanges) -> F9Result<()> {
        if changes.name.is_some() {
            return Err(Error::unsupported(
                "Proxy9pFid::wstat does not support rename; use rename_at",
            ));
        }
        let mut valid = 0_u32;
        if changes.perm.is_some() {
            valid |= P9_SETATTR_MODE;
        }
        if changes.uid_num.is_some() {
            valid |= P9_SETATTR_UID;
        }
        if changes.gid_num.is_some() {
            valid |= P9_SETATTR_GID;
        }
        if changes.size.is_some() {
            valid |= P9_SETATTR_SIZE;
        }
        if let Some(a) = changes.atime {
            valid |= P9_SETATTR_ATIME;
            if matches!(a, TimeChange::Set { .. }) {
                valid |= P9_SETATTR_ATIME_SET;
            }
        }
        if let Some(m) = changes.mtime {
            valid |= P9_SETATTR_MTIME;
            if matches!(m, TimeChange::Set { .. }) {
                valid |= P9_SETATTR_MTIME_SET;
            }
        }
        if changes.ctime_now {
            valid |= P9_SETATTR_CTIME;
        }

        let (at_secs, at_nanos) = match changes.atime {
            Some(TimeChange::Set { sec, nsec }) => (sec, nsec),
            _ => (0, 0),
        };
        let (mt_secs, mt_nanos) = match changes.mtime {
            Some(TimeChange::Set { sec, nsec }) => (sec, nsec),
            _ => (0, 0),
        };

        let mut enc = WireEnc::new();
        enc.u32(self.fid);
        enc.u32(valid);
        enc.u32(changes.perm.unwrap_or(0));
        enc.u32(changes.uid_num.unwrap_or(0));
        enc.u32(changes.gid_num.unwrap_or(0));
        enc.u64(changes.size.unwrap_or(0));
        enc.u64(at_secs);
        enc.u64(at_nanos);
        enc.u64(mt_secs);
        enc.u64(mt_nanos);
        let (rtype, _) = self.session.rpc(TSETATTR, &enc.into_vec()).await?;
        if rtype != RSETATTR {
            return Err(Error::io(format!("unexpected Rsetattr type {rtype}")));
        }
        Ok(())
    }

    async fn readdir(&self) -> F9Result<Vec<Stat>> {
        let already_open = self.open_flags.lock().await.is_some();
        let (dir_fid, temp_clone) = if already_open {
            (self.fid, None)
        } else {
            let cloned = self.clone_raw().await?;
            cloned.open(OpenFlags::read_only()).await?;
            let fid_num = cloned.fid;
            (fid_num, Some(cloned))
        };

        let chunk_count = self.session.max_io_chunk();
        let mut offset = 0_u64;
        let mut raw_entries = Vec::new();
        loop {
            match Self::read_dirent_raw(&self.session, dir_fid, offset, chunk_count).await {
                Ok(batch) => {
                    if batch.is_empty() {
                        break;
                    }
                    if let Some((_, last_off, _)) = batch.last() {
                        offset = *last_off;
                    }
                    raw_entries.extend(batch);
                }
                Err(err) => {
                    if let Some(c) = temp_clone {
                        let _ = c.clunk().await;
                    }
                    return Err(err);
                }
            }
        }
        if let Some(c) = temp_clone {
            let _ = c.clunk().await;
        }

        let mut stats = Vec::with_capacity(raw_entries.len());
        for (qid, _off, name) in raw_entries {
            if name == "." || name == ".." {
                continue;
            }
            stats.push(self.stat_child(&name, qid).await);
        }
        Ok(stats)
    }

    async fn mkdir(&self, name: &str, perm: u32) -> F9Result<Qid> {
        let mut enc = WireEnc::new();
        enc.u32(self.fid);
        enc.string(name)?;
        enc.u32(perm & 0o7777);
        enc.u32(1000);
        let (rtype, reply) = self.session.rpc(TMKDIR, &enc.into_vec()).await?;
        if rtype != RMKDIR {
            return Err(Error::io(format!("unexpected Rmkdir type {rtype}")));
        }
        let mut dec = WireDec::new(&reply);
        dec.qid()
    }

    async fn symlink(&self, name: &str, target: &str) -> F9Result<Qid> {
        let mut enc = WireEnc::new();
        enc.u32(self.fid);
        enc.string(name)?;
        enc.string(target)?;
        enc.u32(1000);
        let (rtype, reply) = self.session.rpc(TSYMLINK, &enc.into_vec()).await?;
        if rtype != RSYMLINK {
            return Err(Error::io(format!("unexpected Rsymlink type {rtype}")));
        }
        let mut dec = WireDec::new(&reply);
        dec.qid()
    }

    async fn readlink(&self) -> F9Result<String> {
        let mut enc = WireEnc::new();
        enc.u32(self.fid);
        let (rtype, reply) = self.session.rpc(TREADLINK, &enc.into_vec()).await?;
        if rtype != RREADLINK {
            return Err(Error::io(format!("unexpected Rreadlink type {rtype}")));
        }
        let mut dec = WireDec::new(&reply);
        dec.string()
    }

    async fn unlink_at(&self, name: &str, is_dir: bool) -> F9Result<()> {
        let mut enc = WireEnc::new();
        enc.u32(self.fid);
        enc.string(name)?;
        enc.u32(if is_dir { AT_REMOVEDIR } else { 0 });
        let (rtype, _) = self.session.rpc(TUNLINKAT, &enc.into_vec()).await?;
        if rtype != RUNLINKAT {
            return Err(Error::io(format!("unexpected Runlinkat type {rtype}")));
        }
        Ok(())
    }

    async fn rename_at(&self, old_name: &str, new_dir: &dyn Fid, new_name: &str) -> F9Result<()> {
        let Some(dst) = new_dir.as_any().downcast_ref::<Self>() else {
            return Err(Error::new(
                Errno::Exdev,
                "cannot rename across different 9P services",
            ));
        };
        if dst.session_id != self.session_id {
            return Err(Error::new(
                Errno::Exdev,
                "cannot rename across different 9P connections",
            ));
        }
        let mut enc = WireEnc::new();
        enc.u32(self.fid);
        enc.string(old_name)?;
        enc.u32(dst.fid);
        enc.string(new_name)?;
        let (rtype, _) = self.session.rpc(TRENAMEAT, &enc.into_vec()).await?;
        if rtype != RRENAMEAT {
            return Err(Error::io(format!("unexpected Rrenameat type {rtype}")));
        }
        Ok(())
    }

    async fn fsync(&self) -> F9Result<()> {
        let mut enc = WireEnc::new();
        enc.u32(self.fid);
        enc.u32(0);
        let (rtype, _) = self.session.rpc(TFSYNC, &enc.into_vec()).await?;
        if rtype != RFSYNC {
            return Err(Error::io(format!("unexpected Rfsync type {rtype}")));
        }
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

fn into_dyn_fid(f: Arc<Proxy9pFid>) -> Arc<dyn Fid> {
    f
}

const fn open_flags_to_9p_l(flags: OpenFlags) -> u32 {
    let mut bits = match (flags.can_read(), flags.can_write()) {
        (true, true) => 2_u32,
        (false, true) => 1_u32,
        _ => 0_u32,
    };
    if flags.trunc() {
        bits |= 0o00_1000;
    }
    if flags.append() {
        bits |= 0o00_2000;
    }
    if flags.excl() {
        bits |= 0o00_0200;
    }
    if flags.directory() {
        bits |= 0o20_0000;
    }
    if flags.nofollow() {
        bits |= 0o40_0000;
    }
    bits
}

fn decode_getattr(reply: &[u8]) -> F9Result<Stat> {
    let mut dec = WireDec::new(reply);
    let _valid = dec.u64()?;
    let qid = dec.qid()?;
    let mode = dec.u32()?;
    let uid_num = dec.u32()?;
    let gid_num = dec.u32()?;
    let nlink = dec.u64()?;
    let _rdev = dec.u64()?;
    let size = dec.u64()?;
    let _blksize = dec.u64()?;
    let _blocks = dec.u64()?;
    let atime_seconds = dec.u64()?;
    let atime_nanos = dec.u64()?;
    let mtime_seconds = dec.u64()?;
    let mtime_nanos = dec.u64()?;
    let ctime_seconds = dec.u64()?;
    let ctime_nanos = dec.u64()?;
    Ok(Stat {
        qid,
        name: String::new(),
        perm: mode & 0o7777,
        size,
        atime_sec: atime_seconds,
        atime_nsec: atime_nanos,
        mtime_sec: mtime_seconds,
        mtime_nsec: mtime_nanos,
        ctime_sec: ctime_seconds,
        ctime_nsec: ctime_nanos,
        nlink,
        uid_num,
        gid_num,
        uname: uid_num.to_string(),
        gname: gid_num.to_string(),
        muid: uid_num.to_string(),
        symlink_target: None,
    })
}

fn errno_to_error(ecode: u32) -> Error {
    match ecode {
        2 => Error::not_found("remote ENOENT"),
        5 => Error::io("remote EIO"),
        13 => Error::perm("remote EACCES"),
        17 => Error::exists("remote EEXIST"),
        18 => Error::new(Errno::Exdev, "remote EXDEV"),
        20 => Error::not_dir("remote ENOTDIR"),
        21 => Error::is_dir("remote EISDIR"),
        22 => Error::invalid("remote EINVAL"),
        28 => Error::new(Errno::Enospc, "remote ENOSPC"),
        30 => Error::read_only("remote EROFS"),
        36 => Error::invalid("remote ENAMETOOLONG"),
        38 => Error::unsupported("remote ENOSYS"),
        39 => Error::not_empty("remote ENOTEMPTY"),
        40 => Error::new(Errno::Eloop, "remote ELOOP"),
        other => Error::io(format!("remote 9P errno {other}")),
    }
}

struct WireEnc(Vec<u8>);

impl WireEnc {
    const fn new() -> Self {
        Self(Vec::new())
    }

    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }

    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }

    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }

    fn string(&mut self, s: &str) -> F9Result<()> {
        let len =
            u16::try_from(s.len()).map_err(|_| Error::invalid("9P string exceeds u16 length"))?;
        self.u16(len);
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }

    fn raw(&mut self, data: &[u8]) {
        self.0.extend_from_slice(data);
    }

    fn into_vec(self) -> Vec<u8> {
        self.0
    }
}

struct WireDec<'a>(&'a [u8]);

impl<'a> WireDec<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self(buf)
    }

    const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn take(&mut self, n: usize) -> F9Result<&'a [u8]> {
        let Some(head) = self.0.get(..n) else {
            return Err(Error::io("truncated 9P reply"));
        };
        self.0 = self.0.get(n..).unwrap_or(&[]);
        Ok(head)
    }

    fn u8(&mut self) -> F9Result<u8> {
        let b = self.take(1)?;
        Ok(*b.first().unwrap_or(&0))
    }

    fn u16(&mut self) -> F9Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([
            *b.first().unwrap_or(&0),
            *b.get(1).unwrap_or(&0),
        ]))
    }

    fn u32(&mut self) -> F9Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([
            *b.first().unwrap_or(&0),
            *b.get(1).unwrap_or(&0),
            *b.get(2).unwrap_or(&0),
            *b.get(3).unwrap_or(&0),
        ]))
    }

    fn u64(&mut self) -> F9Result<u64> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            *b.first().unwrap_or(&0),
            *b.get(1).unwrap_or(&0),
            *b.get(2).unwrap_or(&0),
            *b.get(3).unwrap_or(&0),
            *b.get(4).unwrap_or(&0),
            *b.get(5).unwrap_or(&0),
            *b.get(6).unwrap_or(&0),
            *b.get(7).unwrap_or(&0),
        ]))
    }

    fn qid(&mut self) -> F9Result<Qid> {
        let qtype = QType::from_bits(self.u8()?);
        let version = self.u32()?;
        let path = self.u64()?;
        Ok(Qid {
            qtype,
            version,
            path,
        })
    }

    fn string(&mut self) -> F9Result<String> {
        let len = usize::from(self.u16()?);
        let bytes = self.take(len)?;
        std::str::from_utf8(bytes)
            .map(ToOwned::to_owned)
            .map_err(|_| Error::io("invalid UTF-8 in 9P reply string"))
    }

    fn bytes_with_u32_len(&mut self) -> F9Result<&'a [u8]> {
        let len =
            usize::try_from(self.u32()?).map_err(|_| Error::io("9P reply byte length overflow"))?;
        self.take(len)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use false9::{BindOptions, Namespace, RamFs, SrvRegistry, eval_namespace_script};

    #[tokio::test]
    async fn proxy_9p_roundtrip_over_duplex_and_unix_srv_dialer() {
        let ram = RamFs::new("remote-ram");
        let (server_io, client_io) = tokio::io::duplex(262_144);
        let (s_read, s_write) = tokio::io::split(server_io);
        let ram_svc: Arc<dyn Service> = ram;
        let server_task = tokio::spawn(async move {
            let _ = crate::serve_stream(s_read, s_write, ram_svc, None).await;
        });

        let proxy = Proxy9pService::connect_stream(client_io, "").await.unwrap();
        let root = proxy.attach("", "alice", None).await.unwrap();
        root.mkdir("notes", 0o755).await.unwrap();

        let (dir_qids, dir_opt) = root.walk(&["notes".to_owned()]).await.unwrap();
        assert_eq!(dir_qids.len(), 1);
        let dir = dir_opt.unwrap();
        let file = dir.clone_fid().await.unwrap();
        file.create("hello.md", OpenFlags::read_write(), 0o644, 0, None)
            .await
            .unwrap();
        file.write(0, b"hello via proxy\n").await.unwrap();
        file.clunk().await.unwrap();

        let (_, read_fid_opt) = root
            .walk(&["notes".to_owned(), "hello.md".to_owned()])
            .await
            .unwrap();
        let rfid = read_fid_opt.unwrap();
        rfid.open(OpenFlags::read_only()).await.unwrap();
        assert_eq!(
            rfid.read(0, 1024).await.unwrap().as_ref(),
            b"hello via proxy\n"
        );
        let st = rfid.stat().await.unwrap();
        assert_eq!(st.size, 16);
        rfid.clunk().await.unwrap();

        dir.rename_at("hello.md", dir.as_ref(), "moved.md")
            .await
            .unwrap();
        let entries = dir.readdir().await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "moved.md");
        assert_eq!(entries[0].size, 16);

        dir.unlink_at("moved.md", false).await.unwrap();
        assert_eq!(dir.readdir().await.unwrap(), Vec::new());
        dir.clunk().await.unwrap();
        root.clunk().await.unwrap();

        let fs_info = proxy.statfs().await.unwrap();
        assert!(fs_info.bsize > 0);
        drop(proxy);
        server_task.abort();

        // Also test Proxy9pDialer via Unix socket + namespace(6) mount!
        #[cfg(unix)]
        {
            let sock =
                std::env::temp_dir().join(format!("false9-proxy-{}.sock", std::process::id()));
            let _ = std::fs::remove_file(&sock);
            let listener = tokio::net::UnixListener::bind(&sock).unwrap();
            let ram2: Arc<dyn Service> = RamFs::new("unix-ram");
            let r_attach = ram2.attach("", "u", None).await.unwrap();
            r_attach
                .create("ext.txt", OpenFlags::read_write(), 0o644, 0, None)
                .await
                .unwrap();
            r_attach.write(0, b"external-srv\n").await.unwrap();
            r_attach.clunk().await.unwrap();

            let srv_task = tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let (r, w) = stream.into_split();
                    let svc = Arc::clone(&ram2);
                    tokio::spawn(async move {
                        let _ = crate::serve_stream(r, w, svc, None).await;
                    });
                }
            });

            let ns = Namespace::new("dial-test");
            let srv = SrvRegistry::new();
            srv.set_dialer(Arc::new(Proxy9pDialer)).await;
            ns.bind("/srv", srv.service(), BindOptions::replace())
                .await
                .unwrap();

            let script = format!("srv ext unix:{}\nmount /srv/ext /ext\n", sock.display());
            eval_namespace_script(&ns, &srv, &script, &BTreeMap::new(), None)
                .await
                .unwrap();

            let ns_root = ns.attach("", "u", None).await.unwrap();
            let (_, ext_fid_opt) = ns_root
                .walk(&["ext".to_owned(), "ext.txt".to_owned()])
                .await
                .unwrap();
            let ext_fid = ext_fid_opt.unwrap();
            ext_fid.open(OpenFlags::read_only()).await.unwrap();
            assert_eq!(
                ext_fid.read(0, 256).await.unwrap().as_ref(),
                b"external-srv\n"
            );
            ext_fid.clunk().await.unwrap();
            ns_root.clunk().await.unwrap();

            srv_task.abort();
            let _ = std::fs::remove_file(&sock);
        }
    }
}
