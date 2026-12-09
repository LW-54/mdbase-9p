use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use bytes::Bytes;
use false9::{Error, Fid, OpenFlags, Qid, Service, is_valid_component};
use tokio::sync::{Mutex, Notify, RwLock};

use crate::wire::{
    AT_REMOVEDIR, DEFAULT_MSIZE, Dialect, MIN_MSIZE, NOFID, P9_LOCK_SUCCESS, P9_LOCK_TYPE_UNLCK,
    RCREATE, RLCREATE, RLOPEN, RMKDIR, ROPEN, RREAD, RREADDIR, RREMOVE, RSYMLINK, Request,
    RequestFrame, decode_request, encode_dirent_9p_l, encode_empty_ok, encode_rattach,
    encode_rerror, encode_rflush, encode_rgetattr, encode_rgetlock, encode_rlerror, encode_rlock,
    encode_ropen_or_create, encode_rqid, encode_rread_or_readdir, encode_rreadlink, encode_rstat,
    encode_rstatfs, encode_rversion, encode_rwalk, encode_rwrite,
};

#[async_trait]
pub trait FrameWriter: Send + Sync + 'static {
    async fn send_frame(&mut self, frame: Bytes) -> std::io::Result<()>;

    async fn close_unsupported(&mut self, _reason: &str) -> std::io::Result<()> {
        Ok(())
    }
}

struct CancelInner {
    cancelled: AtomicBool,
    notify: Notify,
}

#[derive(Clone)]
struct CancelToken {
    inner: Arc<CancelInner>,
}

impl CancelToken {
    fn new() -> Self {
        Self {
            inner: Arc::new(CancelInner {
                cancelled: AtomicBool::new(false),
                notify: Notify::new(),
            }),
        }
    }

    fn cancel(&self) {
        self.inner.cancelled.store(true, Ordering::Release);
        self.inner.notify.notify_waiters();
    }

    fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::Acquire)
    }

    fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    async fn cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        loop {
            let notified = self.inner.notify.notified();
            tokio::pin!(notified);
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}

struct Dir9pSnapshot {
    encoded: Vec<Bytes>,
    next_idx: usize,
    expected_offset: u64,
}

struct FidSlot {
    fid: Arc<dyn Fid>,
    open_flags: Mutex<Option<OpenFlags>>,
    parent: Mutex<Option<(Arc<dyn Fid>, String)>>,
    dir_9p_cache: Mutex<Option<Dir9pSnapshot>>,
}

impl FidSlot {
    fn new(fid: Arc<dyn Fid>, parent: Option<(Arc<dyn Fid>, String)>) -> Arc<Self> {
        Arc::new(Self {
            fid,
            open_flags: Mutex::new(None),
            parent: Mutex::new(parent),
            dir_9p_cache: Mutex::new(None),
        })
    }
}

struct ProtoState {
    dialect: Dialect,
    msize: u32,
}

/// Concurrent, dialect-negotiating 9P connection session (`9P2000` + `9P2000.L`) with
/// lock-free per-fid execution and strict race-free `Tflush` cancellation.
pub struct Session {
    service: Arc<dyn Service>,
    default_aname: Option<String>,
    proto: RwLock<ProtoState>,
    fids: RwLock<HashMap<u32, Arc<FidSlot>>>,
    in_flight: std::sync::Mutex<HashMap<u16, CancelToken>>,
    writer: Arc<Mutex<Box<dyn FrameWriter>>>,
}

impl Session {
    #[must_use]
    pub fn new(
        service: Arc<dyn Service>,
        writer: Box<dyn FrameWriter>,
        default_aname: Option<String>,
    ) -> Arc<Self> {
        Arc::new(Self {
            service,
            default_aname,
            proto: RwLock::new(ProtoState {
                dialect: Dialect::Unnegotiated,
                msize: DEFAULT_MSIZE,
            }),
            fids: RwLock::new(HashMap::new()),
            in_flight: std::sync::Mutex::new(HashMap::new()),
            writer: Arc::new(Mutex::new(writer)),
        })
    }

    pub async fn max_frame_size(&self) -> usize {
        let msize = self.proto.read().await.msize;
        usize::try_from(msize)
            .unwrap_or_else(|_| usize::try_from(DEFAULT_MSIZE).unwrap_or(1_048_576))
    }

    /// Shutdown cleanly: cancel in-flight tags and clunk remaining open fids.
    pub async fn shutdown(&self) {
        let tokens: Vec<CancelToken> = self
            .in_flight
            .lock()
            .map_or_else(|_| Vec::new(), |mut g| g.drain().map(|(_, t)| t).collect());
        for tok in tokens {
            tok.cancel();
        }
        let leftover: Vec<Arc<FidSlot>> = self.fids.write().await.drain().map(|(_, s)| s).collect();
        for slot in leftover {
            let _ = slot.fid.clunk().await;
        }
    }

    pub async fn close_unsupported(&self, reason: &str) {
        self.shutdown().await;
        let _ = self.writer.lock().await.close_unsupported(reason).await;
    }

    /// Process one complete incoming 9P request frame.
    ///
    /// Returns `Ok(true)` to continue the connection or `Ok(false)` if the transport write failed.
    ///
    /// # Errors
    /// Returns I/O error if sending an immediate protocol frame fails fatally.
    pub async fn dispatch_frame(self: &Arc<Self>, raw: Bytes) -> std::io::Result<bool> {
        let (dialect, msize) = {
            let g = self.proto.read().await;
            (g.dialect, g.msize)
        };
        let err_tag = match (raw.get(5), raw.get(6)) {
            (Some(&lo), Some(&hi)) => u16::from_le_bytes([lo, hi]),
            _ => crate::wire::NOTAG,
        };
        let req = match decode_request(raw, dialect) {
            Ok(r) => r,
            Err(wire_err) => {
                if dialect == Dialect::Unnegotiated {
                    self.close_unsupported("malformed frame before Tversion")
                        .await;
                    return Ok(false);
                }
                let decode_err = if dialect == Dialect::P9 && wire_err.0.starts_with("truncated") {
                    Error::io("malformed 9P frame")
                } else {
                    Error::invalid("")
                };
                let frame = encode_err(dialect, err_tag, &decode_err);
                self.writer.lock().await.send_frame(frame).await?;
                return Ok(true);
            }
        };

        let tag = req.tag;
        if let Request::Version { msize, version } = req.msg {
            if tag != crate::wire::NOTAG {
                let err_dialect = if version.starts_with("9P2000.L") {
                    Dialect::L
                } else {
                    dialect
                };
                let frame =
                    encode_err(err_dialect, tag, &Error::invalid("Tversion must use NOTAG"));
                self.writer.lock().await.send_frame(frame).await?;
                return Ok(true);
            }
            let reply = self.handle_version(tag, msize, &version).await;
            self.writer.lock().await.send_frame(reply).await?;
            return Ok(true);
        }

        if dialect == Dialect::Unnegotiated {
            if matches!(req.msg, Request::Attach { .. } | Request::Flush { .. })
                && tag != crate::wire::NOTAG
            {
                let frame = encode_rerror(tag, "Tversion must precede all requests");
                self.writer.lock().await.send_frame(frame).await?;
                return Ok(true);
            }
            self.close_unsupported("request before Tversion").await;
            return Ok(false);
        }

        if tag == crate::wire::NOTAG {
            let frame = encode_err(
                dialect,
                tag,
                &Error::invalid("NOTAG is reserved for Tversion"),
            );
            self.writer.lock().await.send_frame(frame).await?;
            return Ok(true);
        }

        if let Request::Flush { oldtag } = req.msg {
            return Ok(self.handle_flush(tag, oldtag));
        }

        self.spawn_in_flight(req, dialect, msize).await
    }

    async fn spawn_in_flight(
        self: &Arc<Self>,
        req: RequestFrame,
        dialect: Dialect,
        msize: u32,
    ) -> std::io::Result<bool> {
        let tag = req.tag;
        let token = CancelToken::new();
        let inserted = {
            let Ok(mut inflight) = self.in_flight.lock() else {
                return Ok(false);
            };
            match inflight.entry(tag) {
                Entry::Occupied(_) => false,
                Entry::Vacant(v) => {
                    v.insert(token.clone());
                    true
                }
            }
        };
        if !inserted {
            let frame = encode_err(
                dialect,
                tag,
                &Error::invalid("duplicate tag currently in flight"),
            );
            self.writer.lock().await.send_frame(frame).await?;
            return Ok(true);
        }

        let sess = Arc::clone(self);
        tokio::spawn(async move {
            let maybe_frame = tokio::select! {
                biased;
                () = token.cancelled() => None,
                frame = sess.handle_request(req, dialect, msize) => Some(frame),
            };
            if let Some(frame) = maybe_frame {
                let mut w = sess.writer.lock().await;
                sess.finish_inflight_tag(tag, &token);
                if !token.is_cancelled() {
                    let _ = w.send_frame(frame).await;
                }
                drop(w);
            } else {
                sess.finish_inflight_tag(tag, &token);
            }
        });

        Ok(true)
    }

    fn handle_flush(self: &Arc<Self>, tag: u16, oldtag: u16) -> bool {
        let flush_tok = CancelToken::new();
        {
            let Ok(mut inflight) = self.in_flight.lock() else {
                return false;
            };
            if let Some(ot) = inflight.get(&oldtag) {
                ot.cancel();
            }
            inflight.insert(tag, flush_tok.clone());
        }
        let sess = Arc::clone(self);
        tokio::spawn(async move {
            let mut w = sess.writer.lock().await;
            if let Ok(mut inflight) = sess.in_flight.lock() {
                inflight.remove(&oldtag);
                inflight.remove(&tag);
            }
            if !flush_tok.is_cancelled() {
                let _ = w.send_frame(encode_rflush(tag)).await;
            }
            drop(w);
        });
        true
    }

    fn finish_inflight_tag(&self, tag: u16, token: &CancelToken) {
        if let Ok(mut inflight) = self.in_flight.lock()
            && let Entry::Occupied(entry) = inflight.entry(tag)
            && entry.get().ptr_eq(token)
        {
            entry.remove();
        }
    }

    async fn handle_version(&self, tag: u16, client_msize: u32, version: &str) -> Bytes {
        self.shutdown().await;

        if client_msize < MIN_MSIZE {
            let mut g = self.proto.write().await;
            g.dialect = Dialect::Unnegotiated;
            g.msize = DEFAULT_MSIZE;
            drop(g);
            return encode_rerror(tag, "message size too small");
        }

        let negotiated_msize = client_msize.min(DEFAULT_MSIZE);
        let (dialect, reply_ver) = if version == "9P2000.L" || version.starts_with("9P2000.L") {
            (Dialect::L, "9P2000.L")
        } else if version == "9P2000"
            || version.starts_with("9P2000.")
            || version.starts_with("9P2000+")
        {
            (Dialect::P9, "9P2000")
        } else {
            let mut g = self.proto.write().await;
            g.dialect = Dialect::Unnegotiated;
            g.msize = negotiated_msize;
            drop(g);
            return encode_rversion(tag, negotiated_msize, "unknown");
        };

        let mut g = self.proto.write().await;
        g.dialect = dialect;
        g.msize = negotiated_msize;
        drop(g);
        encode_rversion(tag, negotiated_msize, reply_ver)
    }

    async fn handle_request(&self, req: RequestFrame, dialect: Dialect, msize: u32) -> Bytes {
        let tag = req.tag;
        match req.msg {
            Request::Version { .. } | Request::Flush { .. } => {
                encode_err(dialect, tag, &Error::invalid("unexpected control message"))
            }
            Request::Auth { .. } => encode_err(dialect, tag, &Error::not_implemented("")),
            Request::Attach {
                fid,
                afid,
                uname,
                aname,
                n_uname,
            } => {
                self.do_attach(dialect, tag, fid, afid, &uname, &aname, n_uname)
                    .await
            }
            Request::Walk {
                fid,
                newfid,
                wnames,
            } => self.do_walk(dialect, tag, fid, newfid, &wnames).await,
            Request::Open { fid, mode } => {
                if dialect != Dialect::P9 {
                    return encode_err(
                        dialect,
                        tag,
                        &Error::not_implemented("Topen requires 9P2000 dialect"),
                    );
                }
                self.do_open_9p(dialect, tag, msize, fid, mode).await
            }
            Request::Create {
                fid,
                name,
                perm,
                mode,
            } => {
                if dialect != Dialect::P9 {
                    return encode_err(
                        dialect,
                        tag,
                        &Error::not_implemented("Tcreate requires 9P2000 dialect"),
                    );
                }
                self.do_create_9p(dialect, tag, msize, fid, &name, perm, mode)
                    .await
            }
            Request::Read { fid, offset, count } => {
                self.do_read(dialect, tag, msize, fid, offset, count).await
            }
            Request::Write { fid, offset, data } => {
                self.do_write(dialect, tag, msize, fid, offset, &data).await
            }
            Request::Clunk { fid } => self.do_clunk(dialect, tag, fid).await,
            Request::Remove { fid } => self.do_remove(dialect, tag, fid).await,
            Request::Stat { fid } => {
                if dialect != Dialect::P9 {
                    return encode_err(
                        dialect,
                        tag,
                        &Error::not_implemented("Tstat requires 9P2000"),
                    );
                }
                self.do_stat(dialect, tag, fid).await
            }
            Request::Wstat { fid, changes } => {
                if dialect != Dialect::P9 {
                    return encode_err(
                        dialect,
                        tag,
                        &Error::not_implemented("Twstat requires 9P2000"),
                    );
                }
                self.do_wstat(dialect, tag, fid, &changes).await
            }
            other => self.handle_l_request(other, dialect, tag, msize).await,
        }
    }

    async fn handle_l_request(
        &self,
        msg: Request,
        dialect: Dialect,
        tag: u16,
        msize: u32,
    ) -> Bytes {
        match msg {
            Request::Lopen { fid, flags } => {
                if dialect != Dialect::L {
                    return encode_err(
                        dialect,
                        tag,
                        &Error::not_implemented("Tlopen requires 9P2000.L"),
                    );
                }
                self.do_lopen(dialect, tag, msize, fid, flags).await
            }
            Request::Lcreate {
                fid,
                name,
                flags,
                mode,
                ..
            } => {
                if dialect != Dialect::L {
                    return encode_err(
                        dialect,
                        tag,
                        &Error::not_implemented("Tlcreate requires 9P2000.L"),
                    );
                }
                self.do_lcreate(dialect, tag, msize, fid, &name, flags, mode)
                    .await
            }
            Request::Statfs { fid } => self.do_statfs(dialect, tag, fid).await,
            Request::Getattr { fid, .. } => self.do_getattr(dialect, tag, fid).await,
            Request::Setattr { fid, changes } => self.do_setattr(dialect, tag, fid, &changes).await,
            Request::Readdir { fid, offset, count } => {
                self.do_readdir(dialect, tag, msize, fid, offset, count)
                    .await
            }
            Request::Mkdir {
                dfid, name, mode, ..
            } => self.do_mkdir(dialect, tag, dfid, &name, mode).await,
            Request::Symlink {
                fid, name, symtgt, ..
            } => self.do_symlink(dialect, tag, fid, &name, &symtgt).await,
            Request::Readlink { fid } => self.do_readlink(dialect, tag, fid).await,
            Request::Rename { fid, dfid, name } => {
                self.do_rename(dialect, tag, fid, dfid, &name).await
            }
            Request::Renameat {
                olddirfid,
                oldname,
                newdirfid,
                newname,
            } => {
                self.do_renameat(dialect, tag, olddirfid, &oldname, newdirfid, &newname)
                    .await
            }
            Request::Unlinkat { dirfd, name, flags } => {
                self.do_unlinkat(dialect, tag, dirfd, &name, flags).await
            }
            Request::Fsync { fid } => self.do_fsync(dialect, tag, fid).await,
            Request::Lock { .. } => {
                if dialect == Dialect::L {
                    encode_rlock(tag, P9_LOCK_SUCCESS)
                } else {
                    encode_err(
                        dialect,
                        tag,
                        &Error::not_implemented("Tlock requires 9P2000.L"),
                    )
                }
            }
            Request::Getlock {
                start,
                length,
                proc_id,
                client_id,
                ..
            } => {
                if dialect == Dialect::L {
                    encode_rgetlock(tag, P9_LOCK_TYPE_UNLCK, start, length, proc_id, &client_id)
                } else {
                    encode_err(
                        dialect,
                        tag,
                        &Error::not_implemented("Tgetlock requires 9P2000.L"),
                    )
                }
            }
            Request::Mknod { .. }
            | Request::Link { .. }
            | Request::Xattrwalk { .. }
            | Request::Xattrcreate { .. } => {
                encode_err(dialect, tag, &Error::unsupported("operation not supported"))
            }
            _ => encode_err(dialect, tag, &Error::not_implemented("unknown message")),
        }
    }

    async fn get_fid(&self, fid: u32) -> Result<Arc<FidSlot>, Error> {
        if fid == NOFID {
            return Err(Error::bad_fid("NOFID cannot be referenced"));
        }
        self.fids
            .read()
            .await
            .get(&fid)
            .cloned()
            .ok_or_else(|| Error::bad_fid(format!("unknown fid {fid}")))
    }

    #[allow(clippy::too_many_arguments)]
    async fn do_attach(
        &self,
        dialect: Dialect,
        tag: u16,
        fid: u32,
        afid: u32,
        uname: &str,
        aname: &str,
        n_uname: Option<u32>,
    ) -> Bytes {
        if fid == NOFID {
            return encode_err(dialect, tag, &Error::bad_fid("cannot attach NOFID"));
        }
        if afid != NOFID {
            return encode_err(dialect, tag, &Error::not_implemented(""));
        }
        if self.fids.read().await.contains_key(&fid) {
            return encode_err(dialect, tag, &Error::exists("fid already in use"));
        }
        let eff_aname = if aname.is_empty() {
            self.default_aname.as_deref().unwrap_or("")
        } else {
            aname
        };
        match self.service.attach(eff_aname, uname, n_uname).await {
            Ok(root) => {
                let qid = root.qid();
                let mut fids = self.fids.write().await;
                if fids.contains_key(&fid) {
                    drop(fids);
                    let _ = root.clunk().await;
                    return encode_err(dialect, tag, &Error::exists("fid already in use"));
                }
                fids.insert(fid, FidSlot::new(root, None));
                drop(fids);
                encode_rattach(tag, qid)
            }
            Err(e) => encode_err(dialect, tag, &e),
        }
    }

    async fn do_walk(
        &self,
        dialect: Dialect,
        tag: u16,
        fid: u32,
        newfid: u32,
        wnames: &[String],
    ) -> Bytes {
        if newfid == NOFID {
            return encode_err(dialect, tag, &Error::bad_fid("cannot walk to NOFID"));
        }
        let slot = match self.get_fid(fid).await {
            Ok(s) => s,
            Err(e) => return encode_err(dialect, tag, &e),
        };
        if slot.open_flags.lock().await.is_some() {
            return encode_err(dialect, tag, &Error::invalid("cannot walk from open fid"));
        }
        if newfid != fid && self.fids.read().await.contains_key(&newfid) {
            return encode_err(dialect, tag, &Error::exists("newfid already in use"));
        }
        for w in wnames {
            if w.is_empty() || w.contains('/') || w.contains('\0') {
                return encode_err(dialect, tag, &Error::invalid("invalid walk component"));
            }
            if false9::f9str_to_bytes(w).len() > 255 {
                return encode_err(
                    dialect,
                    tag,
                    &Error::name_too_long("path component exceeds 255 bytes"),
                );
            }
        }

        let (qids, dest_opt) = match slot.fid.walk(wnames).await {
            Ok(res) => res,
            Err(e) => return encode_err(dialect, tag, &e),
        };

        if let Some(dest) = dest_opt {
            if qids.len() != wnames.len() {
                let _ = dest.clunk().await;
                return encode_rwalk(tag, &qids);
            }
            let parent_prov = if wnames.len() == 1
                && wnames.first().is_some_and(|w| w != "." && w != "..")
                && let Ok(parent_clone) = slot.fid.clone_fid().await
            {
                Some((parent_clone, wnames.first().cloned().unwrap_or_default()))
            } else if wnames.is_empty() {
                slot.parent.lock().await.clone()
            } else {
                None
            };

            let new_slot = FidSlot::new(dest, parent_prov);
            let old_replaced = {
                let mut fids = self.fids.write().await;
                if newfid == fid {
                    fids.insert(newfid, new_slot)
                } else {
                    match fids.entry(newfid) {
                        Entry::Occupied(_) => {
                            drop(fids);
                            return encode_err(
                                dialect,
                                tag,
                                &Error::exists("newfid already in use"),
                            );
                        }
                        Entry::Vacant(v) => {
                            v.insert(new_slot);
                            None
                        }
                    }
                }
            };
            if let Some(old) = old_replaced {
                let _ = old.fid.clunk().await;
            }
        }
        encode_rwalk(tag, &qids)
    }

    async fn do_open_9p(
        &self,
        dialect: Dialect,
        tag: u16,
        msize: u32,
        fid: u32,
        mode: u8,
    ) -> Bytes {
        let flags = match OpenFlags::from_9p(mode) {
            Ok(f) => f,
            Err(e) => return encode_err(dialect, tag, &e),
        };
        let slot = match self.get_fid(fid).await {
            Ok(s) => s,
            Err(e) => return encode_err(dialect, tag, &e),
        };
        let mut open_g = slot.open_flags.lock().await;
        if open_g.is_some() {
            return encode_err(dialect, tag, &Error::invalid("fid already open"));
        }
        let res = slot.fid.open(flags).await;
        match res {
            Ok((qid, hint)) => {
                *open_g = Some(flags);
                drop(open_g);
                let iounit = hint.min(msize.saturating_sub(24));
                encode_ropen_or_create(ROPEN, tag, qid, iounit)
            }
            Err(e) => {
                drop(open_g);
                encode_err(dialect, tag, &e)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn do_create_9p(
        &self,
        dialect: Dialect,
        tag: u16,
        msize: u32,
        fid: u32,
        name: &str,
        perm: u32,
        mode: u8,
    ) -> Bytes {
        if let Err(e) = validate_component(name) {
            return encode_err(dialect, tag, &e);
        }
        let flags = match OpenFlags::from_9p(mode) {
            Ok(f) => f,
            Err(e) => return encode_err(dialect, tag, &e),
        };
        let slot = match self.get_fid(fid).await {
            Ok(s) => s,
            Err(e) => return encode_err(dialect, tag, &e),
        };
        if !slot.fid.qid().qtype.is_dir() {
            return encode_err(dialect, tag, &Error::not_dir("fid is not a directory"));
        }
        let mut open_g = slot.open_flags.lock().await;
        if open_g.is_some() {
            return encode_err(dialect, tag, &Error::invalid("fid already open"));
        }
        let old_dir_clone = slot.fid.clone_fid().await.ok();
        let dm_bits = perm & 0xFC00_0000;
        let unix_perm = perm & 0o777;
        match slot.fid.create(name, flags, unix_perm, dm_bits, None).await {
            Ok((qid, hint)) => {
                *open_g = Some(flags);
                drop(open_g);
                if let Some(dir_fid) = old_dir_clone {
                    *slot.parent.lock().await = Some((dir_fid, name.to_owned()));
                }
                let iounit = hint.min(msize.saturating_sub(24));
                encode_ropen_or_create(RCREATE, tag, qid, iounit)
            }
            Err(e) => {
                drop(open_g);
                encode_err(dialect, tag, &e)
            }
        }
    }

    async fn do_lopen(
        &self,
        dialect: Dialect,
        tag: u16,
        msize: u32,
        fid: u32,
        raw_flags: u32,
    ) -> Bytes {
        let flags = OpenFlags::from_9p_l(raw_flags);
        let slot = match self.get_fid(fid).await {
            Ok(s) => s,
            Err(e) => return encode_err(dialect, tag, &e),
        };
        let mut open_g = slot.open_flags.lock().await;
        if open_g.is_some() {
            return encode_err(dialect, tag, &Error::invalid("fid already open"));
        }
        match slot.fid.open(flags).await {
            Ok((qid, hint)) => {
                *open_g = Some(flags);
                drop(open_g);
                let iounit = hint.min(msize.saturating_sub(24));
                encode_ropen_or_create(RLOPEN, tag, qid, iounit)
            }
            Err(e) => {
                drop(open_g);
                encode_err(dialect, tag, &e)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn do_lcreate(
        &self,
        dialect: Dialect,
        tag: u16,
        msize: u32,
        fid: u32,
        name: &str,
        raw_flags: u32,
        mode: u32,
    ) -> Bytes {
        if let Err(e) = validate_component(name) {
            return encode_err(dialect, tag, &e);
        }
        let flags = OpenFlags::from_9p_l(raw_flags);
        let slot = match self.get_fid(fid).await {
            Ok(s) => s,
            Err(e) => return encode_err(dialect, tag, &e),
        };
        if !slot.fid.qid().qtype.is_dir() {
            return encode_err(dialect, tag, &Error::not_dir("fid is not a directory"));
        }
        let mut open_g = slot.open_flags.lock().await;
        if open_g.is_some() {
            return encode_err(dialect, tag, &Error::invalid("fid already open"));
        }
        let old_dir_clone = slot.fid.clone_fid().await.ok();
        let unix_perm = mode & 0o7777;
        match slot.fid.create(name, flags, unix_perm, 0, None).await {
            Ok((qid, hint)) => {
                *open_g = Some(flags);
                drop(open_g);
                if let Some(dir_fid) = old_dir_clone {
                    *slot.parent.lock().await = Some((dir_fid, name.to_owned()));
                }
                let iounit = hint.min(msize.saturating_sub(24));
                encode_ropen_or_create(RLCREATE, tag, qid, iounit)
            }
            Err(e) => {
                drop(open_g);
                encode_err(dialect, tag, &e)
            }
        }
    }

    async fn do_read(
        &self,
        dialect: Dialect,
        tag: u16,
        msize: u32,
        fid: u32,
        offset: u64,
        count: u32,
    ) -> Bytes {
        let slot = match self.get_fid(fid).await {
            Ok(s) => s,
            Err(e) => return encode_err(dialect, tag, &e),
        };
        let open_flags = {
            let guard = slot.open_flags.lock().await;
            let opt = *guard;
            drop(guard);
            let Some(f) = opt else {
                return encode_err(dialect, tag, &Error::bad_fid("fid is not open"));
            };
            f
        };
        if !open_flags.can_read() {
            return encode_err(dialect, tag, &Error::bad_fid("fid not opened for reading"));
        }

        let max_count = count.min(msize.saturating_sub(11));
        if slot.fid.qid().qtype.is_dir() {
            if dialect == Dialect::L {
                return encode_err(
                    dialect,
                    tag,
                    &Error::is_dir("use Treaddir for 9P2000.L directories"),
                );
            }
            return self
                .do_read_dir_9p(dialect, tag, &slot, offset, max_count)
                .await;
        }

        match slot.fid.read(offset, max_count).await {
            Ok(data) => encode_rread_or_readdir(RREAD, tag, &data),
            Err(e) => encode_err(dialect, tag, &e),
        }
    }

    async fn do_read_dir_9p(
        &self,
        dialect: Dialect,
        tag: u16,
        slot: &FidSlot,
        offset: u64,
        max_count: u32,
    ) -> Bytes {
        let max_bytes = usize::try_from(max_count).unwrap_or(usize::MAX);
        let mut cache_g = slot.dir_9p_cache.lock().await;
        if offset == 0 {
            let entries = match slot.fid.readdir().await {
                Ok(v) => v,
                Err(e) => return encode_err(dialect, tag, &e),
            };
            let encoded = entries.iter().map(crate::wire::encode_stat_9p).collect();
            *cache_g = Some(Dir9pSnapshot {
                encoded,
                next_idx: 0,
                expected_offset: 0,
            });
        } else {
            let is_seq = cache_g
                .as_ref()
                .is_some_and(|c| c.expected_offset == offset);
            if !is_seq {
                drop(cache_g);
                return encode_err(
                    dialect,
                    tag,
                    &Error::invalid("non-sequential 9P directory read offset"),
                );
            }
        }

        let Some(snap) = cache_g.as_mut() else {
            drop(cache_g);
            return encode_rread_or_readdir(RREAD, tag, &[]);
        };
        let mut out = Vec::new();
        while let Some(entry) = snap.encoded.get(snap.next_idx) {
            if out.is_empty() && entry.len() > max_bytes {
                drop(cache_g);
                return encode_err(
                    dialect,
                    tag,
                    &Error::invalid("read count smaller than directory entry"),
                );
            }
            if out.len().saturating_add(entry.len()) > max_bytes {
                break;
            }
            out.extend_from_slice(entry);
            snap.next_idx = snap.next_idx.saturating_add(1);
        }
        snap.expected_offset = snap
            .expected_offset
            .saturating_add(u64::try_from(out.len()).unwrap_or(0));
        drop(cache_g);
        encode_rread_or_readdir(RREAD, tag, &out)
    }

    async fn do_write(
        &self,
        dialect: Dialect,
        tag: u16,
        msize: u32,
        fid: u32,
        offset: u64,
        data: &[u8],
    ) -> Bytes {
        let max_payload = usize::try_from(msize.saturating_sub(23)).unwrap_or(usize::MAX);
        if data.len() > max_payload {
            return encode_err(dialect, tag, &Error::invalid("Twrite exceeds msize"));
        }
        let slot = match self.get_fid(fid).await {
            Ok(s) => s,
            Err(e) => return encode_err(dialect, tag, &e),
        };
        let open_flags = {
            let guard = slot.open_flags.lock().await;
            let opt = *guard;
            drop(guard);
            let Some(f) = opt else {
                return encode_err(dialect, tag, &Error::bad_fid("fid is not open"));
            };
            f
        };
        if !open_flags.can_write() {
            return encode_err(dialect, tag, &Error::bad_fid("fid not opened for writing"));
        }
        match slot.fid.write(offset, data).await {
            Ok(n) => encode_rwrite(tag, n),
            Err(e) => encode_err(dialect, tag, &e),
        }
    }

    async fn do_clunk(&self, dialect: Dialect, tag: u16, fid: u32) -> Bytes {
        if fid == NOFID {
            return encode_err(dialect, tag, &Error::bad_fid("cannot clunk NOFID"));
        }
        let Some(slot) = self.fids.write().await.remove(&fid) else {
            return encode_err(dialect, tag, &Error::bad_fid(format!("unknown fid {fid}")));
        };
        match slot.fid.clunk().await {
            Ok(()) => encode_empty_ok(crate::wire::RCLUNK, tag),
            Err(e) => encode_err(dialect, tag, &e),
        }
    }

    async fn do_remove(&self, dialect: Dialect, tag: u16, fid: u32) -> Bytes {
        if fid == NOFID {
            return encode_err(dialect, tag, &Error::bad_fid("cannot remove NOFID"));
        }
        // `remove(5)`: Tremove ALWAYS clunks the fid even if remove fails.
        let Some(slot) = self.fids.write().await.remove(&fid) else {
            return encode_err(dialect, tag, &Error::bad_fid(format!("unknown fid {fid}")));
        };
        match slot.fid.remove().await {
            Ok(()) => encode_empty_ok(RREMOVE, tag),
            Err(e) => encode_err(dialect, tag, &e),
        }
    }

    async fn do_stat(&self, dialect: Dialect, tag: u16, fid: u32) -> Bytes {
        let slot = match self.get_fid(fid).await {
            Ok(s) => s,
            Err(e) => return encode_err(dialect, tag, &e),
        };
        match slot.fid.stat().await {
            Ok(st) => encode_rstat(tag, &st),
            Err(e) => encode_err(dialect, tag, &e),
        }
    }

    async fn do_wstat(
        &self,
        dialect: Dialect,
        tag: u16,
        fid: u32,
        changes: &false9::StatChanges,
    ) -> Bytes {
        if let Some(ref new_name) = changes.name
            && let Err(e) = validate_component(new_name)
        {
            return encode_err(dialect, tag, &e);
        }
        let slot = match self.get_fid(fid).await {
            Ok(s) => s,
            Err(e) => return encode_err(dialect, tag, &e),
        };
        match slot.fid.wstat(changes).await {
            Ok(()) => encode_empty_ok(crate::wire::RWSTAT, tag),
            Err(e) => encode_err(dialect, tag, &e),
        }
    }

    async fn do_statfs(&self, dialect: Dialect, tag: u16, fid: u32) -> Bytes {
        if self.get_fid(fid).await.is_err() {
            return encode_err(dialect, tag, &Error::bad_fid("unknown fid"));
        }
        match self.service.statfs().await {
            Ok(fs) => encode_rstatfs(tag, &fs),
            Err(e) => encode_err(dialect, tag, &e),
        }
    }

    async fn do_getattr(&self, dialect: Dialect, tag: u16, fid: u32) -> Bytes {
        let slot = match self.get_fid(fid).await {
            Ok(s) => s,
            Err(e) => return encode_err(dialect, tag, &e),
        };
        match slot.fid.stat().await {
            Ok(st) => encode_rgetattr(tag, &st),
            Err(e) => encode_err(dialect, tag, &e),
        }
    }

    async fn do_setattr(
        &self,
        dialect: Dialect,
        tag: u16,
        fid: u32,
        changes: &false9::StatChanges,
    ) -> Bytes {
        let slot = match self.get_fid(fid).await {
            Ok(s) => s,
            Err(e) => return encode_err(dialect, tag, &e),
        };
        match slot.fid.wstat(changes).await {
            Ok(()) => encode_empty_ok(crate::wire::RSETATTR, tag),
            Err(e) => encode_err(dialect, tag, &e),
        }
    }

    async fn do_readdir(
        &self,
        dialect: Dialect,
        tag: u16,
        msize: u32,
        fid: u32,
        offset: u64,
        count: u32,
    ) -> Bytes {
        let slot = match self.get_fid(fid).await {
            Ok(s) => s,
            Err(e) => return encode_err(dialect, tag, &e),
        };
        if slot.open_flags.lock().await.is_none() {
            return encode_err(dialect, tag, &Error::bad_fid("fid is not open"));
        }
        let max_bytes = usize::try_from(count.min(msize.saturating_sub(11))).unwrap_or(usize::MAX);
        let children = match slot.fid.readdir().await {
            Ok(c) => c,
            Err(e) => return encode_err(dialect, tag, &e),
        };

        let dot_qid = slot.fid.qid();
        let dotdot_qid = slot
            .parent
            .lock()
            .await
            .as_ref()
            .map_or(dot_qid, |(p, _)| p.qid());

        let mut entries: Vec<(Qid, String)> = Vec::with_capacity(children.len().saturating_add(2));
        entries.push((dot_qid, ".".to_owned()));
        entries.push((dotdot_qid, "..".to_owned()));
        for st in children {
            entries.push((st.qid, st.name));
        }

        let start_idx = usize::try_from(offset).unwrap_or(usize::MAX);
        let mut out = Vec::new();
        for (idx, (qid, name)) in entries.into_iter().enumerate().skip(start_idx) {
            let next_off = u64::try_from(idx.saturating_add(1)).unwrap_or(u64::MAX);
            let encoded = encode_dirent_9p_l(qid, next_off, &name);
            if out.len().saturating_add(encoded.len()) > max_bytes {
                if out.is_empty() {
                    return encode_err(
                        dialect,
                        tag,
                        &Error::invalid("readdir count smaller than directory entry"),
                    );
                }
                break;
            }
            out.extend_from_slice(&encoded);
        }
        encode_rread_or_readdir(RREADDIR, tag, &out)
    }

    async fn do_mkdir(
        &self,
        dialect: Dialect,
        tag: u16,
        dfid: u32,
        name: &str,
        mode: u32,
    ) -> Bytes {
        if let Err(e) = validate_component(name) {
            return encode_err(dialect, tag, &e);
        }
        let slot = match self.get_fid(dfid).await {
            Ok(s) => s,
            Err(e) => return encode_err(dialect, tag, &e),
        };
        if slot.open_flags.lock().await.is_some() {
            return encode_err(
                dialect,
                tag,
                &Error::invalid("directory fid is already open"),
            );
        }
        match slot.fid.mkdir(name, mode & 0o7777).await {
            Ok(qid) => encode_rqid(RMKDIR, tag, qid),
            Err(e) => encode_err(dialect, tag, &e),
        }
    }

    async fn do_symlink(
        &self,
        dialect: Dialect,
        tag: u16,
        fid: u32,
        name: &str,
        symtgt: &str,
    ) -> Bytes {
        if let Err(e) = validate_component(name) {
            return encode_err(dialect, tag, &e);
        }
        let slot = match self.get_fid(fid).await {
            Ok(s) => s,
            Err(e) => return encode_err(dialect, tag, &e),
        };
        if slot.open_flags.lock().await.is_some() {
            return encode_err(
                dialect,
                tag,
                &Error::invalid("directory fid is already open"),
            );
        }
        match slot.fid.symlink(name, symtgt).await {
            Ok(qid) => encode_rqid(RSYMLINK, tag, qid),
            Err(e) => encode_err(dialect, tag, &e),
        }
    }

    async fn do_readlink(&self, dialect: Dialect, tag: u16, fid: u32) -> Bytes {
        let slot = match self.get_fid(fid).await {
            Ok(s) => s,
            Err(e) => return encode_err(dialect, tag, &e),
        };
        match slot.fid.readlink().await {
            Ok(tgt) => encode_rreadlink(tag, &tgt),
            Err(e) => encode_err(dialect, tag, &e),
        }
    }

    async fn do_rename(
        &self,
        dialect: Dialect,
        tag: u16,
        fid: u32,
        dfid: u32,
        name: &str,
    ) -> Bytes {
        if let Err(e) = validate_component(name) {
            return encode_err(dialect, tag, &e);
        }
        let src_slot = match self.get_fid(fid).await {
            Ok(s) => s,
            Err(e) => return encode_err(dialect, tag, &e),
        };
        let dst_slot = match self.get_fid(dfid).await {
            Ok(s) => s,
            Err(e) => return encode_err(dialect, tag, &e),
        };
        let Some((old_parent, old_name)) = src_slot.parent.lock().await.clone() else {
            return encode_err(
                dialect,
                tag,
                &Error::unsupported("rename without single-step parent requires Trenameat"),
            );
        };
        match old_parent
            .rename_at(&old_name, dst_slot.fid.as_ref(), name)
            .await
        {
            Ok(()) => {
                if let Ok(new_parent_clone) = dst_slot.fid.clone_fid().await {
                    *src_slot.parent.lock().await = Some((new_parent_clone, name.to_owned()));
                }
                encode_empty_ok(crate::wire::RRENAME, tag)
            }
            Err(e) => encode_err(dialect, tag, &e),
        }
    }

    async fn do_renameat(
        &self,
        dialect: Dialect,
        tag: u16,
        olddirfid: u32,
        oldname: &str,
        newdirfid: u32,
        newname: &str,
    ) -> Bytes {
        if let Err(e) = validate_component(oldname).and_then(|()| validate_component(newname)) {
            return encode_err(dialect, tag, &e);
        }
        let old_slot = match self.get_fid(olddirfid).await {
            Ok(s) => s,
            Err(e) => return encode_err(dialect, tag, &e),
        };
        let new_slot = match self.get_fid(newdirfid).await {
            Ok(s) => s,
            Err(e) => return encode_err(dialect, tag, &e),
        };
        match old_slot
            .fid
            .rename_at(oldname, new_slot.fid.as_ref(), newname)
            .await
        {
            Ok(()) => encode_empty_ok(crate::wire::RRENAMEAT, tag),
            Err(e) => encode_err(dialect, tag, &e),
        }
    }

    async fn do_unlinkat(
        &self,
        dialect: Dialect,
        tag: u16,
        dirfd: u32,
        name: &str,
        flags: u32,
    ) -> Bytes {
        if let Err(e) = validate_component(name) {
            return encode_err(dialect, tag, &e);
        }
        let slot = match self.get_fid(dirfd).await {
            Ok(s) => s,
            Err(e) => return encode_err(dialect, tag, &e),
        };
        let is_dir = (flags & AT_REMOVEDIR) != 0;
        match slot.fid.unlink_at(name, is_dir).await {
            Ok(()) => encode_empty_ok(crate::wire::RUNLINKAT, tag),
            Err(e) => encode_err(dialect, tag, &e),
        }
    }

    async fn do_fsync(&self, dialect: Dialect, tag: u16, fid: u32) -> Bytes {
        let slot = match self.get_fid(fid).await {
            Ok(s) => s,
            Err(e) => return encode_err(dialect, tag, &e),
        };
        match slot.fid.fsync().await {
            Ok(()) => encode_empty_ok(crate::wire::RFSYNC, tag),
            Err(e) => encode_err(dialect, tag, &e),
        }
    }
}

fn validate_component(name: &str) -> Result<(), Error> {
    if !is_valid_component(name) {
        return Err(Error::invalid("invalid entry name"));
    }
    if false9::f9str_to_bytes(name).len() > 255 {
        return Err(Error::name_too_long("entry name exceeds 255 bytes"));
    }
    Ok(())
}

fn encode_err(dialect: Dialect, tag: u16, err: &Error) -> Bytes {
    match dialect {
        Dialect::L => encode_rlerror(tag, err.errno.code()),
        Dialect::P9 | Dialect::Unnegotiated => encode_rerror(tag, err.errno.default_message()),
    }
}
