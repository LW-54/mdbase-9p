//! Lock-free-per-fid, `TFlush`-cancellable 9P2000.L connection dispatcher over `rs9p` wire framing.
//!
//! Unlike `rs9p`'s built-in `srv::dispatch_once` (which holds a global `RwLock` read guard across
//! every async filesystem call, causing any blocking read such as `/ctl/events` to deadlock
//! subsequent `TWalk`/`TClunk` operations), this dispatcher clones the per-fid `Arc` and releases
//! the fid-table lock immediately before awaiting VFS operations, and aborts in-flight tags on
//! `TFlush`.

use std::collections::HashMap;
use std::io::Cursor;
use std::path::Path;
use std::sync::Arc;

use rs9p::error::errno;
use rs9p::serialize::{read_msg, write_msg};
use rs9p::{Error, FCall, Msg, MsgType, Result};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::{Mutex, RwLock};
use tokio::task::AbortHandle;

use crate::{FidSlot, Rs9pServer};

const MAX_P9_FRAME: usize = 4 * 1024 * 1024;

type FidTable = Arc<RwLock<HashMap<u32, Arc<FidSlot>>>>;
type InflightMap = Arc<Mutex<HashMap<u16, AbortHandle>>>;

pub async fn listen_tcp(server: Rs9pServer, addr: &str) -> Result<()> {
    let listener = TcpListener::bind(addr).await?;
    loop {
        let (stream, peer) = listener.accept().await?;
        let srv = server.clone();
        tokio::spawn(async move {
            tracing::debug!(%peer, "9P TCP client connected");
            if let Err(err) = serve_connection(srv, stream).await {
                tracing::debug!(%peer, error = %err, "9P TCP connection ended");
            }
        });
    }
}

pub async fn listen_unix(server: Rs9pServer, path: &Path) -> Result<()> {
    let listener = UnixListener::bind(path)?;
    loop {
        let (stream, _) = listener.accept().await?;
        let srv = server.clone();
        tokio::spawn(async move {
            tracing::debug!("9P Unix client connected");
            if let Err(err) = serve_connection(srv, stream).await {
                tracing::debug!(error = %err, "9P Unix connection ended");
            }
        });
    }
}

async fn serve_connection<S>(server: Rs9pServer, stream: S) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (mut reader, writer) = tokio::io::split(stream);
    let writer = Arc::new(Mutex::new(writer));
    let fids: FidTable = Arc::new(RwLock::new(HashMap::new()));
    let inflight: InflightMap = Arc::new(Mutex::new(HashMap::new()));
    let server = Arc::new(server);

    let loop_res: Result<()> = async {
        loop {
            let Some(msg) = read_frame(&mut reader).await? else {
                return Ok(());
            };
            let tag = msg.tag;

            if let FCall::TFlush { oldtag } = msg.body {
                let maybe_abort = inflight.lock().await.remove(&oldtag);
                if let Some(handle) = maybe_abort {
                    handle.abort();
                }
                send_reply(&writer, tag, FCall::RFlush).await?;
                continue;
            }

            let srv = server.clone();
            let fids_c = fids.clone();
            let writer_c = writer.clone();
            let inflight_c = inflight.clone();

            let mut inflight_guard = inflight.lock().await;
            let join = tokio::spawn(async move {
                let fcall = dispatch_fcall(&srv, &fids_c, msg.body)
                    .await
                    .unwrap_or_else(|e| {
                        tracing::debug!(tag, error = %e, "9P request returned error");
                        FCall::RlError {
                            ecode: error_to_ecode(&e),
                        }
                    });
                inflight_c.lock().await.remove(&tag);
                if MsgType::from(&fcall).is_r()
                    && let Err(e) = send_reply(&writer_c, tag, fcall).await
                {
                    tracing::debug!(tag, error = %e, "failed writing 9P reply");
                }
            });
            inflight_guard.insert(tag, join.abort_handle());
            drop(inflight_guard);
        }
    }
    .await;

    // Abort any remaining blocked requests (e.g. `/ctl/events` readers) on disconnect.
    let remaining: Vec<AbortHandle> = inflight.lock().await.drain().map(|(_, h)| h).collect();
    for handle in remaining {
        handle.abort();
    }

    loop_res
}

async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<Msg>> {
    let mut len_buf = [0_u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let total_len = usize::try_from(u32::from_le_bytes(len_buf))
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "9P length overflow"))?;
    if !(4..=MAX_P9_FRAME).contains(&total_len) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid 9P frame size {total_len}"),
        )
        .into());
    }
    let Some(payload_len) = total_len.checked_sub(4) else {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "short 9P frame").into());
    };
    let mut buf = vec![0_u8; payload_len];
    reader.read_exact(&mut buf).await?;
    let mut cursor = Cursor::new(buf);
    let msg = read_msg(&mut cursor)?;
    Ok(Some(msg))
}

async fn send_reply<W: AsyncWrite + Unpin>(
    writer: &Arc<Mutex<W>>,
    tag: u16,
    body: FCall,
) -> Result<()> {
    let msg = Msg { tag, body };
    let mut payload = Vec::with_capacity(256);
    write_msg(&mut payload, &msg)?;
    let total_len = u32::try_from(payload.len().saturating_add(4)).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "9P reply frame too large")
    })?;
    let mut guard = writer.lock().await;
    guard.write_all(&total_len.to_le_bytes()).await?;
    guard.write_all(&payload).await?;
    guard.flush().await?;
    drop(guard);
    Ok(())
}

async fn get_fid(fids: &FidTable, fid: u32) -> Result<Arc<FidSlot>> {
    fids.read()
        .await
        .get(&fid)
        .cloned()
        .ok_or(Error::No(errno::EBADF))
}

async fn dispatch_fcall(srv: &Rs9pServer, fids: &FidTable, body: FCall) -> Result<FCall> {
    match body {
        FCall::TVersion { msize, version } => Ok(Rs9pServer::handle_version(msize, &version)),
        FCall::TAttach { fid, aname, .. } => {
            let slot = Arc::new(FidSlot::default());
            let reply = srv.handle_attach(&slot, &aname).await?;
            fids.write().await.insert(fid, slot);
            Ok(reply)
        }
        FCall::TWalk {
            fid,
            newfid,
            wnames,
        } => {
            let src = get_fid(fids, fid).await?;
            if fid == newfid {
                return srv.handle_walk(&src, &src, true, &wnames).await;
            }
            let dst = Arc::new(FidSlot::default());
            let reply = srv.handle_walk(&src, &dst, false, &wnames).await?;
            if let FCall::RWalk { ref wqids } = reply
                && wqids.len() == wnames.len()
            {
                fids.write().await.insert(newfid, dst);
            }
            Ok(reply)
        }
        FCall::TGetAttr { fid, req_mask } => {
            let slot = get_fid(fids, fid).await?;
            srv.handle_getattr(&slot, req_mask).await
        }
        FCall::TSetAttr { fid, valid, stat } => {
            let slot = get_fid(fids, fid).await?;
            srv.handle_setattr(&slot, valid, &stat).await
        }
        FCall::TReadDir { fid, offset, count } => {
            let slot = get_fid(fids, fid).await?;
            srv.handle_readdir(&slot, offset, count).await
        }
        other => dispatch_file_op(srv, fids, other).await,
    }
}

async fn dispatch_file_op(srv: &Rs9pServer, fids: &FidTable, body: FCall) -> Result<FCall> {
    match body {
        FCall::TlOpen { fid, flags } => {
            let slot = get_fid(fids, fid).await?;
            srv.handle_lopen(&slot, flags).await
        }
        FCall::TlCreate {
            fid,
            name,
            flags,
            mode,
            ..
        } => {
            let slot = get_fid(fids, fid).await?;
            srv.handle_lcreate(&slot, &name, flags, mode).await
        }
        FCall::TMkDir {
            dfid, name, mode, ..
        } => {
            let slot = get_fid(fids, dfid).await?;
            srv.handle_mkdir(&slot, &name, mode).await
        }
        FCall::TRead { fid, offset, count } => {
            let slot = get_fid(fids, fid).await?;
            srv.handle_read(&slot, offset, count).await
        }
        FCall::TWrite { fid, offset, data } => {
            let slot = get_fid(fids, fid).await?;
            srv.handle_write(&slot, offset, &data).await
        }
        FCall::TFSync { fid } => {
            let slot = get_fid(fids, fid).await?;
            srv.handle_fsync(&slot).await
        }
        FCall::TRename { fid, dfid, name } => {
            let src = get_fid(fids, fid).await?;
            let dst_dir = get_fid(fids, dfid).await?;
            srv.handle_rename(&src, &dst_dir, &name).await
        }
        FCall::TRenameAt {
            olddirfid,
            oldname,
            newdirfid,
            newname,
        } => {
            let old_dir = get_fid(fids, olddirfid).await?;
            let new_dir = get_fid(fids, newdirfid).await?;
            srv.handle_renameat(&old_dir, &oldname, &new_dir, &newname)
                .await
        }
        FCall::TUnlinkAt { dirfd, name, flags } => {
            let dir = get_fid(fids, dirfd).await?;
            srv.handle_unlinkat(&dir, &name, flags).await
        }
        FCall::TRemove { fid } => {
            let slot = fids
                .write()
                .await
                .remove(&fid)
                .ok_or(Error::No(errno::EBADF))?;
            srv.handle_remove(&slot).await
        }
        FCall::TClunk { fid } => {
            let slot = fids
                .write()
                .await
                .remove(&fid)
                .ok_or(Error::No(errno::EBADF))?;
            srv.handle_clunk(&slot).await
        }
        FCall::TStatFs { fid } => {
            let _slot = get_fid(fids, fid).await?;
            srv.handle_statfs().await
        }
        _ => Err(Error::No(errno::EOPNOTSUPP)),
    }
}

fn error_to_ecode(err: &Error) -> u32 {
    let raw = std::io::Error::from(err.errno())
        .raw_os_error()
        .unwrap_or(5);
    u32::try_from(raw).unwrap_or(5)
}
