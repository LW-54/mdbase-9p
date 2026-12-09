use std::io;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use false9::{BindOptions, Namespace, OpenFlags, RamFs, Service, StatChanges, TimeChange};
use false9_9p::wire::{
    Dialect, NONUNAME, P9_SETATTR_MODE, P9_SETATTR_SIZE, P9_STATS_BASIC, RATTACH, RCLUNK, RCREATE,
    RERROR, RFLUSH, RFSYNC, RGETATTR, RLCREATE, RLERROR, RLOPEN, RMKDIR, ROPEN, RREAD, RREADDIR,
    RREADLINK, RREMOVE, RRENAMEAT, RSETATTR, RSTAT, RSTATFS, RSYMLINK, RUNLINKAT, RVERSION, RWALK,
    RWRITE, RWSTAT, Request, RequestFrame, TATTACH, TCLUNK, TCREATE, TFLUSH, TFSYNC, TGETATTR,
    TGETLOCK, TLCREATE, TLINK, TLOCK, TLOPEN, TMKDIR, TMKNOD, TOPEN, TREAD, TREADDIR, TREADLINK,
    TREMOVE, TRENAME, TRENAMEAT, TSETATTR, TSTAT, TSTATFS, TSYMLINK, TUNLINKAT, TVERSION, TWALK,
    TWRITE, TWSTAT, TXATTRCREATE, TXATTRWALK, decode_request,
};
use false9_9p::{serve_stream, serve_ws_with_listener};
use futures_util::{SinkExt as _, StreamExt as _};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

fn put_str(buf: &mut BytesMut, s: &str) {
    let len = u16::try_from(s.len()).unwrap_or(u16::MAX);
    buf.put_u16_le(len);
    buf.put_slice(s.as_bytes());
}

fn get_str(buf: &mut Bytes) -> io::Result<String> {
    let len = usize::from(buf.get_u16_le());
    if buf.remaining() < len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated p9 string",
        ));
    }
    let bytes = buf.copy_to_bytes(len);
    String::from_utf8(bytes.to_vec()).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn build_frame(ty: u8, tag: u16, body: impl FnOnce(&mut BytesMut)) -> Bytes {
    let mut payload = BytesMut::new();
    payload.put_u32_le(0);
    payload.put_u8(ty);
    payload.put_u16_le(tag);
    body(&mut payload);
    let total = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    let mut out = payload;
    if let Some(hdr) = out.get_mut(0..4) {
        hdr.copy_from_slice(&total.to_le_bytes());
    }
    out.freeze()
}

async fn rpc<S>(
    stream: &mut S,
    ty: u8,
    tag: u16,
    body: impl FnOnce(&mut BytesMut),
) -> io::Result<(u8, u16, Bytes)>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let frame = build_frame(ty, tag, body);
    stream.write_all(&frame).await?;
    stream.flush().await?;
    read_reply(stream).await
}

async fn read_reply<R>(stream: &mut R) -> io::Result<(u8, u16, Bytes)>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let len = stream.read_u32_le().await?;
    let rem = usize::try_from(len.saturating_sub(4))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut data = vec![0u8; rem];
    stream.read_exact(&mut data).await?;
    let mut b = Bytes::from(data);
    let rty = b.get_u8();
    let rtag = b.get_u16_le();
    if rty == RERROR || rty == RLERROR {
        return Err(io::Error::other(format!("9p error reply type {rty}")));
    }
    Ok((rty, rtag, b))
}

async fn setup_9p2000_client(
    stream: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
) -> io::Result<()> {
    let (rty, _, mut b) = rpc(stream, TVERSION, 0xFFFF, |p| {
        p.put_u32_le(65_536);
        put_str(p, "9P2000");
    })
    .await?;
    assert_eq!(rty, RVERSION);
    let _msize = b.get_u32_le();
    assert_eq!(get_str(&mut b)?, "9P2000");
    let (rty, _, _) = rpc(stream, TATTACH, 1, |p| {
        p.put_u32_le(1);
        p.put_u32_le(0xFFFF_FFFF);
        put_str(p, "glenda");
        put_str(p, "");
    })
    .await?;
    assert_eq!(rty, RATTACH);
    Ok(())
}

async fn setup_9p2000l_client(
    stream: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
) -> io::Result<()> {
    let (rty, _, mut b) = rpc(stream, TVERSION, 0xFFFF, |p| {
        p.put_u32_le(65_536);
        put_str(p, "9P2000.L");
    })
    .await?;
    assert_eq!(rty, RVERSION);
    let _ = b.get_u32_le();
    assert_eq!(get_str(&mut b)?, "9P2000.L");
    let (rty, _, _) = rpc(stream, TATTACH, 1, |p| {
        p.put_u32_le(1);
        p.put_u32_le(0xFFFF_FFFF);
        put_str(p, "user");
        put_str(p, "");
        p.put_u32_le(NONUNAME);
    })
    .await?;
    assert_eq!(rty, RATTACH);
    Ok(())
}

#[tokio::test]
async fn p9_2000_create_write_stat_and_read() {
    let ram = RamFs::new("p9-2000-rw");
    let svc: Arc<dyn Service> = ram;
    let (mut client, server) = tokio::io::duplex(65_536);
    let (sr, sw) = tokio::io::split(server);
    let srv_task = tokio::spawn(serve_stream(sr, sw, svc, None));

    setup_9p2000_client(&mut client).await.unwrap();

    assert_eq!(
        rpc(&mut client, TWALK, 2, |p| {
            p.put_u32_le(1);
            p.put_u32_le(2);
            p.put_u16_le(0);
        })
        .await
        .unwrap()
        .0,
        RWALK
    );
    assert_eq!(
        rpc(&mut client, TCREATE, 3, |p| {
            p.put_u32_le(2);
            put_str(p, "hello.txt");
            p.put_u32_le(0o644);
            p.put_u8(2);
        })
        .await
        .unwrap()
        .0,
        RCREATE
    );
    let (rty, _, mut b) = rpc(&mut client, TWRITE, 4, |p| {
        p.put_u32_le(2);
        p.put_u64_le(0);
        p.put_u32_le(5);
        p.put_slice(b"world");
    })
    .await
    .unwrap();
    assert_eq!(rty, RWRITE);
    assert_eq!(b.get_u32_le(), 5);
    assert_eq!(
        rpc(&mut client, TCLUNK, 5, |p| p.put_u32_le(2))
            .await
            .unwrap()
            .0,
        RCLUNK
    );

    assert_eq!(
        rpc(&mut client, TWALK, 6, |p| {
            p.put_u32_le(1);
            p.put_u32_le(3);
            p.put_u16_le(1);
            put_str(p, "hello.txt");
        })
        .await
        .unwrap()
        .0,
        RWALK
    );
    let (rty, _, stat_b) = rpc(&mut client, TSTAT, 7, |p| p.put_u32_le(3))
        .await
        .unwrap();
    assert_eq!(rty, RSTAT);
    assert!(stat_b.remaining() > 16);
    assert_eq!(
        rpc(&mut client, TOPEN, 8, |p| {
            p.put_u32_le(3);
            p.put_u8(0);
        })
        .await
        .unwrap()
        .0,
        ROPEN
    );
    let (rty, _, mut b) = rpc(&mut client, TREAD, 9, |p| {
        p.put_u32_le(3);
        p.put_u64_le(0);
        p.put_u32_le(64);
    })
    .await
    .unwrap();
    assert_eq!(rty, RREAD);
    let n = usize::try_from(b.get_u32_le()).unwrap();
    assert_eq!(b.copy_to_bytes(n).as_ref(), b"world");

    drop(client);
    srv_task.abort();
}

#[tokio::test]
async fn p9_2000_wstat_rename_readdir_and_remove() {
    let ram = RamFs::new("p9-2000-wstat");
    let root = ram.attach("", "u", None).await.unwrap();
    root.create("hello.txt", false9::OpenFlags::read_write(), 0o644, 0, None)
        .await
        .unwrap();
    root.write(0, b"world").await.unwrap();
    root.clunk().await.unwrap();

    let svc: Arc<dyn Service> = ram;
    let (mut client, server) = tokio::io::duplex(65_536);
    let (sr, sw) = tokio::io::split(server);
    let srv_task = tokio::spawn(serve_stream(sr, sw, svc, None));

    setup_9p2000_client(&mut client).await.unwrap();

    rpc(&mut client, TWALK, 6, |p| {
        p.put_u32_le(1);
        p.put_u32_le(3);
        p.put_u16_le(1);
        put_str(p, "hello.txt");
    })
    .await
    .unwrap();

    let (rty, _, _) = rpc(&mut client, TWSTAT, 10, |p| {
        p.put_u32_le(3);
        let mut st = BytesMut::new();
        st.put_u16_le(0);
        st.put_u16_le(0xFFFF);
        st.put_u32_le(0xFFFF_FFFF);
        st.put_u8(0xFF);
        st.put_u32_le(0xFFFF_FFFF);
        st.put_u64_le(0xFFFF_FFFF_FFFF_FFFF);
        st.put_u32_le(0xFFFF_FFFF);
        st.put_u32_le(0xFFFF_FFFF);
        st.put_u32_le(0xFFFF_FFFF);
        st.put_u64_le(0xFFFF_FFFF_FFFF_FFFF);
        put_str(&mut st, "renamed.txt");
        put_str(&mut st, "");
        put_str(&mut st, "");
        put_str(&mut st, "");
        let st_body_len = u16::try_from(st.len().saturating_sub(2)).unwrap_or(0);
        if let Some(hdr) = st.get_mut(0..2) {
            hdr.copy_from_slice(&st_body_len.to_le_bytes());
        }
        p.put_u16_le(u16::try_from(st.len()).unwrap_or(0));
        p.put_slice(&st);
    })
    .await
    .unwrap();
    assert_eq!(rty, RWSTAT);

    rpc(&mut client, TWALK, 11, |p| {
        p.put_u32_le(1);
        p.put_u32_le(4);
        p.put_u16_le(0);
    })
    .await
    .unwrap();
    rpc(&mut client, TOPEN, 12, |p| {
        p.put_u32_le(4);
        p.put_u8(0);
    })
    .await
    .unwrap();
    let (rty, _, mut b) = rpc(&mut client, TREAD, 13, |p| {
        p.put_u32_le(4);
        p.put_u64_le(0);
        p.put_u32_le(4096);
    })
    .await
    .unwrap();
    assert_eq!(rty, RREAD);
    let dir_bytes_len = usize::try_from(b.get_u32_le()).unwrap();
    let dir_bytes = b.copy_to_bytes(dir_bytes_len);
    assert!(String::from_utf8_lossy(&dir_bytes).contains("renamed.txt"));
    assert_eq!(
        rpc(&mut client, TREMOVE, 14, |p| p.put_u32_le(3))
            .await
            .unwrap()
            .0,
        RREMOVE
    );

    drop(client);
    srv_task.abort();
}

#[tokio::test]
async fn p9_2000l_statfs_mkdir_lcreate_fsync_and_setattr() {
    let ram = RamFs::new("p9-2000l-attr");
    let svc: Arc<dyn Service> = ram;
    let (mut client, server) = tokio::io::duplex(65_536);
    let (sr, sw) = tokio::io::split(server);
    let srv_task = tokio::spawn(serve_stream(sr, sw, svc, None));

    setup_9p2000l_client(&mut client).await.unwrap();

    assert_eq!(
        rpc(&mut client, TSTATFS, 2, |p| p.put_u32_le(1))
            .await
            .unwrap()
            .0,
        RSTATFS
    );
    assert_eq!(
        rpc(&mut client, TMKDIR, 3, |p| {
            p.put_u32_le(1);
            put_str(p, "dir_a");
            p.put_u32_le(0o755);
            p.put_u32_le(1000);
        })
        .await
        .unwrap()
        .0,
        RMKDIR
    );
    rpc(&mut client, TWALK, 4, |p| {
        p.put_u32_le(1);
        p.put_u32_le(2);
        p.put_u16_le(1);
        put_str(p, "dir_a");
    })
    .await
    .unwrap();
    assert_eq!(
        rpc(&mut client, TLCREATE, 5, |p| {
            p.put_u32_le(2);
            put_str(p, "a.txt");
            p.put_u32_le(2);
            p.put_u32_le(0o644);
            p.put_u32_le(1000);
        })
        .await
        .unwrap()
        .0,
        RLCREATE
    );
    rpc(&mut client, TWRITE, 6, |p| {
        p.put_u32_le(2);
        p.put_u64_le(0);
        p.put_u32_le(6);
        p.put_slice(b"abcdef");
    })
    .await
    .unwrap();
    assert_eq!(
        rpc(&mut client, TFSYNC, 7, |p| {
            p.put_u32_le(2);
            p.put_u32_le(0);
        })
        .await
        .unwrap()
        .0,
        RFSYNC
    );
    assert_eq!(
        rpc(&mut client, TFSYNC, 8, |p| {
            p.put_u32_le(2);
            p.put_u32_le(1);
        })
        .await
        .unwrap()
        .0,
        RFSYNC
    );
    assert_eq!(
        rpc(&mut client, TSETATTR, 8, |p| {
            p.put_u32_le(2);
            p.put_u32_le(P9_SETATTR_SIZE);
            p.put_u32_le(0);
            p.put_u32_le(0);
            p.put_u32_le(0);
            p.put_u64_le(2);
            p.put_u64_le(0);
            p.put_u64_le(0);
            p.put_u64_le(0);
            p.put_u64_le(0);
        })
        .await
        .unwrap()
        .0,
        RSETATTR
    );
    rpc(&mut client, TCLUNK, 9, |p| p.put_u32_le(2))
        .await
        .unwrap();

    drop(client);
    srv_task.abort();
}

#[tokio::test]
async fn p9_2000l_fsync_accepts_linux_15_byte_and_legacy_11_byte() {
    let ram = RamFs::new("p9-2000l-fsync-variants");
    let root = ram.attach("", "u", None).await.unwrap();
    root.create("note.md", OpenFlags::read_write(), 0o644, 0, None)
        .await
        .unwrap();
    root.clunk().await.unwrap();

    let svc: Arc<dyn Service> = ram;
    let (mut client, server) = tokio::io::duplex(65_536);
    let (sr, sw) = tokio::io::split(server);
    let srv_task = tokio::spawn(serve_stream(sr, sw, svc, None));
    setup_9p2000l_client(&mut client).await.unwrap();

    assert_eq!(
        rpc(&mut client, TWALK, 1, |p| {
            p.put_u32_le(1);
            p.put_u32_le(2);
            p.put_u16_le(1);
            put_str(p, "note.md");
        })
        .await
        .unwrap()
        .0,
        RWALK
    );
    assert_eq!(
        rpc(&mut client, TLOPEN, 2, |p| {
            p.put_u32_le(2);
            p.put_u32_le(2);
        })
        .await
        .unwrap()
        .0,
        RLOPEN
    );
    for (tag, datasync) in [(3, 0_u32), (4, 1_u32)] {
        assert_eq!(
            rpc(&mut client, TFSYNC, tag, |p| {
                p.put_u32_le(2);
                p.put_u32_le(datasync);
            })
            .await
            .unwrap()
            .0,
            RFSYNC
        );
    }
    assert_eq!(
        rpc(&mut client, TFSYNC, 5, |p| p.put_u32_le(2))
            .await
            .unwrap()
            .0,
        RFSYNC
    );
    let bad_fsync = rpc(&mut client, TFSYNC, 6, |p| {
        p.put_u32_le(2);
        p.put_u32_le(0);
        p.put_u32_le(0);
    })
    .await;
    assert!(
        bad_fsync
            .as_ref()
            .is_err_and(|e| e.to_string().contains(&format!("type {RLERROR}"))),
        "expected RLERROR for 19-byte Tfsync, got {bad_fsync:?}"
    );
    assert_eq!(
        rpc(&mut client, TCLUNK, 7, |p| p.put_u32_le(2))
            .await
            .unwrap()
            .0,
        RCLUNK
    );

    drop(client);
    srv_task.abort();
}

#[tokio::test]
async fn p9_2000l_getattr_lopen_and_readdir() {
    let ram = RamFs::new("p9-2000l-readdir");
    let root = ram.attach("", "u", None).await.unwrap();
    root.mkdir("dir_a", 0o755).await.unwrap();
    let (_, dir_opt) = root.walk(&["dir_a".to_owned()]).await.unwrap();
    let dir = dir_opt.unwrap();
    dir.create("a.txt", false9::OpenFlags::read_write(), 0o644, 0, None)
        .await
        .unwrap();
    dir.write(0, b"ab").await.unwrap();
    dir.clunk().await.unwrap();
    root.clunk().await.unwrap();

    let svc: Arc<dyn Service> = ram;
    let (mut client, server) = tokio::io::duplex(65_536);
    let (sr, sw) = tokio::io::split(server);
    let srv_task = tokio::spawn(serve_stream(sr, sw, svc, None));

    setup_9p2000l_client(&mut client).await.unwrap();

    rpc(&mut client, TWALK, 10, |p| {
        p.put_u32_le(1);
        p.put_u32_le(3);
        p.put_u16_le(2);
        put_str(p, "dir_a");
        put_str(p, "a.txt");
    })
    .await
    .unwrap();
    let (rty, _, mut b) = rpc(&mut client, TGETATTR, 11, |p| {
        p.put_u32_le(3);
        p.put_u64_le(P9_STATS_BASIC);
    })
    .await
    .unwrap();
    assert_eq!(rty, RGETATTR);
    let _valid = b.get_u64_le();
    b.advance(33); // qid(13) + mode(4) + uid(4) + gid(4) + nlink(8)
    let _rdev = b.get_u64_le();
    assert_eq!(b.get_u64_le(), 2);
    assert_eq!(
        rpc(&mut client, TLOPEN, 12, |p| {
            p.put_u32_le(3);
            p.put_u32_le(0);
        })
        .await
        .unwrap()
        .0,
        RLOPEN
    );
    rpc(&mut client, TCLUNK, 13, |p| p.put_u32_le(3))
        .await
        .unwrap();

    rpc(&mut client, TWALK, 20, |p| {
        p.put_u32_le(1);
        p.put_u32_le(5);
        p.put_u16_le(0);
    })
    .await
    .unwrap();
    rpc(&mut client, TLOPEN, 21, |p| {
        p.put_u32_le(5);
        p.put_u32_le(0);
    })
    .await
    .unwrap();
    let (rty, _, mut b) = rpc(&mut client, TREADDIR, 22, |p| {
        p.put_u32_le(5);
        p.put_u64_le(0);
        p.put_u32_le(4096);
    })
    .await
    .unwrap();
    assert_eq!(rty, RREADDIR);
    assert_ne!(b.get_u32_le(), 0);
    let tiny_req = build_frame(TREADDIR, 23, |p| {
        p.put_u32_le(5);
        p.put_u64_le(0);
        p.put_u32_le(16);
    });
    client.write_all(&tiny_req).await.unwrap();
    client.flush().await.unwrap();
    let tiny_len = client.read_u32_le().await.unwrap();
    let mut tiny_buf = vec![0u8; usize::try_from(tiny_len.saturating_sub(4)).unwrap()];
    client.read_exact(&mut tiny_buf).await.unwrap();
    let mut tiny_b = Bytes::from(tiny_buf);
    assert_eq!(tiny_b.get_u8(), RLERROR);
    assert_eq!(tiny_b.get_u16_le(), 23);
    assert_eq!(tiny_b.get_u32_le(), 22);
    let (eof_rty, _, mut eof_b) = rpc(&mut client, TREADDIR, 24, |p| {
        p.put_u32_le(5);
        p.put_u64_le(999);
        p.put_u32_le(16);
    })
    .await
    .unwrap();
    assert_eq!(eof_rty, RREADDIR);
    assert_eq!(eof_b.get_u32_le(), 0);
    rpc(&mut client, TCLUNK, 25, |p| p.put_u32_le(5))
        .await
        .unwrap();

    drop(client);
    srv_task.abort();
}

#[tokio::test]
async fn p9_2000l_symlink_readlink_renameat_and_unlinkat() {
    let ram = RamFs::new("p9-2000l-links");
    let svc: Arc<dyn Service> = ram;
    let (mut client, server) = tokio::io::duplex(65_536);
    let (sr, sw) = tokio::io::split(server);
    let srv_task = tokio::spawn(serve_stream(sr, sw, svc, None));

    setup_9p2000l_client(&mut client).await.unwrap();

    assert_eq!(
        rpc(&mut client, TSYMLINK, 14, |p| {
            p.put_u32_le(1);
            put_str(p, "s.lnk");
            put_str(p, "dir_a/a.txt");
            p.put_u32_le(1000);
        })
        .await
        .unwrap()
        .0,
        RSYMLINK
    );
    rpc(&mut client, TWALK, 15, |p| {
        p.put_u32_le(1);
        p.put_u32_le(4);
        p.put_u16_le(1);
        put_str(p, "s.lnk");
    })
    .await
    .unwrap();
    let (rty, _, mut b) = rpc(&mut client, TREADLINK, 16, |p| p.put_u32_le(4))
        .await
        .unwrap();
    assert_eq!(rty, RREADLINK);
    assert_eq!(get_str(&mut b).unwrap(), "dir_a/a.txt");
    rpc(&mut client, TCLUNK, 17, |p| p.put_u32_le(4))
        .await
        .unwrap();
    assert_eq!(
        rpc(&mut client, TRENAMEAT, 18, |p| {
            p.put_u32_le(1);
            put_str(p, "s.lnk");
            p.put_u32_le(1);
            put_str(p, "s2.lnk");
        })
        .await
        .unwrap()
        .0,
        RRENAMEAT
    );
    assert_eq!(
        rpc(&mut client, TUNLINKAT, 19, |p| {
            p.put_u32_le(1);
            put_str(p, "s2.lnk");
            p.put_u32_le(0);
        })
        .await
        .unwrap()
        .0,
        RUNLINKAT
    );

    drop(client);
    srv_task.abort();
}

#[tokio::test]
async fn tflush_cancels_inflight_events_read_and_frees_tag() {
    let ram = RamFs::new("p9-flush");
    let svc: Arc<dyn Service> = ram;
    let (mut client, server) = tokio::io::duplex(65_536);
    let (sr, sw) = tokio::io::split(server);
    let srv_task = tokio::spawn(serve_stream(sr, sw, svc, None));

    setup_9p2000l_client(&mut client).await.unwrap();

    rpc(&mut client, TWALK, 24, |p| {
        p.put_u32_le(1);
        p.put_u32_le(6);
        p.put_u16_le(2);
        put_str(p, ".fs");
        put_str(p, "events");
    })
    .await
    .unwrap();
    rpc(&mut client, TLOPEN, 25, |p| {
        p.put_u32_le(6);
        p.put_u32_le(0);
    })
    .await
    .unwrap();
    rpc(&mut client, TREAD, 26, |p| {
        p.put_u32_le(6);
        p.put_u64_le(0);
        p.put_u32_le(256);
    })
    .await
    .unwrap();

    let blocking_read = build_frame(TREAD, 42, |p| {
        p.put_u32_le(6);
        p.put_u64_le(0);
        p.put_u32_le(256);
    });
    client.write_all(&blocking_read).await.unwrap();
    client.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;

    let flush_req = build_frame(TFLUSH, 43, |p| p.put_u16_le(42));
    client.write_all(&flush_req).await.unwrap();
    client.flush().await.unwrap();

    let (rty, rtag, _) = tokio::time::timeout(Duration::from_secs(2), read_reply(&mut client))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rty, RFLUSH);
    assert_eq!(rtag, 43);

    // Reusing tag 42 immediately succeeds without stale Rread collision
    let (rty, rtag, _) = rpc(&mut client, TSTATFS, 42, |p| p.put_u32_le(1))
        .await
        .unwrap();
    assert_eq!(rty, RSTATFS);
    assert_eq!(rtag, 42);

    drop(client);
    srv_task.abort();
}

#[tokio::test]
async fn websocket_binary_9p_aname_and_text_close_1003() {
    let sub = RamFs::new("sub");
    let sub_root = sub.attach("", "u", None).await.unwrap();
    sub_root
        .create("note.md", OpenFlags::read_write(), 0o644, 0, None)
        .await
        .unwrap();
    sub_root.write(0, b"wanix ok").await.unwrap();
    sub_root.clunk().await.unwrap();

    let ns = Namespace::new("ws-ns");
    let sub_dyn: Arc<dyn Service> = sub;
    ns.bind("/raw", Arc::clone(&sub_dyn), BindOptions::replace())
        .await
        .unwrap();
    ns.bind_aname("raw", sub_dyn).await;
    let svc: Arc<dyn Service> = ns;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_task = tokio::spawn(serve_ws_with_listener(listener, svc, None));

    let url = format!("ws://{addr}/?aname=raw");
    let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();

    ws.send(Message::Binary(build_frame(TVERSION, 0xFFFF, |p| {
        p.put_u32_le(65_536);
        put_str(p, "9P2000.L");
    })))
    .await
    .unwrap();
    let Some(Ok(Message::Binary(ver_rep))) = ws.next().await else {
        panic!("expected binary Rversion");
    };
    assert_eq!(ver_rep.get(4).copied(), Some(RVERSION));

    ws.send(Message::Binary(build_frame(TATTACH, 1, |p| {
        p.put_u32_le(1);
        p.put_u32_le(0xFFFF_FFFF);
        put_str(p, "wanix");
        put_str(p, "");
        p.put_u32_le(NONUNAME);
    })))
    .await
    .unwrap();
    let Some(Ok(Message::Binary(att_rep))) = ws.next().await else {
        panic!("expected binary Rattach");
    };
    assert_eq!(att_rep.get(4).copied(), Some(RATTACH));

    ws.send(Message::Binary(build_frame(TWALK, 2, |p| {
        p.put_u32_le(1);
        p.put_u32_le(2);
        p.put_u16_le(1);
        put_str(p, "note.md");
    })))
    .await
    .unwrap();
    let Some(Ok(Message::Binary(walk_rep))) = ws.next().await else {
        panic!("expected binary Rwalk");
    };
    assert_eq!(walk_rep.get(4).copied(), Some(RWALK));

    ws.send(Message::Text("not-binary-9p".into()))
        .await
        .unwrap();
    let close_msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .unwrap();
    match close_msg {
        Some(Ok(Message::Close(Some(frame)))) => {
            assert_eq!(frame.code, CloseCode::Unsupported);
        }
        other => panic!("expected Close(1003), got {other:?}"),
    }

    srv_task.abort();
}

fn check_decode_l(ty: u8, tag: u16, build: impl FnOnce(&mut BytesMut), expected: Request) {
    let frame = build_frame(ty, tag, build);
    assert_eq!(
        decode_request(frame, Dialect::L),
        Ok(RequestFrame {
            msg_type: ty,
            tag,
            msg: expected,
        })
    );
}

fn linux_v9fs_matrix_file_ops() {
    check_decode_l(
        TSTATFS,
        1,
        |p| p.put_u32_le(11),
        Request::Statfs { fid: 11 },
    );
    check_decode_l(
        TLOPEN,
        2,
        |p| {
            p.put_u32_le(12);
            p.put_u32_le(0o2002);
        },
        Request::Lopen {
            fid: 12,
            flags: 0o2002,
        },
    );
    check_decode_l(
        TLCREATE,
        3,
        |p| {
            p.put_u32_le(13);
            put_str(p, "note.md");
            p.put_u32_le(2);
            p.put_u32_le(0o644);
            p.put_u32_le(1000);
        },
        Request::Lcreate {
            fid: 13,
            name: "note.md".to_owned(),
            flags: 2,
            mode: 0o644,
            gid: 1000,
        },
    );
    check_decode_l(
        TSYMLINK,
        4,
        |p| {
            p.put_u32_le(14);
            put_str(p, "alias.md");
            put_str(p, "note.md");
            p.put_u32_le(1000);
        },
        Request::Symlink {
            fid: 14,
            name: "alias.md".to_owned(),
            symtgt: "note.md".to_owned(),
            gid: 1000,
        },
    );
    check_decode_l(
        TMKNOD,
        5,
        |p| {
            p.put_u32_le(15);
            put_str(p, "fifo0");
            p.put_u32_le(0o10_644);
            p.put_u32_le(1);
            p.put_u32_le(3);
            p.put_u32_le(100);
        },
        Request::Mknod {
            dfid: 15,
            name: "fifo0".to_owned(),
            mode: 0o10_644,
            major: 1,
            minor: 3,
            gid: 100,
        },
    );
}

fn linux_v9fs_matrix_attr_ops() {
    check_decode_l(
        TRENAME,
        6,
        |p| {
            p.put_u32_le(16);
            p.put_u32_le(17);
            put_str(p, "moved.md");
        },
        Request::Rename {
            fid: 16,
            dfid: 17,
            name: "moved.md".to_owned(),
        },
    );
    check_decode_l(
        TREADLINK,
        7,
        |p| p.put_u32_le(18),
        Request::Readlink { fid: 18 },
    );
    check_decode_l(
        TGETATTR,
        8,
        |p| {
            p.put_u32_le(19);
            p.put_u64_le(P9_STATS_BASIC);
        },
        Request::Getattr {
            fid: 19,
            request_mask: P9_STATS_BASIC,
        },
    );
    check_decode_l(
        TSETATTR,
        9,
        |p| {
            p.put_u32_le(20);
            p.put_u32_le(P9_SETATTR_MODE | P9_SETATTR_SIZE | 0x0000_0120);
            p.put_u32_le(0o100_640);
            p.put_u32_le(1000);
            p.put_u32_le(1000);
            p.put_u64_le(512);
            p.put_u64_le(10);
            p.put_u64_le(20);
            p.put_u64_le(1_765_000_000);
            p.put_u64_le(999);
        },
        Request::Setattr {
            fid: 20,
            changes: StatChanges {
                perm: Some(0o640),
                uid_num: None,
                gid_num: None,
                uname: None,
                gname: None,
                size: Some(512),
                atime: None,
                mtime: Some(TimeChange::Set {
                    sec: 1_765_000_000,
                    nsec: 999,
                }),
                ctime_now: false,
                name: None,
            },
        },
    );
    check_decode_l(
        TXATTRWALK,
        10,
        |p| {
            p.put_u32_le(21);
            p.put_u32_le(22);
            put_str(p, "user.tag");
        },
        Request::Xattrwalk {
            fid: 21,
            newfid: 22,
            name: "user.tag".to_owned(),
        },
    );
    check_decode_l(
        TXATTRCREATE,
        11,
        |p| {
            p.put_u32_le(23);
            put_str(p, "user.tag");
            p.put_u64_le(16);
            p.put_u32_le(1);
        },
        Request::Xattrcreate {
            fid: 23,
            name: "user.tag".to_owned(),
            attr_size: 16,
            flags: 1,
        },
    );
}

fn linux_v9fs_matrix_lock_sync_ops() {
    check_decode_l(
        TREADDIR,
        12,
        |p| {
            p.put_u32_le(24);
            p.put_u64_le(3);
            p.put_u32_le(4096);
        },
        Request::Readdir {
            fid: 24,
            offset: 3,
            count: 4096,
        },
    );
    let fsync_frame = build_frame(TFSYNC, 13, |p| {
        p.put_u32_le(25);
        p.put_u32_le(1);
    });
    assert_eq!(fsync_frame.len(), 15);
    assert_eq!(
        decode_request(fsync_frame, Dialect::L),
        Ok(RequestFrame {
            msg_type: TFSYNC,
            tag: 13,
            msg: Request::Fsync { fid: 25 },
        })
    );
    check_decode_l(
        TLOCK,
        14,
        |p| {
            p.put_u32_le(26);
            p.put_u8(1);
            p.put_u32_le(0);
            p.put_u64_le(0);
            p.put_u64_le(4096);
            p.put_u32_le(4242);
            put_str(p, "linux-v9fs");
        },
        Request::Lock {
            fid: 26,
            lock_type: 1,
            flags: 0,
            start: 0,
            length: 4096,
            proc_id: 4242,
            client_id: "linux-v9fs".to_owned(),
        },
    );
    check_decode_l(
        TGETLOCK,
        15,
        |p| {
            p.put_u32_le(27);
            p.put_u8(2);
            p.put_u64_le(0);
            p.put_u64_le(64);
            p.put_u32_le(4242);
            put_str(p, "linux-v9fs");
        },
        Request::Getlock {
            fid: 27,
            lock_type: 2,
            start: 0,
            length: 64,
            proc_id: 4242,
            client_id: "linux-v9fs".to_owned(),
        },
    );
}

fn linux_v9fs_matrix_dir_ops() {
    check_decode_l(
        TLINK,
        16,
        |p| {
            p.put_u32_le(28);
            p.put_u32_le(29);
            put_str(p, "hard.md");
        },
        Request::Link {
            dfid: 28,
            fid: 29,
            name: "hard.md".to_owned(),
        },
    );
    check_decode_l(
        TMKDIR,
        17,
        |p| {
            p.put_u32_le(30);
            put_str(p, "sub");
            p.put_u32_le(0o755);
            p.put_u32_le(1000);
        },
        Request::Mkdir {
            dfid: 30,
            name: "sub".to_owned(),
            mode: 0o755,
            gid: 1000,
        },
    );
    check_decode_l(
        TRENAMEAT,
        18,
        |p| {
            p.put_u32_le(31);
            put_str(p, "a.md");
            p.put_u32_le(32);
            put_str(p, "b.md");
        },
        Request::Renameat {
            olddirfid: 31,
            oldname: "a.md".to_owned(),
            newdirfid: 32,
            newname: "b.md".to_owned(),
        },
    );
    check_decode_l(
        TUNLINKAT,
        19,
        |p| {
            p.put_u32_le(33);
            put_str(p, "gone.md");
            p.put_u32_le(0x0200);
        },
        Request::Unlinkat {
            dirfd: 33,
            name: "gone.md".to_owned(),
            flags: 0x0200,
        },
    );
}

#[test]
fn linux_kernel_v9fs_wire_format_matrix() {
    linux_v9fs_matrix_file_ops();
    linux_v9fs_matrix_attr_ops();
    linux_v9fs_matrix_lock_sync_ops();
    linux_v9fs_matrix_dir_ops();
}
