use std::io::Cursor;

use mdbase_9p_rs9p::serve_tcp;
use mdbase_connect_client::mock::MockReplica;
use mdbase_vfs::MdbaseVfs;
use nix::libc;
use rs9p::fcall::{Data, FCall, GetAttrMask, Msg, NONUNAME, P92000L};
use rs9p::serialize::{read_msg, write_msg};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

async fn free_tcp_addr() -> std::io::Result<String> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    Ok(listener.local_addr()?.to_string())
}

async fn connect_demo_server_with_replica()
-> std::io::Result<(MockReplica, TcpStream, tokio::task::JoinHandle<()>)> {
    let replica = MockReplica::demo();
    let client = replica
        .connect()
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let vfs = MdbaseVfs::new(client)
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))?;

    let addr = free_tcp_addr().await?;
    let server_addr = addr.clone();
    let server_task = tokio::spawn(async move {
        let _ = serve_tcp(vfs, &server_addr).await;
    });

    let stream = loop {
        match TcpStream::connect(&addr).await {
            Ok(s) => break s,
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
        }
    };
    Ok((replica, stream, server_task))
}

async fn connect_demo_server() -> std::io::Result<(TcpStream, tokio::task::JoinHandle<()>)> {
    let (_, stream, server_task) = connect_demo_server_with_replica().await?;
    Ok((stream, server_task))
}

async fn rpc_raw(stream: &mut TcpStream, tag: u16, body: FCall) -> rs9p::Result<Vec<u8>> {
    let msg = Msg { tag, body };
    let mut payload = Vec::new();
    write_msg(&mut payload, &msg)?;
    let total_len = u32::try_from(payload.len().saturating_add(4))
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "frame too large"))?;
    stream.write_all(&total_len.to_le_bytes()).await?;
    stream.write_all(&payload).await?;
    stream.flush().await?;

    let mut len_buf = [0_u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let reply_total_len = usize::try_from(u32::from_le_bytes(len_buf))
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "length overflow"))?;
    let payload_len = reply_total_len
        .checked_sub(4)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "short 9P reply"))?;
    let mut payload_buf = vec![0_u8; payload_len];
    stream.read_exact(&mut payload_buf).await?;
    Ok(payload_buf)
}

async fn rpc(stream: &mut TcpStream, tag: u16, body: FCall) -> rs9p::Result<FCall> {
    let payload_buf = rpc_raw(stream, tag, body).await?;
    let mut cursor = Cursor::new(payload_buf);
    let reply = read_msg(&mut cursor)?;
    if reply.tag != tag {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("tag mismatch: expected {tag}, got {}", reply.tag),
        )
        .into());
    }
    Ok(reply.body)
}

async fn negotiate_and_attach(stream: &mut TcpStream) -> rs9p::Result<()> {
    match rpc(
        stream,
        0xffff,
        FCall::TVersion {
            msize: 65536,
            version: P92000L.to_owned(),
        },
    )
    .await?
    {
        FCall::RVersion { msize, version } => {
            if version != P92000L || msize < 8192 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("unexpected version/msize: {version}/{msize}"),
                )
                .into());
            }
        }
        other => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("unexpected RVersion: {other:?}"),
            )
            .into());
        }
    }

    match rpc(
        stream,
        1,
        FCall::TAttach {
            fid: 0,
            afid: rs9p::NOFID,
            uname: "antigravity".to_owned(),
            aname: String::new(),
            n_uname: NONUNAME,
        },
    )
    .await?
    {
        FCall::RAttach { .. } => Ok(()),
        other => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unexpected RAttach: {other:?}"),
        )
        .into()),
    }
}

#[tokio::test]
async fn p9_2000l_wire_roundtrip_over_tcp() {
    let (mut stream, server_task) = connect_demo_server().await.unwrap();
    negotiate_and_attach(&mut stream).await.unwrap();

    // TWalk root -> raw/notes/welcome.md (fid=1)
    match rpc(
        &mut stream,
        2,
        FCall::TWalk {
            fid: 0,
            newfid: 1,
            wnames: vec![
                "raw".to_owned(),
                "notes".to_owned(),
                "welcome.md".to_owned(),
            ],
        },
    )
    .await
    .unwrap()
    {
        FCall::RWalk { wqids } => assert_eq!(wqids.len(), 3),
        other => panic!("unexpected RWalk: {other:?}"),
    }

    // TGetAttr on welcome.md
    match rpc(
        &mut stream,
        3,
        FCall::TGetAttr {
            fid: 1,
            req_mask: GetAttrMask::BASIC,
        },
    )
    .await
    .unwrap()
    {
        FCall::RGetAttr { stat, .. } => {
            assert!(stat.size > 0);
            assert_eq!(stat.nlink, 2);
        }
        other => panic!("unexpected RGetAttr: {other:?}"),
    }

    // TlOpen + TRead welcome.md + TClunk
    match rpc(
        &mut stream,
        4,
        FCall::TlOpen {
            fid: 1,
            flags: libc::O_RDONLY.cast_unsigned(),
        },
    )
    .await
    .unwrap()
    {
        FCall::RlOpen { .. } => {}
        other => panic!("unexpected RlOpen: {other:?}"),
    }
    match rpc(
        &mut stream,
        5,
        FCall::TRead {
            fid: 1,
            offset: 0,
            count: 4096,
        },
    )
    .await
    .unwrap()
    {
        FCall::RRead { data } => {
            let s = String::from_utf8(data.0).unwrap();
            assert!(s.contains("Welcome to mdbase-9p"));
        }
        other => panic!("unexpected RRead: {other:?}"),
    }
    assert!(matches!(
        rpc(&mut stream, 6, FCall::TClunk { fid: 1 }).await.unwrap(),
        FCall::RClunk
    ));
    let _ = rpc(&mut stream, 7, FCall::TClunk { fid: 0 }).await;
    server_task.abort();
}

#[tokio::test]
async fn p9_2000l_readdir_wire_encoding() {
    let (mut stream, server_task) = connect_demo_server().await.unwrap();
    negotiate_and_attach(&mut stream).await.unwrap();

    assert!(matches!(
        rpc(
            &mut stream,
            2,
            FCall::TWalk {
                fid: 0,
                newfid: 2,
                wnames: vec!["raw".to_owned(), "notes".to_owned()],
            }
        )
        .await
        .unwrap(),
        FCall::RWalk { .. }
    ));

    let rreaddir_payload = rpc_raw(
        &mut stream,
        3,
        FCall::TReadDir {
            fid: 2,
            offset: 0,
            count: 4096,
        },
    )
    .await
    .unwrap();
    let mut expected_header = Vec::new();
    write_msg(
        &mut expected_header,
        &Msg {
            tag: 3,
            body: FCall::RReadDir {
                data: rs9p::DirEntryData::new(),
            },
        },
    )
    .unwrap();
    assert_eq!(rreaddir_payload[0], expected_header[0]);
    assert_eq!(
        u16::from_le_bytes([rreaddir_payload[1], rreaddir_payload[2]]),
        3
    );
    let byte_count = usize::try_from(u32::from_le_bytes(
        rreaddir_payload[3..7].try_into().unwrap(),
    ))
    .unwrap();
    assert_eq!(rreaddir_payload.len(), 7_usize.saturating_add(byte_count));

    let mut names = Vec::new();
    let mut pos = 7_usize;
    while pos < rreaddir_payload.len() {
        // 13-byte qid + 8-byte offset + 1-byte type = 22 bytes before u16 name length
        pos = pos.saturating_add(22);
        let name_len = usize::from(u16::from_le_bytes(
            rreaddir_payload[pos..pos.saturating_add(2)]
                .try_into()
                .unwrap(),
        ));
        pos = pos.saturating_add(2);
        let name = std::str::from_utf8(&rreaddir_payload[pos..pos.saturating_add(name_len)])
            .unwrap()
            .to_owned();
        pos = pos.saturating_add(name_len);
        names.push(name);
    }
    assert_eq!(names, vec![".", "..", "welcome.md"]);

    let _ = rpc(&mut stream, 4, FCall::TClunk { fid: 2 }).await;
    let _ = rpc(&mut stream, 5, FCall::TClunk { fid: 0 }).await;
    server_task.abort();
}

async fn create_and_write_wire_file(
    stream: &mut TcpStream,
    dir_fid: u32,
    file_fid: u32,
    name: &str,
    payload: &[u8],
) -> rs9p::Result<usize> {
    rpc(
        stream,
        4,
        FCall::TWalk {
            fid: dir_fid,
            newfid: file_fid,
            wnames: vec![],
        },
    )
    .await?;
    let create_flags = (libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC).cast_unsigned();
    rpc(
        stream,
        5,
        FCall::TlCreate {
            fid: file_fid,
            name: name.to_owned(),
            flags: create_flags,
            mode: 0o644,
            gid: 0,
        },
    )
    .await?;
    let written = match rpc(
        stream,
        6,
        FCall::TWrite {
            fid: file_fid,
            offset: 0,
            data: Data(payload.to_vec()),
        },
    )
    .await?
    {
        FCall::RWrite { count } => usize::try_from(count)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "count overflow"))?,
        other => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("unexpected RWrite: {other:?}"),
            )
            .into());
        }
    };
    rpc(stream, 7, FCall::TFSync { fid: file_fid }).await?;
    rpc(stream, 8, FCall::TClunk { fid: file_fid }).await?;
    Ok(written)
}

#[tokio::test]
async fn p9_2000l_create_write_fsync_renameat_and_unlink() {
    let (mut stream, server_task) = connect_demo_server().await.unwrap();
    negotiate_and_attach(&mut stream).await.unwrap();

    for (tag, newfid, path) in [
        (2, 2, vec!["raw".to_owned(), "notes".to_owned()]),
        (3, 5, vec!["raw".to_owned(), "tasks".to_owned()]),
    ] {
        assert!(matches!(
            rpc(
                &mut stream,
                tag,
                FCall::TWalk {
                    fid: 0,
                    newfid,
                    wnames: path,
                }
            )
            .await
            .unwrap(),
            FCall::RWalk { .. }
        ));
    }

    let payload = b"---\ntitle: Wire Test\n---\nCreated over 9P2000.L!\n";
    let written = create_and_write_wire_file(&mut stream, 2, 3, "wire.md", payload)
        .await
        .unwrap();
    assert_eq!(written, payload.len());

    // Cross-folder TRenameAt: raw/notes/wire.md -> raw/tasks/wire_moved.md
    assert!(matches!(
        rpc(
            &mut stream,
            9,
            FCall::TRenameAt {
                olddirfid: 2,
                oldname: "wire.md".to_owned(),
                newdirfid: 5,
                newname: "wire_moved.md".to_owned(),
            }
        )
        .await
        .unwrap(),
        FCall::RRenameAt
    ));

    // TUnlinkAt raw/tasks/wire_moved.md
    assert!(matches!(
        rpc(
            &mut stream,
            10,
            FCall::TUnlinkAt {
                dirfd: 5,
                name: "wire_moved.md".to_owned(),
                flags: 0,
            }
        )
        .await
        .unwrap(),
        FCall::RUnlinkAt
    ));

    match rpc(
        &mut stream,
        11,
        FCall::TWalk {
            fid: 5,
            newfid: 6,
            wnames: vec!["wire_moved.md".to_owned()],
        },
    )
    .await
    .unwrap()
    {
        FCall::RlError { ecode } => assert_eq!(ecode, libc::ENOENT.cast_unsigned()),
        other => panic!("expected ENOENT RlError, got {other:?}"),
    }

    for (tag, fid) in [(12, 2), (13, 5), (14, 0)] {
        let _ = rpc(&mut stream, tag, FCall::TClunk { fid }).await;
    }
    server_task.abort();
}

async fn send_frame(stream: &mut TcpStream, tag: u16, body: FCall) -> rs9p::Result<()> {
    let msg = Msg { tag, body };
    let mut payload = Vec::new();
    write_msg(&mut payload, &msg)?;
    let total_len = u32::try_from(payload.len().saturating_add(4))
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "frame too large"))?;
    stream.write_all(&total_len.to_le_bytes()).await?;
    stream.write_all(&payload).await?;
    stream.flush().await?;
    Ok(())
}

async fn recv_msg(stream: &mut TcpStream) -> rs9p::Result<Msg> {
    let mut len_buf = [0_u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let reply_total_len = usize::try_from(u32::from_le_bytes(len_buf))
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "length overflow"))?;
    let payload_len = reply_total_len
        .checked_sub(4)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "short 9P reply"))?;
    let mut payload_buf = vec![0_u8; payload_len];
    stream.read_exact(&mut payload_buf).await?;
    let mut cursor = Cursor::new(payload_buf);
    Ok(read_msg(&mut cursor)?)
}

async fn open_readonly_wire_file(
    stream: &mut TcpStream,
    newfid: u32,
    path: &[&str],
    walk_tag: u16,
    open_tag: u16,
) -> rs9p::Result<()> {
    let wnames = path.iter().map(|s| (*s).to_owned()).collect();
    let walk = rpc(
        stream,
        walk_tag,
        FCall::TWalk {
            fid: 0,
            newfid,
            wnames,
        },
    )
    .await?;
    if !matches!(walk, FCall::RWalk { .. }) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unexpected RWalk: {walk:?}"),
        )
        .into());
    }
    let open = rpc(
        stream,
        open_tag,
        FCall::TlOpen {
            fid: newfid,
            flags: libc::O_RDONLY.cast_unsigned(),
        },
    )
    .await?;
    if !matches!(open, FCall::RlOpen { .. }) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unexpected RlOpen: {open:?}"),
        )
        .into());
    }
    Ok(())
}

#[tokio::test]
async fn p9_2000l_ctl_events_nonblocking_and_tflush_cancel() {
    use std::time::Duration;

    let (replica, mut stream, server_task) = connect_demo_server_with_replica().await.unwrap();
    negotiate_and_attach(&mut stream).await.unwrap();

    // Open /ctl/events on fid=1 and send a blocking TRead (tag=10).
    open_readonly_wire_file(&mut stream, 1, &["ctl", "events"], 2, 3)
        .await
        .unwrap();
    let events_read = FCall::TRead {
        fid: 1,
        offset: 0,
        count: 4096,
    };
    send_frame(&mut stream, 10, events_read.clone())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Concurrent TWalk/TlOpen/TRead/TClunk on /raw must complete immediately while tag=10 blocks.
    tokio::time::timeout(
        Duration::from_secs(2),
        open_readonly_wire_file(&mut stream, 2, &["raw", "notes", "welcome.md"], 11, 12),
    )
    .await
    .expect("TWalk/TlOpen must not deadlock while /ctl/events TRead is blocked")
    .unwrap();
    match rpc(
        &mut stream,
        13,
        FCall::TRead {
            fid: 2,
            offset: 0,
            count: 4096,
        },
    )
    .await
    .unwrap()
    {
        FCall::RRead { data } => {
            assert!(
                String::from_utf8(data.0)
                    .unwrap()
                    .contains("Welcome to mdbase-9p")
            );
        }
        other => panic!("unexpected RRead for welcome.md: {other:?}"),
    }
    assert!(matches!(
        rpc(&mut stream, 14, FCall::TClunk { fid: 2 })
            .await
            .unwrap(),
        FCall::RClunk
    ));

    // Trigger an external remote change -> pending tag=10 returns RRead with NDJSON.
    replica
        .put_record_external(
            "notes/wire_event.md",
            "---\ntitle: Wire Event\n---\nPushed over 9P\n",
        )
        .await;
    let event_reply = tokio::time::timeout(Duration::from_secs(2), recv_msg(&mut stream))
        .await
        .expect("blocked /ctl/events TRead should reply once a change occurs")
        .unwrap();
    assert_eq!(event_reply.tag, 10);
    match event_reply.body {
        FCall::RRead { data } => {
            let line = String::from_utf8(data.0).unwrap();
            assert!(
                line.contains("\"kind\":\"put\"")
                    && line.contains("\"path\":\"notes/wire_event.md\"")
                    && line.contains("\"source\":\"remote\""),
                "unexpected event: {line}"
            );
        }
        other => panic!("expected RRead for /ctl/events, got {other:?}"),
    }

    // Issue another blocking TRead (tag=20) and cancel it via TFlush { oldtag: 20 } (tag=21).
    send_frame(&mut stream, 20, events_read).await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    let flush_reply = tokio::time::timeout(
        Duration::from_secs(2),
        rpc(&mut stream, 21, FCall::TFlush { oldtag: 20 }),
    )
    .await
    .expect("TFlush must cancel blocked /ctl/events TRead immediately")
    .unwrap();
    assert!(matches!(flush_reply, FCall::RFlush));

    // Clunking fid=1 after TFlush must succeed promptly.
    let clunk_reply = tokio::time::timeout(
        Duration::from_secs(2),
        rpc(&mut stream, 22, FCall::TClunk { fid: 1 }),
    )
    .await
    .expect("TClunk after TFlush should complete promptly")
    .unwrap();
    assert!(matches!(clunk_reply, FCall::RClunk));

    let _ = rpc(&mut stream, 23, FCall::TClunk { fid: 0 }).await;
    server_task.abort();
}
