use std::sync::Arc;
use std::time::Duration;

use false9::{DMTMP, Errno, Fid, OpenFlags, RamFs, Service, StatChanges};
use false9_9p::{Proxy9pDialer, serve_tcp_with_listener};
use mdbase_connect_client::mock::MockReplica;
use mdbase_connect_client::types::{Create, Op, SubmitParams, Text, WaitFor, new_uuid_v7};
use mdbase_vfs::{MdbaseVfs, VfsConfig};
use tokio::net::TcpListener;

async fn walk_path(root: &dyn Fid, path: &[&str]) -> false9::Result<Arc<dyn Fid>> {
    let owned: Vec<String> = path.iter().map(|s| (*s).to_owned()).collect();
    let (_qids, fid_opt) = root.walk(&owned).await?;
    fid_opt.ok_or_else(|| false9::Error::not_found(path.join("/")))
}

async fn read_file_all(root: &dyn Fid, path: &[&str]) -> false9::Result<Vec<u8>> {
    let fid = walk_path(root, path).await?;
    fid.open(OpenFlags::read_only()).await?;
    let mut out = Vec::new();
    let mut offset = 0_u64;
    loop {
        let chunk = fid.read(offset, 65_536).await?;
        if chunk.is_empty() {
            break;
        }
        offset = offset.saturating_add(u64::try_from(chunk.len()).unwrap_or(0));
        out.extend_from_slice(&chunk);
    }
    fid.clunk().await?;
    Ok(out)
}

async fn write_file_all(root: &dyn Fid, path: &[&str], data: &[u8]) -> false9::Result<()> {
    let fid = walk_path(root, path).await?;
    fid.open(OpenFlags::read_write().with_truncate(true))
        .await?;
    fid.write(0, data).await?;
    fid.clunk().await?;
    Ok(())
}

async fn create_file_all(
    root: &dyn Fid,
    dir: &[&str],
    name: &str,
    data: &[u8],
) -> false9::Result<()> {
    let dfid = walk_path(root, dir).await?;
    dfid.create(
        name,
        OpenFlags::read_write().with_truncate(true),
        0o644,
        0,
        None,
    )
    .await?;
    dfid.write(0, data).await?;
    dfid.clunk().await?;
    Ok(())
}

async fn ctl_write_read(root: &dyn Fid, path: &[&str], cmd: &[u8]) -> false9::Result<String> {
    let fid = walk_path(root, path).await?;
    fid.open(OpenFlags::read_write()).await?;
    fid.write(0, cmd).await?;
    let reply = fid.read(0, 8192).await?;
    fid.clunk().await?;
    Ok(String::from_utf8_lossy(&reply).into_owned())
}

#[tokio::test]
async fn root_mounts_hidden_dot_entries_and_aname_raw() {
    let replica = MockReplica::demo();
    let client = replica.connect().await.unwrap();
    let vfs = MdbaseVfs::connect_and_hydrate(client).await.unwrap();
    let svc = vfs.service();

    // Default attach exposes Plan 9 namespace layout; `/.fs` is hidden and walk-only.
    let root = svc.attach("", "tester", None).await.unwrap();
    let root_dir = walk_path(root.as_ref(), &[]).await.unwrap();
    root_dir.open(OpenFlags::read_only()).await.unwrap();
    let entries = root_dir.readdir().await.unwrap();
    root_dir.clunk().await.unwrap();
    let names: Vec<_> = entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        names,
        vec!["ctl", "inline", "n", "ns", "q", "raw", "srv", "views"]
    );

    // `/.fs` (watchable readonly) is walkable at root.
    let fs_index = read_file_all(root.as_ref(), &[".fs", "index"])
        .await
        .unwrap();
    let fs_index_text = String::from_utf8(fs_index).unwrap();
    assert!(fs_index_text.contains("/raw/notes/welcome.md"));
    let caps_reply = ctl_write_read(root.as_ref(), &[".fs", "ctl"], b"caps")
        .await
        .unwrap();
    assert!(!caps_reply.contains("commit"));

    // Attaching with `aname = "raw"` directly targets `/raw` with full writable `.fs/`.
    let raw_walk = walk_path(root.as_ref(), &["raw"]).await.unwrap();
    raw_walk.open(OpenFlags::read_only()).await.unwrap();
    let raw_walk_names: Vec<_> = raw_walk
        .readdir()
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    raw_walk.clunk().await.unwrap();
    for expected in ["_types", "assets", "mdbase.yaml", "notes", "tasks"] {
        assert!(
            raw_walk_names.iter().any(|n| n == expected),
            "walked /raw readdir missing `{expected}` in {raw_walk_names:?}"
        );
    }

    let raw_direct = svc.attach("raw", "tester", None).await.unwrap();
    let raw_caps = ctl_write_read(raw_direct.as_ref(), &[".fs", "ctl"], b"caps")
        .await
        .unwrap();
    assert!(raw_caps.contains("commit"));
    assert!(raw_caps.contains("mkdir"));
    raw_direct.open(OpenFlags::read_only()).await.unwrap();
    let raw_direct_names: Vec<_> = raw_direct
        .readdir()
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    raw_direct.clunk().await.unwrap();
    assert_eq!(raw_direct_names, raw_walk_names);

    // `/n/mdbase` exposes the primitive mdbase store device (including status and ctl).
    let status_bytes = read_file_all(root.as_ref(), &["n", "mdbase", "status"])
        .await
        .unwrap();
    let status_text = String::from_utf8(status_bytes).unwrap();
    assert!(status_text.contains("\"connected\": true"));
    let ctl_reply = ctl_write_read(root.as_ref(), &["n", "mdbase", "ctl"], b"sync")
        .await
        .unwrap();
    assert!(ctl_reply.starts_with("synced"));
}

#[tokio::test]
async fn raw_seeded_reads_and_readonly_resources() {
    let replica = MockReplica::demo();
    let client = replica.connect().await.unwrap();
    let vfs = MdbaseVfs::connect_and_hydrate(client).await.unwrap();
    let root = vfs.service().attach("", "tester", None).await.unwrap();

    let welcome = read_file_all(root.as_ref(), &["raw", "notes", "welcome.md"])
        .await
        .unwrap();
    assert!(String::from_utf8(welcome).unwrap().contains("Welcome"));
    let logo = read_file_all(root.as_ref(), &["raw", "assets", "logo.png"])
        .await
        .unwrap();
    assert_ne!(logo.len(), 0);

    // `mdbase.yaml` and `_types/note.md` are read-only via raw VFS.
    let cfg = walk_path(root.as_ref(), &["raw", "mdbase.yaml"])
        .await
        .unwrap();
    let ro_err = cfg.open(OpenFlags::read_write()).await.unwrap_err();
    assert!(matches!(ro_err.errno, Errno::Erofs | Errno::Eacces));
    // Subsequent read-only fallback on the same fid (Wanix pattern) succeeds.
    cfg.open(OpenFlags::read_only()).await.unwrap();
    let cfg_bytes = cfg.read(0, 4096).await.unwrap();
    assert!(
        String::from_utf8(cfg_bytes.to_vec())
            .unwrap()
            .contains("spec_version")
    );
    cfg.clunk().await.unwrap();
}

#[tokio::test]
async fn raw_crud_truncate_and_clean_clunk() {
    let replica = MockReplica::demo();
    let client = replica.connect().await.unwrap();
    let vfs = MdbaseVfs::connect_and_hydrate(client).await.unwrap();
    let root = vfs.service().attach("", "tester", None).await.unwrap();

    let raw_dir = walk_path(root.as_ref(), &["raw"]).await.unwrap();
    raw_dir.mkdir("inbox", 0o755).await.unwrap();
    let inbox = walk_path(root.as_ref(), &["raw", "inbox"]).await.unwrap();
    inbox
        .create(
            "idea.md",
            OpenFlags::read_write().with_truncate(true),
            0o644,
            0,
            None,
        )
        .await
        .unwrap();
    inbox
        .write(0, b"---\ntitle: Idea 1\n---\nInitial body\n")
        .await
        .unwrap();
    inbox.clunk().await.unwrap();

    let idea = walk_path(root.as_ref(), &["raw", "inbox", "idea.md"])
        .await
        .unwrap();
    idea.open(OpenFlags::read_write().with_truncate(true))
        .await
        .unwrap();
    idea.write(0, b"---\ntitle: Idea 2\n---\nReplaced\n")
        .await
        .unwrap();
    idea.clunk().await.unwrap();
    let updated = read_file_all(root.as_ref(), &["raw", "inbox", "idea.md"])
        .await
        .unwrap();
    assert!(String::from_utf8(updated).unwrap().contains("Replaced"));

    let idea_trunc = walk_path(root.as_ref(), &["raw", "inbox", "idea.md"])
        .await
        .unwrap();
    idea_trunc
        .wstat(&StatChanges {
            size: Some(0),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(idea_trunc.stat().await.unwrap().size, 0);
    assert_eq!(
        read_file_all(root.as_ref(), &["raw", "inbox", "idea.md"])
            .await
            .unwrap(),
        Vec::<u8>::new()
    );
    idea_trunc.clunk().await.unwrap();

    let idea_rw = walk_path(root.as_ref(), &["raw", "inbox", "idea.md"])
        .await
        .unwrap();
    idea_rw.open(OpenFlags::read_write()).await.unwrap();
    idea_rw
        .write(0, b"---\ntitle: Idea 3\n---\nFinal\n")
        .await
        .unwrap();
    idea_rw.clunk().await.unwrap();

    let idea_clean = walk_path(root.as_ref(), &["raw", "inbox", "idea.md"])
        .await
        .unwrap();
    idea_clean.open(OpenFlags::read_write()).await.unwrap();
    idea_clean.clunk().await.unwrap();
}

#[tokio::test]
async fn raw_cross_dir_rename_and_dmtmp_staging() {
    let replica = MockReplica::demo();
    let client = replica.connect().await.unwrap();
    let vfs = MdbaseVfs::connect_and_hydrate(client).await.unwrap();
    let root = vfs.service().attach("", "tester", None).await.unwrap();

    let raw_dir = walk_path(root.as_ref(), &["raw"]).await.unwrap();
    raw_dir.mkdir("inbox", 0o755).await.unwrap();
    let inbox = walk_path(root.as_ref(), &["raw", "inbox"]).await.unwrap();
    inbox
        .create("idea.md", OpenFlags::read_write(), 0o644, 0, None)
        .await
        .unwrap();
    inbox
        .write(0, b"---\ntitle: Idea 3\n---\nFinal\n")
        .await
        .unwrap();
    inbox.clunk().await.unwrap();

    let inbox_dir = walk_path(root.as_ref(), &["raw", "inbox"]).await.unwrap();
    let notes_dir = walk_path(root.as_ref(), &["raw", "notes"]).await.unwrap();
    inbox_dir
        .rename_at("idea.md", notes_dir.as_ref(), "promoted.md")
        .await
        .unwrap();
    assert!(
        walk_path(root.as_ref(), &["raw", "inbox", "idea.md"])
            .await
            .is_err()
    );
    let promoted = read_file_all(root.as_ref(), &["raw", "notes", "promoted.md"])
        .await
        .unwrap();
    assert!(String::from_utf8(promoted).unwrap().contains("Idea 3"));

    let tmp = walk_path(root.as_ref(), &["raw", "notes"]).await.unwrap();
    tmp.create(".promoted.swp", OpenFlags::read_write(), 0o644, DMTMP, None)
        .await
        .unwrap();
    tmp.write(0, b"---\ntitle: Staged\n---\nFrom DMTMP\n")
        .await
        .unwrap();
    tmp.clunk().await.unwrap();
    let notes_dir2 = walk_path(root.as_ref(), &["raw", "notes"]).await.unwrap();
    notes_dir2
        .rename_at(".promoted.swp", notes_dir2.as_ref(), "staged.md")
        .await
        .unwrap();
    let staged_body = read_file_all(root.as_ref(), &["raw", "notes", "staged.md"])
        .await
        .unwrap();
    assert!(
        String::from_utf8(staged_body)
            .unwrap()
            .contains("From DMTMP")
    );
}

#[tokio::test]
async fn wanix_two_phase_create_and_rejected_buffer_diagnostics() {
    let replica = MockReplica::demo();
    let client = replica.connect().await.unwrap();
    let vfs = MdbaseVfs::connect_and_hydrate(client).await.unwrap();
    let root = vfs.service().attach("", "wanix", None).await.unwrap();

    // Wanix sequence: create(0) -> clunk -> walk -> wstat(size=0) -> open(RdWr) -> write -> clunk
    let notes_dir = walk_path(root.as_ref(), &["raw", "notes"]).await.unwrap();
    notes_dir
        .create("wanix.md", OpenFlags::read_write(), 0o644, 0, None)
        .await
        .unwrap();
    notes_dir.clunk().await.unwrap();

    let wf = walk_path(root.as_ref(), &["raw", "notes", "wanix.md"])
        .await
        .unwrap();
    wf.wstat(&StatChanges {
        size: Some(0),
        ..Default::default()
    })
    .await
    .unwrap();
    wf.open(OpenFlags::read_write()).await.unwrap();
    wf.write(0, b"---\ntitle: Wanix Note\n---\nTwo-phase OK\n")
        .await
        .unwrap();
    wf.clunk().await.unwrap();
    let got = read_file_all(root.as_ref(), &["raw", "notes", "wanix.md"])
        .await
        .unwrap();
    assert!(String::from_utf8(got).unwrap().contains("Two-phase OK"));

    // Validation rejection saves content to `/.mdbase/rejected/` and records error in `/.mdbase/errors`.
    let bad = walk_path(root.as_ref(), &["raw", "notes", "wanix.md"])
        .await
        .unwrap();
    bad.open(OpenFlags::read_write().with_truncate(true))
        .await
        .unwrap();
    let bad_payload = b"---\ntitle: Bad\n---\nINVALID_TEST_MARKER\n";
    bad.write(0, bad_payload).await.unwrap();
    assert!(bad.clunk().await.is_err());

    let preserved = String::from_utf8(
        read_file_all(root.as_ref(), &["raw", "notes", "wanix.md"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(preserved.contains("Two-phase OK"));

    let errors = String::from_utf8(
        read_file_all(root.as_ref(), &["n", "mdbase", "errors"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(errors.contains("INVALID_TEST_MARKER"));

    let rej_bytes = read_file_all(
        root.as_ref(),
        &["n", "mdbase", "rejected", "notes__wanix.md"],
    )
    .await
    .unwrap();
    assert_eq!(rej_bytes, bad_payload);

    // Removing the entry under `/n/mdbase/rejected/` dismisses it.
    let rej_dir = walk_path(root.as_ref(), &["n", "mdbase", "rejected"])
        .await
        .unwrap();
    rej_dir.unlink_at("notes__wanix.md", false).await.unwrap();
    assert!(
        walk_path(
            root.as_ref(),
            &["n", "mdbase", "rejected", "notes__wanix.md"],
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn live_sync_pushes_and_events_stream() {
    let replica = MockReplica::demo();
    let client = replica.connect().await.unwrap();
    let writer_client = replica.connect().await.unwrap();
    let vfs = MdbaseVfs::connect_and_hydrate(client).await.unwrap();
    let live = vfs.spawn_live_sync(Duration::from_millis(50));

    let root = vfs.service().attach("", "watcher", None).await.unwrap();
    let events_fid = walk_path(root.as_ref(), &[".fs", "events"]).await.unwrap();
    events_fid.open(OpenFlags::read_only()).await.unwrap();
    let header = String::from_utf8(events_fid.read(0, 256).await.unwrap().to_vec()).unwrap();
    assert!(header.starts_with("seq "));

    // External client creates a new note on the shared MockReplica.
    let receipts = writer_client
        .submit(SubmitParams {
            ops: vec![Op::Create(Create {
                id: new_uuid_v7(),
                path: Some("notes/pushed.md".to_owned()),
                type_name: None,
                frontmatter: None,
                body: None,
                document: Some(Text::Inline(
                    "---\ntitle: External Push\n---\nLive!\n".to_owned(),
                )),
            })],
            mutation_id: Some(new_uuid_v7()),
            conflict_mode: None,
            timezone: None,
            allow_partial: None,
            mutation_ids: None,
            dry_run: None,
            include: None,
            wait: Some(WaitFor::Confirmed),
            validation: None,
            source: None,
            room: None,
        })
        .await
        .unwrap();
    assert_eq!(receipts.len(), 1);

    let event_bytes = tokio::time::timeout(Duration::from_secs(3), events_fid.read(0, 4096))
        .await
        .expect("timed out waiting for live event")
        .unwrap();
    let event_line = String::from_utf8(event_bytes.to_vec()).unwrap();
    assert!(
        event_line.contains("/raw/notes/pushed.md"),
        "got event: {event_line}"
    );
    events_fid.clunk().await.unwrap();

    let fetched = read_file_all(root.as_ref(), &["raw", "notes", "pushed.md"])
        .await
        .unwrap();
    assert!(
        String::from_utf8(fetched)
            .unwrap()
            .contains("External Push")
    );

    live.shutdown().await;
}

#[tokio::test]
async fn inline_cel_holes_atomic_multi_record_write_and_events() {
    let replica = MockReplica::demo();
    let client = replica.connect().await.unwrap();
    let vfs = MdbaseVfs::connect_and_hydrate(client).await.unwrap();
    let live = vfs.spawn_live_sync(Duration::from_millis(50));
    let root = vfs.service().attach("", "tester", None).await.unwrap();

    create_file_all(
        root.as_ref(),
        &["raw", "notes"],
        "target.md",
        b"---\n# Keep comment\ntitle: Target V1\ncount: 3\n---\nTarget body\n",
    )
    .await
    .unwrap();
    create_file_all(
        root.as_ref(),
        &["raw", "notes"],
        "host.md",
        b"---\ntitle: Host V1\nref: \"[[notes/target]]\"\n---\nSelf: <{ title }> | Linked: <{ ref.asFile().title }> | Code: `<{ title }>` | Esc: \\<{ title }>\nUpdated line\n",
    )
    .await
    .unwrap();

    let rendered = String::from_utf8(
        read_file_all(root.as_ref(), &["inline", "notes", "host.md"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(!rendered.contains("---"));
    assert!(rendered.contains("Self: Host V1 | Linked: Target V1"));
    assert!(rendered.contains("`<{ title }>`"));
    assert!(rendered.contains("\\<{ title }>"));

    let edited = "Self: Host V2 | Linked: Target V2 | Code: `<{ title }>` | Esc: \\<{ title }>\nEdited body\n";
    write_file_all(
        root.as_ref(),
        &["inline", "notes", "host.md"],
        edited.as_bytes(),
    )
    .await
    .unwrap();

    let raw_host = String::from_utf8(
        read_file_all(root.as_ref(), &["raw", "notes", "host.md"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(raw_host.contains("title: Host V2"));
    assert!(raw_host.contains("Edited body"));

    let raw_target = String::from_utf8(
        read_file_all(root.as_ref(), &["raw", "notes", "target.md"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(raw_target.contains("# Keep comment"));
    assert!(raw_target.contains("title: Target V2"));
    assert!(raw_target.contains("count: 3"));

    let ev_fid = walk_path(root.as_ref(), &["inline", ".fs", "events"])
        .await
        .unwrap();
    ev_fid.open(OpenFlags::read_only()).await.unwrap();
    let header = String::from_utf8(ev_fid.read(0, 256).await.unwrap().to_vec()).unwrap();
    assert!(header.starts_with("seq "));

    replica
        .put_record_external(
            "notes/target.md",
            "---\n# Keep comment\ntitle: Target V3\ncount: 3\n---\nTarget body\n",
        )
        .await;
    let ev_bytes = tokio::time::timeout(Duration::from_secs(3), ev_fid.read(0, 4096))
        .await
        .expect("timed out waiting for /inline/.fs/events")
        .unwrap();
    let ev_text = String::from_utf8(ev_bytes.to_vec()).unwrap();
    assert!(ev_text.contains("/notes/host.md"), "got event: {ev_text}");
    ev_fid.clunk().await.unwrap();

    let updated = String::from_utf8(
        read_file_all(root.as_ref(), &["inline", "notes", "host.md"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(updated.contains("Linked: Target V3"));
    live.shutdown().await;
}

#[tokio::test]
async fn walk_only_sx_and_q_portals_in_raw_and_inline() {
    let replica = MockReplica::demo();
    let client = replica.connect().await.unwrap();
    let vfs = MdbaseVfs::connect_and_hydrate(client).await.unwrap();
    let root = vfs.service().attach("", "tester", None).await.unwrap();

    for mount in ["raw", "inline"] {
        let dir = walk_path(root.as_ref(), &[mount]).await.unwrap();
        dir.open(OpenFlags::read_only()).await.unwrap();
        let names: Vec<String> = dir
            .readdir()
            .await
            .unwrap()
            .into_iter()
            .map(|s| s.name)
            .collect();
        dir.clunk().await.unwrap();
        assert!(!names.iter().any(|n| n == "@sx" || n == "@q"));
    }

    create_file_all(
        root.as_ref(),
        &["raw", "notes"],
        "p.md",
        b"---\ntitle: Portal Note\n---\nLine: <{ title }>\n",
    )
    .await
    .unwrap();

    let raw_portal = String::from_utf8(
        read_file_all(
            root.as_ref(),
            &["raw", "@q", "@by", "title", "Portal Note", "@@", "p.md"],
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(raw_portal.contains("---"));
    assert!(raw_portal.contains("title: Portal Note"));

    let inline_portal = String::from_utf8(
        read_file_all(
            root.as_ref(),
            &["inline", "@q", "@by", "title", "Portal Note", "@@", "p.md"],
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(!inline_portal.contains("---"));
    assert!(inline_portal.contains("Line: Portal Note"));

    write_file_all(
        root.as_ref(),
        &["inline", "@q", "@by", "title", "Portal Note", "@@", "p.md"],
        b"Line: Portal Updated\n",
    )
    .await
    .unwrap();
    let raw_after = String::from_utf8(
        read_file_all(root.as_ref(), &["raw", "notes", "p.md"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(raw_after.contains("title: Portal Updated"));

    let sx_portal = String::from_utf8(
        read_file_all(
            root.as_ref(),
            &[
                "raw",
                "@sx",
                "@x",
                "<\\{((?:[^}]|\\}[^>])+)\\}>",
                "@cel",
                "$1",
                "@@",
                "notes",
                "p.md",
            ],
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(sx_portal.contains("---\ntitle: Portal Updated\n---"));
    assert!(sx_portal.contains("Line: Portal Updated"));
}

async fn verify_query_group_ops(root: &dyn Fid) -> false9::Result<()> {
    let grp_root = walk_path(root, &["q", "@group", "status", "@@"]).await?;
    grp_root.mkdir("review", 0o755).await?;
    grp_root.clunk().await?;

    let todo_dir = walk_path(root, &["q", "@group", "status", "@@", "todo"]).await?;
    let review_dir = walk_path(root, &["q", "@group", "status", "@@", "review"]).await?;
    todo_dir
        .rename_at("t1.md", review_dir.as_ref(), "t1.md")
        .await?;
    todo_dir.clunk().await?;
    review_dir.clunk().await?;

    let raw_t1_moved =
        String::from_utf8_lossy(&read_file_all(root, &["raw", "notes", "t1.md"]).await?)
            .into_owned();
    assert!(raw_t1_moved.contains("status: review"));

    create_file_all(
        root,
        &["q", "@group", "status", "@@", "done"],
        "t3.md",
        b"---\ntitle: Gamma\n---\nDone body\n",
    )
    .await?;
    let raw_t3 =
        String::from_utf8_lossy(&read_file_all(root, &["raw", "t3.md"]).await?).into_owned();
    assert!(raw_t3.contains("status: done"));
    Ok(())
}

#[tokio::test]
async fn query_combinators_invertible_groups_and_editable_table() {
    let replica = MockReplica::demo();
    let client = replica.connect().await.unwrap();
    let vfs = MdbaseVfs::connect_and_hydrate(client).await.unwrap();
    let root = vfs.service().attach("", "tester", None).await.unwrap();

    create_file_all(
        root.as_ref(),
        &["raw", "notes"],
        "t1.md",
        b"---\n# keep-t1\ntitle: Alpha\nstatus: todo\npriority: 2\n---\nOne\n",
    )
    .await
    .unwrap();
    create_file_all(
        root.as_ref(),
        &["raw", "notes"],
        "t2.md",
        b"---\ntitle: Beta\nstatus: done\npriority: 1\n---\nTwo\n",
    )
    .await
    .unwrap();

    let json_text = String::from_utf8(
        read_file_all(
            root.as_ref(),
            &[
                "q",
                "@where",
                "status == \"todo\"",
                "@order",
                "-priority",
                "@@",
                "@results.json",
            ],
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(json_text.contains("Alpha"));
    assert!(!json_text.contains("Beta"));

    let table_path = [
        "q",
        "@where",
        "priority >= 1",
        "@order",
        "-priority",
        "@@",
        "@table.md",
    ];
    let table_before =
        String::from_utf8(read_file_all(root.as_ref(), &table_path).await.unwrap()).unwrap();
    assert!(table_before.contains("Alpha") && table_before.contains("Beta"));
    let table_edited = table_before.replace("Alpha", "Alpha Edited");
    write_file_all(root.as_ref(), &table_path, table_edited.as_bytes())
        .await
        .unwrap();
    let raw_t1 = String::from_utf8(
        read_file_all(root.as_ref(), &["raw", "notes", "t1.md"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(raw_t1.contains("title: Alpha Edited"));
    assert!(raw_t1.contains("# keep-t1"));

    verify_query_group_ops(root.as_ref()).await.unwrap();
}

#[tokio::test]
async fn views_server_bases_and_mdbase_view_execution() {
    let replica = MockReplica::demo();
    let client = replica.connect().await.unwrap();
    let vfs = MdbaseVfs::connect_and_hydrate(client).await.unwrap();
    let root = vfs.service().attach("", "tester", None).await.unwrap();

    create_file_all(
        root.as_ref(),
        &["raw", "notes"],
        "v1.md",
        b"---\ntitle: V1Title\nstatus: todo\n---\nA\n",
    )
    .await
    .unwrap();
    create_file_all(
        root.as_ref(),
        &["raw", "notes"],
        "v2.md",
        b"---\ntitle: V2Title\nstatus: done\n---\nB\n",
    )
    .await
    .unwrap();

    let files_dir = walk_path(root.as_ref(), &["n", "mdbase", "files"])
        .await
        .unwrap();
    files_dir.mkdir("views", 0o755).await.unwrap();
    files_dir.clunk().await.unwrap();
    create_file_all(
        root.as_ref(),
        &["n", "mdbase", "files", "views"],
        "tasks.base",
        b"views:\n  - type: table\n    name: By Status\n    groupBy:\n      property: note.status\n      direction: ASC\n    order:\n      - file.name\n      - note.status\n      - note.title\n",
    )
    .await
    .unwrap();

    let view_json = String::from_utf8(
        read_file_all(
            root.as_ref(),
            &["views", "views", "tasks", "By-Status", "@view.json"],
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(view_json.contains("obsidian.base"));

    let table_path = ["views", "views", "tasks", "By-Status", "@table.md"];
    let table_before =
        String::from_utf8(read_file_all(root.as_ref(), &table_path).await.unwrap()).unwrap();
    assert!(table_before.contains("V1Title") && table_before.contains("V2Title"));
    write_file_all(
        root.as_ref(),
        &table_path,
        table_before.replace("V1Title", "V1Edited").as_bytes(),
    )
    .await
    .unwrap();

    let raw_v1 = String::from_utf8(
        read_file_all(root.as_ref(), &["raw", "notes", "v1.md"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(raw_v1.contains("title: V1Edited"));

    let todo_dir = walk_path(
        root.as_ref(),
        &["views", "views", "tasks", "By-Status", "todo"],
    )
    .await
    .unwrap();
    let done_dir = walk_path(
        root.as_ref(),
        &["views", "views", "tasks", "By-Status", "done"],
    )
    .await
    .unwrap();
    todo_dir
        .rename_at("v1.md", done_dir.as_ref(), "v1.md")
        .await
        .unwrap();
    todo_dir.clunk().await.unwrap();
    done_dir.clunk().await.unwrap();

    let raw_v1_moved = String::from_utf8(
        read_file_all(root.as_ref(), &["raw", "notes", "v1.md"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(raw_v1_moved.contains("status: done"));
}

#[tokio::test]
async fn plan9_namespace_ctl_seed_starter_9p_unmount_tx_and_external_srv() {
    let ext_ram = RamFs::new("ext-ram");
    let ext_root = ext_ram.attach("", "tester", None).await.unwrap();
    ext_root
        .create("hello.txt", OpenFlags::read_write(), 0o644, 0, None)
        .await
        .unwrap();
    ext_root.write(0, b"hello ext 9p").await.unwrap();
    ext_root.clunk().await.unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let _ = serve_tcp_with_listener(listener, ext_ram, None).await;
    });

    let replica = MockReplica::demo();
    let client = replica.connect().await.unwrap();
    let cfg = VfsConfig {
        extra_srv: vec![("ext".to_owned(), format!("tcp://{addr}"))],
        srv_dialer: Some(Arc::new(Proxy9pDialer)),
        ..Default::default()
    };
    let vfs = MdbaseVfs::connect_and_hydrate_with_config(client, cfg)
        .await
        .unwrap();
    let root = vfs.service().attach("", "tester", None).await.unwrap();

    let _ = ctl_write_read(root.as_ref(), &["ctl"], b"bind /srv/ext /ext\n")
        .await
        .unwrap();
    let ext_hello = read_file_all(root.as_ref(), &["ext", "hello.txt"])
        .await
        .unwrap();
    assert_eq!(ext_hello, b"hello ext 9p");

    let seeded = vfs.seed_starter_9p().await.unwrap();
    assert_eq!(seeded.len(), 4);
    let ns_text = String::from_utf8(
        read_file_all(root.as_ref(), &["n", "mdbase", "files", "_9p", "namespace"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(ns_text.contains("mount /srv/mdbase /n/mdbase"));

    let tx_id = String::from_utf8(
        read_file_all(root.as_ref(), &["n", "mdbase", "tx", "clone"])
            .await
            .unwrap(),
    )
    .unwrap();
    let tx_trim = tx_id.trim();
    write_file_all(
        root.as_ref(),
        &["n", "mdbase", "tx", tx_trim, "ops"],
        b"patch notes/welcome.md status=tx_ok\n",
    )
    .await
    .unwrap();
    let commit_reply = ctl_write_read(
        root.as_ref(),
        &["n", "mdbase", "tx", tx_trim, "ctl"],
        b"commit\n",
    )
    .await
    .unwrap();
    assert!(commit_reply.contains("committed 1 ops"));
    let welcome = String::from_utf8(
        read_file_all(root.as_ref(), &["raw", "notes", "welcome.md"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(welcome.contains("status: tx_ok"));

    // Unmounting /n/mdbase keeps /raw and /inline functional via retained live handles.
    let _ = ctl_write_read(root.as_ref(), &["ctl"], b"unmount /n/mdbase\n")
        .await
        .unwrap();
    assert!(walk_path(root.as_ref(), &["n", "mdbase"]).await.is_err());
    let inline_welcome = String::from_utf8(
        read_file_all(root.as_ref(), &["inline", "notes", "welcome.md"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(inline_welcome.contains("Edit this note directly over 9P!"));

    let _ = ctl_write_read(root.as_ref(), &["ctl"], b"unmount /raw\n")
        .await
        .unwrap();
    assert!(walk_path(root.as_ref(), &["raw"]).await.is_err());

    server_task.abort();
}
