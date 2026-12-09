use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use false9::dotfs::IndexEntry;
use false9::{DMTMP, Errno, Fid, OpenFlags, RamFs, Service, StatChanges};
use mdbase_connect_client::mock::MockReplica;
use mdbase_connect_client::types::{Create, Op, SubmitParams, Text, WaitFor, new_uuid_v7};
use mdbase_vfs::{IndexMode, MdbaseVfs, MutationIntent, ProjectionProvider};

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

#[tokio::test]
async fn root_mounts_hidden_dot_entries_and_aname_raw() {
    let replica = MockReplica::demo();
    let client = replica.connect().await.unwrap();
    let vfs = MdbaseVfs::connect_and_hydrate(client).await.unwrap();
    let svc = vfs.service();

    // Default attach exposes only `raw` in root readdir; `/.fs` and `/.mdbase` are walk-only.
    let root = svc.attach("", "tester", None).await.unwrap();
    let root_dir = walk_path(root.as_ref(), &[]).await.unwrap();
    root_dir.open(OpenFlags::read_only()).await.unwrap();
    let entries = root_dir.readdir().await.unwrap();
    root_dir.clunk().await.unwrap();
    let names: Vec<_> = entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["raw"]);

    // `/.fs` (watchable readonly) is walkable at root.
    let fs_index = read_file_all(root.as_ref(), &[".fs", "index"])
        .await
        .unwrap();
    let fs_index_text = String::from_utf8(fs_index).unwrap();
    assert!(fs_index_text.contains("/raw/notes/welcome.md"));
    let fs_caps = walk_path(root.as_ref(), &[".fs", "ctl"]).await.unwrap();
    fs_caps.open(OpenFlags::read_write()).await.unwrap();
    fs_caps.write(0, b"caps").await.unwrap();
    let caps_reply = String::from_utf8(fs_caps.read(0, 1024).await.unwrap().to_vec()).unwrap();
    fs_caps.clunk().await.unwrap();
    assert!(!caps_reply.contains("commit"));

    // Attaching with `aname = "raw"` directly targets `/raw` with full writable `.fs/`.
    let raw_direct = svc.attach("raw", "tester", None).await.unwrap();
    let raw_ctl = walk_path(raw_direct.as_ref(), &[".fs", "ctl"])
        .await
        .unwrap();
    raw_ctl.open(OpenFlags::read_write()).await.unwrap();
    raw_ctl.write(0, b"caps").await.unwrap();
    let raw_caps = String::from_utf8(raw_ctl.read(0, 1024).await.unwrap().to_vec()).unwrap();
    raw_ctl.clunk().await.unwrap();
    assert!(raw_caps.contains("commit"));
    assert!(raw_caps.contains("mkdir"));

    // `/.mdbase` status and ctl are walkable and hidden from `/`.
    let status_bytes = read_file_all(root.as_ref(), &[".mdbase", "status"])
        .await
        .unwrap();
    let status_text = String::from_utf8(status_bytes).unwrap();
    assert!(status_text.contains("\"connected\": true"));
    let md_ctl = walk_path(root.as_ref(), &[".mdbase", "ctl"]).await.unwrap();
    md_ctl.open(OpenFlags::read_write()).await.unwrap();
    md_ctl.write(0, b"sync").await.unwrap();
    let ctl_reply = String::from_utf8(md_ctl.read(0, 1024).await.unwrap().to_vec()).unwrap();
    md_ctl.clunk().await.unwrap();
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
        read_file_all(root.as_ref(), &[".mdbase", "errors"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(errors.contains("INVALID_TEST_MARKER"));

    let rej_bytes = read_file_all(root.as_ref(), &[".mdbase", "rejected", "notes__wanix.md"])
        .await
        .unwrap();
    assert_eq!(rej_bytes, bad_payload);

    // Removing the entry under `/.mdbase/rejected/` dismisses it.
    let rej_dir = walk_path(root.as_ref(), &[".mdbase", "rejected"])
        .await
        .unwrap();
    rej_dir.unlink_at("notes__wanix.md", false).await.unwrap();
    assert!(
        walk_path(root.as_ref(), &[".mdbase", "rejected", "notes__wanix.md"])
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

struct MockTagProjection {
    fs: Arc<RamFs>,
}

#[async_trait]
impl ProjectionProvider for MockTagProjection {
    fn mount_name(&self) -> &'static str {
        "views"
    }

    fn index_mode(&self) -> IndexMode {
        IndexMode::Indexed
    }

    fn service(&self) -> Arc<dyn Service> {
        self.fs.clone()
    }
}

#[tokio::test]
async fn slice2_primitives_catalog_patch_and_projection_mount() {
    let replica = MockReplica::demo();
    let client = replica.connect().await.unwrap();
    let vfs = MdbaseVfs::connect_and_hydrate(client).await.unwrap();

    // Seed a note with YAML comments & specific key order.
    let comment_note = "---\n# Keep this comment\ntitle: Original\nstatus: draft\ntags:\n  - alpha\n---\nBody text\n";
    vfs.store()
        .write_file(
            "notes/formatted.md",
            None,
            comment_note.as_bytes().to_vec().into(),
        )
        .await
        .unwrap();

    // ProjectedRecord uses mdbn-core Document + Catalog::membership.
    let projected = vfs.projected_records().await;
    let rec = projected
        .iter()
        .find(|r| r.path == "notes/formatted.md")
        .unwrap();
    assert!(rec.types.iter().any(|t| t == "note"));
    assert_eq!(rec.frontmatter["title"], "Original");

    // Apply MutationIntent::PatchRecord via mdbn_core::writer::write and confirm YAML comment/key order kept.
    let mut patch = BTreeMap::new();
    patch.insert("status".to_owned(), serde_json::json!("published"));
    vfs.apply_intent(MutationIntent::PatchRecord {
        path: "notes/formatted.md".to_owned(),
        set_fields: patch,
        remove_fields: Vec::new(),
        new_body: None,
        base_b3: None,
    })
    .await
    .unwrap();

    let (patched_bytes, _) = vfs.store().read_bytes("notes/formatted.md").await.unwrap();
    let patched_str = String::from_utf8(patched_bytes.to_vec()).unwrap();
    assert!(patched_str.contains("# Keep this comment"));
    assert!(patched_str.contains("status: published"));
    assert!(patched_str.contains("title: Original"));
    assert!(patched_str.contains("Body text"));

    // Dynamic Slice 2 projection mount/unmount in Namespace.
    let proj_ram = RamFs::new("mock-proj");
    let proj_root = proj_ram.attach("", "tester", None).await.unwrap();
    proj_root
        .create("summary.txt", OpenFlags::read_write(), 0o444, 0, None)
        .await
        .unwrap();
    proj_root.write(0, b"view ok").await.unwrap();
    proj_root.clunk().await.unwrap();
    let provider = Arc::new(MockTagProjection { fs: proj_ram });
    vfs.mount_projection(provider).await.unwrap();

    let root = vfs.service().attach("", "tester", None).await.unwrap();
    let summary = read_file_all(root.as_ref(), &["views", "summary.txt"])
        .await
        .unwrap();
    assert_eq!(summary, b"view ok");

    // `/.fs/index` at root also lists the mounted projection root.
    let (_seq, snapshot): (u64, Vec<IndexEntry>) = vfs
        .root_dotfs()
        .root_fid()
        .walk(&["index".to_owned()])
        .await
        .map_or_else(|_| (0, Vec::new()), |_| (1, Vec::new()));
    let _ = snapshot;
    let idx = String::from_utf8(
        read_file_all(root.as_ref(), &[".fs", "index"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(idx.contains("/views d "));

    vfs.unmount_projection("views").await.unwrap();
    assert!(walk_path(root.as_ref(), &["views"]).await.is_err());
}
