use mdbase_connect_client::mock::MockReplica;
use mdbase_vfs::{MdbaseVfs, OpenFlags, QidKind, SetAttr, VfsError, VfsHandle};

async fn walk_path(
    vfs: &MdbaseVfs,
    start: &VfsHandle,
    components: &[&str],
) -> mdbase_vfs::Result<VfsHandle> {
    let mut cur = start.clone();
    for &c in components {
        cur = vfs.walk_step(&cur, c).await?;
    }
    Ok(cur)
}

#[tokio::test]
async fn vfs_raw_crud_truncate_rename_and_binary_files() {
    let replica = MockReplica::demo();
    let client = replica.connect().await.unwrap();
    let vfs = MdbaseVfs::new(client).await.unwrap();
    let root = vfs.attach("").unwrap();

    // Root entries: ctl, raw
    let root_entries = vfs.readdir(&root).await.unwrap();
    let root_names: Vec<_> = root_entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(root_names, vec!["ctl", "raw"]);

    // Walk & read existing note
    let mut welcome = walk_path(&vfs, &root, &["raw", "notes", "welcome.md"])
        .await
        .unwrap();
    vfs.open(&mut welcome, OpenFlags::read_only())
        .await
        .unwrap();
    let bytes = vfs.read(&welcome, 0, 4096).await.unwrap();
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.contains("Welcome to mdbase-9p"));
    vfs.clunk(&mut welcome).await.unwrap();

    // Create a new folder via mkdir, then create & write a record inside it
    let raw_dir = walk_path(&vfs, &root, &["raw"]).await.unwrap();
    vfs.mkdir(&raw_dir, "inbox", 0o755).await.unwrap();

    let mut inbox_dir = walk_path(&vfs, &root, &["raw", "inbox"]).await.unwrap();
    vfs.create(
        &mut inbox_dir,
        "idea.md",
        OpenFlags::read_write().with_truncate(true),
        0o644,
    )
    .await
    .unwrap();
    let initial = b"---\ntitle: First Draft\n---\nHello world\n";
    vfs.write(&mut inbox_dir, 0, initial).await.unwrap();
    vfs.fsync(&mut inbox_dir).await.unwrap();
    vfs.clunk(&mut inbox_dir).await.unwrap();

    // Re-open with O_TRUNC and overwrite
    let mut idea = walk_path(&vfs, &root, &["raw", "inbox", "idea.md"])
        .await
        .unwrap();
    vfs.open(&mut idea, OpenFlags::read_write().with_truncate(true))
        .await
        .unwrap();
    let updated = b"---\ntitle: Second Draft\n---\nReplaced via O_TRUNC\n";
    vfs.write(&mut idea, 0, updated).await.unwrap();
    vfs.fsync(&mut idea).await.unwrap();
    vfs.clunk(&mut idea).await.unwrap();

    // Verify setattr(size = 0) truncation
    let mut idea_trunc = walk_path(&vfs, &root, &["raw", "inbox", "idea.md"])
        .await
        .unwrap();
    vfs.setattr(
        &mut idea_trunc,
        SetAttr {
            size: Some(0),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    vfs.open(&mut idea_trunc, OpenFlags::read_only())
        .await
        .unwrap();
    assert_eq!(vfs.read(&idea_trunc, 0, 1024).await.unwrap(), b"");
    vfs.clunk(&mut idea_trunc).await.unwrap();

    // Cross-folder rename from raw/inbox/idea.md -> raw/notes/promoted.md
    let inbox_dir = walk_path(&vfs, &root, &["raw", "inbox"]).await.unwrap();
    let notes_dir = walk_path(&vfs, &root, &["raw", "notes"]).await.unwrap();
    vfs.rename(&inbox_dir, "idea.md", &notes_dir, "promoted.md")
        .await
        .unwrap();

    assert!(matches!(
        walk_path(&vfs, &root, &["raw", "inbox", "idea.md"]).await,
        Err(VfsError::NotFound)
    ));
    let promoted = walk_path(&vfs, &root, &["raw", "notes", "promoted.md"])
        .await
        .unwrap();
    assert_eq!(promoted.qid.kind, QidKind::File);

    // Now inbox is empty -> rmdir succeeds
    vfs.unlink(&raw_dir, "inbox", true).await.unwrap();

    // Upload & read back a binary asset
    let mut assets_dir = walk_path(&vfs, &root, &["raw", "assets"]).await.unwrap();
    vfs.create(
        &mut assets_dir,
        "blob.bin",
        OpenFlags::read_write().with_truncate(true),
        0o644,
    )
    .await
    .unwrap();
    let bin: Vec<u8> = (0..5000_usize)
        .map(|i| u8::try_from(i % 256).unwrap())
        .collect();
    vfs.write(&mut assets_dir, 0, &bin).await.unwrap();
    vfs.fsync(&mut assets_dir).await.unwrap();
    vfs.clunk(&mut assets_dir).await.unwrap();

    let mut blob = walk_path(&vfs, &root, &["raw", "assets", "blob.bin"])
        .await
        .unwrap();
    vfs.open(&mut blob, OpenFlags::read_only()).await.unwrap();
    assert_eq!(vfs.read(&blob, 0, 10_000).await.unwrap(), bin);
    vfs.clunk(&mut blob).await.unwrap();

    // Unlink binary file
    let assets_dir = walk_path(&vfs, &root, &["raw", "assets"]).await.unwrap();
    vfs.unlink(&assets_dir, "blob.bin", false).await.unwrap();
}

#[tokio::test]
async fn vfs_qttmp_atomic_save_and_rejected_buffer_recovery() {
    let replica = MockReplica::demo();
    let client = replica.connect().await.unwrap();
    let vfs = MdbaseVfs::new(client).await.unwrap();
    let root = vfs.attach("").unwrap();

    let mut notes_dir = walk_path(&vfs, &root, &["raw", "notes"]).await.unwrap();

    // Editor atomic save: create temp file `.welcome.md.swp`, write, and rename over `welcome.md`
    let qid = vfs
        .create(
            &mut notes_dir,
            ".welcome.md.swp",
            OpenFlags::read_write().with_truncate(true),
            0o600,
        )
        .await
        .unwrap();
    assert_eq!(qid.kind, QidKind::Tmp);

    let atomic_body = b"---\ntitle: Atomic Update\n---\nSaved atomically via QTTMP\n";
    vfs.write(&mut notes_dir, 0, atomic_body).await.unwrap();
    vfs.fsync(&mut notes_dir).await.unwrap();
    vfs.clunk(&mut notes_dir).await.unwrap();

    let notes_dir = walk_path(&vfs, &root, &["raw", "notes"]).await.unwrap();
    vfs.rename(&notes_dir, ".welcome.md.swp", &notes_dir, "welcome.md")
        .await
        .unwrap();

    // Verify temp file is gone and real welcome.md contains atomic_body
    assert!(matches!(
        walk_path(&vfs, &root, &["raw", "notes", ".welcome.md.swp"]).await,
        Err(VfsError::NotFound)
    ));
    let mut welcome = walk_path(&vfs, &root, &["raw", "notes", "welcome.md"])
        .await
        .unwrap();
    vfs.open(&mut welcome, OpenFlags::read_only())
        .await
        .unwrap();
    assert_eq!(vfs.read(&welcome, 0, 4096).await.unwrap(), atomic_body);

    // Now test validation rejection: write `INVALID_TEST_MARKER` and fsync -> error + /ctl/rejected + /ctl/errors
    vfs.clunk(&mut welcome).await.unwrap();
    let mut welcome_w = walk_path(&vfs, &root, &["raw", "notes", "welcome.md"])
        .await
        .unwrap();
    vfs.open(&mut welcome_w, OpenFlags::read_write().with_truncate(true))
        .await
        .unwrap();
    let bad_doc = b"---\ntitle: Bad\n---\nContains INVALID_TEST_MARKER\n";
    vfs.write(&mut welcome_w, 0, bad_doc).await.unwrap();
    let err = vfs.fsync(&mut welcome_w).await.unwrap_err();
    assert!(matches!(err, VfsError::ValidationFailed(_)));

    // Check /ctl/rejected has the unsaved buffer and /ctl/errors recorded the issue
    let rej_dir = walk_path(&vfs, &root, &["ctl", "rejected"]).await.unwrap();
    let rej_entries = vfs.readdir(&rej_dir).await.unwrap();
    assert_eq!(rej_entries.len(), 1);
    let mut rej_file = vfs.walk_step(&rej_dir, &rej_entries[0].name).await.unwrap();
    vfs.open(&mut rej_file, OpenFlags::read_only())
        .await
        .unwrap();
    assert_eq!(vfs.read(&rej_file, 0, 4096).await.unwrap(), bad_doc);
    vfs.clunk(&mut rej_file).await.unwrap();

    let mut err_file = walk_path(&vfs, &root, &["ctl", "errors"]).await.unwrap();
    vfs.open(&mut err_file, OpenFlags::read_only())
        .await
        .unwrap();
    let err_log = String::from_utf8(vfs.read(&err_file, 0, 8192).await.unwrap()).unwrap();
    assert!(err_log.contains("invalid_record"));
    vfs.clunk(&mut err_file).await.unwrap();
}

#[tokio::test]
async fn vfs_live_changes_push_updates_cache_and_ctl_status() {
    let replica = MockReplica::demo();
    let client = replica.connect().await.unwrap();
    let vfs = MdbaseVfs::new(client).await.unwrap();
    let root = vfs.attach("").unwrap();

    // Out-of-band external record creation on replica
    replica
        .put_record_external("notes/from_phone.md", "---\ntitle: Mobile\n---\nSynced\n")
        .await;

    // Wait briefly for the background `changes` push task to update CollectionCache
    let mut found = false;
    for _ in 0..40 {
        if walk_path(&vfs, &root, &["raw", "notes", "from_phone.md"])
            .await
            .is_ok()
        {
            found = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(found, "live changes push should expose new record in /raw");

    // Check /ctl/status reflects updated record count
    let mut status_file = walk_path(&vfs, &root, &["ctl", "status"]).await.unwrap();
    vfs.open(&mut status_file, OpenFlags::read_only())
        .await
        .unwrap();
    let status_json: serde_json::Value =
        serde_json::from_slice(&vfs.read(&status_file, 0, 8192).await.unwrap()).unwrap();
    assert_eq!(status_json["cache"]["records"].as_u64(), Some(3));
    assert_eq!(status_json["connected"].as_bool(), Some(true));
}

#[tokio::test]
async fn vfs_auto_reconnects_and_syncs_after_session_drop() {
    use std::sync::Arc;
    use std::time::Duration;

    use mdbase_connect_client::{CollectionClient, ConnectedSession, SessionConnector};
    use tokio::sync::{Mutex, oneshot};

    struct KillableMockConnector {
        replica: MockReplica,
        kill_switches: Mutex<Vec<oneshot::Sender<()>>>,
    }

    #[async_trait::async_trait]
    impl SessionConnector for KillableMockConnector {
        async fn connect(&self) -> mdbase_connect_client::Result<ConnectedSession> {
            let (session, kill_tx) = self.replica.connect_session_with_kill_switch().await;
            self.kill_switches.lock().await.push(kill_tx);
            Ok(session)
        }
    }

    let replica = MockReplica::demo();
    let connector = Arc::new(KillableMockConnector {
        replica: replica.clone(),
        kill_switches: Mutex::new(Vec::new()),
    });
    let client = CollectionClient::connect_with_connector(connector.clone())
        .await
        .unwrap();
    let vfs = MdbaseVfs::new_with_poll_interval(client.clone(), Some(Duration::from_millis(50)))
        .await
        .unwrap();
    let root = vfs.attach("").unwrap();

    // Drop the underlying session and create a new record externally while disconnected.
    let kill = connector.kill_switches.lock().await.pop().unwrap();
    let _ = kill.send(());
    replica
        .put_record_external(
            "notes/after_reconnect.md",
            "---\ntitle: Recovered\n---\nSynced after reconnect\n",
        )
        .await;

    // CollectionCache must auto-reconnect, resync, and expose the new record in /raw.
    let mut found = false;
    for _ in 0..60 {
        if walk_path(&vfs, &root, &["raw", "notes", "after_reconnect.md"])
            .await
            .is_ok()
        {
            found = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        found,
        "VFS should auto-reconnect and sync external edits after disconnect"
    );
    assert!(client.reconnect_count() >= 1);

    // Verify writing back to mdbase also succeeds on the reconnected session.
    let mut notes_dir = walk_path(&vfs, &root, &["raw", "notes"]).await.unwrap();
    vfs.create(
        &mut notes_dir,
        "written_post_reconnect.md",
        OpenFlags::read_write().with_truncate(true),
        0o644,
    )
    .await
    .unwrap();
    vfs.write(
        &mut notes_dir,
        0,
        b"---\ntitle: Post Reconnect\n---\nWorks!\n",
    )
    .await
    .unwrap();
    vfs.clunk(&mut notes_dir).await.unwrap();

    let fetched = client
        .get(
            "notes/written_post_reconnect.md",
            mdbase_connect_client::types::Include {
                effective: None,
                body: None,
                document: Some(true),
                diagnostics: None,
            },
        )
        .await
        .unwrap();
    assert!(
        fetched
            .document
            .as_deref()
            .is_some_and(|d| d.contains("Works!"))
    );
}

#[tokio::test]
async fn vfs_rename_overwrites_existing_record() {
    let replica = MockReplica::demo();
    let client = replica.connect().await.unwrap();
    let vfs = MdbaseVfs::new(client.clone()).await.unwrap();
    let root = vfs.attach("").unwrap();

    // Create a second non-temp markdown note and rename it over notes/welcome.md.
    let mut notes_dir = walk_path(&vfs, &root, &["raw", "notes"]).await.unwrap();
    vfs.create(
        &mut notes_dir,
        "replacement.md",
        OpenFlags::read_write().with_truncate(true),
        0o644,
    )
    .await
    .unwrap();
    let replacement = b"---\ntitle: Replaced\n---\nOverwritten via POSIX rename\n";
    vfs.write(&mut notes_dir, 0, replacement).await.unwrap();
    vfs.clunk(&mut notes_dir).await.unwrap();

    let notes_dir = walk_path(&vfs, &root, &["raw", "notes"]).await.unwrap();
    vfs.rename(&notes_dir, "replacement.md", &notes_dir, "welcome.md")
        .await
        .unwrap();

    assert!(matches!(
        walk_path(&vfs, &root, &["raw", "notes", "replacement.md"]).await,
        Err(VfsError::NotFound)
    ));
    let mut welcome = walk_path(&vfs, &root, &["raw", "notes", "welcome.md"])
        .await
        .unwrap();
    vfs.open(&mut welcome, OpenFlags::read_only())
        .await
        .unwrap();
    assert_eq!(vfs.read(&welcome, 0, 4096).await.unwrap(), replacement);
    vfs.clunk(&mut welcome).await.unwrap();
}

async fn read_status_json(
    vfs: &MdbaseVfs,
    root: &VfsHandle,
) -> std::result::Result<serde_json::Value, Box<dyn std::error::Error>> {
    let mut status_file = walk_path(vfs, root, &["ctl", "status"]).await?;
    vfs.open(&mut status_file, OpenFlags::read_only()).await?;
    let bytes = vfs.read(&status_file, 0, 16_384).await?;
    vfs.clunk(&mut status_file).await?;
    Ok(serde_json::from_slice(&bytes)?)
}

#[tokio::test]
async fn vfs_content_cache_hits_and_remote_invalidation() {
    let replica = MockReplica::demo();
    let client = replica.connect().await.unwrap();
    let vfs = MdbaseVfs::new(client).await.unwrap();
    let root = vfs.attach("").unwrap();

    // Initial hydration caches all markdown docs and collection resource texts.
    let status0 = read_status_json(&vfs, &root).await.unwrap();
    assert!(
        status0["cache"]["cached_record_docs"].as_u64().unwrap_or(0) >= 2,
        "expected hydrated record docs in cache: {status0}"
    );
    assert!(
        status0["cache"]["cached_resource_texts"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "expected hydrated resource texts in cache: {status0}"
    );
    assert_eq!(status0["cache"]["hits"].as_u64(), Some(0));
    assert_eq!(status0["cache"]["misses"].as_u64(), Some(0));

    // Reading a record and a resource should hit the in-memory content cache with zero misses.
    let mut welcome = walk_path(&vfs, &root, &["raw", "notes", "welcome.md"])
        .await
        .unwrap();
    vfs.open(&mut welcome, OpenFlags::read_only())
        .await
        .unwrap();
    let bytes = vfs.read(&welcome, 0, 4096).await.unwrap();
    assert!(String::from_utf8(bytes).unwrap().contains("Welcome"));
    vfs.clunk(&mut welcome).await.unwrap();

    let mut cfg = walk_path(&vfs, &root, &["raw", "mdbase.yaml"])
        .await
        .unwrap();
    vfs.open(&mut cfg, OpenFlags::read_only()).await.unwrap();
    let cfg_bytes = vfs.read(&cfg, 0, 4096).await.unwrap();
    assert!(
        String::from_utf8(cfg_bytes)
            .unwrap()
            .contains("spec_version")
    );
    vfs.clunk(&mut cfg).await.unwrap();

    let status1 = read_status_json(&vfs, &root).await.unwrap();
    assert_eq!(status1["cache"]["hits"].as_u64(), Some(2));
    assert_eq!(status1["cache"]["misses"].as_u64(), Some(0));

    // Uploading a binary file caches its bytes in the bounded LRU blob cache.
    let mut assets_dir = walk_path(&vfs, &root, &["raw", "assets"]).await.unwrap();
    vfs.create(
        &mut assets_dir,
        "cached.bin",
        OpenFlags::read_write().with_truncate(true),
        0o644,
    )
    .await
    .unwrap();
    let bin = vec![0xAB_u8; 1024];
    vfs.write(&mut assets_dir, 0, &bin).await.unwrap();
    vfs.clunk(&mut assets_dir).await.unwrap();

    let mut blob = walk_path(&vfs, &root, &["raw", "assets", "cached.bin"])
        .await
        .unwrap();
    vfs.open(&mut blob, OpenFlags::read_only()).await.unwrap();
    assert_eq!(vfs.read(&blob, 0, 4096).await.unwrap(), bin);
    vfs.clunk(&mut blob).await.unwrap();

    let status2 = read_status_json(&vfs, &root).await.unwrap();
    assert_eq!(status2["cache"]["cached_file_blobs"].as_u64(), Some(1));
    assert_eq!(status2["cache"]["cached_file_bytes"].as_u64(), Some(1024));
    assert_eq!(status2["cache"]["hits"].as_u64(), Some(3));
    assert_eq!(status2["cache"]["misses"].as_u64(), Some(0));

    // External remote update refreshes the cached record content with zero cache misses.
    let remote_text = "---\ntitle: Updated Remotely\n---\nFresh from remote push\n";
    replica
        .put_record_external("notes/welcome.md", remote_text)
        .await;

    let mut updated = false;
    for _ in 0..40 {
        let mut h = walk_path(&vfs, &root, &["raw", "notes", "welcome.md"])
            .await
            .unwrap();
        vfs.open(&mut h, OpenFlags::read_only()).await.unwrap();
        let data = vfs.read(&h, 0, 4096).await.unwrap();
        vfs.clunk(&mut h).await.unwrap();
        if data == remote_text.as_bytes() {
            updated = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(
        updated,
        "remote push should refresh cached record content in-place"
    );
    let status3 = read_status_json(&vfs, &root).await.unwrap();
    assert_eq!(status3["cache"]["misses"].as_u64(), Some(0));
}

#[tokio::test]
async fn vfs_ctl_events_streams_remote_and_local_changes() {
    use std::time::Duration;

    let replica = MockReplica::demo();
    let client = replica.connect().await.unwrap();
    let vfs = MdbaseVfs::new(client).await.unwrap();
    let root = vfs.attach("").unwrap();

    // Verify /ctl/events is listed in /ctl
    let ctl_dir = walk_path(&vfs, &root, &["ctl"]).await.unwrap();
    let ctl_entries = vfs.readdir(&ctl_dir).await.unwrap();
    assert!(ctl_entries.iter().any(|e| e.name == "events"));

    // Open /ctl/events and spawn a blocking reader before any change occurs.
    let mut events = walk_path(&vfs, &root, &["ctl", "events"]).await.unwrap();
    vfs.open(&mut events, OpenFlags::read_only()).await.unwrap();

    let vfs_reader = vfs.clone();
    let reader_task = tokio::spawn(async move {
        let bytes = vfs_reader.read(&events, 0, 4096).await.unwrap();
        (events, bytes)
    });

    tokio::time::sleep(Duration::from_millis(30)).await;
    replica
        .put_record_external(
            "notes/remote_evt.md",
            "---\ntitle: Remote\n---\nPushed event\n",
        )
        .await;

    let (mut events, chunk) = tokio::time::timeout(Duration::from_secs(2), reader_task)
        .await
        .expect("blocking /ctl/events read should unblock on remote change")
        .unwrap();
    let text = String::from_utf8(chunk).unwrap();
    let first_line = text
        .lines()
        .next()
        .expect("expected at least one NDJSON line");
    let ev: serde_json::Value = serde_json::from_str(first_line).unwrap();
    assert_eq!(ev["kind"].as_str(), Some("put"));
    assert_eq!(ev["path"].as_str(), Some("notes/remote_evt.md"));
    assert_eq!(ev["entity"].as_str(), Some("record"));
    assert_eq!(ev["source"].as_str(), Some("remote"));
    assert!(ev["view_gen"].as_u64().unwrap_or(0) > 0);

    // Local create + unlink should also emit NDJSON events on the same stream.
    let mut notes_dir = walk_path(&vfs, &root, &["raw", "notes"]).await.unwrap();
    vfs.create(
        &mut notes_dir,
        "local_evt.md",
        OpenFlags::read_write().with_truncate(true),
        0o644,
    )
    .await
    .unwrap();
    vfs.write(&mut notes_dir, 0, b"---\ntitle: Local\n---\nHi\n")
        .await
        .unwrap();
    vfs.clunk(&mut notes_dir).await.unwrap();

    let notes_dir = walk_path(&vfs, &root, &["raw", "notes"]).await.unwrap();
    vfs.unlink(&notes_dir, "local_evt.md", false).await.unwrap();

    let mut seen_local_put = false;
    let mut seen_local_remove = false;
    for _ in 0..8 {
        let chunk = tokio::time::timeout(Duration::from_secs(2), vfs.read(&events, 0, 4096))
            .await
            .expect("expected local events on /ctl/events")
            .unwrap();
        let batch = String::from_utf8(chunk).unwrap();
        for line in batch.lines() {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            // Replicas echo our own submits on the `changes` push stream, so whichever
            // (receipt or push) arrives first deduplicates the other.
            if v["path"].as_str() == Some("notes/local_evt.md")
                && matches!(v["source"].as_str(), Some("local" | "remote"))
            {
                if v["kind"].as_str() == Some("put") {
                    seen_local_put = true;
                } else if v["kind"].as_str() == Some("remove") {
                    seen_local_remove = true;
                }
            }
        }
        if seen_local_put && seen_local_remove {
            break;
        }
    }
    assert!(seen_local_put, "expected local put event");
    assert!(seen_local_remove, "expected local remove event");
    vfs.clunk(&mut events).await.unwrap();
}
