use std::sync::Arc;
use std::time::Duration;

use false9::dotfs::b3_hash;
use false9::{BindOptions, DMDIR, DMSYMLINK, Namespace, OpenFlags, RamFs, Service};

async fn walk_path(root: &dyn false9::Fid, comps: &[&str]) -> false9::Result<Arc<dyn false9::Fid>> {
    let owned: Vec<String> = comps.iter().map(|s| (*s).to_owned()).collect();
    let (_qids, opt) = root.walk(&owned).await?;
    opt.ok_or_else(|| false9::Error::not_found(comps.join("/")))
}

async fn read_all(root: &dyn false9::Fid, comps: &[&str]) -> false9::Result<Vec<u8>> {
    let f = walk_path(root, comps).await?;
    f.open(OpenFlags::read_only()).await?;
    let data = f.read(0, 1_048_576).await?.to_vec();
    f.clunk().await?;
    Ok(data)
}

async fn write_seed(fs: &RamFs, name: &str, perm: u32, data: &[u8]) -> false9::Result<()> {
    let fid = fs.attach("", "u", None).await?;
    fid.create(name, OpenFlags::read_write(), perm, 0, None)
        .await?;
    fid.write(0, data).await?;
    fid.clunk().await
}

#[tokio::test]
async fn namespace_union_bind_create_hidden_aname_and_unbind() {
    let upper = RamFs::new("upper");
    let lower = RamFs::new("lower");
    let hidden = RamFs::new("hidden");
    let alt = RamFs::new("alt");

    write_seed(&lower, "base.txt", 0o644, b"from-lower")
        .await
        .unwrap();
    write_seed(&lower, "shadow.txt", 0o644, b"lower-shadow")
        .await
        .unwrap();
    write_seed(&upper, "shadow.txt", 0o644, b"upper-shadow")
        .await
        .unwrap();
    write_seed(&hidden, "secret", 0o444, b"walk-only-secret")
        .await
        .unwrap();
    write_seed(&alt, "alt.txt", 0o644, b"alt-root")
        .await
        .unwrap();

    let ns = Namespace::new("test-ns");
    ns.bind("/union", lower, BindOptions::replace())
        .await
        .unwrap();
    let upper_svc: Arc<dyn Service> = Arc::<RamFs>::clone(&upper);
    ns.bind("/union", upper_svc, BindOptions::before().with_create(true))
        .await
        .unwrap();
    ns.bind_hidden("/.sys", hidden).await.unwrap();
    ns.bind_aname("alt", alt).await;

    let root = ns.attach("", "u", None).await.unwrap();
    // Root readdir omits hidden `/.sys`, lists `union`
    let root_list = walk_path(root.as_ref(), &[]).await.unwrap();
    root_list.open(OpenFlags::read_only()).await.unwrap();
    let root_names: Vec<_> = root_list
        .readdir()
        .await
        .unwrap()
        .into_iter()
        .map(|s| s.name)
        .collect();
    root_list.clunk().await.unwrap();
    assert_eq!(root_names, vec!["union"]);

    // Hidden mount is walkable but forbidden via direct `aname = ".sys"`
    assert_eq!(
        read_all(root.as_ref(), &[".sys", "secret"]).await.unwrap(),
        b"walk-only-secret"
    );
    assert!(ns.attach(".sys", "u", None).await.is_err());

    // Union order: `Before` shadows lower; `with_create(true)` routes creates into `upper`
    assert_eq!(
        read_all(root.as_ref(), &["union", "base.txt"])
            .await
            .unwrap(),
        b"from-lower"
    );
    assert_eq!(
        read_all(root.as_ref(), &["union", "shadow.txt"])
            .await
            .unwrap(),
        b"upper-shadow"
    );

    let union_dir = walk_path(root.as_ref(), &["union"]).await.unwrap();
    union_dir
        .create("new.txt", OpenFlags::read_write(), 0o644, 0, None)
        .await
        .unwrap();
    union_dir.write(0, b"created-in-upper").await.unwrap();
    union_dir.clunk().await.unwrap();
    assert_eq!(
        read_all(
            upper.attach("", "u", None).await.unwrap().as_ref(),
            &["new.txt"]
        )
        .await
        .unwrap(),
        b"created-in-upper"
    );

    // Direct aname works
    assert_eq!(
        read_all(
            ns.attach("alt", "u", None).await.unwrap().as_ref(),
            &["alt.txt"]
        )
        .await
        .unwrap(),
        b"alt-root"
    );

    // Unbind removes union mount cleanly
    assert!(ns.unbind("/union").await.unwrap());
    assert!(walk_path(root.as_ref(), &["union"]).await.is_err());
}

#[tokio::test]
async fn ramfs_symlinks_rename_and_dotfs_lifecycle() {
    let ram = RamFs::new("ramfs-test");
    let root = ram.attach("", "user", None).await.unwrap();

    // Start watching `.fs/events`
    let ev = walk_path(root.as_ref(), &[".fs", "events"]).await.unwrap();
    ev.open(OpenFlags::read_only()).await.unwrap();
    let seq_hdr = String::from_utf8(ev.read(0, 256).await.unwrap().to_vec()).unwrap();
    assert_eq!(seq_hdr, "seq 0\n");

    // Stage + commit via `.fs/ctl`
    let stage = walk_path(root.as_ref(), &[".fs", "stage"]).await.unwrap();
    stage
        .create("s1", OpenFlags::read_write(), 0o644, 0, None)
        .await
        .unwrap();
    stage.write(0, b"hello dotfs\n").await.unwrap();
    stage.clunk().await.unwrap();

    let ctl = walk_path(root.as_ref(), &[".fs", "ctl"]).await.unwrap();
    ctl.open(OpenFlags::read_write()).await.unwrap();
    ctl.write(0, b"mkdir /docs -").await.unwrap();
    assert!(
        String::from_utf8(ctl.read(0, 256).await.unwrap().to_vec())
            .unwrap()
            .starts_with("ok ")
    );
    ctl.write(0, b"commit s1 /docs/a.txt 0 1700000000 0644")
        .await
        .unwrap();
    let commit_reply = String::from_utf8(ctl.read(0, 512).await.unwrap().to_vec()).unwrap();
    let expected_hash = b3_hash(b"hello dotfs\n");
    assert!(commit_reply.contains(&expected_hash));

    // commit-hash reuses content-addressed blob without re-uploading
    ctl.write(
        0,
        format!("commit-hash {expected_hash} /docs/b.txt 0 1700000000 0644").as_bytes(),
    )
    .await
    .unwrap();
    let ch_reply = String::from_utf8(ctl.read(0, 512).await.unwrap().to_vec()).unwrap();
    assert!(ch_reply.starts_with("ok "));

    // Create symlink and verify readlink + dotfs index
    let docs_dir = walk_path(root.as_ref(), &["docs"]).await.unwrap();
    docs_dir.symlink("link.txt", "a.txt").await.unwrap();
    let sym = walk_path(root.as_ref(), &["docs", "link.txt"])
        .await
        .unwrap();
    assert_eq!(sym.readlink().await.unwrap(), "a.txt");
    assert_ne!(
        sym.stat().await.unwrap().qid.qtype.to_dm_bits() & DMSYMLINK,
        0
    );

    // Cross-dir rename_at + rmdir
    let root2 = ram.attach("", "user", None).await.unwrap();
    root2
        .create("tmpd", OpenFlags::read_only(), 0o755, DMDIR, None)
        .await
        .unwrap();
    root2.clunk().await.unwrap();
    let docs_mv = walk_path(root.as_ref(), &["docs"]).await.unwrap();
    let tmpd = walk_path(root.as_ref(), &["tmpd"]).await.unwrap();
    docs_mv
        .rename_at("b.txt", tmpd.as_ref(), "moved.txt")
        .await
        .unwrap();
    assert_eq!(
        read_all(root.as_ref(), &["tmpd", "moved.txt"])
            .await
            .unwrap(),
        b"hello dotfs\n"
    );

    // Verify events streamed promptly
    let streamed = tokio::time::timeout(Duration::from_secs(2), ev.read(0, 4096))
        .await
        .unwrap()
        .unwrap();
    let ev_text = String::from_utf8(streamed.to_vec()).unwrap();
    assert!(ev_text.contains("mkdir") || ev_text.contains("/docs"));
    ev.clunk().await.unwrap();

    // Index includes `/` and `/docs/link.txt` symlink line
    let index =
        String::from_utf8(read_all(root.as_ref(), &[".fs", "index"]).await.unwrap()).unwrap();
    assert!(index.contains("/ d "));
    assert!(index.contains("/docs/link.txt l "));
    ctl.write(0, b"rmtree /tmpd -").await.unwrap();
    assert!(
        String::from_utf8(ctl.read(0, 256).await.unwrap().to_vec())
            .unwrap()
            .starts_with("ok ")
    );
    ctl.clunk().await.unwrap();
}

#[tokio::test]
async fn namespace_union_rename_at() {
    let upper = RamFs::new("upper");
    let lower = RamFs::new("lower");
    write_seed(&upper, "u.txt", 0o644, b"upper-file")
        .await
        .unwrap();
    write_seed(&lower, "l.txt", 0o644, b"lower-file")
        .await
        .unwrap();

    let ns = Namespace::new("rename-ns");
    ns.bind("/union", lower, BindOptions::replace())
        .await
        .unwrap();
    ns.bind("/union", upper, BindOptions::before().with_create(true))
        .await
        .unwrap();

    let root = ns.attach("", "u", None).await.unwrap();
    let union_dir = walk_path(root.as_ref(), &["union"]).await.unwrap();
    union_dir.mkdir("sub", 0o755).await.unwrap();
    let sub_dir = walk_path(root.as_ref(), &["union", "sub"]).await.unwrap();

    // Intra-union rename in upper layer, union -> subdir, then subdir -> union
    union_dir
        .rename_at("u.txt", union_dir.as_ref(), "u2.txt")
        .await
        .unwrap();
    assert_eq!(
        read_all(root.as_ref(), &["union", "u2.txt"]).await.unwrap(),
        b"upper-file"
    );
    union_dir
        .rename_at("u2.txt", sub_dir.as_ref(), "inside.txt")
        .await
        .unwrap();
    assert_eq!(
        read_all(root.as_ref(), &["union", "sub", "inside.txt"])
            .await
            .unwrap(),
        b"upper-file"
    );
    sub_dir
        .rename_at("inside.txt", union_dir.as_ref(), "back.txt")
        .await
        .unwrap();
    assert_eq!(
        read_all(root.as_ref(), &["union", "back.txt"])
            .await
            .unwrap(),
        b"upper-file"
    );

    // Intra-union rename targeting entry residing only in lower layer
    union_dir
        .rename_at("l.txt", union_dir.as_ref(), "l2.txt")
        .await
        .unwrap();
    assert_eq!(
        read_all(root.as_ref(), &["union", "l2.txt"]).await.unwrap(),
        b"lower-file"
    );

    // Cross-layer rename from upper-owned file to lower-only subdir fails cleanly with Exdev
    let err = union_dir
        .rename_at("l2.txt", sub_dir.as_ref(), "cross.txt")
        .await
        .unwrap_err();
    assert_eq!(err.errno, false9::Errno::Exdev);
}
