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

struct MockHoleEval;

#[async_trait::async_trait]
impl false9::HoleEvaluator for MockHoleEval {
    async fn eval_hole(&self, expr: &str) -> false9::Result<false9::HoleEval> {
        let trimmed = expr.trim();
        let (val, editable) = match trimmed {
            "status" => ("open", true),
            "owner" => ("Alice", true),
            "empty_tag" => ("", true),
            "1 + 2" => ("3", false),
            _ => ("unknown", false),
        };
        Ok(false9::HoleEval {
            rendered: val.to_owned(),
            editable,
        })
    }
}

#[tokio::test]
async fn namespace_script_srv_ctl_dot_include_and_unmount_retention() {
    use std::collections::BTreeMap;

    let store = RamFs::new("store");
    let root_store = store.attach("", "u", None).await.unwrap();
    root_store.mkdir("records", 0o755).await.unwrap();
    root_store.mkdir("files", 0o755).await.unwrap();
    root_store.mkdir("_ns", 0o755).await.unwrap();
    let rec_dir = walk_path(root_store.as_ref(), &["records"]).await.unwrap();
    rec_dir
        .create("note.md", OpenFlags::read_write(), 0o644, 0, None)
        .await
        .unwrap();
    rec_dir.write(0, b"hello note\n").await.unwrap();
    rec_dir.clunk().await.unwrap();

    let file_dir = walk_path(root_store.as_ref(), &["files"]).await.unwrap();
    file_dir
        .create("logo.png", OpenFlags::read_write(), 0o644, 0, None)
        .await
        .unwrap();
    file_dir.write(0, b"PNGDATA").await.unwrap();
    file_dir.clunk().await.unwrap();

    let ns_dir = walk_path(root_store.as_ref(), &["_ns"]).await.unwrap();
    ns_dir
        .create("raw", OpenFlags::read_write(), 0o644, 0, None)
        .await
        .unwrap();
    ns_dir
        .write(
            0,
            b"bind -c /n/store/records /raw\nbind -ac /n/store/files /raw\n",
        )
        .await
        .unwrap();
    ns_dir.clunk().await.unwrap();
    root_store.clunk().await.unwrap();

    let ns = Namespace::new("script-ns");
    let srv = false9::SrvRegistry::new();
    srv.register("store", store, "ramfs store").await.unwrap();
    ns.bind("/srv", srv.service(), BindOptions::replace())
        .await
        .unwrap();
    let ctl_svc = false9::NsCtlService::new(Arc::clone(&ns), Arc::clone(&srv));
    ns.bind("/", ctl_svc, BindOptions::after()).await.unwrap();

    let script = "\
# mount store temporarily, import raw view, unmount scratch mountpoint!
mount -c /srv/store /n/store
. /n/store/_ns/raw
unmount /n/store
";
    false9::eval_namespace_script(&ns, &srv, script, &BTreeMap::new(), None)
        .await
        .unwrap();

    let root = ns.attach("", "u", None).await.unwrap();
    // `/raw` retains live Service handles even after `/n/store` was unmounted!
    assert_eq!(
        read_all(root.as_ref(), &["raw", "note.md"]).await.unwrap(),
        b"hello note\n"
    );
    assert_eq!(
        read_all(root.as_ref(), &["raw", "logo.png"]).await.unwrap(),
        b"PNGDATA"
    );
    // `/ns` prints active mounts and `/raw/.fs/index` merges both union layers
    let ns_text = String::from_utf8(read_all(root.as_ref(), &["ns"]).await.unwrap()).unwrap();
    assert!(ns_text.contains("/raw"));
    let idx_text = String::from_utf8(
        read_all(root.as_ref(), &["raw", ".fs", "index"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(idx_text.contains("/note.md"));
    assert!(idx_text.contains("/logo.png"));

    // Runtime write to `/ctl` can unmount `/raw`
    let ctl = walk_path(root.as_ref(), &["ctl"]).await.unwrap();
    ctl.open(OpenFlags::read_write()).await.unwrap();
    ctl.write(0, b"unmount /raw\n").await.unwrap();
    ctl.clunk().await.unwrap();
    assert!(walk_path(root.as_ref(), &["raw"]).await.is_err());
    root.clunk().await.unwrap();
}

#[tokio::test]
async fn structex_inline_roundtrip_code_skip_and_boundary_safety() {
    let spec = r"y/(?m)^```[^\n]*\n[\s\S]*?^```[ \t]*$|`[^`\n]+`|\\<\{/ x/<\{((?:[^}]|\}[^>])+)\}>/ cel($1)";
    let compiled = false9::parse_structex(spec).unwrap();
    let raw = "Status: <{ status }>\nOwner: <{ owner }>\nEscaped: \\<{ owner }>\nCode: `<{ status }>`\nMath: <{ 1 + 2 }>\n```\n<{ status }>\n```\nTag: <{ empty_tag }>\nNote: hello prose\n";

    let proj = false9::project_inline(&compiled, raw, &MockHoleEval)
        .await
        .unwrap();
    assert!(proj.rendered.contains("Status: open\n"));
    assert!(proj.rendered.contains("Owner: Alice\n"));
    assert!(proj.rendered.contains("Escaped: \\<{ owner }>\n"));
    assert!(proj.rendered.contains("Code: `<{ status }>`\n"));
    assert!(proj.rendered.contains("Math: 3\n"));
    assert!(proj.rendered.contains("```\n<{ status }>\n```"));

    // Strict GetPut law: no edit -> empty AlignedEdit
    assert!(
        false9::invert_inline_edit(&proj, &proj.rendered)
            .unwrap()
            .is_empty()
    );

    // Simultaneous edit: hole + prose + empty hole + adding new expression
    let edited = proj
        .rendered
        .replace("Status: open", "Status: done")
        .replace("Tag: \n", "Tag: urgent\n")
        .replace("hello prose", "updated <{ owner }>");
    let aligned = false9::invert_inline_edit(&proj, &edited).unwrap();
    assert_eq!(aligned.hole_updates.len(), 2);
    assert_eq!(aligned.hole_updates[0].expr.trim(), "status");
    assert_eq!(aligned.hole_updates[0].new_rendered, "done");
    assert_eq!(aligned.hole_updates[1].expr.trim(), "empty_tag");
    assert_eq!(aligned.hole_updates[1].new_rendered, "urgent");
    assert_ne!(aligned.raw_edits, Vec::new());
    let mut reconstructed = raw.to_owned();
    for rep in aligned.raw_edits.iter().rev() {
        reconstructed.replace_range(rep.start..rep.end, &rep.replacement);
    }
    assert!(reconstructed.contains("Note: updated <{ owner }>"));

    // Editing a non-invertible expression rejects safely
    let bad_computed = proj.rendered.replace("Math: 3", "Math: 9");
    let err = false9::invert_inline_edit(&proj, &bad_computed).unwrap_err();
    assert_eq!(err.errno, false9::Errno::Einval);

    // Editing across a literal/hole boundary rejects safely
    let bad_cross = proj.rendered.replace("Owner: Alice", "LeadBob");
    let err2 = false9::invert_inline_edit(&proj, &bad_cross).unwrap_err();
    assert_eq!(err2.errno, false9::Errno::Einval);
}

#[tokio::test]
async fn structex_subfiles_split_markdown_sections() {
    let spec = r#"{ n/\A---\r?\n([\s\S]*?)\r?\n---\r?\n/ file("frontmatter.yaml", $1) ; y/\A---\r?\n[\s\S]*?\r?\n---\r?\n/ file("body.md") }"#;
    let prog = false9::parse_structex(spec).unwrap();
    let doc = "---\ntitle: Demo\n---\nHello world\n";
    let slices = false9::project_subfiles(&prog, doc);
    assert_eq!(slices.len(), 2);
    assert_eq!(slices[0].rel_path, "frontmatter.yaml");
    assert_eq!(slices[0].content, "title: Demo");
    assert_eq!(slices[1].rel_path, "body.md");
    assert_eq!(slices[1].content, "Hello world\n");
}
