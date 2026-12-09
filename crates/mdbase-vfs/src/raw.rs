use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use async_trait::async_trait;
use mdbase_connect_client::CollectionClient;
use mdbase_connect_client::error::MdbaseError;
use mdbase_connect_client::types::{
    B16, B32, Create, Delete, DocVersion, Document, FileDelete, FileMove, Include, Op,
    ReceiptState, RecordTarget, Rename, ResourceDelete, ResourcePut, ResourceState, ResourceView,
    SubmitParams, Text, WaitFor, new_uuid_v7, sha256_hash,
};
use tokio::sync::RwLock;

use crate::cache::{CachedEntry, CollectionCache, FileMeta, RecordMeta, ResourceMeta};
use crate::ctl::CtlState;
use crate::error::{Result, VfsError};
use crate::namespace::{Namespace, OpenHandle};
use crate::qid::{Qid, qid_dir, qid_file};
use crate::staging::StagingStore;
use crate::types::{DirEntry, EntryAttr, OpenFlags, SetAttr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawKind {
    Record,
    Resource,
    File,
}

pub enum RawOpenState {
    Staged {
        path: String,
    },
    Buffer {
        path: String,
        kind: RawKind,
        is_new: bool,
        id: Option<B16>,
        base_revision: Option<B32>,
        base_doc: Option<String>,
        data: Vec<u8>,
        dirty: bool,
    },
}

/// 1:1 read/write collection passthrough mounted at `/raw`.
pub struct RawNamespace {
    client: Arc<CollectionClient>,
    cache: Arc<CollectionCache>,
    ctl: Arc<CtlState>,
    staging: StagingStore,
    pending_truncates: RwLock<BTreeSet<String>>,
}

struct CommitContext<'a> {
    path: &'a str,
    kind: RawKind,
    is_new: bool,
    id: Option<B16>,
    base_revision: Option<B32>,
    base_doc: Option<String>,
    record_validation_errors: bool,
}

const fn include_document() -> Include {
    Include {
        effective: None,
        body: None,
        document: Some(true),
        diagnostics: None,
    }
}

fn submit_confirmed_params(ops: Vec<Op>, include: Option<Include>) -> SubmitParams {
    SubmitParams {
        ops,
        mutation_id: Some(new_uuid_v7()),
        conflict_mode: None,
        timezone: None,
        allow_partial: None,
        mutation_ids: None,
        dry_run: None,
        include,
        wait: Some(WaitFor::Confirmed),
        validation: None,
        source: None,
        room: None,
    }
}

impl RawNamespace {
    #[must_use]
    pub fn new(
        client: Arc<CollectionClient>,
        cache: Arc<CollectionCache>,
        ctl: Arc<CtlState>,
    ) -> Self {
        Self {
            client,
            cache,
            ctl,
            staging: StagingStore::new(),
            pending_truncates: RwLock::new(BTreeSet::new()),
        }
    }

    fn classify_new_path(path: &str) -> RawKind {
        if is_resource_path(path) {
            RawKind::Resource
        } else if is_markdown_path(path) {
            RawKind::Record
        } else {
            RawKind::File
        }
    }

    fn entry_to_attr(entry: &CachedEntry) -> EntryAttr {
        let qid = qid_file("raw", &entry.qid_key(), entry.version());
        let ns = entry.mtime_ms().unwrap_or(0).saturating_mul(1_000_000);
        EntryAttr {
            qid,
            mode: 0o644,
            // Report nlink=2 on virtual collection files so Vim/Neovim (`backupcopy=auto`)
            // prefers in-place truncation over swap-rename churn where supported.
            nlink: 2,
            size: entry.size(),
            atime_ns: ns,
            mtime_ns: ns,
            ctime_ns: ns,
        }
    }

    async fn commit_bytes(
        &self,
        ctx: CommitContext<'_>,
        data: &[u8],
    ) -> Result<(Option<B16>, Option<B32>)> {
        match ctx.kind {
            RawKind::Record => self.commit_record(ctx, data).await,
            RawKind::Resource => self.commit_resource(ctx, data).await,
            RawKind::File => self.commit_file(ctx, data).await,
        }
    }

    async fn record_write_rejection(
        &self,
        ctx: &CommitContext<'_>,
        op_label: &str,
        err: &MdbaseError,
        data: &[u8],
    ) {
        if ctx.record_validation_errors || !err.is_invalid_record() {
            tracing::warn!(
                path = %ctx.path,
                op = op_label,
                error = %err,
                "mdbase rejected write (saved to /ctl/rejected)"
            );
            self.ctl.record_error(ctx.path, op_label, err).await;
            self.ctl.save_rejected(ctx.path, data.to_vec()).await;
        }
    }

    async fn commit_record(
        &self,
        ctx: CommitContext<'_>,
        data: &[u8],
    ) -> Result<(Option<B16>, Option<B32>)> {
        let doc = match std::str::from_utf8(data) {
            Ok(s) => s.to_owned(),
            Err(e) => {
                let msg = format!("record is not valid UTF-8: {e}");
                self.ctl
                    .record_vfs_error(ctx.path, "commit_record", "invalid_utf8", &msg)
                    .await;
                self.ctl.save_rejected(ctx.path, data.to_vec()).await;
                return Err(VfsError::InvalidInput(msg));
            }
        };

        let rec_id = ctx.id.unwrap_or_else(new_uuid_v7);
        let op = if ctx.is_new || ctx.id.is_none() {
            Op::Create(Create {
                id: rec_id,
                path: Some(ctx.path.to_owned()),
                type_name: None,
                frontmatter: None,
                body: None,
                document: Some(Text::Inline(doc.clone())),
            })
        } else {
            Op::Document(Document {
                id: rec_id,
                base: ctx.base_doc.as_ref().map(|b| DocVersion {
                    path: ctx.path.to_owned(),
                    doc: Text::Inline(b.clone()),
                }),
                new: Some(DocVersion {
                    path: ctx.path.to_owned(),
                    doc: Text::Inline(doc.clone()),
                }),
                if_revision: ctx.base_revision,
            })
        };

        let include_doc = Some(include_document());
        let receipts = match self
            .client
            .submit(submit_confirmed_params(vec![op], include_doc))
            .await
        {
            Ok(r) => r,
            Err(e) => {
                self.record_write_rejection(&ctx, "submit_record", &e, data)
                    .await;
                return Err(map_mdbase_err(&e));
            }
        };

        let receipt = receipts
            .into_iter()
            .next()
            .ok_or_else(|| VfsError::Io("replica returned empty receipts list".into()))?;

        if receipt.state == ReceiptState::Rejected {
            let err = receipt.problem.map_or_else(
                || MdbaseError::Wire("mutation rejected".into()),
                MdbaseError::from_problem,
            );
            self.record_write_rejection(&ctx, "submit_record", &err, data)
                .await;
            return Err(map_mdbase_err(&err));
        }

        tracing::info!(
            path = %ctx.path,
            is_new = ctx.is_new,
            state = ?receipt.state,
            seq = ?receipt.seq,
            bytes = data.len(),
            "synced record to mdbase"
        );

        if let Some(view) = receipt.records.and_then(|mut v| v.pop()) {
            let out_id = view.id;
            let out_rev = view.revision;
            self.cache.upsert_record(&view).await;
            Ok((Some(out_id), Some(out_rev)))
        } else if let Ok(view) = self
            .client
            .get(RecordTarget::Id(rec_id), include_document())
            .await
        {
            let out_id = view.id;
            let out_rev = view.revision;
            self.cache.upsert_record(&view).await;
            Ok((Some(out_id), Some(out_rev)))
        } else {
            Ok((Some(rec_id), Some(sha256_hash(doc.as_bytes()))))
        }
    }

    async fn commit_resource(
        &self,
        ctx: CommitContext<'_>,
        data: &[u8],
    ) -> Result<(Option<B16>, Option<B32>)> {
        let doc = match std::str::from_utf8(data) {
            Ok(s) => s.to_owned(),
            Err(e) => {
                let msg = format!("resource is not valid UTF-8: {e}");
                self.ctl
                    .record_vfs_error(ctx.path, "commit_resource", "invalid_utf8", &msg)
                    .await;
                self.ctl.save_rejected(ctx.path, data.to_vec()).await;
                return Err(VfsError::InvalidInput(msg));
            }
        };
        let op = Op::ResourcePut(ResourcePut {
            path: ctx.path.to_owned(),
            doc: Text::Inline(doc.clone()),
            base_revision: ctx.base_revision,
            must_not_exist: if ctx.is_new { Some(true) } else { None },
        });
        let receipts = match self
            .client
            .submit(submit_confirmed_params(vec![op], None))
            .await
        {
            Ok(r) => r,
            Err(e) => {
                if ctx.record_validation_errors || !e.is_invalid_record() {
                    tracing::warn!(
                        path = %ctx.path,
                        error = %e,
                        "mdbase rejected resource write (saved to /ctl/rejected)"
                    );
                    self.ctl.record_error(ctx.path, "submit_resource", &e).await;
                    self.ctl.save_rejected(ctx.path, data.to_vec()).await;
                }
                return Err(map_mdbase_err(&e));
            }
        };
        let receipt = receipts.into_iter().next();
        if let Some(ref r) = receipt
            && r.state == ReceiptState::Rejected
        {
            let err = r.problem.clone().map_or_else(
                || MdbaseError::Wire("resource write rejected".into()),
                MdbaseError::from_problem,
            );
            if ctx.record_validation_errors || !err.is_invalid_record() {
                tracing::warn!(
                    path = %ctx.path,
                    error = %err,
                    "mdbase rejected resource mutation (saved to /ctl/rejected)"
                );
                self.ctl
                    .record_error(ctx.path, "submit_resource", &err)
                    .await;
                self.ctl.save_rejected(ctx.path, data.to_vec()).await;
            }
            return Err(map_mdbase_err(&err));
        }

        tracing::info!(
            path = %ctx.path,
            is_new = ctx.is_new,
            state = ?receipt.as_ref().map(|r| r.state),
            seq = ?receipt.as_ref().and_then(|r| r.seq),
            bytes = data.len(),
            "synced resource to mdbase"
        );

        let rev = sha256_hash(doc.as_bytes());
        self.cache
            .upsert_resource(&ResourceView {
                path: ctx.path.to_owned(),
                revision: rev,
                size: u64::try_from(doc.len()).unwrap_or(u64::MAX),
                state: ResourceState::Confirmed,
                text: Some(doc),
            })
            .await;
        Ok((None, Some(rev)))
    }

    async fn commit_file(
        &self,
        ctx: CommitContext<'_>,
        data: &[u8],
    ) -> Result<(Option<B16>, Option<B32>)> {
        let replace = if ctx.is_new {
            None
        } else {
            match (ctx.id, ctx.base_revision) {
                (Some(fid), Some(rev)) => Some((fid, rev)),
                _ => None,
            }
        };

        let receipt = match self.client.upload_file(ctx.path, data, replace).await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(
                    path = %ctx.path,
                    error = %e,
                    "mdbase rejected file upload (saved to /ctl/rejected)"
                );
                self.ctl.record_error(ctx.path, "upload_file", &e).await;
                self.ctl.save_rejected(ctx.path, data.to_vec()).await;
                return Err(map_mdbase_err(&e));
            }
        };
        if receipt.state == ReceiptState::Rejected {
            let err = receipt.problem.map_or_else(
                || MdbaseError::Wire("file upload rejected".into()),
                MdbaseError::from_problem,
            );
            tracing::warn!(
                path = %ctx.path,
                error = %err,
                "mdbase rejected file upload receipt (saved to /ctl/rejected)"
            );
            self.ctl.record_error(ctx.path, "upload_file", &err).await;
            self.ctl.save_rejected(ctx.path, data.to_vec()).await;
            return Err(map_mdbase_err(&err));
        }

        tracing::info!(
            path = %ctx.path,
            is_new = ctx.is_new,
            state = ?receipt.state,
            seq = ?receipt.seq,
            bytes = data.len(),
            "synced file to mdbase"
        );

        if let Ok(view) = self.client.get_file(ctx.path).await {
            let out_id = view.id;
            let out_rev = view.digest;
            self.cache.upsert_file(&view).await;
            self.cache
                .put_file_bytes(out_id, out_rev, data.to_vec())
                .await;
            Ok((Some(out_id), Some(out_rev)))
        } else {
            Ok((ctx.id, Some(sha256_hash(data))))
        }
    }

    async fn open_record_buffer(&self, meta: &RecordMeta, truncate: bool) -> Result<RawOpenState> {
        if let Some(base_text) = self.cache.get_record_doc(meta.id, meta.revision).await {
            let data = if truncate {
                Vec::new()
            } else {
                base_text.as_bytes().to_vec()
            };
            return Ok(RawOpenState::Buffer {
                path: meta.path.clone(),
                kind: RawKind::Record,
                is_new: false,
                id: Some(meta.id),
                base_revision: Some(meta.revision),
                base_doc: Some(base_text),
                data,
                dirty: truncate,
            });
        }

        let rec = self
            .client
            .get(RecordTarget::Id(meta.id), include_document())
            .await
            .map_err(|e| map_mdbase_err(&e))?;
        self.cache.upsert_record(&rec).await;
        let base_text = rec.document.unwrap_or_default();
        let data = if truncate {
            Vec::new()
        } else {
            base_text.as_bytes().to_vec()
        };
        Ok(RawOpenState::Buffer {
            path: rec.path,
            kind: RawKind::Record,
            is_new: false,
            id: Some(rec.id),
            base_revision: Some(rec.revision),
            base_doc: Some(base_text),
            data,
            dirty: truncate,
        })
    }

    async fn open_resource_buffer(
        &self,
        meta: &ResourceMeta,
        truncate: bool,
    ) -> Result<RawOpenState> {
        if let Some(base_text) = self
            .cache
            .get_resource_text(&meta.path, meta.revision)
            .await
        {
            let data = if truncate {
                Vec::new()
            } else {
                base_text.as_bytes().to_vec()
            };
            return Ok(RawOpenState::Buffer {
                path: meta.path.clone(),
                kind: RawKind::Resource,
                is_new: false,
                id: None,
                base_revision: Some(meta.revision),
                base_doc: Some(base_text),
                data,
                dirty: truncate,
            });
        }

        let res = self
            .client
            .get_resource(&meta.path)
            .await
            .map_err(|e| map_mdbase_err(&e))?;
        self.cache.upsert_resource(&res).await;
        let base_text = res.text.unwrap_or_default();
        let data = if truncate {
            Vec::new()
        } else {
            base_text.as_bytes().to_vec()
        };
        Ok(RawOpenState::Buffer {
            path: res.path,
            kind: RawKind::Resource,
            is_new: false,
            id: None,
            base_revision: Some(res.revision),
            base_doc: Some(base_text),
            data,
            dirty: truncate,
        })
    }

    async fn open_file_buffer(&self, meta: &FileMeta, truncate: bool) -> Result<RawOpenState> {
        if truncate {
            return Ok(RawOpenState::Buffer {
                path: meta.path.clone(),
                kind: RawKind::File,
                is_new: false,
                id: Some(meta.id),
                base_revision: Some(meta.revision),
                base_doc: None,
                data: Vec::new(),
                dirty: true,
            });
        }

        if let Some(bytes) = self.cache.get_file_bytes(meta.id, meta.revision).await {
            return Ok(RawOpenState::Buffer {
                path: meta.path.clone(),
                kind: RawKind::File,
                is_new: false,
                id: Some(meta.id),
                base_revision: Some(meta.revision),
                base_doc: None,
                data: bytes,
                dirty: false,
            });
        }

        let (view, bytes) = self
            .client
            .read_file(RecordTarget::Id(meta.id), None, None)
            .await
            .map_err(|e| map_mdbase_err(&e))?;
        self.cache.upsert_file(&view).await;
        self.cache
            .put_file_bytes(view.id, view.digest, bytes.clone())
            .await;
        Ok(RawOpenState::Buffer {
            path: view.path,
            kind: RawKind::File,
            is_new: false,
            id: Some(view.id),
            base_revision: Some(view.digest),
            base_doc: None,
            data: bytes,
            dirty: false,
        })
    }

    async fn rename_staged(
        &self,
        old_path: &str,
        new_path: &str,
        new_name: &str,
        staged: crate::staging::StagedFile,
    ) -> Result<()> {
        if StagingStore::is_temp_name(new_name) {
            self.staging.create(new_path, true).await;
            self.staging.write(new_path, 0, &staged.data).await;
            return Ok(());
        }
        if self.cache.is_dir(new_path).await {
            // Restore staged file on error.
            self.staging.create(old_path, true).await;
            self.staging.write(old_path, 0, &staged.data).await;
            return Err(VfsError::IsDir);
        }
        self.pending_truncates.write().await.remove(new_path);
        let existing = self.cache.lookup(new_path).await;
        let (kind, is_new, id, base_revision, base_doc) = match existing {
            Some(CachedEntry::Record(m)) => {
                // Include `base` so `Op::Document` is classified as `records.edit` (3-way merge)
                // rather than `records.create`. Prefer cached doc to avoid an extra round-trip.
                let (rev, doc) =
                    if let Some(cached_doc) = self.cache.get_record_doc(m.id, m.revision).await {
                        (m.revision, Some(cached_doc))
                    } else {
                        match self
                            .client
                            .get(RecordTarget::Id(m.id), include_document())
                            .await
                        {
                            Ok(view) => (view.revision, view.document),
                            Err(_) => (m.revision, None),
                        }
                    };
                (RawKind::Record, false, Some(m.id), Some(rev), doc)
            }
            Some(CachedEntry::Resource(m)) => {
                (RawKind::Resource, false, None, Some(m.revision), None)
            }
            Some(CachedEntry::File(m)) => {
                (RawKind::File, false, Some(m.id), Some(m.revision), None)
            }
            None => (Self::classify_new_path(new_path), true, None, None, None),
        };
        self.commit_bytes(
            CommitContext {
                path: new_path,
                kind,
                is_new,
                id,
                base_revision,
                base_doc,
                record_validation_errors: true,
            },
            &staged.data,
        )
        .await
        .map(|_| ())
    }

    async fn rename_entry(&self, entry: CachedEntry, old_path: &str, new_path: &str) -> Result<()> {
        if self.cache.is_dir(new_path).await {
            return Err(VfsError::IsDir);
        }
        self.pending_truncates.write().await.remove(old_path);
        self.pending_truncates.write().await.remove(new_path);

        if let Some(dest_entry) = self.cache.lookup(new_path).await {
            return self
                .rename_overwrite(entry, dest_entry, old_path, new_path)
                .await;
        }

        match entry {
            CachedEntry::Record(meta) => {
                let op = Op::Rename(Rename {
                    id: meta.id,
                    from: old_path.to_owned(),
                    to: new_path.to_owned(),
                    update_refs: true,
                    if_revision: Some(meta.revision),
                });
                let include_doc = Some(Include {
                    effective: None,
                    body: None,
                    document: Some(true),
                    diagnostics: None,
                });
                let receipts = self
                    .client
                    .submit(submit_confirmed_params(vec![op], include_doc))
                    .await
                    .map_err(|e| map_mdbase_err(&e))?;
                check_receipts(receipts, &self.ctl, old_path, "rename").await?;
                tracing::info!(from = %old_path, to = %new_path, "synced record rename to mdbase");
                self.cache.remove_path(old_path, true).await;
                if let Ok(rec) = self
                    .client
                    .get(
                        RecordTarget::Id(meta.id),
                        Include {
                            effective: None,
                            body: None,
                            document: Some(true),
                            diagnostics: None,
                        },
                    )
                    .await
                {
                    self.cache.upsert_record(&rec).await;
                }
            }
            CachedEntry::File(meta) => {
                let op = Op::FileMove(FileMove {
                    id: meta.id,
                    from: old_path.to_owned(),
                    to: new_path.to_owned(),
                    update_refs: true,
                    if_revision: Some(meta.revision),
                });
                let receipts = self
                    .client
                    .submit(submit_confirmed_params(vec![op], None))
                    .await
                    .map_err(|e| map_mdbase_err(&e))?;
                check_receipts(receipts, &self.ctl, old_path, "file_move").await?;
                tracing::info!(from = %old_path, to = %new_path, "synced file move to mdbase");
                self.cache.remove_path(old_path, true).await;
                if let Ok(f) = self.client.get_file(RecordTarget::Id(meta.id)).await {
                    self.cache.upsert_file(&f).await;
                }
            }
            CachedEntry::Resource(meta) => {
                self.rename_resource_entry(meta.revision, old_path, new_path, None)
                    .await?;
            }
        }
        Ok(())
    }

    async fn rename_overwrite(
        &self,
        src: CachedEntry,
        dst: CachedEntry,
        old_path: &str,
        new_path: &str,
    ) -> Result<()> {
        match (src, dst) {
            (CachedEntry::Record(src_meta), CachedEntry::Record(dst_meta)) => {
                self.rename_overwrite_record(src_meta.id, dst_meta.id, old_path, new_path)
                    .await
            }
            (CachedEntry::Resource(src_meta), CachedEntry::Resource(dst_meta)) => {
                self.rename_resource_entry(
                    src_meta.revision,
                    old_path,
                    new_path,
                    Some(dst_meta.revision),
                )
                .await
            }
            (CachedEntry::File(src_meta), CachedEntry::File(dst_meta)) => {
                let (_, bytes) = self
                    .client
                    .read_file(RecordTarget::Id(src_meta.id), None, None)
                    .await
                    .map_err(|e| map_mdbase_err(&e))?;
                self.commit_file(
                    CommitContext {
                        path: new_path,
                        kind: RawKind::File,
                        is_new: false,
                        id: Some(dst_meta.id),
                        base_revision: Some(dst_meta.revision),
                        base_doc: None,
                        record_validation_errors: true,
                    },
                    &bytes,
                )
                .await?;
                let del_op = Op::FileDelete(FileDelete {
                    id: src_meta.id,
                    if_revision: Some(src_meta.revision),
                    base: None,
                });
                let receipts = self
                    .client
                    .submit(submit_confirmed_params(vec![del_op], None))
                    .await
                    .map_err(|e| map_mdbase_err(&e))?;
                check_receipts(receipts, &self.ctl, old_path, "file_delete").await?;
                self.cache.remove_path(old_path, true).await;
                Ok(())
            }
            _ => Err(VfsError::AlreadyExists),
        }
    }

    async fn rename_overwrite_record(
        &self,
        src_id: B16,
        dst_id: B16,
        old_path: &str,
        new_path: &str,
    ) -> Result<()> {
        let inc = Include {
            effective: None,
            body: None,
            document: Some(true),
            diagnostics: None,
        };
        let src_view = self
            .client
            .get(RecordTarget::Id(src_id), inc.clone())
            .await
            .map_err(|e| map_mdbase_err(&e))?;
        let dst_view = self
            .client
            .get(RecordTarget::Id(dst_id), inc.clone())
            .await
            .map_err(|e| map_mdbase_err(&e))?;
        let new_doc = src_view.document.unwrap_or_default();
        let ops = vec![
            Op::Document(Document {
                id: dst_view.id,
                base: dst_view.document.map(|b| DocVersion {
                    path: new_path.to_owned(),
                    doc: Text::Inline(b),
                }),
                new: Some(DocVersion {
                    path: new_path.to_owned(),
                    doc: Text::Inline(new_doc),
                }),
                if_revision: Some(dst_view.revision),
            }),
            Op::Delete(Delete {
                id: src_view.id,
                base_revision: Some(src_view.revision),
                if_revision: Some(src_view.revision),
            }),
        ];
        let receipts = self
            .client
            .submit(submit_confirmed_params(ops, Some(inc.clone())))
            .await
            .map_err(|e| map_mdbase_err(&e))?;
        check_receipts(receipts, &self.ctl, new_path, "rename_overwrite").await?;
        tracing::info!(
            from = %old_path,
            to = %new_path,
            "synced record overwrite rename to mdbase"
        );
        self.cache.remove_path(old_path, true).await;
        if let Ok(rec) = self.client.get(RecordTarget::Id(dst_view.id), inc).await {
            self.cache.upsert_record(&rec).await;
        }
        Ok(())
    }

    async fn rename_resource_entry(
        &self,
        revision: B32,
        old_path: &str,
        new_path: &str,
        dest_base_revision: Option<B32>,
    ) -> Result<()> {
        let res = self
            .client
            .get_resource(old_path)
            .await
            .map_err(|e| map_mdbase_err(&e))?;
        let text = res.text.unwrap_or_default();
        let ops = vec![
            Op::ResourcePut(ResourcePut {
                path: new_path.to_owned(),
                doc: Text::Inline(text.clone()),
                base_revision: dest_base_revision,
                must_not_exist: if dest_base_revision.is_some() {
                    None
                } else {
                    Some(true)
                },
            }),
            Op::ResourceDelete(ResourceDelete {
                path: old_path.to_owned(),
                base_revision: Some(revision),
            }),
        ];
        let receipts = self
            .client
            .submit(submit_confirmed_params(ops, None))
            .await
            .map_err(|e| map_mdbase_err(&e))?;
        check_receipts(receipts, &self.ctl, old_path, "resource_rename").await?;
        tracing::info!(from = %old_path, to = %new_path, "synced resource rename to mdbase");
        self.cache.remove_path(old_path, true).await;
        self.cache
            .upsert_resource(&ResourceView {
                path: new_path.to_owned(),
                revision: sha256_hash(text.as_bytes()),
                size: u64::try_from(text.len()).unwrap_or(u64::MAX),
                state: ResourceState::Confirmed,
                text: Some(text),
            })
            .await;
        Ok(())
    }

    async fn rename_dir(&self, old_path: &str, new_path: &str) -> Result<()> {
        if self.cache.lookup(new_path).await.is_some() {
            return Err(VfsError::AlreadyExists);
        }
        let children = self.cache.entries_under(old_path).await;
        if children.is_empty() {
            let _ = self.cache.rmdir(old_path).await;
            let _ = self.cache.mkdir(new_path).await;
            return Ok(());
        }

        let prefix = format!("{old_path}/");
        let mut ops = Vec::with_capacity(children.len());
        let mut renames_meta: Vec<(String, String, Option<B16>, bool)> = Vec::new();
        for entry in &children {
            let suffix = entry.path().strip_prefix(&prefix).unwrap_or("");
            let dest = format!("{new_path}/{suffix}");
            match entry {
                CachedEntry::Record(m) => {
                    ops.push(Op::Rename(Rename {
                        id: m.id,
                        from: m.path.clone(),
                        to: dest.clone(),
                        update_refs: true,
                        if_revision: Some(m.revision),
                    }));
                    renames_meta.push((m.path.clone(), dest, Some(m.id), true));
                }
                CachedEntry::File(m) => {
                    ops.push(Op::FileMove(FileMove {
                        id: m.id,
                        from: m.path.clone(),
                        to: dest.clone(),
                        update_refs: true,
                        if_revision: Some(m.revision),
                    }));
                    renames_meta.push((m.path.clone(), dest, Some(m.id), false));
                }
                CachedEntry::Resource(_) => return Err(VfsError::Unsupported),
            }
        }

        let receipts = self
            .client
            .submit(submit_confirmed_params(ops, None))
            .await
            .map_err(|e| map_mdbase_err(&e))?;
        check_receipts(receipts, &self.ctl, old_path, "dir_rename").await?;
        for (from, _, _, _) in &renames_meta {
            self.cache.remove_path(from, false).await;
        }
        for (_, dest, id_opt, is_rec) in renames_meta {
            if let Some(id) = id_opt {
                if is_rec {
                    if let Ok(rec) = self
                        .client
                        .get(
                            RecordTarget::Id(id),
                            Include {
                                effective: None,
                                body: None,
                                document: Some(true),
                                diagnostics: None,
                            },
                        )
                        .await
                    {
                        self.cache.upsert_record(&rec).await;
                    }
                } else if let Ok(f) = self.client.get_file(RecordTarget::Path(dest)).await {
                    self.cache.upsert_file(&f).await;
                }
            }
        }
        Ok(())
    }
}

#[async_trait]
impl Namespace for RawNamespace {
    fn name(&self) -> &'static str {
        "raw"
    }

    async fn walk_one(&self, rel_dir: &str, child: &str) -> Result<Qid> {
        let full = join_rel(rel_dir, child);
        if let Some(staged) = self.staging.get(&full).await {
            return Ok(staged.qid);
        }
        if let Some(entry) = self.cache.lookup(&full).await {
            return Ok(qid_file("raw", &entry.qid_key(), entry.version()));
        }
        if self.cache.is_dir(&full).await {
            return Ok(qid_dir("raw_dir", &full));
        }
        Err(VfsError::NotFound)
    }

    async fn getattr(&self, rel_path: &str, open_handle: Option<&OpenHandle>) -> Result<EntryAttr> {
        if let Some(OpenHandle::Raw(state)) = open_handle {
            match state {
                RawOpenState::Staged { path } => {
                    if let Some(staged) = self.staging.get(path).await {
                        return Ok(EntryAttr {
                            qid: staged.qid,
                            mode: 0o600,
                            nlink: 1,
                            size: u64::try_from(staged.data.len()).unwrap_or(u64::MAX),
                            atime_ns: 0,
                            mtime_ns: 0,
                            ctime_ns: 0,
                        });
                    }
                }
                RawOpenState::Buffer {
                    path,
                    id,
                    data,
                    dirty: true,
                    ..
                } => {
                    let key = id.map_or_else(
                        || format!("new:{path}"),
                        |i| format!("id:{}", i.to_uuid_string()),
                    );
                    return Ok(EntryAttr {
                        qid: qid_file("raw", &key, 0),
                        mode: 0o644,
                        nlink: 2,
                        size: u64::try_from(data.len()).unwrap_or(u64::MAX),
                        atime_ns: 0,
                        mtime_ns: 0,
                        ctime_ns: 0,
                    });
                }
                RawOpenState::Buffer { .. } => {}
            }
        }

        if rel_path.is_empty() {
            return Ok(EntryAttr {
                qid: qid_dir("raw_dir", ""),
                mode: 0o755,
                nlink: 2,
                size: 0,
                atime_ns: 0,
                mtime_ns: 0,
                ctime_ns: 0,
            });
        }
        if let Some(staged) = self.staging.get(rel_path).await {
            return Ok(EntryAttr {
                qid: staged.qid,
                mode: 0o600,
                nlink: 1,
                size: u64::try_from(staged.data.len()).unwrap_or(u64::MAX),
                atime_ns: 0,
                mtime_ns: 0,
                ctime_ns: 0,
            });
        }
        if let Some(entry) = self.cache.lookup(rel_path).await {
            let mut attr = Self::entry_to_attr(&entry);
            if self.pending_truncates.read().await.contains(rel_path) {
                attr.size = 0;
            }
            return Ok(attr);
        }
        if self.cache.is_dir(rel_path).await {
            return Ok(EntryAttr {
                qid: qid_dir("raw_dir", rel_path),
                mode: 0o755,
                nlink: 2,
                size: 0,
                atime_ns: 0,
                mtime_ns: 0,
                ctime_ns: 0,
            });
        }
        Err(VfsError::NotFound)
    }

    async fn setattr(
        &self,
        rel_path: &str,
        open_handle: Option<&mut OpenHandle>,
        attr: SetAttr,
    ) -> Result<()> {
        let Some(new_size) = attr.size else {
            // Mode / timestamp changes are accepted as no-ops for editor compatibility.
            return Ok(());
        };

        if let Some(OpenHandle::Raw(state)) = open_handle {
            match state {
                RawOpenState::Staged { path } => {
                    self.staging
                        .set_len(path, new_size)
                        .await
                        .ok_or(VfsError::NotFound)?;
                    return Ok(());
                }
                RawOpenState::Buffer { data, dirty, .. } => {
                    let size = usize::try_from(new_size)
                        .map_err(|_| VfsError::InvalidInput("size overflow".into()))?;
                    data.resize(size, 0);
                    *dirty = true;
                    return Ok(());
                }
            }
        }

        if self.staging.contains(rel_path).await {
            self.staging
                .set_len(rel_path, new_size)
                .await
                .ok_or(VfsError::NotFound)?;
            return Ok(());
        }

        // Unopened fid truncate (e.g. `truncate -s 0 path` or Linux 9P `open(O_WRONLY|O_TRUNC)`
        // sending `TSetAttr(size=0)` before `Tlopen`+`TWrite`).
        let (_, OpenHandle::Raw(mut state)) = self
            .open(
                rel_path,
                OpenFlags::read_write().with_truncate(new_size == 0),
            )
            .await?
        else {
            return Err(VfsError::InvalidInput("unexpected handle".into()));
        };

        if let RawOpenState::Buffer {
            path,
            kind,
            is_new,
            id,
            base_revision,
            base_doc,
            ref mut data,
            ..
        } = state
        {
            let size = usize::try_from(new_size)
                .map_err(|_| VfsError::InvalidInput("size overflow".into()))?;
            data.resize(size, 0);
            let commit_res = self
                .commit_bytes(
                    CommitContext {
                        path: &path,
                        kind,
                        is_new,
                        id,
                        base_revision,
                        base_doc,
                        // Do not pollute /ctl/errors if an empty truncate fails schema validation
                        // ahead of an immediate O_TRUNC write.
                        record_validation_errors: new_size != 0,
                    },
                    data,
                )
                .await;
            match commit_res {
                Ok(_) => {
                    self.pending_truncates.write().await.remove(rel_path);
                }
                Err(VfsError::ValidationFailed(_)) if new_size == 0 => {
                    // Defer truncation until the caller opens & writes valid content (e.g. `echo ... > note.md`).
                    tracing::debug!(
                        path = %rel_path,
                        "empty truncate rejected by schema validation; deferring truncation until next open/write"
                    );
                    self.pending_truncates
                        .write()
                        .await
                        .insert(rel_path.to_owned());
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    async fn readdir(&self, rel_dir: &str) -> Result<Vec<DirEntry>> {
        if !rel_dir.is_empty() && !self.cache.is_dir(rel_dir).await {
            if self.cache.lookup(rel_dir).await.is_some() {
                return Err(VfsError::NotDir);
            }
            return Err(VfsError::NotFound);
        }

        let mut merged: BTreeMap<String, DirEntry> = BTreeMap::new();
        for item in self.cache.list_dir(rel_dir).await {
            let qid = match &item.entry {
                Some(entry) => qid_file("raw", &entry.qid_key(), entry.version()),
                None => qid_dir("raw_dir", &join_rel(rel_dir, &item.name)),
            };
            merged.insert(
                item.name.clone(),
                DirEntry {
                    name: item.name,
                    qid,
                },
            );
        }

        for staged in self.staging.list_dir(rel_dir).await {
            let name = staged
                .path
                .rsplit('/')
                .next()
                .unwrap_or(&staged.path)
                .to_owned();
            merged.insert(
                name.clone(),
                DirEntry {
                    name,
                    qid: staged.qid,
                },
            );
        }

        Ok(merged.into_values().collect())
    }

    async fn open(&self, rel_path: &str, flags: OpenFlags) -> Result<(Qid, OpenHandle)> {
        if rel_path.is_empty() || self.cache.is_dir(rel_path).await {
            if flags.can_write() {
                return Err(VfsError::IsDir);
            }
            return Ok((
                qid_dir("raw_dir", rel_path),
                OpenHandle::Raw(RawOpenState::Buffer {
                    path: rel_path.to_owned(),
                    kind: RawKind::Resource,
                    is_new: false,
                    id: None,
                    base_revision: None,
                    base_doc: None,
                    data: Vec::new(),
                    dirty: false,
                }),
            ));
        }

        if let Some(staged) = self.staging.get(rel_path).await {
            if flags.truncate {
                self.staging.set_len(rel_path, 0).await;
            }
            return Ok((
                staged.qid,
                OpenHandle::Raw(RawOpenState::Staged { path: staged.path }),
            ));
        }

        let was_pending_trunc = self.pending_truncates.write().await.remove(rel_path);
        let truncate = flags.truncate || was_pending_trunc;

        let entry = self
            .cache
            .lookup(rel_path)
            .await
            .ok_or(VfsError::NotFound)?;
        let qid = qid_file("raw", &entry.qid_key(), entry.version());
        let state = match &entry {
            CachedEntry::Record(meta) => self.open_record_buffer(meta, truncate).await?,
            CachedEntry::Resource(meta) => self.open_resource_buffer(meta, truncate).await?,
            CachedEntry::File(meta) => self.open_file_buffer(meta, truncate).await?,
        };
        Ok((qid, OpenHandle::Raw(state)))
    }

    async fn create(
        &self,
        rel_dir: &str,
        name: &str,
        flags: OpenFlags,
        _mode: u32,
    ) -> Result<(Qid, OpenHandle)> {
        if !rel_dir.is_empty() && !self.cache.is_dir(rel_dir).await {
            return Err(VfsError::NotFound);
        }
        let full = join_rel(rel_dir, name);
        if StagingStore::is_temp_name(name) {
            let staged = self.staging.create(&full, flags.truncate).await;
            return Ok((
                staged.qid,
                OpenHandle::Raw(RawOpenState::Staged { path: full }),
            ));
        }

        if self.cache.lookup(&full).await.is_some() || self.cache.is_dir(&full).await {
            return Err(VfsError::AlreadyExists);
        }

        let kind = Self::classify_new_path(&full);
        let id = if kind == RawKind::Record {
            Some(new_uuid_v7())
        } else {
            None
        };
        let qid_key = id.map_or_else(
            || format!("new:{full}"),
            |i| format!("rec:{}", i.to_uuid_string()),
        );
        let qid = qid_file("raw", &qid_key, 0);

        Ok((
            qid,
            OpenHandle::Raw(RawOpenState::Buffer {
                path: full,
                kind,
                is_new: true,
                id,
                base_revision: None,
                base_doc: None,
                data: Vec::new(),
                dirty: true,
            }),
        ))
    }

    async fn mkdir(&self, rel_dir: &str, name: &str, _mode: u32) -> Result<Qid> {
        if !rel_dir.is_empty() && !self.cache.is_dir(rel_dir).await {
            return Err(VfsError::NotFound);
        }
        let full = join_rel(rel_dir, name);
        if !self.cache.mkdir(&full).await {
            return Err(VfsError::AlreadyExists);
        }
        Ok(qid_dir("raw_dir", &full))
    }

    async fn read(
        &self,
        _rel_path: &str,
        handle: &OpenHandle,
        offset: u64,
        count: usize,
    ) -> Result<Vec<u8>> {
        let OpenHandle::Raw(state) = handle else {
            return Err(VfsError::InvalidInput("mismatched handle for raw".into()));
        };
        match state {
            RawOpenState::Staged { path } => {
                let staged = self.staging.get(path).await.ok_or(VfsError::NotFound)?;
                Ok(slice_bytes(&staged.data, offset, count))
            }
            RawOpenState::Buffer { data, .. } => Ok(slice_bytes(data, offset, count)),
        }
    }

    async fn write(
        &self,
        _rel_path: &str,
        handle: &mut OpenHandle,
        offset: u64,
        bytes: &[u8],
    ) -> Result<usize> {
        let OpenHandle::Raw(state) = handle else {
            return Err(VfsError::InvalidInput("mismatched handle for raw".into()));
        };
        match state {
            RawOpenState::Staged { path } => self
                .staging
                .write(path, offset, bytes)
                .await
                .ok_or(VfsError::NotFound),
            RawOpenState::Buffer { data, dirty, .. } => {
                let off = usize::try_from(offset)
                    .map_err(|_| VfsError::InvalidInput("offset overflow".into()))?;
                let end = off
                    .checked_add(bytes.len())
                    .ok_or_else(|| VfsError::InvalidInput("write length overflow".into()))?;
                if end > data.len() {
                    data.resize(end, 0);
                }
                let slice = data
                    .get_mut(off..end)
                    .ok_or_else(|| VfsError::Io("buffer bounds error".into()))?;
                slice.copy_from_slice(bytes);
                *dirty = true;
                Ok(bytes.len())
            }
        }
    }

    async fn fsync(&self, _rel_path: &str, handle: &mut OpenHandle) -> Result<()> {
        let OpenHandle::Raw(state) = handle else {
            return Err(VfsError::InvalidInput("mismatched handle for raw".into()));
        };
        match state {
            RawOpenState::Staged { .. } => Ok(()),
            RawOpenState::Buffer {
                path,
                kind,
                is_new,
                id,
                base_revision,
                base_doc,
                data,
                dirty,
            } => {
                if !*dirty {
                    return Ok(());
                }
                let (new_id, new_rev) = self
                    .commit_bytes(
                        CommitContext {
                            path,
                            kind: *kind,
                            is_new: *is_new,
                            id: *id,
                            base_revision: *base_revision,
                            base_doc: base_doc.clone(),
                            record_validation_errors: true,
                        },
                        data,
                    )
                    .await?;
                self.pending_truncates.write().await.remove(path.as_str());
                *is_new = false;
                if new_id.is_some() {
                    *id = new_id;
                }
                *base_revision = new_rev;
                if *kind != RawKind::File {
                    *base_doc = std::str::from_utf8(data).ok().map(str::to_owned);
                }
                *dirty = false;
                Ok(())
            }
        }
    }

    async fn clunk(&self, rel_path: &str, mut handle: OpenHandle) -> Result<()> {
        // Flush any dirty writes on close if client did not explicitly fsync.
        if let Err(err) = self.fsync(rel_path, &mut handle).await {
            tracing::warn!(
                path = %rel_path,
                error = %err,
                "failed to sync buffered write to mdbase on close (inspect /ctl/errors and /ctl/rejected)"
            );
            return Err(err);
        }
        Ok(())
    }

    async fn rename(
        &self,
        old_dir: &str,
        old_name: &str,
        new_dir: &str,
        new_name: &str,
    ) -> Result<()> {
        let old_path = join_rel(old_dir, old_name);
        let new_path = join_rel(new_dir, new_name);
        if old_path == new_path {
            return Ok(());
        }
        if !new_dir.is_empty() && !self.cache.is_dir(new_dir).await {
            return Err(VfsError::NotFound);
        }

        if let Some(staged) = self.staging.take(&old_path).await {
            return self
                .rename_staged(&old_path, &new_path, new_name, staged)
                .await;
        }
        if let Some(entry) = self.cache.lookup(&old_path).await {
            return self.rename_entry(entry, &old_path, &new_path).await;
        }
        if self.cache.is_dir(&old_path).await {
            return self.rename_dir(&old_path, &new_path).await;
        }
        Err(VfsError::NotFound)
    }

    async fn unlink(&self, rel_dir: &str, name: &str, is_dir: bool) -> Result<()> {
        let full = join_rel(rel_dir, name);
        self.pending_truncates.write().await.remove(&full);
        if self.staging.contains(&full).await {
            if is_dir {
                return Err(VfsError::NotDir);
            }
            self.staging.remove(&full).await;
            return Ok(());
        }
        if self.cache.is_dir(&full).await {
            if !is_dir {
                return Err(VfsError::IsDir);
            }
            return match self.cache.rmdir(&full).await {
                Ok(()) => Ok(()),
                Err("not_empty") => Err(VfsError::NotEmpty),
                Err(_) => Err(VfsError::NotFound),
            };
        }

        let entry = self.cache.lookup(&full).await.ok_or(VfsError::NotFound)?;
        if is_dir {
            return Err(VfsError::NotDir);
        }
        let op = match entry {
            CachedEntry::Record(meta) => Op::Delete(Delete {
                id: meta.id,
                base_revision: Some(meta.revision),
                if_revision: Some(meta.revision),
            }),
            CachedEntry::Resource(meta) => Op::ResourceDelete(ResourceDelete {
                path: meta.path,
                base_revision: Some(meta.revision),
            }),
            CachedEntry::File(meta) => Op::FileDelete(FileDelete {
                id: meta.id,
                if_revision: Some(meta.revision),
                base: None,
            }),
        };

        let receipts = self
            .client
            .submit(submit_confirmed_params(vec![op], None))
            .await
            .map_err(|e| map_mdbase_err(&e))?;
        check_receipts(receipts, &self.ctl, &full, "unlink").await?;
        tracing::info!(path = %full, "synced delete to mdbase");
        self.cache.remove_path(&full, true).await;
        Ok(())
    }
}

async fn check_receipts(
    receipts: Vec<mdbase_connect_client::types::Receipt>,
    ctl: &CtlState,
    path: &str,
    op: &str,
) -> Result<()> {
    for receipt in receipts {
        if receipt.state == ReceiptState::Rejected {
            let err = receipt.problem.map_or_else(
                || MdbaseError::Wire(format!("{op} rejected")),
                MdbaseError::from_problem,
            );
            ctl.record_error(path, op, &err).await;
            return Err(map_mdbase_err(&err));
        }
    }
    Ok(())
}

fn map_mdbase_err(e: &MdbaseError) -> VfsError {
    if e.is_not_found() {
        VfsError::NotFound
    } else if e.is_forbidden() {
        VfsError::PermissionDenied(e.to_string())
    } else if e.is_invalid_record() {
        VfsError::ValidationFailed(e.to_string())
    } else if e.is_conflict() {
        VfsError::Conflict(e.to_string())
    } else if e.code() == Some("invalid_request") {
        VfsError::InvalidInput(e.to_string())
    } else if e.code() == Some("unavailable") {
        VfsError::Unavailable(e.to_string())
    } else {
        VfsError::Io(e.to_string())
    }
}

fn join_rel(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_owned()
    } else if name.is_empty() {
        dir.to_owned()
    } else {
        format!("{dir}/{name}")
    }
}

fn slice_bytes(buf: &[u8], offset: u64, count: usize) -> Vec<u8> {
    let Some(off) = usize::try_from(offset).ok() else {
        return Vec::new();
    };
    if off >= buf.len() {
        return Vec::new();
    }
    let end = off.saturating_add(count).min(buf.len());
    buf.get(off..end).unwrap_or_default().to_vec()
}

fn is_resource_path(path: &str) -> bool {
    path == "mdbase.yaml"
        || path.starts_with("_types/")
        || path.starts_with("_contracts/")
        || path.starts_with(".mdbase/")
}

fn is_markdown_path(path: &str) -> bool {
    std::path::Path::new(path)
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("md") || ext.eq_ignore_ascii_case("markdown"))
}
