use std::time::Duration;

use mdbn_wire::Wire;
use mdbn_wire::cbor::Cbor;
use mdbn_wire::client::{
    BacklinksResult, FileView, Include, OpenUploadParams, OpenUploadResult, QueryResult, Receipt,
    RecordHistory, RecordHistoryParams, RecordVersion, RecordVersionParams, RecordView,
    ResolveLinksResult, SubmitParams, SyncStatus, UploadChunkParams,
};
use mdbn_wire::common::{B16, B32, Value};

use crate::error::{MdbaseError, Result};
use crate::session::{CollectionClient, StreamEvent};
use crate::types::{
    ChangesPage, DescribeInfo, FileListPage, ListResourcesPage, RecordTarget, ResourceView,
    new_uuid_v7, sha256_hash,
};

fn smap(entries: Vec<(u64, Cbor)>) -> Cbor {
    Cbor::Map(
        entries
            .into_iter()
            .map(|(k, v)| (Cbor::Uint(k), v))
            .collect(),
    )
}

impl CollectionClient {
    /// Inspect collection configuration, types, and contracts (`replica-client-api.md` §4.1).
    ///
    /// # Errors
    /// Returns an error if the RPC fails or the `describe` response cannot be decoded.
    pub async fn describe(&self, definitions: bool) -> Result<DescribeInfo> {
        let params = if definitions {
            smap(vec![(0, Cbor::Bool(true))])
        } else {
            smap(vec![])
        };
        let res = self.call_raw("describe", params).await?;
        DescribeInfo::from_cbor(&res)
    }

    /// Fetch a single record by UUID or collection-relative path (`replica-client-api.md` §3).
    ///
    /// # Errors
    /// Returns an error if the RPC fails, the record is not found, or decoding fails.
    pub async fn get(
        &self,
        target: impl Into<RecordTarget>,
        include: Include,
    ) -> Result<RecordView> {
        let target: RecordTarget = target.into();
        let params = smap(vec![(0, target.to_cbor()), (1, include.to_cbor())]);
        let res = self.call_raw("get", params).await?;
        RecordView::from_cbor(&res).map_err(|e| MdbaseError::Wire(e.to_string()))
    }

    /// Execute one query page (`replica-client-api.md` §4).
    ///
    /// # Errors
    /// Returns an error if the RPC fails or the `query` response cannot be decoded.
    pub async fn query(&self, query: Value, include: Include) -> Result<QueryResult> {
        let params = smap(vec![(0, query.to_cbor()), (1, include.to_cbor())]);
        let res = self.call_raw("query", params).await?;
        QueryResult::from_cbor(&res).map_err(|e| MdbaseError::Wire(e.to_string()))
    }

    /// Execute a query and drain all paginated pages into one vector.
    ///
    /// # Errors
    /// Returns an error if any paginated `query` RPC fails or decodes invalidly.
    pub async fn query_all(&self, query: Value, include: Include) -> Result<Vec<RecordView>> {
        let mut records = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let q = if let Value::Map(entries) = &query {
                let mut next: Vec<(String, Value)> = entries
                    .iter()
                    .filter(|(k, _)| k != "cursor")
                    .cloned()
                    .collect();
                if !next.iter().any(|(k, _)| k == "limit") {
                    next.push(("limit".to_owned(), Value::Int(128)));
                }
                if let Some(ref c) = cursor {
                    next.push(("cursor".to_owned(), Value::Text(c.clone())));
                }
                Value::Map(next)
            } else {
                let mut next = vec![("limit".to_owned(), Value::Int(128))];
                if let Some(ref c) = cursor {
                    next.push(("cursor".to_owned(), Value::Text(c.clone())));
                }
                Value::Map(next)
            };
            let page = self.query(q, include.clone()).await?;
            records.extend(page.records);
            match page.cursor {
                Some(next) if !next.is_empty() => cursor = Some(next),
                _ => break,
            }
        }
        Ok(records)
    }

    /// Submit one or more operations (`replica-client-api.md` §5).
    ///
    /// # Errors
    /// Returns an error if the `submit` RPC fails or receipt decoding fails.
    pub async fn submit(&self, params: SubmitParams) -> Result<Vec<Receipt>> {
        let res = self.call_raw("submit", params.to_cbor()).await?;
        Vec::<Receipt>::from_cbor(&res).map_err(|e| MdbaseError::Wire(e.to_string()))
    }

    /// Await confirmation of a submitted mutation ID (`replica-client-api.md` §6).
    ///
    /// # Errors
    /// Returns an error if the `await` RPC fails, times out, or receipt decoding fails.
    pub async fn await_receipt(
        &self,
        mutation_id: B16,
        timeout_ms: Option<u64>,
    ) -> Result<Receipt> {
        let mut fields = vec![(0, mutation_id.to_cbor())];
        if let Some(ms) = timeout_ms {
            fields.push((1, Cbor::Uint(ms)));
        }
        let wait_timeout = timeout_ms.map_or(Duration::from_secs(60), |ms| {
            Duration::from_millis(ms).saturating_add(Duration::from_secs(5))
        });
        let res = self
            .call_raw_with_timeout("await", smap(fields), wait_timeout)
            .await?;
        Receipt::from_cbor(&res).map_err(|e| MdbaseError::Wire(e.to_string()))
    }

    /// Read incremental collection changes and optionally enable live `changes` pushes.
    ///
    /// # Errors
    /// Returns an error if the `changes` RPC fails or response decoding fails.
    pub async fn changes(
        &self,
        cursor: Option<&str>,
        limit: Option<u64>,
        watch: bool,
    ) -> Result<ChangesPage> {
        let mut fields = vec![(0, cursor.map_or(Cbor::Null, |c| Cbor::Text(c.to_owned())))];
        if let Some(l) = limit {
            fields.push((1, Cbor::Uint(l)));
        }
        fields.push((2, Cbor::Bool(watch)));
        let res = self.call_raw("changes", smap(fields)).await?;
        ChangesPage::from_cbor(&res)
    }

    /// List one page of non-record files (`replica-client-api.md` §10.1).
    ///
    /// # Errors
    /// Returns an error if the `list_files` RPC fails or response decoding fails.
    pub async fn list_files(
        &self,
        folder: Option<&str>,
        cursor: Option<&str>,
        limit: Option<u64>,
    ) -> Result<FileListPage> {
        let mut fields = Vec::new();
        if let Some(f) = folder {
            fields.push((0, Cbor::Text(f.to_owned())));
        }
        if let Some(c) = cursor {
            fields.push((2, Cbor::Text(c.to_owned())));
        }
        if let Some(l) = limit {
            fields.push((3, Cbor::Uint(l)));
        }
        let res = self.call_raw("list_files", smap(fields)).await?;
        FileListPage::from_cbor(&res)
    }

    /// Drain all pages of non-record files.
    ///
    /// # Errors
    /// Returns an error if any `list_files` page RPC fails.
    pub async fn list_all_files(&self, folder: Option<&str>) -> Result<Vec<FileView>> {
        let mut files = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let page = self
                .list_files(folder, cursor.as_deref(), Some(256))
                .await?;
            files.extend(page.files);
            if page.complete {
                break;
            }
            match page.cursor {
                Some(next) if !next.is_empty() => cursor = Some(next),
                _ => break,
            }
        }
        Ok(files)
    }

    /// Fetch metadata for one non-record file.
    ///
    /// # Errors
    /// Returns an error if the file is missing or the `get_file` RPC fails.
    pub async fn get_file(&self, target: impl Into<RecordTarget>) -> Result<FileView> {
        let target: RecordTarget = target.into();
        let res = self
            .call_raw("get_file", smap(vec![(0, target.to_cbor())]))
            .await?;
        FileView::from_cbor(&res).map_err(|e| MdbaseError::Wire(e.to_string()))
    }

    /// Stream and reassemble a non-record file's bytes (`replica-client-api.md` §10.2).
    ///
    /// # Errors
    /// Returns an error if opening or streaming chunks fails, or if chunk bounds overflow.
    pub async fn read_file(
        &self,
        target: impl Into<RecordTarget>,
        range: Option<(u64, u64)>,
        revision: Option<B32>,
    ) -> Result<(FileView, Vec<u8>)> {
        let target: RecordTarget = target.into();
        let mut fields = vec![(0, target.to_cbor())];
        if let Some((offset, len)) = range {
            fields.push((1, Cbor::Array(vec![Cbor::Uint(offset), Cbor::Uint(len)])));
        }
        if let Some(rev) = revision {
            fields.push((2, rev.to_cbor()));
        }
        let res = self.call_raw("read_file", smap(fields)).await?;
        let (stream_id, view) = Self::parse_stream_id_and_file_view(&res)?;

        if view.size == 0 || range.is_some_and(|(_, len)| len == 0) {
            self.release_file_stream(stream_id).await;
            return Ok((view, Vec::new()));
        }

        let mut rx = self.claim_file_stream(stream_id).await;
        let capped_len = range
            .map_or(view.size, |(_, len)| len)
            .min(16 * 1024 * 1024);
        let expected_cap = usize::try_from(capped_len).unwrap_or(16 * 1024 * 1024);
        let mut out = Vec::with_capacity(expected_cap);

        let stream_res: Result<()> = async {
            let mut next_ack_offset: u64 = 0;
            while let Some(ev) = rx.recv().await {
                match ev {
                    StreamEvent::Chunk(chunk) => {
                        let base_offset = range.map_or(0, |(off, _)| off);
                        let rel = usize::try_from(chunk.offset.saturating_sub(base_offset))
                            .map_err(|_| {
                                MdbaseError::Wire("file chunk offset exceeds usize".into())
                            })?;
                        if rel > out.len() {
                            out.resize(rel, 0);
                        }
                        if rel == out.len() {
                            out.extend_from_slice(&chunk.bytes.0);
                        } else {
                            let end = rel.checked_add(chunk.bytes.0.len()).ok_or_else(|| {
                                MdbaseError::Wire("file chunk end overflows usize".into())
                            })?;
                            if end > out.len() {
                                out.resize(end, 0);
                            }
                            out.get_mut(rel..end)
                                .ok_or_else(|| {
                                    MdbaseError::Wire("file chunk range invalid".into())
                                })?
                                .copy_from_slice(&chunk.bytes.0);
                        }
                        let chunk_len = u64::try_from(chunk.bytes.0.len())
                            .map_err(|_| MdbaseError::Wire("chunk length exceeds u64".into()))?;
                        let ack_to = chunk.offset.saturating_add(chunk_len);
                        if ack_to > next_ack_offset && !chunk.last {
                            next_ack_offset = ack_to;
                            let _ = self
                                .call_raw(
                                    "ack_chunks",
                                    smap(vec![(0, Cbor::Uint(stream_id)), (1, Cbor::Uint(ack_to))]),
                                )
                                .await;
                        }
                        if chunk.last {
                            return Ok(());
                        }
                    }
                    StreamEvent::Failed(problem) => {
                        return Err(MdbaseError::from_problem(problem));
                    }
                }
            }
            Err(MdbaseError::Closed)
        }
        .await;

        self.release_file_stream(stream_id).await;
        stream_res?;
        Ok((view, out))
    }

    /// Upload a new or replacement non-record file (`open_upload` -> `upload_chunk` -> `commit_upload`).
    ///
    /// # Errors
    /// Returns an error if `open_upload`, `upload_chunk`, or `commit_upload` fails or is rejected.
    pub async fn upload_file(
        &self,
        path: &str,
        data: &[u8],
        replace: Option<(B16, B32)>,
    ) -> Result<Receipt> {
        let transfer_id = new_uuid_v7();
        let mutation_id = new_uuid_v7();
        let digest = sha256_hash(data);
        let size = u64::try_from(data.len())
            .map_err(|_| MdbaseError::InvalidArgument("file length exceeds u64".into()))?;
        let open_params = OpenUploadParams {
            transfer: transfer_id,
            path: path.to_owned(),
            size,
            digest: Some(digest),
            file_id: replace.map(|(id, _)| id),
            if_revision: replace.map(|(_, rev)| rev),
            mutation_id: Some(mutation_id),
        };
        let open_res = self.call_raw("open_upload", open_params.to_cbor()).await?;
        let opened =
            OpenUploadResult::from_cbor(&open_res).map_err(|e| MdbaseError::Wire(e.to_string()))?;

        let chunk_size = usize::try_from(opened.chunk_size)
            .unwrap_or(usize::MAX)
            .max(1);
        let received = opened.received;

        if !data.is_empty() {
            for (idx, chunk) in data.chunks(chunk_size).enumerate() {
                let idx_u64 = u64::try_from(idx)
                    .map_err(|_| MdbaseError::InvalidArgument("chunk index exceeds u64".into()))?;
                if received.contains(&idx_u64) {
                    continue;
                }
                let params = UploadChunkParams {
                    transfer: opened.transfer,
                    index: idx_u64,
                    bytes: mdbn_wire::common::Bytes(chunk.to_vec()),
                };
                if let Err(e) = self.call_raw("upload_chunk", params.to_cbor()).await {
                    let _ = self
                        .call_raw("abort_upload", smap(vec![(0, opened.transfer.to_cbor())]))
                        .await;
                    return Err(e);
                }
            }
        }

        let commit_res = self
            .call_raw("commit_upload", smap(vec![(0, opened.transfer.to_cbor())]))
            .await?;
        let receipt =
            Receipt::from_cbor(&commit_res).map_err(|e| MdbaseError::Wire(e.to_string()))?;
        if receipt.state == mdbn_wire::client::ReceiptState::Pending {
            self.await_receipt(receipt.mutation, Some(30_000)).await
        } else {
            Ok(receipt)
        }
    }

    /// List one page of collection configuration/type/contract resources.
    ///
    /// # Errors
    /// Returns an error if the `list_resources` RPC fails or decoding fails.
    pub async fn list_resources(
        &self,
        folder: Option<&str>,
        text: bool,
        cursor: Option<&str>,
        limit: Option<u64>,
    ) -> Result<ListResourcesPage> {
        let mut fields = Vec::new();
        if let Some(f) = folder {
            fields.push((0, Cbor::Text(f.to_owned())));
        }
        if text {
            fields.push((1, Cbor::Bool(true)));
        }
        if let Some(c) = cursor {
            fields.push((2, Cbor::Text(c.to_owned())));
        }
        if let Some(l) = limit {
            fields.push((3, Cbor::Uint(l)));
        }
        let res = self.call_raw("list_resources", smap(fields)).await?;
        ListResourcesPage::from_cbor(&res)
    }

    /// Drain all pages of collection resources.
    ///
    /// # Errors
    /// Returns an error if any `list_resources` page RPC fails.
    pub async fn list_all_resources(
        &self,
        folder: Option<&str>,
        text: bool,
    ) -> Result<Vec<ResourceView>> {
        let mut resources = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let page = self
                .list_resources(folder, text, cursor.as_deref(), Some(128))
                .await?;
            resources.extend(page.resources);
            if page.complete {
                break;
            }
            match page.cursor {
                Some(next) if !next.is_empty() => cursor = Some(next),
                _ => break,
            }
        }
        Ok(resources)
    }

    /// Read one tracked resource's exact source (`mdbase.yaml`, `_types/...`, `_contracts/...`).
    ///
    /// # Errors
    /// Returns an error if the resource is missing or decoding fails.
    pub async fn get_resource(&self, path: &str) -> Result<ResourceView> {
        let res = self
            .call_raw("get_resource", smap(vec![(0, Cbor::Text(path.to_owned()))]))
            .await?;
        ResourceView::from_cbor(&res)
    }

    /// Query backlinks pointing at `target`.
    ///
    /// # Errors
    /// Returns an error if the `backlinks` RPC fails or response decoding fails.
    pub async fn backlinks(
        &self,
        target: impl Into<RecordTarget>,
        include: Include,
        limit: Option<u64>,
        cursor: Option<&str>,
    ) -> Result<BacklinksResult> {
        let target: RecordTarget = target.into();
        let mut fields = vec![(0, target.to_cbor()), (1, include.to_cbor())];
        if let Some(l) = limit {
            fields.push((2, Cbor::Uint(l)));
        }
        if let Some(c) = cursor {
            fields.push((3, Cbor::Text(c.to_owned())));
        }
        let res = self.call_raw("backlinks", smap(fields)).await?;
        BacklinksResult::from_cbor(&res).map_err(|e| MdbaseError::Wire(e.to_string()))
    }

    /// Resolve wikilinks or markdown links relative to a source path.
    ///
    /// # Errors
    /// Returns an error if the `resolve_links` RPC fails or response decoding fails.
    pub async fn resolve_links(
        &self,
        from_path: &str,
        links: Vec<String>,
    ) -> Result<ResolveLinksResult> {
        let params = smap(vec![
            (0, Cbor::Text(from_path.to_owned())),
            (1, Cbor::Array(links.into_iter().map(Cbor::Text).collect())),
        ]);
        let res = self.call_raw("resolve_links", params).await?;
        ResolveLinksResult::from_cbor(&res).map_err(|e| MdbaseError::Wire(e.to_string()))
    }

    /// Run collection validation on optional target records.
    ///
    /// # Errors
    /// Returns an error if the `validate` RPC fails.
    pub async fn validate(&self, targets: Option<Vec<RecordTarget>>) -> Result<Cbor> {
        let params = targets.map_or_else(
            || smap(vec![]),
            |list| {
                smap(vec![(
                    0,
                    Cbor::Array(list.iter().map(RecordTarget::to_cbor).collect()),
                )])
            },
        );
        self.call_raw("validate", params).await
    }

    /// Fetch current replica sync status (`replica-client-api.md` §7).
    ///
    /// # Errors
    /// Returns an error if the `get_status` RPC fails or response decoding fails.
    pub async fn get_status(&self) -> Result<SyncStatus> {
        let res = self.call_raw("get_status", smap(vec![])).await?;
        SyncStatus::from_cbor(&res).map_err(|e| MdbaseError::Wire(e.to_string()))
    }

    /// Fetch retained log history for a record (`replica-client-api.md` §4.4, API 1.4).
    ///
    /// # Errors
    /// Returns an error if the `record_history` RPC fails or response decoding fails.
    pub async fn record_history(&self, params: RecordHistoryParams) -> Result<RecordHistory> {
        let res = self.call_raw("record_history", params.to_cbor()).await?;
        RecordHistory::from_cbor(&res).map_err(|e| MdbaseError::Wire(e.to_string()))
    }

    /// Fetch exact document bytes for one historical version of a record.
    ///
    /// # Errors
    /// Returns an error if the `record_version` RPC fails or response decoding fails.
    pub async fn record_version(&self, record: B16, seq: u64) -> Result<RecordVersion> {
        let params = RecordVersionParams { record, seq };
        let res = self.call_raw("record_version", params.to_cbor()).await?;
        RecordVersion::from_cbor(&res).map_err(|e| MdbaseError::Wire(e.to_string()))
    }
}
