use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use mdbn_noise::Responder;
use mdbn_wire::Wire;
use mdbn_wire::cbor::{self, Cbor};
use mdbn_wire::client::{
    Change, ChangeEntity, ChangeKind, ClientFrame, ClientPush, ClientRequest, ClientResponse,
    Confirmation, Connection, FileChunk, FileContentProfile, FileState, FileView, GrantInfo,
    HelloParams, HelloResult, Issue, OpenUploadParams, OpenUploadResult, Problem, PublishState,
    QueryResult, Receipt, ReceiptState, RecordState, RecordView, Recovery, Severity, SyncMode,
    SyncStatus, UploadChunkParams,
};
use mdbn_wire::common::{B16, B32, Bytes, DataMap, Sem, Text, Value, Version};
use mdbn_wire::intent::{
    Create, Delete, Document, FileDelete, FileInclusion, FileMove, MediaClass, Op, Rename,
    ResourceDelete, ResourcePut,
};
use mdbn_wire::policy::Role;
use tokio::sync::{RwLock, mpsc, oneshot};

use crate::carrier::{ClientInfo, FrameChannel, MessageCarrier, NoiseClientSession, Prologue};
use crate::error::{MdbaseError, Result};
use crate::session::{CollectionClient, ConnectedSession};
use crate::types::{
    ChangesPage, ResourceState, ResourceView, cbor_opt, cbor_req, new_uuid_v7, sha256_hash,
};

#[derive(Clone, Debug)]
struct MockRecord {
    id: B16,
    path: String,
    document: String,
    revision: B32,
    types: Vec<String>,
    seq: u64,
    mtime_ms: i64,
}

#[derive(Clone, Debug)]
struct MockFile {
    id: B16,
    path: String,
    bytes: Vec<u8>,
    digest: B32,
    seq: u64,
    mtime_ms: i64,
}

#[derive(Clone, Debug)]
struct MockResource {
    path: String,
    text: String,
    revision: B32,
}

struct PendingUpload {
    path: String,
    expected_size: u64,
    expected_digest: Option<B32>,
    replace: Option<(B16, B32)>,
    mutation_id: B16,
    chunks: BTreeMap<u64, Vec<u8>>,
}

fn format_cursor(instance: u64, view_version: u64) -> String {
    format!("{instance}:{view_version}")
}

fn parse_cursor(raw: &str, current_instance: u64) -> Option<(u64, u64)> {
    if let Some((inst_s, ver_s)) = raw.split_once(':') {
        let inst = inst_s.parse::<u64>().ok()?;
        let ver = ver_s.parse::<u64>().ok()?;
        Some((inst, ver))
    } else if current_instance == 1 {
        raw.parse::<u64>().ok().map(|ver| (1, ver))
    } else {
        None
    }
}

struct MockState {
    collection_id: B16,
    instance: u64,
    seq: u64,
    view_version: u64,
    now_ms: i64,
    records: BTreeMap<String, MockRecord>,
    files: BTreeMap<String, MockFile>,
    resources: BTreeMap<String, MockResource>,
    uploads: BTreeMap<B16, PendingUpload>,
    receipts: BTreeMap<B16, Receipt>,
    changes_log: Vec<Change>,
    next_stream_id: u64,
    watchers: Vec<mpsc::Sender<ClientFrame>>,
    chunk_size: usize,
    fail_get_remaining: usize,
}

impl MockState {
    fn new() -> Self {
        Self {
            collection_id: new_uuid_v7(),
            instance: 1,
            seq: 1,
            view_version: 1,
            now_ms: 1_765_000_000_000,
            records: BTreeMap::new(),
            files: BTreeMap::new(),
            resources: BTreeMap::new(),
            uploads: BTreeMap::new(),
            receipts: BTreeMap::new(),
            changes_log: Vec::new(),
            next_stream_id: 1,
            watchers: Vec::new(),
            chunk_size: 4096,
            fail_get_remaining: 0,
        }
    }

    const fn bump_version(&mut self) -> u64 {
        self.seq = self.seq.saturating_add(1);
        self.view_version = self.view_version.saturating_add(1);
        self.now_ms = self.now_ms.saturating_add(1000);
        self.view_version
    }

    async fn emit_changes(&mut self, changes: Vec<Change>) {
        if changes.is_empty() {
            return;
        }
        let cursor = format_cursor(self.instance, self.view_version);
        self.changes_log.extend(changes.clone());
        let page = ChangesPage {
            changes,
            cursor,
            reset: false,
        };
        let push = ClientFrame::Push(ClientPush {
            kind: "changes".to_owned(),
            payload: page.to_cbor(),
        });
        let mut alive = Vec::with_capacity(self.watchers.len());
        for tx in self.watchers.drain(..) {
            if tx.send(push.clone()).await.is_ok() {
                alive.push(tx);
            }
        }
        self.watchers = alive;
    }

    fn to_record_view(r: &MockRecord, include_doc: bool, include_body: bool) -> RecordView {
        let (fm, body) = parse_frontmatter_and_body(&r.document);
        RecordView {
            id: r.id,
            path: r.path.clone(),
            revision: r.revision,
            frontmatter: fm.clone(),
            effective: Some(fm),
            body: if include_body { Some(body) } else { None },
            document: if include_doc {
                Some(r.document.clone())
            } else {
                None
            },
            types: r.types.clone(),
            state: RecordState {
                state: Confirmation::Confirmed,
                confirmed_seq: r.seq,
                hold: None,
                unresolved: None,
            },
            diagnostics: None,
            values: None,
            mtime: Some(r.mtime_ms),
        }
    }

    fn to_file_view(f: &MockFile) -> FileView {
        FileView {
            id: f.id,
            path: f.path.clone(),
            size: u64::try_from(f.bytes.len()).unwrap_or(u64::MAX),
            digest: f.digest,
            media: MediaClass::of(&f.path),
            state: FileState::Materialized,
            confirmed_seq: f.seq,
            hold: None,
            mtime: Some(f.mtime_ms),
            media_type: Some(guess_media_type(&f.path).to_owned()),
            content_profile: Some(FileContentProfile::OrdinaryBlob),
        }
    }

    fn to_resource_view(res: &MockResource, include_text: bool) -> ResourceView {
        ResourceView {
            path: res.path.clone(),
            revision: res.revision,
            size: u64::try_from(res.text.len()).unwrap_or(u64::MAX),
            state: ResourceState::Confirmed,
            text: if include_text {
                Some(res.text.clone())
            } else {
                None
            },
        }
    }
}

/// In-memory mock `mdbase-connect` replica speaking authentic `ClientFrame` CBOR.
#[derive(Clone)]
pub struct MockReplica {
    state: Arc<RwLock<MockState>>,
}

impl Default for MockReplica {
    fn default() -> Self {
        Self::new()
    }
}

impl MockReplica {
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Arc::new(RwLock::new(MockState::new())),
        }
    }

    /// Pre-seeded demo collection useful for `--mock` manual testing and integration tests.
    #[must_use]
    pub fn demo() -> Self {
        let mut s = MockState::new();

        s.resources.insert(
            "mdbase.yaml".to_owned(),
            MockResource {
                path: "mdbase.yaml".to_owned(),
                text: "spec_version: \"0.3.0\"\nsettings:\n  id_field: id\n  validation: error\n"
                    .to_owned(),
                revision: sha256_hash(
                    b"spec_version: \"0.3.0\"\nsettings:\n  id_field: id\n  validation: error\n",
                ),
            },
        );
        let note_type = "---\nkind: mdbase.type\nname: note\nmatch:\n  path_glob: \"notes/**/*.md\"\nschema:\n  dialect: json-schema-2020-12\n  value:\n    type: object\n---\n# Note\n";
        s.resources.insert(
            "_types/note.md".to_owned(),
            MockResource {
                path: "_types/note.md".to_owned(),
                text: note_type.to_owned(),
                revision: sha256_hash(note_type.as_bytes()),
            },
        );

        let now_ms = s.now_ms;
        let welcome = "---\ntitle: Welcome to mdbase-9p\ntags: [memex, 9p]\nstatus: active\n---\n\nEdit this note directly over 9P!\n";
        s.records.insert(
            "notes/welcome.md".to_owned(),
            MockRecord {
                id: new_uuid_v7(),
                path: "notes/welcome.md".to_owned(),
                document: welcome.to_owned(),
                revision: sha256_hash(welcome.as_bytes()),
                types: vec!["note".to_owned()],
                seq: 1,
                mtime_ms: now_ms,
            },
        );

        let todo = "---\ntitle: Build Memex VFS\nstatus: open\npriority: 1\n---\n\n- [x] Core client + /raw + /ctl\n- [ ] Lenses & queries\n";
        s.records.insert(
            "tasks/memex.md".to_owned(),
            MockRecord {
                id: new_uuid_v7(),
                path: "tasks/memex.md".to_owned(),
                document: todo.to_owned(),
                revision: sha256_hash(todo.as_bytes()),
                types: vec!["task".to_owned()],
                seq: 1,
                mtime_ms: now_ms,
            },
        );

        let bin = b"\x89PNG\r\n\x1a\nMOCK_IMAGE_PAYLOAD".to_vec();
        s.files.insert(
            "assets/logo.png".to_owned(),
            MockFile {
                id: new_uuid_v7(),
                path: "assets/logo.png".to_owned(),
                digest: sha256_hash(&bin),
                bytes: bin,
                seq: 1,
                mtime_ms: now_ms,
            },
        );

        Self {
            state: Arc::new(RwLock::new(s)),
        }
    }

    pub async fn set_read_chunk_size(&self, size: usize) {
        self.state.write().await.chunk_size = size.max(1);
    }

    /// Out-of-band record upsert (for testing live `changes` push propagation).
    pub async fn put_record_external(&self, path: &str, document: &str) -> B16 {
        let mut s = self.state.write().await;
        let ver = s.bump_version();
        let id = s.records.get(path).map_or_else(new_uuid_v7, |r| r.id);
        let rec = MockRecord {
            id,
            path: path.to_owned(),
            document: document.to_owned(),
            revision: sha256_hash(document.as_bytes()),
            types: infer_types(path),
            seq: s.seq,
            mtime_ms: s.now_ms,
        };
        s.records.insert(path.to_owned(), rec.clone());
        s.emit_changes(vec![Change {
            id,
            path: path.to_owned(),
            kind: ChangeKind::Put,
            version: ver,
            entity: Some(ChangeEntity::Record),
            types: Some(rec.types),
        }])
        .await;
        drop(s);
        id
    }

    /// Out-of-band record deletion (for testing live `changes` push propagation).
    pub async fn remove_record_external(&self, path: &str) {
        let mut s = self.state.write().await;
        if let Some(rec) = s.records.remove(path) {
            let ver = s.bump_version();
            s.emit_changes(vec![Change {
                id: rec.id,
                path: path.to_owned(),
                kind: ChangeKind::Remove,
                version: ver,
                entity: Some(ChangeEntity::Record),
                types: Some(rec.types),
            }])
            .await;
        }
        drop(s);
    }

    /// Out-of-band record rename (preserves record UUID across path move).
    pub async fn rename_record_external(&self, old_path: &str, new_path: &str) -> Option<B16> {
        let mut s = self.state.write().await;
        let old = s.records.remove(old_path)?;
        let id = old.id;
        let ver = s.bump_version();
        let types = infer_types(new_path);
        let moved = MockRecord {
            id,
            path: new_path.to_owned(),
            document: old.document,
            revision: old.revision,
            types: types.clone(),
            seq: s.seq,
            mtime_ms: s.now_ms,
        };
        s.records.insert(new_path.to_owned(), moved);
        s.emit_changes(vec![
            Change {
                id,
                path: old_path.to_owned(),
                kind: ChangeKind::Remove,
                version: ver,
                entity: Some(ChangeEntity::Record),
                types: Some(old.types),
            },
            Change {
                id,
                path: new_path.to_owned(),
                kind: ChangeKind::Put,
                version: ver,
                entity: Some(ChangeEntity::Record),
                types: Some(types),
            },
        ])
        .await;
        drop(s);
        Some(id)
    }

    /// Simulate Cloudflare Durable Object hibernation wake (`instance` rotation + empty log).
    pub async fn rotate_instance_external(&self) {
        let mut s = self.state.write().await;
        s.instance = s.instance.saturating_add(1);
        s.view_version = 1;
        s.changes_log.clear();
        s.watchers.clear();
    }

    /// Inject transient `unavailable` errors on the next `count` `get` RPC calls.
    pub async fn fail_next_get_calls(&self, count: usize) {
        self.state.write().await.fail_get_remaining = count;
    }

    /// Connect directly via an in-memory `FrameChannel` and return a `(ConnectedSession, kill_tx)`
    /// pair so tests can simulate sudden transport drops (`1012 rehandshake`, relay idle close, etc.).
    pub async fn connect_session_with_kill_switch(
        &self,
    ) -> (ConnectedSession, oneshot::Sender<()>) {
        let (req_tx, mut req_rx) = mpsc::channel::<ClientFrame>(64);
        let (resp_tx, resp_rx) = mpsc::channel::<ClientFrame>(128);
        let (kill_tx, mut kill_rx) = oneshot::channel::<()>();

        let hello = self.build_hello_result().await;
        let replica = self.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut kill_rx => break,
                    maybe_frame = req_rx.recv() => {
                        let Some(frame) = maybe_frame else {
                            break;
                        };
                        if let ClientFrame::Request(req) = frame {
                            let resp = replica.handle_request(req, &resp_tx).await;
                            if resp_tx.send(ClientFrame::Response(resp)).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        });

        let session = ConnectedSession {
            channel: FrameChannel {
                outbound_tx: req_tx,
                inbound_rx: resp_rx,
            },
            hello,
            transport_label: "mock".to_owned(),
        };
        (session, kill_tx)
    }

    /// Connect directly via an in-memory `FrameChannel`.
    ///
    /// # Errors
    /// Infallible in normal operation; returns `Result` to match real transports.
    pub async fn connect(&self) -> Result<Arc<CollectionClient>> {
        let (req_tx, mut req_rx) = mpsc::channel::<ClientFrame>(64);
        let (resp_tx, resp_rx) = mpsc::channel::<ClientFrame>(128);

        let hello = self.build_hello_result().await;
        let replica = self.clone();

        tokio::spawn(async move {
            while let Some(frame) = req_rx.recv().await {
                if let ClientFrame::Request(req) = frame {
                    let resp = replica.handle_request(req, &resp_tx).await;
                    if resp_tx.send(ClientFrame::Response(resp)).await.is_err() {
                        break;
                    }
                }
            }
        });

        Ok(CollectionClient::from_channel_labeled(
            FrameChannel {
                outbound_tx: req_tx,
                inbound_rx: resp_rx,
            },
            hello,
            "mock".to_owned(),
        ))
    }

    /// Connect through a real `Noise_IK` handshake over an in-memory `MessageCarrier` pair.
    ///
    /// # Errors
    /// Returns an error if the Noise IK handshake or `hello` exchange fails.
    pub async fn connect_over_noise(&self) -> Result<Arc<CollectionClient>> {
        let (client_carrier, mut server_carrier) = mem_carrier_pair();

        let initiator_secret = [0x11u8; 32];
        let responder_secret = [0x22u8; 32];
        let responder_public = mdbn_noise::public_key(&responder_secret);
        let collection_id = self.state.read().await.collection_id;
        let grant_id = new_uuid_v7();
        let target_id = new_uuid_v7();
        let prologue = Prologue {
            collection: collection_id.0,
            grant: grant_id.0,
            target_device: target_id.0,
        };
        let expected_prologue = prologue.to_bytes();
        let replica = self.clone();

        tokio::spawn(async move {
            let Some(preamble) = server_carrier.recv().await.ok().flatten() else {
                return;
            };
            if preamble != expected_prologue {
                return;
            }
            let Some(m1) = server_carrier.recv().await.ok().flatten() else {
                return;
            };
            let mut responder = Responder::new(&responder_secret, &expected_prologue);
            let Ok((m1_payload, _peer_pk)) = responder.read_message_1(&m1) else {
                return;
            };
            let Ok(cbor_val) = cbor::decode(&m1_payload) else {
                return;
            };
            let Ok(ClientFrame::Request(hello_req)) = ClientFrame::from_cbor(&cbor_val) else {
                return;
            };
            let _ = HelloParams::from_cbor(&hello_req.params);
            let hello_reply = replica.build_hello_result().await;
            let Ok(resp_bytes) = ClientFrame::Response(ClientResponse {
                id: hello_req.id,
                result: Some(hello_reply.to_cbor()),
                problem: None,
            })
            .to_bytes() else {
                return;
            };
            let e = [0x33u8; 32];
            let Ok((m2, mut transport)) = responder.write_message_2(&e, &resp_bytes) else {
                return;
            };
            if server_carrier.send(&m2).await.is_err() {
                return;
            }

            let (push_tx, mut push_rx) = mpsc::channel::<ClientFrame>(64);
            let mut rx_buf = Vec::new();
            let (in_tx, mut in_rx) = mpsc::channel::<ClientFrame>(64);

            loop {
                tokio::select! {
                    msg = server_carrier.recv() => {
                        match msg {
                            Ok(Some(enc)) => {
                                let Ok(plain) = transport.open(&enc) else { break; };
                                rx_buf.extend_from_slice(&plain);
                                if !crate::carrier::drain_length_prefixed_frames(&mut rx_buf, &in_tx).await {
                                    break;
                                }
                                while let Ok(frame) = in_rx.try_recv() {
                                    if let ClientFrame::Request(req) = frame {
                                        let resp = replica.handle_request(req, &push_tx).await;
                                        if send_noise_frame(&mut server_carrier, &mut transport, &ClientFrame::Response(resp)).await.is_err() {
                                            return;
                                        }
                                    }
                                }
                            }
                            _ => break,
                        }
                    }
                    Some(push) = push_rx.recv() => {
                        if send_noise_frame(&mut server_carrier, &mut transport, &push).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        let (channel, hello) = NoiseClientSession::handshake(
            Box::new(client_carrier),
            &initiator_secret,
            &responder_public,
            prologue,
            true,
            &ClientInfo::default(),
        )
        .await?;

        Ok(CollectionClient::from_channel(channel, hello))
    }

    async fn build_hello_result(&self) -> HelloResult {
        let s = self.state.read().await;
        HelloResult {
            version: Version { major: 1, minor: 4 },
            runtime_version: "0.0.0-mock".to_owned(),
            sem: Sem { major: 0, minor: 3 },
            collection: s.collection_id,
            grant: GrantInfo {
                grant: Some(new_uuid_v7()),
                capabilities: vec![
                    "collection.read".to_owned(),
                    "records.create".to_owned(),
                    "records.edit".to_owned(),
                    "records.delete".to_owned(),
                    "definitions.manage".to_owned(),
                    "history.read".to_owned(),
                ],
                role: Role::Owner,
                file_folders: None,
            },
            status: SyncStatus {
                mode: SyncMode::LocalOnly,
                confirmed_through: s.seq,
                head_known: s.seq,
                pending: 0,
                oldest_pending: None,
                holds: 0,
                unresolved: 0,
                connection: Connection::Online,
                installing: None,
                incidents: vec![],
                resyncing: None,
                confirmed_head: None,
                grant: None,
            },
            features: vec!["validate-page-v1".to_owned()],
            head_witness: None,
        }
    }

    async fn handle_request(
        &self,
        req: ClientRequest,
        push_tx: &mpsc::Sender<ClientFrame>,
    ) -> ClientResponse {
        let res = self.dispatch(&req.method, &req.params, push_tx).await;
        match res {
            Ok(val) => ClientResponse {
                id: req.id,
                result: Some(val),
                problem: None,
            },
            Err(problem) => ClientResponse {
                id: req.id,
                result: None,
                problem: Some(*problem),
            },
        }
    }

    async fn dispatch(
        &self,
        method: &str,
        params: &Cbor,
        push_tx: &mpsc::Sender<ClientFrame>,
    ) -> std::result::Result<Cbor, Box<Problem>> {
        let map = match params {
            Cbor::Null => &[][..],
            Cbor::Map(m) => m.as_slice(),
            _ => {
                return Err(problem(
                    "invalid_request",
                    Recovery::FixRequest,
                    "params must be map",
                ));
            }
        };

        match method {
            "cancel" | "ack_chunks" => Ok(Cbor::Null),
            "describe" | "get_status" | "get" | "query" => {
                self.handle_read_or_query(method, map).await
            }
            "list_files" | "get_file" => self.handle_file_meta_rpc(method, map).await,
            "read_file" => self.handle_read_file_rpc(map, push_tx).await,
            "open_upload" | "upload_chunk" | "commit_upload" | "abort_upload" => {
                self.handle_upload_rpc(method, map, params).await
            }
            "changes" | "list_resources" | "get_resource" | "await" | "submit" => {
                self.handle_misc_or_submit_rpc(method, map, params, push_tx)
                    .await
            }
            _ => Err(problem(
                "invalid_request",
                Recovery::FixRequest,
                &format!("mock method '{method}' not implemented"),
            )),
        }
    }

    async fn handle_read_or_query(
        &self,
        method: &str,
        map: &[(Cbor, Cbor)],
    ) -> std::result::Result<Cbor, Box<Problem>> {
        match method {
            "describe" => {
                let inc = FileInclusion {
                    include: vec![
                        MediaClass::Image,
                        MediaClass::Audio,
                        MediaClass::Video,
                        MediaClass::Pdf,
                        MediaClass::Other,
                    ],
                    exclude: None,
                    max_size: None,
                };
                Ok(Cbor::Map(vec![
                    (Cbor::Uint(0), Cbor::Text("0.3.0".to_owned())),
                    (Cbor::Uint(1), Cbor::Array(vec![])),
                    (Cbor::Uint(2), Value::Map(vec![]).to_cbor()),
                    (Cbor::Uint(3), inc.to_cbor()),
                    (Cbor::Uint(4), Cbor::Array(vec![])),
                    (Cbor::Uint(5), Cbor::Array(vec![])),
                ]))
            }
            "get_status" => {
                let seq = self.state.read().await.seq;
                Ok(SyncStatus {
                    mode: SyncMode::LocalOnly,
                    confirmed_through: seq,
                    head_known: seq,
                    pending: 0,
                    oldest_pending: None,
                    holds: 0,
                    unresolved: 0,
                    connection: Connection::Online,
                    installing: None,
                    incidents: vec![],
                    resyncing: None,
                    confirmed_head: None,
                    grant: None,
                }
                .to_cbor())
            }
            "get" => self.handle_get_rpc(map).await,
            "query" => {
                let inc = parse_include(cbor_opt(map, 1))?;
                let (records, as_of) = {
                    let s = self.state.read().await;
                    let recs = s
                        .records
                        .values()
                        .map(|r| {
                            MockState::to_record_view(
                                r,
                                inc.document.unwrap_or(false),
                                inc.body.unwrap_or(false),
                            )
                        })
                        .collect::<Vec<_>>();
                    (recs, s.view_version)
                };
                let total = u64::try_from(records.len()).unwrap_or(u64::MAX);
                Ok(QueryResult {
                    records,
                    cursor: None,
                    complete: true,
                    as_of,
                    columns: None,
                    total_count: Some(total),
                    diagnostics: None,
                    view: None,
                    groups: None,
                    has_more: Some(false),
                }
                .to_cbor())
            }
            _ => Err(problem(
                "invalid_request",
                Recovery::FixRequest,
                "bad method",
            )),
        }
    }

    async fn handle_get_rpc(
        &self,
        map: &[(Cbor, Cbor)],
    ) -> std::result::Result<Cbor, Box<Problem>> {
        let inject_fail = {
            let mut s = self.state.write().await;
            if s.fail_get_remaining > 0 {
                s.fail_get_remaining = s.fail_get_remaining.saturating_sub(1);
                true
            } else {
                false
            }
        };
        if inject_fail {
            return Err(problem(
                "unavailable",
                Recovery::Retry,
                "injected transient get failure",
            ));
        }
        let target_c = cbor_req(map, 0, "target").map_err(|e| wire_problem(&e))?;
        let inc = parse_include(cbor_opt(map, 1))?;
        let rec = {
            let s = self.state.read().await;
            find_record(&s.records, target_c)?.clone()
        };
        let view = MockState::to_record_view(
            &rec,
            inc.document.unwrap_or(false),
            inc.body.unwrap_or(false),
        );
        Ok(view.to_cbor())
    }

    async fn handle_file_meta_rpc(
        &self,
        method: &str,
        map: &[(Cbor, Cbor)],
    ) -> std::result::Result<Cbor, Box<Problem>> {
        match method {
            "list_files" => {
                let folder = cbor_opt(map, 0)
                    .map(String::from_cbor)
                    .transpose()
                    .map_err(|e| {
                        problem("invalid_request", Recovery::FixRequest, &e.to_string())
                    })?;
                let files: Vec<FileView> = {
                    let s = self.state.read().await;
                    s.files
                        .values()
                        .filter(|f| folder.as_deref().is_none_or(|dir| f.path.starts_with(dir)))
                        .map(MockState::to_file_view)
                        .collect()
                };
                Ok(Cbor::Map(vec![
                    (Cbor::Uint(0), files.to_cbor()),
                    (Cbor::Uint(2), Cbor::Bool(true)),
                ]))
            }
            "get_file" => {
                let target_c = cbor_req(map, 0, "target").map_err(|e| wire_problem(&e))?;
                let file = {
                    let s = self.state.read().await;
                    find_file(&s.files, target_c)?.clone()
                };
                Ok(MockState::to_file_view(&file).to_cbor())
            }
            _ => Err(problem(
                "invalid_request",
                Recovery::FixRequest,
                "bad method",
            )),
        }
    }

    async fn handle_read_file_rpc(
        &self,
        map: &[(Cbor, Cbor)],
        push_tx: &mpsc::Sender<ClientFrame>,
    ) -> std::result::Result<Cbor, Box<Problem>> {
        let target_c = cbor_req(map, 0, "target").map_err(|e| wire_problem(&e))?;
        let range = match cbor_opt(map, 1) {
            None => None,
            Some(Cbor::Array(a)) => {
                let [off_c, len_c] = a.as_slice() else {
                    return Err(problem(
                        "invalid_request",
                        Recovery::FixRequest,
                        "range must be [offset, length]",
                    ));
                };
                let off = u64::from_cbor(off_c).map_err(|e| {
                    problem("invalid_request", Recovery::FixRequest, &e.to_string())
                })?;
                let len = u64::from_cbor(len_c).map_err(|e| {
                    problem("invalid_request", Recovery::FixRequest, &e.to_string())
                })?;
                Some((off, len))
            }
            Some(_) => {
                return Err(problem(
                    "invalid_request",
                    Recovery::FixRequest,
                    "range must be [offset, length]",
                ));
            }
        };

        let (stream_id, view, slice, chunk_size) = {
            let mut s = self.state.write().await;
            let file = find_file(&s.files, target_c)?.clone();
            let view = MockState::to_file_view(&file);
            let (start, end) = match range {
                Some((off, len)) => {
                    let st = usize::try_from(off)
                        .unwrap_or(usize::MAX)
                        .min(file.bytes.len());
                    let en = st
                        .saturating_add(usize::try_from(len).unwrap_or(usize::MAX))
                        .min(file.bytes.len());
                    (st, en)
                }
                None => (0, file.bytes.len()),
            };
            let slice = file.bytes.get(start..end).unwrap_or(&[]).to_vec();
            let stream_id = s.next_stream_id;
            s.next_stream_id = s.next_stream_id.saturating_add(1);
            (stream_id, view, slice, s.chunk_size)
        };

        let push_tx = push_tx.clone();
        let base_off = range.map_or(0, |(o, _)| o);
        if !slice.is_empty() {
            tokio::spawn(async move {
                let total_chunks = slice.chunks(chunk_size).len();
                for (idx, part) in slice.chunks(chunk_size).enumerate() {
                    let off_delta =
                        u64::try_from(idx.saturating_mul(chunk_size)).unwrap_or(u64::MAX);
                    let chunk = FileChunk {
                        stream: stream_id,
                        offset: base_off.saturating_add(off_delta),
                        bytes: Bytes(part.to_vec()),
                        last: idx.saturating_add(1) == total_chunks,
                    };
                    if push_tx
                        .send(ClientFrame::Push(ClientPush {
                            kind: "file_chunk".to_owned(),
                            payload: chunk.to_cbor(),
                        }))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            });
        }

        Ok(Cbor::Map(vec![
            (Cbor::Uint(0), Cbor::Uint(stream_id)),
            (Cbor::Uint(1), view.to_cbor()),
        ]))
    }

    async fn handle_upload_rpc(
        &self,
        method: &str,
        map: &[(Cbor, Cbor)],
        params: &Cbor,
    ) -> std::result::Result<Cbor, Box<Problem>> {
        match method {
            "open_upload" => {
                let p = OpenUploadParams::from_cbor(params).map_err(|e| {
                    problem("invalid_request", Recovery::FixRequest, &e.to_string())
                })?;
                let mut s = self.state.write().await;
                let file_id = if let Some(fid) = p.file_id {
                    let existing = s
                        .files
                        .get(&p.path)
                        .ok_or_else(|| problem("not_found", Recovery::Refresh, "file not found"))?;
                    if existing.id != fid {
                        return Err(problem(
                            "conflict",
                            Recovery::ResolveConflict,
                            "attachment_replace_target_changed",
                        ));
                    }
                    if let Some(if_rev) = p.if_revision
                        && existing.digest != if_rev
                    {
                        return Err(problem("conflict", Recovery::ResolveConflict, "revision"));
                    }
                    fid
                } else {
                    if s.files.contains_key(&p.path) {
                        return Err(problem(
                            "conflict",
                            Recovery::ResolveConflict,
                            "attachment_destination_exists",
                        ));
                    }
                    new_uuid_v7()
                };
                let chunk_size = u64::try_from(s.chunk_size).unwrap_or(u64::MAX);
                let expires = s.now_ms.saturating_add(86_400_000);
                s.uploads.insert(
                    p.transfer,
                    PendingUpload {
                        path: p.path,
                        expected_size: p.size,
                        expected_digest: p.digest,
                        replace: p.if_revision.map(|r| (file_id, r)),
                        mutation_id: p.mutation_id.unwrap_or_else(new_uuid_v7),
                        chunks: BTreeMap::new(),
                    },
                );
                drop(s);
                Ok(OpenUploadResult {
                    transfer: p.transfer,
                    chunk_size,
                    received: vec![],
                    expires_at: expires,
                    file_id: Some(file_id),
                }
                .to_cbor())
            }
            "upload_chunk" => {
                let p = UploadChunkParams::from_cbor(params).map_err(|e| {
                    problem("invalid_request", Recovery::FixRequest, &e.to_string())
                })?;
                let chunk_count = {
                    let mut s = self.state.write().await;
                    let up = s.uploads.get_mut(&p.transfer).ok_or_else(|| {
                        problem("not_found", Recovery::Refresh, "transfer not found")
                    })?;
                    up.chunks.insert(p.index, p.bytes.0);
                    let len = up.chunks.len();
                    drop(s);
                    len
                };
                let count = u64::try_from(chunk_count).unwrap_or(u64::MAX);
                Ok(Cbor::Map(vec![(Cbor::Uint(0), Cbor::Uint(count))]))
            }
            "commit_upload" => self.handle_commit_upload(map).await,
            "abort_upload" => {
                let transfer =
                    B16::from_cbor(cbor_req(map, 0, "transfer").map_err(|e| wire_problem(&e))?)
                        .map_err(|e| {
                            problem("invalid_request", Recovery::FixRequest, &e.to_string())
                        })?;
                self.state.write().await.uploads.remove(&transfer);
                Ok(Cbor::Null)
            }
            _ => Err(problem(
                "invalid_request",
                Recovery::FixRequest,
                "bad method",
            )),
        }
    }

    async fn handle_commit_upload(
        &self,
        map: &[(Cbor, Cbor)],
    ) -> std::result::Result<Cbor, Box<Problem>> {
        let transfer = B16::from_cbor(cbor_req(map, 0, "transfer").map_err(|e| wire_problem(&e))?)
            .map_err(|e| problem("invalid_request", Recovery::FixRequest, &e.to_string()))?;
        let receipt = {
            let mut s = self.state.write().await;
            let up = s
                .uploads
                .remove(&transfer)
                .ok_or_else(|| problem("not_found", Recovery::Refresh, "transfer not found"))?;
            let cap = usize::try_from(up.expected_size)
                .unwrap_or(16 * 1024 * 1024)
                .min(16 * 1024 * 1024);
            let mut assembled = Vec::with_capacity(cap);
            for (_, part) in up.chunks {
                assembled.extend_from_slice(&part);
            }
            if u64::try_from(assembled.len()).ok() != Some(up.expected_size) {
                return Err(problem(
                    "invalid_request",
                    Recovery::FixRequest,
                    "uploaded byte count mismatch",
                ));
            }
            let digest = sha256_hash(&assembled);
            if let Some(expected) = up.expected_digest
                && expected != digest
            {
                return Err(problem(
                    "invalid_request",
                    Recovery::FixRequest,
                    "uploaded digest mismatch",
                ));
            }
            let ver = s.bump_version();
            let id = up.replace.map_or_else(new_uuid_v7, |(id, _)| id);
            let file = MockFile {
                id,
                path: up.path.clone(),
                bytes: assembled,
                digest,
                seq: s.seq,
                mtime_ms: s.now_ms,
            };
            s.files.insert(up.path.clone(), file);
            s.emit_changes(vec![Change {
                id,
                path: up.path,
                kind: ChangeKind::Put,
                version: ver,
                entity: Some(ChangeEntity::File),
                types: None,
            }])
            .await;

            let receipt = Receipt {
                mutation: up.mutation_id,
                state: ReceiptState::Confirmed,
                seq: Some(s.seq),
                status: Some(mdbn_wire::entry::Status::Applied),
                conflicts: None,
                records: None,
                problem: None,
                published: Some(PublishState::Published),
                relocated_from: None,
            };
            s.receipts.insert(up.mutation_id, receipt.clone());
            receipt
        };
        Ok(receipt.to_cbor())
    }

    async fn handle_misc_or_submit_rpc(
        &self,
        method: &str,
        map: &[(Cbor, Cbor)],
        params: &Cbor,
        push_tx: &mpsc::Sender<ClientFrame>,
    ) -> std::result::Result<Cbor, Box<Problem>> {
        match method {
            "changes" => self.handle_changes_rpc(map, push_tx).await,
            "list_resources" => {
                let folder = cbor_opt(map, 0)
                    .map(String::from_cbor)
                    .transpose()
                    .map_err(|e| {
                        problem("invalid_request", Recovery::FixRequest, &e.to_string())
                    })?;
                let include_text = cbor_opt(map, 1)
                    .map(bool::from_cbor)
                    .transpose()
                    .map_err(|e| problem("invalid_request", Recovery::FixRequest, &e.to_string()))?
                    .unwrap_or(false);
                let items: Vec<Cbor> = {
                    let s = self.state.read().await;
                    s.resources
                        .values()
                        .filter(|r| folder.as_deref().is_none_or(|dir| r.path.starts_with(dir)))
                        .map(|r| MockState::to_resource_view(r, include_text).to_cbor())
                        .collect()
                };
                Ok(Cbor::Map(vec![
                    (Cbor::Uint(0), Cbor::Array(items)),
                    (Cbor::Uint(1), Cbor::Bool(true)),
                ]))
            }
            "get_resource" => {
                let path =
                    String::from_cbor(cbor_req(map, 0, "path").map_err(|e| wire_problem(&e))?)
                        .map_err(|e| {
                            problem("invalid_request", Recovery::FixRequest, &e.to_string())
                        })?;
                let res = {
                    let s = self.state.read().await;
                    s.resources.get(&path).cloned().ok_or_else(|| {
                        problem("not_found", Recovery::Refresh, "resource not found")
                    })?
                };
                Ok(MockState::to_resource_view(&res, true).to_cbor())
            }
            "await" => {
                let id =
                    B16::from_cbor(cbor_req(map, 0, "mutation").map_err(|e| wire_problem(&e))?)
                        .map_err(|e| {
                            problem("invalid_request", Recovery::FixRequest, &e.to_string())
                        })?;
                let receipt = {
                    let s = self.state.read().await;
                    s.receipts.get(&id).cloned().ok_or_else(|| {
                        problem("not_found", Recovery::Refresh, "receipt not found")
                    })?
                };
                Ok(receipt.to_cbor())
            }
            "submit" => self.handle_submit_rpc(params).await,
            _ => Err(problem(
                "invalid_request",
                Recovery::FixRequest,
                "bad method",
            )),
        }
    }

    async fn handle_changes_rpc(
        &self,
        map: &[(Cbor, Cbor)],
        push_tx: &mpsc::Sender<ClientFrame>,
    ) -> std::result::Result<Cbor, Box<Problem>> {
        let cursor_opt =
            match cbor_opt(map, 0) {
                None | Some(Cbor::Null) => None,
                Some(c) => Some(String::from_cbor(c).map_err(|e| {
                    problem("invalid_request", Recovery::FixRequest, &e.to_string())
                })?),
            };
        let limit_opt = cbor_opt(map, 1)
            .map(u64::from_cbor)
            .transpose()
            .map_err(|e| problem("invalid_request", Recovery::FixRequest, &e.to_string()))?
            .unwrap_or(256);
        let watch = cbor_opt(map, 2)
            .map(bool::from_cbor)
            .transpose()
            .map_err(|e| problem("invalid_request", Recovery::FixRequest, &e.to_string()))?
            .unwrap_or(false);

        let page = {
            let mut s = self.state.write().await;
            if watch {
                s.watchers.push(push_tx.clone());
            }
            let fresh = format_cursor(s.instance, s.view_version);
            if let Some(raw_cursor) = cursor_opt {
                match parse_cursor(&raw_cursor, s.instance) {
                    Some((inst, ver)) if inst == s.instance && ver <= s.view_version => {
                        let max_items = usize::try_from(limit_opt).unwrap_or(256).max(1);
                        let mut matching: Vec<Change> = s
                            .changes_log
                            .iter()
                            .filter(|ch| ch.version > ver)
                            .cloned()
                            .collect();
                        let truncated = matching.len() > max_items;
                        if truncated {
                            matching.truncate(max_items);
                        }
                        let next_ver = if truncated {
                            matching.last().map_or(ver, |c| c.version)
                        } else {
                            s.view_version
                        };
                        ChangesPage {
                            changes: matching,
                            cursor: format_cursor(s.instance, next_ver),
                            reset: false,
                        }
                    }
                    _ => ChangesPage {
                        changes: vec![],
                        cursor: fresh,
                        reset: true,
                    },
                }
            } else {
                ChangesPage {
                    changes: vec![],
                    cursor: fresh,
                    reset: false,
                }
            }
        };
        Ok(page.to_cbor())
    }

    async fn handle_submit_rpc(&self, params: &Cbor) -> std::result::Result<Cbor, Box<Problem>> {
        let p = mdbn_wire::client::SubmitParams::from_cbor(params)
            .map_err(|e| problem("invalid_request", Recovery::FixRequest, &e.to_string()))?;
        let mut s = self.state.write().await;
        let mutation_id = p.mutation_id.unwrap_or_else(new_uuid_v7);
        if let Some(existing) = s.receipts.get(&mutation_id) {
            return Ok(vec![existing.clone()].to_cbor());
        }
        let inc_doc = p.include.as_ref().and_then(|i| i.document).unwrap_or(false);
        let inc_body = p.include.as_ref().and_then(|i| i.body).unwrap_or(false);

        let mut changed = Vec::new();
        let mut views = Vec::new();
        let mut rejected: Option<Box<Problem>> = None;

        // Snapshot for all-or-nothing rollback on single-mutation rejection
        let snap_records = s.records.clone();
        let snap_files = s.files.clone();
        let snap_resources = s.resources.clone();

        for op in p.ops {
            match apply_op(&mut s, op, inc_doc, inc_body) {
                Ok((ev, view)) => {
                    if let Some(c) = ev {
                        changed.push(c);
                    }
                    if let Some(v) = view {
                        views.push(v);
                    }
                }
                Err(prob) => {
                    rejected = Some(prob);
                    break;
                }
            }
        }

        let receipt = if let Some(prob) = rejected {
            s.records = snap_records;
            s.files = snap_files;
            s.resources = snap_resources;
            Receipt {
                mutation: mutation_id,
                state: ReceiptState::Rejected,
                seq: None,
                status: None,
                conflicts: None,
                records: None,
                problem: Some(*prob),
                published: None,
                relocated_from: None,
            }
        } else {
            s.emit_changes(changed).await;
            Receipt {
                mutation: mutation_id,
                state: ReceiptState::Confirmed,
                seq: Some(s.seq),
                status: Some(mdbn_wire::entry::Status::Applied),
                conflicts: None,
                records: if views.is_empty() { None } else { Some(views) },
                problem: None,
                published: Some(PublishState::Published),
                relocated_from: None,
            }
        };

        s.receipts.insert(mutation_id, receipt.clone());
        drop(s);
        Ok(vec![receipt].to_cbor())
    }
}

fn parse_include(
    opt: Option<&Cbor>,
) -> std::result::Result<mdbn_wire::client::Include, Box<Problem>> {
    Ok(opt
        .map(mdbn_wire::client::Include::from_cbor)
        .transpose()
        .map_err(|e| problem("invalid_request", Recovery::FixRequest, &e.to_string()))?
        .unwrap_or(mdbn_wire::client::Include {
            effective: None,
            body: None,
            document: None,
            diagnostics: None,
        }))
}

fn apply_op(
    s: &mut MockState,
    op: Op,
    inc_doc: bool,
    inc_body: bool,
) -> std::result::Result<(Option<Change>, Option<RecordView>), Box<Problem>> {
    match op {
        Op::Create(c) => apply_create_op(s, c, inc_doc, inc_body),
        Op::Update(u) => apply_update_op(s, u, inc_doc, inc_body),
        Op::Document(d) => apply_document_op(s, d, inc_doc, inc_body),
        Op::Rename(r) => apply_rename_op(s, r, inc_doc, inc_body),
        Op::Delete(d) => apply_delete_op(s, &d),
        Op::ResourcePut(rp) => apply_resource_put_op(s, rp),
        Op::ResourceDelete(rd) => apply_resource_delete_op(s, &rd),
        Op::FileMove(fm) => apply_file_move_op(s, fm),
        Op::FileDelete(fd) => apply_file_delete_op(s, &fd),
        _ => Err(problem(
            "invalid_request",
            Recovery::FixRequest,
            "unsupported op in mock",
        )),
    }
}

fn wire_to_core_value(v: &Value) -> mdbn_core::value::Value {
    match v {
        Value::Null => mdbn_core::value::Value::Null,
        Value::Bool(b) => mdbn_core::value::Value::Bool(*b),
        Value::Int(i) => mdbn_core::value::Value::Int(*i),
        Value::Float(f) => {
            mdbn_core::value::Value::float(*f).unwrap_or(mdbn_core::value::Value::Null)
        }
        Value::Text(s) => mdbn_core::value::Value::Text(s.clone()),
        Value::List(items) => {
            mdbn_core::value::Value::List(items.iter().map(wire_to_core_value).collect())
        }
        Value::Map(entries) => {
            let mut m = mdbn_core::value::Map::new();
            for (k, val) in entries {
                m.insert(k.clone(), wire_to_core_value(val));
            }
            mdbn_core::value::Value::Map(m)
        }
    }
}

fn set_nested_map_value(
    root: &mdbn_core::value::Map,
    key_path: &str,
    new_val: Option<mdbn_core::value::Value>,
) -> std::result::Result<(String, mdbn_core::writer::Change), Box<Problem>> {
    if root.contains_key(key_path) || !key_path.contains('.') {
        return Ok((
            key_path.to_owned(),
            new_val.map_or(
                mdbn_core::writer::Change::Remove,
                mdbn_core::writer::Change::Set,
            ),
        ));
    }
    let mut segs = key_path.split('.');
    let Some(first) = segs.next() else {
        return Err(problem(
            "invalid_request",
            Recovery::FixRequest,
            "empty field path",
        ));
    };
    let rest: Vec<&str> = segs.collect();
    if rest.is_empty() || first.is_empty() || rest.iter().any(|s| s.is_empty()) {
        return Err(problem(
            "invalid_request",
            Recovery::FixRequest,
            &format!("invalid field path '{key_path}'"),
        ));
    }
    let mut updated_top = match root.get(first) {
        Some(mdbn_core::value::Value::Map(m)) => m.clone(),
        None | Some(mdbn_core::value::Value::Null) => mdbn_core::value::Map::new(),
        _ => {
            return Err(problem(
                "invalid_request",
                Recovery::FixRequest,
                &format!("field '{first}' is not a map"),
            ));
        }
    };
    apply_nested_step(&mut updated_top, &rest, new_val)?;
    Ok((
        first.to_owned(),
        mdbn_core::writer::Change::Set(mdbn_core::value::Value::Map(updated_top)),
    ))
}

fn apply_nested_step(
    map: &mut mdbn_core::value::Map,
    path: &[&str],
    new_val: Option<mdbn_core::value::Value>,
) -> std::result::Result<(), Box<Problem>> {
    let Some((head, tail)) = path.split_first() else {
        return Ok(());
    };
    if tail.is_empty() {
        match new_val {
            Some(v) => {
                let _ = map.insert((*head).to_owned(), v);
            }
            None => {
                let _ = map.remove(head);
            }
        }
        return Ok(());
    }
    let mut sub = match map.get(head) {
        Some(mdbn_core::value::Value::Map(m)) => m.clone(),
        None | Some(mdbn_core::value::Value::Null) => mdbn_core::value::Map::new(),
        _ => {
            return Err(problem(
                "invalid_request",
                Recovery::FixRequest,
                &format!("nested key '{head}' is not a map"),
            ));
        }
    };
    apply_nested_step(&mut sub, tail, new_val)?;
    map.insert((*head).to_owned(), mdbn_core::value::Value::Map(sub));
    Ok(())
}

fn apply_update_op(
    s: &mut MockState,
    u: crate::types::Update,
    inc_doc: bool,
    inc_body: bool,
) -> std::result::Result<(Option<Change>, Option<RecordView>), Box<Problem>> {
    let existing = s
        .records
        .values()
        .find(|r| r.id == u.id)
        .cloned()
        .ok_or_else(|| problem("not_found", Recovery::Refresh, "record not found"))?;
    if let Some(if_rev) = u.if_revision
        && existing.revision != if_rev
    {
        return Err(problem("conflict", Recovery::ResolveConflict, "revision"));
    }

    let doc = mdbn_core::doc::Document::parse_at(&existing.path, &existing.document);
    if let Some(prob) = doc.problem() {
        return Err(problem(
            "invalid_record",
            Recovery::FixRequest,
            &format!("cannot update malformed frontmatter: {}", prob.reason()),
        ));
    }

    let changes = build_update_changes(
        doc.frontmatter(),
        u.unset.unwrap_or_default(),
        u.patch,
        u.add,
        u.remove,
    )?;
    let replacement_body = resolve_update_body(
        doc.body(),
        u.body,
        u.body_edits.unwrap_or_default(),
        u.body_base,
        u.body_base_text,
    )?;
    let new_doc = mdbn_core::writer::write(&doc, &changes, replacement_body.as_deref())
        .map_err(|e| problem("invalid_record", Recovery::FixRequest, &e.to_string()))?;
    validate_doc(&new_doc)?;

    let ver = s.bump_version();
    let updated = MockRecord {
        id: existing.id,
        path: existing.path.clone(),
        document: new_doc.clone(),
        revision: sha256_hash(new_doc.as_bytes()),
        types: existing.types,
        seq: s.seq,
        mtime_ms: s.now_ms,
    };
    s.records.insert(existing.path, updated.clone());
    let view = MockState::to_record_view(&updated, inc_doc, inc_body);
    Ok((
        Some(Change {
            id: updated.id,
            path: updated.path,
            kind: ChangeKind::Put,
            version: ver,
            entity: Some(ChangeEntity::Record),
            types: Some(updated.types),
        }),
        Some(view),
    ))
}

fn build_update_changes(
    fm_initial: &mdbn_core::value::Map,
    unset: Vec<String>,
    patch: Option<DataMap<Value>>,
    add: Option<DataMap<Vec<Value>>>,
    remove: Option<DataMap<Vec<Value>>>,
) -> std::result::Result<Vec<(String, mdbn_core::writer::Change)>, Box<Problem>> {
    let mut fm_cur = fm_initial.clone();
    let mut changes: Vec<(String, mdbn_core::writer::Change)> = Vec::new();

    for key in unset {
        let ch = set_nested_map_value(&fm_cur, &key, None)?;
        if let mdbn_core::writer::Change::Set(ref v) = ch.1 {
            fm_cur.insert(ch.0.clone(), v.clone());
        } else {
            let _ = fm_cur.remove(&ch.0);
        }
        changes.push(ch);
    }

    if let Some(patch_map) = patch {
        for (key, val) in patch_map.0 {
            let ch = set_nested_map_value(&fm_cur, &key, Some(wire_to_core_value(&val)))?;
            if let mdbn_core::writer::Change::Set(ref v) = ch.1 {
                fm_cur.insert(ch.0.clone(), v.clone());
            }
            changes.push(ch);
        }
    }

    if let Some(add_map) = add {
        for (key, items) in add_map.0 {
            let mut list = match fm_cur.get(&key) {
                Some(mdbn_core::value::Value::List(cur)) => cur.clone(),
                None | Some(mdbn_core::value::Value::Null) => Vec::new(),
                _ => {
                    return Err(problem(
                        "invalid_request",
                        Recovery::FixRequest,
                        &format!("field '{key}' is not a list"),
                    ));
                }
            };
            for item in items {
                let cv = wire_to_core_value(&item);
                if !list.iter().any(|cur| cur.same(&cv)) {
                    list.push(cv);
                }
            }
            let new_list = mdbn_core::value::Value::List(list);
            fm_cur.insert(key.clone(), new_list.clone());
            changes.push((key, mdbn_core::writer::Change::Set(new_list)));
        }
    }

    if let Some(rem_map) = remove {
        for (key, items) in rem_map.0 {
            let targets: Vec<mdbn_core::value::Value> =
                items.iter().map(wire_to_core_value).collect();
            if let Some(mdbn_core::value::Value::List(cur)) = fm_cur.get(&key) {
                let filtered: Vec<mdbn_core::value::Value> = cur
                    .iter()
                    .filter(|elem| !targets.iter().any(|t| elem.same(t)))
                    .cloned()
                    .collect();
                let new_list = mdbn_core::value::Value::List(filtered);
                fm_cur.insert(key.clone(), new_list.clone());
                changes.push((key, mdbn_core::writer::Change::Set(new_list)));
            }
        }
    }

    Ok(changes)
}

fn resolve_update_body(
    cur_body: &str,
    body: Option<Text>,
    body_edits: Vec<crate::types::BodyEdit>,
    body_base: Option<B32>,
    body_base_text: Option<Text>,
) -> std::result::Result<Option<String>, Box<Problem>> {
    if !body_edits.is_empty() && body.is_some() {
        return Err(problem(
            "invalid_request",
            Recovery::FixRequest,
            "`body_edits` cannot be combined with `body`",
        ));
    }
    if let Some(body_txt) = body {
        return Ok(Some(inline_text(body_txt)?));
    }
    if body_edits.is_empty() {
        return Ok(None);
    }
    let Some(base_hash) = body_base else {
        return Err(problem(
            "invalid_request",
            Recovery::FixRequest,
            "`body_edits` needs `body_base`",
        ));
    };
    let mut prev_end = 0_u64;
    let mut prev_insert: Option<u64> = None;
    for e in &body_edits {
        if e.start > e.end
            || e.start < prev_end
            || (e.start == e.end && prev_insert == Some(e.start))
        {
            return Err(problem(
                "invalid_request",
                Recovery::FixRequest,
                "body edits are out of order or overlap",
            ));
        }
        prev_end = e.end;
        prev_insert = (e.start == e.end).then_some(e.start);
    }
    let core_edits: Vec<mdbn_core::merge::BodyEdit> = body_edits
        .into_iter()
        .map(|e| mdbn_core::merge::BodyEdit {
            start: e.start,
            end: e.end,
            insert: e.insert,
        })
        .collect();
    let base_owned = match body_base_text {
        Some(base_t) => {
            let base_str = inline_text(base_t)?;
            if sha256_hash(base_str.as_bytes()) != base_hash {
                return Err(problem(
                    "invalid_request",
                    Recovery::FixRequest,
                    "`body_base_text` does not match `body_base`",
                ));
            }
            Some(base_str)
        }
        None => (sha256_hash(cur_body.as_bytes()) == base_hash).then(|| cur_body.to_owned()),
    };
    let Some(base_str) = base_owned else {
        return Err(problem(
            "body_base_unavailable",
            Recovery::ResolveConflict,
            "concurrent_modification: body_base_unavailable",
        ));
    };
    let next_body = mdbn_core::merge::apply_body_edits(
        cur_body,
        mdbn_core::merge::BodyBase::Text(&base_str),
        &core_edits,
    )
    .map_err(|err| problem(err.code, Recovery::ResolveConflict, err.reason))?;
    Ok(Some(next_body))
}

fn apply_create_op(
    s: &mut MockState,
    c: Create,
    inc_doc: bool,
    inc_body: bool,
) -> std::result::Result<(Option<Change>, Option<RecordView>), Box<Problem>> {
    let path = c
        .path
        .unwrap_or_else(|| format!("notes/{}.md", c.id.to_uuid_string()));
    if s.records.contains_key(&path) {
        return Err(problem(
            "conflict",
            Recovery::ResolveConflict,
            "path_conflict",
        ));
    }
    let doc = if let Some(Text::Inline(t)) = c.document {
        t
    } else {
        let body = if let Some(Text::Inline(b)) = c.body {
            b
        } else {
            String::new()
        };
        format!("---\n---\n{body}")
    };
    validate_doc(&doc)?;
    let ver = s.bump_version();
    let types = c.type_name.map_or_else(|| infer_types(&path), |t| vec![t]);
    let rec = MockRecord {
        id: c.id,
        path: path.clone(),
        document: doc.clone(),
        revision: sha256_hash(doc.as_bytes()),
        types: types.clone(),
        seq: s.seq,
        mtime_ms: s.now_ms,
    };
    s.records.insert(path.clone(), rec.clone());
    let view = MockState::to_record_view(&rec, inc_doc, inc_body);
    Ok((
        Some(Change {
            id: c.id,
            path,
            kind: ChangeKind::Put,
            version: ver,
            entity: Some(ChangeEntity::Record),
            types: Some(types),
        }),
        Some(view),
    ))
}

fn apply_document_op(
    s: &mut MockState,
    d: Document,
    inc_doc: bool,
    inc_body: bool,
) -> std::result::Result<(Option<Change>, Option<RecordView>), Box<Problem>> {
    let existing_path = s
        .records
        .values()
        .find(|r| r.id == d.id)
        .map(|r| r.path.clone());
    match (existing_path, d.new) {
        (Some(old_path), Some(doc_ver)) => {
            let existing = s
                .records
                .get(&old_path)
                .cloned()
                .ok_or_else(|| problem("not_found", Recovery::Refresh, "record not found"))?;
            if let Some(if_rev) = d.if_revision
                && existing.revision != if_rev
            {
                return Err(problem("conflict", Recovery::ResolveConflict, "revision"));
            }
            let new_text = inline_text(doc_ver.doc)?;
            validate_doc(&new_text)?;
            let ver = s.bump_version();
            let updated = MockRecord {
                id: existing.id,
                path: doc_ver.path.clone(),
                document: new_text.clone(),
                revision: sha256_hash(new_text.as_bytes()),
                types: infer_types(&doc_ver.path),
                seq: s.seq,
                mtime_ms: s.now_ms,
            };
            if old_path != doc_ver.path {
                s.records.remove(&old_path);
            }
            s.records.insert(doc_ver.path, updated.clone());
            let view = MockState::to_record_view(&updated, inc_doc, inc_body);
            Ok((
                Some(Change {
                    id: updated.id,
                    path: updated.path,
                    kind: ChangeKind::Put,
                    version: ver,
                    entity: Some(ChangeEntity::Record),
                    types: Some(updated.types),
                }),
                Some(view),
            ))
        }
        (None, Some(doc_ver)) => {
            let new_text = inline_text(doc_ver.doc)?;
            validate_doc(&new_text)?;
            let ver = s.bump_version();
            let rec = MockRecord {
                id: d.id,
                path: doc_ver.path.clone(),
                document: new_text.clone(),
                revision: sha256_hash(new_text.as_bytes()),
                types: infer_types(&doc_ver.path),
                seq: s.seq,
                mtime_ms: s.now_ms,
            };
            s.records.insert(doc_ver.path, rec.clone());
            let view = MockState::to_record_view(&rec, inc_doc, inc_body);
            Ok((
                Some(Change {
                    id: rec.id,
                    path: rec.path,
                    kind: ChangeKind::Put,
                    version: ver,
                    entity: Some(ChangeEntity::Record),
                    types: Some(rec.types),
                }),
                Some(view),
            ))
        }
        (Some(old_path), None) => {
            let rec = s
                .records
                .remove(&old_path)
                .ok_or_else(|| problem("not_found", Recovery::Refresh, "record not found"))?;
            let ver = s.bump_version();
            Ok((
                Some(Change {
                    id: rec.id,
                    path: old_path,
                    kind: ChangeKind::Remove,
                    version: ver,
                    entity: Some(ChangeEntity::Record),
                    types: Some(rec.types),
                }),
                None,
            ))
        }
        (None, None) => Err(problem("not_found", Recovery::Refresh, "record not found")),
    }
}

fn apply_rename_op(
    s: &mut MockState,
    r: Rename,
    inc_doc: bool,
    inc_body: bool,
) -> std::result::Result<(Option<Change>, Option<RecordView>), Box<Problem>> {
    let existing = s
        .records
        .get(&r.from)
        .cloned()
        .ok_or_else(|| problem("not_found", Recovery::Refresh, "record not found"))?;
    if existing.id != r.id {
        return Err(problem(
            "not_found",
            Recovery::Refresh,
            "record ID mismatch",
        ));
    }
    if let Some(if_rev) = r.if_revision
        && existing.revision != if_rev
    {
        return Err(problem("conflict", Recovery::ResolveConflict, "revision"));
    }
    if r.from != r.to && s.records.contains_key(&r.to) {
        return Err(problem("conflict", Recovery::ResolveConflict, "path_taken"));
    }
    let ver = s.bump_version();
    s.records.remove(&r.from);
    let moved = MockRecord {
        path: r.to.clone(),
        types: infer_types(&r.to),
        seq: s.seq,
        mtime_ms: s.now_ms,
        ..existing
    };
    s.records.insert(r.to.clone(), moved.clone());
    let view = MockState::to_record_view(&moved, inc_doc, inc_body);
    Ok((
        Some(Change {
            id: moved.id,
            path: r.to,
            kind: ChangeKind::Put,
            version: ver,
            entity: Some(ChangeEntity::Record),
            types: Some(moved.types),
        }),
        Some(view),
    ))
}

fn apply_delete_op(
    s: &mut MockState,
    d: &Delete,
) -> std::result::Result<(Option<Change>, Option<RecordView>), Box<Problem>> {
    let path = s
        .records
        .values()
        .find(|r| r.id == d.id)
        .map(|r| r.path.clone())
        .ok_or_else(|| problem("not_found", Recovery::Refresh, "record not found"))?;
    let existing = s
        .records
        .get(&path)
        .cloned()
        .ok_or_else(|| problem("not_found", Recovery::Refresh, "record not found"))?;
    if let Some(if_rev) = d.if_revision
        && existing.revision != if_rev
    {
        return Err(problem("conflict", Recovery::ResolveConflict, "revision"));
    }
    s.records.remove(&path);
    let ver = s.bump_version();
    Ok((
        Some(Change {
            id: d.id,
            path,
            kind: ChangeKind::Remove,
            version: ver,
            entity: Some(ChangeEntity::Record),
            types: Some(existing.types),
        }),
        None,
    ))
}

fn apply_resource_put_op(
    s: &mut MockState,
    rp: ResourcePut,
) -> std::result::Result<(Option<Change>, Option<RecordView>), Box<Problem>> {
    let existing = s.resources.get(&rp.path).cloned();
    if rp.must_not_exist == Some(true) && existing.is_some() {
        return Err(problem("conflict", Recovery::ResolveConflict, "path_taken"));
    }
    if let Some(base_rev) = rp.base_revision {
        let cur = existing
            .as_ref()
            .ok_or_else(|| problem("not_found", Recovery::Refresh, "resource not found"))?;
        if cur.revision != base_rev {
            return Err(problem("conflict", Recovery::ResolveConflict, "revision"));
        }
    }
    let text = inline_text(rp.doc)?;
    validate_doc(&text)?;
    let _ = s.bump_version();
    let rev = sha256_hash(text.as_bytes());
    s.resources.insert(
        rp.path.clone(),
        MockResource {
            path: rp.path,
            text,
            revision: rev,
        },
    );
    Ok((None, None))
}

fn apply_resource_delete_op(
    s: &mut MockState,
    rd: &ResourceDelete,
) -> std::result::Result<(Option<Change>, Option<RecordView>), Box<Problem>> {
    let existing = s
        .resources
        .get(&rd.path)
        .cloned()
        .ok_or_else(|| problem("not_found", Recovery::Refresh, "resource not found"))?;
    if let Some(base_rev) = rd.base_revision
        && existing.revision != base_rev
    {
        return Err(problem("conflict", Recovery::ResolveConflict, "revision"));
    }
    s.resources.remove(&rd.path);
    let _ = s.bump_version();
    Ok((None, None))
}

fn apply_file_move_op(
    s: &mut MockState,
    fm: FileMove,
) -> std::result::Result<(Option<Change>, Option<RecordView>), Box<Problem>> {
    let existing = s
        .files
        .get(&fm.from)
        .cloned()
        .ok_or_else(|| problem("not_found", Recovery::Refresh, "file not found"))?;
    if existing.id != fm.id {
        return Err(problem("not_found", Recovery::Refresh, "file ID mismatch"));
    }
    if let Some(if_rev) = fm.if_revision
        && existing.digest != if_rev
    {
        return Err(problem("conflict", Recovery::ResolveConflict, "revision"));
    }
    if fm.from != fm.to && s.files.contains_key(&fm.to) {
        return Err(problem("conflict", Recovery::ResolveConflict, "path_taken"));
    }
    let ver = s.bump_version();
    s.files.remove(&fm.from);
    s.files.insert(
        fm.to.clone(),
        MockFile {
            path: fm.to.clone(),
            seq: s.seq,
            mtime_ms: s.now_ms,
            ..existing
        },
    );
    Ok((
        Some(Change {
            id: fm.id,
            path: fm.to,
            kind: ChangeKind::Put,
            version: ver,
            entity: Some(ChangeEntity::File),
            types: None,
        }),
        None,
    ))
}

fn apply_file_delete_op(
    s: &mut MockState,
    fd: &FileDelete,
) -> std::result::Result<(Option<Change>, Option<RecordView>), Box<Problem>> {
    let path = s
        .files
        .values()
        .find(|f| f.id == fd.id)
        .map(|f| f.path.clone())
        .ok_or_else(|| problem("not_found", Recovery::Refresh, "file not found"))?;
    let existing = s
        .files
        .get(&path)
        .cloned()
        .ok_or_else(|| problem("not_found", Recovery::Refresh, "file not found"))?;
    if let Some(if_rev) = fd.if_revision
        && existing.digest != if_rev
    {
        return Err(problem("conflict", Recovery::ResolveConflict, "revision"));
    }
    s.files.remove(&path);
    let ver = s.bump_version();
    Ok((
        Some(Change {
            id: fd.id,
            path,
            kind: ChangeKind::Remove,
            version: ver,
            entity: Some(ChangeEntity::File),
            types: None,
        }),
        None,
    ))
}

fn inline_text(text: Text) -> std::result::Result<String, Box<Problem>> {
    match text {
        Text::Inline(t) => Ok(t),
        Text::Index(_) => Err(problem(
            "invalid_request",
            Recovery::FixRequest,
            "inline text required",
        )),
    }
}

fn validate_doc(doc: &str) -> std::result::Result<(), Box<Problem>> {
    if doc.contains("INVALID_TEST_MARKER") {
        return Err(Box::new(Problem {
            code: "invalid_record".to_owned(),
            recovery: Recovery::FixRequest,
            message: "record failed schema validation: INVALID_TEST_MARKER is disallowed"
                .to_owned(),
            reason: Some("schema_validation_failed".to_owned()),
            details: None,
            retry_after_ms: None,
            issues: Some(vec![Issue {
                code: "schema_violation".to_owned(),
                severity: Severity::Error,
                message: "INVALID_TEST_MARKER is disallowed by collection schema".to_owned(),
                details: None,
            }]),
            trace_id: None,
        }));
    }
    Ok(())
}

fn find_record<'a>(
    records: &'a BTreeMap<String, MockRecord>,
    target: &Cbor,
) -> std::result::Result<&'a MockRecord, Box<Problem>> {
    match target {
        Cbor::Text(p) => records.get(p).ok_or_else(|| {
            problem(
                "not_found",
                Recovery::Refresh,
                &format!("record '{p}' not found"),
            )
        }),
        Cbor::Bytes(b) if b.len() == 16 => {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(b);
            let id = B16(arr);
            records
                .values()
                .find(|r| r.id == id)
                .ok_or_else(|| problem("not_found", Recovery::Refresh, "record ID not found"))
        }
        _ => Err(problem(
            "invalid_request",
            Recovery::FixRequest,
            "target must be uuid or path",
        )),
    }
}

fn find_file<'a>(
    files: &'a BTreeMap<String, MockFile>,
    target: &Cbor,
) -> std::result::Result<&'a MockFile, Box<Problem>> {
    match target {
        Cbor::Text(p) => files.get(p).ok_or_else(|| {
            problem(
                "not_found",
                Recovery::Refresh,
                &format!("file '{p}' not found"),
            )
        }),
        Cbor::Bytes(b) if b.len() == 16 => {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(b);
            let id = B16(arr);
            files
                .values()
                .find(|f| f.id == id)
                .ok_or_else(|| problem("not_found", Recovery::Refresh, "file ID not found"))
        }
        _ => Err(problem(
            "invalid_request",
            Recovery::FixRequest,
            "target must be uuid or path",
        )),
    }
}

fn problem(code: &str, recovery: Recovery, message: &str) -> Box<Problem> {
    Box::new(Problem {
        code: code.to_owned(),
        recovery,
        message: message.to_owned(),
        reason: Some(code.to_owned()),
        details: None,
        retry_after_ms: None,
        issues: None,
        trace_id: None,
    })
}

fn wire_problem(e: &MdbaseError) -> Box<Problem> {
    problem("invalid_request", Recovery::FixRequest, &e.to_string())
}

fn infer_types(path: &str) -> Vec<String> {
    if path.starts_with("tasks/") {
        vec!["task".to_owned()]
    } else if path.starts_with("notes/") {
        vec!["note".to_owned()]
    } else {
        vec![]
    }
}

fn parse_frontmatter_and_body(doc: &str) -> (DataMap<Value>, String) {
    let Some(rest) = doc.strip_prefix("---\n") else {
        return (DataMap(Vec::new()), doc.to_owned());
    };
    let Some(end_idx) = rest
        .find("\n---\n")
        .or_else(|| rest.strip_suffix("\n---").map(str::len))
    else {
        return (DataMap(Vec::new()), doc.to_owned());
    };
    let yaml = rest.get(..end_idx).unwrap_or("");
    let body = rest
        .get(end_idx.saturating_add(5)..)
        .unwrap_or("")
        .to_owned();
    let mut entries = Vec::new();
    for line in yaml.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let val_s = v.trim();
            let val = if val_s == "true" {
                Value::Bool(true)
            } else if val_s == "false" {
                Value::Bool(false)
            } else if val_s == "null" || val_s == "~" {
                Value::Null
            } else if let Ok(i) = val_s.parse::<i64>() {
                Value::Int(i)
            } else {
                Value::Text(val_s.trim_matches('"').trim_matches('\'').to_owned())
            };
            entries.push((k.trim().to_owned(), val));
        }
    }
    (DataMap(entries), body)
}

fn guess_media_type(path: &str) -> &'static str {
    let ext = path
        .rsplit_once('.')
        .map_or_else(String::new, |(_, e)| e.to_ascii_lowercase());
    match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "pdf" => "application/pdf",
        "txt" => "text/plain",
        "json" => "application/json",
        _ => "application/octet-stream",
    }
}

struct MemCarrier {
    tx: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<Vec<u8>>,
}

#[async_trait]
impl MessageCarrier for MemCarrier {
    async fn send(&mut self, message: &[u8]) -> Result<()> {
        self.tx
            .send(message.to_vec())
            .await
            .map_err(|_| MdbaseError::Closed)
    }

    async fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        Ok(self.rx.recv().await)
    }

    async fn close(&mut self) {
        self.rx.close();
    }
}

fn mem_carrier_pair() -> (MemCarrier, MemCarrier) {
    let (a_tx, b_rx) = mpsc::channel(64);
    let (b_tx, a_rx) = mpsc::channel(64);
    (
        MemCarrier { tx: a_tx, rx: a_rx },
        MemCarrier { tx: b_tx, rx: b_rx },
    )
}

async fn send_noise_frame(
    carrier: &mut MemCarrier,
    transport: &mut mdbn_noise::Transport,
    frame: &ClientFrame,
) -> Result<()> {
    let encoded = frame
        .to_bytes()
        .map_err(|e| MdbaseError::Wire(e.to_string()))?;
    let len = u32::try_from(encoded.len())
        .map_err(|_| MdbaseError::Wire("frame length exceeds u32::MAX".into()))?;
    let mut stream = Vec::with_capacity(encoded.len().saturating_add(4));
    stream.extend_from_slice(&len.to_be_bytes());
    stream.extend_from_slice(&encoded);
    for chunk in stream.chunks(mdbn_noise::MAX_PLAINTEXT) {
        let sealed = transport.seal(chunk)?;
        carrier.send(&sealed).await?;
    }
    Ok(())
}
