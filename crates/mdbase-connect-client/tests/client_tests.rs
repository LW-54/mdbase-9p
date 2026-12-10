use mdbase_connect_client::auth::crypto::{
    AUTHORIZATION_BINDING_PROTOCOL_VERSION, ApplicationFileRequest, AuthorizationBinding,
    ConnectContractRequirements, DURABLE_MUTATION_CONTRACT_VERSION, FileScope,
    OPERATION_TRANSPORT_PROTOCOL_VERSION, SEMANTIC_CAPABILITY_CONTRACT_VERSION,
    application_installation_id_from_public_key, authority_proof_headers,
    authorization_signing_message, b64u_decode, b64u_encode, canonical_json,
    generate_noise_keypair, generate_p256_agreement_key, generate_p256_signing_key,
    load_p256_signing_key, manifest_digest_hex, sign_client_noise_key, sign_p256_low_s,
};
use mdbase_connect_client::auth::file_store::FileGrantStore;
use mdbase_connect_client::auth::{ConnectGrant, GrantStore, StoredGrant};
use mdbase_connect_client::mock::MockReplica;
use mdbase_connect_client::types::{
    ChangeKind, Create, Delete, Document, Include, Op, RecordTarget, Rename, SubmitParams, Text,
    Value, WaitFor, new_uuid_v7, sha256_hash,
};
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature, VerifyingKey};

#[test]
fn p256_low_s_and_v5_authorization_signing() {
    let (install_priv_b64, install_pub_b64) = generate_p256_signing_key();
    let (_, agree_pk_b64) = generate_p256_agreement_key();
    let (grant_priv_b64, grant_pub_b64) = generate_p256_signing_key();
    let (_, noise_pk) = generate_noise_keypair();

    let install_id = application_installation_id_from_public_key(&install_pub_b64).unwrap();
    let parsed_uuid = uuid::Uuid::parse_str(&install_id).unwrap();
    assert_eq!(parsed_uuid.get_version_num(), 8);

    let manifest = serde_json::json!({
        "z": 1,
        "a": { "d": true, "b": "hello" }
    });
    assert_eq!(
        canonical_json(&manifest).unwrap(),
        r#"{"a":{"b":"hello","d":true},"z":1}"#
    );
    let digest = manifest_digest_hex(&manifest).unwrap();
    assert_eq!(digest.len(), 64);

    let auth_id = uuid::Uuid::new_v4().hyphenated().to_string();
    let code_challenge = b64u_encode(&[9u8; 32]);
    let binding = AuthorizationBinding {
        protocol_version: AUTHORIZATION_BINDING_PROTOCOL_VERSION,
        authorization_id: auth_id.clone(),
        application_id: uuid::Uuid::new_v4().hyphenated().to_string(),
        application_declaration_id: "dev.lw54.mdbase-9p".to_owned(),
        application_manifest_digest: digest,
        application_installation_id: install_id,
        installation_signing_public_key: install_pub_b64.clone(),
        grant_agreement_public_key: agree_pk_b64,
        grant_signing_public_key: grant_pub_b64,
        flow: "authorization_code".to_owned(),
        authorization_nonce: b64u_encode(&[7u8; 32]),
        issued_at: "2026-12-08T12:00:00Z".to_owned(),
        expires_at: "2026-12-08T12:10:00Z".to_owned(),
        redirect_uri: Some("http://127.0.0.1:48219/callback".to_owned()),
        state: Some("abc".to_owned()),
        code_challenge: code_challenge.clone(),
        contracts: ConnectContractRequirements {
            operation_transport: OPERATION_TRANSPORT_PROTOCOL_VERSION,
            operation_transport_recovery: None,
            authorization_binding: AUTHORIZATION_BINDING_PROTOCOL_VERSION,
            semantic_capabilities: SEMANTIC_CAPABILITY_CONTRACT_VERSION,
            durable_mutation: Some(DURABLE_MUTATION_CONTRACT_VERSION),
        },
        requested_operations: vec![
            "describe".to_owned(),
            "read".to_owned(),
            "update".to_owned(),
        ],
        requested_files: Some(ApplicationFileRequest {
            actions: vec!["list".to_owned(), "read".to_owned()],
            scope: FileScope::Collection,
        }),
        collection_id: None,
    };

    let msg = authorization_signing_message(&binding).unwrap();
    assert!(msg.starts_with(b"mdbase-connect application authorization proof v5\0"));
    let challenge_len = u32::try_from(code_challenge.len()).unwrap();
    let mut expected_challenge_field = challenge_len.to_be_bytes().to_vec();
    expected_challenge_field.extend_from_slice(code_challenge.as_bytes());
    assert!(
        msg.windows(expected_challenge_field.len())
            .any(|w| w == expected_challenge_field.as_slice()),
        "v5 message must include length-prefixed ASCII code_challenge"
    );

    let id_sk = load_p256_signing_key(&install_priv_b64).unwrap();
    let sig_bytes = sign_p256_low_s(&id_sk, &msg);
    let pk_raw = b64u_decode(&install_pub_b64).unwrap();
    let vk = VerifyingKey::from_sec1_bytes(&pk_raw).unwrap();
    let sig = Signature::from_slice(&sig_bytes).unwrap();
    assert!(
        sig.normalize_s().is_none(),
        "signature must already be low-S"
    );
    vk.verify(&msg, &sig).unwrap();

    let grant_sk = load_p256_signing_key(&grant_priv_b64).unwrap();
    let (noise_pk_str, noise_sig) = sign_client_noise_key(&grant_sk, &auth_id, &noise_pk).unwrap();
    assert_eq!(b64u_decode(&noise_pk_str).unwrap().len(), 32);
    assert_eq!(b64u_decode(&noise_sig).unwrap().len(), 64);

    let headers =
        authority_proof_headers(&grant_sk, "/oauth/token", "a=1", "tok", 1_700_000_000, "n1");
    assert_eq!(headers.len(), 4);
}

#[tokio::test]
async fn noise_ik_handshake_and_large_multichunk_rpc() {
    let replica = MockReplica::demo();
    replica.set_read_chunk_size(16_384).await;
    let client = replica.connect_over_noise().await.unwrap();

    let desc = client.describe(false).await.unwrap();
    assert_eq!(desc.spec_version, "0.3.0");

    // Create a large >100 KiB record to verify Noise multi-chunk MAX_PLAINTEXT splitting.
    let big_body = "x".repeat(120_000);
    let big_doc = format!("---\ntitle: Large Note\n---\n{big_body}\n");
    let id = new_uuid_v7();
    let receipts = client
        .submit(SubmitParams {
            ops: vec![Op::Create(Create {
                id,
                path: Some("notes/large.md".to_owned()),
                type_name: Some("note".to_owned()),
                frontmatter: None,
                body: None,
                document: Some(Text::Inline(big_doc.clone())),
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
    assert_eq!(
        receipts[0].state,
        mdbase_connect_client::types::ReceiptState::Confirmed
    );

    let fetched = client
        .get(
            RecordTarget::Path("notes/large.md".to_owned()),
            Include {
                effective: None,
                body: None,
                document: Some(true),
                diagnostics: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(fetched.document.as_deref(), Some(big_doc.as_str()));
}

async fn submit_confirmed(
    client: &mdbase_connect_client::CollectionClient,
    op: Op,
) -> mdbase_connect_client::Result<()> {
    client
        .submit(SubmitParams {
            ops: vec![op],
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
        .await?;
    Ok(())
}

#[tokio::test]
async fn mock_replica_files_and_changes_pushes() {
    let replica = MockReplica::demo();
    replica.set_read_chunk_size(1024).await;
    let client = replica.connect().await.unwrap();
    let include_doc = Include {
        effective: None,
        body: None,
        document: Some(true),
        diagnostics: None,
    };

    let mut pushes = client.subscribe_pushes();
    let initial_changes = client.changes(None, None, true).await.unwrap();
    assert_ne!(initial_changes.cursor, "");

    let all = client
        .query_all(Value::Map(vec![]), include_doc)
        .await
        .unwrap();
    assert_eq!(all.len(), 2);

    // Upload a multi-chunk binary file and read it back
    let payload: Vec<u8> = (0_u32..10_000)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let up_receipt = client
        .upload_file("assets/big.bin", &payload, None)
        .await
        .unwrap();
    assert_eq!(
        up_receipt.state,
        mdbase_connect_client::types::ReceiptState::Confirmed
    );

    let (fview, downloaded) = client
        .read_file("assets/big.bin", None, None)
        .await
        .unwrap();
    assert_eq!(fview.digest, sha256_hash(&payload));
    assert_eq!(downloaded, payload);

    // Verify changes push arrived for upload
    let push = tokio::time::timeout(std::time::Duration::from_secs(2), pushes.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(push.kind, "changes");
    let page = mdbase_connect_client::types::ChangesPage::from_cbor(&push.payload).unwrap();
    assert!(
        page.changes
            .iter()
            .any(|c| c.path == "assets/big.bin" && c.kind == ChangeKind::Put)
    );
}

#[tokio::test]
async fn mock_replica_record_rename_replace_and_delete() {
    let replica = MockReplica::demo();
    let client = replica.connect().await.unwrap();
    let include_doc = Include {
        effective: None,
        body: None,
        document: Some(true),
        diagnostics: None,
    };

    // Rename & delete a record
    let welcome = client
        .get("notes/welcome.md", include_doc.clone())
        .await
        .unwrap();
    submit_confirmed(
        &client,
        Op::Rename(Rename {
            id: welcome.id,
            from: "notes/welcome.md".to_owned(),
            to: "archive/welcome.md".to_owned(),
            update_refs: true,
            if_revision: Some(welcome.revision),
        }),
    )
    .await
    .unwrap();

    let moved = client
        .get("archive/welcome.md", include_doc.clone())
        .await
        .unwrap();
    assert_eq!(moved.id, welcome.id);

    // Whole document replace + delete
    let new_doc = "---\ntitle: Updated\n---\nNew text\n".to_owned();
    submit_confirmed(
        &client,
        Op::Document(Document {
            id: moved.id,
            base: None,
            new: Some(mdbase_connect_client::types::DocVersion {
                path: moved.path.clone(),
                doc: Text::Inline(new_doc.clone()),
            }),
            if_revision: Some(moved.revision),
        }),
    )
    .await
    .unwrap();

    let updated = client.get("archive/welcome.md", include_doc).await.unwrap();
    assert_eq!(updated.document.as_deref(), Some(new_doc.as_str()));

    submit_confirmed(
        &client,
        Op::Delete(Delete {
            id: updated.id,
            base_revision: Some(updated.revision),
            if_revision: Some(updated.revision),
        }),
    )
    .await
    .unwrap();

    let err = client
        .get(
            "archive/welcome.md",
            Include {
                effective: None,
                body: None,
                document: None,
                diagnostics: None,
            },
        )
        .await
        .unwrap_err();
    assert!(err.is_not_found());
}

#[tokio::test]
async fn file_grant_store_roundtrip_and_permissions() {
    let dir = std::env::temp_dir().join(format!("mdbase-9p-test-{}", uuid::Uuid::new_v4()));
    let store_path = dir.join("grants.json");
    let store = FileGrantStore::new(&store_path);

    let id1 = store.get_or_create_identity().await.unwrap();
    let id2 = store.get_or_create_identity().await.unwrap();
    assert_eq!(id1.installation_id, id2.installation_id);

    let col_id = uuid::Uuid::new_v4().hyphenated().to_string();
    let grant = StoredGrant::Connect(Box::new(ConnectGrant {
        collection_id: col_id.clone(),
        grant_id: uuid::Uuid::new_v4().hyphenated().to_string(),
        log_grant_id: None,
        alias: Some("notes".to_owned()),
        collection_name: Some("My Notes".to_owned()),
        server: "https://connect.mdbase.dev".to_owned(),
        application_id: uuid::Uuid::new_v4().hyphenated().to_string(),
        manifest_digest: "ab".repeat(32),
        access_token: "at_1".to_owned(),
        access_expires_at_ms: 9_999_999_999_999,
        refresh_token: "rt_1".to_owned(),
        refresh_expires_at_ms: 9_999_999_999_999,
        grant_signing_sk_b64: "sk".to_owned(),
        noise_sk_b64: "nsk".to_owned(),
        noise_pk_b64: "npk".to_owned(),
        operations: vec!["read".to_owned()],
    }));
    store.save_grant(grant).await.unwrap();

    let listed = store.list_grants().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert!(store.find_grant("notes").await.unwrap().is_some());
    assert!(store.find_grant(&col_id).await.unwrap().is_some());
    assert!(store.find_grant("My Notes").await.unwrap().is_some());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&store_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    assert!(store.delete_grant("notes").await.unwrap());
    assert!(store.list_grants().await.unwrap().is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn register_response_parses_wrapped_application_object() {
    use mdbase_connect_client::auth::default_native_manifest;
    use mdbase_connect_client::auth::oauth::parse_register_response;

    let app_id = uuid::Uuid::new_v4().hyphenated().to_string();
    let wrapped = serde_json::json!({
        "application": {
            "id": app_id,
            "name": "mdbase-9p",
            "manifest_digest": "deadbeef"
        }
    });
    let parsed_wrapped = parse_register_response(&wrapped, "fallback").unwrap();
    assert_eq!(parsed_wrapped.id, app_id);
    assert_eq!(parsed_wrapped.name, "mdbase-9p");
    assert_eq!(parsed_wrapped.manifest_digest, "deadbeef");

    let flat = serde_json::json!({
        "id": app_id,
        "name": "flat-app"
    });
    let parsed_flat = parse_register_response(&flat, "fallback").unwrap();
    assert_eq!(parsed_flat.id, app_id);
    assert_eq!(parsed_flat.name, "flat-app");
    assert_eq!(parsed_flat.manifest_digest, "fallback");

    let m_port = default_native_manifest(48219);
    assert_eq!(m_port["homepage"], "http://127.0.0.1:48219");
    assert_eq!(
        m_port["redirect_uris"][0],
        "http://127.0.0.1:48219/callback"
    );

    let m_80 = default_native_manifest(80);
    assert_eq!(m_80["homepage"], "http://127.0.0.1");
    assert_eq!(m_80["redirect_uris"][0], "http://127.0.0.1/callback");
}

#[test]
fn route_target_ordering_and_availability_diagnostics() {
    use mdbase_connect_client::auth::oauth::{ControlRouteResponse, RouteTarget};
    use mdbase_connect_client::transport::ws_relay::{
        ordered_route_targets, route_unavailable_message,
    };

    let targets = vec![
        RouteTarget {
            kind: "desktop".to_owned(),
            device: "dev-offline".to_owned(),
            noise_pk: "00".repeat(32),
            url: "wss://connect.mdbase.dev/v1/next/relay/client".to_owned(),
            relay_collection: Some("col-1".to_owned()),
            online: Some(false),
        },
        RouteTarget {
            kind: "desktop".to_owned(),
            device: "dev-unknown".to_owned(),
            noise_pk: "11".repeat(32),
            url: "wss://connect.mdbase.dev/v1/next/relay/client".to_owned(),
            relay_collection: Some("col-1".to_owned()),
            online: None,
        },
        RouteTarget {
            kind: "desktop".to_owned(),
            device: "dev-online".to_owned(),
            noise_pk: "22".repeat(32),
            url: "wss://connect.mdbase.dev/v1/next/relay/client".to_owned(),
            relay_collection: Some("col-1".to_owned()),
            online: Some(true),
        },
        RouteTarget {
            kind: "hosted".to_owned(),
            device: "dev-hosted".to_owned(),
            noise_pk: "33".repeat(32),
            url: "wss://hosted.mdbase.dev/v1/hosted/app".to_owned(),
            relay_collection: None,
            online: Some(false),
        },
    ];

    let ordered: Vec<&str> = ordered_route_targets(&targets)
        .into_iter()
        .map(|t| t.device.as_str())
        .collect();
    assert_eq!(
        ordered,
        vec!["dev-hosted", "dev-online", "dev-unknown", "dev-offline"]
    );

    let unavailable_route = ControlRouteResponse {
        collection: uuid::Uuid::new_v4().hyphenated().to_string(),
        grant: uuid::Uuid::new_v4().hyphenated().to_string(),
        authorization_grant: None,
        targets: Vec::new(),
        reason: None,
        availability: Some(serde_json::json!({
            "state": "unavailable",
            "reason": "approval_required"
        })),
    };
    let msg = route_unavailable_message(&unavailable_route).unwrap();
    assert!(msg.contains("approval_required"));
    assert!(msg.contains("desktop app"));

    let available_route = ControlRouteResponse {
        availability: Some(serde_json::json!({ "state": "available" })),
        ..unavailable_route
    };
    assert!(route_unavailable_message(&available_route).is_none());
}

#[test]
fn direct_grant_origin_header_and_backwards_compat() {
    use mdbase_connect_client::auth::{DEFAULT_DIRECT_ORIGIN, DirectGrant};
    use mdbase_connect_client::transport::direct::{build_direct_ws_request, normalize_ws_base};

    assert_eq!(
        normalize_ws_base("https://host.ts.net:8443/"),
        "wss://host.ts.net:8443"
    );
    assert_eq!(
        normalize_ws_base("http://127.0.0.1:8787/"),
        "ws://127.0.0.1:8787"
    );

    let req = build_direct_ws_request("wss://127.0.0.1:15917/_mdbase/pair", "https://app.example/")
        .unwrap();
    assert_eq!(
        req.headers().get("origin").unwrap().to_str().unwrap(),
        "https://app.example"
    );

    let legacy_json =
        r#"{"alias":"direct-notes","server_url":"wss://127.0.0.1:15917","secret_hex":"deadbeef"}"#;
    let parsed: DirectGrant = serde_json::from_str(legacy_json).unwrap();
    assert_eq!(parsed.origin, DEFAULT_DIRECT_ORIGIN);
}

#[test]
#[cfg(all(unix, feature = "native-ipc"))]
fn local_ipc_paths_honor_mdbase_home() {
    use std::path::Path;

    use mdbase_connect_client::transport::local_ipc::{daemon_state_dir_with, replica_socket_with};

    let mdbase_home = Path::new("/tmp/custom-mdbase-home");
    let home = Path::new("/home/alice");
    let xdg = Path::new("/run/user/1000");

    assert_eq!(
        daemon_state_dir_with(Some(mdbase_home), Some(home)).unwrap(),
        mdbase_home
    );
    #[cfg(not(target_os = "macos"))]
    {
        assert_eq!(
            replica_socket_with(Some(mdbase_home), Some(xdg), Some(home)).unwrap(),
            Path::new("/tmp/custom-mdbase-home/run/replica.sock")
        );
        assert_eq!(
            replica_socket_with(None, Some(xdg), Some(home)).unwrap(),
            Path::new("/run/user/1000/mdbase/replica.sock")
        );
        assert_eq!(
            daemon_state_dir_with(None, Some(home)).unwrap(),
            Path::new("/home/alice/.local/state/mdbase")
        );
        assert_eq!(
            replica_socket_with(None, None, Some(home)).unwrap(),
            Path::new("/home/alice/.local/state/mdbase/run/replica.sock")
        );
    }
}

#[tokio::test]
async fn client_auto_reconnects_and_retries_rpc_after_session_drop() {
    use std::sync::Arc;
    use tokio::sync::{Mutex, oneshot};

    use mdbase_connect_client::{CollectionClient, ConnectedSession, SessionConnector};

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

    assert_eq!(client.reconnect_count(), 0);
    assert!(client.describe(false).await.is_ok());

    // Simulate sudden server disconnect (e.g. Cloudflare DO 1012 rehandshake).
    let kill = connector.kill_switches.lock().await.pop().unwrap();
    let _ = kill.send(());
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    assert!(client.is_closed().await);

    // Next RPC transparently reconnects and succeeds.
    let info = client.describe(false).await.unwrap();
    assert_eq!(info.spec_version, "0.3.0");
    assert_eq!(client.reconnect_count(), 1);
    assert!(!client.is_closed().await);
}

#[tokio::test]
#[cfg(feature = "native-ipc")]
async fn length_prefixed_u16_carrier_recv_is_cancel_safe() {
    use tokio::io::AsyncWriteExt as _;

    use mdbase_connect_client::MessageCarrier as _;
    use mdbase_connect_client::carrier::LengthPrefixedU16Carrier;

    let (client_stream, mut server_stream) = tokio::io::duplex(1024);
    let mut carrier = LengthPrefixedU16Carrier::new(client_stream);

    // Write length prefix + only first 3 bytes of a 10-byte payload.
    let payload = b"0123456789";
    let len_bytes = u16::try_from(payload.len()).unwrap().to_be_bytes();
    server_stream.write_all(&len_bytes).await.unwrap();
    server_stream.write_all(&payload[..3]).await.unwrap();
    server_stream.flush().await.unwrap();

    // Cancel recv() mid-frame (simulating tokio::select! picking outbound send).
    let timed_out =
        tokio::time::timeout(std::time::Duration::from_millis(30), carrier.recv()).await;
    assert!(timed_out.is_err(), "partial frame should still be waiting");

    // Now write the rest of the frame; subsequent recv() must return the complete payload.
    server_stream.write_all(&payload[3..]).await.unwrap();
    server_stream.flush().await.unwrap();

    let received = carrier.recv().await.unwrap().unwrap();
    assert_eq!(received, payload);
}

async fn submit_single_op(
    client: &mdbase_connect_client::CollectionClient,
    op: Op,
    include_full: bool,
) -> mdbase_connect_client::Result<Option<mdbase_connect_client::types::Receipt>> {
    let receipts = client
        .submit(SubmitParams {
            ops: vec![op],
            mutation_id: None,
            conflict_mode: None,
            timezone: None,
            allow_partial: None,
            mutation_ids: None,
            dry_run: None,
            include: include_full.then_some(Include {
                effective: Some(true),
                body: Some(true),
                document: Some(true),
                diagnostics: None,
            }),
            wait: Some(WaitFor::Confirmed),
            validation: None,
            source: None,
            room: None,
        })
        .await?;
    Ok(receipts.into_iter().next())
}

#[tokio::test]
async fn mock_update_preserves_yaml_comments_and_handles_body_edits_and_cas() {
    use mdbase_connect_client::types::{BodyEdit, DataMap, ReceiptState, Update};

    let replica = MockReplica::new();
    let client = replica.connect().await.unwrap();

    let id = new_uuid_v7();
    let initial = "---\n# keep this yaml comment\ntitle: \"Alpha\"\nstatus: open\ntags:\n  - work\n  - urgent\nremove_me: bye\n---\nHello αβγ world\n";
    let r1 = submit_single_op(
        &client,
        Op::Create(Create {
            id,
            path: Some("notes/u.md".to_owned()),
            type_name: Some("note".to_owned()),
            frontmatter: None,
            body: None,
            document: Some(Text::Inline(initial.to_owned())),
        }),
        true,
    )
    .await
    .unwrap()
    .unwrap();
    let rev1 = r1.records.as_ref().unwrap()[0].revision;

    // Stale CAS revision rejects cleanly.
    let bad = submit_single_op(
        &client,
        Op::Update(Update {
            id,
            patch: Some(DataMap(vec![(
                "status".to_owned(),
                Value::Text("done".to_owned()),
            )])),
            unset: None,
            add: None,
            remove: None,
            body: None,
            body_edits: None,
            body_base: None,
            body_base_text: None,
            base: None,
            if_revision: Some(sha256_hash(b"stale")),
            update_refs: None,
        }),
        false,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(bad.state, ReceiptState::Rejected);
    assert_eq!(bad.problem.as_ref().unwrap().code, "conflict");

    // Atomic Update: patch + unset + list add/remove + Unicode scalar BodyEdit ("αβγ" at scalar 6..9).
    let ok = submit_single_op(
        &client,
        Op::Update(Update {
            id,
            patch: Some(DataMap(vec![(
                "status".to_owned(),
                Value::Text("done".to_owned()),
            )])),
            unset: Some(vec!["remove_me".to_owned()]),
            add: Some(DataMap(vec![(
                "tags".to_owned(),
                vec![
                    Value::Text("pinned".to_owned()),
                    Value::Text("work".to_owned()),
                ],
            )])),
            remove: Some(DataMap(vec![(
                "tags".to_owned(),
                vec![Value::Text("urgent".to_owned())],
            )])),
            body: None,
            body_edits: Some(vec![BodyEdit {
                start: 6,
                end: 9,
                insert: "Ω".to_owned(),
            }]),
            body_base: Some(sha256_hash("Hello αβγ world\n".as_bytes())),
            body_base_text: None,
            base: None,
            if_revision: Some(rev1),
            update_refs: None,
        }),
        true,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(ok.state, ReceiptState::Confirmed);
    let rec = &ok.records.as_ref().unwrap()[0];
    let updated_doc = rec.document.as_deref().unwrap();
    assert!(
        updated_doc.contains("# keep this yaml comment"),
        "{updated_doc}"
    );
    assert!(updated_doc.contains("status: done"), "{updated_doc}");
    assert!(!updated_doc.contains("remove_me:"), "{updated_doc}");
    assert!(updated_doc.contains("pinned"), "{updated_doc}");
    assert!(!updated_doc.contains("urgent"), "{updated_doc}");
    assert_eq!(rec.body.as_deref().unwrap(), "Hello Ω world\n");
}

#[tokio::test]
async fn mock_update_rejects_body_edits_without_body_base() {
    use mdbase_connect_client::types::{BodyEdit, ReceiptState, Update};

    let replica = MockReplica::new();
    let client = replica.connect().await.unwrap();

    let id = new_uuid_v7();
    let initial = "---\ntitle: \"Alpha\"\n---\nHello world\n";
    let r1 = submit_single_op(
        &client,
        Op::Create(Create {
            id,
            path: Some("notes/missing_base.md".to_owned()),
            type_name: Some("note".to_owned()),
            frontmatter: None,
            body: None,
            document: Some(Text::Inline(initial.to_owned())),
        }),
        true,
    )
    .await
    .unwrap()
    .unwrap();
    let rev1 = r1.records.as_ref().unwrap()[0].revision;

    let missing_base = submit_single_op(
        &client,
        Op::Update(Update {
            id,
            patch: None,
            unset: None,
            add: None,
            remove: None,
            body: None,
            body_edits: Some(vec![BodyEdit {
                start: 6,
                end: 11,
                insert: "earth".to_owned(),
            }]),
            body_base: None,
            body_base_text: None,
            base: None,
            if_revision: Some(rev1),
            update_refs: None,
        }),
        false,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(missing_base.state, ReceiptState::Rejected);
    assert_eq!(
        missing_base.problem.as_ref().unwrap().code,
        "invalid_request"
    );
}
