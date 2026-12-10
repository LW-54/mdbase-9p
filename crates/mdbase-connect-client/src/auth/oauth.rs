use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

use crate::auth::crypto::{
    AUTHORIZATION_BINDING_PROTOCOL_VERSION, ApplicationFileRequest, AuthorizationBinding,
    ConnectContractRequirements, DURABLE_MUTATION_CONTRACT_VERSION, FileScope,
    OPERATION_TRANSPORT_PROTOCOL_VERSION, SEMANTIC_CAPABILITY_CONTRACT_VERSION,
    authority_proof_headers, authorization_signing_message, b64u_encode, generate_noise_keypair,
    generate_p256_agreement_key, generate_p256_signing_key, load_p256_signing_key,
    manifest_digest_hex, pkce_s256_challenge, random_b64u, sign_client_noise_key, sign_p256_low_s,
};
use crate::auth::{
    ConnectGrant, DEFAULT_APP_ID, GrantStore, StoredGrant, default_native_manifest,
    default_requested_file_actions, default_requested_operations, loopback_origin,
};
use crate::error::{MdbaseError, Result};

#[derive(Debug, Clone)]
pub struct AppRegistration {
    pub id: String,
    pub name: String,
    pub manifest_digest: String,
}

#[derive(Debug, Clone)]
pub struct PendingAuthorization {
    pub authorization_id: String,
    pub authorization_uri: String,
    pub application_id: String,
    pub manifest_digest: String,
    pub redirect_uri: String,
    pub state: String,
    pub code_verifier: String,
    pub grant_signing_sk_b64: String,
    pub noise_sk_b64: String,
    pub noise_pk_b64: String,
    pub callback_port: u16,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RouteTarget {
    pub kind: String,
    pub device: String,
    pub noise_pk: String,
    pub url: String,
    #[serde(default)]
    pub relay_collection: Option<String>,
    #[serde(default)]
    pub online: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ControlRouteResponse {
    pub collection: String,
    pub grant: String,
    #[serde(default)]
    pub authorization_grant: Option<String>,
    #[serde(default)]
    pub targets: Vec<RouteTarget>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub availability: Option<serde_json::Value>,
}

/// Parse Connect `/v1/apps/register` response (`{ "application": { ... } }` or flat object).
///
/// # Errors
/// Returns an error if the application `id` field is missing.
pub fn parse_register_response(
    body: &serde_json::Value,
    fallback_digest: &str,
) -> Result<AppRegistration> {
    let app = body.get("application").unwrap_or(body);
    let id = app
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| MdbaseError::Auth("register response missing id".into()))?
        .to_owned();
    let name = app
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("mdbase-9p")
        .to_owned();
    let manifest_digest = app
        .get("manifest_digest")
        .or_else(|| app.get("manifestDigest"))
        .and_then(|v| v.as_str())
        .unwrap_or(fallback_digest)
        .to_owned();
    Ok(AppRegistration {
        id,
        name,
        manifest_digest,
    })
}

/// HTTP client for Connect registration, RFC 8252 loopback OAuth, token refresh, and route discovery.
pub struct ConnectAuthClient {
    server: String,
    http: reqwest::Client,
}

impl ConnectAuthClient {
    /// Create a Connect client scoped to the origin of `server`.
    ///
    /// # Errors
    /// Returns an error if `server` is not a valid URL or HTTP client construction fails.
    pub fn new(server: impl Into<String>) -> Result<Self> {
        let raw = server.into();
        let parsed = url::Url::parse(&raw).map_err(|e| {
            MdbaseError::InvalidArgument(format!("invalid Connect URL '{raw}': {e}"))
        })?;
        let origin = parsed.origin().ascii_serialization();
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| MdbaseError::Transport(format!("build HTTP client: {e}")))?;
        Ok(Self {
            server: origin,
            http,
        })
    }

    #[must_use]
    pub fn server(&self) -> &str {
        &self.server
    }

    /// Register the native app manifest (`POST /v1/apps/register`).
    ///
    /// # Errors
    /// Returns an error if canonicalization, network request, or server registration fails.
    pub async fn register_app(&self, manifest: &serde_json::Value) -> Result<AppRegistration> {
        let digest = manifest_digest_hex(manifest)?;
        let res = self
            .http
            .post(format!("{}/v1/apps/register", self.server))
            .json(&serde_json::json!({ "manifest": manifest }))
            .send()
            .await
            .map_err(|e| MdbaseError::Transport(format!("register app: {e}")))?;
        let status = res.status();
        let body: serde_json::Value = res
            .json()
            .await
            .map_err(|e| MdbaseError::Auth(format!("parse register response: {e}")))?;
        if !status.is_success() {
            return Err(MdbaseError::Auth(format!(
                "register app failed ({status}): {body}"
            )));
        }
        parse_register_response(&body, &digest)
    }

    /// Start OAuth 2.1 authorization code + PKCE flow (`POST /oauth/authorization_request`).
    ///
    /// # Errors
    /// Returns an error if key storage, app registration, proof signing, or Connect authorization request fails.
    pub async fn start_authorization(
        &self,
        store: &dyn GrantStore,
        callback_port: u16,
        collection_hint: Option<&str>,
    ) -> Result<PendingAuthorization> {
        let identity = store.get_or_create_identity().await?;
        let identity_sk = load_p256_signing_key(&identity.signing_sk_b64)?;

        let manifest = default_native_manifest(callback_port);
        let registration = self.register_app(&manifest).await?;

        let (_agree_sk, agree_pk) = generate_p256_agreement_key();
        let (grant_signing_sk_b64, grant_verifying_pk_b64) = generate_p256_signing_key();
        let grant_signing_sk = load_p256_signing_key(&grant_signing_sk_b64)?;
        let (client_noise_secret, client_noise_pub) = generate_noise_keypair();
        let client_noise_secret_b64 = b64u_encode(&client_noise_secret);
        let client_noise_pub_b64 = b64u_encode(&client_noise_pub);

        let verifier = random_b64u(32);
        let challenge = pkce_s256_challenge(&verifier);
        let state = random_b64u(24);
        let auth_nonce = random_b64u(32);
        let authorization_id = uuid::Uuid::new_v4().hyphenated().to_string();
        let redirect_uri = format!("{}/callback", loopback_origin(callback_port));

        let requested_operations = default_requested_operations();
        let proof_json = build_signed_authorization_proof(
            &identity,
            &identity_sk,
            &registration,
            &authorization_id,
            agree_pk,
            grant_verifying_pk_b64,
            auth_nonce,
            &redirect_uri,
            &state,
            &challenge,
            &requested_operations,
            collection_hint,
        )?;

        let (noise_pk_str, noise_sig_str) =
            sign_client_noise_key(&grant_signing_sk, &authorization_id, &client_noise_pub)?;
        let client_noise_key_json = serde_json::json!({
            "public_key": noise_pk_str,
            "signature": noise_sig_str,
        });

        let ops_joined = requested_operations.join(",");
        let mut form: Vec<(&str, String)> = vec![
            ("client_id", registration.id.clone()),
            ("redirect_uri", redirect_uri.clone()),
            ("code_challenge", challenge),
            ("code_challenge_method", "S256".to_owned()),
            ("state", state.clone()),
            ("operations", ops_joined),
            ("application_authorization", proof_json.to_string()),
            ("client_noise_key", client_noise_key_json.to_string()),
        ];
        if let Some(col) = collection_hint {
            form.push(("collection_id", col.to_owned()));
        }

        let res = self
            .http
            .post(format!("{}/oauth/authorization_request", self.server))
            .form(&form)
            .send()
            .await
            .map_err(|e| MdbaseError::Transport(format!("start authorization: {e}")))?;
        let status = res.status();
        let body: serde_json::Value = res
            .json()
            .await
            .map_err(|e| MdbaseError::Auth(format!("parse authorization_request response: {e}")))?;
        if !status.is_success() {
            return Err(MdbaseError::Auth(format!(
                "authorization_request failed ({status}): {body}"
            )));
        }

        let authorization_uri = body
            .get("authorization_uri")
            .and_then(|v| v.as_str())
            .ok_or_else(|| MdbaseError::Auth("missing authorization_uri".into()))?
            .to_owned();

        Ok(PendingAuthorization {
            authorization_id,
            authorization_uri,
            application_id: registration.id,
            manifest_digest: registration.manifest_digest,
            redirect_uri,
            state,
            code_verifier: verifier,
            grant_signing_sk_b64,
            noise_sk_b64: client_noise_secret_b64,
            noise_pk_b64: client_noise_pub_b64,
            callback_port,
        })
    }

    /// Exchange authorization code for Connect tokens and persist the grant.
    ///
    /// # Errors
    /// Returns an error if the `/oauth/token` exchange, token response parsing, or grant persistence fails.
    pub async fn exchange_code(
        &self,
        store: &dyn GrantStore,
        pending: &PendingAuthorization,
        code: &str,
        alias: Option<String>,
    ) -> Result<ConnectGrant> {
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("client_id", pending.application_id.as_str()),
            ("redirect_uri", pending.redirect_uri.as_str()),
            ("code_verifier", pending.code_verifier.as_str()),
        ];
        let res = self
            .http
            .post(format!("{}/oauth/token", self.server))
            .form(&form)
            .send()
            .await
            .map_err(|e| MdbaseError::Transport(format!("exchange token: {e}")))?;
        let status = res.status();
        let body: serde_json::Value = res
            .json()
            .await
            .map_err(|e| MdbaseError::Auth(format!("parse token response: {e}")))?;
        if !status.is_success() {
            return Err(MdbaseError::Auth(format!(
                "token exchange failed ({status}): {body}"
            )));
        }

        let grant = parse_token_response(
            &body,
            &self.server,
            &pending.application_id,
            &pending.manifest_digest,
            &pending.grant_signing_sk_b64,
            &pending.noise_sk_b64,
            &pending.noise_pk_b64,
            alias,
        )?;
        store
            .save_grant(StoredGrant::Connect(Box::new(grant.clone())))
            .await?;
        Ok(grant)
    }

    /// Refresh an access token using the grant's P-256 authority proof.
    ///
    /// # Errors
    /// Returns an error if the refresh token is expired or `/oauth/token` refresh fails.
    pub async fn refresh_grant(
        &self,
        store: &dyn GrantStore,
        grant: &ConnectGrant,
    ) -> Result<ConnectGrant> {
        let now_ms = now_unix_ms();
        if grant.refresh_expires_at_ms <= now_ms {
            return Err(MdbaseError::Auth(
                "refresh token expired; run `mdbase-9p connect` again".into(),
            ));
        }

        tracing::info!(server = %self.server, "refreshing Connect OAuth access token");

        let body_str = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "refresh_token")
            .append_pair("refresh_token", &grant.refresh_token)
            .append_pair("client_id", &grant.application_id)
            .finish();

        let signing_sk = load_p256_signing_key(&grant.grant_signing_sk_b64)?;
        let ts_secs = now_unix_ms() / 1000;
        let nonce = uuid::Uuid::new_v4().hyphenated().to_string();
        let headers = authority_proof_headers(
            &signing_sk,
            "/oauth/token",
            &body_str,
            &grant.refresh_token,
            ts_secs,
            &nonce,
        );

        let mut req = self
            .http
            .post(format!("{}/oauth/token", self.server))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body_str);
        for (k, v) in headers {
            req = req.header(k, v);
        }

        let res = req
            .send()
            .await
            .map_err(|e| MdbaseError::Transport(format!("refresh token: {e}")))?;
        let status = res.status();
        let body: serde_json::Value = res
            .json()
            .await
            .map_err(|e| MdbaseError::Auth(format!("parse refresh response: {e}")))?;
        if !status.is_success() {
            return Err(MdbaseError::Auth(format!(
                "token refresh failed ({status}): {body}"
            )));
        }

        let mut updated = parse_token_response(
            &body,
            &grant.server,
            &grant.application_id,
            &grant.manifest_digest,
            &grant.grant_signing_sk_b64,
            &grant.noise_sk_b64,
            &grant.noise_pk_b64,
            grant.alias.clone(),
        )?;
        updated.log_grant_id.clone_from(&grant.log_grant_id);
        store
            .save_grant(StoredGrant::Connect(Box::new(updated.clone())))
            .await?;
        Ok(updated)
    }

    /// Obtain a valid access token for `grant`, refreshing automatically if near expiry.
    ///
    /// # Errors
    /// Returns an error if token refresh is required and fails.
    pub async fn ensure_access_token(
        &self,
        store: &dyn GrantStore,
        grant: &ConnectGrant,
        force_refresh: bool,
    ) -> Result<(String, ConnectGrant)> {
        if !force_refresh && grant.access_expires_at_ms.saturating_sub(now_unix_ms()) > 60_000 {
            return Ok((grant.access_token.clone(), grant.clone()));
        }
        let refreshed = self.refresh_grant(store, grant).await?;
        Ok((refreshed.access_token.clone(), refreshed))
    }

    /// Resolve replica route targets (`GET /v1/next/collections/:id/route`).
    ///
    /// # Errors
    /// Returns an error if token refresh fails or the Connect route endpoint rejects/fails.
    pub async fn resolve_route(
        &self,
        store: &dyn GrantStore,
        grant: &ConnectGrant,
    ) -> Result<(ControlRouteResponse, String, ConnectGrant)> {
        let mut current = grant.clone();
        for attempt in 0..2 {
            let (token, updated) = self
                .ensure_access_token(store, &current, attempt > 0)
                .await?;
            current = updated;
            tracing::info!(
                server = %self.server,
                collection_id = %current.collection_id,
                "resolving Connect collection route"
            );
            let url = format!(
                "{}/v1/next/collections/{}/route",
                self.server, current.collection_id
            );
            let res = self
                .http
                .get(&url)
                .bearer_auth(&token)
                .send()
                .await
                .map_err(|e| MdbaseError::Transport(format!("resolve route: {e}")))?;
            if res.status() == reqwest::StatusCode::UNAUTHORIZED && attempt == 0 {
                continue;
            }
            if !res.status().is_success() {
                let status = res.status();
                let text = res.text().await.unwrap_or_default();
                return Err(MdbaseError::Transport(format!(
                    "route endpoint returned {status}: {text}"
                )));
            }
            let route: ControlRouteResponse = res
                .json()
                .await
                .map_err(|e| MdbaseError::Wire(format!("decode route JSON: {e}")))?;
            return Ok((route, token, current));
        }
        Err(MdbaseError::Auth(
            "access token rejected after refresh".into(),
        ))
    }
}

#[allow(clippy::too_many_arguments)]
fn build_signed_authorization_proof(
    identity: &crate::auth::StoredIdentity,
    identity_sk: &p256::ecdsa::SigningKey,
    registration: &AppRegistration,
    authorization_id: &str,
    agree_pk: String,
    grant_verifying_pk_b64: String,
    auth_nonce: String,
    redirect_uri: &str,
    state: &str,
    challenge: &str,
    requested_operations: &[String],
    collection_hint: Option<&str>,
) -> Result<serde_json::Value> {
    let now = OffsetDateTime::now_utc();
    let expires = now
        .checked_add(time::Duration::minutes(10))
        .ok_or_else(|| MdbaseError::Auth("timestamp overflow".into()))?;
    let issued_at = now
        .format(&Rfc3339)
        .map_err(|e| MdbaseError::Auth(format!("format issued_at: {e}")))?;
    let expires_at = expires
        .format(&Rfc3339)
        .map_err(|e| MdbaseError::Auth(format!("format expires_at: {e}")))?;

    let requested_files = ApplicationFileRequest {
        actions: default_requested_file_actions(),
        scope: FileScope::Collection,
    };

    let binding = AuthorizationBinding {
        protocol_version: AUTHORIZATION_BINDING_PROTOCOL_VERSION,
        authorization_id: authorization_id.to_owned(),
        application_id: registration.id.clone(),
        application_declaration_id: DEFAULT_APP_ID.to_owned(),
        application_manifest_digest: registration.manifest_digest.clone(),
        application_installation_id: identity.installation_id.clone(),
        installation_signing_public_key: identity.signing_pk_b64.clone(),
        grant_agreement_public_key: agree_pk,
        grant_signing_public_key: grant_verifying_pk_b64,
        flow: "authorization_code".to_owned(),
        authorization_nonce: auth_nonce,
        issued_at,
        expires_at,
        redirect_uri: Some(redirect_uri.to_owned()),
        state: Some(state.to_owned()),
        code_challenge: challenge.to_owned(),
        contracts: ConnectContractRequirements {
            operation_transport: OPERATION_TRANSPORT_PROTOCOL_VERSION,
            operation_transport_recovery: None,
            authorization_binding: AUTHORIZATION_BINDING_PROTOCOL_VERSION,
            semantic_capabilities: SEMANTIC_CAPABILITY_CONTRACT_VERSION,
            durable_mutation: Some(DURABLE_MUTATION_CONTRACT_VERSION),
        },
        requested_operations: requested_operations.to_vec(),
        requested_files: Some(requested_files),
        collection_id: collection_hint.map(str::to_owned),
    };

    let sign_msg = authorization_signing_message(&binding)?;
    let sig = sign_p256_low_s(identity_sk, &sign_msg);
    Ok(serde_json::json!({
        "binding": binding,
        "signature": b64u_encode(&sig),
    }))
}

/// Bind a one-shot loopback HTTP callback server on `127.0.0.1:<port>` and wait for `code`.
///
/// # Errors
/// Returns an error on socket accept/read error, state mismatch, OAuth denial, or timeout.
pub async fn await_loopback_callback(
    listener: TcpListener,
    expected_redirect_path: &str,
    expected_state: &str,
    timeout: Duration,
) -> Result<String> {
    let expected_path = expected_redirect_path.to_owned();
    let expected_state = expected_state.to_owned();

    let work = async move {
        loop {
            let (mut stream, _) = listener
                .accept()
                .await
                .map_err(|e| MdbaseError::Transport(format!("callback accept: {e}")))?;
            let mut buf = vec![0u8; 8192];
            let n = stream
                .read(&mut buf)
                .await
                .map_err(|e| MdbaseError::Transport(format!("callback read: {e}")))?;
            let Some(received) = buf.get(..n) else {
                continue;
            };
            if received.is_empty() {
                continue;
            }
            let req = String::from_utf8_lossy(received);
            let Some(first_line) = req.lines().next() else {
                continue;
            };
            let Some(target) = first_line.split_whitespace().nth(1) else {
                continue;
            };
            let full_url = format!("http://127.0.0.1{target}");
            let Ok(parsed) = url::Url::parse(&full_url) else {
                continue;
            };
            if parsed.path() != expected_path {
                let _ = stream
                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                    .await;
                continue;
            }
            match extract_code_from_url(&parsed, &expected_state) {
                Ok(code) => {
                    let body = "<html><body><h2>mdbase-9p connected!</h2><p>You can close this tab and return to the terminal.</p></body></html>";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                    return Ok(code);
                }
                Err(e) => {
                    let body = format!("Authorization failed: {e}");
                    let resp = format!(
                        "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                    return Err(e);
                }
            }
        }
    };

    tokio::time::timeout(timeout, work)
        .await
        .map_err(|_| MdbaseError::Timeout)?
}

/// Extract authorization `code` from a callback URL pasted manually in `--headless` mode.
///
/// # Errors
/// Returns an error if the URL is malformed, `state` does not match, or `code` is missing.
pub fn parse_callback_url(raw: &str, expected_state: &str) -> Result<String> {
    let parsed = url::Url::parse(raw.trim())
        .map_err(|e| MdbaseError::InvalidArgument(format!("invalid callback URL: {e}")))?;
    extract_code_from_url(&parsed, expected_state)
}

fn extract_code_from_url(parsed: &url::Url, expected_state: &str) -> Result<String> {
    let mut state: Option<String> = None;
    let mut code: Option<String> = None;
    let mut error: Option<String> = None;
    for (k, v) in parsed.query_pairs() {
        match k.as_ref() {
            "state" => state = Some(v.into_owned()),
            "code" => code = Some(v.into_owned()),
            "error" => error = Some(v.into_owned()),
            _ => {}
        }
    }
    if state.as_deref() != Some(expected_state) {
        return Err(MdbaseError::Auth("OAuth state mismatch".into()));
    }
    if let Some(err) = error {
        return Err(MdbaseError::Auth(format!("authorization denied: {err}")));
    }
    code.ok_or_else(|| MdbaseError::Auth("callback URL missing authorization code".into()))
}

#[allow(clippy::too_many_arguments)]
fn parse_token_response(
    body: &serde_json::Value,
    server: &str,
    application_id: &str,
    manifest_digest: &str,
    grant_signing_sk_b64: &str,
    client_noise_secret_b64: &str,
    client_noise_pub_b64: &str,
    alias: Option<String>,
) -> Result<ConnectGrant> {
    let access_token = body
        .get("access_token")
        .and_then(|v| v.as_str())
        .ok_or_else(|| MdbaseError::Auth("token response missing access_token".into()))?
        .to_owned();
    let refresh_token = body
        .get("refresh_token")
        .and_then(|v| v.as_str())
        .ok_or_else(|| MdbaseError::Auth("token response missing refresh_token".into()))?
        .to_owned();
    let collection_id = body
        .get("collection_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| MdbaseError::Auth("token response missing collection_id".into()))?
        .to_ascii_lowercase();
    let grant_id = body
        .get("grant_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| MdbaseError::Auth("token response missing grant_id".into()))?
        .to_ascii_lowercase();
    let expires_in = body
        .get("expires_in")
        .and_then(serde_json::Value::as_i64)
        .unwrap_or(900);
    let refresh_expires_in = body
        .get("refresh_expires_in")
        .and_then(serde_json::Value::as_i64)
        .unwrap_or(30 * 86_400);
    let collection_name = body
        .get("collection_name")
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let operations = body
        .get("operations")
        .and_then(|v| v.as_array())
        .map_or_else(Vec::new, |arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        });

    let now_ms = now_unix_ms();
    Ok(ConnectGrant {
        collection_id,
        grant_id,
        log_grant_id: None,
        alias,
        collection_name,
        server: server.to_owned(),
        application_id: application_id.to_owned(),
        manifest_digest: manifest_digest.to_owned(),
        access_token,
        access_expires_at_ms: now_ms.saturating_add(expires_in.saturating_mul(1000)),
        refresh_token,
        refresh_expires_at_ms: now_ms.saturating_add(refresh_expires_in.saturating_mul(1000)),
        grant_signing_sk_b64: grant_signing_sk_b64.to_owned(),
        noise_sk_b64: client_noise_secret_b64.to_owned(),
        noise_pk_b64: client_noise_pub_b64.to_owned(),
        operations,
    })
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}
