use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::elliptic_curve::sec1::ToEncodedPoint as _;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{MdbaseError, Result};
use crate::types::{hex_decode, hex_encode};

pub const AUTHORIZATION_BINDING_PROTOCOL_VERSION: u32 = 5;
pub const OPERATION_TRANSPORT_PROTOCOL_VERSION: u32 = 3;
pub const SEMANTIC_CAPABILITY_CONTRACT_VERSION: u32 = 2;
pub const DURABLE_MUTATION_CONTRACT_VERSION: u32 = 1;

pub const AUTHORITY_PROOF_VERSION: u32 = 1;
pub const AUTHORITY_PROOF_DOMAIN: &str = "mdbase-authority-request-proof-v1";

const INSTALLATION_ID_DOMAIN: &[u8] = b"mdbase-connect application installation id v2\0";
const AUTHORIZATION_PROOF_V5_DOMAIN: &[u8] = b"mdbase-connect application authorization proof v5\0";
const NOISE_KEY_DOMAIN: &[u8] = b"mdbase-next client noise key v1\0";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectContractRequirements {
    pub operation_transport: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation_transport_recovery: Option<Vec<u32>>,
    pub authorization_binding: u32,
    pub semantic_capabilities: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub durable_mutation: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FileScope {
    Collection,
    SelectedFolders { folders: Vec<String> },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplicationFileRequest {
    pub actions: Vec<String>,
    pub scope: FileScope,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizationBinding {
    pub protocol_version: u32,
    pub authorization_id: String,
    pub application_id: String,
    pub application_declaration_id: String,
    pub application_manifest_digest: String,
    pub application_installation_id: String,
    pub installation_signing_public_key: String,
    pub grant_agreement_public_key: String,
    pub grant_signing_public_key: String,
    pub flow: String,
    pub authorization_nonce: String,
    pub issued_at: String,
    pub expires_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    pub code_challenge: String,
    pub contracts: ConnectContractRequirements,
    pub requested_operations: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_files: Option<ApplicationFileRequest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub collection_id: Option<String>,
}

/// Generate a fresh P-256 ECDSA signing keypair, returning `(secret_b64u_32, uncompressed_pk_b64u_65)`.
#[must_use]
pub fn generate_p256_signing_key() -> (String, String) {
    let sk = SigningKey::random(&mut OsRng);
    let sk_b64 = b64u_encode(&sk.to_bytes());
    let pk_b64 = p256_verifying_key_b64u(sk.verifying_key());
    (sk_b64, pk_b64)
}

/// Generate a fresh P-256 ECDH keypair, returning `(secret_b64u_32, uncompressed_pk_b64u_65)`.
#[must_use]
pub fn generate_p256_agreement_key() -> (String, String) {
    let sk = p256::SecretKey::random(&mut OsRng);
    let pk = sk.public_key().to_encoded_point(false);
    (b64u_encode(&sk.to_bytes()), b64u_encode(pk.as_bytes()))
}

/// Generate a fresh X25519 Noise keypair, returning `(secret_32, public_32)`.
#[must_use]
pub fn generate_noise_keypair() -> ([u8; 32], [u8; 32]) {
    let mut sk = [0u8; 32];
    OsRng.fill_bytes(&mut sk);
    let pk = mdbn_noise::public_key(&sk);
    (sk, pk)
}

#[must_use]
pub fn p256_verifying_key_b64u(vk: &VerifyingKey) -> String {
    b64u_encode(vk.to_encoded_point(false).as_bytes())
}

/// Parse a base64url-encoded 32-byte P-256 signing secret key.
///
/// # Errors
/// Returns an error if base64url decoding fails or the key is invalid.
pub fn load_p256_signing_key(sk_b64u: &str) -> Result<SigningKey> {
    let raw = b64u_decode(sk_b64u)?;
    SigningKey::from_slice(&raw)
        .map_err(|e| MdbaseError::Auth(format!("invalid P-256 signing key: {e}")))
}

/// Low-S IEEE P1363 64-byte ECDSA P-256 signature (`r || s`).
#[must_use]
pub fn sign_p256_low_s(sk: &SigningKey, message: &[u8]) -> [u8; 64] {
    let sig: Signature = sk.sign(message);
    let norm = sig.normalize_s().unwrap_or(sig);
    norm.to_bytes().into()
}

#[must_use]
pub fn b64u_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decode unpadded base64url text into bytes.
///
/// # Errors
/// Returns an error if `s` is not valid unpadded base64url.
pub fn b64u_decode(s: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|e| MdbaseError::Auth(format!("invalid base64url: {e}")))
}

#[must_use]
pub fn random_b64u(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    OsRng.fill_bytes(&mut buf);
    b64u_encode(&buf)
}

#[must_use]
pub fn sha256_b64u(text: &str) -> String {
    let digest = Sha256::digest(text.as_bytes());
    b64u_encode(&digest)
}

#[must_use]
pub fn pkce_s256_challenge(verifier: &str) -> String {
    sha256_b64u(verifier)
}

/// RFC 8785-style deterministic JSON serialization matching Connect's `canonicalJson`.
///
/// # Errors
/// Returns an error if `serde_json` fails to serialize a scalar or map key.
pub fn canonical_json(value: &serde_json::Value) -> Result<String> {
    match value {
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_) => serde_json::to_string(value)
            .map_err(|e| MdbaseError::Auth(format!("canonical json: {e}"))),
        serde_json::Value::Array(arr) => {
            let parts = arr.iter().map(canonical_json).collect::<Result<Vec<_>>>()?;
            Ok(format!("[{}]", parts.join(",")))
        }
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            // Sort by UTF-16 code unit order (identical to ASCII/BMP UTF-8 byte order;
            // explicit UTF-16 comparison guarantees exact parity with JS `<` on strings).
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            let mut parts = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                let key_json = serde_json::to_string(k)
                    .map_err(|e| MdbaseError::Auth(format!("canonical json key: {e}")))?;
                let val_json = canonical_json(v)?;
                parts.push(format!("{key_json}:{val_json}"));
            }
            Ok(format!("{{{}}}", parts.join(",")))
        }
    }
}

/// Compute lowercase hex SHA-256 digest of RFC 8785-canonicalized `manifest` JSON.
///
/// # Errors
/// Returns an error if canonical JSON serialization fails.
pub fn manifest_digest_hex(manifest: &serde_json::Value) -> Result<String> {
    let canon = canonical_json(manifest)?;
    let digest = Sha256::digest(canon.as_bytes());
    Ok(hex_encode(&digest))
}

/// Derive `application_installation_id` from an uncompressed 65-byte P-256 public key.
///
/// # Errors
/// Returns an error if `pk_b64u` is not a valid 65-byte uncompressed P-256 public key.
pub fn application_installation_id_from_public_key(pk_b64u: &str) -> Result<String> {
    let pk = decode_p256_uncompressed(pk_b64u)?;
    let pk_len = u32::try_from(pk.len())
        .map_err(|_| MdbaseError::Auth("public key length exceeds u32::MAX".into()))?;
    let mut hasher = Sha256::new();
    hasher.update(INSTALLATION_ID_DOMAIN);
    hasher.update(pk_len.to_be_bytes());
    hasher.update(&pk);
    let digest = hasher.finalize();
    let first16 = digest
        .as_slice()
        .get(..16)
        .ok_or_else(|| MdbaseError::Auth("SHA-256 digest shorter than 16 bytes".into()))?;
    let mut id: [u8; 16] = first16
        .try_into()
        .map_err(|_| MdbaseError::Auth("installation id slice length mismatch".into()))?;
    id[6] = (id[6] & 0x0f) | 0x80;
    id[8] = (id[8] & 0x3f) | 0x80;
    Ok(uuid::Uuid::from_bytes(id).hyphenated().to_string())
}

/// Build the canonical `v5` authorization signing message (`application-authorization.ts`).
///
/// # Errors
/// Returns an error if binding fields, keys, nonces, or digests fail format validation.
pub fn authorization_signing_message(b: &AuthorizationBinding) -> Result<Vec<u8>> {
    if b.protocol_version != AUTHORIZATION_BINDING_PROTOCOL_VERSION {
        return Err(MdbaseError::Auth(format!(
            "unsupported authorization protocol version {}",
            b.protocol_version
        )));
    }
    let k1 = decode_p256_uncompressed(&b.installation_signing_public_key)?;
    let k2 = decode_p256_uncompressed(&b.grant_agreement_public_key)?;
    let k3 = decode_p256_uncompressed(&b.grant_signing_public_key)?;
    if k1 == k2 || k1 == k3 || k2 == k3 {
        return Err(MdbaseError::Auth(
            "application authorization keys must be distinct".into(),
        ));
    }

    let nonce = b64u_decode(&b.authorization_nonce)?;
    let challenge = b64u_decode(&b.code_challenge)?;
    if nonce.len() != 32 || challenge.len() != 32 {
        return Err(MdbaseError::Auth(
            "authorization nonce and code challenge must be 32 bytes".into(),
        ));
    }

    let manifest_digest = hex_decode(&b.application_manifest_digest)?;
    if manifest_digest.len() != 32 {
        return Err(MdbaseError::Auth(
            "application_manifest_digest must be 32 bytes".into(),
        ));
    }

    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(AUTHORIZATION_PROOF_V5_DOMAIN);
    out.extend_from_slice(&b.protocol_version.to_be_bytes());
    push_field(&mut out, &uuid_bytes(&b.application_id)?)?;
    push_field(&mut out, &uuid_bytes(&b.authorization_id)?)?;
    push_field(&mut out, b.application_declaration_id.as_bytes())?;
    push_field(&mut out, &manifest_digest)?;
    push_field(&mut out, &uuid_bytes(&b.application_installation_id)?)?;
    push_field(&mut out, &k1)?;
    push_field(&mut out, &k2)?;
    push_field(&mut out, &k3)?;
    push_field(&mut out, b.flow.as_bytes())?;
    push_field(&mut out, &nonce)?;
    push_field(&mut out, b.issued_at.as_bytes())?;
    push_field(&mut out, b.expires_at.as_bytes())?;
    push_opt_str(&mut out, b.redirect_uri.as_deref())?;
    push_opt_str(&mut out, b.state.as_deref())?;
    push_field(&mut out, b.code_challenge.as_bytes())?;

    push_binding_requirements(&mut out, b)?;
    Ok(out)
}

fn push_binding_requirements(out: &mut Vec<u8>, b: &AuthorizationBinding) -> Result<()> {
    out.extend_from_slice(&b.contracts.operation_transport.to_be_bytes());
    let recovery = b
        .contracts
        .operation_transport_recovery
        .as_deref()
        .unwrap_or(&[]);
    let rec_len = u32::try_from(recovery.len())
        .map_err(|_| MdbaseError::Auth("recovery list exceeds u32::MAX".into()))?;
    out.extend_from_slice(&rec_len.to_be_bytes());
    for &v in recovery {
        out.extend_from_slice(&v.to_be_bytes());
    }
    out.extend_from_slice(&b.contracts.authorization_binding.to_be_bytes());
    out.extend_from_slice(&b.contracts.semantic_capabilities.to_be_bytes());
    match b.contracts.durable_mutation {
        None => out.push(0),
        Some(v) => {
            out.push(1);
            out.extend_from_slice(&v.to_be_bytes());
        }
    }

    let ops_len = u32::try_from(b.requested_operations.len())
        .map_err(|_| MdbaseError::Auth("requested_operations exceeds u32::MAX".into()))?;
    out.extend_from_slice(&ops_len.to_be_bytes());
    for op in &b.requested_operations {
        push_field(out, op.as_bytes())?;
    }

    match &b.requested_files {
        None => out.push(0),
        Some(files) => {
            out.push(1);
            let act_len = u32::try_from(files.actions.len())
                .map_err(|_| MdbaseError::Auth("file actions exceed u32::MAX".into()))?;
            out.extend_from_slice(&act_len.to_be_bytes());
            for action in &files.actions {
                push_field(out, action.as_bytes())?;
            }
            match &files.scope {
                FileScope::Collection => {
                    push_field(out, b"collection")?;
                }
                FileScope::SelectedFolders { folders } => {
                    push_field(out, b"selected_folders")?;
                    let folder_len = u32::try_from(folders.len()).map_err(|_| {
                        MdbaseError::Auth("selected folders exceed u32::MAX".into())
                    })?;
                    out.extend_from_slice(&folder_len.to_be_bytes());
                    for folder in folders {
                        push_field(out, folder.as_bytes())?;
                    }
                }
            }
        }
    }

    match &b.collection_id {
        None => out.push(0),
        Some(col) => {
            out.push(1);
            push_field(out, &uuid_bytes(col)?)?;
        }
    }

    Ok(())
}

/// Attest the client's X25519 Noise public key with the grant signing P-256 key.
///
/// # Errors
/// Returns an error if `authorization_id` is not a valid UUID.
pub fn sign_client_noise_key(
    grant_signing_sk: &SigningKey,
    authorization_id: &str,
    noise_pk: &[u8; 32],
) -> Result<(String, String)> {
    let auth_bytes = uuid_bytes(authorization_id)?;
    let auth_len = u32::try_from(auth_bytes.len())
        .map_err(|_| MdbaseError::Auth("authorization UUID length exceeds u32::MAX".into()))?;
    let pk_len = u32::try_from(noise_pk.len())
        .map_err(|_| MdbaseError::Auth("noise key length exceeds u32::MAX".into()))?;
    let mut msg = Vec::with_capacity(NOISE_KEY_DOMAIN.len().saturating_add(4 + 16 + 4 + 32));
    msg.extend_from_slice(NOISE_KEY_DOMAIN);
    msg.extend_from_slice(&auth_len.to_be_bytes());
    msg.extend_from_slice(&auth_bytes);
    msg.extend_from_slice(&pk_len.to_be_bytes());
    msg.extend_from_slice(noise_pk);

    let sig = sign_p256_low_s(grant_signing_sk, &msg);
    Ok((b64u_encode(noise_pk), b64u_encode(&sig)))
}

/// Build Connect authority request proof headers (`x-mdbase-proof-*`) for `/oauth/token` refresh.
#[must_use]
pub fn authority_proof_headers(
    grant_signing_sk: &SigningKey,
    target_path: &str,
    body: &str,
    credential: &str,
    timestamp_secs: i64,
    nonce: &str,
) -> Vec<(&'static str, String)> {
    let message = [
        AUTHORITY_PROOF_DOMAIN.to_owned(),
        AUTHORITY_PROOF_VERSION.to_string(),
        "POST".to_owned(),
        target_path.to_owned(),
        sha256_b64u(body),
        sha256_b64u(credential),
        timestamp_secs.to_string(),
        nonce.to_owned(),
    ]
    .join("\n");
    let sig = sign_p256_low_s(grant_signing_sk, message.as_bytes());
    vec![
        (
            "x-mdbase-proof-version",
            AUTHORITY_PROOF_VERSION.to_string(),
        ),
        ("x-mdbase-proof-timestamp", timestamp_secs.to_string()),
        ("x-mdbase-proof-nonce", nonce.to_owned()),
        ("x-mdbase-proof-signature", b64u_encode(&sig)),
    ]
}

fn decode_p256_uncompressed(b64u: &str) -> Result<Vec<u8>> {
    let raw = b64u_decode(b64u)?;
    if raw.len() != 65 || raw.first().copied() != Some(0x04) {
        return Err(MdbaseError::Auth(
            "expected 65-byte uncompressed P-256 public key".into(),
        ));
    }
    Ok(raw)
}

fn uuid_bytes(s: &str) -> Result<[u8; 16]> {
    let u = uuid::Uuid::parse_str(s.trim())
        .map_err(|e| MdbaseError::Auth(format!("invalid UUID '{s}': {e}")))?;
    Ok(*u.as_bytes())
}

fn push_field(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| MdbaseError::Auth("field exceeds u32::MAX".into()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn push_opt_str(out: &mut Vec<u8>, s: Option<&str>) -> Result<()> {
    match s {
        None => out.push(0),
        Some(v) => {
            out.push(1);
            push_field(out, v.as_bytes())?;
        }
    }
    Ok(())
}
