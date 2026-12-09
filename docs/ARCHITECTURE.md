# `mdbase-9p` Architecture

`mdbase-9p` is a standalone, modular Rust workspace that turns any `mdbase-connect` collection (local daemon, remote Connect relay, hosted cloud copy, or self-hosted direct endpoint) into a live 9P synthetic filesystem.

It is intentionally designed around four decoupled crates so that:
- the `mdbase-connect` Rust client can graduate cleanly into an independent Rust SDK repository;
- the synthetic VFS core stays portable across protocols (`9P2000.L`, `9P2000`, FUSE, FileProvider, WASM) and operating systems (Linux, macOS, Windows, iOS, web);
- new virtual namespaces (`/records`, `/where`, `/by`, `/views`, `/lens`, `/q`) can be added progressively without changing the transport, cache, or 9P wire layers.

---

## Crate Dependency Graph

```text
                ┌─────────────────────┐
                │     mdbase-9p       │  CLI binary (connect, pair-direct, serve, ...)
                └──────────┬──────────┘
                           │
                ┌──────────▼──────────┐
                │   mdbase-9p-rs9p    │  Thin 9P2000.L adapter (rs9p, POSIX errnos)
                └──────────┬──────────┘
                           │  (swappable for ninep / FileProvider / FUSE / WASM)
                ┌──────────▼──────────┐
                │     mdbase-vfs      │  Portable async VFS core (/raw, /ctl, QTTMP)
                └──────────┬──────────┘
                           │
                ┌──────────▼──────────┐
                │mdbase-connect-client│  Standalone Rust SDK for mdbase-connect
                └──────────┬──────────┘
                           │
             mdbn-wire + mdbn-noise (MIT, zero-I/O)
```

---

## 1. `crates/mdbase-connect-client` (Portable Rust SDK)

A self-contained client library for the `mdbase-connect` replica protocol (`replica-client-api.md`, `mdb-cbor/1`, and `Noise_IK_25519_ChaChaPoly_SHA256`).

- **Zero-I/O core (`--no-default-features`)**: Depends only on `mdbn-wire`, `mdbn-noise`, `tokio` (runtime/sync/time/macros), `sha2`, `p256`, `x25519-dalek`, `base64`, `uuid`, and `serde`. No `std::fs`, no OS sockets, no HTTP client — directly portable to `wasm32` or iOS/Android FFI.
- **Core abstractions**:
  - `MessageCarrier`: async frame-oriented channel for Noise IK handshakes and encrypted transport streams.
  - `FrameChannel`: unified `(mpsc::Sender<ClientFrame>, mpsc::Receiver<ClientFrame>)` returned identically by Noise sessions, direct sessions, and `MockReplica`.
  - `CollectionClient`: multiplexed RPC actor handling request IDs, `cancel` on timeout/drop, push fan-out (`broadcast::Sender<ClientPush>`), race-free `file-chunk` download stream claiming, and typed wrappers (`describe`, `get`, `query`, `query_all`, `submit`, `await_receipt`, `changes`, `list_files`, `get_file`, `read_file`, `upload_file`, `list_resources`, `get_resource`, `backlinks`, `resolve_links`, `validate`, `get_status`, `record_history`, `record_version`).
  - `MockReplica`: full in-memory replica speaking `ClientFrame` CBOR (plus a Noise IK loopback helper) for hermetic testing.
  - `auth::crypto`: P-256 low-S P1363 signatures, RFC 8785 canonical JSON manifest digest, UUIDv8 installation ID derivation, v5 authorization proof signing, client Noise key attestation, and authority request proof headers.
- **Feature-gated native transports & OAuth**:
  - `native-ipc`: local `mdbn-daemon` Unix socket IPC (`replica.sock` + strict owner/mode-checked `daemon.json` Noise key pinning).
  - `ws-relay`: Connect WebSocket relay pipes (`pipe_auth` + Noise IK), direct hosted Worker WebSockets, and self-hosted `pair-direct` / `connect-direct` (`/_mdbase/pair`, `/_mdbase/replica`).
  - `native-oauth`: RFC 8252 loopback OAuth + PKCE (`POST /v1/apps/register`, `/oauth/authorization_request`, `/oauth/token`, `/v1/next/collections/:id/route`, token refresh, and `0700`/`0600` `FileGrantStore`).

---

## 2. `crates/mdbase-vfs` (Protocol-Agnostic Synthetic VFS Core)

Pure async Rust VFS core with **zero** 9P (`rs9p`, `ninep`), `nix`, `libc`, or `std::fs` dependencies.

- **Reactive `CollectionCache`**: Hydrates from `describe`, `query_all`, `list_all_files`, and `list_all_resources`, then subscribes to `changes { watch: true }` pushes so path/UUID/revision/size metadata stays current in RAM without round-tripping every `Twalk`/`Tgetattr` over Noise.
- **Deterministic QIDs**: `Qid.path` is derived from `SHA-256(domain || uuid_or_path)[..8]` so inode numbers stay stable across restarts and cross-folder renames.
- **Extensible `Namespace` trait + `MdbaseVfs` router**: Top-level directories mount independent `Namespace` implementations. Core ships with:
  - `/raw` (`RawNamespace`): 1:1 read/write projection of collection records (`.md`), resources (`mdbase.yaml`, `_types/`, `_contracts/`), and binary files (chunked upload/download), with cross-folder `rename` (`Op::Rename` / `Op::FileMove` with `update_refs: true`) and batch directory renames.
  - `/ctl` (`CtlNamespace`): `/ctl/status` (JSON health & sync state), `/ctl/errors` (diagnostic ring log), `/ctl/refresh` (write to trigger cache resync), and `/ctl/rejected/` (snapshot buffers of failed writes).
- **Editor-safe POSIX invariants**:
  - **Snapshot-on-open + buffer-on-write + commit-on-`fsync`/`clunk`**: partial `Twrite` frames never parse or mutate half-written files; mutations commit atomically with `if_revision` CAS.
  - **`QTTMP` temp/swap staging**: editor atomic-save patterns (`*.swp`, `*~`, `4913`, `.#*`, `*.tmp`) live in an in-memory staging store; renaming a staged temp file onto a real target commits the staged buffer directly onto that target.
  - **Zero-data-loss error recovery**: failed schema/uniqueness/conflict commits fail `fsync` loudly while preserving the rejected buffer under `/ctl/rejected/` and appending structured details to `/ctl/errors`.

---

## 3. `crates/mdbase-9p-rs9p` (9P2000.L Adapter)

Thin `rs9p::srv::Filesystem` wrapper translating between `rs9p` (`Tversion`, `Tattach`, `Twalk`, `Tgetattr`, `Tsetattr`, `Treaddir`, `Tlopen`, `Tlcreate`, `Tmkdir`, `Tread`, `Twrite`, `Tfsync`, `Trename`, `Trenameat`, `Tunlinkat`, `Tremove`, `Tclunk`, `Tstatfs`) and `mdbase-vfs` `VfsHandle`s.

Because `mdbase-vfs` holds all VFS semantics, adding a `9P2000` adapter (e.g. `ninep` for `ad`/`9pfuse`/Plan 9 `$NAMESPACE`), FUSE, WebSocket-9P, macOS FileProvider, or iOS FFI requires only a thin translation crate like this one.

---

## 4. `crates/mdbase-9p` (CLI Binary)

Provides `connect`, `pair-direct`, `collections`, `disconnect`, and `serve` (supporting local daemon IPC, remote relay/hosted routes, direct self-hosted endpoints, and `--mock` demo mode).
