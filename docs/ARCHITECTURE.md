# `mdbase-9p` Architecture

`mdbase-9p` is a standalone, modular Rust workspace (`Edition 2024`, `#![forbid(unsafe_code)]`) that exposes any [`mdbase-connect`](https://github.com/mdbase-dev/mdbase-connect) collection as a dual **`9P2000` + `9P2000.L` + `9p-dotfs`** synthetic filesystem built on **`false9` (`⊥9`)**.

Its five crates preserve strict, acyclic dependency boundaries so the reusable pieces can graduate cleanly into independent repositories:
1. **`crates/false9` & `crates/false9-9p`** — zero-`mdbase`, zero-`rs9p`, zero-OS-syscall synthetic filesystem framework and dual 9P wire engine;
2. **`crates/mdbase-connect-client`** — standalone pure-Rust SDK for `mdbase-connect` (`--no-default-features` stays zero-I/O);
3. **`crates/mdbase-vfs` & `crates/mdbase-9p`** — domain-specific `mdbase` VFS and thin CLI.

---

## Crate Dependency Graph

```text
                ┌──────────────────────┐
                │      mdbase-9p       │  CLI (connect, pair-direct, serve, ...)
                └──────────┬───────────┘
                           │
         ┌─────────────────┴─────────────────┐
         ▼                                   ▼
┌─────────────────────┐             ┌─────────────────────┐
│     false9-9p       │             │     mdbase-vfs      │  /raw, /.fs, /.mdbase,
│ Dual 9P2000/9P2000L │             │ CollectionStore +   │  DMTMP, Slice 2 host
│ Unix/TCP/WS/Stdio   │             │ mdbn-core MemState  │
└──────────┬──────────┘             └──────────┬──────────┘
           │                                   │
           ▼                                   ▼
┌─────────────────────┐             ┌─────────────────────┐
│       false9        │             │mdbase-connect-client│  Standalone Rust SDK
│ Service/Fid, Union  │             │ (zero-I/O core +    │  (Noise_IK + mdb-cbor)
│ Namespace, 9p-dotfs,│             │  IPC/WS/OAuth/Mock) │
│ Sparse RamFs        │             └──────────┬──────────┘
└─────────────────────┘                        │
                                      mdbn-core / wire / noise
```

---

## 1. `crates/false9` (Portable Synthetic-FS Core)

Pure async Rust VFS core with **zero** `mdbase`, **zero** `rs9p`, **zero** `nix`/`libc`, and **zero** `std::fs` dependencies:

- **Plan 9 `Service` & `Fid` Capability Primitives**:
  - `Fid` models Plan 9 channels directly (`walk`, `clone_fid`, `open`, `create`, `read`, `write`, `clunk`, `remove`, `stat`, `wstat`, `readdir`, `fsync`) plus `9P2000.L` wide operations (`mkdir`, `symlink`, `readlink`, `unlink_at`, `rename_at`) and `statfs`.
  - Methods take `&self` with interior async locking so concurrent `Tread` streams and `Tflush` cancellations never hold table locks across `.await` points.
- **Plan 9 Union `Namespace` Router**:
  - Mounts arbitrary `Arc<dyn Service>` layers via `bind(path, svc, BindOptions)` supporting `BindMode::{Replace, Before, After}`, walk-only hidden mounts (`bind_hidden`, e.g., `/.fs`, `/.mdbase`), and named attach roots (`bind_aname`, e.g., `aname="raw"`).
  - Handles transparent `..` traversal back out across sub-mount boundaries (`MountedSubtreeFid`) and unwrapping `rename_at` targets within the same underlying mount.
- **Complete `9p-dotfs` Engine (`false9::dotfs`)**:
  - Parameterized `DotFsService` + `DotFsBackend` supporting `read-only cache`, `watchable`, and `sync` profiles (`DotFsCaps`).
  - `index`: consistent snapshots (`fsindex 1 seq <N>`), byte-order sorted unescaped paths (`%` escaping for control/whitespace/backslash/invalid bytes), `blake3` (`b3:...`) digests, and optional single-frame `accept zstd` encoding.
  - `events`: `Tread`-blocking push stream with `Tflush` cancellation, `since <N>` replay, `path <dir>` prefix filters, `coalesce` collapsing, directory `mvdir` events, and gap-free ring-buffer overflow `reset`.
  - `ctl`: per-fid stateful control channel (`caps`, `hello <dev>`, `stat`, `mkdir`, `rm`, `rmtree`, `mv`, `cp`, `flags`) with CAS `<base>`/`<tobase>` version checks.
  - `stage/`: per-user isolated upload staging supporting offset resume (`stage/<user>/<name>`), `commit` with hash verification & atomic swap, `commit-hash` deduplication, and `abort`.
- **Sparse-Page `RamFs`**:
  - Reference in-memory backend with dense (`<= 2 MiB`) and sparse `64 KiB` page storage scaling up to `16 GiB`, `DMAPPEND` / `DMEXCL` / `DMTMP` bits, `S_ISGID` inheritance, and full `9p-dotfs` `sync` profile support.

---

## 2. `crates/false9-9p` (Pure-Rust Dual `9P2000` + `9P2000.L` Engine)

Replaces `rs9p` with a `#![forbid(unsafe_code)]`, runtime-modular codec and session server implementing Plan 9 `intro(5)` (`9P2000`) and Linux `v9fs` (`9P2000.L`):

- **Per-connection dialect negotiation (`Tversion`)**:
  - `"9P2000.L"`: `Tlopen`, `Tlcreate`, `Tgetattr`, `Tsetattr`, `Treaddir`, `Trename`, `Trenameat`, `Tunlinkat`, `Tmkdir`, `Tsymlink`, `Treadlink`, `Tfsync`, `Tstatfs`, `Rlerror`.
  - `"9P2000"`: `Topen`, `Tcreate`, `Tstat`, `Twstat`, `Tremove`, directory `Tread` packing Plan 9 `stat[n]` records, canonical Linux/Plan 9 `Rerror` strings.
  - Enforces `NOTAG` rules, `Tversion` session reset/fid cleanup, `msize` frame bounds, raw-byte non-UTF-8 path preservation (for `9p-dotfs` byte-class escaping), and `Tflush` task cancellation without post-`Rflush` tag races.
- **Transports**: Unix sockets (`serve_unix`), TCP (`serve_tcp`), WebSocket binary 9P frames (`serve_ws` for Wanix / browsers / Tailscale), and stdin/stdout (`serve_stdio`).

---

## 3. `crates/mdbase-connect-client` (Standalone Rust SDK)

Self-contained `mdbase-connect` protocol client (`replica-client-api.md`, `mdb-cbor/1`, `Noise_IK_25519_ChaChaPoly_SHA256`):

- **Zero-I/O core (`--no-default-features`)**: `MessageCarrier`, `FrameChannel`, `CollectionClient` multiplexed RPC actor with `cancel` on timeout/drop, push routing, P-256/RFC 8785 auth crypto, and `MockReplica`. Directly portable to `wasm32` or FFI.
- **OS transports**: `native-ipc` (`replica.sock` + pinned `daemon.json`), `ws-relay` (Connect relay, hosted Worker, self-hosted `pair-direct`), and `native-oauth` (RFC 8252 loopback OAuth + PKCE).

---

## 4. `crates/mdbase-vfs` (Domain VFS Core)

Pure async Rust collection semantics on top of `false9` and `mdbn-core`:

- **`CollectionStore`**:
  - Embeds `mdbn_core::state::MemState` and compiles live `Catalog` schemas directly from hydrated resources (`mdbase.yaml`, `_types/*`, `_contracts/*`).
  - Maintains `RawEntry` metadata, `9p-dotfs` versions aligned with `EventLog` sequences, bounded 64 MiB LRU `BlobCache` & `content_by_b3` caches, and dual `EventLog`s (`/raw/.fs/events` and root `/.fs/events`).
  - Handles local-echo reconciliation (`RemoteRefresh::Unchanged` + `coalesce_changes_by_path`) and clean rollback of `pending_truncates` / `pending_empty_creates` if a write fails remote validation.
- **Mount Topology (`MdbaseVfs`)**:
  - `/raw` (`RawService`, also attachable directly via `aname="raw"`): read/write records & blobs, read-only resources (`mdbase.yaml`, `_types/*`), `DMTMP` atomic-save staging, Wanix 2-phase empty-create & `wstat(0)` staging, and `/raw/.fs/` (`full_sync`).
  - `/.fs`: root walk-only `DotFsService` (`watchable_readonly`).
  - `/.mdbase` (`MdbaseCtlService`): walk-only `status`, `ctl`, `errors`, `rejected/` (zero-data-loss preserved write buffers), and `holds/`.
- **Slice 2 Extension Hooks (`view_host.rs`)**:
  - Format-agnostic `ProjectedRecord`, `MutationIntent`, `ProjectionProvider`, `ProjectionHost`, and `apply_mutation_intent` built so Slice 2 Lua and Nushell namespace engines share the exact same canonical domain layer and bidirectional mutation pipeline.

---

## 5. `crates/mdbase-9p` (CLI Binary)

Provides `connect`, `pair-direct`, `collections`, `disconnect`, and `serve` (supporting connected collections, `--local-only`, `--remote-only`, `--poll-interval`, `--mock`, `--ramfs`, `--unix`, `--tcp`, `--ws`, and `--stdio`).

---

## 6. Conformance & Workload Simulation

- **Unit & Integration Tests**: `cargo test --workspace` covers wire framing, `false9` union binds / `9p-dotfs`, SDK RPC/auth/reconnect, and `mdbase-vfs` semantics (`DMTMP`, Wanix 2-phase writes, rejection rollback, live sync, Slice 2 hooks).
- **Seeded Differential & Workload Simulator ([`workload_sim_tests.rs`](crates/mdbase-vfs/tests/workload_sim_tests.rs))**:
  - Deterministic `SplitMix64` simulation running `fsx`-style sparse/overlapping 9P2000.L wire I/O, truncations, symlinks, cross-dir renames, paginated `readdir`, and `/.fs/{index,events}` audits against `RamFs`.
  - Multi-editor (`DMTMP` swap saves, `O_TRUNC` in-place saves, Wanix 2-phase creates), validation rejection + `/.mdbase/rejected/` recovery, read-only resource checks, Yazi file-manager moves/deletes, and concurrent `MockReplica` external push convergence against `MdbaseVfs`.
- **External Conformance Harnesses**:
  - `progrium/dotfs conform`: validates `index`, `events`, `ctl`, and `stage/` profiles (`read-only cache`, `watchable`, `sync`) against both `--ramfs` and `--mock -aname raw`.
  - `virgil`: stop-and-teach conformance corpus for both `--track=styx` (`9P2000`) and `--track=dotl` (`9P2000.L`).
