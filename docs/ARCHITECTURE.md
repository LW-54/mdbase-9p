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
                │      mdbase-9p       │  CLI (connect, pair-direct, init, serve, ...)
                └──────────┬───────────┘
                           │
         ┌─────────────────┴─────────────────┐
         ▼                                   ▼
┌─────────────────────┐             ┌─────────────────────┐
│     false9-9p       │             │     mdbase-vfs      │  /srv/{mdbase,structex,
│ Dual 9P2000/9P2000L │             │ Plan 9 Composition  │  query,views}, _9p/*,
│ Unix/TCP/WS/Stdio   │             │ CollectionStore     │  @sx/@q, DMTMP, tx
│ + Proxy9pService    │             └──────────┬──────────┘
└──────────┬──────────┘                        │
           ▼                                   ▼
┌─────────────────────┐             ┌─────────────────────┐
│       false9        │             │mdbase-connect-client│  Standalone Rust SDK
│ Service/Fid, Union, │             │ (zero-I/O core +    │  (Noise_IK + mdb-cbor)
│ Namespace/ns_script,│             │  IPC/WS/OAuth/Mock) │
│ SpanProgram, dotfs  │             └──────────┬──────────┘
└─────────────────────┘                        │
                                      mdbn-core / wire / noise
```

---

## 1. `crates/false9` (Portable Synthetic-FS Core)

Pure async Rust VFS core with **zero** `mdbase`, **zero** `rs9p`, **zero** `nix`/`libc`, and **zero** `std::fs` dependencies:

- **Plan 9 `Service` & `Fid` Capability Primitives**:
  - `Fid` models Plan 9 channels directly (`walk`, `clone_fid`, `open`, `create`, `read`, `write`, `clunk`, `remove`, `stat`, `wstat`, `readdir`, `fsync`) plus `9P2000.L` wide operations (`mkdir`, `symlink`, `readlink`, `unlink_at`, `rename_at`) and `statfs`.
  - Methods take `&self` with interior async locking so concurrent `Tread` streams and `Tflush` cancellations never hold table locks across `.await` points.
- **Plan 9 Union `Namespace`, `UnionService`, and `ns_script`**:
  - Mounts arbitrary `Arc<dyn Service>` layers via `bind(path, svc, BindOptions)` supporting `BindMode::{Replace, Before, After}`, walk-only hidden mounts (`bind_hidden`, e.g. `/.fs`), named attach roots (`aname="raw"`, `aname="inline"`), `UnionService` + atomic `UnionDotFsBackend` snapshots, live handle retention after `unmount`, and `/srv` + `/ns` + `/ctl` runtime `namespace(6)` evaluation (including `. <path>` imports).
  - Handles transparent `..` traversal back out across sub-mount boundaries (`MountedSubtreeFid`) and cross-layer `rename_at` unwrapping.
- **Pike Structural-Regex + Inline Span Engine (`structex`)**:
  - `SpanProgram`, `parse_structex`, `project_inline`, `project_subfiles`, and `invert_inline_edit` compile structural patterns and bidirectional span holes with code-fence/inline-code protection, `\<` escaping, and safe boundary edits.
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

Replaces `rs9p` with a `#![forbid(unsafe_code)]`, runtime-modular codec, server session engine, and `Proxy9pService` / `Proxy9pDialer`:

- **Per-connection dialect negotiation (`Tversion`)**:
  - `"9P2000.L"`: `Tlopen`, `Tlcreate`, `Tgetattr`, `Tsetattr`, `Treaddir`, `Trename`, `Trenameat`, `Tunlinkat`, `Tmkdir`, `Tsymlink`, `Treadlink`, `Tfsync`, `Tstatfs`, `Rlerror`.
  - `"9P2000"`: `Topen`, `Tcreate`, `Tstat`, `Twstat`, `Tremove`, directory `Tread` packing Plan 9 `stat[n]` records, canonical Linux/Plan 9 `Rerror` strings.
  - Enforces `NOTAG` rules, `Tversion` session reset/fid cleanup, `msize` frame bounds, raw-byte non-UTF-8 path preservation (for `9p-dotfs` byte-class escaping), and `Tflush` task cancellation without post-`Rflush` tag races.
- **Transports & Client Proxy**: Unix sockets (`serve_unix`), TCP (`serve_tcp`), WebSocket binary 9P frames (`serve_ws` for Wanix / browsers / Tailscale), stdin/stdout (`serve_stdio`), and outbound `Proxy9pDialer` for `/srv/<name>` external 9P mounts.

---

## 3. `crates/mdbase-connect-client` (Standalone Rust SDK)

Self-contained `mdbase-connect` protocol client (`replica-client-api.md`, `mdb-cbor/1`, `Noise_IK_25519_ChaChaPoly_SHA256`):

- **Zero-I/O core (`--no-default-features`)**: `MessageCarrier`, `FrameChannel`, `CollectionClient` multiplexed RPC actor with `cancel` on timeout/drop, push routing, P-256/RFC 8785 auth crypto, and `MockReplica`. Directly portable to `wasm32` or FFI.
- **OS transports**: `native-ipc` (`replica.sock` + pinned `daemon.json`), `ws-relay` (Connect relay, hosted Worker, self-hosted `pair-direct`), and `native-oauth` (RFC 8252 loopback OAuth + PKCE).

---

## 4. `crates/mdbase-vfs` (Domain VFS & Plan 9 Service Primitives)

Pure async Rust collection semantics on top of `false9`, `mdbn-core`, and `mdbase-connect-client`:

- **`CollectionStore`**:
  - Embeds `mdbn_core::state::MemState` and compiles live `Catalog` schemas directly from hydrated resources (`mdbase.yaml`, `_types/*`, `_contracts/*`).
  - Maintains `RawEntry` metadata, `9p-dotfs` versions aligned with `EventLog` sequences, bounded 64 MiB LRU `BlobCache` & `content_by_b3` caches, atomic `dotfs_snapshot_facet`, and dual `EventLog`s (`/raw/.fs/events` and root `/.fs/events`).
  - Handles local-echo reconciliation (`RemoteRefresh::Unchanged` + `coalesce_changes_by_path`) and clean rollback of `pending_truncates` / `pending_empty_creates` if a write fails remote validation.
- **Four Orthogonal `/srv/*` Services**:
  - **`/srv/mdbase` (`MdbaseService`)**: 1:1 `records/{source,body,frontmatter,id}`, `resources`, `files`, `catalog/`, atomic `tx/clone`, `status`, `ctl`, `errors`, `rejected/` (zero-data-loss preserved write buffers), and `holds/`.
  - **`/srv/structex` (`StructexService`)**: Bidirectional Pike structex + native CEL span transducer (`@over`, `@rule`, `@inline`, `@@`) with atomic multi-record writeback and own `/.fs/`.
  - **`/srv/query` (`QueryService`)**: Spec 11 walk combinators (`@over`, `@type`, `@where`, `@in`, `@tagged`, `@links-to`, `@linked-from`, `@group`, `@order`, `@limit`, `@offset`, `@cols`, `@@`), invertible grouped `mv`/`mkdir`/`create`, and editable `@table.md`.
  - **`/srv/views` (`ViewsService`)**: Saved `.base` and `mdbase.view` execution into grouped directories, `@table.md`, and `@results.json`.
- **Walk-Only `@sx`/`@q` Portals & Starter `_9p/*`**: `PortalHub` / `PortalRouter` attach `@sx` and `@q` combinators to any collection directory without polluting `readdir`, and starter `_9p/{namespace,ns/raw,ns/inline,sx/inline.sx}` scripts compose `/raw`, `/inline`, `/q`, `/views`, and `/n/mdbase` over `/srv/*`.

---

## 5. `crates/mdbase-9p` (CLI Binary)

Provides `connect`, `pair-direct`, `init`, `collections`, `disconnect`, and `serve` (supporting connected collections, `--init-9p`, `--namespace <path>`, `--srv <name=addr>`, `--local-only`, `--remote-only`, `--poll-interval`, `--mock`, `--ramfs`, `--unix`, `--tcp`, `--ws`, and `--stdio`).

---

## 6. Conformance & Workload Simulation

- **Unit & Integration Tests**: `cargo test --workspace` covers wire framing, `false9` union binds / `namespace(6)` / `structex` / `9p-dotfs`, `Proxy9pService`, SDK RPC/auth/reconnect, and `mdbase-vfs` semantics (`DMTMP`, Wanix 2-phase writes, rejection rollback, live sync, `/srv/{structex,query,views}`, `@sx`/`@q` portals, and `_9p/*` starter scripts).
- **Seeded Differential & Workload Simulator ([`workload_sim_tests.rs`](crates/mdbase-vfs/tests/workload_sim_tests.rs))**:
  - Deterministic `SplitMix64` simulation running `fsx`-style sparse/overlapping 9P2000.L wire I/O, truncations, symlinks, cross-dir renames, paginated `readdir`, and `/.fs/{index,events}` audits against `RamFs`.
  - Multi-editor (`DMTMP` swap saves, `O_TRUNC` in-place saves, Wanix 2-phase creates), validation rejection + `/n/mdbase/rejected/` recovery, read-only resource checks, Yazi file-manager moves/deletes, and concurrent `MockReplica` external push convergence against `MdbaseVfs`.
- **External Conformance Harnesses**:
  - `progrium/dotfs conform`: validates `index`, `events`, `ctl`, and `stage/` profiles (`read-only cache`, `watchable`, `sync`) against both `--ramfs` and `--mock -aname raw` (`55 passed, 0 failed, 3 skipped`).
  - `virgil`: stop-and-teach conformance corpus for both `--track=styx` (`9P2000`) and `--track=dotl` (`9P2000.L`).
