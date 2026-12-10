# mdbase-9p

`mdbase-9p` turns any [`mdbase-connect`](https://github.com/mdbase-dev/mdbase-connect) collection (local daemon, remote Connect relay, hosted cloud copy, or self-hosted direct endpoint) into a pure-Rust, dual **`9P2000` + `9P2000.L` + `9p-dotfs`** synthetic filesystem built on the **`false9` (`⊥9`)** core.

Mount your collections directly into Linux (`mount -t 9p`), connect from Plan 9 / `9pfuse` (`9P2000`), stream over WebSocket into **Wanix** / `p9kit` / browsers (`--ws`), or embed over stdio (`--stdio`) while keeping schema validation, backlinks, link updates (`update_refs`), and remote sync inside `mdbase-connect`.

## Workspace Structure

Five decoupled, `#![forbid(unsafe_code)]` Rust Edition 2024 crates with acyclic boundaries:

- [`crates/false9`](crates/false9): Portable capability-based synthetic filesystem core (`Service` and `Fid` traits modeled directly on Plan 9 `intro(5)` + `9P2000.L` wide ops), Plan 9 union `Namespace` (`Replace`/`Before`/`After`, `aname` routing, `bind_hidden`, `UnionService`), `SrvRegistry` / `NsCtlService` / `namespace(6)` loader (`/srv`, `/ns`, `/ctl`, `.` script imports), `SpanProgram` Pike structural-regex + inline CEL transducer, sparse-page `RamFs` (up to 16 GiB sparse files), and complete [`9p-dotfs`](https://progrium.xyz/docs/proposals/9p-dotfs/) extension server (`index`, `events`, `ctl`, `stage/`). Zero `mdbase`, `rs9p`, or OS dependencies.
- [`crates/false9-9p`](crates/false9-9p): Pure-Rust, zero-`unsafe` dual `9P2000` + `9P2000.L` wire codec, lock-free `Tflush`-cancellable session engine (`--unix`, `--tcp`, `--ws`, `--stdio`), and `Proxy9pService` / `Proxy9pDialer` for dialing external 9P services into `/srv/<name>`.
- [`crates/mdbase-connect-client`](crates/mdbase-connect-client): Standalone, portable pure-Rust client SDK for `mdbase-connect` (`mdb-cbor/1`, `Noise_IK`, OAuth/PKCE, local daemon IPC, Connect relay, hosted Worker, self-hosted direct, and an in-memory `MockReplica`; zero-I/O core under `--no-default-features`).
- [`crates/mdbase-vfs`](crates/mdbase-vfs): Pure Plan 9 domain VFS assembling `mdbn_core::state::MemState` + `Catalog`, 64 MiB bounded LRU `BlobCache`, four orthogonal `/srv/{mdbase,structex,query,views}` primitives, starter `_9p/*` `namespace(6)` composition (`/raw`, `/inline`, `/q`, `/views`, `/n/mdbase`), walk-only `@sx` & `@q` portals (`PortalHub`), `DMTMP` swap staging, Wanix two-phase staging, and transactional rejection recovery (`/n/mdbase/rejected/`).
- [`crates/mdbase-9p`](crates/mdbase-9p): Thin CLI binary (`connect`, `pair-direct`, `init`, `collections`, `disconnect`, `serve`).

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the complete architecture and roadmap.

## Quick Start

### Try immediately in a single `nix run` command

Over a Unix domain socket with the built-in mock collection:

```bash
nix run github:LW-54/mdbase-9p --refresh -- serve --mock --unix /tmp/mdbase-9p.sock
```

Mount on Linux (in another shell):

```bash
sudo mkdir -p /mnt/mdbase
sudo mount -t 9p -o version=9p2000.L,trans=unix,uname=$USER,cache=none /tmp/mdbase-9p.sock /mnt/mdbase
```

Other transport and source modes:

```bash
# TCP listener (mock collection or standalone sparse-page RamFs)
nix run github:LW-54/mdbase-9p --refresh -- serve --mock --tcp 127.0.0.1:5640
nix run github:LW-54/mdbase-9p --refresh -- serve --ramfs --tcp 127.0.0.1:5640
sudo mount -t 9p -o version=9p2000.L,trans=tcp,port=5640,uname=$USER,cache=none 127.0.0.1 /mnt/mdbase

# WebSocket binary 9P listener (for Wanix p9kit / browser imports)
nix run github:LW-54/mdbase-9p --refresh -- serve --mock --ws 127.0.0.1:5641

# Stdio 9P transport (logs strictly on stderr)
nix run github:LW-54/mdbase-9p --refresh -- serve --ramfs --stdio

# Seed editable _9p/* files, override namespace(6), or dial external 9P services into /srv
nix run github:LW-54/mdbase-9p --refresh -- init notes
nix run github:LW-54/mdbase-9p --refresh -- serve notes --init-9p --srv ext=unix:/tmp/other.sock --namespace ./custom.namespace
```

From a local checkout, replace `github:LW-54/mdbase-9p --refresh` with `.` (or use `cargo run -p mdbase-9p -- ...`):

```bash
cargo run -p mdbase-9p -- serve --mock --unix /tmp/mdbase-9p.sock
```

### Test shell with `mdbase-9p` + `yazi` (one command)

Enter a lightweight Nix shell containing `mdbase-9p`, `yazi`, `jq`, `rg`, `fd`, `file`, and mount helpers (`mdbase-mount`, `mdbase-umount`, `mdbase-status`, `mdbase-events`, `mdbase-logs`):

```bash
nix develop github:LW-54/mdbase-9p#test --refresh
```

Inside the shell:

```bash
# Connect your collection once (add --init-9p to seed editable _9p/* starter files)
mdbase-9p connect --alias notes --init-9p

# Or seed _9p/* into an already-connected collection:
mdbase-9p init notes

# Serve + mount in one command (default mountpoint: /tmp/mdbase-mnt)
mdbase-mount notes            # or: mdbase-mount --init-9p notes, or: mdbase-mount --mock

# Browse /raw, /inline, /q, /views, /n/mdbase, /srv, /ns in yazi
yazi /tmp/mdbase-mnt
yazi /tmp/mdbase-mnt/inline   # body-only seamless notes with editable <{ ... }> CEL spans

# Stream live 9p-dotfs events, inspect /ns + /n/mdbase diagnostics, or watch logs
mdbase-events
mdbase-status
mdbase-logs

# Cleanly unmount and stop mdbase-9p
mdbase-umount
```

### Connect to a real `mdbase-connect` collection (manual)

```bash
# 1. Authorize a collection via mdbase Connect (opens browser, or pass --headless on SSH/servers)
nix run github:LW-54/mdbase-9p --refresh -- connect --alias notes --init-9p
# Note: for Private (E2E) collections, approve `mdbase-9p` in the mdbase desktop app if prompted.

# Or pair directly with a self-hosted mdbase replica (`mdbase pair-app` / `mdbase self-host`)
# (`--origin` must match an origin allowed by your self-hosted daemon)
nix run github:LW-54/mdbase-9p --refresh -- pair-direct wss://127.0.0.1:15917 12345678 --origin https://mdbase.dev --alias notes

# 2. List configured collections
nix run github:LW-54/mdbase-9p --refresh -- collections

# 3. Serve the collection (collection alias can be omitted if only one grant is stored;
#    use `--local-only` for local mdbn-daemon IPC or `--remote-only` for Connect relay/cloud copy)
nix run github:LW-54/mdbase-9p --refresh -- serve notes --unix /tmp/mdbase-notes.sock

# 4. Mount on Linux (in another shell)
sudo mkdir -p /mnt/mdbase
sudo mount -t 9p -o version=9p2000.L,trans=unix,cache=none /tmp/mdbase-notes.sock /mnt/mdbase
```

## Namespace Layout

All top-level views are composed by Plan 9 `namespace(6)` scripts (`_9p/namespace` or starter defaults) from four primitive `/srv/*` services — none are special-cased inside the router:

- **`/srv/`**: Service registry exposing `/srv/mdbase`, `/srv/structex`, `/srv/query`, `/srv/views`, plus any external `--srv name=addr` `9P2000.L` services.
- **`/ns` & `/ctl`**: Plan 9 active mount table (`/ns`) and runtime `namespace(6)` control file (`/ctl`: `mount`, `bind`, `unmount`, `. <path>`, `srv`, `clear`). Mounted live handles keep working even after `unmount /n/mdbase`.
- **`/n/mdbase/`** (`mount /srv/mdbase /n/mdbase`): 1:1 primitive collection store (`records/{source,body,frontmatter,id/<uuid>/...}`, `resources`, `files`, `catalog/`, `tx/clone` atomic transactions, `status`, `ctl`, `errors`, `rejected/`, `holds/`).
- **`/raw/`** (composed via `_9p/ns/raw`; also directly attachable via `aname="raw"`): Union of writable `records/source`, read-only `resources` (`mdbase.yaml`, `_types/`, `_contracts/`), and writable `files`, with `/.fs/` (`full_sync`), `DMTMP` swap staging, Wanix two-phase creates, and transactional validation rollback.
- **`/inline/`** (composed via `_9p/ns/inline` + `_9p/sx/inline.sx`; attachable via `aname="inline"`): Body-only seamless Pike structural-regex + CEL span transducer over `/n/mdbase/records/body` substituting `<{ ... }>` (e.g. `<{ status }>` or `<{ ref.asFile().title }>`), with bidirectional multi-record atomic commits and own `/.fs/`.
- **`/q/`** (`bind /srv/query /q`): Spec 11 walk-combinator query engine (`@over`, `@type`, `@where`, `@in`, `@tagged`, `@links-to`, `@linked-from`, `@group`, `@order`, `@limit`, `@offset`, `@cols`, `@@`) with invertible grouped directory `mv`/`mkdir`/`create` and editable `@table.md`.
- **`/views/`** (`bind /srv/views /views`): Live execution of saved `obsidian.base` (`.base`) and `mdbase.view` definitions into grouped directories, `@table.md`, and `@results.json`.
- **Walk-only `@sx` and `@q` portals**: Walk into `<dir>/@sx/...` or `<dir>/@q/...` inside `/raw`, `/inline`, `/q`, or `/views` without exposing them in `readdir`.
- **Hidden `/.fs/`**: Walk-only root `9p-dotfs` Watchable Read-Only plane (`DotFsCaps::watchable_readonly()`) indexing active visible mounts.

## Development & Verification

This repository follows the [`LW-54/rust-env`](https://github.com/LW-54/rust-env) Nix (`flake.nix` + `devenv.nix`) and strict Clippy conventions (`pedantic`, `nursery`, `unwrap_used`, `expect_used`, `indexing_slicing`, `arithmetic_side_effects`, `as_conversions`, `panic`, etc., configured in [`Cargo.toml`](Cargo.toml) and [`.clippy.toml`](.clippy.toml)):

```bash
# Formatting, strict lints (full workspace + no-default-features SDK), and tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p mdbase-connect-client --no-default-features -- -D warnings
cargo test --workspace
```

Beyond unit tests, `crates/mdbase-vfs/tests/workload_sim_tests.rs` runs deterministic seeded `SplitMix64` simulations:
- Differential `9P2000.L` wire `fsx` + `/.fs/{index,events}` simulation against `false9::RamFs`.
- Multi-editor (`DMTMP` swap saves, `O_TRUNC` in-place saves, Wanix two-phase creates), validation rejection + `/n/mdbase/rejected/` rollback recovery, Yazi file-manager moves/deletes, and concurrent `MockReplica` external push convergence against `MdbaseVfs`.

External protocol conformance harnesses also validate the server:
- [`progrium/dotfs`](https://progrium.xyz/docs/proposals/9p-dotfs/) conformance (`dotfs conform`) passes across both `--ramfs` and `--mock -aname raw` (`55 passed, 0 failed, 3 skipped`; `read-only cache`, `watchable`, and `sync` profiles met).
- Virgil (`--track=styx` `9P2000` and `--track=dotl` `9P2000.L`) protocol conformance suites are exercised against `--ramfs` TCP transport.
