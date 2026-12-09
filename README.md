# mdbase-9p

`mdbase-9p` turns any [`mdbase-connect`](https://github.com/mdbase-dev/mdbase-connect) collection (local daemon, remote Connect relay, hosted cloud copy, or self-hosted direct endpoint) into a pure-Rust, dual **`9P2000` + `9P2000.L` + `9p-dotfs`** synthetic filesystem built on the **`false9` (`⊥9`)** core.

Mount your collections directly into Linux (`mount -t 9p`), connect from Plan 9 / `9pfuse` (`9P2000`), stream over WebSocket into **Wanix** / `p9kit` / browsers (`--ws`), or embed over stdio (`--stdio`) while keeping schema validation, backlinks, link updates (`update_refs`), and remote sync inside `mdbase-connect`.

## Workspace Structure

Five decoupled, `#![forbid(unsafe_code)]` Rust Edition 2024 crates with acyclic boundaries:

- [`crates/false9`](crates/false9): Portable capability-based synthetic filesystem core (`Service` and `Fid` traits modeled directly on Plan 9 `intro(5)` + `9P2000.L` wide ops), Plan 9 union `Namespace` bind table (`Replace`/`Before`/`After`, walk-only hidden mounts, `aname` routing), sparse-page `RamFs` (up to 16 GiB sparse files), and complete [`9p-dotfs`](https://progrium.xyz/docs/proposals/9p-dotfs/) extension server (`index`, `events`, `ctl`, `stage/`). Zero `mdbase`, `rs9p`, or OS dependencies.
- [`crates/false9-9p`](crates/false9-9p): Pure-Rust, zero-`unsafe` dual `9P2000` + `9P2000.L` wire codec and lock-free `Tflush`-cancellable session engine over `--unix`, `--tcp`, `--ws` (WebSocket binary frames), `--stdio`, and arbitrary async streams.
- [`crates/mdbase-connect-client`](crates/mdbase-connect-client): Standalone, portable pure-Rust client SDK for `mdbase-connect` (`mdb-cbor/1`, `Noise_IK`, OAuth/PKCE, local daemon IPC, Connect relay, hosted Worker, self-hosted direct, and an in-memory `MockReplica`; zero-I/O core under `--no-default-features`).
- [`crates/mdbase-vfs`](crates/mdbase-vfs): Domain-specific collection VFS embedding `mdbn_core::state::MemState` + `Catalog`, 64 MiB bounded LRU `BlobCache`, `/raw` (plus `aname="raw"`), `/.fs`, `/.mdbase`, `DMTMP` atomic-save staging, Wanix two-phase empty-create & truncate staging, validation rejection rollback & preservation, and format-agnostic Slice 2 `ProjectionHost` / `MutationIntent` primitives.
- [`crates/mdbase-9p`](crates/mdbase-9p): Thin CLI binary (`connect`, `pair-direct`, `collections`, `disconnect`, `serve`).

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the complete architecture and roadmap.

## Quick Start

### Try immediately in a single `nix run` command

Over a Unix domain socket with the built-in mock collection:

```bash
nix run github:LW-54/mdbase-9p -- serve --mock --unix /tmp/mdbase-9p.sock
```

Mount on Linux (in another shell):

```bash
sudo mkdir -p /mnt/mdbase
sudo mount -t 9p -o version=9p2000.L,trans=unix,uname=$USER,cache=none /tmp/mdbase-9p.sock /mnt/mdbase
```

Other transport and source modes:

```bash
# TCP listener (mock collection or standalone sparse-page RamFs)
nix run github:LW-54/mdbase-9p -- serve --mock --tcp 127.0.0.1:5640
nix run github:LW-54/mdbase-9p -- serve --ramfs --tcp 127.0.0.1:5640
sudo mount -t 9p -o version=9p2000.L,trans=tcp,port=5640,uname=$USER,cache=none 127.0.0.1 /mnt/mdbase

# WebSocket binary 9P listener (for Wanix p9kit / browser imports)
nix run github:LW-54/mdbase-9p -- serve --mock --ws 127.0.0.1:5641

# Stdio 9P transport (logs strictly on stderr)
nix run github:LW-54/mdbase-9p -- serve --ramfs --stdio
```

From a local checkout, replace `github:LW-54/mdbase-9p` with `.` (or use `cargo run -p mdbase-9p -- ...`):

```bash
cargo run -p mdbase-9p -- serve --mock --unix /tmp/mdbase-9p.sock
```

### Test shell with `mdbase-9p` + `yazi` (one command)

Enter a lightweight Nix shell containing `mdbase-9p`, `yazi`, `jq`, `rg`, `fd`, `file`, and mount helpers (`mdbase-mount`, `mdbase-umount`, `mdbase-status`, `mdbase-events`, `mdbase-logs`):

```bash
nix develop github:LW-54/mdbase-9p#test
```

Inside the shell:

```bash
# Connect your collection once (skip if already connected)
mdbase-9p connect --alias notes

# Serve + mount in one command (default mountpoint: /tmp/mdbase-mnt)
mdbase-mount notes            # or: mdbase-mount --mock

# Browse, edit, create, rename, and delete notes live in yazi
yazi /tmp/mdbase-mnt/raw

# Stream live 9p-dotfs events, inspect status/diagnostics, or watch logs
mdbase-events
mdbase-status
mdbase-logs

# Cleanly unmount and stop mdbase-9p
mdbase-umount
```

### Connect to a real `mdbase-connect` collection (manual)

```bash
# 1. Authorize a collection via mdbase Connect (opens browser, or pass --headless on SSH/servers)
nix run github:LW-54/mdbase-9p -- connect --alias notes
# Note: for Private (E2E) collections, approve `mdbase-9p` in the mdbase desktop app if prompted.

# Or pair directly with a self-hosted mdbase replica (`mdbase pair-app` / `mdbase self-host`)
# (`--origin` must match an origin allowed by your self-hosted daemon)
nix run github:LW-54/mdbase-9p -- pair-direct wss://127.0.0.1:15917 12345678 --origin https://mdbase.dev --alias notes

# 2. List configured collections
nix run github:LW-54/mdbase-9p -- collections

# 3. Serve the collection (collection alias can be omitted if only one grant is stored;
#    use `--local-only` for local mdbn-daemon IPC or `--remote-only` for Connect relay/cloud copy)
nix run github:LW-54/mdbase-9p -- serve notes --unix /tmp/mdbase-notes.sock

# 4. Mount on Linux (in another shell)
sudo mkdir -p /mnt/mdbase
sudo mount -t 9p -o version=9p2000.L,trans=unix,cache=none /tmp/mdbase-notes.sock /mnt/mdbase
```

## Namespace Layout

- `/raw/` (also directly attachable via `aname="raw"`): 1:1 read/write projection of records (`.md`, `.base`), read-only schema/config resources (`mdbase.yaml`, `_types/`, `_contracts/`), and binary files, backed by an in-memory cache (64 MiB bounded LRU blob cache + live `changes` pushes), cross-folder `mv`, editor `DMTMP` swap/temp staging (`*.swp`, `*~`, `4913`), Wanix two-phase creates, and transactional validation rollback.
- `/raw/.fs/`: Full Sync-profile `9p-dotfs` control plane (`DotFsCaps::full_sync()`) exposing `index` (plain + zstd), `events` (`since`, `path`, `coalesce`, `Tflush`-cancellable reads), `ctl` (`caps`, `hello`, `stat`, `mkdir`, `rm`, `rmtree`, `mv`, `cp`, `flags`, CAS `base`/`tobase`), and `stage/` (resumable staged commits + `commit-hash`).
- `/.fs/`: Walk-only root `9p-dotfs` Watchable Read-Only plane (`DotFsCaps::watchable_readonly()`) unifying `/raw/...` (and upcoming Slice 2 synthetic projections) under one root `index`, `events`, and `ctl`.
- `/.mdbase/`: Walk-only collection diagnostics & control plane:
  - `/.mdbase/status`: JSON session, sync, and cache metrics.
  - `/.mdbase/ctl`: imperative control commands (`sync`, `hydrate`, `reconnect`, `clear-errors`, `clear-rejected`, `release-holds`).
  - `/.mdbase/errors`: diagnostic ring log of rejected mutations and transport errors.
  - `/.mdbase/rejected/`: preserved unsaved buffers when remote schema/validation/conflict rejects a write (unlinking dismisses the recovery buffer).
  - `/.mdbase/holds/`: active remote conflict hold records.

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
- Multi-editor (`DMTMP` Vim swaps, `O_TRUNC` Helix/VS Code saves, Wanix two-phase creates), `/.mdbase/rejected/` rollback recovery, Yazi file-manager moves/deletes, and concurrent `MockReplica` live-sync push simulation against `MdbaseVfs`.

External protocol conformance harnesses also validate the server:
- [`progrium/dotfs`](https://progrium.xyz/docs/proposals/9p-dotfs/) conformance (`dotfs conform`) against both `--ramfs` and `--mock -aname raw` (`read-only cache`, `watchable`, `sync` profiles).
- Virgil (`--track=styx` `9P2000` and `--track=dotl` `9P2000.L`) protocol conformance suites against `stdio://mdbase-9p?args=serve%20--ramfs%20--stdio`.
