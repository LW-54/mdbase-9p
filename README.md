# mdbase-9p

`mdbase-9p` is a `mdbase-connect` client written in pure Rust that serves an mdbase collection as a live 9P (`9P2000.L`) filesystem.

Mount your local, Private (E2E), Cloud copy, or self-hosted mdbase collections directly into Linux (`mount -t 9p`) and work on them with standard Unix tools (`nvim`, `yazi`, `rg`, `mv`, `cat`), while keeping collection semantics, validation, link rewriting (`update_refs`), and sync inside `mdbase-connect`.

## Workspace Structure

- [`crates/mdbase-connect-client`](crates/mdbase-connect-client): Standalone, portable pure-Rust client SDK for `mdbase-connect` (`mdb-cbor/1`, `Noise_IK`, OAuth/PKCE, local daemon IPC, Connect relay, hosted Worker, self-hosted direct, and an in-memory `MockReplica`).
- [`crates/mdbase-vfs`](crates/mdbase-vfs): Protocol-agnostic, OS-agnostic synthetic VFS core (`/raw`, `/ctl`, reactive change-feed cache, `QTTMP` atomic-save staging, and `/ctl/rejected/` recovery).
- [`crates/mdbase-9p-rs9p`](crates/mdbase-9p-rs9p): Thin `9P2000.L` adapter built on `rs9p`.
- [`crates/mdbase-9p`](crates/mdbase-9p): CLI binary (`connect`, `pair-direct`, `collections`, `disconnect`, `serve`).

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for architectural details and progressive roadmap plans.

## Quick Start

### Try immediately in a single `nix run` command (built-in mock collection)

Over a Unix domain socket:

```bash
nix run github:LW-54/mdbase-9p -- serve --mock --unix /tmp/mdbase-9p.sock
```

Mount on Linux (in another shell):

```bash
sudo mkdir -p /mnt/mdbase
sudo mount -t 9p -o version=9p2000.L,trans=unix,uname=$USER,cache=none /tmp/mdbase-9p.sock /mnt/mdbase
```

Or over TCP:

```bash
nix run github:LW-54/mdbase-9p -- serve --mock --tcp 127.0.0.1:5640
sudo mount -t 9p -o version=9p2000.L,trans=tcp,port=5640,uname=$USER,cache=none 127.0.0.1 /mnt/mdbase
```

From a local checkout, replace `github:LW-54/mdbase-9p` with `.` (after staging/committing tracked files for the Nix flake):

```bash
nix run . -- serve --mock --unix /tmp/mdbase-9p.sock
# Or without Nix:
cargo run -p mdbase-9p -- serve --mock --unix /tmp/mdbase-9p.sock
```

### Test shell with `mdbase-9p` + `yazi` (one command)

Enter a lightweight Nix shell containing `mdbase-9p`, `yazi`, `jq`, `rg`, `fd`, and mount helpers (`mdbase-mount`, `mdbase-umount`, `mdbase-status`, `mdbase-events`, `mdbase-logs`):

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

# Stream live change events, inspect sync/cache status, or watch logs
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

# 3. Serve the collection over 9P2000.L (collection alias can be omitted if only one grant is stored;
#    use `--local-only` for local mdbn-daemon IPC or `--remote-only` for Connect relay/cloud copy)
nix run github:LW-54/mdbase-9p -- serve notes --unix /tmp/mdbase-notes.sock

# 4. Mount on Linux (in another shell)
sudo mkdir -p /mnt/mdbase
sudo mount -t 9p -o version=9p2000.L,trans=unix,cache=none /tmp/mdbase-notes.sock /mnt/mdbase
```

## Development Environment

This repository follows the [`LW-54/rust-env`](https://github.com/LW-54/rust-env) Nix (`flake.nix` + `devenv.nix`) and strict Clippy conventions:

- Enter the dev shell via `direnv allow` (see [`.envrc`](.envrc)), `devenv shell`, or `nix develop --impure` for Rust stable (`rustc`, `cargo`, `clippy`, `rustfmt`, `rust-analyzer`), `bacon`, `cargo-expand`, `cargo-nextest`, `cargo-deny`, `taplo`, `nixd`, `nixfmt`, and pre-commit hooks (`rustfmt`, `clippy`, `taplo`, `nixfmt`, `trim-trailing-whitespace`).
- Workspace Clippy lints are configured in [`Cargo.toml`](Cargo.toml) (`[workspace.lints.clippy]`: `pedantic`, `nursery`, `unwrap_used`, `expect_used`, `indexing_slicing`, `arithmetic_side_effects`, `as_conversions`, `panic`, etc.) with test relaxations in [`.clippy.toml`](.clippy.toml).

## Current Core Namespace

- `/raw/` — 1:1 read/write passthrough of records (`.md`), resources (`mdbase.yaml`, `_types/`, `_contracts/`), and binary files, backed by an in-memory content cache (markdown docs, collection resources, and a 64 MiB LRU binary cache kept fresh via live `changes` pushes) for zero-RPC reads, plus cross-folder `mv` with automatic link updates and editor atomic-save temp files (`*.swp`, `*~`, `4913`).
- `/ctl/events` — blocking Plan 9-style NDJSON stream emitting live change events (`kind`, `path`, `entity`, `revision`, `source`, `view_gen`) as soon as remote or local mutations land (cancellable via 9P `TFlush`, never blocking concurrent filesystem operations).
- `/ctl/status` — live JSON session, sync, and cache (including content cache hits/misses/bytes) metrics.
- `/ctl/errors` — diagnostic log of rejected mutations and transport errors.
- `/ctl/refresh` — write anything to trigger a full collection cache resync.
- `/ctl/rejected/` — preserved buffers from writes rejected by validation or CAS conflicts.
