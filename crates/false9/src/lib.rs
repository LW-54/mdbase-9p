#![forbid(unsafe_code)]

//! `false9` (`⊥9`): portable Plan 9 synthetic-filesystem core, union `bind` mount table,
//! in-memory `RamFs`, and built-in `9p-dotfs` (`/.fs/`) engine.
//!
//! Contains zero OS socket, `nix`, `libc`, `std::fs`, or 9P wire dependencies so services
//! run identically over `9P2000`, `9P2000.L`, WebSocket-9P (Wanix/browser), FUSE, NFS, or WASM.

pub mod dotfs;
pub mod error;
pub mod mem;
pub mod namespace;
pub mod service;
pub mod types;

pub use dotfs::{DotFsBackend, DotFsCaps, DotFsService, EventLog, StageStore};
pub use error::{Errno, Error, Result};
pub use mem::{MemService, RamFs};
pub use namespace::{BindMode, BindOptions, Namespace};
pub use service::{Fid, Service, validate_open_dir, walk_steps};
pub use types::{
    DMAPPEND, DMDIR, DMEXCL, DMMOUNT, DMSYMLINK, DMTMP, OpenAccess, OpenFlags, QType, Qid, S_IFDIR,
    S_IFLNK, S_IFMT, S_IFREG, Stat, StatChanges, StatFs, TimeChange, bytes_to_f9str,
    f9str_to_bytes, is_valid_component, qid_path,
};
