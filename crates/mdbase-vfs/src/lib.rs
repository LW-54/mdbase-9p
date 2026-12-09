//! Portable, protocol-agnostic synthetic VFS core for `mdbase-connect` collections.
//!
//! Contains zero 9P wire crate, OS FUSE, `nix`, `libc`, or `std::fs` dependencies so the
//! exact same VFS logic can back `9P2000.L` (`rs9p`), `9P2000` (`ninep`), macOS `FileProvider`,
//! iOS Extensions, Windows `ProjFS`, or WASM frontends.

pub mod cache;
pub mod ctl;
pub mod error;
pub mod namespace;
pub mod qid;
pub mod raw;
pub mod staging;
pub mod types;
pub mod vfs;

pub use cache::{VfsEvent, VfsEventKind};
pub use error::{Result, VfsError};
pub use qid::{Qid, QidKind};
pub use types::{DirEntry, EntryAttr, FsStats, OpenAccess, OpenFlags, SetAttr};
pub use vfs::{MdbaseVfs, VfsHandle};
