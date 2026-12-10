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
pub mod ns_script;
pub mod service;
pub mod structex;
pub mod types;
pub mod union;

pub use dotfs::{
    DotFsBackend, DotFsCaps, DotFsService, EventLog, StageStore, UnionDotFsBackend,
    UnionLayerBackend,
};
pub use error::{Errno, Error, Result};
pub use mem::{MemService, RamFs};
pub use namespace::{BindMode, BindOptions, MountInfo, Namespace};
pub use ns_script::{
    NamespaceFallback, NsCtlService, SrvDialer, SrvEntry, SrvRegistry, eval_namespace_script,
};
pub use service::{Fid, Service, SubtreeService, validate_open_dir, walk_steps};
pub use structex::{
    AlignedEdit, HoleEval, HoleEvaluator, HoleUpdate, ProjectedDocument, ProjectedSegment,
    SpanProgram, SpanReplace, SubfileSlice, invert_inline_edit, parse_structex, project_inline,
    project_subfiles,
};
pub use types::{
    DMAPPEND, DMDIR, DMEXCL, DMMOUNT, DMSYMLINK, DMTMP, OpenAccess, OpenFlags, QType, Qid, S_IFDIR,
    S_IFLNK, S_IFMT, S_IFREG, Stat, StatChanges, StatFs, TimeChange, bytes_to_f9str,
    f9str_to_bytes, is_valid_component, qid_path,
};
pub use union::{UnionLayer, UnionService};
