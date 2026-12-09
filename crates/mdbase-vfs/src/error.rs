use thiserror::Error;

/// Protocol-agnostic VFS error mapped cleanly to 9P2000.L errnos, 9P2000 strings, or FUSE/FileProvider errors.
#[derive(Debug, Clone, Error)]
pub enum VfsError {
    #[error("not found")]
    NotFound,

    #[error("already exists")]
    AlreadyExists,

    #[error("is a directory")]
    IsDir,

    #[error("not a directory")]
    NotDir,

    #[error("directory not empty")]
    NotEmpty,

    #[error("permission denied: {0}")]
    PermissionDenied(String),

    #[error("read-only filesystem or entry")]
    ReadOnly,

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("validation failed: {0}")]
    ValidationFailed(String),

    #[error("resource busy")]
    Busy,

    #[error("temporarily unavailable: {0}")]
    Unavailable(String),

    #[error("operation not supported")]
    Unsupported,

    #[error("i/o error: {0}")]
    Io(String),
}

pub type Result<T> = std::result::Result<T, VfsError>;
