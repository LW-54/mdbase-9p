//! Error types and Plan 9 / POSIX errno mappings for `mdbase-vfs`.

use mdbase_connect_client::MdbaseError;
use thiserror::Error;

/// Result type used throughout `mdbase-vfs`.
pub type VfsResult<T> = Result<T, VfsError>;

/// Errors produced by collection state, raw/projection views, and replica sync.
#[derive(Debug, Error)]
pub enum VfsError {
    /// Invalid VFS or collection path.
    #[error("invalid path: {0}")]
    InvalidPath(String),

    /// Requested path, record, or file does not exist.
    #[error("not found: {0}")]
    NotFound(String),

    /// Target path already exists.
    #[error("already exists: {0}")]
    AlreadyExists(String),

    /// Expected a file, found a directory.
    #[error("is a directory: {0}")]
    IsDirectory(String),

    /// Expected a directory, found a file.
    #[error("not a directory: {0}")]
    NotDirectory(String),

    /// Directory cannot be removed while it still has children.
    #[error("directory not empty: {0}")]
    DirectoryNotEmpty(String),

    /// Attempted to modify a read-only namespace, resource, or control file.
    #[error("read-only target: {0}")]
    ReadOnly(String),

    /// Operation is not permitted.
    #[error("permission denied: {0}")]
    PermissionDenied(String),

    /// Invalid arguments, command syntax, or payload format.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// File content is required to be valid UTF-8 (for example Markdown records or YAML).
    #[error("content is not valid UTF-8")]
    InvalidUtf8,

    /// Cross-mount or cross-namespace rename is not supported.
    #[error("cross-device rename not supported")]
    CrossDevice,

    /// Optimistic concurrency or base revision check failed.
    #[error("conflict: {0}")]
    Conflict(String),

    /// Remote replica or validation rejected the write.
    #[error("rejected ({code}): {message}")]
    Rejected {
        /// Structured mdbase error code.
        code: String,
        /// Human-readable error message.
        message: String,
    },

    /// Operation temporarily unavailable or requires retry.
    #[error("temporarily unavailable: {0}")]
    Again(String),

    /// Underlying `false9` VFS error.
    #[error(transparent)]
    Vfs(#[from] false9::Error),

    /// Underlying `mdbase-connect-client` error.
    #[error(transparent)]
    Client(#[from] MdbaseError),
}

impl VfsError {
    /// Convert any `mdbase-connect-client` error or replica `Problem` into a `VfsError`.
    #[must_use]
    pub fn from_client(err: MdbaseError) -> Self {
        if let Some(problem) = err.problem() {
            return Self::from_problem(&problem.code, &problem.message);
        }
        match err {
            MdbaseError::Closed | MdbaseError::Timeout => Self::Again(err.to_string()),
            MdbaseError::InvalidArgument(msg) => Self::InvalidInput(msg),
            other => Self::Client(other),
        }
    }

    /// Map a replica `Problem` code and message into a [`VfsError`].
    #[must_use]
    pub fn from_problem(code: &str, message: &str) -> Self {
        match code {
            "not_found" | "record_not_found" | "file_not_found" | "resource_not_found" => {
                Self::NotFound(message.to_owned())
            }
            "conflict" | "revision_mismatch" => Self::Conflict(message.to_owned()),
            "forbidden" | "unauthorized" | "read_only" => {
                Self::PermissionDenied(message.to_owned())
            }
            _ => Self::Rejected {
                code: code.to_owned(),
                message: message.to_owned(),
            },
        }
    }
}

impl From<VfsError> for false9::Error {
    fn from(err: VfsError) -> Self {
        match err {
            VfsError::Vfs(inner) => inner,
            VfsError::InvalidPath(msg) | VfsError::InvalidInput(msg) | VfsError::Conflict(msg) => {
                Self::invalid(msg)
            }
            VfsError::InvalidUtf8 => Self::invalid("content is not valid UTF-8"),
            VfsError::NotFound(msg) => Self::not_found(msg),
            VfsError::AlreadyExists(msg) => Self::exists(msg),
            VfsError::IsDirectory(msg) => Self::is_dir(msg),
            VfsError::NotDirectory(msg) => Self::not_dir(msg),
            VfsError::DirectoryNotEmpty(msg) => Self::not_empty(msg),
            VfsError::ReadOnly(msg) => Self::read_only(msg),
            VfsError::PermissionDenied(msg) => Self::perm(msg),
            VfsError::CrossDevice => Self::cross_dev(),
            VfsError::Rejected { code, message } => Self::invalid(format!("{code}: {message}")),
            VfsError::Again(msg) => Self::again(msg),
            VfsError::Client(inner) => match VfsError::from_client(inner) {
                VfsError::Client(unmapped) => Self::io(unmapped.to_string()),
                mapped => Self::from(mapped),
            },
        }
    }
}
