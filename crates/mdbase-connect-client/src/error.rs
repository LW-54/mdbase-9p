use std::fmt;

use mdbn_noise::NoiseError;
use mdbn_wire::client::{Issue, Problem, Recovery};
use thiserror::Error;

/// Unified error type for `mdbase-connect-client`.
#[derive(Debug, Error)]
pub enum MdbaseError {
    /// Structured problem returned by the replica (`replica-client-api.md` §9).
    #[error("replica problem ({code}): {message}", code = .0.0.code, message = .0.0.message)]
    Problem(#[from] Box<ProblemWrap>),

    /// Noise IK handshake or transport authentication failure.
    #[error("noise error: {0}")]
    Noise(#[from] NoiseError),

    /// Wire framing or canonical CBOR / schema decoding failure.
    #[error("wire protocol error: {0}")]
    Wire(String),

    /// Underlying transport error (IPC socket, WebSocket, HTTP).
    #[error("transport error: {0}")]
    Transport(String),

    /// OAuth, key-store, or pairing error.
    #[error("auth error: {0}")]
    Auth(String),

    /// Request or handshake timed out.
    #[error("request timed out")]
    Timeout,

    /// Operation was cancelled.
    #[error("operation cancelled")]
    Cancelled,

    /// Session closed cleanly or unexpectedly.
    #[error("session closed")]
    Closed,

    /// Invalid argument passed by the caller.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
}

/// Wrapper around `mdbn_wire::client::Problem` providing `std::fmt::Display` and `Error`.
#[derive(Debug, Clone, PartialEq)]
pub struct ProblemWrap(pub Problem);

impl fmt::Display for ProblemWrap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.message)
    }
}

impl std::error::Error for ProblemWrap {}

impl From<ProblemWrap> for MdbaseError {
    fn from(p: ProblemWrap) -> Self {
        Self::Problem(Box::new(p))
    }
}

impl From<Problem> for MdbaseError {
    fn from(p: Problem) -> Self {
        Self::Problem(Box::new(ProblemWrap(p)))
    }
}

impl MdbaseError {
    /// Build from a replica `Problem`.
    #[must_use]
    pub fn from_problem(problem: Problem) -> Self {
        Self::Problem(Box::new(ProblemWrap(problem)))
    }

    /// Borrow the underlying replica `Problem`, if any.
    #[must_use]
    pub fn problem(&self) -> Option<&Problem> {
        match self {
            Self::Problem(p) => Some(&p.0),
            _ => None,
        }
    }

    /// Replica error code (e.g. `"not_found"`, `"invalid_record"`, `"conflict"`).
    #[must_use]
    pub fn code(&self) -> Option<&str> {
        self.problem().map(|p| p.code.as_str())
    }

    /// Finer machine-readable reason, if supplied.
    #[must_use]
    pub fn reason(&self) -> Option<&str> {
        self.problem().and_then(|p| p.reason.as_deref())
    }

    /// Suggested recovery action from the replica.
    #[must_use]
    pub fn recovery(&self) -> Option<Recovery> {
        self.problem().map(|p| p.recovery)
    }

    /// Validation issues, when present.
    #[must_use]
    pub fn issues(&self) -> Option<&[Issue]> {
        self.problem().and_then(|p| p.issues.as_deref())
    }

    #[must_use]
    pub fn is_not_found(&self) -> bool {
        self.code() == Some("not_found")
    }

    #[must_use]
    pub fn is_conflict(&self) -> bool {
        self.code() == Some("conflict")
    }

    #[must_use]
    pub fn is_forbidden(&self) -> bool {
        matches!(self.code(), Some("forbidden" | "unauthenticated"))
    }

    #[must_use]
    pub fn is_invalid_record(&self) -> bool {
        self.code() == Some("invalid_record")
    }
}

pub type Result<T> = std::result::Result<T, MdbaseError>;
