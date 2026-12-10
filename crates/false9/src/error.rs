use std::fmt;

/// Portable POSIX/Linux errno codes without `nix` or `libc` dependencies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Errno {
    Eperm,
    Enoent,
    Eio,
    Ebadf,
    Eagain,
    Eacces,
    Ebusy,
    Eexist,
    Exdev,
    Enodev,
    Enotdir,
    Eisdir,
    Einval,
    Efbig,
    Enospc,
    Erofs,
    Erange,
    Enametoolong,
    Enosys,
    Enotempty,
    Eloop,
    Enodata,
    Eoverflow,
    Eopnotsupp,
}

impl Errno {
    /// Numeric Linux/POSIX errno code for `9P2000.L` `Rlerror`.
    #[must_use]
    pub const fn code(self) -> u32 {
        match self {
            Self::Eperm => 1,
            Self::Enoent => 2,
            Self::Eio => 5,
            Self::Ebadf => 9,
            Self::Eagain => 11,
            Self::Eacces => 13,
            Self::Ebusy => 16,
            Self::Eexist => 17,
            Self::Exdev => 18,
            Self::Enodev => 19,
            Self::Enotdir => 20,
            Self::Eisdir => 21,
            Self::Einval => 22,
            Self::Efbig => 27,
            Self::Enospc => 28,
            Self::Erofs => 30,
            Self::Erange => 34,
            Self::Enametoolong => 36,
            Self::Enosys => 38,
            Self::Enotempty => 39,
            Self::Eloop => 40,
            Self::Enodata => 61,
            Self::Eoverflow => 75,
            Self::Eopnotsupp => 95,
        }
    }

    /// Standard Plan 9 / POSIX-aligned error phrase for `9P2000` `Rerror`.
    #[must_use]
    pub const fn default_message(self) -> &'static str {
        match self {
            Self::Eperm => "Operation not permitted",
            Self::Enoent => "No such file or directory",
            Self::Eio => "Input/output error",
            Self::Ebadf => "Bad file descriptor",
            Self::Eagain => "Resource temporarily unavailable",
            Self::Eacces => "Permission denied",
            Self::Ebusy => "Device or resource busy",
            Self::Eexist => "File exists",
            Self::Exdev => "Invalid cross-device link",
            Self::Enodev => "No such device",
            Self::Enotdir => "Not a directory",
            Self::Eisdir => "Is a directory",
            Self::Einval => "Invalid argument",
            Self::Efbig => "File too large",
            Self::Enospc => "No space left on device",
            Self::Erofs => "Read-only file system",
            Self::Erange => "Numerical result out of range",
            Self::Enametoolong => "File name too long",
            Self::Enosys => "Function not implemented",
            Self::Enotempty => "Directory not empty",
            Self::Eloop => "Too many levels of symbolic links",
            Self::Enodata => "No data available",
            Self::Eoverflow => "Value too large for defined data type",
            Self::Eopnotsupp => "Operation not supported",
        }
    }
}

/// Dual-dialect VFS error carrying both a `9P2000.L` errno and a Plan 9 `Rerror` message.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub struct Error {
    pub errno: Errno,
    pub message: String,
    pub declined: bool,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error {
    #[must_use]
    pub fn new(errno: Errno, message: impl Into<String>) -> Self {
        let msg = message.into();
        let message = if msg.is_empty() {
            errno.default_message().to_owned()
        } else {
            msg
        };
        Self {
            errno,
            message,
            declined: false,
        }
    }

    #[must_use]
    pub fn declined(msg: impl Into<String>) -> Self {
        let mut err = Self::new(Errno::Eperm, msg);
        err.declined = true;
        err
    }

    #[must_use]
    pub const fn is_declined(&self) -> bool {
        self.declined
    }

    #[must_use]
    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::new(Errno::Enoent, msg)
    }

    #[must_use]
    pub fn exists(msg: impl Into<String>) -> Self {
        Self::new(Errno::Eexist, msg)
    }

    #[must_use]
    pub fn busy(msg: impl Into<String>) -> Self {
        Self::new(Errno::Ebusy, msg)
    }

    #[must_use]
    pub fn invalid(msg: impl Into<String>) -> Self {
        Self::new(Errno::Einval, msg)
    }

    #[must_use]
    pub fn file_too_big(msg: impl Into<String>) -> Self {
        Self::new(Errno::Efbig, msg)
    }

    #[must_use]
    pub fn not_dir(msg: impl Into<String>) -> Self {
        Self::new(Errno::Enotdir, msg)
    }

    #[must_use]
    pub fn is_dir(msg: impl Into<String>) -> Self {
        Self::new(Errno::Eisdir, msg)
    }

    #[must_use]
    pub fn not_empty(msg: impl Into<String>) -> Self {
        Self::new(Errno::Enotempty, msg)
    }

    #[must_use]
    pub fn perm(msg: impl Into<String>) -> Self {
        Self::new(Errno::Eacces, msg)
    }

    #[must_use]
    pub fn read_only(msg: impl Into<String>) -> Self {
        Self::new(Errno::Erofs, msg)
    }

    #[must_use]
    pub fn bad_fid(msg: impl Into<String>) -> Self {
        Self::new(Errno::Ebadf, msg)
    }

    #[must_use]
    pub fn cross_dev() -> Self {
        Self::new(Errno::Exdev, "cross-device rename not supported")
    }

    #[must_use]
    pub fn unsupported(msg: impl Into<String>) -> Self {
        Self::new(Errno::Eopnotsupp, msg)
    }

    #[must_use]
    pub fn not_implemented(msg: impl Into<String>) -> Self {
        Self::new(Errno::Enosys, msg)
    }

    #[must_use]
    pub fn name_too_long(msg: impl Into<String>) -> Self {
        Self::new(Errno::Enametoolong, msg)
    }

    #[must_use]
    pub fn again(msg: impl Into<String>) -> Self {
        Self::new(Errno::Eagain, msg)
    }

    #[must_use]
    pub fn io(msg: impl Into<String>) -> Self {
        Self::new(Errno::Eio, msg)
    }
}

pub type Result<T> = std::result::Result<T, Error>;
