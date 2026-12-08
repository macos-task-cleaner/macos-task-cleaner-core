use std::fmt;
use std::io;
use std::path::PathBuf;

/// Unified result alias for core engine operations.
pub type CoreResult<T> = Result<T, CoreError>;

/// Strongly-typed error domain for `macos-task-cleaner-core`.
#[derive(Debug)]
pub enum CoreError {
    /// Failed to resolve the current user's `HOME` directory.
    HomeDirectoryUnavailable,
    /// Provided configuration path is malformed (e.g., missing parent directory or points to a directory).
    InvalidConfigPath { path: PathBuf, reason: &'static str },
    /// Refused to read or overwrite a symlinked configuration path.
    SymlinkRejected { path: PathBuf },
    /// Configuration file exceeds the safety byte cap.
    ConfigTooLarge { path: PathBuf, max_bytes: u64 },
    /// Configuration file contains invalid TOML syntax or schema mismatch.
    ConfigParse {
        path: PathBuf,
        source: toml::de::Error,
    },
    /// Failed to serialize configuration into TOML.
    ConfigSerialize(toml::ser::Error),
    /// Attempted to remove or disable an L1 critical system daemon.
    CriticalDaemonProtected { identifier: String },
    /// Supplied whitelist identifier was empty or whitespace-only.
    EmptyIdentifier,
    /// Refused to dispatch a POSIX signal to a protected or process-group PID (`<= 1`).
    ProtectedPid { pid: i32, signal: i32 },
    /// System memory cache purge binary (`/usr/sbin/purge`) was not found.
    PurgeBinaryMissing { path: PathBuf },
    /// System memory cache purge command exited with a non-zero status.
    PurgeFailed {
        exit_code: Option<i32>,
        stderr: String,
    },
    /// Underlying operating system I/O error.
    Io {
        path: Option<PathBuf>,
        source: io::Error,
    },
}

impl CoreError {
    /// Constructs a contextual I/O error linked to a specific filesystem path.
    #[must_use]
    pub fn io_with_path(path: impl Into<PathBuf>, source: io::Error) -> Self {
        Self::Io {
            path: Some(path.into()),
            source,
        }
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HomeDirectoryUnavailable => {
                write!(f, "unable to locate user HOME directory")
            }
            Self::InvalidConfigPath { path, reason } => {
                write!(
                    f,
                    "invalid configuration path '{}': {reason}",
                    path.display()
                )
            }
            Self::SymlinkRejected { path } => {
                write!(
                    f,
                    "refusing to access symlinked configuration file '{}'",
                    path.display()
                )
            }
            Self::ConfigTooLarge { path, max_bytes } => {
                write!(
                    f,
                    "configuration file '{}' exceeds safety limit of {max_bytes} bytes",
                    path.display()
                )
            }
            Self::ConfigParse { path, source } => {
                write!(
                    f,
                    "failed to parse TOML configuration '{}': {source}",
                    path.display()
                )
            }
            Self::ConfigSerialize(source) => {
                write!(f, "failed to serialize TOML configuration: {source}")
            }
            Self::CriticalDaemonProtected { identifier } => {
                write!(
                    f,
                    "critical system daemon ({identifier}) cannot be removed from whitelist protection"
                )
            }
            Self::EmptyIdentifier => {
                write!(f, "whitelist identifier must not be empty")
            }
            Self::ProtectedPid { pid, signal } => {
                write!(
                    f,
                    "refusing to dispatch POSIX signal {signal} to protected or group PID {pid}"
                )
            }
            Self::PurgeBinaryMissing { path } => {
                write!(f, "{} does not exist on this system", path.display())
            }
            Self::PurgeFailed { exit_code, stderr } => {
                write!(
                    f,
                    "purge failed (exit code {exit_code:?}): {}",
                    stderr.trim()
                )
            }
            Self::Io {
                path: Some(path),
                source,
            } => write!(f, "I/O error on '{}': {source}", path.display()),
            Self::Io { path: None, source } => write!(f, "I/O error: {source}"),
        }
    }
}

impl std::error::Error for CoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ConfigParse { source, .. } => Some(source),
            Self::ConfigSerialize(source) => Some(source),
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl From<io::Error> for CoreError {
    fn from(source: io::Error) -> Self {
        Self::Io { path: None, source }
    }
}

impl From<CoreError> for io::Error {
    fn from(err: CoreError) -> Self {
        match err {
            CoreError::Io { source, .. } => source,
            CoreError::HomeDirectoryUnavailable | CoreError::PurgeBinaryMissing { .. } => {
                io::Error::new(io::ErrorKind::NotFound, err.to_string())
            }
            CoreError::SymlinkRejected { .. } | CoreError::CriticalDaemonProtected { .. } => {
                io::Error::new(io::ErrorKind::PermissionDenied, err.to_string())
            }
            CoreError::InvalidConfigPath { .. }
            | CoreError::EmptyIdentifier
            | CoreError::ProtectedPid { .. } => {
                io::Error::new(io::ErrorKind::InvalidInput, err.to_string())
            }
            CoreError::ConfigTooLarge { .. } | CoreError::ConfigParse { .. } => {
                io::Error::new(io::ErrorKind::InvalidData, err.to_string())
            }
            CoreError::ConfigSerialize(_) | CoreError::PurgeFailed { .. } => {
                io::Error::other(err.to_string())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_kind_conversions() {
        let sym: io::Error = CoreError::SymlinkRejected {
            path: PathBuf::from("/tmp/x"),
        }
        .into();
        assert_eq!(sym.kind(), io::ErrorKind::PermissionDenied);

        let crit: io::Error = CoreError::CriticalDaemonProtected {
            identifier: "Dock".to_string(),
        }
        .into();
        assert_eq!(crit.kind(), io::ErrorKind::PermissionDenied);

        let pid: io::Error = CoreError::ProtectedPid {
            pid: 0,
            signal: libc::SIGTERM,
        }
        .into();
        assert_eq!(pid.kind(), io::ErrorKind::InvalidInput);

        let empty: io::Error = CoreError::EmptyIdentifier.into();
        assert_eq!(empty.kind(), io::ErrorKind::InvalidInput);

        let big: io::Error = CoreError::ConfigTooLarge {
            path: PathBuf::from("/tmp/big.toml"),
            max_bytes: 1024,
        }
        .into();
        assert_eq!(big.kind(), io::ErrorKind::InvalidData);
    }
}
