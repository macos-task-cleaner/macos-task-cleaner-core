use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Foreground GUI application target discovered from the host OS.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AppTarget {
    pub pid: i32,
    pub name: String,
    pub bundle_id: String,
}

/// Typed POSIX termination signal wrapper.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PosixSignal {
    Term,
    Kill,
    Raw(i32),
}

impl PosixSignal {
    /// Returns the raw platform signal number suitable for `libc::kill`.
    #[must_use]
    pub const fn as_raw(self) -> i32 {
        match self {
            Self::Term => libc::SIGTERM,
            Self::Kill => libc::SIGKILL,
            Self::Raw(sig) => sig,
        }
    }

    /// Returns a canonical POSIX signal display string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Term => "SIGTERM",
            Self::Kill => "SIGKILL",
            Self::Raw(libc::SIGTERM) => "SIGTERM",
            Self::Raw(libc::SIGKILL) => "SIGKILL",
            Self::Raw(_) => "SIGNAL",
        }
    }
}

/// Kernel-level process birth timestamp used to defeat same-app PID reuse (TOCTOU).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProcessBirthTime {
    /// macOS `proc_bsdinfo` birth timestamp (`pbi_start_tvsec`, `pbi_start_tvusec`).
    UnixMicros { sec: u64, usec: u64 },
    /// Linux `/proc/<pid>/stat` field 22 (`starttime`) in clock ticks since boot.
    ClockTicks(u64),
}

/// Immutable kernel identity snapshot captured before signaling a process.
///
/// Comparing `comm`, `uid`, and kernel birth timestamp prevents sending `SIGKILL`
/// to an unrelated process that recycled the target PID during the grace period.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessFingerprint {
    pub pid: i32,
    pub comm: [u8; 16],
    pub uid: u32,
    pub birth_time: Option<ProcessBirthTime>,
}

impl ProcessFingerprint {
    /// Returns `true` when `other` represents the exact same OS process instance.
    #[must_use]
    pub fn matches(&self, other: &Self) -> bool {
        if self.pid != other.pid || self.uid != other.uid || self.comm != other.comm {
            return false;
        }
        match (self.birth_time, other.birth_time) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        }
    }
}

/// Kernel-level liveness classification for a process ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessState {
    /// Process is active, with optional kernel identity fingerprint.
    Alive(Option<ProcessFingerprint>),
    /// Process is in `SZOMB` / `PROC_FLAG_INEXIT` (macOS) or `Z` / `X` (Linux) teardown state.
    ExitingOrZombie,
    /// Process does not exist (`ESRCH`).
    NotFound,
    /// Process exists, but the caller lacks permission to signal it (`EPERM`).
    PermissionDenied,
}

impl ProcessState {
    /// Returns `true` if the process is still running (excluding zombies and exiting processes).
    #[must_use]
    pub const fn is_alive(self) -> bool {
        matches!(self, Self::Alive(_) | Self::PermissionDenied)
    }

    /// Returns `true` if the process is still running AND still matches `expected` identity.
    #[must_use]
    pub fn is_alive_and_same(self, expected: Option<&ProcessFingerprint>) -> bool {
        match self {
            Self::Alive(Some(current)) => match expected {
                Some(exp) => exp.matches(&current),
                None => true,
            },
            Self::Alive(None) | Self::PermissionDenied => true,
            Self::ExitingOrZombie | Self::NotFound => false,
        }
    }
}

/// 4-tier whitelist defense matrix classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WhitelistTier {
    /// L1: Core OS - system daemons and default-protected Finder.
    L1CoreOs,
    /// L2: Context Shell - caller lineage PIDs, terminals, and IDEs.
    L2ContextShell,
    /// L3: Persistent Utilities - launchers, window managers, and input methods.
    L3PersistentUtilities,
    /// L4: User Configuration - persistent rules from `config.toml`.
    L4UserConfig,
    /// L4: CLI Override - per-invocation `-k` / `--keep` flags.
    L4CliOverride,
}

/// Result of a whitelist protection match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhitelistMatch {
    pub tier: WhitelistTier,
    pub tier_label: String,
    pub matched_rule: String,
    #[serde(default = "default_tier_id")]
    pub tier_id: String,
}

fn default_tier_id() -> String {
    "unknown".to_string()
}

/// Machine-readable termination outcome code for each process target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum TerminationStatusCode {
    #[default]
    Unknown,
    /// Exited cleanly after POSIX `SIGTERM` (15).
    SuccessSigterm,
    /// Force-terminated via POSIX `SIGKILL` (9).
    SuccessSigkill,
    /// Exited voluntarily via native AppKit `NSRunningApplication.terminate()`.
    SuccessAppKit,
    /// Intercepted and skipped due to caller session lineage protection.
    SkippedCallerLineage,
    /// Intercepted and skipped due to L1 critical system daemon protection.
    SkippedCriticalDaemon,
    /// POSIX signal dispatch rejected with `EPERM`.
    FailedPermissionDenied,
    /// POSIX or AppKit termination request failed to dispatch.
    FailedDispatch,
    /// Target (typically Finder) did not exit before timeout without escalating to `SIGKILL`.
    FailedTimeout,
    /// Escalated `SIGKILL` dispatch failed.
    FailedKill,
}

impl TerminationStatusCode {
    /// Returns `true` if the process was successfully terminated.
    #[must_use]
    pub const fn is_success(self) -> bool {
        matches!(
            self,
            Self::SuccessSigterm | Self::SuccessSigkill | Self::SuccessAppKit
        )
    }

    /// Returns `true` if the target was skipped by a hard safety barrier.
    #[must_use]
    pub const fn is_skipped(self) -> bool {
        matches!(
            self,
            Self::SkippedCallerLineage | Self::SkippedCriticalDaemon
        )
    }

    /// Returns `true` if termination failed due to permissions, dispatch error, or timeout.
    #[must_use]
    pub const fn is_failure(self) -> bool {
        matches!(
            self,
            Self::FailedPermissionDenied
                | Self::FailedDispatch
                | Self::FailedTimeout
                | Self::FailedKill
                | Self::Unknown
        )
    }
}

/// Per-application termination record included in [`TerminationReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessTerminationRecord {
    pub app: AppTarget,
    pub status: String,
    #[serde(default)]
    pub status_code: TerminationStatusCode,
    pub exit_signal: Option<String>,
    pub error_msg: Option<String>,
}

/// Aggregate execution report returned by tiered termination routines.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TerminationReport {
    pub total_targets: usize,
    pub terminated_sigterm: usize,
    pub terminated_sigkill: usize,
    pub failed: usize,
    pub duration_ms: f64,
    pub records: Vec<ProcessTerminationRecord>,
    #[serde(default)]
    pub cache_purged: bool,
}

impl TerminationReport {
    /// Total number of targets terminated across `SIGTERM`, `AppKit`, and `SIGKILL`.
    #[must_use]
    pub const fn terminated_total(&self) -> usize {
        self.terminated_sigterm + self.terminated_sigkill
    }

    /// Count of targets terminated via native AppKit voluntary quit.
    #[must_use]
    pub fn terminated_appkit_count(&self) -> usize {
        self.records
            .iter()
            .filter(|r| r.status_code == TerminationStatusCode::SuccessAppKit)
            .count()
    }

    /// Count of targets intercepted by caller-lineage or critical-daemon barriers.
    #[must_use]
    pub fn skipped_count(&self) -> usize {
        self.records
            .iter()
            .filter(|r| r.status_code.is_skipped())
            .count()
    }

    /// Returns `true` when zero targets failed or were intercepted.
    #[must_use]
    pub const fn all_succeeded(&self) -> bool {
        self.failed == 0
    }
}

/// High-level cleanup execution mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum TerminationMode {
    /// Standard tiered termination: `SIGTERM` -> adaptive grace-period polling -> `SIGKILL`.
    #[default]
    Standard,
    /// Immediate `SIGKILL` (Finder still uses native AppKit voluntary quit to prevent `launchd` respawn).
    ForceImmediate,
    /// Standard tiered termination followed by post-kill settle and `/usr/sbin/purge`.
    StandardWithPurge,
}

/// Pre-flight dry-run plan computed by the engine before dispatching any signals.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanPlan {
    pub scanned: Vec<AppTarget>,
    pub protected: Vec<(AppTarget, WhitelistMatch)>,
    pub targets: Vec<AppTarget>,
    pub scan_duration_ms: f64,
    pub config_path: Option<PathBuf>,
}

/// Full execution outcome returned by the v2 `CleanerEngine`, including optional purge diagnostics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanOutcome {
    pub report: TerminationReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purge_error: Option<String>,
}

/// Real-time lifecycle events emitted during termination for UI/CLI progress streaming.
#[derive(Debug, Clone, Copy)]
pub enum TerminationEvent<'a> {
    TargetSkipped {
        app: &'a AppTarget,
        code: TerminationStatusCode,
    },
    SoftDispatch {
        app: &'a AppTarget,
        via_appkit: bool,
    },
    TargetCompleted {
        record: &'a ProcessTerminationRecord,
    },
    HardEscalation {
        app: &'a AppTarget,
    },
    CachePurgeFinished {
        succeeded: bool,
    },
}

/// Configuration knobs for v2 `CleanerEngine` termination execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminationOptions {
    pub mode: TerminationMode,
    pub grace_period: Duration,
    /// Maximum post-`SIGKILL` settle wait before invoking system cache purge.
    pub post_kill_settle: Duration,
}

impl Default for TerminationOptions {
    fn default() -> Self {
        Self {
            mode: TerminationMode::Standard,
            grace_period: Duration::from_millis(400),
            post_kill_settle: Duration::from_millis(100),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_process_fingerprint_birth_time_mismatch_detects_pid_reuse() {
        let original = ProcessFingerprint {
            pid: 4242,
            comm: *b"Google Chrome\0\0\0",
            uid: 501,
            birth_time: Some(ProcessBirthTime::UnixMicros {
                sec: 1_700_000_000,
                usec: 100,
            }),
        };
        let reused_same_app = ProcessFingerprint {
            pid: 4242,
            comm: *b"Google Chrome\0\0\0",
            uid: 501,
            birth_time: Some(ProcessBirthTime::UnixMicros {
                sec: 1_700_000_000,
                usec: 999,
            }),
        };

        assert!(original.matches(&original));
        assert!(!original.matches(&reused_same_app));
        assert!(!ProcessState::Alive(Some(reused_same_app)).is_alive_and_same(Some(&original)));
        assert!(!ProcessState::ExitingOrZombie.is_alive_and_same(Some(&original)));
    }
}
