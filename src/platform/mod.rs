pub mod appkit;
pub mod process;

use std::collections::HashSet;
use std::io;
use std::thread;
use std::time::Duration;

use crate::i18n::Language;
use crate::models::{AppTarget, PosixSignal, ProcessFingerprint, ProcessState};

/// Hexagonal OS backend port abstracting all kernel, AppKit, and clock primitives.
///
/// Production code uses [`NativeBackend`]; unit and integration tests can inject
/// deterministic in-memory backends without spawning or signaling real OS processes.
pub trait SystemBackend: Send + Sync {
    /// Discovers foreground GUI applications visible in the OS switcher.
    fn scan_foreground_apps(&self) -> Vec<AppTarget>;

    /// Resolves the caller's ancestor PID chain for non-negotiable L2 self-protection.
    fn caller_lineage(&self) -> HashSet<i32>;

    /// Inspects the kernel liveness and identity state of `pid`.
    fn inspect_process(&self, pid: i32) -> ProcessState;

    /// Captures a pre-signal kernel identity fingerprint for `pid`.
    fn capture_fingerprint(&self, pid: i32) -> Option<ProcessFingerprint> {
        match self.inspect_process(pid) {
            ProcessState::Alive(fp) => fp,
            _ => None,
        }
    }

    /// Sends a POSIX signal to `pid`.
    ///
    /// # Errors
    /// Returns an `io::Error` if the PID is protected (`<= 1`) or the OS rejects signal delivery.
    fn send_signal(&self, pid: i32, signal: PosixSignal) -> io::Result<()>;

    /// Issues a voluntary AppKit termination request (`NSRunningApplication.terminate()`).
    fn terminate_via_appkit(&self, pid: i32) -> bool;

    /// Reclaims inactive OS file cache pages (e.g. `/usr/sbin/purge` on macOS).
    ///
    /// # Errors
    /// Returns an `io::Error` if the purge utility is missing or exits with failure.
    fn purge_memory_cache(&self, lang: Language) -> io::Result<()>;

    /// Sleeps for `duration` during grace-period polling and returns the effective duration elapsed.
    ///
    /// Production backends sleep the current thread and measure real elapsed time;
    /// deterministic test backends may advance a virtual clock immediately without spinning.
    fn sleep(&self, duration: Duration) -> Duration {
        let start = std::time::Instant::now();
        thread::sleep(duration);
        start.elapsed()
    }
}

/// Default production [`SystemBackend`] wired directly to macOS AppKit / `libproc` and POSIX APIs.
#[derive(Debug, Default, Clone, Copy)]
pub struct NativeBackend;

impl SystemBackend for NativeBackend {
    fn scan_foreground_apps(&self) -> Vec<AppTarget> {
        appkit::scan_foreground_apps()
    }

    fn caller_lineage(&self) -> HashSet<i32> {
        process::get_caller_lineage()
    }

    fn inspect_process(&self, pid: i32) -> ProcessState {
        process::inspect_process(pid)
    }

    fn send_signal(&self, pid: i32, signal: PosixSignal) -> io::Result<()> {
        process::send_signal(pid, signal)
    }

    fn terminate_via_appkit(&self, pid: i32) -> bool {
        appkit::terminate_via_appkit(pid)
    }

    fn purge_memory_cache(&self, lang: Language) -> io::Result<()> {
        process::purge_system_cache_with_lang(lang)
    }
}
