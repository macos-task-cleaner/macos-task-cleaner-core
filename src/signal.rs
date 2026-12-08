//! Compatibility facade for POSIX signaling, kernel process inspection, and tiered termination.
//!
//! All execution logic delegates to [`crate::terminator::TieredTerminator`] backed by
//! [`crate::platform::NativeBackend`], preserving full API compatibility with v1.0 callers.

use std::time::Duration;

use crate::i18n::Language;
pub use crate::models::{
    AppTarget, ProcessTerminationRecord, TerminationMode, TerminationOptions, TerminationReport,
    TerminationStatusCode,
};
use crate::platform::NativeBackend;
pub use crate::platform::process::{
    PROC_FLAG_INEXIT, PROC_PIDT_SHORTBSDINFO, ProcBsdShortInfo, SZOMB, get_caller_lineage,
    get_proc_bsd_short_info, get_process_parent_pid, is_process_alive, purge_system_cache,
    purge_system_cache_with_lang, send_posix_signal,
};
pub use crate::policy::is_finder;
use crate::terminator::TieredTerminator;

/// Executes 3-stage tiered termination using the default Simplified Chinese locale (v1 compatibility).
#[must_use]
pub fn tiered_terminate(
    targets: &[AppTarget],
    grace_period: Duration,
    force_immediate: bool,
) -> TerminationReport {
    tiered_terminate_with_lang(targets, grace_period, force_immediate, Language::ZhHans)
}

/// Executes 3-stage tiered termination with explicit localization.
#[must_use]
pub fn tiered_terminate_with_lang(
    targets: &[AppTarget],
    grace_period: Duration,
    force_immediate: bool,
    lang: Language,
) -> TerminationReport {
    let mode = if force_immediate {
        TerminationMode::ForceImmediate
    } else {
        TerminationMode::Standard
    };
    terminate_with_mode_with_lang(targets, grace_period, mode, lang)
}

/// Executes termination according to [`TerminationMode`] with explicit localization.
#[must_use]
pub fn terminate_with_mode_with_lang(
    targets: &[AppTarget],
    grace_period: Duration,
    mode: TerminationMode,
    lang: Language,
) -> TerminationReport {
    let options = TerminationOptions {
        mode,
        grace_period,
        ..TerminationOptions::default()
    };
    TieredTerminator::new(&NativeBackend)
        .execute(targets, options, lang, None)
        .report
}

/// Executes termination according to [`TerminationMode`] using the default Simplified Chinese locale.
#[must_use]
pub fn terminate_with_mode(
    targets: &[AppTarget],
    grace_period: Duration,
    mode: TerminationMode,
) -> TerminationReport {
    terminate_with_mode_with_lang(targets, grace_period, mode, Language::ZhHans)
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;

    use super::*;

    #[test]
    fn test_caller_lineage_resolution() {
        let lineage = get_caller_lineage();
        let my_pid = std::process::id().cast_signed();
        assert!(lineage.contains(&my_pid), "Lineage must contain self PID");
        let my_ppid = unsafe { libc::getppid() };
        assert!(
            lineage.contains(&my_ppid),
            "Lineage must contain direct PPID"
        );
    }

    #[test]
    fn test_is_process_alive() {
        let my_pid = std::process::id().cast_signed();
        assert!(is_process_alive(my_pid), "Self process must be alive");
        assert!(
            !is_process_alive(0),
            "PID 0 must be reported as invalid/dead"
        );
        assert!(!is_process_alive(-1), "Negative PID must be dead");
        assert!(
            !is_process_alive(999_999_999),
            "Non-existent PID must be dead"
        );
    }

    #[test]
    fn test_send_posix_signal_rejects_dangerous_pids() {
        for bad_pid in [-1, -100, 0, 1] {
            let res = send_posix_signal(bad_pid, libc::SIGTERM);
            assert!(
                res.is_err(),
                "PID {bad_pid} must be rejected by send_posix_signal"
            );
            assert_eq!(res.unwrap_err().kind(), ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn test_tiered_terminate_lineage_protection() {
        let my_pid = std::process::id().cast_signed();
        let dummy_target = AppTarget {
            pid: my_pid,
            name: "SelfProcess".to_string(),
            bundle_id: "com.example.self".to_string(),
        };

        let report = tiered_terminate(&[dummy_target], Duration::from_millis(50), false);
        assert_eq!(report.failed, 1);
        assert_eq!(report.terminated_sigterm, 0);
        assert_eq!(report.terminated_sigkill, 0);
        assert_eq!(
            report.records[0].status_code,
            TerminationStatusCode::SkippedCallerLineage
        );
    }

    #[test]
    fn test_tiered_terminate_critical_daemon_protection() {
        let dock_target = AppTarget {
            pid: 99999,
            name: "Dock".to_string(),
            bundle_id: "com.apple.dock".to_string(),
        };

        let report = tiered_terminate(&[dock_target], Duration::from_millis(50), false);
        assert_eq!(report.failed, 1);
        assert_eq!(
            report.records[0].status_code,
            TerminationStatusCode::SkippedCriticalDaemon
        );
    }

    #[test]
    fn test_tiered_terminate_invalid_pid_and_deduplication() {
        let targets = vec![
            AppTarget {
                pid: -1,
                name: "BroadcastAttack".to_string(),
                bundle_id: "com.bad.broadcast".to_string(),
            },
            AppTarget {
                pid: 0,
                name: "GroupAttack".to_string(),
                bundle_id: "com.bad.group".to_string(),
            },
            AppTarget {
                pid: 1,
                name: "Launchd".to_string(),
                bundle_id: "com.apple.launchd".to_string(),
            },
            AppTarget {
                pid: 99999,
                name: "Dock".to_string(),
                bundle_id: "com.apple.dock".to_string(),
            },
            AppTarget {
                pid: 99999,
                name: "Dock".to_string(),
                bundle_id: "com.apple.dock".to_string(),
            },
        ];

        let report = tiered_terminate(&targets, Duration::from_millis(10), true);
        // PID 99999 was duplicated, so total unique targets is 4.
        assert_eq!(report.total_targets, 4);
        assert_eq!(report.failed, 4);
        assert_eq!(report.terminated_sigkill, 0);
    }
}
