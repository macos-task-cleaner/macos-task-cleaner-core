use std::collections::HashSet;
use std::io::ErrorKind;
use std::time::{Duration, Instant};

use crate::i18n::{CoreMessages, Language};
use crate::models::{
    AppTarget, CleanOutcome, PosixSignal, ProcessFingerprint, ProcessTerminationRecord,
    TerminationEvent, TerminationMode, TerminationOptions, TerminationReport,
    TerminationStatusCode,
};
use crate::platform::SystemBackend;
use crate::policy;

/// Initial adaptive backoff polling interval (milliseconds).
const INITIAL_POLL_MS: u64 = 5;
/// Maximum adaptive backoff polling interval (milliseconds).
const MAX_POLL_MS: u64 = 25;
/// Minimum graceful wait window for Finder AppKit voluntary quit in force mode.
const MIN_FINDER_FORCE_WAIT: Duration = Duration::from_millis(250);
/// Maximum graceful wait window for Finder AppKit voluntary quit in force mode.
const MAX_FINDER_FORCE_WAIT: Duration = Duration::from_millis(1000);
/// Short confirmation window after a Stage-3 Finder AppKit retry.
const FINDER_RETRY_WAIT: Duration = Duration::from_millis(100);

type Observer<'a> = Option<&'a mut dyn FnMut(TerminationEvent<'_>)>;

struct PendingTarget<'a> {
    app: &'a AppTarget,
    is_finder: bool,
    fingerprint: Option<ProcessFingerprint>,
}

struct ReportBuilder<'a> {
    records: Vec<ProcessTerminationRecord>,
    terminated_sigterm: usize,
    terminated_sigkill: usize,
    failed: usize,
    lang: Language,
    observer: Observer<'a>,
}

impl<'a> ReportBuilder<'a> {
    fn new(capacity: usize, lang: Language, observer: Observer<'a>) -> Self {
        Self {
            records: Vec::with_capacity(capacity),
            terminated_sigterm: 0,
            terminated_sigkill: 0,
            failed: 0,
            lang,
            observer,
        }
    }

    fn emit(&mut self, event: TerminationEvent<'_>) {
        if let Some(cb) = self.observer.as_deref_mut() {
            cb(event);
        }
    }

    fn record(
        &mut self,
        app: &AppTarget,
        code: TerminationStatusCode,
        exit_signal: Option<&str>,
        error_msg: Option<String>,
    ) {
        match code {
            TerminationStatusCode::SuccessSigterm | TerminationStatusCode::SuccessAppKit => {
                self.terminated_sigterm += 1;
            }
            TerminationStatusCode::SuccessSigkill => {
                self.terminated_sigkill += 1;
            }
            _ => {
                self.failed += 1;
            }
        }

        let rec = ProcessTerminationRecord {
            app: app.clone(),
            status: code.localized_description(self.lang).to_string(),
            status_code: code,
            exit_signal: exit_signal.map(str::to_string),
            error_msg,
        };
        if let Some(cb) = self.observer.as_deref_mut() {
            cb(TerminationEvent::TargetCompleted { record: &rec });
        }
        self.records.push(rec);
    }

    fn finish(
        self,
        total_targets: usize,
        wall_start: Instant,
        cache_purged: bool,
    ) -> TerminationReport {
        TerminationReport {
            total_targets,
            terminated_sigterm: self.terminated_sigterm,
            terminated_sigkill: self.terminated_sigkill,
            failed: self.failed,
            duration_ms: wall_start.elapsed().as_secs_f64() * 1000.0,
            records: self.records,
            cache_purged,
        }
    }
}

/// Generic, deterministic 4-phase tiered process termination engine.
///
/// Decoupled from OS syscalls via [`SystemBackend`], enabling exhaustive unit testing
/// of all escalation paths, PID-reuse TOCTOU defenses, and Finder AppKit safety invariants.
pub struct TieredTerminator<'a, B: SystemBackend> {
    backend: &'a B,
}

impl<'a, B: SystemBackend> TieredTerminator<'a, B> {
    /// Creates a terminator bound to `backend`.
    #[must_use]
    pub const fn new(backend: &'a B) -> Self {
        Self { backend }
    }

    /// Executes the configured termination mode with optional real-time lifecycle observation.
    pub fn execute(
        &self,
        targets: &[AppTarget],
        options: TerminationOptions,
        lang: Language,
        observer: Observer<'_>,
    ) -> CleanOutcome {
        let wall_start = Instant::now();
        if targets.is_empty() {
            let mut outcome = CleanOutcome {
                report: TerminationReport::default(),
                purge_error: None,
            };
            if options.mode == TerminationMode::StandardWithPurge {
                self.run_purge(lang, &mut outcome, observer);
            }
            return outcome;
        }

        let mut builder = ReportBuilder::new(targets.len(), lang, observer);

        // Phase 0: Deduplication and non-negotiable safety barriers (caller lineage & critical daemons).
        let valid_targets = self.filter_and_deduplicate(targets, &mut builder);
        let total_unique_targets = builder.records.len() + valid_targets.len();

        let sigkilled_for_settle = match options.mode {
            TerminationMode::ForceImmediate => {
                self.execute_force_immediate(&valid_targets, options.grace_period, &mut builder);
                Vec::new()
            }
            TerminationMode::Standard | TerminationMode::StandardWithPurge => {
                // Phase 1: Batch soft dispatch (AppKit for Finder, SIGTERM for regular GUI apps).
                let mut pending = self.dispatch_soft_phase(&valid_targets, &mut builder);

                // Phase 2: Adaptive exponential-backoff grace-period polling with TOCTOU fingerprinting.
                self.poll_grace_period(&mut pending, options.grace_period, &mut builder);

                // Phase 3: Escalate stubborn non-Finder processes to verified SIGKILL.
                self.escalate_stubborn_targets(pending, options.grace_period, &mut builder)
            }
        };

        // Phase 4: Optional post-SIGKILL settle wait + system memory cache reclamation.
        let mut cache_purged = false;
        let mut purge_error = None;
        if options.mode == TerminationMode::StandardWithPurge {
            if !sigkilled_for_settle.is_empty() && !options.post_kill_settle.is_zero() {
                self.wait_for_settle(&sigkilled_for_settle, options.post_kill_settle);
            }
            match self.backend.purge_memory_cache(lang) {
                Ok(()) => {
                    cache_purged = true;
                    builder.emit(TerminationEvent::CachePurgeFinished { succeeded: true });
                }
                Err(err) => {
                    purge_error = Some(err.to_string());
                    builder.emit(TerminationEvent::CachePurgeFinished { succeeded: false });
                }
            }
        }

        CleanOutcome {
            report: builder.finish(total_unique_targets, wall_start, cache_purged),
            purge_error,
        }
    }

    fn run_purge(&self, lang: Language, outcome: &mut CleanOutcome, observer: Observer<'_>) {
        match self.backend.purge_memory_cache(lang) {
            Ok(()) => {
                outcome.report.cache_purged = true;
                if let Some(cb) = observer {
                    cb(TerminationEvent::CachePurgeFinished { succeeded: true });
                }
            }
            Err(err) => {
                outcome.purge_error = Some(err.to_string());
                if let Some(cb) = observer {
                    cb(TerminationEvent::CachePurgeFinished { succeeded: false });
                }
            }
        }
    }

    fn filter_and_deduplicate<'t>(
        &self,
        targets: &'t [AppTarget],
        builder: &mut ReportBuilder<'_>,
    ) -> Vec<&'t AppTarget> {
        let caller_lineage = self.backend.caller_lineage();
        let mut seen_pids = HashSet::with_capacity(targets.len());
        let mut valid_targets = Vec::with_capacity(targets.len());

        for target in targets {
            if target.pid > 0 && !seen_pids.insert(target.pid) {
                continue;
            }
            if target.pid <= 1 || caller_lineage.contains(&target.pid) {
                let code = TerminationStatusCode::SkippedCallerLineage;
                builder.emit(TerminationEvent::TargetSkipped { app: target, code });
                builder.record(
                    target,
                    code,
                    None,
                    Some(CoreMessages::caller_lineage_error(target.pid, builder.lang)),
                );
            } else if policy::is_critical_system_daemon(&target.bundle_id)
                || policy::is_critical_system_daemon(&target.name)
            {
                let code = TerminationStatusCode::SkippedCriticalDaemon;
                builder.emit(TerminationEvent::TargetSkipped { app: target, code });
                builder.record(
                    target,
                    code,
                    None,
                    Some(CoreMessages::critical_daemon_error(builder.lang).to_string()),
                );
            } else {
                valid_targets.push(target);
            }
        }

        valid_targets
    }

    fn execute_force_immediate(
        &self,
        targets: &[&AppTarget],
        grace_period: Duration,
        builder: &mut ReportBuilder<'_>,
    ) {
        let finder_wait = if grace_period.is_zero() {
            MIN_FINDER_FORCE_WAIT
        } else {
            grace_period.clamp(MIN_FINDER_FORCE_WAIT, MAX_FINDER_FORCE_WAIT)
        };

        for &target in targets {
            if is_target_finder(target) {
                self.terminate_finder_voluntarily(target, finder_wait, builder);
                continue;
            }

            builder.emit(TerminationEvent::HardEscalation { app: target });
            match self.backend.send_signal(target.pid, PosixSignal::Kill) {
                Ok(()) => {
                    builder.record(
                        target,
                        TerminationStatusCode::SuccessSigkill,
                        Some(PosixSignal::Kill.as_str()),
                        None,
                    );
                }
                Err(e) if e.raw_os_error() == Some(libc::ESRCH) => {
                    builder.record(
                        target,
                        TerminationStatusCode::SuccessSigkill,
                        Some(PosixSignal::Kill.as_str()),
                        None,
                    );
                }
                Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                    builder.record(
                        target,
                        TerminationStatusCode::FailedPermissionDenied,
                        Some(PosixSignal::Kill.as_str()),
                        Some(e.to_string()),
                    );
                }
                Err(e) => {
                    builder.record(
                        target,
                        TerminationStatusCode::FailedKill,
                        Some(PosixSignal::Kill.as_str()),
                        Some(e.to_string()),
                    );
                }
            }
        }
    }

    /// Terminates Finder strictly via AppKit voluntary quit, waiting up to `wait_budget`.
    /// Never dispatches POSIX `SIGTERM` or `SIGKILL` to avoid `launchd` KeepAlive respawn.
    fn terminate_finder_voluntarily(
        &self,
        target: &AppTarget,
        wait_budget: Duration,
        builder: &mut ReportBuilder<'_>,
    ) {
        let fp = self.backend.capture_fingerprint(target.pid);
        builder.emit(TerminationEvent::SoftDispatch {
            app: target,
            via_appkit: true,
        });

        let dispatched = self.backend.terminate_via_appkit(target.pid);
        if !dispatched {
            if !self.is_alive_and_same(target.pid, fp.as_ref()) {
                builder.record(
                    target,
                    TerminationStatusCode::SuccessAppKit,
                    Some("NSApplicationTerminate"),
                    None,
                );
            } else {
                builder.record(
                    target,
                    TerminationStatusCode::FailedDispatch,
                    Some("NSApplicationTerminate"),
                    Some(CoreMessages::finder_dispatch_error(builder.lang).to_string()),
                );
            }
            return;
        }

        if self.poll_single_until_exit(target.pid, fp.as_ref(), wait_budget) {
            builder.record(
                target,
                TerminationStatusCode::SuccessAppKit,
                Some("NSApplicationTerminate"),
                None,
            );
        } else {
            builder.record(
                target,
                TerminationStatusCode::FailedTimeout,
                Some("NSApplicationTerminate"),
                Some(CoreMessages::finder_timeout_error(builder.lang).to_string()),
            );
        }
    }

    fn dispatch_soft_phase<'t>(
        &self,
        targets: &[&'t AppTarget],
        builder: &mut ReportBuilder<'_>,
    ) -> Vec<PendingTarget<'t>> {
        let mut pending = Vec::with_capacity(targets.len());

        for &target in targets {
            let finder = is_target_finder(target);
            let fp = self.backend.capture_fingerprint(target.pid);

            if finder {
                builder.emit(TerminationEvent::SoftDispatch {
                    app: target,
                    via_appkit: true,
                });
                if self.backend.terminate_via_appkit(target.pid) {
                    pending.push(PendingTarget {
                        app: target,
                        is_finder: true,
                        fingerprint: fp,
                    });
                } else if !self.is_alive_and_same(target.pid, fp.as_ref()) {
                    builder.record(
                        target,
                        TerminationStatusCode::SuccessAppKit,
                        Some("NSApplicationTerminate"),
                        None,
                    );
                } else {
                    // Never fall back to POSIX SIGTERM for Finder to prevent launchd crash-respawn.
                    builder.record(
                        target,
                        TerminationStatusCode::FailedDispatch,
                        Some("NSApplicationTerminate"),
                        Some(CoreMessages::finder_dispatch_error(builder.lang).to_string()),
                    );
                }
            } else {
                builder.emit(TerminationEvent::SoftDispatch {
                    app: target,
                    via_appkit: false,
                });
                match self.backend.send_signal(target.pid, PosixSignal::Term) {
                    Ok(()) => {
                        pending.push(PendingTarget {
                            app: target,
                            is_finder: false,
                            fingerprint: fp,
                        });
                    }
                    Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                        builder.record(
                            target,
                            TerminationStatusCode::FailedPermissionDenied,
                            Some(PosixSignal::Term.as_str()),
                            Some(e.to_string()),
                        );
                    }
                    Err(e) if e.raw_os_error() == Some(libc::ESRCH) => {
                        builder.record(
                            target,
                            TerminationStatusCode::SuccessSigterm,
                            Some(PosixSignal::Term.as_str()),
                            None,
                        );
                    }
                    Err(e) => {
                        builder.record(
                            target,
                            TerminationStatusCode::FailedDispatch,
                            Some(PosixSignal::Term.as_str()),
                            Some(e.to_string()),
                        );
                    }
                }
            }
        }

        pending
    }

    fn poll_grace_period(
        &self,
        pending: &mut Vec<PendingTarget<'_>>,
        grace_period: Duration,
        builder: &mut ReportBuilder<'_>,
    ) {
        if pending.is_empty() {
            return;
        }

        if grace_period.is_zero() {
            self.reap_exited_pending(pending, builder);
            return;
        }

        let mut waited = Duration::ZERO;
        let mut poll_ms = INITIAL_POLL_MS;

        while !pending.is_empty() && waited < grace_period {
            let remaining = grace_period.saturating_sub(waited);
            let step = Duration::from_millis(poll_ms).min(remaining);
            let actual = self.backend.sleep(step);
            waited = waited.saturating_add(actual.max(step));
            poll_ms = (poll_ms * 2).min(MAX_POLL_MS);

            self.reap_exited_pending(pending, builder);
        }
    }

    fn reap_exited_pending(
        &self,
        pending: &mut Vec<PendingTarget<'_>>,
        builder: &mut ReportBuilder<'_>,
    ) {
        pending.retain(|item| {
            if self.is_alive_and_same(item.app.pid, item.fingerprint.as_ref()) {
                true
            } else {
                let (code, signal) = if item.is_finder {
                    (
                        TerminationStatusCode::SuccessAppKit,
                        "NSApplicationTerminate",
                    )
                } else {
                    (
                        TerminationStatusCode::SuccessSigterm,
                        PosixSignal::Term.as_str(),
                    )
                };
                builder.record(item.app, code, Some(signal), None);
                false
            }
        });
    }

    fn escalate_stubborn_targets(
        &self,
        pending: Vec<PendingTarget<'_>>,
        grace_period: Duration,
        builder: &mut ReportBuilder<'_>,
    ) -> Vec<(i32, Option<ProcessFingerprint>)> {
        let mut sigkilled = Vec::new();

        for item in pending {
            if item.is_finder {
                // Polite AppKit retry with brief settle; never escalate Finder to SIGKILL.
                let retry_wait = if grace_period.is_zero() {
                    Duration::ZERO
                } else {
                    FINDER_RETRY_WAIT.min(grace_period)
                };
                let _ = self.backend.terminate_via_appkit(item.app.pid);
                if self.poll_single_until_exit(item.app.pid, item.fingerprint.as_ref(), retry_wait)
                {
                    builder.record(
                        item.app,
                        TerminationStatusCode::SuccessAppKit,
                        Some("NSApplicationTerminate"),
                        None,
                    );
                } else {
                    builder.record(
                        item.app,
                        TerminationStatusCode::FailedTimeout,
                        Some("NSApplicationTerminate"),
                        Some(CoreMessages::finder_timeout_error(builder.lang).to_string()),
                    );
                }
                continue;
            }

            // Re-verify process liveness and kernel identity fingerprint immediately before SIGKILL
            // to defeat PID-reuse TOCTOU races.
            if !self.is_alive_and_same(item.app.pid, item.fingerprint.as_ref()) {
                builder.record(
                    item.app,
                    TerminationStatusCode::SuccessSigterm,
                    Some(PosixSignal::Term.as_str()),
                    None,
                );
                continue;
            }

            builder.emit(TerminationEvent::HardEscalation { app: item.app });
            match self.backend.send_signal(item.app.pid, PosixSignal::Kill) {
                Ok(()) => {
                    sigkilled.push((item.app.pid, item.fingerprint));
                    builder.record(
                        item.app,
                        TerminationStatusCode::SuccessSigkill,
                        Some(PosixSignal::Kill.as_str()),
                        None,
                    );
                }
                Err(e) if e.raw_os_error() == Some(libc::ESRCH) => {
                    builder.record(
                        item.app,
                        TerminationStatusCode::SuccessSigterm,
                        Some(PosixSignal::Term.as_str()),
                        None,
                    );
                }
                Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                    builder.record(
                        item.app,
                        TerminationStatusCode::FailedPermissionDenied,
                        Some(PosixSignal::Kill.as_str()),
                        Some(e.to_string()),
                    );
                }
                Err(e) => {
                    builder.record(
                        item.app,
                        TerminationStatusCode::FailedKill,
                        Some(PosixSignal::Kill.as_str()),
                        Some(e.to_string()),
                    );
                }
            }
        }

        sigkilled
    }

    fn poll_single_until_exit(
        &self,
        pid: i32,
        fp: Option<&ProcessFingerprint>,
        budget: Duration,
    ) -> bool {
        if !self.is_alive_and_same(pid, fp) {
            return true;
        }
        let mut waited = Duration::ZERO;
        let mut poll_ms = INITIAL_POLL_MS;
        while waited < budget {
            let remaining = budget.saturating_sub(waited);
            let step = Duration::from_millis(poll_ms).min(remaining);
            let actual = self.backend.sleep(step);
            waited = waited.saturating_add(actual.max(step));
            poll_ms = (poll_ms * 2).min(MAX_POLL_MS);
            if !self.is_alive_and_same(pid, fp) {
                return true;
            }
        }
        !self.is_alive_and_same(pid, fp)
    }

    fn wait_for_settle(&self, targets: &[(i32, Option<ProcessFingerprint>)], budget: Duration) {
        let mut waited = Duration::ZERO;
        let mut poll_ms = INITIAL_POLL_MS;
        while waited < budget {
            if targets
                .iter()
                .all(|(pid, fp)| !self.is_alive_and_same(*pid, fp.as_ref()))
            {
                return;
            }
            let remaining = budget.saturating_sub(waited);
            let step = Duration::from_millis(poll_ms).min(remaining);
            let actual = self.backend.sleep(step);
            waited = waited.saturating_add(actual.max(step));
            poll_ms = (poll_ms * 2).min(MAX_POLL_MS);
        }
    }

    #[inline]
    fn is_alive_and_same(&self, pid: i32, expected: Option<&ProcessFingerprint>) -> bool {
        self.backend
            .inspect_process(pid)
            .is_alive_and_same(expected)
    }
}

#[inline]
fn is_target_finder(target: &AppTarget) -> bool {
    policy::is_finder(&target.bundle_id) || policy::is_finder(&target.name)
}

#[cfg(test)]
pub(crate) mod mock {
    use std::collections::{HashMap, HashSet};
    use std::io;
    use std::sync::Mutex;
    use std::time::Duration;

    use crate::i18n::Language;
    use crate::models::{
        AppTarget, PosixSignal, ProcessBirthTime, ProcessFingerprint, ProcessState,
    };
    use crate::platform::SystemBackend;

    #[derive(Debug, Clone)]
    pub struct MockProc {
        pub state: ProcessState,
        /// Optional exit latency after receiving SIGTERM or AppKit terminate.
        pub exit_after_soft: Option<Duration>,
        /// Optional exit latency after receiving SIGKILL (default instant).
        pub exit_after_kill: Option<Duration>,
        /// If set, replaces the PID with a different process fingerprint after this delay from SIGTERM.
        pub reuse_pid_after_soft: Option<(Duration, ProcessFingerprint)>,
        /// Simulated error returned by `send_signal`.
        pub signal_error: Option<i32>,
        /// Simulated return value for `terminate_via_appkit`.
        pub appkit_accepts: bool,
        pub soft_received_at: Option<Duration>,
        pub kill_received_at: Option<Duration>,
    }

    impl MockProc {
        pub fn responsive(pid: i32, comm: &str, exit_after: Duration) -> Self {
            Self {
                state: ProcessState::Alive(Some(make_fp(pid, comm, 501, 100))),
                exit_after_soft: Some(exit_after),
                exit_after_kill: Some(Duration::ZERO),
                reuse_pid_after_soft: None,
                signal_error: None,
                appkit_accepts: true,
                soft_received_at: None,
                kill_received_at: None,
            }
        }

        pub fn stubborn(pid: i32, comm: &str) -> Self {
            Self {
                state: ProcessState::Alive(Some(make_fp(pid, comm, 501, 100))),
                exit_after_soft: None,
                exit_after_kill: Some(Duration::ZERO),
                reuse_pid_after_soft: None,
                signal_error: None,
                appkit_accepts: true,
                soft_received_at: None,
                kill_received_at: None,
            }
        }
    }

    pub fn make_fp(pid: i32, comm: &str, uid: u32, usec: u64) -> ProcessFingerprint {
        let mut buf = [0u8; 16];
        let bytes = comm.as_bytes();
        let len = bytes.len().min(16);
        buf[..len].copy_from_slice(&bytes[..len]);
        ProcessFingerprint {
            pid,
            comm: buf,
            uid,
            birth_time: Some(ProcessBirthTime::UnixMicros {
                sec: 1_700_000_000,
                usec,
            }),
        }
    }

    #[derive(Default)]
    struct MockInner {
        now: Duration,
        scanned_apps: Vec<AppTarget>,
        lineage: HashSet<i32>,
        procs: HashMap<i32, MockProc>,
        signals_sent: Vec<(i32, PosixSignal)>,
        appkit_calls: Vec<i32>,
        sleep_steps: Vec<Duration>,
        purge_calls: usize,
        purge_error: Option<String>,
        purge_saw_live_killed: bool,
    }

    #[derive(Default)]
    pub struct MockBackend {
        inner: Mutex<MockInner>,
    }

    impl MockBackend {
        pub fn new() -> Self {
            Self::default()
        }

        pub fn with_lineage(self, pids: impl IntoIterator<Item = i32>) -> Self {
            self.inner.lock().unwrap().lineage.extend(pids);
            self
        }

        pub fn with_apps(self, apps: Vec<AppTarget>) -> Self {
            self.inner.lock().unwrap().scanned_apps = apps;
            self
        }

        pub fn add_proc(&self, pid: i32, proc_info: MockProc) {
            self.inner.lock().unwrap().procs.insert(pid, proc_info);
        }

        pub fn set_purge_error(&self, msg: Option<&str>) {
            self.inner.lock().unwrap().purge_error = msg.map(str::to_string);
        }

        pub fn signals_sent(&self) -> Vec<(i32, PosixSignal)> {
            self.inner.lock().unwrap().signals_sent.clone()
        }

        pub fn appkit_calls(&self) -> Vec<i32> {
            self.inner.lock().unwrap().appkit_calls.clone()
        }

        pub fn sleep_steps(&self) -> Vec<Duration> {
            self.inner.lock().unwrap().sleep_steps.clone()
        }

        pub fn purge_calls(&self) -> usize {
            self.inner.lock().unwrap().purge_calls
        }

        pub fn purge_saw_live_killed(&self) -> bool {
            self.inner.lock().unwrap().purge_saw_live_killed
        }

        fn evaluate_state(p: &MockProc, now: Duration) -> ProcessState {
            if let Some(killed_at) = p.kill_received_at
                && let Some(delay) = p.exit_after_kill
                && now.saturating_sub(killed_at) >= delay
            {
                return ProcessState::NotFound;
            }
            if let Some(soft_at) = p.soft_received_at {
                let elapsed = now.saturating_sub(soft_at);
                if let Some((reuse_delay, reused_fp)) = p.reuse_pid_after_soft
                    && elapsed >= reuse_delay
                {
                    return ProcessState::Alive(Some(reused_fp));
                }
                if let Some(exit_delay) = p.exit_after_soft
                    && elapsed >= exit_delay
                {
                    return ProcessState::NotFound;
                }
            }
            p.state
        }
    }

    impl SystemBackend for MockBackend {
        fn scan_foreground_apps(&self) -> Vec<AppTarget> {
            self.inner.lock().unwrap().scanned_apps.clone()
        }

        fn caller_lineage(&self) -> HashSet<i32> {
            self.inner.lock().unwrap().lineage.clone()
        }

        fn inspect_process(&self, pid: i32) -> ProcessState {
            let inner = self.inner.lock().unwrap();
            inner.procs.get(&pid).map_or(ProcessState::NotFound, |p| {
                Self::evaluate_state(p, inner.now)
            })
        }

        fn send_signal(&self, pid: i32, signal: PosixSignal) -> io::Result<()> {
            let mut inner = self.inner.lock().unwrap();
            if pid <= 1 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "protected pid"));
            }
            inner.signals_sent.push((pid, signal));
            let now = inner.now;
            let Some(proc_info) = inner.procs.get_mut(&pid) else {
                return Err(io::Error::from_raw_os_error(libc::ESRCH));
            };
            if let Some(errno) = proc_info.signal_error {
                return Err(io::Error::from_raw_os_error(errno));
            }
            if !Self::evaluate_state(proc_info, now).is_alive() {
                return Err(io::Error::from_raw_os_error(libc::ESRCH));
            }
            match signal {
                PosixSignal::Term => {
                    proc_info.soft_received_at.get_or_insert(now);
                }
                PosixSignal::Kill => {
                    proc_info.kill_received_at.get_or_insert(now);
                }
                PosixSignal::Raw(_) => {}
            }
            Ok(())
        }

        fn terminate_via_appkit(&self, pid: i32) -> bool {
            let mut inner = self.inner.lock().unwrap();
            inner.appkit_calls.push(pid);
            let now = inner.now;
            let Some(proc_info) = inner.procs.get_mut(&pid) else {
                return false;
            };
            if !proc_info.appkit_accepts {
                return false;
            }
            proc_info.soft_received_at.get_or_insert(now);
            true
        }

        fn purge_memory_cache(&self, _lang: Language) -> io::Result<()> {
            let mut inner = self.inner.lock().unwrap();
            inner.purge_calls += 1;
            let now = inner.now;
            inner.purge_saw_live_killed = inner
                .procs
                .values()
                .any(|p| p.kill_received_at.is_some() && Self::evaluate_state(p, now).is_alive());
            if let Some(ref msg) = inner.purge_error {
                return Err(io::Error::other(msg.clone()));
            }
            Ok(())
        }

        fn sleep(&self, duration: Duration) -> Duration {
            let mut inner = self.inner.lock().unwrap();
            inner.sleep_steps.push(duration);
            inner.now += duration;
            duration
        }
    }
}

#[cfg(test)]
mod tests {
    use super::mock::{MockBackend, MockProc, make_fp};
    use super::*;
    use crate::models::ProcessState;

    fn app(pid: i32, name: &str, bundle_id: &str) -> AppTarget {
        AppTarget {
            pid,
            name: name.to_string(),
            bundle_id: bundle_id.to_string(),
        }
    }

    #[test]
    fn test_standard_sigterm_adaptive_polling_and_sigkill_escalation() {
        let backend = MockBackend::new();
        // PID 2001 exits gracefully after 12ms (second adaptive poll: 5ms + 10ms = 15ms).
        backend.add_proc(
            2001,
            MockProc::responsive(2001, "Chrome", Duration::from_millis(12)),
        );
        // PID 2002 ignores SIGTERM and must escalate to SIGKILL after 100ms grace period.
        backend.add_proc(2002, MockProc::stubborn(2002, "HungApp"));

        let targets = vec![
            app(2001, "Google Chrome", "com.google.Chrome"),
            app(2002, "HungApp", "com.example.HungApp"),
        ];

        let mut events_seen = 0usize;
        let mut observer = |_ev: TerminationEvent<'_>| {
            events_seen += 1;
        };

        let terminator = TieredTerminator::new(&backend);
        let outcome = terminator.execute(
            &targets,
            TerminationOptions {
                mode: TerminationMode::Standard,
                grace_period: Duration::from_millis(100),
                post_kill_settle: Duration::from_millis(50),
            },
            Language::En,
            Some(&mut observer),
        );

        assert_eq!(outcome.report.total_targets, 2);
        assert_eq!(outcome.report.terminated_sigterm, 1);
        assert_eq!(outcome.report.terminated_sigkill, 1);
        assert_eq!(outcome.report.failed, 0);
        assert!(outcome.report.all_succeeded());
        assert!(events_seen >= 5);

        let steps = backend.sleep_steps();
        assert_eq!(steps[0], Duration::from_millis(5));
        assert_eq!(steps[1], Duration::from_millis(10));
        assert_eq!(steps[2], Duration::from_millis(20));
        assert_eq!(steps[3], Duration::from_millis(25));

        let signals = backend.signals_sent();
        assert!(signals.contains(&(2001, PosixSignal::Term)));
        assert!(!signals.contains(&(2001, PosixSignal::Kill)));
        assert!(signals.contains(&(2002, PosixSignal::Term)));
        assert!(signals.contains(&(2002, PosixSignal::Kill)));
    }

    #[test]
    fn test_pid_reuse_toctou_same_comm_different_birth_time_blocks_sigkill() {
        let backend = MockBackend::new();
        let mut proc_info = MockProc::stubborn(3001, "Electron");
        // Original process dies at 8ms and the OS immediately recycles PID 3001 for another
        // Electron instance with the SAME comm and SAME uid, differing ONLY in birth_time!
        proc_info.reuse_pid_after_soft = Some((
            Duration::from_millis(8),
            make_fp(3001, "Electron", 501, 999_999),
        ));
        backend.add_proc(3001, proc_info);

        let targets = vec![app(3001, "Electron", "com.example.Electron")];
        let terminator = TieredTerminator::new(&backend);
        let outcome = terminator.execute(
            &targets,
            TerminationOptions {
                mode: TerminationMode::Standard,
                grace_period: Duration::from_millis(50),
                post_kill_settle: Duration::ZERO,
            },
            Language::En,
            None,
        );

        assert_eq!(outcome.report.terminated_sigterm, 1);
        assert_eq!(outcome.report.terminated_sigkill, 0);
        assert!(
            !backend.signals_sent().contains(&(3001, PosixSignal::Kill)),
            "Must NEVER send SIGKILL when PID birth timestamp changed (TOCTOU defense)"
        );
    }

    #[test]
    fn test_finder_never_receives_posix_signals_in_any_mode() {
        // 1. Standard mode timeout: Finder ignores AppKit quit -> must report FailedTimeout with ZERO POSIX signals.
        let backend_timeout = MockBackend::new();
        backend_timeout.add_proc(4001, MockProc::stubborn(4001, "Finder"));

        let finder = vec![app(4001, "Finder", "com.apple.finder")];
        let out_std = TieredTerminator::new(&backend_timeout).execute(
            &finder,
            TerminationOptions {
                mode: TerminationMode::Standard,
                grace_period: Duration::from_millis(50),
                post_kill_settle: Duration::ZERO,
            },
            Language::En,
            None,
        );
        assert_eq!(out_std.report.failed, 1);
        assert_eq!(
            out_std.report.records[0].status_code,
            TerminationStatusCode::FailedTimeout
        );
        assert!(
            backend_timeout.signals_sent().is_empty(),
            "Standard mode must never send POSIX signals to Finder"
        );
        assert!(!backend_timeout.appkit_calls().is_empty());

        // 2. ForceImmediate mode success: Finder exits voluntarily via AppKit -> SuccessAppKit, ZERO POSIX signals.
        let backend_force = MockBackend::new();
        backend_force.add_proc(
            4002,
            MockProc::responsive(4002, "Finder", Duration::from_millis(10)),
        );
        let finder2 = vec![app(4002, "访达", "com.apple.finder")];
        let out_force = TieredTerminator::new(&backend_force).execute(
            &finder2,
            TerminationOptions {
                mode: TerminationMode::ForceImmediate,
                grace_period: Duration::from_millis(300),
                post_kill_settle: Duration::ZERO,
            },
            Language::ZhHans,
            None,
        );
        assert_eq!(out_force.report.failed, 0);
        assert_eq!(out_force.report.terminated_sigterm, 1);
        assert_eq!(out_force.report.terminated_sigkill, 0);
        assert_eq!(
            out_force.report.records[0].status_code,
            TerminationStatusCode::SuccessAppKit
        );
        assert!(
            backend_force.signals_sent().is_empty(),
            "ForceImmediate mode must never send POSIX signals to Finder"
        );

        // 3. AppKit dispatch refusal: must NOT fall back to POSIX SIGTERM!
        let backend_refuse = MockBackend::new();
        let mut p = MockProc::stubborn(4003, "Finder");
        p.appkit_accepts = false;
        backend_refuse.add_proc(4003, p);
        let finder3 = vec![app(4003, "Finder", "com.apple.finder")];
        let out_refuse = TieredTerminator::new(&backend_refuse).execute(
            &finder3,
            TerminationOptions::default(),
            Language::En,
            None,
        );
        assert_eq!(out_refuse.report.failed, 1);
        assert_eq!(
            out_refuse.report.records[0].status_code,
            TerminationStatusCode::FailedDispatch
        );
        assert!(
            backend_refuse.signals_sent().is_empty(),
            "AppKit dispatch failure for Finder must never fall back to POSIX SIGTERM"
        );
    }

    #[test]
    fn test_standard_with_purge_waits_for_sigkill_settle_before_purging() {
        let backend = MockBackend::new();
        let mut stubborn = MockProc::stubborn(5001, "HeavyElectron");
        // Simulate process taking 20ms to finish kernel teardown after SIGKILL.
        stubborn.exit_after_kill = Some(Duration::from_millis(20));
        backend.add_proc(5001, stubborn);

        let targets = vec![app(5001, "HeavyElectron", "com.example.Heavy")];
        let outcome = TieredTerminator::new(&backend).execute(
            &targets,
            TerminationOptions {
                mode: TerminationMode::StandardWithPurge,
                grace_period: Duration::from_millis(50),
                post_kill_settle: Duration::from_millis(100),
            },
            Language::En,
            None,
        );

        assert_eq!(outcome.report.terminated_sigkill, 1);
        assert!(outcome.report.cache_purged);
        assert!(outcome.purge_error.is_none());
        assert_eq!(backend.purge_calls(), 1);
        assert!(
            !backend.purge_saw_live_killed(),
            "Purge must execute after SIGKILL-ed processes finish settling"
        );
    }

    #[test]
    fn test_standard_with_purge_captures_purge_failure() {
        let backend = MockBackend::new();
        backend.set_purge_error(Some("Operation not permitted"));
        backend.add_proc(
            5002,
            MockProc::responsive(5002, "Notes", Duration::from_millis(5)),
        );

        let targets = vec![app(5002, "Notes", "com.example.Notes")];
        let outcome = TieredTerminator::new(&backend).execute(
            &targets,
            TerminationOptions {
                mode: TerminationMode::StandardWithPurge,
                grace_period: Duration::from_millis(50),
                post_kill_settle: Duration::from_millis(50),
            },
            Language::En,
            None,
        );

        assert_eq!(outcome.report.terminated_sigterm, 1);
        assert!(!outcome.report.cache_purged);
        assert_eq!(
            outcome.purge_error.as_deref(),
            Some("Operation not permitted")
        );
    }

    #[test]
    fn test_eperm_and_zombie_handling() {
        let backend = MockBackend::new();
        let mut root_proc = MockProc::stubborn(6001, "RootApp");
        root_proc.signal_error = Some(libc::EPERM);
        backend.add_proc(6001, root_proc);

        let mut zombie = MockProc::stubborn(6002, "ZombieApp");
        zombie.state = ProcessState::ExitingOrZombie;
        backend.add_proc(6002, zombie);

        let targets = vec![
            app(6001, "RootApp", "com.example.Root"),
            app(6002, "ZombieApp", "com.example.Zombie"),
        ];

        // Force mode reports FailedPermissionDenied accurately for EPERM.
        let out_force = TieredTerminator::new(&backend).execute(
            &targets[..1],
            TerminationOptions {
                mode: TerminationMode::ForceImmediate,
                grace_period: Duration::from_millis(10),
                post_kill_settle: Duration::ZERO,
            },
            Language::En,
            None,
        );
        assert_eq!(
            out_force.report.records[0].status_code,
            TerminationStatusCode::FailedPermissionDenied
        );

        // Standard mode treats already-exiting/zombie ESRCH cleanly without escalating.
        let out_std = TieredTerminator::new(&backend).execute(
            &targets,
            TerminationOptions {
                mode: TerminationMode::Standard,
                grace_period: Duration::from_millis(50),
                post_kill_settle: Duration::ZERO,
            },
            Language::En,
            None,
        );
        assert_eq!(out_std.report.failed, 1);
        assert_eq!(out_std.report.terminated_sigterm, 1);
        assert_eq!(out_std.report.terminated_sigkill, 0);
    }

    #[cfg(unix)]
    #[test]
    fn test_real_os_subprocess_tiered_termination_sigterm_and_sigkill() {
        use crate::platform::NativeBackend;
        use std::process::Command;

        // 1. Spawn a cooperative child that exits immediately on SIGTERM.
        let mut coop = Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .expect("spawn cooperative sleep child");
        let coop_pid = coop.id().cast_signed();

        // 2. Spawn a stubborn child that ignores SIGTERM and requires SIGKILL escalation.
        let mut stubborn = Command::new("/bin/sh")
            .args(["-c", "trap '' TERM; while true; do sleep 1; done"])
            .spawn()
            .expect("spawn SIGTERM-ignoring sh child");
        let stubborn_pid = stubborn.id().cast_signed();

        // Wait briefly so the shell installs its TERM trap before we signal it.
        std::thread::sleep(Duration::from_millis(60));

        let targets = vec![
            app(coop_pid, "CoopSleep", "com.test.coop"),
            app(stubborn_pid, "StubbornShell", "com.test.stubborn"),
        ];

        let outcome = TieredTerminator::new(&NativeBackend).execute(
            &targets,
            TerminationOptions {
                mode: TerminationMode::Standard,
                grace_period: Duration::from_millis(150),
                post_kill_settle: Duration::from_millis(50),
            },
            Language::En,
            None,
        );

        // Reap both child processes so we leave zero zombies.
        let _ = coop.wait();
        let _ = stubborn.wait();

        assert_eq!(outcome.report.total_targets, 2);
        assert_eq!(outcome.report.failed, 0);
        assert_eq!(outcome.report.terminated_sigterm, 1);
        assert_eq!(outcome.report.terminated_sigkill, 1);
    }
}
