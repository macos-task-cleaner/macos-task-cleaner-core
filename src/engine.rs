use std::path::Path;
use std::time::{Duration, Instant};

use crate::config::{ConfigStore, TaskCleanerConfig};
use crate::error::CoreResult;
use crate::i18n::Language;
use crate::models::{
    CleanOutcome, CleanPlan, TerminationEvent, TerminationMode, TerminationOptions,
};
use crate::platform::{NativeBackend, SystemBackend};
use crate::terminator::TieredTerminator;
use crate::whitelist::WhitelistManager;

/// High-level v2 orchestration engine uniting scanning, 4-tier whitelist planning,
/// and tiered termination behind an injectable [`SystemBackend`].
///
/// Use [`CleanerEngine::new`] for production macOS execution, or
/// [`CleanerEngine::with_backend`] for deterministic testing and custom host integration.
#[derive(Debug, Clone)]
pub struct CleanerEngine<B: SystemBackend = NativeBackend> {
    backend: B,
    whitelist: WhitelistManager,
    config: TaskCleanerConfig,
    lang: Language,
}

impl CleanerEngine<NativeBackend> {
    /// Initializes a production [`CleanerEngine`] backed by [`NativeBackend`],
    /// performing best-effort config loading (falling back to defaults if missing).
    #[must_use]
    pub fn new(custom_config_path: Option<&Path>, cli_keeps: &[String], lang: Language) -> Self {
        let (config, config_path) = ConfigStore::load_or_default(custom_config_path);
        let backend = NativeBackend;
        let lineage = backend.caller_lineage();
        let whitelist = WhitelistManager::from_config(&config, config_path, cli_keeps, lineage);
        Self {
            backend,
            whitelist,
            config,
            lang,
        }
    }

    /// Strictly initializes a production [`CleanerEngine`], surfacing config parse,
    /// symlink, or size-limit errors instead of silently ignoring them.
    ///
    /// # Errors
    /// Returns [`crate::error::CoreError`] if the configuration file exists but is invalid.
    pub fn try_new(
        custom_config_path: Option<&Path>,
        cli_keeps: &[String],
        lang: Language,
    ) -> CoreResult<Self> {
        let loaded = ConfigStore::try_load(custom_config_path)?;
        let backend = NativeBackend;
        let lineage = backend.caller_lineage();
        let whitelist =
            WhitelistManager::from_config(&loaded.config, loaded.path, cli_keeps, lineage);
        Ok(Self {
            backend,
            whitelist,
            config: loaded.config,
            lang,
        })
    }
}

impl<B: SystemBackend> CleanerEngine<B> {
    /// Constructs a [`CleanerEngine`] with a custom [`SystemBackend`] and pre-loaded config.
    #[must_use]
    pub fn with_backend(
        backend: B,
        config: TaskCleanerConfig,
        config_path: Option<std::path::PathBuf>,
        cli_keeps: &[String],
        lang: Language,
    ) -> Self {
        let lineage = backend.caller_lineage();
        let whitelist = WhitelistManager::from_config(&config, config_path, cli_keeps, lineage);
        Self {
            backend,
            whitelist,
            config,
            lang,
        }
    }

    /// Returns a reference to the active [`WhitelistManager`].
    #[must_use]
    pub const fn whitelist(&self) -> &WhitelistManager {
        &self.whitelist
    }

    /// Returns the loaded [`TaskCleanerConfig`].
    #[must_use]
    pub const fn config(&self) -> &TaskCleanerConfig {
        &self.config
    }

    /// Returns the configured [`Language`].
    #[must_use]
    pub const fn language(&self) -> Language {
        self.lang
    }

    /// Returns default [`TerminationOptions`] derived from the loaded configuration.
    #[must_use]
    pub fn default_options(&self, mode: TerminationMode) -> TerminationOptions {
        TerminationOptions {
            mode,
            grace_period: Duration::from_millis(self.config.general.grace_period_ms),
            ..TerminationOptions::default()
        }
    }

    /// Scans foreground applications and builds a read-only dry-run [`CleanPlan`]
    /// without dispatching any signals.
    #[must_use]
    pub fn plan(&self) -> CleanPlan {
        let scan_start = Instant::now();
        let scanned = self.backend.scan_foreground_apps();
        let (protected, targets) = self.whitelist.partition_apps(&scanned, self.lang);
        CleanPlan {
            scanned,
            protected,
            targets,
            scan_duration_ms: scan_start.elapsed().as_secs_f64() * 1000.0,
            config_path: self.whitelist.loaded_config_path.clone(),
        }
    }

    /// Executes a previously computed [`CleanPlan`] with the specified [`TerminationOptions`].
    #[must_use]
    pub fn execute_plan(&self, plan: &CleanPlan, options: TerminationOptions) -> CleanOutcome {
        TieredTerminator::new(&self.backend).execute(&plan.targets, options, self.lang, None)
    }

    /// Executes a [`CleanPlan`] while streaming real-time [`TerminationEvent`] updates to `observer`.
    pub fn execute_plan_with_observer<F>(
        &self,
        plan: &CleanPlan,
        options: TerminationOptions,
        mut observer: F,
    ) -> CleanOutcome
    where
        F: FnMut(TerminationEvent<'_>),
    {
        TieredTerminator::new(&self.backend).execute(
            &plan.targets,
            options,
            self.lang,
            Some(&mut observer),
        )
    }

    /// Convenience one-shot workflow: scans foreground apps, applies 4-tier filtering,
    /// and executes tiered termination in one call.
    #[must_use]
    pub fn clean(&self, options: TerminationOptions) -> CleanOutcome {
        let plan = self.plan();
        self.execute_plan(&plan, options)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{AppTarget, TerminationStatusCode, WhitelistTier};
    use crate::terminator::mock::{MockBackend, MockProc};

    #[test]
    fn test_cleaner_engine_end_to_end_plan_and_execute() {
        let apps = vec![
            AppTarget {
                pid: 100,
                name: "Finder".to_string(),
                bundle_id: "com.apple.finder".to_string(),
            },
            AppTarget {
                pid: 200,
                name: "Ghostty".to_string(),
                bundle_id: "com.mitchellh.ghostty".to_string(),
            },
            AppTarget {
                pid: 300,
                name: "Safari".to_string(),
                bundle_id: "com.apple.Safari".to_string(),
            },
            AppTarget {
                pid: 400,
                name: "Slack".to_string(),
                bundle_id: "com.tinyspeck.slackmacgap".to_string(),
            },
        ];

        let backend = MockBackend::new().with_lineage([200]).with_apps(apps);
        backend.add_proc(
            300,
            MockProc::responsive(300, "Safari", Duration::from_millis(5)),
        );
        backend.add_proc(400, MockProc::stubborn(400, "Slack"));

        let mut config = TaskCleanerConfig::default();
        config.general.grace_period_ms = 50;

        let engine = CleanerEngine::with_backend(
            backend,
            config,
            None,
            &["Slack".to_string()],
            Language::En,
        );

        let plan = engine.plan();
        assert_eq!(plan.scanned.len(), 4);
        assert_eq!(plan.protected.len(), 3);
        assert_eq!(plan.targets.len(), 1);
        assert_eq!(plan.targets[0].bundle_id, "com.apple.Safari");

        // Verify tier assignments in plan.
        assert_eq!(plan.protected[0].1.tier, WhitelistTier::L1CoreOs);
        assert_eq!(plan.protected[1].1.tier, WhitelistTier::L2ContextShell);
        assert_eq!(plan.protected[2].1.tier, WhitelistTier::L4CliOverride);

        let mut completed_codes = Vec::new();
        let outcome = engine.execute_plan_with_observer(
            &plan,
            engine.default_options(TerminationMode::Standard),
            |ev| {
                if let TerminationEvent::TargetCompleted { record } = ev {
                    completed_codes.push(record.status_code);
                }
            },
        );

        assert_eq!(outcome.report.terminated_sigterm, 1);
        assert_eq!(outcome.report.failed, 0);
        assert_eq!(completed_codes, vec![TerminationStatusCode::SuccessSigterm]);
    }
}
