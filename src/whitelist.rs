use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};

pub use crate::config::{
    ConfigStore, GeneralConfig, LoadedConfig, TaskCleanerConfig, WhitelistSection,
};
use crate::error::CoreResult;
use crate::i18n::{CoreMessages, Language};
pub use crate::models::{AppTarget, WhitelistMatch, WhitelistTier};
use crate::platform::process::get_caller_lineage;
use crate::policy::{self, MatchField};

/// 4-tier whitelist defense matrix evaluator.
///
/// Static L1/L2/L3 preset lookups execute directly against L1-cache-resident sorted
/// `const` tables in [`crate::policy`] with zero per-instance heap allocations, while
/// dynamic L4 user/CLI rules and `disabled_rules` are normalized into `HashSet<String>`
/// for O(1) case-insensitive Unicode matching.
#[derive(Debug, Clone)]
pub struct WhitelistManager {
    /// Non-negotiable L2 caller ancestor PID lineage.
    l2_pids: HashSet<i32>,
    /// L4 user config bundle IDs (pre-normalized).
    l4_user_bundle_ids: HashSet<String>,
    /// L4 user config display names (pre-normalized).
    l4_user_names: HashSet<String>,
    /// L4 per-invocation CLI `-k` / `--keep` overrides (pre-normalized).
    cli_keep_rules: HashSet<String>,
    /// Disabled built-in preset rules (never includes L1 critical daemons).
    disabled_rules: HashSet<String>,
    /// Path to the loaded configuration file, if any.
    pub loaded_config_path: Option<PathBuf>,
}

impl WhitelistManager {
    /// Creates a new [`WhitelistManager`] by loading configuration from `custom_config_path`
    /// (or the default path), resolving the caller's live OS lineage, and registering CLI overrides.
    #[must_use]
    pub fn new(
        custom_config_path: Option<&Path>,
        cli_keeps: &[String],
    ) -> (Self, TaskCleanerConfig) {
        let (config, config_path) = Self::load_config(custom_config_path);
        let lineage = get_caller_lineage();
        let manager = Self::from_config(&config, config_path, cli_keeps, lineage);
        (manager, config)
    }

    /// Pure deterministic constructor accepting pre-loaded configuration and explicit caller lineage.
    ///
    /// Preferred by [`crate::engine::CleanerEngine`] and unit tests to decouple whitelist
    /// evaluation from ambient filesystem and process state.
    #[must_use]
    pub fn from_config(
        config: &TaskCleanerConfig,
        loaded_config_path: Option<PathBuf>,
        cli_keeps: &[String],
        caller_lineage: HashSet<i32>,
    ) -> Self {
        let l4_user_bundle_ids = collect_normalized(&config.whitelist.bundle_ids, |_| true);
        let l4_user_names = collect_normalized(&config.whitelist.names, |_| true);
        let cli_keep_rules = collect_normalized(cli_keeps, |_| true);
        let disabled_rules = collect_normalized(&config.whitelist.disabled_rules, |raw| {
            !policy::is_critical_system_daemon(raw)
        });

        Self {
            l2_pids: caller_lineage,
            l4_user_bundle_ids,
            l4_user_names,
            cli_keep_rules,
            disabled_rules,
            loaded_config_path,
        }
    }

    /// Evaluates whether `app` is protected by any tier (default Simplified Chinese for v1 compatibility).
    #[must_use]
    pub fn check_protection(&self, app: &AppTarget) -> Option<WhitelistMatch> {
        self.check_protection_with_lang(app, Language::ZhHans)
    }

    /// Evaluates whether `app` is protected by the 4-tier defense matrix with full 24-language localization.
    ///
    /// Evaluation precedence:
    /// 1. L2 caller session lineage PIDs (non-negotiable)
    /// 2. L1 critical system daemons (`Dock`, `WindowServer`, etc. - non-negotiable)
    /// 3. Built-in L1 (Finder), L2 (terminals/IDEs), and L3 (utilities) presets unless disabled
    /// 4. L4 CLI `-k` / `--keep` overrides (takes precedence even over `disabled_rules`)
    /// 5. L4 persistent user config rules
    #[must_use]
    pub fn check_protection_with_lang(
        &self,
        app: &AppTarget,
        lang: Language,
    ) -> Option<WhitelistMatch> {
        // 1. L2 caller session lineage (non-negotiable).
        if self.l2_pids.contains(&app.pid) {
            let tier = WhitelistTier::L2ContextShell;
            return Some(WhitelistMatch {
                tier,
                tier_label: tier.localized_label(lang).to_string(),
                tier_id: tier.identifier().to_string(),
                matched_rule: CoreMessages::match_caller_lineage(app.pid, lang),
            });
        }

        let bid_norm = policy::normalize_identifier(&app.bundle_id);
        let name_norm = policy::normalize_identifier(&app.name);

        // 2. L1 critical system daemons (non-negotiable, immune to disabled_rules).
        if let Some(field) = policy::match_critical_daemon(&bid_norm, &name_norm) {
            return Some(build_tier_match(WhitelistTier::L1CoreOs, field, app, lang));
        }

        // 3. Built-in L1 (Finder) / L2 / L3 presets, suppressed only if explicitly disabled.
        let preset_disabled = !self.disabled_rules.is_empty()
            && ((!bid_norm.is_empty() && self.disabled_rules.contains(bid_norm.as_ref()))
                || (!name_norm.is_empty() && self.disabled_rules.contains(name_norm.as_ref())));

        if !preset_disabled
            && let Some((tier, field)) = policy::match_builtin_preset(&bid_norm, &name_norm)
        {
            return Some(build_tier_match(tier, field, app, lang));
        }

        // 4. L4 CLI `-k` / `--keep` overrides (honored even if a preset was previously disabled).
        if (!bid_norm.is_empty() && self.cli_keep_rules.contains(bid_norm.as_ref()))
            || (!name_norm.is_empty() && self.cli_keep_rules.contains(name_norm.as_ref()))
        {
            let tier = WhitelistTier::L4CliOverride;
            let combined = format!("{} / {}", app.name, app.bundle_id);
            return Some(WhitelistMatch {
                tier,
                tier_label: tier.localized_label(lang).to_string(),
                tier_id: tier.identifier().to_string(),
                matched_rule: CoreMessages::match_rule(tier, false, &combined, lang),
            });
        }

        // 5. L4 persistent user config rules.
        if !bid_norm.is_empty() && self.l4_user_bundle_ids.contains(bid_norm.as_ref()) {
            return Some(build_tier_match(
                WhitelistTier::L4UserConfig,
                MatchField::BundleId,
                app,
                lang,
            ));
        }
        if !name_norm.is_empty() && self.l4_user_names.contains(name_norm.as_ref()) {
            return Some(build_tier_match(
                WhitelistTier::L4UserConfig,
                MatchField::AppName,
                app,
                lang,
            ));
        }

        None
    }

    /// Partitions a slice of scanned apps into `(protected, targets)` in a single pass.
    #[must_use]
    pub fn partition_apps(
        &self,
        apps: &[AppTarget],
        lang: Language,
    ) -> (Vec<(AppTarget, WhitelistMatch)>, Vec<AppTarget>) {
        let mut protected = Vec::new();
        let mut targets = Vec::new();
        for app in apps {
            if let Some(matched) = self.check_protection_with_lang(app, lang) {
                protected.push((app.clone(), matched));
            } else {
                targets.push(app.clone());
            }
        }
        (protected, targets)
    }

    /// Returns the resolved caller ancestor PID lineage protected by L2.
    #[must_use]
    pub const fn caller_lineage(&self) -> &HashSet<i32> {
        &self.l2_pids
    }

    /// Returns the normalized set of disabled built-in preset rules.
    #[must_use]
    pub const fn disabled_rules(&self) -> &HashSet<String> {
        &self.disabled_rules
    }

    /// Returns the default configuration file path (`~/.config/mtc/config.toml` or legacy fallback).
    #[must_use]
    pub fn default_config_path() -> Option<PathBuf> {
        ConfigStore::default_config_path()
    }

    /// Returns `true` if `identifier` is a non-negotiable L1 critical system daemon.
    #[inline]
    #[must_use]
    pub fn is_critical_system_daemon(identifier: &str) -> bool {
        policy::is_critical_system_daemon(identifier)
    }

    /// Returns `true` if `identifier` belongs to the L1 Core OS default protection set.
    #[inline]
    #[must_use]
    pub fn is_l1_core_os(identifier: &str) -> bool {
        policy::is_l1_core_os(identifier)
    }

    /// Returns `true` if `identifier` matches any built-in L1, L2, or L3 preset rule.
    #[inline]
    #[must_use]
    pub fn is_builtin_preset(identifier: &str) -> bool {
        policy::is_builtin_preset(identifier)
    }

    /// Strictly loads configuration, surfacing TOML parse errors, symlink rejections, and size limits.
    ///
    /// # Errors
    /// Returns [`crate::error::CoreError`] on symlink, size limit, parse, or I/O failure.
    pub fn try_load_config(custom_path: Option<&Path>) -> CoreResult<LoadedConfig> {
        ConfigStore::try_load(custom_path)
    }

    /// Loads configuration with best-effort fallback to defaults if missing or unreadable.
    #[must_use]
    pub fn load_config(custom_path: Option<&Path>) -> (TaskCleanerConfig, Option<PathBuf>) {
        ConfigStore::load_or_default(custom_path)
    }

    /// Atomically writes the default configuration template to disk.
    ///
    /// # Errors
    /// Returns an `io::Error` if `HOME` cannot be located, target is a symlink, or I/O fails.
    pub fn generate_default_config_file(target_path: Option<&Path>) -> io::Result<PathBuf> {
        ConfigStore::generate_default_config(target_path).map_err(io::Error::from)
    }

    /// Persistently appends bundle IDs and/or display names to `config.toml`.
    ///
    /// # Errors
    /// Returns an `io::Error` if the config file is a symlink, contains corrupt TOML, or I/O fails.
    pub fn append_to_user_config(
        custom_path: Option<&Path>,
        bundle_ids: &[String],
        names: &[String],
    ) -> io::Result<(PathBuf, usize)> {
        ConfigStore::append_rules(custom_path, bundle_ids, names).map_err(io::Error::from)
    }

    /// Automatically classifies and adds an identifier (Bundle ID or app name) to `config.toml`.
    ///
    /// # Errors
    /// Returns an `io::Error` on empty input, corrupt TOML, symlink rejection, or I/O failure.
    pub fn add_identifier_to_config(
        custom_path: Option<&Path>,
        identifier: &str,
    ) -> io::Result<(PathBuf, bool)> {
        ConfigStore::add_identifier(custom_path, identifier).map_err(io::Error::from)
    }

    /// Removes an identifier from user whitelist rules (recording a tombstone in `disabled_rules`
    /// only for removable built-in presets).
    ///
    /// # Errors
    /// Returns `PermissionDenied` for L1 critical system daemons, `InvalidInput` for empty input,
    /// or `InvalidData`/I/O errors on corrupt or inaccessible config files.
    pub fn remove_identifier_from_config(
        custom_path: Option<&Path>,
        identifier: &str,
    ) -> io::Result<(PathBuf, bool)> {
        ConfigStore::remove_identifier(custom_path, identifier).map_err(io::Error::from)
    }

    /// Persists the preferred language code (`"auto"` clears the override) into `config.toml`.
    ///
    /// # Errors
    /// Returns an `io::Error` on empty input, symlink rejection, corrupt TOML, or I/O failure.
    pub fn set_language_in_config(
        custom_path: Option<&Path>,
        lang_code: &str,
    ) -> io::Result<(PathBuf, bool)> {
        ConfigStore::set_language(custom_path, lang_code).map_err(io::Error::from)
    }
}

fn collect_normalized<F>(items: &[String], predicate: F) -> HashSet<String>
where
    F: Fn(&str) -> bool,
{
    let mut set = HashSet::with_capacity(items.len());
    for item in items {
        let trimmed = item.trim();
        if !trimmed.is_empty() && predicate(trimmed) {
            set.insert(policy::normalize_identifier(trimmed).into_owned());
        }
    }
    set
}

fn build_tier_match(
    tier: WhitelistTier,
    field: MatchField,
    app: &AppTarget,
    lang: Language,
) -> WhitelistMatch {
    let (is_bundle_id, value) = match field {
        MatchField::BundleId => (true, app.bundle_id.as_str()),
        MatchField::AppName => (false, app.name.as_str()),
    };
    WhitelistMatch {
        tier,
        tier_label: tier.localized_label(lang).to_string(),
        tier_id: tier.identifier().to_string(),
        matched_rule: CoreMessages::match_rule(tier, is_bundle_id, value, lang),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_whitelist_l1_core_os() {
        let dummy = Path::new("/nonexistent/test/config.toml");
        let (manager, _) = WhitelistManager::new(Some(dummy), &[]);
        let finder = AppTarget {
            pid: 100,
            name: "访达".to_string(),
            bundle_id: "com.apple.finder".to_string(),
        };
        let res = manager.check_protection(&finder);
        assert!(res.is_some());
        let matched = res.unwrap();
        assert_eq!(matched.tier, WhitelistTier::L1CoreOs);

        // Verify name-only system daemon matching (e.g., SystemUIServer without bundle_id).
        let sys_ui = AppTarget {
            pid: 105,
            name: "SystemUIServer".to_string(),
            bundle_id: String::new(),
        };
        let res_ui = manager.check_protection(&sys_ui);
        assert!(res_ui.is_some());
        assert_eq!(res_ui.unwrap().tier, WhitelistTier::L1CoreOs);
    }

    #[test]
    fn test_whitelist_l2_context_shell() {
        let dummy = Path::new("/nonexistent/test/config.toml");
        let (manager, _) = WhitelistManager::new(Some(dummy), &[]);
        let ghostty = AppTarget {
            pid: 101,
            name: "Ghostty".to_string(),
            bundle_id: "com.mitchellh.ghostty".to_string(),
        };
        let res = manager.check_protection(&ghostty);
        assert!(res.is_some());
        let matched = res.unwrap();
        assert_eq!(matched.tier, WhitelistTier::L2ContextShell);

        // Verify current process PID protection.
        let my_app = AppTarget {
            pid: std::process::id().cast_signed(),
            name: "SomeApp".to_string(),
            bundle_id: "com.example.some".to_string(),
        };
        let res_pid = manager.check_protection(&my_app);
        assert!(res_pid.is_some());
        assert_eq!(res_pid.unwrap().tier, WhitelistTier::L2ContextShell);
    }

    #[test]
    fn test_whitelist_l3_utilities() {
        let dummy = Path::new("/nonexistent/test/config.toml");
        let (manager, _) = WhitelistManager::new(Some(dummy), &[]);
        let raycast = AppTarget {
            pid: 102,
            name: "Raycast".to_string(),
            bundle_id: "com.raycast.macos".to_string(),
        };
        let res = manager.check_protection(&raycast);
        assert!(res.is_some());
        assert_eq!(res.unwrap().tier, WhitelistTier::L3PersistentUtilities);
    }

    #[test]
    fn test_whitelist_l4_cli_keep() {
        let dummy = Path::new("/nonexistent/test/config.toml");
        let cli_keeps = vec!["com.google.Chrome".to_string(), "Slack".to_string()];
        let (manager, _) = WhitelistManager::new(Some(dummy), &cli_keeps);

        let chrome = AppTarget {
            pid: 103,
            name: "Google Chrome".to_string(),
            bundle_id: "com.google.Chrome".to_string(),
        };
        let res = manager.check_protection(&chrome);
        assert!(res.is_some());
        assert_eq!(res.unwrap().tier, WhitelistTier::L4CliOverride);

        let slack = AppTarget {
            pid: 104,
            name: "Slack".to_string(),
            bundle_id: "com.tinyspeck.slackmacgap".to_string(),
        };
        let res_slack = manager.check_protection(&slack);
        assert!(res_slack.is_some());
        assert_eq!(res_slack.unwrap().tier, WhitelistTier::L4CliOverride);
    }

    #[test]
    fn test_cli_keep_overrides_disabled_preset_rule() {
        let mut config = TaskCleanerConfig::default();
        config
            .whitelist
            .disabled_rules
            .push("com.apple.finder".to_string());

        let manager =
            WhitelistManager::from_config(&config, None, &["Finder".to_string()], HashSet::new());
        let finder = AppTarget {
            pid: 500,
            name: "Finder".to_string(),
            bundle_id: "com.apple.finder".to_string(),
        };

        let matched = manager
            .check_protection_with_lang(&finder, Language::En)
            .expect("CLI -k keep flag must protect Finder even when disabled in config");
        assert_eq!(matched.tier, WhitelistTier::L4CliOverride);
    }

    #[test]
    fn test_unicode_case_insensitive_user_config_matching() {
        let mut config = TaskCleanerConfig::default();
        config.whitelist.names.push("Übersicht".to_string());

        let manager = WhitelistManager::from_config(&config, None, &[], HashSet::new());
        let app = AppTarget {
            pid: 700,
            name: "übersicht".to_string(),
            bundle_id: "tracesOf.Uebersicht".to_string(),
        };
        let matched = manager
            .check_protection_with_lang(&app, Language::De)
            .expect("Unicode case folding must match Übersicht == übersicht");
        assert_eq!(matched.tier, WhitelistTier::L4UserConfig);
        assert!(matched.matched_rule.contains("Benutzerkonfig"));
    }

    #[test]
    fn test_whitelist_unmatched_target() {
        let dummy = Path::new("/nonexistent/test/config.toml");
        let (manager, _) = WhitelistManager::new(Some(dummy), &[]);
        let unknown = AppTarget {
            pid: 99999,
            name: "RandomBloatwareApp".to_string(),
            bundle_id: "com.random.bloatware".to_string(),
        };
        assert!(manager.check_protection(&unknown).is_none());
    }

    #[test]
    fn test_append_to_user_config() {
        let temp_dir = std::env::temp_dir().join(format!("tc_test_{}", std::process::id()));
        let config_path = temp_dir.join("test_config.toml");

        let res1 =
            WhitelistManager::add_identifier_to_config(Some(&config_path), "com.spotify.client");
        assert!(res1.is_ok());
        let (_, is_new1) = res1.unwrap();
        assert!(is_new1);

        let res2 =
            WhitelistManager::add_identifier_to_config(Some(&config_path), "com.spotify.client");
        assert!(res2.is_ok());
        let (_, is_new2) = res2.unwrap();
        assert!(!is_new2);

        let res3 = WhitelistManager::add_identifier_to_config(Some(&config_path), "网易云音乐");
        assert!(res3.is_ok());
        let (_, is_new3) = res3.unwrap();
        assert!(is_new3);

        let (config, _) = WhitelistManager::load_config(Some(&config_path));
        assert!(
            config
                .whitelist
                .bundle_ids
                .contains(&"com.spotify.client".to_string())
        );
        assert!(config.whitelist.names.contains(&"网易云音乐".to_string()));

        let res_remove = WhitelistManager::remove_identifier_from_config(
            Some(&config_path),
            "com.mitchellh.ghostty",
        );
        assert!(res_remove.is_ok());

        let (manager, _) = WhitelistManager::new(Some(&config_path), &[]);
        let ghostty = AppTarget {
            pid: 101,
            name: "Ghostty".to_string(),
            bundle_id: "com.mitchellh.ghostty".to_string(),
        };
        assert!(manager.check_protection(&ghostty).is_none());

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn test_cannot_remove_critical_daemons_and_can_remove_finder() {
        let temp_dir = std::env::temp_dir().join(format!("tc_crit_test_{}", std::process::id()));
        let config_path = temp_dir.join("test_config.toml");

        let res_dock = WhitelistManager::remove_identifier_from_config(Some(&config_path), "Dock");
        assert!(res_dock.is_err());
        assert_eq!(
            res_dock.unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );

        let res_finder =
            WhitelistManager::remove_identifier_from_config(Some(&config_path), "com.apple.finder");
        assert!(res_finder.is_ok());

        let (manager, _) = WhitelistManager::new(Some(&config_path), &[]);
        let finder_app = AppTarget {
            pid: 9999,
            name: "Finder".to_string(),
            bundle_id: "com.apple.finder".to_string(),
        };
        assert!(manager.check_protection(&finder_app).is_none());

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[cfg(unix)]
    #[test]
    fn test_symlink_config_overwrite_rejected() {
        let temp_dir = std::env::temp_dir().join(format!("tc_sym_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&temp_dir);
        let real_file = temp_dir.join("real_target.toml");
        let symlink_path = temp_dir.join("symlink_config.toml");

        std::fs::write(&real_file, "# original\n").unwrap();
        std::os::unix::fs::symlink(&real_file, &symlink_path).unwrap();

        let res = WhitelistManager::generate_default_config_file(Some(&symlink_path));
        assert!(res.is_err());
        assert_eq!(
            res.unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );

        let _ = std::fs::remove_dir_all(temp_dir);
    }
}
