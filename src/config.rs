use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::policy;

/// Maximum configuration file size accepted by the loader (1 MiB) to defend against memory DoS.
pub const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Top-level user configuration schema (`~/.config/mtc/config.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TaskCleanerConfig {
    #[serde(default)]
    pub general: GeneralConfig,
    #[serde(default)]
    pub whitelist: WhitelistSection,
}

/// `[general]` section of `config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneralConfig {
    #[serde(default = "default_grace_period")]
    pub grace_period_ms: u64,
    #[serde(default = "default_dry_run")]
    pub default_dry_run: bool,
    #[serde(default)]
    pub language: Option<String>,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            grace_period_ms: default_grace_period(),
            default_dry_run: default_dry_run(),
            language: None,
        }
    }
}

const fn default_grace_period() -> u64 {
    400
}

const fn default_dry_run() -> bool {
    true
}

/// `[whitelist]` section of `config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct WhitelistSection {
    #[serde(default)]
    pub bundle_ids: Vec<String>,
    #[serde(default)]
    pub names: Vec<String>,
    #[serde(default)]
    pub disabled_rules: Vec<String>,
}

/// Outcome of loading a configuration file via [`ConfigStore::try_load`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedConfig {
    pub config: TaskCleanerConfig,
    pub path: Option<PathBuf>,
}

/// Default configuration file template written by `--init-config`.
pub const DEFAULT_CONFIG_TEMPLATE: &str = r#"# macOS Task Cleaner (mtc) configuration
# Location: ~/.config/mtc/config.toml (fallback: ~/.config/taskcleaner/config.toml)

[general]
# Grace-period polling timeout before SIGKILL fallback (milliseconds, default: 400)
grace_period_ms = 400

# Default dry-run behavior (true: preview only unless -e is passed; false: execute cleanup)
default_dry_run = false

[whitelist]
# Persistent user whitelist by Bundle Identifier (recommended across system locales)
bundle_ids = [
    # "com.apple.Music",
    # "com.spotify.client",
    # "com.netease.163music",
    # "com.tencent.xinWeChat",
]

# Persistent user whitelist by Application Display Name
names = [
    # "Music",
    # "Spotify",
    # "Slack",
]
"#;

/// Hardened configuration persistence manager with symlink protection,
/// bounded TOCTOU-safe reads, and atomic `fsync` + `rename` writes.
pub struct ConfigStore;

impl ConfigStore {
    /// Resolves the default configuration file path:
    /// prefers `~/.config/mtc/config.toml`, falls back to legacy `~/.config/taskcleaner/config.toml`.
    #[must_use]
    pub fn default_config_path() -> Option<PathBuf> {
        let home = std::env::var_os("HOME")?;
        let home_path = PathBuf::from(home);
        let mtc_path = home_path.join(".config/mtc/config.toml");
        if mtc_path.exists() {
            return Some(mtc_path);
        }
        let legacy_path = home_path.join(".config/taskcleaner/config.toml");
        if legacy_path.exists() {
            return Some(legacy_path);
        }
        Some(mtc_path)
    }

    /// Resolves a custom or default configuration path, failing if `HOME` is unset.
    fn resolve_path(custom_path: Option<&Path>) -> CoreResult<PathBuf> {
        custom_path
            .map(Path::to_path_buf)
            .or_else(Self::default_config_path)
            .ok_or(CoreError::HomeDirectoryUnavailable)
    }

    /// Strictly loads and parses a configuration file with bounded reads and symlink checks.
    ///
    /// Returns `Ok(LoadedConfig { config: Default, path: None })` when the file does not exist.
    /// Returns `Err` when the file exists but is a symlink, exceeds [`MAX_CONFIG_BYTES`],
    /// cannot be read, or contains invalid TOML syntax.
    ///
    /// # Errors
    /// Returns [`CoreError`] on symlink rejection, size cap violation, I/O error, or TOML parse error.
    pub fn try_load(custom_path: Option<&Path>) -> CoreResult<LoadedConfig> {
        let Some(path) = custom_path
            .map(Path::to_path_buf)
            .or_else(Self::default_config_path)
        else {
            return Ok(LoadedConfig {
                config: TaskCleanerConfig::default(),
                path: None,
            });
        };

        let content = match read_config_bounded(&path) {
            Ok(text) => text,
            Err(CoreError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                return Ok(LoadedConfig {
                    config: TaskCleanerConfig::default(),
                    path: None,
                });
            }
            Err(err) => return Err(err),
        };

        let mut config: TaskCleanerConfig =
            toml::from_str(&content).map_err(|source| CoreError::ConfigParse {
                path: path.clone(),
                source,
            })?;

        // Strip any hand-edited attempt to disable L1 critical system daemons.
        config
            .whitelist
            .disabled_rules
            .retain(|rule| !policy::is_critical_system_daemon(rule));

        Ok(LoadedConfig {
            config,
            path: Some(path),
        })
    }

    /// Best-effort configuration loader returning default config if missing or unreadable.
    #[must_use]
    pub fn load_or_default(custom_path: Option<&Path>) -> (TaskCleanerConfig, Option<PathBuf>) {
        match Self::try_load(custom_path) {
            Ok(loaded) => (loaded.config, loaded.path),
            Err(_) => (TaskCleanerConfig::default(), None),
        }
    }

    /// Writes the default configuration file template atomically.
    ///
    /// # Errors
    /// Returns [`CoreError`] if `HOME` cannot be resolved, target is a symlink, or disk I/O fails.
    pub fn generate_default_config(target_path: Option<&Path>) -> CoreResult<PathBuf> {
        let path = Self::resolve_path(target_path)?;
        atomic_write_config(&path, DEFAULT_CONFIG_TEMPLATE)?;
        Ok(path)
    }

    /// Loads an existing configuration file for mutation, creating the default template first
    /// if the file does not exist yet.
    ///
    /// Unlike silent fallback loaders, this fails with [`CoreError::ConfigParse`] if an
    /// existing config file contains invalid TOML so user data is never silently overwritten.
    fn load_for_mutation(path: &Path) -> CoreResult<TaskCleanerConfig> {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CoreError::SymlinkRejected {
                        path: path.to_path_buf(),
                    });
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                atomic_write_config(path, DEFAULT_CONFIG_TEMPLATE)?;
            }
            Err(source) => return Err(CoreError::io_with_path(path, source)),
        }

        let content = read_config_bounded(path)?;
        toml::from_str(&content).map_err(|source| CoreError::ConfigParse {
            path: path.to_path_buf(),
            source,
        })
    }

    /// Persistently appends bundle IDs and/or display names to `config.toml`,
    /// clearing any conflicting entries in `disabled_rules`.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the path is invalid, a symlink, unreadable, or contains corrupt TOML.
    pub fn append_rules(
        custom_path: Option<&Path>,
        bundle_ids: &[String],
        names: &[String],
    ) -> CoreResult<(PathBuf, usize)> {
        let path = Self::resolve_path(custom_path)?;
        let mut config = Self::load_for_mutation(&path)?;

        let mut added_count = 0usize;
        let mut modified = false;

        for bid in bundle_ids {
            let trimmed = bid.trim();
            if trimmed.is_empty() {
                continue;
            }
            let norm = policy::normalize_identifier(trimmed);
            let before_disabled = config.whitelist.disabled_rules.len();
            config.whitelist.disabled_rules.retain(|d| {
                let d_norm = policy::normalize_identifier(d);
                if policy::is_finder(trimmed) && policy::is_finder(d) {
                    return false;
                }
                d_norm != norm
            });
            if config.whitelist.disabled_rules.len() != before_disabled {
                modified = true;
            }

            if !config
                .whitelist
                .bundle_ids
                .iter()
                .any(|existing| policy::normalize_identifier(existing) == norm)
            {
                config.whitelist.bundle_ids.push(trimmed.to_string());
                added_count += 1;
                modified = true;
            }
        }

        for name in names {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                continue;
            }
            let norm = policy::normalize_identifier(trimmed);
            let before_disabled = config.whitelist.disabled_rules.len();
            config.whitelist.disabled_rules.retain(|d| {
                let d_norm = policy::normalize_identifier(d);
                if policy::is_finder(trimmed) && policy::is_finder(d) {
                    return false;
                }
                d_norm != norm
            });
            if config.whitelist.disabled_rules.len() != before_disabled {
                modified = true;
            }

            if !config
                .whitelist
                .names
                .iter()
                .any(|existing| policy::normalize_identifier(existing) == norm)
            {
                config.whitelist.names.push(trimmed.to_string());
                added_count += 1;
                modified = true;
            }
        }

        if modified {
            let serialized = toml::to_string_pretty(&config).map_err(CoreError::ConfigSerialize)?;
            atomic_write_config(&path, &serialized)?;
        }

        Ok((path, added_count))
    }

    /// Automatically classifies an identifier (Bundle ID vs display name) and adds it to `config.toml`.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the identifier is empty or configuration I/O fails.
    pub fn add_identifier(
        custom_path: Option<&Path>,
        identifier: &str,
    ) -> CoreResult<(PathBuf, bool)> {
        let trimmed = identifier.trim();
        if trimmed.is_empty() {
            return Err(CoreError::EmptyIdentifier);
        }
        let is_bundle_id = trimmed.contains('.') && !trimmed.contains(' ');
        let (path, count) = if is_bundle_id {
            Self::append_rules(custom_path, &[trimmed.to_string()], &[])?
        } else {
            Self::append_rules(custom_path, &[], &[trimmed.to_string()])?
        };
        Ok((path, count > 0))
    }

    /// Removes an identifier from user whitelist rules, recording it in `disabled_rules`
    /// only when it matches a removable built-in preset (such as Finder or L2/L3 tools).
    ///
    /// # Errors
    /// Returns [`CoreError::CriticalDaemonProtected`] (`PermissionDenied`) for L1 critical
    /// system daemons, [`CoreError::EmptyIdentifier`] for blank input, or config I/O errors.
    pub fn remove_identifier(
        custom_path: Option<&Path>,
        identifier: &str,
    ) -> CoreResult<(PathBuf, bool)> {
        let trimmed = identifier.trim();
        if trimmed.is_empty() {
            return Err(CoreError::EmptyIdentifier);
        }
        if policy::is_critical_system_daemon(trimmed) {
            return Err(CoreError::CriticalDaemonProtected {
                identifier: trimmed.to_string(),
            });
        }

        let path = Self::resolve_path(custom_path)?;
        let mut config = Self::load_for_mutation(&path)?;

        let norm = policy::normalize_identifier(trimmed);
        let mut modified = false;

        let initial_b_len = config.whitelist.bundle_ids.len();
        config
            .whitelist
            .bundle_ids
            .retain(|b| policy::normalize_identifier(b) != norm);
        if config.whitelist.bundle_ids.len() != initial_b_len {
            modified = true;
        }

        let initial_n_len = config.whitelist.names.len();
        config
            .whitelist
            .names
            .retain(|n| policy::normalize_identifier(n) != norm);
        if config.whitelist.names.len() != initial_n_len {
            modified = true;
        }

        // Only built-in L1 (Finder) / L2 / L3 presets require a `disabled_rules` tombstone.
        if policy::is_builtin_preset(trimmed)
            && !config
                .whitelist
                .disabled_rules
                .iter()
                .any(|d| policy::normalize_identifier(d) == norm)
        {
            config.whitelist.disabled_rules.push(trimmed.to_string());
            modified = true;
        }

        if modified {
            let serialized = toml::to_string_pretty(&config).map_err(CoreError::ConfigSerialize)?;
            atomic_write_config(&path, &serialized)?;
        }

        Ok((path, modified))
    }

    /// Persists the preferred language code (`"auto"` clears the override) into `config.toml`.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the path is invalid, a symlink, corrupted TOML, or I/O fails.
    pub fn set_language(
        custom_path: Option<&Path>,
        lang_code: &str,
    ) -> CoreResult<(PathBuf, bool)> {
        let trimmed = lang_code.trim();
        if trimmed.is_empty() {
            return Err(CoreError::EmptyIdentifier);
        }

        let path = Self::resolve_path(custom_path)?;
        let mut config = Self::load_for_mutation(&path)?;

        let is_modified = if trimmed.eq_ignore_ascii_case("auto") {
            let was_some = config.general.language.is_some();
            config.general.language = None;
            was_some
        } else {
            let is_diff = config.general.language.as_deref() != Some(trimmed);
            config.general.language = Some(trimmed.to_string());
            is_diff
        };

        if is_modified {
            let serialized = toml::to_string_pretty(&config).map_err(CoreError::ConfigSerialize)?;
            atomic_write_config(&path, &serialized)?;
        }

        Ok((path, is_modified))
    }
}

/// Reads a configuration file with symlink rejection and strict upper-bound byte capping
/// to eliminate `stat`-vs-`read` TOCTOU races and memory exhaustion risks.
fn read_config_bounded(path: &Path) -> CoreResult<String> {
    let meta =
        fs::symlink_metadata(path).map_err(|source| CoreError::io_with_path(path, source))?;
    if meta.file_type().is_symlink() {
        return Err(CoreError::SymlinkRejected {
            path: path.to_path_buf(),
        });
    }
    if !meta.file_type().is_file() {
        return Err(CoreError::InvalidConfigPath {
            path: path.to_path_buf(),
            reason: "configuration path is not a regular file",
        });
    }

    let file = File::open(path).map_err(|source| CoreError::io_with_path(path, source))?;
    let mut limited = file.take(MAX_CONFIG_BYTES + 1);
    let mut bytes = Vec::with_capacity((meta.len().min(MAX_CONFIG_BYTES)) as usize);
    limited
        .read_to_end(&mut bytes)
        .map_err(|source| CoreError::io_with_path(path, source))?;

    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(CoreError::ConfigTooLarge {
            path: path.to_path_buf(),
            max_bytes: MAX_CONFIG_BYTES,
        });
    }

    String::from_utf8(bytes).map_err(|e| {
        CoreError::io_with_path(
            path,
            io::Error::new(io::ErrorKind::InvalidData, e.to_string()),
        )
    })
}

/// Atomically writes configuration content via a same-directory exclusive temporary file
/// (`O_CREAT | O_EXCL`, mode `0o600`), `sync_all`, and atomic `rename`.
///
/// Rejects symlinks and directory targets to prevent symlink-following attacks.
pub(crate) fn atomic_write_config(target_path: &Path, content: &str) -> CoreResult<()> {
    match fs::symlink_metadata(target_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::SymlinkRejected {
                    path: target_path.to_path_buf(),
                });
            }
            if meta.file_type().is_dir() {
                return Err(CoreError::InvalidConfigPath {
                    path: target_path.to_path_buf(),
                    reason: "target path points to a directory",
                });
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(source) => return Err(CoreError::io_with_path(target_path, source)),
    }

    let parent = target_path
        .parent()
        .ok_or_else(|| CoreError::InvalidConfigPath {
            path: target_path.to_path_buf(),
            reason: "missing parent directory",
        })?;
    if !parent.as_os_str().is_empty() {
        fs::create_dir_all(parent).map_err(|source| CoreError::io_with_path(parent, source))?;
    }

    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config.toml");
    let pid = std::process::id();

    let mut tmp_path = PathBuf::new();
    let mut created_file: Option<File> = None;

    for _ in 0..16 {
        let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{file_name}.tmp.{pid}.{seq}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(file) => {
                tmp_path = candidate;
                created_file = Some(file);
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(source) => return Err(CoreError::io_with_path(candidate, source)),
        }
    }

    let mut file = created_file.ok_or_else(|| {
        CoreError::io_with_path(
            target_path,
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "failed to allocate unique temporary config file",
            ),
        )
    })?;

    let write_res = (|| -> io::Result<()> {
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        Ok(())
    })();

    drop(file);

    if let Err(source) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(CoreError::io_with_path(&tmp_path, source));
    }

    if let Err(source) = fs::rename(&tmp_path, target_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CoreError::io_with_path(target_path, source));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_test_dir(tag: &str) -> PathBuf {
        let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("mtc_cfg_{tag}_{}_{}", std::process::id(), seq))
    }

    #[test]
    fn test_corrupt_toml_is_never_silently_wiped_on_mutation() {
        let dir = unique_test_dir("corrupt");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        let bad_toml = "[general]\ngrace_period_ms = \"not_a_number\"\n";
        fs::write(&path, bad_toml).unwrap();

        let err = ConfigStore::add_identifier(Some(&path), "com.example.App").unwrap_err();
        assert!(matches!(err, CoreError::ConfigParse { .. }));
        // Verify original file contents were preserved intact!
        assert_eq!(fs::read_to_string(&path).unwrap(), bad_toml);

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn test_remove_non_preset_does_not_pollute_disabled_rules() {
        let dir = unique_test_dir("non_preset");
        let path = dir.join("config.toml");

        let (_, added) = ConfigStore::add_identifier(Some(&path), "com.spotify.client").unwrap();
        assert!(added);

        let (_, removed) =
            ConfigStore::remove_identifier(Some(&path), "com.spotify.client").unwrap();
        assert!(removed);

        let loaded = ConfigStore::try_load(Some(&path)).unwrap();
        assert!(loaded.config.whitelist.bundle_ids.is_empty());
        assert!(
            loaded.config.whitelist.disabled_rules.is_empty(),
            "Removing a custom non-preset rule must not leave a tombstone in disabled_rules"
        );

        // Removing a non-existent, non-preset app reports unmodified.
        let (_, removed_again) =
            ConfigStore::remove_identifier(Some(&path), "com.unknown.NeverExisted").unwrap();
        assert!(!removed_again);

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn test_set_language_preserves_generated_default_dry_run() {
        let dir = unique_test_dir("lang");
        let path = dir.join("config.toml");

        let (_, modified) = ConfigStore::set_language(Some(&path), "en").unwrap();
        assert!(modified);

        let loaded = ConfigStore::try_load(Some(&path)).unwrap();
        assert_eq!(loaded.config.general.language.as_deref(), Some("en"));
        assert!(
            !loaded.config.general.default_dry_run,
            "set_language must preserve template default_dry_run = false"
        );

        let (_, reset_mod) = ConfigStore::set_language(Some(&path), "auto").unwrap();
        assert!(reset_mod);
        let reloaded = ConfigStore::try_load(Some(&path)).unwrap();
        assert_eq!(reloaded.config.general.language, None);

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn test_empty_identifiers_rejected() {
        let dir = unique_test_dir("empty");
        let path = dir.join("config.toml");

        assert!(matches!(
            ConfigStore::add_identifier(Some(&path), "   "),
            Err(CoreError::EmptyIdentifier)
        ));
        assert!(matches!(
            ConfigStore::remove_identifier(Some(&path), ""),
            Err(CoreError::EmptyIdentifier)
        ));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn test_oversized_config_rejected() {
        let dir = unique_test_dir("oversized");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("huge.toml");
        let oversized = "#".repeat((MAX_CONFIG_BYTES + 64) as usize);
        fs::write(&path, oversized).unwrap();

        let res = ConfigStore::try_load(Some(&path));
        assert!(matches!(res, Err(CoreError::ConfigTooLarge { .. })));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn test_reenabling_finder_via_bundle_id_clears_name_tombstone() {
        let dir = unique_test_dir("finder_alias");
        let path = dir.join("config.toml");

        let (_, removed) = ConfigStore::remove_identifier(Some(&path), "Finder").unwrap();
        assert!(removed);
        let loaded = ConfigStore::try_load(Some(&path)).unwrap();
        assert_eq!(loaded.config.whitelist.disabled_rules, vec!["Finder"]);

        let (_, added) = ConfigStore::add_identifier(Some(&path), "com.apple.finder").unwrap();
        assert!(added);
        let reloaded = ConfigStore::try_load(Some(&path)).unwrap();
        assert!(
            reloaded.config.whitelist.disabled_rules.is_empty(),
            "Re-enabling Finder via bundle ID should clear any Finder name tombstone"
        );

        let _ = fs::remove_dir_all(dir);
    }
}
