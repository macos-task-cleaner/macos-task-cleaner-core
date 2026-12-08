use std::borrow::Cow;

use crate::models::WhitelistTier;

/// L1 critical system daemon bundle IDs (strictly non-terminable and non-removable).
/// Kept sorted in ascending UTF-8 order for O(log N) binary search.
pub const CRITICAL_DAEMON_BUNDLE_IDS: &[&str] = &[
    "com.apple.controlcenter",
    "com.apple.dock",
    "com.apple.loginwindow",
    "com.apple.notificationcenterui",
    "com.apple.systemuiserver",
    "com.apple.windowmanager",
];

/// L1 critical system daemon display/process names (strictly non-terminable and non-removable).
/// Kept sorted in ascending UTF-8 order for O(log N) binary search.
pub const CRITICAL_DAEMON_NAMES: &[&str] = &[
    "control center",
    "controlcenter",
    "dock",
    "loginwindow",
    "notification center",
    "notificationcenter",
    "systemuiserver",
    "windowserver",
    "控制中心",
    "通知中心",
];

/// L1 Core OS preset bundle IDs (critical daemons plus default-protected Finder).
/// Kept sorted in ascending UTF-8 order for O(log N) binary search.
pub const L1_BUNDLE_IDS: &[&str] = &[
    "com.apple.controlcenter",
    "com.apple.dock",
    "com.apple.finder",
    "com.apple.loginwindow",
    "com.apple.notificationcenterui",
    "com.apple.systemuiserver",
    "com.apple.windowmanager",
];

/// L1 Core OS preset display/process names.
/// Kept sorted in ascending UTF-8 order for O(log N) binary search.
pub const L1_NAMES: &[&str] = &[
    "control center",
    "controlcenter",
    "dock",
    "finder",
    "loginwindow",
    "notification center",
    "notificationcenter",
    "systemuiserver",
    "windowserver",
    "控制中心",
    "訪達",
    "访达",
    "通知中心",
];

/// L2 Context Shell & developer environment preset bundle IDs.
/// Kept sorted in ascending UTF-8 order for O(log N) binary search.
pub const L2_BUNDLE_IDS: &[&str] = &[
    "com.apple.terminal",
    "com.github.wez.wezterm",
    "com.googlecode.iterm2",
    "com.jetbrains.intellij",
    "com.microsoft.vscode",
    "com.microsoft.vscodeinsiders",
    "com.mitchellh.ghostty",
    "com.sublimetext.4",
    "com.todesktop.230313mzl4w4u92",
    "com.visualstudio.code.oss",
    "dev.warp.warp-stable",
    "dev.zed.zed",
    "io.alacritty",
    "net.kovidgoyal.kitty",
    "org.wezfurlong.wezterm",
];

/// L2 Context Shell & developer environment preset display names.
/// Kept sorted in ascending UTF-8 order for O(log N) binary search.
pub const L2_NAMES: &[&str] = &[
    "alacritty",
    "code",
    "code - insiders",
    "cursor",
    "ghostty",
    "iterm",
    "iterm2",
    "kitty",
    "terminal",
    "visual studio code",
    "warp",
    "wezterm",
    "wezterm-gui",
    "zed",
    "終端機",
    "终端",
];

/// L3 Persistent Utilities preset bundle IDs (launchers, window managers, input methods).
/// Kept sorted in ascending UTF-8 order for O(log N) binary search.
pub const L3_BUNDLE_IDS: &[&str] = &[
    "com.apple.inputmethod.scim",
    "com.exelban.stats",
    "com.knollsoft.rectangle",
    "com.lwouis.alt-tab-macos",
    "com.raycast.macos",
    "com.runningwithcrayons.alfred",
    "com.sogou.inputmethod.sogou",
    "com.surteesstudios.bartender",
    "im.rime.inputmethod.squirrel",
];

/// L3 Persistent Utilities preset display names.
/// Kept sorted in ascending UTF-8 order for O(log N) binary search.
pub const L3_NAMES: &[&str] = &[
    "alfred",
    "alttab",
    "bartender",
    "raycast",
    "rectangle",
    "stats",
];

/// Kind of field matched inside a built-in preset tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchField {
    BundleId,
    AppName,
}

/// Zero-allocation-when-lowercase Unicode-aware identifier normalization.
///
/// Trims surrounding whitespace and folds case (using an ASCII fast path before
/// falling back to full Unicode case folding for non-ASCII app display names).
#[inline]
#[must_use]
pub fn normalize_identifier(raw: &str) -> Cow<'_, str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Cow::Borrowed("");
    }
    if trimmed.is_ascii() {
        if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(trimmed.to_ascii_lowercase())
        } else {
            Cow::Borrowed(trimmed)
        }
    } else if trimmed.chars().any(char::is_uppercase) {
        Cow::Owned(trimmed.to_lowercase())
    } else {
        Cow::Borrowed(trimmed)
    }
}

#[inline]
fn contains_sorted(table: &[&str], normalized: &str) -> bool {
    !normalized.is_empty() && table.binary_search(&normalized).is_ok()
}

/// Returns `true` if `identifier` refers to Finder (bundle ID or localized name).
#[inline]
#[must_use]
pub fn is_finder(identifier: &str) -> bool {
    let trimmed = identifier.trim();
    trimmed.eq_ignore_ascii_case("com.apple.finder")
        || trimmed.eq_ignore_ascii_case("finder")
        || trimmed == "访达"
        || trimmed == "訪達"
}

/// Returns `true` if `identifier` is a non-negotiable L1 critical system daemon.
///
/// Finder is intentionally excluded because it is a regular GUI application that
/// supports orderly voluntary termination via AppKit without `launchd` respawn.
#[inline]
#[must_use]
pub fn is_critical_system_daemon(identifier: &str) -> bool {
    let norm = normalize_identifier(identifier);
    contains_sorted(CRITICAL_DAEMON_BUNDLE_IDS, &norm)
        || contains_sorted(CRITICAL_DAEMON_NAMES, &norm)
}

/// Returns `true` if `identifier` belongs to the L1 Core OS default protection set.
#[inline]
#[must_use]
pub fn is_l1_core_os(identifier: &str) -> bool {
    let norm = normalize_identifier(identifier);
    contains_sorted(L1_BUNDLE_IDS, &norm) || contains_sorted(L1_NAMES, &norm)
}

/// Returns `true` if `identifier` matches any built-in L1, L2, or L3 preset rule.
#[inline]
#[must_use]
pub fn is_builtin_preset(identifier: &str) -> bool {
    let norm = normalize_identifier(identifier);
    contains_sorted(L1_BUNDLE_IDS, &norm)
        || contains_sorted(L1_NAMES, &norm)
        || contains_sorted(L2_BUNDLE_IDS, &norm)
        || contains_sorted(L2_NAMES, &norm)
        || contains_sorted(L3_BUNDLE_IDS, &norm)
        || contains_sorted(L3_NAMES, &norm)
}

/// Checks if a pre-normalized `(bundle_id, name)` pair matches a critical system daemon.
#[inline]
#[must_use]
pub fn match_critical_daemon(bid_norm: &str, name_norm: &str) -> Option<MatchField> {
    if contains_sorted(CRITICAL_DAEMON_BUNDLE_IDS, bid_norm) {
        Some(MatchField::BundleId)
    } else if contains_sorted(CRITICAL_DAEMON_NAMES, name_norm) {
        Some(MatchField::AppName)
    } else {
        None
    }
}

/// Evaluates pre-normalized `(bundle_id, name)` against built-in L1, L2, and L3 preset tables.
#[inline]
#[must_use]
pub fn match_builtin_preset(
    bid_norm: &str,
    name_norm: &str,
) -> Option<(WhitelistTier, MatchField)> {
    if contains_sorted(L1_BUNDLE_IDS, bid_norm) {
        return Some((WhitelistTier::L1CoreOs, MatchField::BundleId));
    }
    if contains_sorted(L1_NAMES, name_norm) {
        return Some((WhitelistTier::L1CoreOs, MatchField::AppName));
    }
    if contains_sorted(L2_BUNDLE_IDS, bid_norm) {
        return Some((WhitelistTier::L2ContextShell, MatchField::BundleId));
    }
    if contains_sorted(L2_NAMES, name_norm) {
        return Some((WhitelistTier::L2ContextShell, MatchField::AppName));
    }
    if contains_sorted(L3_BUNDLE_IDS, bid_norm) {
        return Some((WhitelistTier::L3PersistentUtilities, MatchField::BundleId));
    }
    if contains_sorted(L3_NAMES, name_norm) {
        return Some((WhitelistTier::L3PersistentUtilities, MatchField::AppName));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_strictly_sorted_lowercase(name: &str, slice: &[&str]) {
        assert!(!slice.is_empty(), "{name} must not be empty");
        for item in slice {
            assert_eq!(
                *item,
                normalize_identifier(item).as_ref(),
                "{name} entry '{item}' must be trimmed and lowercase"
            );
        }
        for pair in slice.windows(2) {
            assert!(
                pair[0] < pair[1],
                "{name} is not strictly sorted: '{}' >= '{}'",
                pair[0],
                pair[1]
            );
        }
    }

    #[test]
    fn test_all_static_policy_tables_are_strictly_sorted_and_normalized() {
        assert_strictly_sorted_lowercase("CRITICAL_DAEMON_BUNDLE_IDS", CRITICAL_DAEMON_BUNDLE_IDS);
        assert_strictly_sorted_lowercase("CRITICAL_DAEMON_NAMES", CRITICAL_DAEMON_NAMES);
        assert_strictly_sorted_lowercase("L1_BUNDLE_IDS", L1_BUNDLE_IDS);
        assert_strictly_sorted_lowercase("L1_NAMES", L1_NAMES);
        assert_strictly_sorted_lowercase("L2_BUNDLE_IDS", L2_BUNDLE_IDS);
        assert_strictly_sorted_lowercase("L2_NAMES", L2_NAMES);
        assert_strictly_sorted_lowercase("L3_BUNDLE_IDS", L3_BUNDLE_IDS);
        assert_strictly_sorted_lowercase("L3_NAMES", L3_NAMES);
    }

    #[test]
    fn test_normalize_identifier_unicode_and_zero_alloc_fast_path() {
        assert!(matches!(
            normalize_identifier("com.apple.finder"),
            Cow::Borrowed("com.apple.finder")
        ));
        assert!(matches!(
            normalize_identifier("访达"),
            Cow::Borrowed("访达")
        ));
        assert_eq!(
            normalize_identifier("  Com.Apple.Finder "),
            "com.apple.finder"
        );
        assert_eq!(normalize_identifier("Übersicht"), "übersicht");
        assert_eq!(normalize_identifier("Éditeur"), "éditeur");
    }

    #[test]
    fn test_finder_vs_critical_daemon_classification() {
        assert!(is_finder("com.apple.finder"));
        assert!(is_finder("Finder"));
        assert!(is_finder("访达"));
        assert!(is_finder("訪達"));
        assert!(!is_critical_system_daemon("com.apple.finder"));
        assert!(!is_critical_system_daemon("Finder"));
        assert!(is_l1_core_os("com.apple.finder"));
        assert!(is_critical_system_daemon("Dock"));
        assert!(is_critical_system_daemon("com.apple.loginwindow"));
        assert!(is_critical_system_daemon("WindowServer"));
    }
}
