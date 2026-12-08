#[cfg(target_os = "macos")]
use objc2::rc::autoreleasepool;
#[cfg(target_os = "macos")]
use objc2_app_kit::{NSApplicationActivationPolicy, NSRunningApplication, NSWorkspace};

use crate::models::AppTarget;

/// Sends an orderly voluntary quit request via native AppKit (`NSRunningApplication.terminate()`).
///
/// Only permits valid non-system-root PIDs (`pid > 1`) and wraps all Objective-C
/// messaging inside an `autoreleasepool` to prevent transient object leaks.
/// On non-macOS targets this safely returns `false`.
#[must_use]
pub fn terminate_via_appkit(pid: i32) -> bool {
    if pid <= 1 {
        return false;
    }
    #[cfg(target_os = "macos")]
    {
        autoreleasepool(|_| {
            if let Some(app) = NSRunningApplication::runningApplicationWithProcessIdentifier(pid) {
                if app.isTerminated() {
                    return true;
                }
                app.terminate()
            } else {
                false
            }
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

/// Scans active foreground GUI applications visible in the macOS Dock and `Cmd+Tab` switcher.
///
/// Strictly filters to `NSApplicationActivationPolicy::Regular` and excludes terminated
/// instances and root/invalid PIDs (`pid <= 1`). Results are deterministically sorted
/// case-insensitively by localized display name.
#[must_use]
pub fn scan_foreground_apps() -> Vec<AppTarget> {
    #[cfg(target_os = "macos")]
    {
        let mut targets = autoreleasepool(|_| {
            let workspace = NSWorkspace::sharedWorkspace();
            let running_apps = workspace.runningApplications();
            let mut list = Vec::with_capacity(running_apps.len());

            for app in &running_apps {
                if app.activationPolicy() != NSApplicationActivationPolicy::Regular {
                    continue;
                }
                if app.isTerminated() {
                    continue;
                }

                let pid = app.processIdentifier();
                if pid <= 1 {
                    continue;
                }

                let bundle_id = app
                    .bundleIdentifier()
                    .map(|s| s.to_string())
                    .unwrap_or_default();

                let name = app
                    .localizedName()
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "Unknown".to_string());

                list.push(AppTarget {
                    pid,
                    name,
                    bundle_id,
                });
            }
            list
        });

        targets.sort_by_cached_key(|a| a.name.to_lowercase());
        targets
    }
    #[cfg(not(target_os = "macos"))]
    {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_terminate_via_appkit_rejects_invalid_pids() {
        assert!(!terminate_via_appkit(0));
        assert!(!terminate_via_appkit(1));
        assert!(!terminate_via_appkit(-1));
        assert!(!terminate_via_appkit(-10));
    }

    #[test]
    #[ignore = "destructive: terminates live Finder process on a real macOS desktop session"]
    fn test_terminate_via_appkit_finder_live() {
        let apps = scan_foreground_apps();
        if let Some(finder) = apps.iter().find(|a| a.bundle_id == "com.apple.finder") {
            let ok = terminate_via_appkit(finder.pid);
            assert!(ok);
            std::thread::sleep(std::time::Duration::from_millis(300));
            let alive = crate::platform::process::is_process_alive(finder.pid);
            assert!(
                !alive,
                "Finder should be completely terminated without respawning"
            );
        }
    }
}
