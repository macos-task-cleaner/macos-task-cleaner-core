#[cfg(target_os = "macos")]
use objc2::rc::autoreleasepool;
#[cfg(target_os = "macos")]
use objc2_app_kit::{NSApplicationActivationPolicy, NSRunningApplication, NSWorkspace};
use serde::{Deserialize, Serialize};

/// 通过原生 AppKit 向指定 PID 发送有序退出请求 (NSRunningApplication.terminate)
/// 仅允许对有效非系统根进程 (pid > 1) 调用，且包裹在 autoreleasepool 中防止内存泄漏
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_terminate_via_appkit_invalid_pid() {
        assert!(!terminate_via_appkit(0));
        assert!(!terminate_via_appkit(1));
        assert!(!terminate_via_appkit(-10));
    }

    #[test]
    fn test_terminate_via_appkit_finder() {
        // If Finder is running, test terminating it cleanly
        let apps = scan_foreground_apps();
        if let Some(finder) = apps.iter().find(|a| a.bundle_id == "com.apple.finder") {
            let ok = terminate_via_appkit(finder.pid);
            assert!(ok);
            std::thread::sleep(std::time::Duration::from_millis(300));
            // Ensure Finder is NOT alive
            let alive = crate::signal::is_process_alive(finder.pid);
            assert!(!alive, "Finder should be completely terminated without respawning");
        }
    }
}

/// 目标进程结构定义
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppTarget {
    pub pid: i32,
    pub name: String,
    pub bundle_id: String,
}

/// 扫描系统中所有前台图形应用 (FR-1)
/// 严格限定为 Dock 栏与 Cmd+Tab 切换器可见的活跃图形界面应用，自动排除纯后台与小工具进程
pub fn scan_foreground_apps() -> Vec<AppTarget> {
    #[cfg(target_os = "macos")]
    {
        let mut targets = autoreleasepool(|_| {
            let workspace = NSWorkspace::sharedWorkspace();
            let running_apps = workspace.runningApplications();
            let mut list = Vec::with_capacity(running_apps.len());

            for app in &running_apps {
                // 仅匹配在 Dock 栏与 Cmd+Tab 可见的常规图形应用
                if app.activationPolicy() != NSApplicationActivationPolicy::Regular {
                    continue;
                }

                // 过滤已标记为 terminated 的无效应用实例
                if app.isTerminated() {
                    continue;
                }

                let pid = app.processIdentifier() as i32;
                // 过滤已终止、挂起、无效的负值 PID 或 PID 1 (launchd)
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

        // 使用 sort_by_cached_key 避免比较函数中 O(N log N) 次重复分配 lowercase String
        targets.sort_by_cached_key(|a| a.name.to_lowercase());
        targets
    }
    #[cfg(not(target_os = "macos"))]
    {
        Vec::new()
    }
}

