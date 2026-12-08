//! Compatibility facade re-exporting foreground application discovery and AppKit termination APIs.

pub use crate::models::AppTarget;
pub use crate::platform::appkit::{scan_foreground_apps, terminate_via_appkit};
