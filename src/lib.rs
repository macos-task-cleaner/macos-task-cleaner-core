//! Core engine for macOS Task Cleaner: foreground GUI application discovery,
//! 4-tier whitelist defense matrix, hardened configuration persistence, and
//! tiered POSIX / AppKit process termination.
//!
//! # Architecture Overview
//!
//! The crate is organized into a strictly acyclic layered architecture:
//! - [`error`]: Strongly-typed [`CoreError`] domain with lossless `io::Error` conversion.
//! - [`models`]: Pure domain data structures (`AppTarget`, `ProcessFingerprint`, `CleanPlan`, `TerminationReport`).
//! - [`policy`]: Zero-allocation static 4-tier defense tables and Unicode-aware identifier normalization.
//! - [`i18n`]: Strict BCP-47 locale parsing, native macOS `NSLocale` detection, and full 24-language localization.
//! - [`config`]: Hardened [`ConfigStore`] with symlink rejection, bounded reads, and atomic writes.
//! - [`platform`]: Hexagonal [`SystemBackend`] port trait and production [`NativeBackend`].
//! - [`whitelist`]: Lightweight [`WhitelistManager`] evaluator.
//! - [`terminator`]: Generic 4-phase [`TieredTerminator`] with birth-time TOCTOU protection and Finder AppKit safety.
//! - [`engine`]: High-level [`CleanerEngine`] orchestrator with dry-run planning and progress observers.
//! - [`app`] / [`signal`]: 100% backwards-compatible v1.0 facade modules.
//!
//! # Quick Start (v2 Engine API)
//!
//! ```no_run
//! use macos_task_cleaner_core::{CleanerEngine, Language, TerminationMode};
//!
//! let engine = CleanerEngine::new(None, &[], Language::detect_system());
//! let plan = engine.plan();
//! let outcome = engine.execute_plan(&plan, engine.default_options(TerminationMode::Standard));
//! println!("Terminated {} apps", outcome.report.terminated_total());
//! ```

pub mod app;
pub mod config;
pub mod engine;
pub mod error;
pub mod i18n;
pub mod models;
pub mod platform;
pub mod policy;
pub mod signal;
pub mod terminator;
pub mod whitelist;

// v1.0 backwards-compatible top-level re-exports
pub use app::{AppTarget, scan_foreground_apps, terminate_via_appkit};
pub use i18n::{CoreMessages, Language};
pub use signal::{
    ProcessTerminationRecord, TerminationMode, TerminationReport, TerminationStatusCode,
    get_caller_lineage, get_process_parent_pid, is_finder, is_process_alive, purge_system_cache,
    purge_system_cache_with_lang, send_posix_signal, terminate_with_mode,
    terminate_with_mode_with_lang, tiered_terminate, tiered_terminate_with_lang,
};
pub use whitelist::{
    ConfigStore, GeneralConfig, LoadedConfig, TaskCleanerConfig, WhitelistManager, WhitelistMatch,
    WhitelistSection, WhitelistTier,
};

// v2 next-gen architecture top-level re-exports
pub use engine::CleanerEngine;
pub use error::{CoreError, CoreResult};
pub use models::{
    CleanOutcome, CleanPlan, PosixSignal, ProcessBirthTime, ProcessFingerprint, ProcessState,
    TerminationEvent, TerminationOptions,
};
pub use platform::{NativeBackend, SystemBackend};
pub use terminator::TieredTerminator;
