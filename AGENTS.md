# macOS Task Cleaner Core - Agent Guidelines & Engineering Constraints

This document defines the architectural conventions, engineering rules, and hard constraints for AI coding agents operating on the `macos-task-cleaner-core` engine codebase.

---

## 1. Global Operating Policies

1. **Strict No-Emoji Policy**:
   * Never output Unicode emojis in code, comments, Git commit messages, logs, UI strings, documentation, or responses.
   * Use plain text prefixes for emphasis or status (e.g., `[INFO]`, `[WARN]`, `[SUCCESS]`, `*`, `-`).

2. **Workspace Delivery Principle**:
   * All deliverables, source code modifications, scripts, and documentation must physically persist within the local workspace directory.
   * Never leave deliverables exclusively in hidden cache directories.

3. **Clickable File Links**:
   * All file paths and symbol references in explanations must use the `file://` scheme (e.g. `file:///Users/don/work/git/macos-task-cleaner/src/lib.rs`).

---

## 2. Architecture Overview

`macos-task-cleaner-core` is the foundational Rust engine providing high-precision foreground application discovery and tiered process termination for macOS, organized into a strictly acyclic layered architecture:

* **Layer 0 (Foundation)**:
  * `src/error.rs`: Strongly-typed `CoreError` / `CoreResult` domain with lossless `From<CoreError> for io::Error` mapping.
  * `src/models.rs`: Pure domain data structures (`AppTarget`, `PosixSignal`, `ProcessBirthTime`, `ProcessFingerprint`, `ProcessState`, `WhitelistTier`, `WhitelistMatch`, `TerminationMode`, `TerminationStatusCode`, `ProcessTerminationRecord`, `TerminationReport`, `CleanPlan`, `CleanOutcome`, `TerminationEvent`, `TerminationOptions`).
* **Layer 1 (Policy & Localization)**:
  * `src/policy.rs`: Zero-allocation sorted `const` 4-tier defense tables (L1 critical daemons, L1 Core OS, L2 context shells/IDEs, L3 persistent utilities) and Unicode-aware identifier normalization.
  * `src/i18n.rs`: Strict BCP-47 subtag locale parser, native macOS `NSLocale.preferredLanguages` detection, and complete 24-language localization for tiers, status codes, rules, and diagnostics.
* **Layer 2 (Persistence & Platform Ports)**:
  * `src/config.rs`: Hardened `ConfigStore` with symlink rejection, TOCTOU-free 1 MiB bounded reads, collision-free `0o600` atomic `fsync` + `rename` writes, and strict TOML parse protection.
  * `src/platform/mod.rs`: Hexagonal `SystemBackend` trait and production `NativeBackend`.
  * `src/platform/appkit.rs`: Unified `objc2 0.6` AppKit `NSWorkspace` scanner and `NSRunningApplication.terminate()` bridge.
  * `src/platform/process.rs`: macOS `libproc` (`PROC_PIDTBSDINFO` birth-time fingerprinting) and Linux `/proc` process inspection, ancestor lineage resolution, POSIX signaling, and cache purge.
* **Layer 3 (Core Engine)**:
  * `src/whitelist.rs`: Lightweight `WhitelistManager` evaluator backed by `policy` and `ConfigStore`.
  * `src/terminator.rs`: Generic 4-phase `TieredTerminator<B: SystemBackend>` with adaptive polling, birth-time PID-reuse TOCTOU defense, strict Finder AppKit voluntary-quit safety, post-SIGKILL settle before cache purge, and observer events.
  * `src/engine.rs`: High-level `CleanerEngine<B: SystemBackend>` orchestrator with dry-run `CleanPlan` generation and execution.
* **Layer 4 (v1.0 Compatibility Facades)**:
  * `src/app.rs`, `src/signal.rs`, `src/lib.rs`: Backwards-compatible public API facades preserving full v1.0 compatibility for `macos-task-cleaner-cli` and external Rust consumers.

---

## 3. Engineering Constraints & Rules

### A. 4-Tier Whitelist Defense Matrix
* **L1 Core OS**:
  - **Critical System Daemons**: `Dock`, `WindowServer`, `SystemUIServer`, `ControlCenter`, `NotificationCenter`, `loginwindow`. These maintain the OS session and window compositor; they are strictly non-terminable and cannot be removed from protection via `remove_identifier_from_config` (which returns `PermissionDenied`).
  - **Finder (访达)**: Protected in L1 by default. Unlike system daemons, Finder is a regular GUI application. Users are permitted to remove Finder from the whitelist or terminate it explicitly.
* **L2 Context Shell**: Calling process (PID), parent process (PPID), session leader, active shell sessions, and development environments (Terminal, Ghostty, iTerm2, Alacritty, VS Code, Cursor, Zed). Automatically resolves caller lineage to prevent terminating the user's terminal.
* **L3 Persistent Utilities**: Menu bar utilities, window managers, and input methods (Raycast, Alfred, Rectangle, Rime, Sogou).
* **L4 User Configuration**: Persistent rules defined in `~/.config/mtc/config.toml` (legacy fallback `~/.config/taskcleaner/config.toml`) or CLI overrides (`-k` / `--keep`), which take precedence over `disabled_rules`.

### B. POSIX & Native AppKit Termination Safety
* **Finder & launchd KeepAlive**: Sending POSIX signals (`SIGTERM` / `SIGKILL`) to Finder causes `launchd` to interpret the exit as an abnormal crash, immediately respawning it ("关一下再闪回来"). To terminate Finder cleanly without respawn, `TieredTerminator` strictly dispatches native AppKit `NSRunningApplication.terminate()` and never falls back to POSIX signals.
* **Non-Finder Apps**: Capture a kernel birth-time `ProcessFingerprint`, dispatch POSIX `SIGTERM`, poll with adaptive exponential backoff across the grace period (default 400ms), re-verify the fingerprint against PID reuse (TOCTOU), and escalate to `SIGKILL` only if still the same live process.
* **Lineage & Critical Daemon Interception**: Before signal dispatch, `TieredTerminator` intercepts `pid <= 1`, caller ancestor lineage, and critical system daemons, preventing accidental termination of system sessions or user shells.

### C. Testing & Verification
* Run `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, and `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps` after any modifications.
* Ensure all unit, deterministic mock-backend, real-subprocess, and doc tests pass with zero regressions.

---

## 4. Licensing & Commercial Policy

* **Dual-Licensing Model**:
  * Open-source under **GNU AGPLv3**. Any derivative library or network service embedding this crate must remain AGPLv3.
  * Commercial closed-source bundling requires a separate commercial license.
* **Documentation**:
  * Maintain `LICENSE`, `COMMERCIAL.md`, and `TRADEMARK.md` at repository root.
