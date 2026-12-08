use std::collections::HashSet;
use std::io::{self, ErrorKind};
use std::path::Path;

use crate::error::CoreError;
use crate::i18n::{CoreMessages, Language};
use crate::models::{PosixSignal, ProcessBirthTime, ProcessFingerprint, ProcessState};

/// macOS `libproc` flavor for `proc_bsdshortinfo`.
pub const PROC_PIDT_SHORTBSDINFO: libc::c_int = 13;
/// BSD process status `SZOMB` (exited, awaiting parent `wait()`).
pub const SZOMB: u32 = 5;
/// XNU process flag `PROC_FLAG_INEXIT` (currently tearing down inside `exit()`).
pub const PROC_FLAG_INEXIT: u32 = 4;

/// macOS native `libproc` short BSD process info structure (`PROC_PIDT_SHORTBSDINFO`).
#[repr(C)]
#[derive(Default, Debug, Clone, Copy)]
pub struct ProcBsdShortInfo {
    pub pbsi_pid: u32,
    pub pbsi_ppid: u32,
    pub pbsi_pgid: u32,
    pub pbsi_status: u32,
    pub pbsi_comm: [u8; 16],
    pub pbsi_flags: u32,
    pub pbsi_uid: libc::uid_t,
    pub pbsi_gid: libc::gid_t,
    pub pbsi_ruid: libc::uid_t,
    pub pbsi_rgid: libc::gid_t,
    pub pbsi_svuid: libc::uid_t,
    pub pbsi_svgid: libc::gid_t,
    pub pbsi_rfu: u32,
}

/// Fetches a `ProcBsdShortInfo` snapshot on macOS via `libproc`.
#[inline]
#[must_use]
pub fn get_proc_bsd_short_info(pid: i32) -> Option<ProcBsdShortInfo> {
    if pid <= 0 {
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        let mut info = ProcBsdShortInfo::default();
        let size = std::mem::size_of::<ProcBsdShortInfo>() as libc::c_int;
        let ret = unsafe {
            // Pass `arg = 1` so XNU enables `findzomb = 1` (calls `proc_find_zombref`)
            // and returns `SZOMB` records instead of `ESRCH` for unreaped zombie processes.
            libc::proc_pidinfo(
                pid,
                PROC_PIDT_SHORTBSDINFO,
                1,
                (&raw mut info).cast::<libc::c_void>(),
                size,
            )
        };
        if ret == size { Some(info) } else { None }
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// Fetches full `libc::proc_bsdinfo` on macOS (including microsecond process birth timestamp).
#[cfg(target_os = "macos")]
#[inline]
fn get_proc_bsd_info(pid: i32) -> Option<libc::proc_bsdinfo> {
    if pid <= 0 {
        return None;
    }
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let ret = unsafe {
        // Pass `arg = 1` so XNU enables `findzomb = 1` and reports `pbi_status == SZOMB`
        // rather than failing with `ESRCH` and falling through to `kill(pid, 0) == 0`.
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            1,
            (&raw mut info).cast::<libc::c_void>(),
            size,
        )
    };
    if ret == size { Some(info) } else { None }
}

/// Parsed `/proc/<pid>/stat` snapshot on Linux for cross-platform process inspection and tests.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy)]
struct LinuxProcStat {
    comm: [u8; 16],
    state: u8,
    ppid: i32,
    starttime: u64,
    uid: u32,
}

#[cfg(target_os = "linux")]
fn read_linux_proc_stat(pid: i32) -> Option<LinuxProcStat> {
    use std::os::unix::fs::MetadataExt;

    if pid <= 0 {
        return None;
    }
    let proc_dir = format!("/proc/{pid}");
    let uid = std::fs::metadata(&proc_dir).ok()?.uid();
    let content = std::fs::read_to_string(format!("{proc_dir}/stat")).ok()?;

    let lparen = content.find('(')?;
    let rparen = content.rfind(')')?;
    if rparen <= lparen {
        return None;
    }

    let mut comm = [0u8; 16];
    let comm_bytes = &content.as_bytes()[lparen + 1..rparen];
    let copy_len = comm_bytes.len().min(comm.len());
    comm[..copy_len].copy_from_slice(&comm_bytes[..copy_len]);

    let rest = content.get(rparen + 1..)?.trim();
    let mut parts = rest.split_whitespace();
    let state = parts.next()?.as_bytes().first().copied()?;
    let ppid = parts.next()?.parse::<i32>().ok()?;
    // After consuming field 3 (state) and field 4 (ppid), field 22 (starttime) is 17 items ahead.
    let starttime = parts.nth(17)?.parse::<u64>().ok()?;

    Some(LinuxProcStat {
        comm,
        state,
        ppid,
        starttime,
        uid,
    })
}

/// Returns the parent PID (`PPID`) of `pid`, or `None` if unavailable or `pid <= 1`.
#[must_use]
pub fn get_process_parent_pid(pid: i32) -> Option<i32> {
    if pid <= 1 {
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        get_proc_bsd_short_info(pid)
            .filter(|info| info.pbsi_ppid > 0)
            .map(|info| info.pbsi_ppid.cast_signed())
    }
    #[cfg(target_os = "linux")]
    {
        let stat = read_linux_proc_stat(pid)?;
        (stat.ppid > 0).then_some(stat.ppid)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        None
    }
}

/// Resolves the full ancestor lineage of the current process up to PID 1 (`launchd`/`init`),
/// including the current PID, direct PPID, session leader (`getsid(0)`), and ancestor chain.
///
/// Used to form a non-negotiable L2 safety barrier so the active terminal, shell, tmux,
/// IDE, or host GUI can never be terminated by mistake.
#[must_use]
pub fn get_caller_lineage() -> HashSet<i32> {
    let mut lineage = HashSet::with_capacity(16);
    let my_pid = std::process::id().cast_signed();
    lineage.insert(my_pid);

    let direct_ppid = unsafe { libc::getppid() };
    if direct_ppid > 0 {
        lineage.insert(direct_ppid);
    }

    // Protect the active terminal session leader when distinct from PID 1.
    let sid = unsafe { libc::getsid(0) };
    if sid > 1 {
        lineage.insert(sid);
    }

    let mut current = if direct_ppid > 1 { direct_ppid } else { my_pid };

    // Walk up to 32 levels to guard against malformed cyclic parent links.
    for _ in 0..32 {
        let Some(ppid) = get_process_parent_pid(current) else {
            break;
        };
        if ppid <= 1 {
            if ppid == 1 {
                lineage.insert(1);
            }
            break;
        }
        if !lineage.insert(ppid) {
            break;
        }
        current = ppid;
    }

    lineage
}

/// Inspects the kernel liveness and identity state of `pid`.
///
/// Accurately distinguishes exiting/zombie processes (`SZOMB` / `PROC_FLAG_INEXIT` on macOS,
/// `Z` / `X` / `x` on Linux) from live processes, and captures microsecond/tick birth times
/// to detect PID reuse.
#[must_use]
pub fn inspect_process(pid: i32) -> ProcessState {
    if pid <= 0 {
        return ProcessState::NotFound;
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(info) = get_proc_bsd_info(pid) {
            if info.pbi_status == SZOMB || (info.pbi_flags & PROC_FLAG_INEXIT != 0) {
                return ProcessState::ExitingOrZombie;
            }
            return ProcessState::Alive(Some(ProcessFingerprint {
                pid,
                comm: info.pbi_comm.map(|c| c as u8),
                uid: info.pbi_uid,
                birth_time: Some(ProcessBirthTime::UnixMicros {
                    sec: info.pbi_start_tvsec,
                    usec: info.pbi_start_tvusec,
                }),
            }));
        }

        if let Some(short) = get_proc_bsd_short_info(pid) {
            if short.pbsi_status == SZOMB || (short.pbsi_flags & PROC_FLAG_INEXIT != 0) {
                return ProcessState::ExitingOrZombie;
            }
            return ProcessState::Alive(Some(ProcessFingerprint {
                pid,
                comm: short.pbsi_comm,
                uid: short.pbsi_uid,
                birth_time: None,
            }));
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Some(stat) = read_linux_proc_stat(pid) {
            if matches!(stat.state, b'Z' | b'X' | b'x') {
                return ProcessState::ExitingOrZombie;
            }
            return ProcessState::Alive(Some(ProcessFingerprint {
                pid,
                comm: stat.comm,
                uid: stat.uid,
                birth_time: Some(ProcessBirthTime::ClockTicks(stat.starttime)),
            }));
        }
    }

    // Fallback: lossless POSIX `kill(pid, 0)` probe.
    let kill_ret = unsafe { libc::kill(pid, 0) };
    if kill_ret == 0 {
        ProcessState::Alive(None)
    } else {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EPERM) {
            ProcessState::PermissionDenied
        } else {
            ProcessState::NotFound
        }
    }
}

/// Captures a [`ProcessFingerprint`] for `pid` if the process is alive and inspectable.
#[inline]
#[must_use]
pub fn capture_fingerprint(pid: i32) -> Option<ProcessFingerprint> {
    match inspect_process(pid) {
        ProcessState::Alive(fp) => fp,
        _ => None,
    }
}

/// Returns `true` if `pid` is currently alive (excluding zombies and exiting processes).
#[inline]
#[must_use]
pub fn is_process_alive(pid: i32) -> bool {
    inspect_process(pid).is_alive()
}

/// Dispatches a POSIX signal to `pid`, strictly rejecting `pid <= 1`
/// (prevents broadcasting to process group `0`, all processes `-1`, or `launchd`/`init` `1`).
///
/// # Errors
/// Returns `InvalidInput` when `pid <= 1`, or the underlying OS error from `libc::kill`.
pub fn send_posix_signal(pid: i32, signal: i32) -> io::Result<()> {
    if pid <= 1 {
        return Err(CoreError::ProtectedPid { pid, signal }.into());
    }
    let ret = unsafe { libc::kill(pid, signal) };
    if ret == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Typed wrapper around [`send_posix_signal`].
///
/// # Errors
/// Returns `InvalidInput` when `pid <= 1`, or the underlying OS error from `libc::kill`.
#[inline]
pub fn send_signal(pid: i32, signal: PosixSignal) -> io::Result<()> {
    send_posix_signal(pid, signal.as_raw())
}

/// Executes `/usr/sbin/purge` to reclaim inactive file cache pages on macOS.
///
/// # Errors
/// Returns `NotFound` if `/usr/sbin/purge` does not exist, or an error describing the failure.
pub fn purge_system_cache() -> io::Result<()> {
    purge_system_cache_with_lang(Language::En)
}

/// Executes `/usr/sbin/purge` with localized failure diagnostics.
///
/// # Errors
/// Returns `NotFound` if `/usr/sbin/purge` does not exist, or an error localized to `lang`.
pub fn purge_system_cache_with_lang(lang: Language) -> io::Result<()> {
    let purge_path = Path::new("/usr/sbin/purge");
    if !purge_path.is_file() {
        return Err(io::Error::new(
            ErrorKind::NotFound,
            "/usr/sbin/purge does not exist on this system",
        ));
    }
    let output = std::process::Command::new(purge_path).output()?;
    if output.status.success() {
        Ok(())
    } else {
        let err_msg = String::from_utf8_lossy(&output.stderr);
        Err(io::Error::other(CoreMessages::purge_failed_error(
            output.status.code(),
            err_msg.trim(),
            lang,
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_caller_lineage_contains_self_and_ppid() {
        let lineage = get_caller_lineage();
        let my_pid = std::process::id().cast_signed();
        let my_ppid = unsafe { libc::getppid() };
        assert!(lineage.contains(&my_pid));
        assert!(lineage.contains(&my_ppid));
    }

    #[test]
    fn test_inspect_self_captures_birth_time_fingerprint() {
        let my_pid = std::process::id().cast_signed();
        let state = inspect_process(my_pid);
        assert!(state.is_alive());
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            match state {
                ProcessState::Alive(Some(fp)) => {
                    assert_eq!(fp.pid, my_pid);
                    assert!(
                        fp.birth_time.is_some(),
                        "Expected kernel birth timestamp on macOS/Linux"
                    );
                }
                other => panic!("Expected Alive(Some(fp)) for self process, got {other:?}"),
            }
        }
    }

    #[test]
    fn test_send_posix_signal_blocks_dangerous_pids() {
        for bad_pid in [-100, -1, 0, 1] {
            let err = send_posix_signal(bad_pid, libc::SIGTERM).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
        }
    }
}
