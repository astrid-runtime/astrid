//! Parent-process creation identity used to bind provider lifetime to the
//! exact kernel process instance rather than a reusable PID.

// Windows has no safe standard-library API for querying another process's
// creation time. The narrowly-scoped implementation below uses the Win32
// handles to read that immutable identity, check exit and enumerate a process
// snapshot. Every native handle is owned and closed before returning.
#![cfg_attr(windows, allow(unsafe_code))]

/// Observe whether a positive Unix PID currently has no process.
#[cfg(unix)]
pub(super) fn parent_pid_is_absent(pid: u32) -> bool {
    use nix::errno::Errno;
    use nix::sys::signal::kill;
    use nix::unistd::Pid;

    // Signal zero does not deliver a signal. Permission and all other errors
    // preserve uncertainty, including an identity lookup we could not read.
    i32::try_from(pid)
        .ok()
        .filter(|pid| *pid > 1)
        .is_some_and(|pid| matches!(kill(Pid::from_raw(pid), None), Err(Errno::ESRCH)))
}

#[cfg(target_os = "linux")]
pub(super) fn parent_start_identity(pid: u32) -> Option<String> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, rest) = text.rsplit_once(") ")?;
    rest.split_whitespace()
        .nth(19)?
        .parse::<u64>()
        .ok()
        .map(|value| value.to_string())
}

#[cfg(target_os = "macos")]
pub(super) fn parent_start_identity(pid: u32) -> Option<String> {
    use libproc::libproc::bsd_info::BSDInfo;
    use libproc::libproc::proc_pid::pidinfo;

    let info = pidinfo::<BSDInfo>(i32::try_from(pid).ok()?, 0).ok()?;
    Some(format!(
        "{}:{}",
        info.pbi_start_tvsec, info.pbi_start_tvusec
    ))
}

/// Observe a positive Windows PID absent from a complete process snapshot.
/// An inaccessible process, failed enumeration, or empty snapshot is inconclusive.
#[cfg(all(windows, test))]
pub(super) fn parent_pid_is_absent(pid: u32) -> bool {
    use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
    use windows_sys::Win32::Foundation::{ERROR_NO_MORE_FILES, GetLastError, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };

    if pid <= 1 {
        return false;
    }
    // SAFETY: this flag requests the system-wide process list; the PID
    // argument is ignored and zero requests no per-process data.
    let handle = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return false;
    }
    // SAFETY: a successful snapshot returns a new closeable native handle.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(handle.cast()) };
    let handle = snapshot.as_raw_handle().cast();
    let mut entry = PROCESSENTRY32W {
        dwSize: u32::try_from(std::mem::size_of::<PROCESSENTRY32W>())
            .expect("PROCESSENTRY32W fits in u32"),
        ..PROCESSENTRY32W::default()
    };
    // SAFETY: the snapshot remains owned and the writable entry has its size set.
    if unsafe { Process32FirstW(handle, &raw mut entry) } == 0 {
        return false;
    }
    loop {
        if entry.th32ProcessID == pid {
            return false;
        }
        // SAFETY: the same owned snapshot and initialized entry remain live.
        if unsafe { Process32NextW(handle, &raw mut entry) } == 0 {
            // SAFETY: immediately inspect this thread's last error for traversal.
            return unsafe { GetLastError() } == ERROR_NO_MORE_FILES;
        }
    }
}

#[cfg(windows)]
pub(super) fn parent_start_identity(pid: u32) -> Option<String> {
    use windows_sys::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION;

    let handle = open_windows_process(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
    windows_creation_identity(&handle)
}

#[cfg(all(windows, test))]
pub(super) fn parent_start_and_exit(pid: u32) -> Option<(String, bool)> {
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Threading::{
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, WaitForSingleObject,
    };

    let handle =
        open_windows_process(pid, PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE)?;
    let start = windows_creation_identity(&handle)?;
    // SAFETY: the process handle remains owned and live. Zero timeout makes this
    // a point-in-time observation, including for a process that has not exited.
    match unsafe { WaitForSingleObject(handle.as_raw_handle().cast(), 0) } {
        WAIT_OBJECT_0 => Some((start, true)),
        WAIT_TIMEOUT => Some((start, false)),
        _ => None,
    }
}

#[cfg(windows)]
fn open_windows_process(pid: u32, access: u32) -> Option<std::os::windows::io::OwnedHandle> {
    use std::os::windows::io::FromRawHandle as _;
    use windows_sys::Win32::System::Threading::OpenProcess;

    // SAFETY: the caller supplies the process rights and a numeric process ID.
    let handle = unsafe { OpenProcess(access, 0, pid) };
    if handle.is_null() {
        return None;
    }
    // SAFETY: OpenProcess returned a valid owned handle, transferred once.
    Some(unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(handle.cast()) })
}

#[cfg(windows)]
fn windows_creation_identity(handle: &impl std::os::windows::io::AsRawHandle) -> Option<String> {
    use std::mem::MaybeUninit;
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::GetProcessTimes;

    let mut creation = MaybeUninit::<FILETIME>::uninit();
    let mut exit = MaybeUninit::<FILETIME>::uninit();
    let mut kernel = MaybeUninit::<FILETIME>::uninit();
    let mut user = MaybeUninit::<FILETIME>::uninit();
    // SAFETY: the process handle and all output slots remain live for the call.
    let ok = unsafe {
        GetProcessTimes(
            handle.as_raw_handle().cast(),
            creation.as_mut_ptr(),
            exit.as_mut_ptr(),
            kernel.as_mut_ptr(),
            user.as_mut_ptr(),
        ) != 0
    };
    if !ok {
        return None;
    }
    // SAFETY: GetProcessTimes initialized the creation time on success.
    let creation = unsafe { creation.assume_init() };
    Some((u64::from(creation.dwHighDateTime) << 32 | u64::from(creation.dwLowDateTime)).to_string())
}

#[cfg(all(test, windows))]
#[test]
fn windows_process_observation_ties_exit_to_creation_identity() {
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
    use windows_sys::Win32::System::Threading::WaitForSingleObject;

    let mut child = std::process::Command::new("cmd.exe")
        .args(["/C", "exit", "0"])
        .spawn()
        .unwrap();
    let identity = windows_creation_identity(&child).unwrap();
    child.wait().unwrap();
    assert_eq!(parent_start_and_exit(child.id()), Some((identity, true)));
    // SAFETY: the Child still owns the original process handle.
    assert_eq!(
        unsafe { WaitForSingleObject(child.as_raw_handle().cast(), 0) },
        WAIT_OBJECT_0
    );
}

#[cfg(all(not(target_os = "linux"), not(target_os = "macos"), not(windows)))]
pub(super) fn parent_start_identity(_pid: u32) -> Option<String> {
    None
}
