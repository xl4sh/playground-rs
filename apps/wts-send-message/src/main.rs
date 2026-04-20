use std::ffi::c_void;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use windows::core::{Error, PCWSTR, PWSTR, Result};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{
    DuplicateTokenEx, SecurityDelegation, SetTokenInformation, TokenPrimary, TokenSessionId,
    TOKEN_ALL_ACCESS,
};
use windows::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows::Win32::System::RemoteDesktop::WTSGetActiveConsoleSessionId;
use windows::Win32::System::RemoteDesktop::{
    WTSEnumerateSessionsW, WTSFreeMemory, WTS_CONNECTSTATE_CLASS, WTS_CURRENT_SERVER_HANDLE,
    WTS_SESSION_INFOW, WTSActive,
};
use windows::Win32::System::Threading::{
    CreateProcessAsUserW, GetCurrentProcess, OpenProcessToken, PROCESS_CREATION_FLAGS,
    PROCESS_INFORMATION, STARTUPINFOW,
};

#[derive(Debug, Clone, Copy)]
struct LaunchOutcome {
    target_session_id: u32,
    process_id: u32,
}

fn main() -> Result<()> {
    log_line("program start");

    let outcome = launch_process_prefer_rdp()?;

    log_line(&format!(
        "program success: target_session_id={} process_id={}",
        outcome.target_session_id, outcome.process_id
    ));

    println!(
        "created process {} in session {}",
        outcome.process_id, outcome.target_session_id
    );

    Ok(())
}

fn launch_process_prefer_rdp() -> Result<LaunchOutcome> {
    let console_session_id = active_console_session_id();
    let active_sessions = enumerate_active_session_ids()?;
    let remote_candidates = active_sessions
        .iter()
        .copied()
        .filter(|session_id| Some(*session_id) != console_session_id)
        .collect::<Vec<_>>();

    log_line(&format!(
        "session preference: remote_candidates={remote_candidates:?} console_candidate={}",
        format_optional_session(console_session_id)
    ));

    for session_id in remote_candidates {
        match launch_conhost_in_session(session_id) {
            Ok(process_id) => {
                log_line(&format!(
                    "remote-preferred launch success: session_id={} process_id={}",
                    session_id, process_id
                ));

                return Ok(LaunchOutcome {
                    target_session_id: session_id,
                    process_id,
                });
            }
            Err(err) => {
                log_line(&format!(
                    "remote-preferred launch failed: session_id={} error={}",
                    session_id, err
                ));
            }
        }
    }

    if let Some(console_session_id) = console_session_id {
        match launch_conhost_in_session(console_session_id) {
            Ok(process_id) => {
                log_line(&format!(
                    "console fallback launch success: session_id={} process_id={}",
                    console_session_id, process_id
                ));

                return Ok(LaunchOutcome {
                    target_session_id: console_session_id,
                    process_id,
                });
            }
            Err(err) => {
                log_line(&format!(
                    "console fallback launch failed: session_id={} error={}",
                    console_session_id, err
                ));
            }
        }
    } else {
        log_line("console fallback candidate unavailable");
    }

    log_line("no reachable interactive session was found");
    Err(Error::new(
        windows::core::HRESULT(0x80004005u32 as i32),
        "No reachable interactive session was found",
    ))
}

fn active_console_session_id() -> Option<u32> {
    let session_id = unsafe { WTSGetActiveConsoleSessionId() };
    let resolved = (session_id != u32::MAX).then_some(session_id);
    log_line(&format!(
        "WTSGetActiveConsoleSessionId raw={} resolved={}",
        session_id,
        format_optional_session(resolved)
    ));
    resolved
}

fn enumerate_active_session_ids() -> Result<Vec<u32>> {
    let mut sessions_ptr: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
    let mut count = 0u32;

    unsafe {
        WTSEnumerateSessionsW(
            WTS_CURRENT_SERVER_HANDLE,
            0,
            1,
            &mut sessions_ptr,
            &mut count,
        )?;
    }

    let sessions = unsafe { std::slice::from_raw_parts(sessions_ptr, count as usize) };
    log_line(&format!("enumerated session count={count}"));

    let active_sessions = sessions
        .iter()
        .filter(|session| session.State == WTS_CONNECTSTATE_CLASS(WTSActive.0))
        .map(|session| session.SessionId)
        .collect::<Vec<_>>();

    unsafe {
        WTSFreeMemory(sessions_ptr as *mut c_void);
    }

    Ok(active_sessions)
}

fn launch_conhost_in_session(session_id: u32) -> Result<u32> {
    log_line(&format!(
        "CreateProcessAsUser attempt: session_id={} application={}",
        session_id,
        r"C:\Windows\System32\conhost.exe"
    ));

    let mut current_token = OwnedHandle::default();
    unsafe {
        OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, current_token.as_mut_ptr())?;
    }

    log_line("OpenProcessToken success");

    let mut primary_token = OwnedHandle::default();
    unsafe {
        DuplicateTokenEx(
            current_token.handle(),
            TOKEN_ALL_ACCESS,
            None,
            SecurityDelegation,
            TokenPrimary,
            primary_token.as_mut_ptr(),
        )?;
    }

    log_line("DuplicateTokenEx success");

    unsafe {
        SetTokenInformation(
            primary_token.handle(),
            TokenSessionId,
            &session_id as *const u32 as *const c_void,
            std::mem::size_of::<u32>() as u32,
        )?;
    }

    log_line(&format!("SetTokenInformation(TokenSessionId) success: session_id={session_id}"));

    let application = to_utf16_null_terminated(r"C:\Windows\System32\conhost.exe");
    let mut desktop = to_utf16_null_terminated("winsta0\\default");
    let mut startup_info = STARTUPINFOW::default();
    startup_info.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    startup_info.lpDesktop = PWSTR(desktop.as_mut_ptr());

    let mut process_info = PROCESS_INFORMATION::default();

    unsafe {
        CreateProcessAsUserW(
            primary_token.handle(),
            PCWSTR(application.as_ptr()),
            PWSTR::null(),
            None,
            None,
            false,
            PROCESS_CREATION_FLAGS(0),
            None,
            PCWSTR::null(),
            &startup_info,
            &mut process_info,
        )?;
    }

    let process_handle = OwnedHandle::from_handle(process_info.hProcess);
    let thread_handle = OwnedHandle::from_handle(process_info.hThread);

    log_line(&format!(
        "CreateProcessAsUser success: session_id={} process_id={} thread_id={}",
        session_id, process_info.dwProcessId, process_info.dwThreadId
    ));

    drop(thread_handle);
    drop(process_handle);

    Ok(process_info.dwProcessId)
}

fn log_line(message: &str) {
    let path = match expanded_temp_log_path() {
        Ok(path) => path,
        Err(_) => return,
    };

    let mut file = match OpenOptions::new().create(true).append(true).open(&path) {
        Ok(file) => file,
        Err(_) => return,
    };

    let timestamp_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let _ = writeln!(
        file,
        "[{} pid={}] {}",
        timestamp_secs,
        std::process::id(),
        message
    );
}

fn expanded_temp_log_path() -> Result<PathBuf> {
    let source = to_utf16_null_terminated("%TEMP%\\wts-send-message.log");

    let required_len = unsafe { ExpandEnvironmentStringsW(PCWSTR(source.as_ptr()), None) };
    if required_len == 0 {
        return Err(Error::from_win32());
    }

    let mut buffer = vec![0u16; required_len as usize];
    let written_len = unsafe { ExpandEnvironmentStringsW(PCWSTR(source.as_ptr()), Some(&mut buffer)) };
    if written_len == 0 {
        return Err(Error::from_win32());
    }

    if let Some(&0) = buffer.last() {
        buffer.pop();
    }

    Ok(PathBuf::from(String::from_utf16_lossy(&buffer)))
}

fn format_optional_session(session_id: Option<u32>) -> String {
    match session_id {
        Some(session_id) => session_id.to_string(),
        None => "none".to_string(),
    }
}

#[derive(Debug)]
struct OwnedHandle(HANDLE);

impl OwnedHandle {
    fn handle(&self) -> HANDLE {
        self.0
    }

    fn as_mut_ptr(&mut self) -> *mut HANDLE {
        &mut self.0
    }

    fn from_handle(handle: HANDLE) -> Self {
        Self(handle)
    }
}

impl Default for OwnedHandle {
    fn default() -> Self {
        Self(HANDLE::default())
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

fn to_utf16_null_terminated(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}
