use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub exe_path: Option<String>,
}

#[cfg(target_os = "linux")]
pub fn lookup_process(pid: u32) -> Option<ProcessInfo> {
    if pid == 0 {
        return None;
    }
    let comm_path = format!("/proc/{pid}/comm");
    let name = std::fs::read_to_string(comm_path).ok()?.trim().to_string();
    if name.is_empty() {
        return None;
    }
    let exe_path = std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|p| p.to_string_lossy().to_string());
    Some(ProcessInfo {
        pid,
        name,
        exe_path,
    })
}

#[cfg(target_os = "macos")]
pub fn lookup_process(pid: u32) -> Option<ProcessInfo> {
    if pid == 0 {
        return None;
    }
    let pid_i32 = i32::try_from(pid).ok()?;
    let name = libproc::libproc::proc_pid::name(pid_i32).ok()?;
    if name.is_empty() {
        return None;
    }
    let exe_path = libproc::libproc::proc_pid::pidpath(pid_i32).ok();
    Some(ProcessInfo {
        pid,
        name,
        exe_path,
    })
}

#[cfg(target_os = "windows")]
pub fn lookup_process(pid: u32) -> Option<ProcessInfo> {
    use std::path::Path;
    use windows::core::PWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    if pid == 0 {
        return None;
    }

    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
        .is_ok();
        let _ = CloseHandle(handle);

        if !ok || len == 0 {
            return Some(ProcessInfo {
                pid,
                name: format!("PID {pid}"),
                exe_path: None,
            });
        }
        let full = String::from_utf16_lossy(&buf[..len as usize]);
        let name = Path::new(&full)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| full.clone());
        Some(ProcessInfo {
            pid,
            name,
            exe_path: Some(full),
        })
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub fn lookup_process(pid: u32) -> Option<ProcessInfo> {
    if pid == 0 {
        return None;
    }
    Some(ProcessInfo {
        pid,
        name: format!("PID {pid}"),
        exe_path: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn can_lookup_current_process() {
        let pid = std::process::id();
        let info = lookup_process(pid).expect("current process should be resolvable");
        assert_eq!(info.pid, pid);
        assert!(!info.name.is_empty());
    }

    #[test]
    fn pid_zero_returns_none() {
        assert!(lookup_process(0).is_none());
    }
}
