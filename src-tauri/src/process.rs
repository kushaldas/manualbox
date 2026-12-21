//! Resolve native request IDs to a process instance. Any failure to
//! identify the executable or start time prevents an approval.

use std::path::PathBuf;

/// A PID may be reused while a timed grant is still valid. The executable is
/// also part of the identity because exec can retain both PID and start time.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProcessInfo {
    pub pid: u32,
    pub exe_path: PathBuf,
    pub started: u64,
    #[cfg(unix)]
    executable_id: (u64, u64),
}

/// Identity shared by successive invocations of one executable by one parent.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ReadOrigin {
    pub parent: ProcessInfo,
    executable: PathBuf,
    #[cfg(unix)]
    executable_id: (u64, u64),
}

impl ProcessInfo {
    pub fn name(&self) -> String {
        self.exe_path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned()
    }
    pub fn is_current(&self) -> bool {
        lookup_process(self.pid).as_ref() == Some(self)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn read_origin(&self) -> Option<ReadOrigin> {
        let (ppid, started) = parent_and_start(self.pid)?;
        // Never group orphaned processes under init. If the parent cannot be
        // verified, the caller can still obtain a process-only approval.
        if ppid <= 1 || started != self.started {
            return None;
        }
        let parent = lookup_process(ppid)?;
        if parent.pid != ppid || parent_and_start(self.pid)? != (ppid, started) {
            return None;
        }
        Some(ReadOrigin {
            parent,
            executable: self.exe_path.clone(),
            executable_id: self.executable_id,
        })
    }

    #[cfg(not(target_os = "linux"))]
    pub(crate) fn read_origin(&self) -> Option<ReadOrigin> {
        None
    }
}

#[cfg(target_os = "linux")]
fn parent_and_start(pid: u32) -> Option<(u32, u64)> {
    let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
    // The parenthesized comm field can itself contain spaces and parentheses.
    let tail = &stat[stat.iter().rposition(|b| *b == b')')? + 1..];
    // The tail starts at field 3. PPID is field 4 and start time is field 22.
    let mut fields = std::str::from_utf8(tail).ok()?.split_ascii_whitespace();
    let parent = fields.nth(1)?.parse().ok()?;
    let started = fields.nth(17)?.parse().ok()?;
    Some((parent, started))
}

#[cfg(target_os = "linux")]
fn start_time(pid: u32) -> Option<u64> {
    Some(parent_and_start(pid)?.1)
}

#[cfg(target_os = "macos")]
fn start_time(pid: u32) -> Option<u64> {
    use libproc::libproc::{bsd_info::BSDInfo, proc_pid::pidinfo};
    let info = pidinfo::<BSDInfo>(pid.try_into().ok()?, 0).ok()?;
    Some(info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn lookup_process(pid: u32) -> Option<ProcessInfo> {
    use std::os::unix::fs::MetadataExt;
    if pid == 0 {
        return None;
    }
    // FUSE on Linux can provide a thread ID. Bind the decision to its
    // thread group so requests from sibling threads share the same grant.
    #[cfg(target_os = "linux")]
    let pid = {
        let status = std::fs::read(format!("/proc/{pid}/status")).ok()?;
        let tgid = status
            .split(|b| *b == b'\n')
            .find_map(|line| line.strip_prefix(b"Tgid:"))?;
        std::str::from_utf8(tgid).ok()?.trim().parse().ok()?
    };
    let started = start_time(pid)?;
    #[cfg(target_os = "linux")]
    let (exe_path, metadata) = {
        let path = format!("/proc/{pid}/exe");
        (
            std::fs::read_link(&path).ok()?,
            std::fs::metadata(path).ok()?,
        )
    };
    #[cfg(target_os = "macos")]
    let (exe_path, metadata) = {
        let path = PathBuf::from(libproc::libproc::proc_pid::pidpath(pid.try_into().ok()?).ok()?);
        let metadata = std::fs::metadata(&path).ok()?;
        (path, metadata)
    };
    (start_time(pid)? == started).then_some(ProcessInfo {
        pid,
        exe_path,
        started,
        executable_id: (metadata.dev(), metadata.ino()),
    })
}

#[cfg(windows)]
pub fn lookup_process(pid: u32) -> Option<ProcessInfo> {
    use std::os::windows::ffi::OsStringExt;
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, FILETIME};
    use windows::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };
    if pid == 0 {
        return None;
    }
    let mut buffer = vec![0u16; 32768];
    let mut len = buffer.len() as u32;
    let [mut start, mut exit, mut kernel, mut user] = [FILETIME::default(); 4];
    // Both queries use the same process handle, even if the PID is recycled.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let path = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(buffer.as_mut_ptr()),
            &mut len,
        );
        let times = GetProcessTimes(handle, &mut start, &mut exit, &mut kernel, &mut user);
        let _ = CloseHandle(handle);
        path.ok()?;
        times.ok()?;
    }
    if len == 0 || exit.dwHighDateTime != 0 || exit.dwLowDateTime != 0 {
        return None;
    }
    Some(ProcessInfo {
        pid,
        exe_path: std::ffi::OsString::from_wide(&buffer[..len as usize]).into(),
        started: (u64::from(start.dwHighDateTime) << 32) | u64::from(start.dwLowDateTime),
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn lookup_process(_pid: u32) -> Option<ProcessInfo> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    #[test]
    fn resolves_fuse_thread_id_to_process() {
        let thread_id = unsafe { libc::gettid() } as u32;
        assert_eq!(
            lookup_process(thread_id),
            lookup_process(std::process::id())
        );
    }

    #[test]
    fn checks_identity_not_just_pid() {
        assert!(lookup_process(0).is_none());
        let mut info = lookup_process(std::process::id()).unwrap();
        assert!(info.is_current());
        info.started += 1;
        assert!(!info.is_current());
        info.started -= 1;
        info.exe_path.push("different");
        assert!(!info.is_current());
    }
}
