//! Platform selection and ownership of a single mounted filesystem.
//! Drivers translate native callbacks. Shared operations enforce the
//! prompt and revalidation rules documented in ADR 0007.
mod operations;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};

use crate::access::AccessController;
use crate::saver::VaultSaver;
use crate::vfs::Vfs;

#[cfg(unix)]
pub mod unix_fuse;

#[cfg(windows)]
pub mod windows_winfsp;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrereqStatus {
    pub available: bool,
    pub backend_name: String,
    pub message: String,
    pub install_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MountMode {
    Directory,
    DriveLetter,
}

pub enum MountedHandle {
    #[cfg(unix)]
    Unix(unix_fuse::UnixMountHandle),
    #[cfg(windows)]
    Windows(windows_winfsp::WindowsMountHandle),
}

impl MountedHandle {
    pub fn mount_display(&self) -> &str {
        match self {
            #[cfg(unix)]
            Self::Unix(h) => h.mount_display(),
            #[cfg(windows)]
            Self::Windows(h) => h.mount_display(),
        }
    }

    pub fn unmount(self) -> Result<(), String> {
        match self {
            #[cfg(unix)]
            Self::Unix(h) => h.unmount(),
            #[cfg(windows)]
            Self::Windows(h) => h.unmount(),
        }
    }
}

pub fn check_prereqs() -> PrereqStatus {
    #[cfg(unix)]
    {
        unix_fuse::check_prereqs()
    }
    #[cfg(windows)]
    {
        windows_winfsp::check_prereqs()
    }
}

pub fn list_available_drive_letters() -> Vec<String> {
    #[cfg(windows)]
    {
        windows_winfsp::list_available_drive_letters()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

pub fn default_mount_target() -> (MountMode, String) {
    #[cfg(windows)]
    {
        let drives = list_available_drive_letters();
        let chosen = if drives.iter().any(|d| d == "M:") {
            "M:".to_string()
        } else {
            drives
                .into_iter()
                .next()
                .unwrap_or_else(|| "M:".to_string())
        };
        (MountMode::DriveLetter, chosen)
    }
    #[cfg(not(windows))]
    {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        let target = home.join("secured");
        (MountMode::Directory, target.to_string_lossy().to_string())
    }
}

pub fn current_uid_gid() -> (u32, u32) {
    #[cfg(unix)]
    unsafe {
        (libc::geteuid(), libc::getegid())
    }
    #[cfg(not(unix))]
    {
        (0, 0)
    }
}

pub fn is_case_insensitive_platform() -> bool {
    cfg!(target_os = "windows")
}

pub fn mount_vfs(
    mount_target: &str,
    mount_mode: MountMode,
    vfs: Arc<RwLock<Vfs>>,
    saver: Arc<VaultSaver>,
    access: Arc<AccessController>,
) -> Result<MountedHandle, String> {
    #[cfg(unix)]
    {
        let _ = mount_mode;
        unix_fuse::mount_unix(PathBuf::from(mount_target), vfs, saver, access)
            .map(MountedHandle::Unix)
    }
    #[cfg(windows)]
    {
        windows_winfsp::mount_windows(mount_target, mount_mode, vfs, saver, access)
            .map(MountedHandle::Windows)
    }
}

#[cfg(test)]
mod tests;
