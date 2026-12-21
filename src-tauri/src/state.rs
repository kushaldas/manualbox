use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

use chrono::Local;
use serde::Serialize;
use tauri::{AppHandle, Emitter};

use crate::access::AccessController;
use crate::backend::MountedHandle;
use crate::prompt::PromptManager;
use crate::saver::VaultSaver;

const MAX_LOG_ENTRIES: usize = 500;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogEntry {
    pub timestamp: String,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MountStatePayload {
    pub mounted: bool,
    pub mount_path: Option<String>,
}

pub struct ActiveSession {
    pub handle: MountedHandle,
    pub saver: Arc<VaultSaver>,
    pub access: Arc<AccessController>,
    pub mount_path: String,
    pub storage_path: PathBuf,
}

pub struct AppState {
    pub session: Mutex<Option<ActiveSession>>,
    pub logs: Mutex<Vec<LogEntry>>,
    prompt_manager: OnceLock<Arc<PromptManager>>,
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}

impl AppState {
    pub fn new() -> Self {
        Self {
            session: Mutex::new(None),
            logs: Mutex::new(Vec::new()),
            prompt_manager: OnceLock::new(),
        }
    }

    pub fn set_prompt_manager(&self, pm: Arc<PromptManager>) {
        let _ = self.prompt_manager.set(pm);
    }

    pub fn prompt_manager(&self) -> Option<Arc<PromptManager>> {
        self.prompt_manager.get().cloned()
    }

    pub fn default_storage_path() -> PathBuf {
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".manualbox")
    }

    pub fn is_mounted(&self) -> bool {
        self.session.lock().unwrap().is_some()
    }

    pub fn mounted_path(&self) -> Option<String> {
        self.session
            .lock()
            .unwrap()
            .as_ref()
            .map(|s| s.mount_path.clone())
    }

    pub fn logs_snapshot(&self) -> Vec<LogEntry> {
        self.logs.lock().unwrap().clone()
    }

    pub fn push_log(&self, app: &AppHandle, level: &str, message: impl Into<String>) {
        let entry = LogEntry {
            timestamp: Local::now().format("%H:%M:%S").to_string(),
            level: level.to_string(),
            message: message.into(),
        };
        {
            let mut logs = self.logs.lock().unwrap();
            logs.push(entry.clone());
            if logs.len() > MAX_LOG_ENTRIES {
                let overflow = logs.len() - MAX_LOG_ENTRIES;
                logs.drain(..overflow);
            }
        }
        let _ = app.emit("log-entry", &entry);
    }

    pub fn emit_mount_state(&self, app: &AppHandle) {
        let mount_path = self.mounted_path();
        let mounted = mount_path.is_some();
        let _ = app.emit(
            "mount-state-changed",
            MountStatePayload {
                mounted,
                mount_path: mount_path.clone(),
            },
        );
        crate::refresh_tray_menu(app, mounted, mount_path.as_deref());
    }

    pub fn unmount_active(&self, app: &AppHandle) -> Result<(), String> {
        if let Some(pm) = self.prompt_manager() {
            pm.cancel_all();
        }

        let session = {
            let mut guard = self.session.lock().unwrap();
            guard.take()
        };

        let Some(session) = session else {
            return Err("No filesystem is currently mounted.".into());
        };

        // Flush pending changes to disk first before tearing down the OS mount.
        if let Err(err) = session.saver.flush_now() {
            // Put session back if saving failed so no data is lost
            *self.session.lock().unwrap() = Some(session);
            return Err(format!("Failed to save encrypted vault before unmount: {err}"));
        }

        let mount_path = session.mount_path.clone();
        let unmount_res = session.handle.unmount();
        let shutdown_res = session.saver.shutdown();
        session.access.clear_cache();

        self.emit_mount_state(app);

        if let Err(err) = unmount_res {
            self.push_log(app, "error", format!("Unmount error: {err}"));
            return Err(err);
        }
        if let Err(err) = shutdown_res {
            self.push_log(app, "error", format!("Final vault save warning: {err}"));
            return Err(err);
        }

        self.push_log(
            app,
            "success",
            format!("Unmounted {mount_path} and encrypted vault saved safely."),
        );
        Ok(())
    }
}
