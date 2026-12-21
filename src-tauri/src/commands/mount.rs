use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use serde::Serialize;
use tauri::{AppHandle, Manager, State};

use crate::access::{AccessAuditEvent, AccessController, DEFAULT_CACHE_TTL};
use crate::backend::{
    check_prereqs, current_uid_gid, default_mount_target, is_case_insensitive_platform,
    list_available_drive_letters, mount_vfs, MountMode, PrereqStatus,
};
use crate::crypto::{generate_raw_key, inspect_vault_file, CryptoError, VaultFileStatus, VaultKey};
use crate::saver::{SaveEvent, VaultSaver};
use crate::state::{ActiveSession, AppState, LogEntry};
use crate::vfs::Vfs;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfoResponse {
    pub version: String,
    pub platform: String,
    pub default_mount_mode: MountMode,
    pub default_mount_path: String,
    pub storage_path: String,
    pub vault_status: String,
    pub vault_auth_mode: Option<String>,
    pub prereqs: PrereqStatus,
    pub available_drives: Vec<String>,
    pub mounted: bool,
    pub mount_path: Option<String>,
    pub logs: Vec<LogEntry>,
}

fn vault_status_strings(storage_path: &Path) -> (String, Option<String>) {
    match inspect_vault_file(storage_path) {
        Ok(VaultFileStatus::Missing) => ("missing".into(), None),
        Ok(VaultFileStatus::Mbx1 { auth_mode }) => ("ready".into(), Some(auth_mode.into())),
        Ok(VaultFileStatus::LegacyFernet) => ("legacy".into(), None),
        Ok(VaultFileStatus::Unknown) | Err(_) => ("unknown".into(), None),
    }
}

#[tauri::command]
pub fn get_app_info(state: State<'_, AppState>) -> AppInfoResponse {
    let storage_path = AppState::default_storage_path();
    let (vault_status, vault_auth_mode) = vault_status_strings(&storage_path);
    let (default_mount_mode, default_mount_path) = default_mount_target();

    AppInfoResponse {
        version: env!("CARGO_PKG_VERSION").to_string(),
        platform: std::env::consts::OS.to_string(),
        default_mount_mode,
        default_mount_path,
        storage_path: storage_path.to_string_lossy().to_string(),
        vault_status,
        vault_auth_mode,
        prereqs: check_prereqs(),
        available_drives: list_available_drive_letters(),
        mounted: state.is_mounted(),
        mount_path: state.mounted_path(),
        logs: state.logs_snapshot(),
    }
}

#[tauri::command]
pub fn list_drive_letters() -> Vec<String> {
    list_available_drive_letters()
}

#[tauri::command]
pub fn generate_new_key() -> String {
    generate_raw_key()
}

fn resolve_mount_target(mount_path: String, mount_mode: &MountMode) -> Result<String, String> {
    let trimmed = mount_path.trim().to_string();
    if !trimmed.is_empty() {
        return Ok(trimmed);
    }
    let (_, default_path) = default_mount_target();
    if matches!(mount_mode, MountMode::Directory) && cfg!(unix) {
        let p = PathBuf::from(&default_path);
        if !p.exists() {
            fs::create_dir_all(&p)
                .map_err(|e| format!("Failed to create default mount directory '{}': {e}", p.display()))?;
        }
    }
    Ok(default_path)
}

#[allow(clippy::too_many_arguments)]
fn start_mount_session(
    app: &AppHandle,
    state: &AppState,
    storage_path: PathBuf,
    mount_target: String,
    mount_mode: MountMode,
    vfs: Vfs,
    vault_key: VaultKey,
    force_initial_save: bool,
) -> Result<String, String> {
    let pm = state
        .prompt_manager()
        .ok_or_else(|| "Prompt manager not initialized.".to_string())?;

    let vfs_arc = Arc::new(RwLock::new(vfs));

    let app_for_save = app.clone();
    let save_cb = Arc::new(move |ev: SaveEvent| {
        if let Some(st) = app_for_save.try_state::<AppState>() {
            match ev {
                SaveEvent::Saved { bytes, .. } => {
                    st.push_log(
                        &app_for_save,
                        "info",
                        format!("Auto-saved encrypted vault ({bytes} bytes)."),
                    );
                }
                SaveEvent::Error { message } => {
                    st.push_log(&app_for_save, "error", message);
                }
            }
        }
    });

    let saver = VaultSaver::start(
        Arc::clone(&vfs_arc),
        vault_key,
        storage_path.clone(),
        0,
        Some(save_cb),
    );

    if force_initial_save {
        if let Err(err) = saver.force_save() {
            let _ = saver.shutdown();
            return Err(format!("Failed to write new vault file: {err}"));
        }
    }

    let app_for_audit = app.clone();
    let audit_cb = Arc::new(move |ev: AccessAuditEvent| {
        if let Some(st) = app_for_audit.try_state::<AppState>() {
            let verb = if ev.allowed { "Allowed" } else { "Denied" };
            let level = if ev.allowed { "success" } else { "warning" };
            st.push_log(
                &app_for_audit,
                level,
                format!(
                    "{verb} '{}' (PID {}) access to {}",
                    ev.process_name, ev.pid, ev.display_path
                ),
            );
        }
    });

    let access = Arc::new(AccessController::new(
        DEFAULT_CACHE_TTL,
        pm,
        Some(audit_cb),
    ));

    let handle = match mount_vfs(
        &mount_target,
        mount_mode,
        Arc::clone(&vfs_arc),
        Arc::clone(&saver),
        Arc::clone(&access),
    ) {
        Ok(h) => h,
        Err(err) => {
            let _ = saver.shutdown();
            return Err(err);
        }
    };

    let display = handle.mount_display().to_string();
    {
        let mut guard = state.session.lock().unwrap();
        *guard = Some(ActiveSession {
            handle,
            saver,
            access,
            mount_path: display.clone(),
            storage_path,
        });
    }

    state.push_log(
        app,
        "success",
        format!("Vault unlocked and mounted at {display}"),
    );
    state.emit_mount_state(app);
    Ok(display)
}

#[tauri::command]
pub fn create_and_mount_vault(
    app: AppHandle,
    state: State<'_, AppState>,
    mount_path: String,
    mount_mode: MountMode,
    auth_mode: String,
    secret: String,
) -> Result<String, String> {
    if state.is_mounted() {
        return Err("A vault is already mounted. Unmount it first.".into());
    }

    let storage_path = AppState::default_storage_path();
    if storage_path.exists() {
        return Err(format!(
            "A vault already exists at '{}'. Unlock it instead of creating a new one.",
            storage_path.display()
        ));
    }

    let target = resolve_mount_target(mount_path, &mount_mode)?;

    let vault_key = match auth_mode.as_str() {
        "passphrase" => {
            if secret.len() < 8 {
                return Err("Please choose a passphrase of at least 8 characters.".into());
            }
            VaultKey::from_new_passphrase(&secret).map_err(|e| e.to_string())?
        }
        "key" => VaultKey::from_raw_key_str(&secret).map_err(|e| e.to_string())?,
        other => return Err(format!("Unsupported auth mode: {other}")),
    };

    let (uid, gid) = current_uid_gid();
    let vfs = Vfs::new(uid, gid, is_case_insensitive_platform());

    state.push_log(
        &app,
        "info",
        format!("Creating new encrypted vault at {}", storage_path.display()),
    );

    start_mount_session(
        &app,
        &state,
        storage_path,
        target,
        mount_mode,
        vfs,
        vault_key,
        true,
    )
}

#[tauri::command]
pub fn mount_vault(
    app: AppHandle,
    state: State<'_, AppState>,
    mount_path: String,
    mount_mode: MountMode,
    secret: String,
) -> Result<String, String> {
    if state.is_mounted() {
        return Err("A vault is already mounted.".into());
    }

    let storage_path = AppState::default_storage_path();
    if !storage_path.exists() {
        return Err(format!(
            "Vault file '{}' does not exist yet. Create a new vault first.",
            storage_path.display()
        ));
    }

    let target = resolve_mount_target(mount_path, &mount_mode)?;
    let encrypted = fs::read(&storage_path)
        .map_err(|e| format!("Failed to read vault '{}': {e}", storage_path.display()))?;

    let (vault_key, plaintext) = VaultKey::decrypt_and_unlock(&encrypted, &secret).map_err(|e| {
        match e {
            CryptoError::LegacyVault => e.to_string(),
            CryptoError::DecryptionFailed => {
                "Wrong passphrase or key for ~/.manualbox. Please try again.".to_string()
            }
            other => other.to_string(),
        }
    })?;

    let vfs = Vfs::from_snapshot_bytes(&plaintext, is_case_insensitive_platform())
        .map_err(|e| format!("Failed to load filesystem snapshot: {e}"))?;

    start_mount_session(
        &app,
        &state,
        storage_path,
        target,
        mount_mode,
        vfs,
        vault_key,
        false,
    )
}

#[tauri::command]
pub fn unmount_vault(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    state.unmount_active(&app)
}

#[tauri::command]
pub fn save_vault_now(app: AppHandle, state: State<'_, AppState>) -> Result<bool, String> {
    let saver = {
        let guard = state.session.lock().unwrap();
        let Some(sess) = guard.as_ref() else {
            return Err("No vault is currently mounted.".into());
        };
        Arc::clone(&sess.saver)
    };

    let wrote = saver.flush_now()?;
    if wrote {
        state.push_log(&app, "success", "Encrypted vault saved to disk.");
    } else {
        state.push_log(&app, "info", "Vault is already up to date on disk.");
    }
    Ok(wrote)
}
