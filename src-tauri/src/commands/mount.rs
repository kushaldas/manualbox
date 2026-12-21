//! Tauri entry points for the vault lifecycle. The frontend names a registry
//! ID. The backend resolves paths and rechecks the on-disk state under lock.
//! Expensive KDF, migration and mount work runs off the GUI thread.
use crate::{
    access::{AccessAuditEvent, AccessController},
    backend::{self, MountMode, PrereqStatus},
    blob_store::private_dir,
    crypto::{self, Inspection, Mbx2Key, VaultKey},
    migration,
    registry::{suggested_vault_root, VaultConfig},
    saver::{SaveEvent, VaultSaver},
    state::{ActiveSession, AppState, LogEntry},
    vault_lock::{LockError, SiblingLock, VaultLock},
    vfs::Vfs,
};
use serde::Serialize;
use std::{
    fs,
    path::Path,
    sync::{Arc, RwLock},
    time::Duration,
};
use tauri::{AppHandle, Manager, State};
use zeroize::Zeroizing;

#[derive(Serialize)]
#[serde(untagged)]
pub enum CommandError {
    Lock(LockError),
    Message(String),
}

impl From<String> for CommandError {
    fn from(s: String) -> Self {
        Self::Message(s)
    }
}

impl From<&str> for CommandError {
    fn from(s: &str) -> Self {
        Self::Message(s.into())
    }
}

impl From<LockError> for CommandError {
    fn from(e: LockError) -> Self {
        Self::Lock(e)
    }
}

impl From<std::io::Error> for CommandError {
    fn from(e: std::io::Error) -> Self {
        Self::Message(e.to_string())
    }
}

impl From<crypto::CryptoError> for CommandError {
    fn from(e: crypto::CryptoError) -> Self {
        Self::Message(e.to_string())
    }
}

type Outcome<T = ()> = Result<T, CommandError>;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VaultView {
    #[serde(flatten)]
    config: VaultConfig,
    #[serde(flatten)]
    inspection: Inspection,
    mounted: bool,
    busy: bool,
    credential_recovery: Option<String>,
    error: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfoResponse {
    version: String,
    platform: String,
    default_mount_mode: MountMode,
    default_mount_path: String,
    suggested_vault_root: String,
    prereqs: PrereqStatus,
    available_drives: Vec<String>,
    vaults: Vec<VaultView>,
    logs: Vec<LogEntry>,
}

#[tauri::command(async)]
pub fn get_app_info(state: State<'_, AppState>) -> Result<AppInfoResponse, String> {
    let configs = state.vaults()?;
    let vaults = configs
        .into_iter()
        .map(|config| {
            let (mounted, busy, credential_recovery) = state.status(&config.id);
            let (inspection, error) = match crypto::inspect(Path::new(&config.vault_path)) {
                Ok(i) if config.existing && matches!(i.status, "emptyDirectory" | "missing") => (
                    Inspection::new("unavailable"),
                    Some("Registered vault not found. Check the storage volume.".into()),
                ),
                Ok(i) => (i, None),
                Err(e) => (Inspection::new("unavailable"), Some(e.to_string())),
            };
            VaultView {
                config,
                inspection,
                mounted,
                busy,
                credential_recovery,
                error,
            }
        })
        .collect();
    let (default_mount_mode, default_mount_path) = backend::default_mount_target();
    Ok(AppInfoResponse {
        version: env!("CARGO_PKG_VERSION").into(),
        platform: std::env::consts::OS.into(),
        default_mount_mode,
        default_mount_path,
        suggested_vault_root: suggested_vault_root(),
        prereqs: backend::check_prereqs(),
        available_drives: backend::list_available_drive_letters(),
        vaults,
        logs: state.logs_snapshot(),
    })
}

#[tauri::command]
pub fn list_drive_letters() -> Vec<String> {
    backend::list_available_drive_letters()
}

#[tauri::command]
pub fn generate_new_key() -> Zeroizing<String> {
    crypto::generate_raw_key()
}

#[tauri::command(async)]
pub fn inspect_vault_path(path: String) -> Result<Inspection, String> {
    crypto::inspect(Path::new(&path)).map_err(|e| e.to_string())
}

#[tauri::command(async)]
pub fn add_vault(
    app: AppHandle,
    state: State<'_, AppState>,
    name: String,
    vault_path: String,
    mount_path: String,
    mount_mode: MountMode,
    existing: bool,
) -> Result<String, String> {
    let i = inspect_vault_path(vault_path.clone())?;
    if existing && !matches!(i.status, "mbx1" | "mbx2" | "legacy" | "recoveryRequired") {
        return Err("Select an existing ManualBox vault.".into());
    }
    if !existing && !matches!(i.status, "missing" | "emptyDirectory") {
        return Err("Choose an empty vault directory.".into());
    }
    let id = state.registry(|r| {
        r.add(VaultConfig {
            id: String::new(),
            name,
            vault_path,
            mount_path,
            mount_mode,
            existing,
            default_ttl_secs: 30,
            trap_mutations: true,
        })
    })?;
    state.changed(&app, &id);
    Ok(id)
}

#[allow(clippy::too_many_arguments)]
#[tauri::command(async)]
pub fn update_vault(
    app: AppHandle,
    state: State<'_, AppState>,
    vault_id: String,
    name: String,
    mount_path: String,
    mount_mode: MountMode,
    default_ttl_secs: u64,
    trap_mutations: bool,
) -> Result<(), String> {
    state.run(&app, &vault_id, |config, session| {
        if session.is_some()
            && (mount_path != config.mount_path
                || std::mem::discriminant(&mount_mode)
                    != std::mem::discriminant(&config.mount_mode))
        {
            return Err("Unmount before changing the mount target.".into());
        }
        let mut next = config.clone();
        next.name = name;
        next.mount_mode = mount_mode;
        next.mount_path = mount_path;
        next.default_ttl_secs = default_ttl_secs;
        next.trap_mutations = trap_mutations;
        state.registry(|r| r.update(next.clone()))?;
        if let Some(active) = session {
            active.access.set_policy(
                next.name.clone(),
                Duration::from_secs(default_ttl_secs),
                trap_mutations,
            );
        }
        *config = next;
        Ok(())
    })
}

#[tauri::command(async)]
pub fn remove_vault(
    app: AppHandle,
    state: State<'_, AppState>,
    vault_id: String,
) -> Result<(), String> {
    state.run(&app, &vault_id, |_, s| {
        if s.is_some() {
            return Err("Unmount the vault before removing it.".into());
        }
        state.registry(|r| r.remove(&vault_id))
    })
}

fn credential(mode: &str, secret: &str) -> Outcome<VaultKey> {
    match mode {
        "passphrase" if secret.chars().count() >= 8 => Ok(VaultKey::from_new_passphrase(secret)?),
        "passphrase" => Err("Choose a passphrase of at least 8 characters.".into()),
        "key" => Ok(VaultKey::from_raw_key_str(secret)?),
        _ => Err("Unknown credential type.".into()),
    }
}

/// A sibling lock bridges MBX1's two renames. Only publish lock ownership
/// after authenticating the index. This also protects an unmounted rewrap.
fn unlock(
    app: &AppHandle,
    c: &VaultConfig,
    secret: &str,
    create: Option<&str>,
    force: bool,
) -> Outcome<(Mbx2Key, Vfs, Vec<u8>, VaultLock)> {
    let dir = Path::new(&c.vault_path);
    let parent = dir.parent().ok_or("Invalid vault directory")?;
    if create.is_some() {
        fs::create_dir_all(parent)?;
    }
    let _sibling = SiblingLock::acquire(dir)?;
    let status = crypto::inspect(dir)?.status;
    if let Some(mode) = create {
        if c.existing || !matches!(status, "missing" | "emptyDirectory") {
            return Err("Refusing to overwrite an existing vault.".into());
        }
        let key = Mbx2Key::new(credential(mode, secret)?)?;
        let (uid, gid) = backend::current_uid_gid();
        let vfs = Vfs::new(uid, gid, backend::is_case_insensitive_platform());
        let bytes = key.encrypt(&vfs.snapshot_bytes().map_err(|e| e.to_string())?.1)?;
        migration::install_initial_index(dir, &bytes)?;
        private_dir(&dir.join("blobs"))?;
        crypto::sync_dir(dir)?;
        let mut lock = VaultLock::acquire(dir, false)?;
        lock.confirm()?;
        return Ok((key, vfs, bytes, lock));
    }
    match status {
        "mbx1" | "recoveryRequired" => {
            let backup = migration::migrate(dir, secret)?;
            app.state::<AppState>().log(
                app,
                c,
                "success",
                format!("Upgraded MBX1. Backup retained at {}", backup.display()),
            );
        }
        "mbx2" => {}
        "legacy" => return Err(crypto::CryptoError::LegacyVault.into()),
        _ => return Err("Vault is missing or unrecognized.".into()),
    }
    let mut lock = VaultLock::acquire(dir, force)?;
    let (key, vfs, index) = migration::load_mbx2(dir, secret)?;
    lock.confirm()?;
    Ok((key, vfs, index, lock))
}

fn attach(
    app: &AppHandle,
    c: &VaultConfig,
    secret: Zeroizing<String>,
    create: Option<&str>,
    force: bool,
) -> Outcome<ActiveSession> {
    let state = app.state::<AppState>();
    let pm = state
        .prompt_manager
        .get()
        .ok_or("Prompt manager unavailable")?
        .clone();
    state.reserve(c)?;
    #[cfg(unix)]
    {
        if matches!(c.mount_mode, MountMode::DriveLetter) {
            return Err("Select a folder on this platform.".into());
        }
        fs::create_dir_all(&c.mount_path)?;
    }
    let (key, vfs, index, lock) = unlock(app, c, &secret, create, force)?;
    // Driver attachment can block. No credential is needed beyond unlock.
    drop(secret);
    if !c.existing {
        state.registry(|r| r.mark_existing(&c.id))?;
    }
    let vfs = Arc::new(RwLock::new(vfs));
    let a = app.clone();
    let cfg = c.clone();
    let save = Arc::new(move |event: SaveEvent| {
        let state = a.state::<AppState>();
        match event {
            SaveEvent::Saved { revision, bytes } => state.log(
                &a,
                &cfg,
                "info",
                format!("Saved revision {revision} ({bytes} index bytes)."),
            ),
            SaveEvent::Error { message } => state.log(&a, &cfg, "error", message),
        }
    });
    let saver = VaultSaver::start(vfs.clone(), key, index, (&c.vault_path).into(), Some(save))?;
    let a = app.clone();
    let cfg = c.clone();
    let audit = Arc::new(move |e: AccessAuditEvent| {
        let (level, verb) = if e.allowed {
            ("success", "Allowed")
        } else {
            ("warning", "Denied")
        };
        a.state::<AppState>().log(
            &a,
            &cfg,
            level,
            format!(
                "{verb} {:?} by {} (PID {}) on {}",
                e.operation, e.process_name, e.pid, e.display_path
            ),
        );
    });
    let access = Arc::new(AccessController::new(
        c.id.clone(),
        c.name.clone(),
        rand::random(),
        Duration::from_secs(c.default_ttl_secs),
        c.trap_mutations,
        pm,
        Some(audit),
    ));
    let handle = match backend::mount_vfs(
        &c.mount_path,
        c.mount_mode.clone(),
        vfs,
        saver.clone(),
        access.clone(),
    ) {
        Ok(h) => h,
        Err(e) => {
            access.close();
            saver.shutdown()?;
            return Err(e.into());
        }
    };
    state.log(
        app,
        c,
        "success",
        format!("Mounted at {}", handle.mount_display()),
    );
    Ok(ActiveSession {
        handle: Some(handle),
        access,
        saver,
        _lock: lock,
    })
}

#[tauri::command(async)]
pub fn create_and_mount_vault(
    app: AppHandle,
    state: State<'_, AppState>,
    vault_id: String,
    auth_mode: String,
    secret: Zeroizing<String>,
) -> Outcome {
    state.run(&app, &vault_id, |c, s| {
        if s.is_some() {
            return Err("Already mounted.".into());
        }
        *s = Some(attach(&app, c, secret, Some(&auth_mode), false)?);
        Ok(())
    })
}

#[tauri::command(async)]
pub fn mount_vault(
    app: AppHandle,
    state: State<'_, AppState>,
    vault_id: String,
    secret: Zeroizing<String>,
    force_takeover: bool,
) -> Outcome {
    state.run(&app, &vault_id, |c, s| {
        if s.is_some() {
            return Err("Already mounted.".into());
        }
        *s = Some(attach(&app, c, secret, None, force_takeover)?);
        Ok(())
    })
}

#[tauri::command(async)]
pub fn change_vault_secret(
    app: AppHandle,
    state: State<'_, AppState>,
    vault_id: String,
    current_secret: Zeroizing<String>,
    new_auth_mode: String,
    new_secret: Zeroizing<String>,
    force_takeover: bool,
) -> Outcome {
    state.run(&app, &vault_id, |c, s| {
        let new = credential(&new_auth_mode, &new_secret)?;
        drop(new_secret);
        if let Some(active) = s {
            active.saver.change_secret(&current_secret, new)?;
        } else {
            state.reserve(c)?;
            let (key, vfs, index, lock) = unlock(&app, c, &current_secret, None, force_takeover)?;
            let saver = VaultSaver::open(
                Arc::new(RwLock::new(vfs)),
                key,
                index,
                (&c.vault_path).into(),
                None,
            )?;
            state.change_unmounted_credential(c, saver, lock, &current_secret, new)?;
        }
        state.log(&app, c, "success", "The new vault credential is active.");
        Ok(())
    })
}

/// Retry only the interrupted directory sync and index check. Repeating
/// the original change would require guessing which credential now works.
#[tauri::command(async)]
pub fn retry_credential_change(
    app: AppHandle,
    state: State<'_, AppState>,
    vault_id: String,
) -> Result<String, String> {
    let result = state.retry_credential_change(&vault_id);
    state.changed(&app, &vault_id);
    let (config, changed) = result?;
    let (level, message) = if changed {
        ("success", "The new vault credential is active.")
    } else {
        (
            "warning",
            "The change was not applied. The previous credential is still active.",
        )
    };
    state.log(&app, &config, level, message);
    Ok(message.into())
}

pub(crate) fn session_action(app: &AppHandle, id: &str, unmount: bool) -> Result<(), String> {
    let state = app.state::<AppState>();
    state.run(app, id, |c, s| {
        let active = s.as_mut().ok_or("Vault is not mounted.")?;
        let result = if unmount {
            active.close()
        } else {
            active.saver.flush_now().map(|_| ())
        };
        if let Err(e) = result {
            state.log(app, c, "error", &e);
            return Err(e);
        }
        if unmount {
            *s = None;
            state.log(app, c, "success", "Unmounted.")
        }
        Ok(())
    })
}

pub(crate) fn all(app: &AppHandle, unmount: bool) -> Result<(), String> {
    let failures: Vec<_> = app
        .state::<AppState>()
        .mounted()
        .into_iter()
        .filter_map(|(id, name, _)| {
            session_action(app, &id, unmount)
                .err()
                .map(|e| format!("{name}: {e}"))
        })
        .collect();
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("\n"))
    }
}

#[tauri::command(async)]
pub fn unmount_vault(app: AppHandle, vault_id: String) -> Result<(), String> {
    session_action(&app, &vault_id, true)
}

#[tauri::command(async)]
pub fn unmount_all_vaults(app: AppHandle) -> Result<(), String> {
    all(&app, true)
}

#[tauri::command(async)]
pub fn save_vault_now(app: AppHandle, vault_id: String) -> Result<(), String> {
    session_action(&app, &vault_id, false)
}

#[tauri::command(async)]
pub fn save_all_vaults(app: AppHandle) -> Result<(), String> {
    all(&app, false)
}
