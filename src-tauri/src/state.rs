//! Runtime session ownership and the shared activity feed.
//!
//! The sessions mutex protects only reservations. A command checks out the
//! active session, leaving its paths reserved while it performs blocking work.
//! Other vaults can proceed, and the tray still sees a closing mount.
use crate::access::AccessController;
use crate::backend::MountedHandle;
use crate::prompt::PromptManager;
use crate::registry::{VaultConfig, VaultPaths, VaultRegistry};
use crate::saver::VaultSaver;
use crate::vault_lock::VaultLock;
use chrono::Local;
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock};
use tauri::{AppHandle, Emitter};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogEntry {
    // History and live events share this process-local sequence.
    id: u64,
    timestamp: String,
    level: String,
    message: String,
    vault_id: String,
    vault_name: String,
}

pub struct ActiveSession {
    pub handle: Option<MountedHandle>,
    pub saver: Arc<VaultSaver>,
    pub access: Arc<AccessController>,
    pub _lock: VaultLock,
}

impl ActiveSession {
    /// Keep ownership after a failed flush. Some OS unmount APIs consume their
    /// handle even on error, so a retry can still finish the final save.
    pub fn close(&mut self) -> Result<(), String> {
        self.access.close();
        if let Err(e) = self.saver.flush_now() {
            if self.handle.is_some() {
                self.access.resume();
            }
            return Err(format!("Save failed before unmount: {e}"));
        }
        if let Some(handle) = self.handle.take() {
            handle.unmount()?;
        }
        // fuser can report EBUSY after lazy detach. The session thread
        // still holds its own AccessController until the last handle closes.
        // On retry, keep the vault locked while those callbacks can run.
        if Arc::get_mut(&mut self.access).is_none() {
            return Err("The mount is still in use. Close open files and retry unmount.".into());
        }
        self.saver.shutdown()
    }
}

struct Slot {
    paths: Option<VaultPaths>,
    // Pin registration for the lifetime of a mount. A registry edit in
    // another process must not remove our ability to save or unmount.
    mounted: Option<VaultConfig>,
    session: Option<ActiveSession>,
    busy: bool,
}

pub struct AppState {
    registry: Mutex<Result<VaultRegistry, String>>,
    sessions: Mutex<BTreeMap<String, Slot>>,
    logs: Mutex<Vec<LogEntry>>,
    pub prompt_manager: OnceLock<Arc<PromptManager>>,
}

impl AppState {
    pub fn new() -> Self {
        Self::with_registry(VaultRegistry::load())
    }

    fn with_registry(registry: Result<VaultRegistry, String>) -> Self {
        Self {
            registry: Mutex::new(registry),
            sessions: Mutex::default(),
            logs: Mutex::default(),
            prompt_manager: OnceLock::new(),
        }
    }

    pub fn registry<T>(
        &self,
        f: impl FnOnce(&mut VaultRegistry) -> Result<T, String>,
    ) -> Result<T, String> {
        let mut r = self.registry.lock().unwrap();
        if r.is_err() {
            *r = VaultRegistry::load();
        }
        f(r.as_mut().map_err(|e| e.clone())?)
    }

    pub fn is_mounted(&self) -> bool {
        !self.sessions.lock().unwrap().is_empty()
    }

    pub fn status(&self, id: &str) -> (bool, bool) {
        self.sessions
            .lock()
            .unwrap()
            .get(id)
            .map(|s| (s.mounted.is_some(), s.busy))
            .unwrap_or_default()
    }

    pub fn mounted(&self) -> Vec<(String, String, String)> {
        self.sessions
            .lock()
            .unwrap()
            .iter()
            .filter_map(|(id, slot)| {
                slot.mounted
                    .as_ref()
                    .map(|c| (id.clone(), c.name.clone(), c.mount_path.clone()))
            })
            .collect()
    }

    /// Keep a live mount visible even if a different process removed or
    /// retargeted its registration since this instance started.
    pub fn vaults(&self) -> Result<Vec<VaultConfig>, String> {
        let mut configs = self.registry(|r| Ok(r.snapshot()?.vaults))?;
        for c in self
            .sessions
            .lock()
            .unwrap()
            .values()
            .filter_map(|s| s.mounted.as_ref())
        {
            if let Some(existing) = configs.iter_mut().find(|v| v.id == c.id) {
                *existing = c.clone();
            } else {
                configs.push(c.clone());
            }
        }
        Ok(configs)
    }

    /// Serialize lifecycle changes per registry ID. Config is read after
    /// reserving the ID to avoid racing a removal or mount-target edit.
    pub fn run<T, E: From<String>>(
        &self,
        app: &AppHandle,
        id: &str,
        op: impl FnOnce(&mut VaultConfig, &mut Option<ActiveSession>) -> Result<T, E>,
    ) -> Result<T, E> {
        let result = self.with_session(id, op);
        self.changed(app, id);
        result
    }

    /// The reservation outlives the mutex guard. In particular, a slow
    /// unlock must not prevent a different mount from flushing or closing.
    fn with_session<T, E: From<String>>(
        &self,
        id: &str,
        op: impl FnOnce(&mut VaultConfig, &mut Option<ActiveSession>) -> Result<T, E>,
    ) -> Result<T, E> {
        let (mut session, pinned) = {
            let mut slots = self.sessions.lock().unwrap();
            let slot = slots.entry(id.into()).or_insert_with(|| Slot {
                paths: None,
                session: None,
                mounted: None,
                busy: false,
            });
            if slot.busy {
                return Err(String::from("This vault is busy.").into());
            }
            slot.busy = true;
            (slot.session.take(), slot.mounted.clone())
        };
        let mut config = match pinned {
            Some(c) => Ok(c),
            None => self.registry(|r| r.snapshot()?.get(id)),
        };
        let result = match &mut config {
            Ok(c) => op(c, &mut session),
            Err(err) => Err(err.clone().into()),
        };
        {
            let mut slots = self.sessions.lock().unwrap();
            if let Some(active) = session {
                let slot = slots.get_mut(id).unwrap();
                if let Ok(mut c) = config {
                    c.existing = true;
                    slot.mounted = Some(c);
                }
                slot.session = Some(active);
                slot.busy = false;
            } else {
                slots.remove(id);
            }
        }
        result
    }

    pub fn reserve(&self, c: &VaultConfig) -> Result<(), String> {
        let paths = c.paths()?;
        let mut slots = self.sessions.lock().unwrap();
        for (id, slot) in slots.iter() {
            if id != &c.id {
                if let Some(other) = &slot.paths {
                    paths.check_conflict(other)?;
                }
            }
        }
        let slot = slots.get_mut(&c.id).ok_or("Missing vault reservation")?;
        slot.paths = Some(paths);
        Ok(())
    }

    pub fn changed(&self, app: &AppHandle, id: &str) {
        let _ = app.emit("mount-state-changed", serde_json::json!({"vaultId":id}));
        crate::refresh_tray_menu(app);
    }

    pub fn logs_snapshot(&self) -> Vec<LogEntry> {
        self.logs.lock().unwrap().clone()
    }

    pub fn log(&self, app: &AppHandle, c: &VaultConfig, level: &str, message: impl Into<String>) {
        let name = self
            .sessions
            .lock()
            .unwrap()
            .get(&c.id)
            .and_then(|s| s.mounted.as_ref())
            .map(|c| c.name.clone())
            .unwrap_or_else(|| c.name.clone());
        // Allocate IDs in insertion order. Emitting after releasing the
        // mutex allows a snapshot to include an event still in transit.
        let entry = {
            let mut logs = self.logs.lock().unwrap();
            let entry = LogEntry {
                id: logs.last().map_or(1, |last| last.id + 1),
                timestamp: Local::now().format("%H:%M:%S").to_string(),
                level: level.into(),
                message: message.into(),
                vault_id: c.id.clone(),
                vault_name: name,
            };
            logs.push(entry.clone());
            if logs.len() > 500 {
                logs.remove(0);
            }
            entry
        };
        let _ = app.emit("log-entry", entry);
    }
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::MountMode;

    #[test]
    fn external_registry_edits_refresh_unmounted_entries_and_preserve_pinned_mounts() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path();
        let path = root.join("vaults.json");
        let load = || VaultRegistry::load_at(path.clone(), root).unwrap();
        let mut other = load();
        let mut config = other.vaults[0].clone();
        config.mount_mode = MountMode::Directory;
        config.mount_path = root.join("first").to_string_lossy().into();
        config.trap_mutations = false;
        other.update(config.clone()).unwrap();
        let state = AppState::with_registry(Ok(load()));

        config.mount_path = root.join("second").to_string_lossy().into();
        other.update(config.clone()).unwrap();
        assert_eq!(state.vaults().unwrap()[0].mount_path, config.mount_path);

        // A mount must read edits made even after the last UI refresh.
        config.trap_mutations = true;
        config.default_ttl_secs = 75;
        other.update(config.clone()).unwrap();
        state
            .with_session(&config.id, |current, _| {
                assert!(current.trap_mutations);
                assert_eq!(current.default_ttl_secs, 75);
                assert_eq!(current.mount_path, config.mount_path);
                Ok::<_, String>(())
            })
            .unwrap();

        // Simulate the slot while a command has checked out the handle.
        state.sessions.lock().unwrap().insert(
            config.id.clone(),
            Slot {
                paths: Some(config.paths().unwrap()),
                mounted: Some(config.clone()),
                session: None,
                busy: true,
            },
        );
        other.remove(&config.id).unwrap();
        assert_eq!(state.vaults().unwrap()[0].id, config.id);
        state.sessions.lock().unwrap().clear();
        assert!(state.vaults().unwrap().is_empty());
        let removed: Result<(), String> =
            state.with_session(&config.id, |_, _| panic!("removed vault resolved"));
        assert!(removed.is_err());
    }

    #[test]
    fn reservations_block_conflicts_and_release_on_failed_unlock() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path();
        let mut registry = VaultRegistry::load_at(root.join("vaults.json"), root).unwrap();
        registry.remove(&registry.vaults[0].id.clone()).unwrap();
        let mut add = |name: &str| {
            registry
                .add(VaultConfig {
                    id: String::new(),
                    name: name.into(),
                    vault_path: root.join(format!("data-{name}")).to_string_lossy().into(),
                    mount_path: root.join(format!("mnt-{name}")).to_string_lossy().into(),
                    mount_mode: MountMode::Directory,
                    existing: false,
                    trap_mutations: true,
                    default_ttl_secs: 30,
                })
                .unwrap()
        };
        let a = add("first");
        let b = add("second");
        let state = AppState::with_registry(Ok(registry));

        // Hold the first command inside its simulated unlock while another
        // thread tries the same registry ID, an alias and a separate vault.
        let result: Result<(), String> = state.with_session(&a, |first, _| {
            state.reserve(first)?;
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    assert!(state.is_mounted());
                    assert_eq!(state.status(&a), (false, true));
                    let conflict: Result<(), String> =
                        state.with_session(&a, |_, _| panic!("conflicting operation admitted"));
                    assert!(conflict.is_err());
                    state
                        .with_session(&b, |other, _| {
                            let mut alias = other.clone();
                            alias.vault_path = first.mount_path.clone();
                            assert!(state.reserve(&alias).is_err());
                            state.reserve(other)
                        })
                        .unwrap();
                });
            });
            Err("failed unlock".into())
        });
        assert!(result.is_err());
        assert!(!state.is_mounted());
        state.with_session(&a, |c, _| state.reserve(c)).unwrap();
    }
}
