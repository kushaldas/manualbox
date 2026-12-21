//! Runtime session ownership and the shared activity feed.
//!
//! The sessions mutex protects only reservations. A command checks out the
//! active session, leaving its paths reserved while it performs blocking work.
//! Other vaults can proceed, and the tray still sees a closing mount.
use crate::access::AccessController;
use crate::backend::MountedHandle;
use crate::crypto::VaultKey;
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

/// A rewrap can outlive its command without a filesystem mount. The saver
/// holds both encrypted indexes and the shared master key, never the input
/// credentials. Drop it before releasing the OS lock.
struct PendingCredential {
    config: VaultConfig,
    saver: Arc<VaultSaver>,
    _lock: VaultLock,
    warning: String,
}

#[derive(Default)]
struct Slot {
    paths: Option<VaultPaths>,
    // Pin registration for the lifetime of a mount. A registry edit in
    // another process must not remove our ability to save or unmount.
    mounted: Option<VaultConfig>,
    session: Option<ActiveSession>,
    recovery: Option<PendingCredential>,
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

    /// Exit guard. Keep busy reservations and pending credential recovery
    /// alive even when there are no mounted filesystems.
    pub fn is_mounted(&self) -> bool {
        !self.sessions.lock().unwrap().is_empty()
    }

    pub fn status(&self, id: &str) -> (bool, bool, Option<String>) {
        self.sessions
            .lock()
            .unwrap()
            .get(id)
            .map(|s| {
                (
                    s.mounted.is_some(),
                    s.busy,
                    s.recovery.as_ref().map(|r| r.warning.clone()),
                )
            })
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

    /// Keep live mounts and pending recoveries visible even if a different
    /// process removed or retargeted a registration.
    pub fn vaults(&self) -> Result<Vec<VaultConfig>, String> {
        let mut configs = self.registry(|r| Ok(r.snapshot()?.vaults))?;
        for c in self.sessions.lock().unwrap().values().filter_map(|s| {
            s.mounted
                .as_ref()
                .or_else(|| s.recovery.as_ref().map(|r| &r.config))
        }) {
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
            let slot = slots.entry(id.into()).or_default();
            if slot.busy {
                return Err(String::from("This vault is busy.").into());
            }
            if slot.recovery.is_some() {
                return Err(String::from("Finish credential recovery first.").into());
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
            let slot = slots.get_mut(id).unwrap();
            slot.busy = false;
            if let Some(active) = session {
                if let Ok(mut c) = config {
                    c.existing = true;
                    slot.mounted = Some(c);
                }
                slot.session = Some(active);
            } else if slot.recovery.is_none() {
                slots.remove(id);
            }
        }
        result
    }

    /// Called only inside the ID reservation, with a freshly unlocked saver.
    /// An unresolved write must survive the command's error return.
    pub(crate) fn change_unmounted_credential(
        &self,
        config: &VaultConfig,
        saver: Arc<VaultSaver>,
        lock: VaultLock,
        current: &str,
        new: VaultKey,
    ) -> Result<(), String> {
        let result = saver.change_secret(current, new);
        if let Err(warning) = &result {
            if saver.credential_pending() {
                let mut slots = self.sessions.lock().unwrap();
                let slot = slots.get_mut(&config.id).expect("reserved vault");
                slot.recovery = Some(PendingCredential {
                    config: config.clone(),
                    saver,
                    _lock: lock,
                    warning: warning.clone(),
                });
                return result;
            }
        }
        // No background worker runs for an unmounted change.
        drop(saver);
        result
    }

    /// Keep the reservation visible during I/O, including when another
    /// process has removed the registration. Never hold the map mutex
    /// across disk reads, directory sync or lock release.
    pub(crate) fn retry_credential_change(&self, id: &str) -> Result<(VaultConfig, bool), String> {
        let saver = {
            let mut slots = self.sessions.lock().unwrap();
            let slot = slots.get_mut(id).ok_or("No pending credential change.")?;
            if slot.busy {
                return Err("This vault is busy.".into());
            }
            let pending = slot
                .recovery
                .as_ref()
                .ok_or("No pending credential change.")?;
            slot.busy = true;
            pending.saver.clone()
        };
        let result = saver.retry_credential_change();
        drop(saver);
        let mut slots = self.sessions.lock().unwrap();
        match result {
            Ok(changed) => {
                let pending = slots.remove(id).unwrap().recovery.unwrap();
                drop(slots);
                Ok((pending.config, changed))
            }
            Err(error) => {
                let slot = slots.get_mut(id).unwrap();
                slot.busy = false;
                slot.recovery.as_mut().unwrap().warning = error.clone();
                Err(error)
            }
        }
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
    use crate::crypto::{generate_raw_key, Mbx2Key, FAIL_DIR_SYNCS};
    use crate::migration::load_mbx2;
    use crate::vault_lock::LockError;
    use crate::vfs::Vfs;
    use std::{fs, path::Path, sync::RwLock};

    #[test]
    fn unmounted_credential_change_reconciles_before_releasing_lock() {
        // A single failure is repaired inline. Two failures require an
        // explicit retry, which must recognize either exact index.
        for (failures, restore_old) in [(1, false), (2, false), (2, true)] {
            let home = tempfile::tempdir().unwrap();
            let root = home.path();
            let mut registry = VaultRegistry::load_at(root.join("vaults.json"), root).unwrap();
            let mut config = registry.vaults[0].clone();
            config.mount_mode = MountMode::Directory;
            config.mount_path = root.join("mount").to_string_lossy().into();
            registry.update(config.clone()).unwrap();
            let state = AppState::with_registry(Ok(registry));
            let dir = Path::new(&config.vault_path);
            fs::create_dir(dir).unwrap();
            let current = generate_raw_key();
            let new = generate_raw_key();
            let key = Mbx2Key::new(VaultKey::from_raw_key_str(&current).unwrap()).unwrap();
            let tree = Vfs::new(0, 0, false);
            let index = dir.join("vault.mbx");
            let before = key.encrypt(&tree.snapshot_bytes().unwrap().1).unwrap();
            fs::write(&index, &before).unwrap();
            let saver = VaultSaver::open(
                Arc::new(RwLock::new(tree)),
                key,
                before.clone(),
                dir.into(),
                None,
            )
            .unwrap();
            let weak = Arc::downgrade(&saver);
            let result = state.with_session(&config.id, |c, _| {
                state.reserve(c)?;
                let mut lock = VaultLock::acquire(dir, false).unwrap();
                lock.confirm().unwrap();
                FAIL_DIR_SYNCS.set(failures);
                state.change_unmounted_credential(
                    c,
                    saver,
                    lock,
                    &current,
                    VaultKey::from_raw_key_str(&new).unwrap(),
                )
            });
            let installed = fs::read(&index).unwrap();
            assert!(Mbx2Key::unlock(&installed, &new).is_ok());
            assert!(Mbx2Key::unlock(&installed, &current).is_err());
            if failures == 1 {
                result.unwrap();
            } else {
                let warning = result.unwrap_err();
                assert!(warning.contains("new credential is installed"));
                assert_eq!(state.status(&config.id), (false, false, Some(warning)));
                assert!(state.mounted().is_empty());
                assert!(state.is_mounted()); // Exit guard includes pending operations.
                assert!(weak.upgrade().is_some());
                assert!(matches!(
                    VaultLock::acquire(dir, true),
                    Err(LockError::AlreadyLockedLocally)
                ));
                let blocked: Result<(), String> = state.with_session(&config.id, |_, _| {
                    panic!("admitted another operation during recovery")
                });
                assert!(blocked.is_err());

                // A sync client can replace the index or remove the entry.
                // Preserve both candidates and the retry route in either case.
                state.registry(|r| r.remove(&config.id)).unwrap();
                assert_eq!(state.vaults().unwrap()[0].id, config.id);
                fs::write(&index, b"unrelated edit").unwrap();
                assert!(state.retry_credential_change(&config.id).is_err());
                assert_eq!(fs::read(&index).unwrap(), b"unrelated edit");
                assert!(matches!(
                    VaultLock::acquire(dir, true),
                    Err(LockError::AlreadyLockedLocally)
                ));
                let expected = if restore_old { &before } else { &installed };
                fs::write(&index, expected).unwrap();
                // Neither candidate is safe to accept while an unrelated
                // redo journal is waiting alongside it.
                let journal = dir.join("pending.mbx");
                fs::write(&journal, b"external journal").unwrap();
                let error = state.retry_credential_change(&config.id).unwrap_err();
                assert!(error.contains("Unexpected journal"));
                assert_eq!(fs::read(&journal).unwrap(), b"external journal");
                assert_eq!(&fs::read(&index).unwrap(), expected);
                fs::remove_file(journal).unwrap();
                let (_, changed) = state.retry_credential_change(&config.id).unwrap();
                assert_eq!(changed, !restore_old);
                assert_eq!(&fs::read(&index).unwrap(), expected);
            }
            assert!(weak.upgrade().is_none());
            assert!(!state.is_mounted());
            let _lock = VaultLock::acquire(dir, false).unwrap();
            assert_eq!(load_mbx2(dir, &new).is_ok(), !restore_old);
            assert_eq!(load_mbx2(dir, &current).is_ok(), restore_old);
        }
    }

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
                recovery: None,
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
                    assert_eq!(state.status(&a), (false, true, None));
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
