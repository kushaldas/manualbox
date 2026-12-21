use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::crypto::{atomic_write_file, VaultKey};
use crate::vfs::Vfs;

const DEBOUNCE_QUIET: Duration = Duration::from_millis(500);
const MAX_DEBOUNCE_DELAY: Duration = Duration::from_millis(2_000);

#[derive(Debug, Clone)]
pub enum SaveEvent {
    Saved { revision: u64, bytes: usize },
    Error { message: String },
}

pub type SaveCallback = Arc<dyn Fn(SaveEvent) + Send + Sync>;

struct SaverState {
    dirty_since: Option<Instant>,
    last_dirty: Option<Instant>,
    saved_revision: u64,
    shutdown: bool,
}

/// Debounced background vault persistence worker.
///
/// Coalesces rapid bursts of filesystem mutations into single atomic encrypted saves
/// while guaranteeing an immediate synchronous flush on `flush_now()` or `shutdown()`.
pub struct VaultSaver {
    vfs: Arc<RwLock<Vfs>>,
    vault_key: Arc<VaultKey>,
    storage_path: PathBuf,
    state: Arc<(Mutex<SaverState>, Condvar)>,
    write_lock: Arc<Mutex<()>>,
    callback: Option<SaveCallback>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl VaultSaver {
    pub fn start(
        vfs: Arc<RwLock<Vfs>>,
        vault_key: VaultKey,
        storage_path: PathBuf,
        initial_saved_revision: u64,
        callback: Option<SaveCallback>,
    ) -> Arc<Self> {
        let state = Arc::new((
            Mutex::new(SaverState {
                dirty_since: None,
                last_dirty: None,
                saved_revision: initial_saved_revision,
                shutdown: false,
            }),
            Condvar::new(),
        ));

        let saver = Arc::new(Self {
            vfs,
            vault_key: Arc::new(vault_key),
            storage_path,
            state,
            write_lock: Arc::new(Mutex::new(())),
            callback,
            worker: Mutex::new(None),
        });

        let bg = Arc::clone(&saver);
        let handle = thread::Builder::new()
            .name("manualbox-vault-saver".into())
            .spawn(move || bg.run_loop())
            .expect("failed to spawn vault saver thread");

        *saver.worker.lock().unwrap() = Some(handle);
        saver
    }

    /// Mark the VFS as dirty and wake the debounced background saver.
    pub fn notify_dirty(&self) {
        let (lock, cvar) = &*self.state;
        let mut st = lock.lock().unwrap();
        let now = Instant::now();
        if st.dirty_since.is_none() {
            st.dirty_since = Some(now);
        }
        st.last_dirty = Some(now);
        cvar.notify_all();
    }

    /// Synchronously flush any unsaved changes to disk right now.
    /// Returns `Ok(true)` if new data was written, `Ok(false)` if already up to date.
    pub fn flush_now(&self) -> Result<bool, String> {
        self.persist_if_needed(false)
    }

    /// Always write the current VFS snapshot to disk (used on initial vault creation).
    pub fn force_save(&self) -> Result<usize, String> {
        let _guard = self.write_lock.lock().unwrap();
        let (rev, snapshot) = {
            let vfs = self.vfs.read().unwrap();
            vfs.snapshot_bytes().map_err(|e| e.to_string())?
        };
        let encrypted = self.vault_key.encrypt(&snapshot).map_err(|e| e.to_string())?;
        let byte_len = encrypted.len();
        atomic_write_file(&self.storage_path, &encrypted).map_err(|e| e.to_string())?;

        let (lock, _) = &*self.state;
        let mut st = lock.lock().unwrap();
        st.saved_revision = rev;
        st.dirty_since = None;
        st.last_dirty = None;
        Ok(byte_len)
    }

    fn persist_if_needed(&self, emit_callback: bool) -> Result<bool, String> {
        let _guard = self.write_lock.lock().unwrap();

        let (rev, snapshot) = {
            let vfs = self.vfs.read().unwrap();
            let current_rev = vfs.revision();
            let saved_rev = self.state.0.lock().unwrap().saved_revision;
            if current_rev <= saved_rev {
                let mut st = self.state.0.lock().unwrap();
                st.dirty_since = None;
                st.last_dirty = None;
                return Ok(false);
            }
            vfs.snapshot_bytes().map_err(|e| e.to_string())?
        };

        let encrypted = self.vault_key.encrypt(&snapshot).map_err(|e| e.to_string())?;
        let byte_len = encrypted.len();
        if let Err(err) = atomic_write_file(&self.storage_path, &encrypted) {
            let msg = format!("Failed to save vault: {err}");
            if emit_callback {
                if let Some(cb) = &self.callback {
                    cb(SaveEvent::Error {
                        message: msg.clone(),
                    });
                }
            }
            return Err(msg);
        }

        {
            let (lock, _) = &*self.state;
            let mut st = lock.lock().unwrap();
            st.saved_revision = rev;
            let current_rev = self.vfs.read().unwrap().revision();
            if current_rev <= rev {
                st.dirty_since = None;
                st.last_dirty = None;
            } else {
                let now = Instant::now();
                st.dirty_since = Some(now);
                st.last_dirty = Some(now);
            }
        }

        if emit_callback {
            if let Some(cb) = &self.callback {
                cb(SaveEvent::Saved {
                    revision: rev,
                    bytes: byte_len,
                });
            }
        }
        Ok(true)
    }

    fn run_loop(&self) {
        let (lock, cvar) = &*self.state;
        loop {
            let wait_dur = {
                let mut st = lock.lock().unwrap();
                loop {
                    if st.shutdown {
                        return;
                    }
                    if let (Some(first), Some(last)) = (st.dirty_since, st.last_dirty) {
                        let now = Instant::now();
                        let quiet_deadline = last + DEBOUNCE_QUIET;
                        let max_deadline = first + MAX_DEBOUNCE_DELAY;
                        let deadline = quiet_deadline.min(max_deadline);
                        if now >= deadline {
                            break Duration::ZERO;
                        }
                        break deadline.saturating_duration_since(now);
                    }
                    st = cvar.wait(st).unwrap();
                }
            };

            if !wait_dur.is_zero() {
                let st = lock.lock().unwrap();
                if !st.shutdown {
                    let _ = cvar.wait_timeout(st, wait_dur).unwrap();
                }
                continue;
            }

            let _ = self.persist_if_needed(true);
        }
    }

    /// Flush all pending changes synchronously and stop the background thread.
    pub fn shutdown(&self) -> Result<(), String> {
        let flush_res = self.flush_now().map(|_| ());
        {
            let (lock, cvar) = &*self.state;
            let mut st = lock.lock().unwrap();
            st.shutdown = true;
            cvar.notify_all();
        }
        if let Some(handle) = self.worker.lock().unwrap().take() {
            let _ = handle.join();
        }
        flush_res
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{generate_raw_key, VaultKey};
    use crate::vfs::ROOT_INO;
    use std::fs;

    #[test]
    fn debounced_save_persists_writes_automatically() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join(".manualbox");
        let raw_key = generate_raw_key();
        let vk = VaultKey::from_raw_key_str(&raw_key).unwrap();
        let vfs = Arc::new(RwLock::new(Vfs::new(1000, 1000, false)));

        let saved_flag = Arc::new(Mutex::new(0usize));
        let saved_flag_cb = Arc::clone(&saved_flag);
        let saver = VaultSaver::start(
            Arc::clone(&vfs),
            vk,
            vault_path.clone(),
            0,
            Some(Arc::new(move |ev| {
                if let SaveEvent::Saved { .. } = ev {
                    *saved_flag_cb.lock().unwrap() += 1;
                }
            })),
        );

        {
            let mut g = vfs.write().unwrap();
            let f = g.create_file(ROOT_INO, "auto.txt", 0o600, 1000, 1000).unwrap();
            g.write(f.ino, 0, b"auto-saved payload").unwrap();
        }
        saver.notify_dirty();

        // Wait up to 2s for debounced save
        let start = Instant::now();
        while *saved_flag.lock().unwrap() == 0 && start.elapsed() < Duration::from_secs(2) {
            thread::sleep(Duration::from_millis(50));
        }
        assert!(*saved_flag.lock().unwrap() >= 1);

        saver.shutdown().unwrap();

        let disk_bytes = fs::read(&vault_path).unwrap();
        let (_, plain) = VaultKey::decrypt_and_unlock(&disk_bytes, &raw_key).unwrap();
        let restored = Vfs::from_snapshot_bytes(&plain, false).unwrap();
        let node = restored.lookup_path("/auto.txt").unwrap();
        assert_eq!(restored.read(node.ino, 0, 64).unwrap(), b"auto-saved payload");
    }
}
