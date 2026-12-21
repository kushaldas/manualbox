//! One saver owns all publication of a vault's index.
//!
//! Lock order for file I/O is batch (shared), inode, then short VFS accesses.
//! The exclusive batch guard freezes file contents for a commit. Namespace-only
//! changes may continue after the snapshot and are tracked by revision. Never
//! hold a VFS guard while waiting for the batch, a prompt, or disk I/O.
use crate::blob_store::BlobStore;
use crate::crypto::{
    atomic_write_file, bounded_read, random_id, sync_dir, Mbx2Key, VaultKey, MAX_INDEX,
};
use crate::vfs::{AttrChanges, Node, Vfs, VfsError};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, RwLock, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub enum SaveEvent {
    Saved { revision: u64, bytes: usize },
    Error { message: String },
}

pub type SaveCallback = Arc<dyn Fn(SaveEvent) + Send + Sync>;

#[derive(Default)]
struct Schedule {
    first: Option<Instant>,
    last: Option<Instant>,
    stop: bool,
}

impl Schedule {
    fn deadline(&self) -> Option<Instant> {
        Some((self.first? + Duration::from_secs(2)).min(self.last? + Duration::from_millis(500)))
    }
}

struct Publication {
    key: Mbx2Key,
    index: Vec<u8>,
    rev: u64,
}

enum Attempt {
    Data(Publication),
    Credential(Publication),
}

struct Writer {
    committed: Publication,
    // Preserve the exact encrypted candidate across ambiguous sync errors.
    attempted: Option<Attempt>,
}

impl Writer {
    fn accept_attempt(&mut self) {
        self.committed = match self.attempted.take().expect("publication was staged") {
            Attempt::Data(next) | Attempt::Credential(next) => next,
        };
    }
}

type InodeLocks = Mutex<HashMap<u64, Weak<Mutex<()>>>>;
pub struct VaultSaver {
    vfs: Arc<RwLock<Vfs>>,
    blobs: BlobStore,
    dir: PathBuf,
    writer: RwLock<Writer>,
    locks: InodeLocks,
    schedule: Arc<(Mutex<Schedule>, Condvar)>,
    worker: Mutex<Option<JoinHandle<()>>>,
    callback: Option<SaveCallback>,
}

fn message(err: impl std::fmt::Display) -> String {
    err.to_string()
}

impl VaultSaver {
    /// Test mounts can initialize a temporary vault without Tauri commands.
    #[cfg(test)]
    pub(crate) fn start_for_test(
        vfs: Arc<RwLock<Vfs>>,
        key: Mbx2Key,
        dir: PathBuf,
        callback: Option<SaveCallback>,
    ) -> Result<Arc<Self>, String> {
        let path = dir.join("vault.mbx");
        let index = if path.try_exists().map_err(message)? {
            let bytes = bounded_read(&path, MAX_INDEX).map_err(message)?;
            key.decrypt_index(&bytes).map_err(message)?;
            bytes
        } else {
            let (_, plain) = vfs.read().unwrap().snapshot_bytes().map_err(message)?;
            let bytes = key.encrypt(&plain).map_err(message)?;
            atomic_write_file(&path, &bytes).map_err(message)?;
            bytes
        };
        Self::start(vfs, key, index, dir, callback)
    }

    /// Keep the exact encrypted index that produced the tree. Re-reading
    /// and accepting a different valid index here could lose a synced edit
    /// between unlock and mount. Never recreate a vanished index.
    /// Unmounted credential changes use this synchronous saver directly.
    /// Only a live mount needs a worker for background saves.
    pub(crate) fn open(
        vfs: Arc<RwLock<Vfs>>,
        key: Mbx2Key,
        index: Vec<u8>,
        dir: PathBuf,
        callback: Option<SaveCallback>,
    ) -> Result<Arc<Self>, String> {
        if bounded_read(&dir.join("vault.mbx"), MAX_INDEX).map_err(message)? != index {
            return Err("Vault changed during unlock. Please reopen it.".into());
        }
        let blobs = BlobStore::new(&dir, key.clone()).map_err(message)?;
        let rev = vfs.read().unwrap().revision();
        Ok(Arc::new(Self {
            vfs,
            blobs,
            dir,
            writer: RwLock::new(Writer {
                committed: Publication { key, index, rev },
                attempted: None,
            }),
            locks: Mutex::default(),
            schedule: Arc::default(),
            worker: Mutex::default(),
            callback,
        }))
    }

    pub(crate) fn start(
        vfs: Arc<RwLock<Vfs>>,
        key: Mbx2Key,
        index: Vec<u8>,
        dir: PathBuf,
        callback: Option<SaveCallback>,
    ) -> Result<Arc<Self>, String> {
        let saver = Self::open(vfs, key, index, dir, callback)?;
        let weak = Arc::downgrade(&saver);
        let schedule = saver.schedule.clone();
        let handle = thread::Builder::new()
            .name("vault-saver".into())
            .spawn(move || {
                let (lock, wake) = &*schedule;
                let mut s = lock.lock().unwrap();
                while !s.stop {
                    let Some(deadline) = s.deadline() else {
                        s = wake.wait(s).unwrap();
                        continue;
                    };
                    let delay = deadline.saturating_duration_since(Instant::now());
                    if !delay.is_zero() {
                        s = wake.wait_timeout(s, delay).unwrap().0;
                        continue;
                    }
                    // Consume before saving. A concurrent notification belongs to the next batch.
                    s.first = None;
                    drop(s);
                    let Some(saver) = weak.upgrade() else { break };
                    if let Err(message) = saver.flush_now() {
                        if let Some(cb) = &saver.callback {
                            cb(SaveEvent::Error { message })
                        }
                        saver.notify_dirty();
                    }
                    drop(saver);
                    s = lock.lock().unwrap();
                }
            })
            .map_err(message)?;
        *saver.worker.lock().unwrap() = Some(handle);
        Ok(saver)
    }

    pub fn vault_dir(&self) -> &Path {
        &self.dir
    }

    /// Schedule a save without extending the two-second maximum delay.
    /// Metadata-only operations must notify after incrementing the revision.
    pub fn notify_dirty(&self) {
        let mut s = self.schedule.0.lock().unwrap();
        let now = Instant::now();
        s.first.get_or_insert(now);
        s.last = Some(now);
        self.schedule.1.notify_one();
    }

    fn batch(&self) -> Result<std::sync::RwLockReadGuard<'_, Writer>, VfsError> {
        let guard = self.writer.read().unwrap();
        if guard.attempted.is_some() {
            return Err(VfsError::Io("Pending recovery. Retry Save Now.".into()));
        }
        Ok(guard)
    }

    fn inode_lock(&self, ino: u64) -> Arc<Mutex<()>> {
        let mut table = self.locks.lock().unwrap();
        if let Some(lock) = table.get(&ino).and_then(Weak::upgrade) {
            return lock;
        }
        if table.len() > 256 {
            table.retain(|_, v| v.strong_count() > 0);
        }
        let lock = Arc::new(Mutex::new(()));
        table.insert(ino, Arc::downgrade(&lock));
        lock
    }

    pub fn create_file(
        &self,
        parent: u64,
        name: &str,
        mode: u16,
        uid: u32,
        gid: u32,
    ) -> Result<Node, VfsError> {
        let _batch = self.batch()?;
        let id = random_id();
        self.blobs.create(id)?;
        let result = self
            .vfs
            .write()
            .unwrap()
            .create_file(parent, name, mode, uid, gid, id);
        if result.is_err() {
            self.blobs.discard_create(id);
        } else {
            self.notify_dirty();
        }
        result
    }

    pub fn read(
        &self,
        ino: u64,
        offset: u64,
        size: usize,
    ) -> Result<crate::crypto::Plaintext, VfsError> {
        let _batch = self.batch()?;
        let lock = self.inode_lock(ino);
        let _io = lock.lock().unwrap();
        let (id, old) = self.vfs.read().unwrap().file_blob_info(ino)?;
        Ok(self.blobs.read(id, old, offset, size)?)
    }

    /// Resolve append position under the same lock as the chunk update.
    pub fn write(&self, ino: u64, offset: Option<u64>, input: &[u8]) -> Result<usize, VfsError> {
        self.write_inner(ino, offset, input, false)
    }

    /// WinFsp constrained requests must stop at EOF. Evaluate that limit
    /// under the inode lock so a concurrent truncate cannot be undone.
    pub fn write_constrained(
        &self,
        ino: u64,
        offset: u64,
        input: &[u8],
    ) -> Result<usize, VfsError> {
        self.write_inner(ino, Some(offset), input, true)
    }

    fn write_inner(
        &self,
        ino: u64,
        offset: Option<u64>,
        input: &[u8],
        constrained: bool,
    ) -> Result<usize, VfsError> {
        if input.is_empty() {
            return Ok(0);
        }
        let _batch = self.batch()?;
        let lock = self.inode_lock(ino);
        let _io = lock.lock().unwrap();
        let (id, old) = self.vfs.read().unwrap().file_blob_info(ino)?;
        let offset = offset.unwrap_or(old);
        let input = if constrained {
            &input[..input.len().min(old.saturating_sub(offset) as usize)]
        } else {
            input
        };
        if input.is_empty() {
            return Ok(0);
        }
        let size = self.blobs.change(id, old, offset, Some(input))?;
        self.vfs.write().unwrap().setattr(
            ino,
            AttrChanges {
                size: Some(size),
                ..Default::default()
            },
        )?;
        self.notify_dirty();
        Ok(input.len())
    }

    pub fn setattr(&self, ino: u64, changes: AttrChanges) -> Result<Node, VfsError> {
        self.setattr_inner(ino, changes, false)
    }

    pub fn shrink_to(&self, ino: u64, size: u64) -> Result<Node, VfsError> {
        self.setattr_inner(
            ino,
            AttrChanges {
                size: Some(size),
                ..Default::default()
            },
            true,
        )
    }

    fn setattr_inner(
        &self,
        ino: u64,
        changes: AttrChanges,
        shrink_only: bool,
    ) -> Result<Node, VfsError> {
        let _batch = self.batch()?;
        let lock = self.inode_lock(ino);
        let _io = lock.lock().unwrap();
        if let Some(size) = changes.size {
            let (id, old) = self.vfs.read().unwrap().file_blob_info(ino)?;
            if shrink_only && old <= size {
                return self.vfs.read().unwrap().get_node(ino).cloned();
            }
            self.blobs.change(id, old, size, None)?;
        }
        let node = self.vfs.write().unwrap().setattr(ino, changes)?;
        self.notify_dirty();
        Ok(node)
    }

    /// A failed replace may have reached disk. Accept only the known old or
    /// attempted publication. Never silently overwrite a different synced index.
    /// Returns true only when the attempted index is now durable.
    fn reconcile(&self, w: &mut Writer) -> Result<bool, String> {
        let Some(attempt) = &w.attempted else {
            return Ok(false);
        };
        let disk = bounded_read(&self.dir.join("vault.mbx"), MAX_INDEX).map_err(message)?;
        let (next, disk) = match attempt {
            Attempt::Data(next) => {
                let recovered = self
                    .blobs
                    .recover_with(&w.committed.key, &disk, Some(&next.index))
                    .map_err(message)?;
                (next, recovered.unwrap_or(disk))
            }
            Attempt::Credential(next) => {
                // A rewrap never writes a redo journal. A new journal must
                // belong to another writer and cannot be replayed here.
                if self.dir.join("pending.mbx").try_exists().map_err(message)? {
                    return Err("Unexpected journal during credential update.".into());
                }
                (next, disk)
            }
        };
        if disk == next.index {
            sync_dir(&self.dir).map_err(|e| match attempt {
                Attempt::Credential(_) => {
                    format!("The new credential is installed, but directory sync failed. {e}")
                }
                Attempt::Data(_) => message(e),
            })?;
            self.vfs.write().unwrap().acknowledge(next.rev);
            w.accept_attempt();
            Ok(true)
        } else if disk == w.committed.index {
            w.attempted = None;
            Ok(false)
        } else {
            Err("Vault changed on disk during save. Preserving both versions.".into())
        }
    }

    fn publish(&self, w: &mut Writer, key: Mbx2Key, force: bool) -> Result<bool, String> {
        let (rev, plain, retired) = {
            let vfs = self.vfs.read().unwrap();
            if !force && vfs.revision() <= w.committed.rev {
                return Ok(false);
            }
            let (rev, plain) = vfs.snapshot_bytes().map_err(message)?;
            (rev, plain, vfs.retired_through(rev))
        };
        let index = key.encrypt(&plain).map_err(message)?;
        drop(plain);
        w.attempted = Some(Attempt::Data(Publication {
            key: key.clone(),
            index: index.clone(),
            rev,
        }));
        self.blobs
            .commit(&key, &w.committed.index, index, retired)
            .map_err(message)?;
        w.accept_attempt();
        self.vfs.write().unwrap().acknowledge(rev);
        Ok(true)
    }

    pub fn force_save(&self) -> Result<(), String> {
        self.persist(true).map(|_| ())
    }

    /// Recover an uncertain publication, then commit any newer revision.
    /// Returns true only if this call published another index.
    pub fn flush_now(&self) -> Result<bool, String> {
        self.persist(false)
    }

    fn persist(&self, force: bool) -> Result<bool, String> {
        let mut writer = self.writer.write().unwrap();
        self.reconcile(&mut writer)?;
        let key = writer.committed.key.clone();
        let saved = self.publish(&mut writer, key, force)?;
        let event = SaveEvent::Saved {
            revision: writer.committed.rev,
            bytes: writer.committed.index.len(),
        };
        drop(writer);
        if let Some(cb) = &self.callback {
            if saved {
                cb(event);
            }
        }
        Ok(saved)
    }

    /// Flush staged blobs under their current wrapper, then publish only the
    /// replacement index. A clean revision still requires the second commit.
    pub fn change_secret(&self, current: &str, new: VaultKey) -> Result<(), String> {
        let mut writer = self.writer.write().unwrap();
        self.reconcile(&mut writer)?;
        Mbx2Key::unlock(&writer.committed.index, current).map_err(message)?;
        let key = writer.committed.key.clone();
        self.publish(&mut writer, key.clone(), false)?;
        // Rewrap the already durable snapshot. A concurrent metadata-only
        // change belongs in the next save, never in the key transition.
        let candidate = key.rewrap(new).map_err(message)?;
        let plain = key
            .decrypt_index(&writer.committed.index)
            .map_err(message)?;
        let index = candidate.encrypt(&plain).map_err(message)?;
        drop(plain);
        let rev = writer.committed.rev;
        if bounded_read(&self.dir.join("vault.mbx"), MAX_INDEX).map_err(message)?
            != writer.committed.index
            || self.dir.join("pending.mbx").try_exists().map_err(message)?
        {
            return Err("Vault changed during credential update".into());
        }
        writer.attempted = Some(Attempt::Credential(Publication {
            key: candidate,
            index: index.clone(),
            rev,
        }));
        // A failed directory sync follows a successful rename. Resolve it
        // under the same writer guard, before a worker can consume the result.
        if let Err(error) = atomic_write_file(&self.dir.join("vault.mbx"), &index) {
            return match self.reconcile(&mut writer)? {
                true => Ok(()),
                false => Err(format!("The previous credential is still active. {error}")),
            };
        }
        writer.accept_attempt();
        Ok(())
    }

    /// Unmounted savers have no other writers or scheduled work. Their
    /// owner must keep the saver and vault lock together until resolved.
    pub(crate) fn credential_pending(&self) -> bool {
        matches!(
            self.writer.read().unwrap().attempted,
            Some(Attempt::Credential(_))
        )
    }

    /// Retry the existing publication without receiving credentials or
    /// writing another index. True means the new credential is effective.
    pub(crate) fn retry_credential_change(&self) -> Result<bool, String> {
        let mut writer = self.writer.write().unwrap();
        if !matches!(writer.attempted, Some(Attempt::Credential(_))) {
            return Err("No credential change to recover.".into());
        }
        self.reconcile(&mut writer)
    }

    /// Call after detaching the backend. A failed flush leaves the worker
    /// available for retry. A successful return allows session keys to drop.
    pub fn shutdown(&self) -> Result<(), String> {
        self.flush_now()?;
        self.stop();
        if let Some(handle) = self.worker.lock().unwrap().take() {
            handle.join().map_err(|_| "Saver worker failed")?;
        }
        Ok(())
    }

    fn stop(&self) {
        self.schedule.0.lock().unwrap().stop = true;
        self.schedule.1.notify_all();
    }
}

impl Drop for VaultSaver {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{generate_raw_key, hex_id};
    use crate::migration::load_mbx2;
    use crate::vfs::ROOT_INO;
    use std::fs;

    struct Fixture {
        dir: tempfile::TempDir,
        secret: zeroize::Zeroizing<String>,
        saver: Arc<VaultSaver>,
        ino: u64,
        blob: PathBuf,
    }

    fn setup() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let secret = generate_raw_key();
        let key = Mbx2Key::new(VaultKey::from_raw_key_str(&secret).unwrap()).unwrap();
        let vfs = Arc::new(RwLock::new(Vfs::new(0, 0, false)));
        let saver =
            VaultSaver::start_for_test(vfs.clone(), key, dir.path().to_owned(), None).unwrap();
        let n = saver.create_file(ROOT_INO, "data", 0o600, 0, 0).unwrap();
        let id = hex_id(&vfs.read().unwrap().file_blob_info(n.ino).unwrap().0);
        let blob = dir
            .path()
            .join("blobs")
            .join(&id[..2])
            .join(format!("{id}.mbxf"));
        Fixture {
            dir,
            secret,
            saver,
            ino: n.ino,
            blob,
        }
    }

    #[test]
    fn background_save_and_clean_credential_change() {
        let Fixture {
            dir,
            secret,
            saver,
            ino,
            blob,
        } = setup();
        saver.write(ino, None, b"saved by worker").unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while saver.writer.read().unwrap().committed.rev < 2 {
            assert!(Instant::now() < deadline, "background save overdue");
            thread::sleep(Duration::from_millis(20));
        }
        let before = fs::read(&blob).unwrap();
        let new = generate_raw_key();
        let credential = VaultKey::from_raw_key_str(&new).unwrap();
        assert!(!saver.flush_now().unwrap());
        assert!(saver.change_secret("wrong", credential.clone()).is_err());
        saver.change_secret(&secret, credential).unwrap();
        assert_eq!(before, fs::read(&blob).unwrap());
        assert!(load_mbx2(dir.path(), &secret).is_err());
        saver.write(ino, Some(0), b"Saved").unwrap();
        saver.shutdown().unwrap();
        let (key, vfs, _) = load_mbx2(dir.path(), &new).unwrap();
        let (id, n) = vfs.file_blob_info(ino).unwrap();
        let store = BlobStore::new(dir.path(), key).unwrap();
        assert_eq!(
            store.read(id, n, 0, 100).unwrap().as_slice(),
            b"Saved by worker"
        );
    }

    #[test]
    fn retry_after_io_error_and_external_index_conflict() {
        let Fixture {
            dir,
            secret,
            saver,
            ino,
            ..
        } = setup();
        saver.write(ino, None, b"pending").unwrap();
        let index = dir.path().join("vault.mbx");
        let original = fs::read(&index).unwrap();
        fs::write(&index, b"external change").unwrap();
        assert!(saver.flush_now().is_err());
        assert_eq!(fs::read(&index).unwrap(), b"external change");
        assert!(saver.write(ino, None, b"blocked").is_err());
        fs::write(&index, original).unwrap();
        saver.flush_now().unwrap();
        assert_eq!(saver.read(ino, 0, 7).unwrap().as_slice(), b"pending");
        let new = VaultKey::from_raw_key_str(&generate_raw_key()).unwrap();
        let current = fs::read(&index).unwrap();
        fs::remove_file(&index).unwrap();
        assert!(saver.change_secret(&secret, new).is_err());
        fs::write(&index, current).unwrap();
        saver.shutdown().unwrap();
        assert!(load_mbx2(dir.path(), &secret).is_ok());
    }

    #[test]
    fn open_unlinked_file_survives_save_and_is_reclaimed_on_restart() {
        let Fixture {
            dir,
            secret,
            saver,
            ino,
            blob,
        } = setup();
        saver.write(ino, None, b"open").unwrap();
        {
            let mut vfs = saver.vfs.write().unwrap();
            vfs.retain_open(ino).unwrap();
            vfs.unlink(ROOT_INO, "data").unwrap();
        }
        saver.flush_now().unwrap();
        assert!(blob.exists());
        assert_eq!(saver.read(ino, 0, 100).unwrap().as_slice(), b"open");
        saver.shutdown().unwrap();
        drop(saver);
        let (_, vfs, _) = load_mbx2(dir.path(), &secret).unwrap();
        assert!(vfs.lookup_path("data").is_err());
        assert!(!blob.exists());
    }

    #[test]
    fn append_and_rotation_share_one_commit_boundary() {
        let Fixture {
            dir,
            secret,
            saver,
            ino,
            ..
        } = setup();
        let new = generate_raw_key();
        thread::scope(|scope| {
            for n in 0u8..4 {
                let s = saver.clone();
                scope.spawn(move || {
                    for _ in 0..8 {
                        s.write(ino, None, &[n; 32]).unwrap();
                    }
                });
            }
            saver
                .change_secret(&secret, VaultKey::from_raw_key_str(&new).unwrap())
                .unwrap();
        });
        saver.shutdown().unwrap();
        let (key, vfs, _) = load_mbx2(dir.path(), &new).unwrap();
        let (id, n) = vfs.file_blob_info(ino).unwrap();
        assert_eq!(n, 1024);
        let store = BlobStore::new(dir.path(), key).unwrap();
        let data = store.read(id, n, 0, 1024).unwrap();
        let mut counts = [0; 4];
        for block in data.chunks(32) {
            assert!(block.iter().all(|b| *b == block[0]));
            counts[block[0] as usize] += 1;
        }
        assert_eq!(counts, [8; 4]);
    }
}
