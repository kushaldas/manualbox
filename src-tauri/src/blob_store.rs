//! MBXF direct-offset encrypted files. Until a batch commits, writes append
//! encrypted records to scratch files. A failed operation never publishes its
//! partial offset map. See ADR 0006 for the durable redo protocol.
use crate::crypto::{
    atomic_write_file, bounded_read, hex_id, random_id, sync_dir, Id, Mbx2Key, SecretKey, CHUNK,
    MAX_INDEX,
};
use crate::vfs::VfsError;
use blake2::{Blake2s256, Digest};
use chacha20poly1305::{aead::AeadInPlace, KeyInit, XChaCha20Poly1305};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Error, ErrorKind, Result};
#[cfg(unix)]
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
#[cfg(windows)]
use std::os::windows::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

const STRIDE: u64 = CHUNK + 40;
const HEADER: u64 = 32;
const MAX_MANIFEST: u64 = 2 * MAX_INDEX;
fn invalid() -> Error {
    Error::new(
        ErrorKind::InvalidData,
        "Invalid encrypted blob or incomplete vault transaction",
    )
}

impl From<io::Error> for VfsError {
    fn from(err: io::Error) -> Self {
        if err.kind() == ErrorKind::StorageFull {
            Self::NoSpace
        } else {
            Self::Io(err.to_string())
        }
    }
}

pub fn private_dir(dir: &Path) -> Result<()> {
    let builder = fs::DirBuilder::new();
    #[cfg(unix)]
    let mut builder = builder;
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

pub fn check_dir(dir: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(dir)?;
    #[cfg(windows)]
    if meta.file_attributes() & 0x400 != 0 {
        return Err(invalid());
    }
    if !meta.is_dir() {
        return Err(invalid());
    }
    Ok(())
}

fn ensure_dir(dir: &Path) -> Result<()> {
    match private_dir(dir) {
        Ok(()) => sync_dir(dir.parent().unwrap()),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => check_dir(dir),
        Err(e) => Err(e),
    }
}

fn file(path: &Path, create: bool) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create_new(create);
    #[cfg(unix)]
    opts.mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    #[cfg(windows)]
    opts.custom_flags(0x00200000); // FILE_FLAG_OPEN_REPARSE_POINT
    let f = opts.open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() {
        return Err(invalid());
    }
    #[cfg(unix)]
    if meta.nlink() != 1 {
        return Err(invalid());
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows::Win32::{
            Foundation::HANDLE,
            Storage::FileSystem::{GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION},
        };
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: f remains open throughout the query.
        unsafe {
            GetFileInformationByHandle(HANDLE(f.as_raw_handle()), &mut info)?;
        }
        if meta.file_attributes() & 0x400 != 0 || info.nNumberOfLinks != 1 {
            return Err(invalid());
        }
    }
    Ok(f)
}

fn read_at(f: &File, mut buf: &mut [u8], mut pos: u64) -> Result<()> {
    while !buf.is_empty() {
        #[cfg(unix)]
        let n = f.read_at(buf, pos)?;
        #[cfg(windows)]
        let n = f.seek_read(buf, pos)?;
        if n == 0 {
            return Err(invalid());
        }
        pos += n as u64;
        buf = &mut buf[n..];
    }
    Ok(())
}

fn write_at(f: &File, mut buf: &[u8], mut pos: u64) -> Result<()> {
    while !buf.is_empty() {
        #[cfg(unix)]
        let n = f.write_at(buf, pos)?;
        #[cfg(windows)]
        let n = f.seek_write(buf, pos)?;
        if n == 0 {
            return Err(ErrorKind::WriteZero.into());
        }
        pos += n as u64;
        buf = &buf[n..];
    }
    Ok(())
}

fn offset(i: u64) -> Result<u64> {
    i.checked_mul(STRIDE)
        .and_then(|v| v.checked_add(HEADER))
        .filter(|&v| v <= i64::MAX as u64)
        .ok_or_else(invalid)
}

fn disk_size(size: u64) -> Result<u64> {
    let chunks = size.div_ceil(CHUNK);
    offset(chunks)?;
    Ok(HEADER + size + 40 * chunks)
}

fn header(id: &Id) -> [u8; 32] {
    let mut h = [0; 32];
    h[..5].copy_from_slice(b"MBXF\x01");
    h[8..24].copy_from_slice(id);
    h[24..28].copy_from_slice(&(CHUNK as u32).to_le_bytes());
    h
}

fn validate(f: &File, id: &Id, size: u64) -> Result<()> {
    let mut h = [0; 32];
    read_at(f, &mut h, 0)?;
    if h != header(id) || f.metadata()?.len() != disk_size(size)? {
        return Err(invalid());
    }
    Ok(())
}

fn aad(vault: &Id, id: &Id, i: u64) -> [u8; 40] {
    let mut a = [0; 40];
    a[..16].copy_from_slice(vault);
    a[16..32].copy_from_slice(id);
    a[32..].copy_from_slice(&i.to_le_bytes());
    a
}

fn encrypt(key: &SecretKey, aad: &[u8], buf: &mut [u8]) -> Result<()> {
    let (nonce, body) = buf.split_at_mut(24);
    OsRng.fill_bytes(nonce);
    let (plain, tag) = body.split_at_mut(body.len() - 16);
    tag.copy_from_slice(
        &XChaCha20Poly1305::new(key.as_ref().into())
            .encrypt_in_place_detached((&*nonce).into(), aad, plain)
            .map_err(|_| invalid())?,
    );
    Ok(())
}

fn decrypt(key: &SecretKey, aad: &[u8], buf: &mut [u8]) -> Result<()> {
    let (nonce, body) = buf.split_at_mut(24);
    let (cipher, tag) = body.split_at_mut(body.len() - 16);
    XChaCha20Poly1305::new(key.as_ref().into())
        .decrypt_in_place_detached((&*nonce).into(), aad, cipher, (&*tag).into())
        .map_err(|_| invalid())
}

/// New records become visible together. If a later chunk fails (including
/// a short write on a full disk), reclaim just this operation's scratch tail.
/// The old offsets remain valid even if the filesystem rejects set_len.
struct StagedAppend<'a> {
    file: &'a File,
    original_len: u64,
    complete: bool,
}

impl Drop for StagedAppend<'_> {
    fn drop(&mut self) {
        if !self.complete {
            let _ = self.file.set_len(self.original_len);
        }
    }
}

#[derive(Default, Serialize, Deserialize, Clone)]
struct Changes {
    original: Option<u64>,
    size: u64,
    scratch: Id,
    // Bind each offset to the particular authenticated ciphertext selected for commit.
    records: BTreeMap<u64, (u64, Id)>,
}

#[derive(Serialize, Deserialize)]
struct Batch {
    before: [u8; 32],
    index: Vec<u8>,
    changes: BTreeMap<Id, Changes>,
    retired: Vec<Id>,
}

#[derive(Default)]
struct Handles(VecDeque<(PathBuf, Arc<File>)>);
impl Handles {
    fn get(&mut self, path: &Path) -> Result<Arc<File>> {
        let item = if let Some(i) = self.0.iter().position(|(p, _)| p == path) {
            self.0.remove(i).unwrap()
        } else {
            if self.0.len() >= 64 {
                self.0.pop_back();
            }
            (path.to_owned(), Arc::new(file(path, false)?))
        };
        let f = item.1.clone();
        self.0.push_front(item);
        Ok(f)
    }
}

type Dirty = Arc<Mutex<Changes>>;

/// Storage for one vault. The saver supplies batch and inode synchronization.
/// Dirty offsets outlive cached file descriptors so eviction never loses data.
pub struct BlobStore {
    dir: PathBuf,
    key: Mbx2Key,
    dirty: Mutex<HashMap<Id, Dirty>>,
    handles: Mutex<Handles>,
}

impl BlobStore {
    pub fn new(dir: &Path, key: Mbx2Key) -> Result<Self> {
        check_dir(dir)?;
        ensure_dir(&dir.join("blobs"))?;
        Ok(Self {
            dir: dir.into(),
            key,
            dirty: Mutex::default(),
            handles: Mutex::default(),
        })
    }

    fn path(&self, id: &Id) -> PathBuf {
        let s = hex_id(id);
        self.dir
            .join("blobs")
            .join(&s[..2])
            .join(format!("{s}.mbxf"))
    }

    fn scratch(&self, id: &Id) -> PathBuf {
        self.dir.join(format!(".stage-{}", hex_id(id)))
    }

    fn cached(&self, path: &Path) -> Result<Arc<File>> {
        self.handles.lock().unwrap().get(path)
    }

    fn original(&self, id: &Id, size: u64) -> Result<Arc<File>> {
        check_dir(&self.dir.join("blobs"))?;
        let path = self.path(id);
        check_dir(path.parent().unwrap())?;
        let f = self.cached(&path)?;
        validate(&f, id, size)?;
        Ok(f)
    }

    /// Check the header and size without reading the whole file. Chunk
    /// authenticity is checked on demand, including for partial overwrites.
    pub fn verify(&self, id: &Id, size: u64) -> Result<()> {
        self.original(id, size).map(|_| ())
    }

    /// Reclaim only authenticated, explicitly retired files. A blind scan
    /// would destroy files delivered by a sync tool ahead of their index.
    pub fn gc_orphans(&self, ids: &[Id]) -> Result<()> {
        for id in ids {
            let path = self.path(id);
            if path.try_exists()? {
                check_dir(&self.dir.join("blobs"))?;
                let parent = path.parent().unwrap();
                check_dir(parent)?;
                fs::remove_file(&path)?;
                sync_dir(parent)?;
            }
        }
        Ok(())
    }

    /// Reserve a new ID. Its header becomes durable with the matching index.
    pub fn create(&self, id: Id) -> Result<()> {
        if self.path(&id).try_exists()? {
            return Err(ErrorKind::AlreadyExists.into());
        }
        let mut dirty = self.dirty.lock().unwrap();
        if dirty.contains_key(&id) {
            return Err(ErrorKind::AlreadyExists.into());
        }
        dirty.insert(
            id,
            Arc::new(Mutex::new(Changes {
                scratch: random_id(),
                ..Default::default()
            })),
        );
        Ok(())
    }

    pub fn discard_create(&self, id: Id) {
        self.dirty.lock().unwrap().remove(&id);
    }

    fn load_chunk(
        &self,
        id: &Id,
        c: &Changes,
        i: u64,
        key: &SecretKey,
        buf: &mut [u8],
    ) -> Result<()> {
        if let Some((at, tag)) = c.records.get(&i) {
            read_at(&*self.cached(&self.scratch(&c.scratch))?, buf, *at)?;
            if record_digest(buf) != *tag {
                return Err(invalid());
            }
        } else {
            let original = c.original.ok_or_else(invalid)?;
            read_at(&*self.original(id, original)?, buf, offset(i)?)?;
        }
        decrypt(key, &aad(&self.key.id, id, i), buf)
    }

    /// Collect exactly the requested range up to EOF. A failed chunk
    /// invalidates the entire result, including earlier decrypted chunks.
    pub fn read(
        &self,
        id: Id,
        size: u64,
        start: u64,
        len: usize,
    ) -> Result<crate::crypto::Plaintext> {
        if start >= size || len == 0 {
            return Ok(Zeroizing::new(vec![]));
        }
        let dirty = self.dirty.lock().unwrap().get(&id).cloned();
        let fallback = Changes {
            original: Some(size),
            size,
            ..Default::default()
        };
        let guard = dirty.as_ref().map(|d| d.lock().unwrap());
        let changes = guard.as_deref().unwrap_or(&fallback);
        let end = start.saturating_add(len as u64).min(size);
        let mut out = Zeroizing::new(Vec::with_capacity((end - start) as usize));
        let mut buf = Zeroizing::new(vec![0; STRIDE as usize]);
        let key = self.key.file_key(&id);
        for i in start / CHUNK..end.div_ceil(CHUNK) {
            let base = i * CHUNK;
            let n = (size - base).min(CHUNK) as usize;
            self.load_chunk(&id, changes, i, &key, &mut buf[..40 + n])?;
            let lo = start.saturating_sub(base) as usize;
            let hi = (end - base).min(CHUNK) as usize;
            out.extend_from_slice(&buf[24 + lo..24 + hi]);
        }
        Ok(out)
    }

    /// Write at `start`, or truncate to that length when input is absent.
    /// The caller holds the inode lock through the subsequent size update.
    pub fn change(&self, id: Id, size: u64, start: u64, input: Option<&[u8]>) -> Result<u64> {
        let target = match input {
            Some([]) => return Ok(size),
            Some(bytes) => size.max(start.checked_add(bytes.len() as u64).ok_or_else(invalid)?),
            None => start,
        };
        disk_size(target)?;
        let dirty = self
            .dirty
            .lock()
            .unwrap()
            .entry(id)
            .or_insert_with(|| {
                Arc::new(Mutex::new(Changes {
                    original: Some(size),
                    size,
                    scratch: random_id(),
                    ..Default::default()
                }))
            })
            .clone();
        let mut c = dirty.lock().unwrap();
        if let Some(original) = c.original {
            self.verify(&id, original)?
        }
        let end = input.map_or(target, |b| start + b.len() as u64);
        let first = start.min(size) / CHUNK;
        let mut updated = Vec::new();
        if first < end.div_ceil(CHUNK) {
            let path = self.scratch(&c.scratch);
            if !path.try_exists()? {
                file(&path, true)?;
            }
            let stage = self.cached(&path)?;
            let mut at = stage.metadata()?.len();
            let mut append = StagedAppend {
                file: &stage,
                original_len: at,
                complete: false,
            };
            let key = self.key.file_key(&id);
            let mut buf = Zeroizing::new(vec![0; STRIDE as usize]);
            for i in first..end.div_ceil(CHUNK) {
                let base = i * CHUNK;
                let old = size.saturating_sub(base).min(CHUNK) as usize;
                let n = (target - base).min(CHUNK) as usize;
                if old > 0 {
                    self.load_chunk(&id, &c, i, &key, &mut buf[..40 + old])?;
                }
                if n > old {
                    buf[24 + old..24 + n].fill(0);
                }
                if let Some(data) = input {
                    let from = base.max(start);
                    let to = end.min(base + CHUNK);
                    if to > from {
                        buf[24 + (from - base) as usize..24 + (to - base) as usize]
                            .copy_from_slice(&data[(from - start) as usize..(to - start) as usize]);
                    }
                }
                let record = &mut buf[..40 + n];
                encrypt(&key, &aad(&self.key.id, &id, i), record)?;
                #[cfg(test)]
                if FAIL_RECORD.get() == Some(i) {
                    write_at(&stage, &record[..11], at)?;
                    return Err(ErrorKind::StorageFull.into());
                }
                write_at(&stage, record, at)?;
                updated.push((i, (at, record_digest(record))));
                at += record.len() as u64;
            }
            append.complete = true;
        }
        if target < size {
            c.records.split_off(&target.div_ceil(CHUNK));
        }
        c.records.extend(updated);
        c.size = target;
        Ok(target)
    }

    /// Publish a redo record before touching any committed file. The caller
    /// holds the batch write lock, so the index and offset maps cannot diverge.
    pub fn commit(
        &self,
        key: &Mbx2Key,
        before: &[u8],
        index: Vec<u8>,
        retired: Vec<Id>,
    ) -> Result<()> {
        let changes: BTreeMap<_, _> = self
            .dirty
            .lock()
            .unwrap()
            .iter()
            .filter_map(|(&id, c)| {
                let c = c.lock().unwrap();
                // A failed first write has no committed offsets.
                (c.original != Some(c.size) || !c.records.is_empty()).then(|| (id, c.clone()))
            })
            .collect();
        let current = bounded_read(&self.dir.join("vault.mbx"), MAX_INDEX)?;
        if current != before || self.dir.join("pending.mbx").try_exists()? {
            return Err(Error::other(
                "Vault changed on disk. Save stopped to preserve both versions.",
            ));
        }
        if changes.is_empty() && retired.is_empty() {
            return atomic_write_file(&self.dir.join("vault.mbx"), &index);
        }
        let batch = Batch {
            before: Blake2s256::digest(before).into(),
            index,
            changes,
            retired,
        };
        for change in batch.changes.values() {
            if !change.records.is_empty() {
                self.cached(&self.scratch(&change.scratch))?.sync_all()?;
            }
        }
        sync_dir(&self.dir)?;
        let manifest = Zeroizing::new(postcard::to_stdvec(&batch).map_err(Error::other)?);
        let sealed = key.seal_journal(&manifest).map_err(Error::other)?;
        if sealed.len() as u64 > MAX_MANIFEST {
            return Err(Error::other("Save batch too large"));
        }
        #[cfg(test)]
        crash_at("staged");
        atomic_write_file(&self.dir.join("pending.mbx"), &sealed)?;
        #[cfg(test)]
        crash_at("published");
        self.apply(&batch)
    }

    /// The encrypted manifest binds changed records to a particular old and
    /// new encrypted index. Never replay a different branch of a synced vault.
    pub fn recover(&self, old: &[u8]) -> Result<Option<Vec<u8>>> {
        self.recover_with(&self.key, old, None)
    }

    /// A live writer knows its exact candidate. Reject another replica's
    /// pending batch even if it branches from the same previous index.
    pub(crate) fn recover_with(
        &self,
        key: &Mbx2Key,
        old: &[u8],
        expected: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>> {
        let pending = self.dir.join("pending.mbx");
        if !pending.try_exists()? {
            return Ok(None);
        }
        let sealed = bounded_read(&pending, MAX_MANIFEST)?;
        let data = key.open_journal(&sealed).map_err(Error::other)?;
        let batch: Batch = postcard::from_bytes(&data).map_err(Error::other)?;
        if expected.is_some_and(|wanted| wanted != batch.index)
            || (batch.before[..] != Blake2s256::digest(old)[..] && batch.index != old)
        {
            return Err(invalid());
        }
        key.decrypt_index(&batch.index).map_err(Error::other)?;
        self.apply(&batch)?;
        Ok(Some(batch.index))
    }

    /// Idempotent even after a partial chunk write, truncate, index replacement
    /// or deletion. Keep every scratch file until journal removal is durable.
    fn apply(&self, batch: &Batch) -> Result<()> {
        self.handles.lock().unwrap().0.clear();
        let mut buf = vec![0; STRIDE as usize];
        check_dir(&self.dir.join("blobs"))?;
        for (id, c) in &batch.changes {
            if batch.retired.contains(id) {
                continue;
            }
            let path = self.path(id);
            let parent = path.parent().unwrap();
            ensure_dir(parent)?;
            let f = file(&path, c.original.is_none() && !path.try_exists()?)?;
            if c.original.is_none() {
                write_at(&f, &header(id), 0)?;
            }
            if !c.records.is_empty() {
                let stage = file(&self.scratch(&c.scratch), false)?;
                for (&i, &(at, digest)) in &c.records {
                    let n = (c.size - i * CHUNK).min(CHUNK) as usize;
                    let record = &mut buf[..40 + n];
                    read_at(&stage, record, at)?;
                    if record_digest(record) != digest {
                        return Err(invalid());
                    }
                    write_at(&f, record, offset(i)?)?;
                    #[cfg(test)]
                    crash_at("first_chunk");
                }
            }
            f.set_len(disk_size(c.size)?)?;
            validate(&f, id, c.size)?;
            #[cfg(test)]
            if FAIL_SYNC.get() {
                return Err(Error::other("Injected blob sync failure"));
            }
            f.sync_all()?;
            if c.original.is_none() {
                sync_dir(parent)?;
            }
        }
        atomic_write_file(&self.dir.join("vault.mbx"), &batch.index)?;
        #[cfg(test)]
        crash_at("index");
        self.gc_orphans(&batch.retired)?;
        fs::remove_file(self.dir.join("pending.mbx"))?;
        // The live tree now reads committed blobs, even if directory sync
        // fails. Keep scratch on disk in case a restart revives the journal.
        self.dirty.lock().unwrap().clear();
        sync_dir(&self.dir)?;
        for c in batch.changes.values() {
            let _ = fs::remove_file(self.scratch(&c.scratch));
        }
        Ok(())
    }
}

fn record_digest(record: &[u8]) -> Id {
    Blake2s256::digest(record)[..16].try_into().unwrap()
}

#[cfg(test)]
thread_local! {
    static FAIL_RECORD: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
    static FAIL_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn crash_at(point: &str) {
    if std::env::var("MANUALBOX_TEST_CRASH").as_deref() == Ok(point) {
        std::process::exit(73)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{generate_raw_key, VaultKey};
    use crate::migration::load_mbx2;
    use crate::saver::VaultSaver;
    use crate::vfs::{AttrChanges, Vfs, ROOT_INO};
    use std::sync::RwLock;

    fn store() -> (tempfile::TempDir, BlobStore, Vec<u8>) {
        let dir = tempfile::tempdir().unwrap();
        let key = Mbx2Key::new(VaultKey::from_raw_key_str(&generate_raw_key()).unwrap()).unwrap();
        let store = BlobStore::new(dir.path(), key).unwrap();
        let index = store.key.encrypt(b"old").unwrap();
        atomic_write_file(&dir.path().join("vault.mbx"), &index).unwrap();
        (dir, store, index)
    }

    #[test]
    fn boundaries_growth_shrink_nonce_and_corruption() {
        let (_dir, s, old) = store();
        let id = random_id();
        s.create(id).unwrap();
        let n = s.change(id, 0, CHUNK - 1, Some(b"abcd")).unwrap();
        assert_eq!(
            s.read(id, n, CHUNK - 3, 99).unwrap().as_slice(),
            b"\0\0abcd"
        );
        let next = s.key.encrypt(b"new").unwrap();
        s.commit(&s.key, &old, next.clone(), vec![]).unwrap();
        let path = s.path(&id);
        let before = fs::read(&path).unwrap();
        let shrunk = s.change(id, n, CHUNK - 1, None).unwrap();
        let grown = s.change(id, shrunk, CHUNK * 2 + 9, None).unwrap();
        assert_eq!(s.read(id, grown, CHUNK - 1, 4).unwrap().as_slice(), [0; 4]);
        s.change(id, grown, CHUNK - 1, Some(b"abcd")).unwrap();
        s.commit(&s.key, &next, s.key.encrypt(b"last").unwrap(), vec![])
            .unwrap();
        let mut bytes = fs::read(&path).unwrap();
        assert_ne!(before[32..56], bytes[32..56]);
        assert_eq!(bytes.len() as u64, disk_size(grown).unwrap());
        assert_eq!(s.read(id, grown, CHUNK - 1, 4).unwrap().as_slice(), b"abcd");
        assert!(s.change(id, grown, u64::MAX, Some(&[1])).is_err());
        bytes[60] ^= 1;
        fs::write(&path, &bytes).unwrap();
        assert!(s.read(id, grown, 0, 1).is_err());
        bytes[60] ^= 1;
        let (left, right) = bytes[32..].split_at_mut(STRIDE as usize);
        left.swap_with_slice(&mut right[..STRIDE as usize]);
        fs::write(&path, &bytes).unwrap();
        assert!(s.read(id, grown, 0, 1).is_err());
        fs::write(&path, &bytes[..bytes.len() - 1]).unwrap();
        assert!(s.verify(&id, grown).is_err());
    }

    #[test]
    fn dirty_eviction_and_cross_vault_rejection() {
        let (_dir, s, old) = store();
        let mut ids = Vec::new();
        for n in 0..110 {
            let id = random_id();
            ids.push(id);
            s.create(id).unwrap();
            s.change(id, 0, 0, Some(&[n])).unwrap();
        }
        assert_eq!(s.handles.lock().unwrap().0.len(), 64);
        s.commit(&s.key, &old, s.key.encrypt(b"new").unwrap(), vec![])
            .unwrap();
        for (n, id) in ids.iter().enumerate() {
            assert_eq!(s.read(*id, 1, 0, 5).unwrap().as_slice(), [n as u8])
        }
        let (dir, other, _) = store();
        let id = ids[0];
        let path = other.path(&id);
        private_dir(path.parent().unwrap()).unwrap();
        fs::copy(s.path(&id), path).unwrap();
        assert!(other.read(id, 1, 0, 1).is_err());
        drop(dir);
    }

    #[test]
    fn failed_append_preserves_earlier_writes_and_sync_is_retryable() {
        let (_dir, s, before) = store();
        let id = random_id();
        s.create(id).unwrap();
        let size = s.change(id, 0, 0, Some(b"first")).unwrap();
        let scratch = s.dirty.lock().unwrap()[&id].lock().unwrap().scratch;
        let length = || fs::metadata(s.scratch(&scratch)).unwrap().len();
        let original_len = length();

        // Write one whole replacement and part of the next record, then
        // simulate ENOSPC. The earlier unsaved bytes must still be readable.
        FAIL_RECORD.set(Some(1));
        let error = s
            .change(id, size, 1, Some(&vec![7; CHUNK as usize]))
            .unwrap_err();
        FAIL_RECORD.set(None);
        assert_eq!(error.kind(), ErrorKind::StorageFull);
        assert_eq!(length(), original_len);
        assert_eq!(s.read(id, size, 0, 5).unwrap().as_slice(), b"first");

        let next = s.key.encrypt(b"new").unwrap();
        FAIL_SYNC.set(true);
        assert!(s.commit(&s.key, &before, next.clone(), vec![]).is_err());
        FAIL_SYNC.set(false);
        assert_eq!(fs::read(s.dir.join("vault.mbx")).unwrap(), before);
        let reopened = BlobStore::new(&s.dir, s.key.clone()).unwrap();
        let competing = s.key.encrypt(b"another generation").unwrap();
        assert!(reopened
            .recover_with(&s.key, &before, Some(&competing))
            .is_err());
        assert_eq!(fs::read(s.dir.join("vault.mbx")).unwrap(), before);
        assert_eq!(reopened.recover(&before).unwrap(), Some(next));
        assert_eq!(reopened.read(id, size, 0, 5).unwrap().as_slice(), b"first");
    }

    #[test]
    fn stream_and_random_reads() {
        let (_dir, s, old) = store();
        let id = random_id();
        s.create(id).unwrap();
        let mut size = 0;
        for i in 0..512 {
            size = s
                .change(id, size, size, Some(&vec![i as u8; CHUNK as usize]))
                .unwrap();
        }
        s.commit(&s.key, &old, s.key.encrypt(b"new").unwrap(), vec![])
            .unwrap();
        assert_eq!(size, 32 * 1024 * 1024);
        for i in [511, 0, 219, 382, 3, 242] {
            assert_eq!(
                s.read(id, size, i * CHUNK + 117, 1).unwrap().as_slice(),
                [i as u8]
            );
        }
    }

    /// Kill the writer without destructors. The same test executable then
    /// exercises the real startup path under the original credential.
    #[test]
    fn interrupted_save_recovers() {
        let secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        if let Ok(dir) = std::env::var("MANUALBOX_TEST_DIR") {
            let (key, vfs, _) = load_mbx2(Path::new(&dir), secret).unwrap();
            let ino = vfs.lookup_path("test").unwrap().ino;
            let saver =
                VaultSaver::start_for_test(Arc::new(RwLock::new(vfs)), key, dir.into(), None)
                    .unwrap();
            saver
                .setattr(
                    ino,
                    AttrChanges {
                        size: Some(2),
                        ..Default::default()
                    },
                )
                .unwrap();
            saver
                .write(ino, Some(1), &vec![42; CHUNK as usize + 5])
                .unwrap();
            saver.flush_now().unwrap();
            panic!("crash point not reached")
        }
        for point in ["staged", "published", "first_chunk", "index"] {
            let dir = tempfile::tempdir().unwrap();
            let key = Mbx2Key::new(VaultKey::from_raw_key_str(secret).unwrap()).unwrap();
            let saver = VaultSaver::start_for_test(
                Arc::new(RwLock::new(Vfs::new(0, 0, false))),
                key,
                dir.path().into(),
                None,
            )
            .unwrap();
            let ino = saver
                .create_file(ROOT_INO, "test", 0o600, 0, 0)
                .unwrap()
                .ino;
            saver.write(ino, None, b"abcdef").unwrap();
            saver.shutdown().unwrap();
            drop(saver);
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "blob_store::tests::interrupted_save_recovers"])
                .env("MANUALBOX_TEST_DIR", dir.path())
                .env("MANUALBOX_TEST_CRASH", point)
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(73));
            let (key, vfs, _) = load_mbx2(dir.path(), secret).unwrap();
            let (id, n) = vfs.file_blob_info(ino).unwrap();
            let s = BlobStore::new(dir.path(), key).unwrap();
            let bytes = s.read(id, n, 0, n as usize).unwrap();
            if point == "staged" {
                assert_eq!(bytes.as_slice(), b"abcdef")
            } else {
                assert_eq!(n, CHUNK + 6);
                assert_eq!(bytes[0], b'a');
                assert!(bytes[1..].iter().all(|b| *b == 42));
            }
            assert!(!dir.path().join("pending.mbx").exists());
        }
    }
}
