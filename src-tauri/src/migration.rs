//! MBX1 compatibility and restartable installation. See ADR 0009.
//! Callers hold the sibling lock throughout installation and until they have
//! acquired the directory lock for the resulting MBX2 vault.

use std::{
    collections::BTreeMap,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use blake2::{Blake2s256, Digest};
use serde::{Deserialize, Serialize};

use crate::{
    backend::is_case_insensitive_platform,
    blob_store::{check_dir, BlobStore},
    crypto::{
        atomic_write_file, bounded_read, hex_id, random_id, sync_dir, Id, Mbx2Key, VaultKey, CHUNK,
        MAX_INDEX,
    },
    vfs::{Node, NodeAttr, NodeKind, Vfs, VfsSnapshot},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// Unlock first, then replay any authenticated save batch before exposing the
/// index. Structural checks are eager. Ordinary reads authenticate the chunks.
pub fn load_mbx2(dir: &Path, secret: &str) -> std::result::Result<(Mbx2Key, Vfs, Vec<u8>), String> {
    open_vault(dir, secret).map_err(|e| e.to_string())
}

fn open_vault(dir: &Path, secret: &str) -> Result<(Mbx2Key, Vfs, Vec<u8>)> {
    check_dir(dir)?;
    check_dir(&dir.join("blobs"))?;
    let mut index = bounded_read(&dir.join("vault.mbx"), MAX_INDEX)?;
    let (key, mut plain) = Mbx2Key::unlock(&index, secret)?;
    let store = BlobStore::new(dir, key.clone())?;
    if let Some(recovered) = store.recover(&index)? {
        plain = key.decrypt_index(&recovered)?;
        index = recovered;
    }
    let vfs = Vfs::from_snapshot_bytes(&plain, is_case_insensitive_platform())?;
    drop(plain);
    for (id, size) in vfs.files() {
        store.verify(&id, size)?;
    }
    store.gc_orphans(vfs.orphans())?;
    Ok((key, vfs, index))
}

// Preserve the exact postcard field and variant order of the MBX1 writer.
// Borrow file payloads directly from the decrypted snapshot to avoid making
// another whole-vault plaintext copy.
#[derive(Deserialize)]
struct LegacySnapshot<'a> {
    next_ino: u64,
    #[serde(borrow)]
    nodes: BTreeMap<u64, LegacyNode<'a>>,
}

#[derive(Deserialize)]
struct LegacyNode<'a> {
    ino: u64,
    attr: NodeAttr,
    #[serde(borrow)]
    kind: LegacyKind<'a>,
}

#[derive(Deserialize)]
enum LegacyKind<'a> {
    File {
        data: &'a [u8],
    },
    Directory {
        children: BTreeMap<String, u64>,
        parent: u64,
    },
    Symlink {
        target: String,
    },
}

type Payloads<'a> = Vec<(Id, &'a [u8])>;

fn convert(bytes: &[u8]) -> Result<(Vfs, Payloads<'_>)> {
    let (legacy, rest) = postcard::take_from_bytes::<LegacySnapshot>(bytes)?;
    if !rest.is_empty() {
        return Err("Unexpected data following MBX1 snapshot".into());
    }
    let mut files = Vec::new();
    let mut nodes = BTreeMap::new();
    for (id, LegacyNode { ino, attr, kind }) in legacy.nodes {
        let kind = match kind {
            LegacyKind::File { data } => {
                let blob_id = random_id();
                files.push((blob_id, data));
                NodeKind::File {
                    blob_id,
                    size: data.len() as u64,
                }
            }
            LegacyKind::Directory { children, parent } => NodeKind::Directory { children, parent },
            LegacyKind::Symlink { target } => NodeKind::Symlink { target },
        };
        nodes.insert(id, Node { ino, attr, kind });
    }
    let snapshot = VfsSnapshot {
        next_ino: legacy.next_ino,
        unlinked: vec![],
        nodes,
    };
    Ok((
        Vfs::from_snapshot(snapshot, is_case_insensitive_platform())?,
        files,
    ))
}

#[cfg(unix)]
fn c_path(path: &Path) -> io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other)
}

#[cfg(windows)]
fn wide_path(path: &Path) -> io::Result<widestring::U16CString> {
    widestring::U16CString::from_os_str(path).map_err(io::Error::other)
}

/// Total bytes and bytes available to this user on the backing volume.
pub fn disk_space(path: &Path) -> io::Result<(u64, u64)> {
    #[cfg(unix)]
    {
        let name = c_path(path)?;
        let mut info = std::mem::MaybeUninit::uninit();
        // SAFETY: name is NUL terminated. statvfs initializes info on success.
        let stat = unsafe {
            if libc::statvfs(name.as_ptr(), info.as_mut_ptr()) != 0 {
                return Err(io::Error::last_os_error());
            }
            info.assume_init()
        };
        // fsblkcnt_t is u32 on macOS and u64 on 64-bit Linux.
        fn bytes(block: impl Into<u64>, blocks: impl Into<u64>) -> u64 {
            block.into().saturating_mul(blocks.into())
        }
        Ok((
            bytes(stat.f_frsize, stat.f_blocks),
            bytes(stat.f_frsize, stat.f_bavail),
        ))
    }
    #[cfg(windows)]
    {
        use windows::{core::PCWSTR, Win32::Storage::FileSystem::GetDiskFreeSpaceExW};
        let name = wide_path(path)?;
        let (mut total, mut available) = (0, 0);
        // SAFETY: name and both writable counters live through this call.
        unsafe {
            GetDiskFreeSpaceExW(
                PCWSTR(name.as_ptr()),
                Some(&mut available),
                Some(&mut total),
                None,
            )?;
        }
        Ok((total, available))
    }
}

/// A filesystem that cannot rename exclusively must leave the inputs alone.
fn move_exclusive(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let (from, to) = (c_path(from)?, c_path(to)?);
        // SAFETY: both paths are live, NUL-terminated strings.
        #[cfg(target_os = "linux")]
        let status = unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                from.as_ptr(),
                libc::AT_FDCWD,
                to.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        #[cfg(target_os = "macos")]
        let status = unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL) };
        if status != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    #[cfg(windows)]
    {
        use windows::{
            core::PCWSTR,
            Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_WRITE_THROUGH},
        };
        let (from, to) = (wide_path(from)?, wide_path(to)?);
        // SAFETY: both names are live, NUL-terminated UTF-16 strings.
        unsafe {
            MoveFileExW(
                PCWSTR(from.as_ptr()),
                PCWSTR(to.as_ptr()),
                MOVEFILE_WRITE_THROUGH,
            )?;
        }
    }
    Ok(())
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(suffix);
    path.with_file_name(name)
}

fn marker_path(path: &Path) -> PathBuf {
    sibling(path, ".mbx1.migrating")
}

/// Check for recovery before treating an absent path as a new vault.
/// The marker itself is authenticated under lock during unlock.
pub fn recovery_required(path: &Path) -> io::Result<bool> {
    if path.file_name().is_none() {
        return Ok(false);
    }
    match fs::symlink_metadata(marker_path(path)) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

// Authenticate the marker with the original credential, so that recovery is
// possible even when the original path is absent. Only derive sibling names
// from constrained IDs and numeric suffixes, never accept paths from disk.
#[derive(Serialize, Deserialize)]
struct Marker {
    magic: [u8; 4],
    stage_id: Id,
    backup_stamp: Option<u64>,
    original: [u8; 32],
    index: [u8; 32],
}

impl Marker {
    fn stage(&self, path: &Path) -> PathBuf {
        path.with_file_name(format!(
            ".{}.migrating-{}",
            path.file_name().unwrap().to_string_lossy(),
            hex_id(&self.stage_id)
        ))
    }

    fn backup(&self, path: &Path) -> PathBuf {
        match self.backup_stamp {
            Some(stamp) => sibling(path, &format!(".mbx1.bak.{stamp}")),
            None => sibling(path, ".mbx1.bak"),
        }
    }

    fn read(path: &Path, secret: &str) -> Result<Self> {
        let bytes = bounded_read(&marker_path(path), 4096)?;
        let (_, plain) = VaultKey::decrypt_and_unlock(&bytes, secret)?;
        let (marker, trailing) = postcard::take_from_bytes::<Self>(&plain)?;
        if marker.magic != *b"MIG1" || !trailing.is_empty() {
            return Err("Invalid migration marker".into());
        }
        Ok(marker)
    }
}

/// Write the staged vault using the normal blob save protocol. An initial
/// empty index gives the transaction a valid previous generation.
fn stage(dir: &Path, secret: &str, kek: VaultKey, source: &[u8]) -> Result<[u8; 32]> {
    let (vfs, files) = convert(source)?;
    let (_, metadata) = vfs.snapshot_bytes()?;
    let key = Mbx2Key::new(kek)?;
    let index = key.encrypt(&metadata)?;

    // Scratch data and installed blobs briefly coexist. Include the journal
    // and both metadata copies. The actual writes still check for ENOSPC.
    let mut estimate = 3 * index.len() as u64;
    for (_, data) in &files {
        let size = data.len() as u64;
        estimate = estimate.saturating_add(32 + 2 * (size + size.div_ceil(CHUNK) * 40));
    }
    if disk_space(dir)?.1 < estimate {
        return Err(format!("Migration needs at least {estimate} bytes of free space.").into());
    }
    let store = BlobStore::new(dir, key.clone())?;
    let empty = Vfs::new(0, 0, is_case_insensitive_platform())
        .snapshot_bytes()?
        .1;
    let before = key.encrypt(&empty)?;
    atomic_write_file(&dir.join("vault.mbx"), &before)?;
    for &(id, bytes) in &files {
        store.create(id)?;
        store.change(id, 0, 0, Some(bytes))?;
    }
    let digest = Blake2s256::digest(&index).into();
    store.commit(&key, &before, index, vec![])?;
    drop(store);

    let (reopened, checked, _) = open_vault(dir, secret)?;
    if checked.snapshot_bytes()?.1 != metadata {
        return Err("Staged metadata differs from the original".into());
    }
    let store = BlobStore::new(dir, reopened)?;
    for (id, bytes) in files {
        for (i, chunk) in bytes.chunks(CHUNK as usize).enumerate() {
            let actual = store.read(id, bytes.len() as u64, i as u64 * CHUNK, chunk.len())?;
            if actual.as_slice() != chunk {
                return Err("Staged file differs from the original".into());
            }
        }
    }
    sync_dir(dir)?;
    Ok(digest)
}

fn prepare(path: &Path, parent: &Path, secret: &str) -> Result<Marker> {
    let encrypted = bounded_read(path, isize::MAX as u64)?;
    let (kek, plain) = VaultKey::decrypt_and_unlock(&encrypted, secret)?;
    let mut marker = Marker {
        magic: *b"MIG1",
        stage_id: random_id(),
        backup_stamp: None,
        original: Blake2s256::digest(&encrypted).into(),
        index: [0; 32],
    };
    drop(encrypted);
    while file_type(&marker.backup(path))?.is_some() {
        marker.backup_stamp = Some(match marker.backup_stamp {
            None => chrono::Utc::now().timestamp() as u64,
            Some(stamp) => stamp.checked_add(1).ok_or("Backup suffix overflow")?,
        });
    }

    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let stage_name = marker.stage(path);
    let temp = builder
        .prefix(stage_name.file_name().unwrap())
        .rand_bytes(0)
        .tempdir_in(parent)?;
    marker.index = stage(temp.path(), secret, kek.clone(), &plain)?;
    let encrypted = kek.encrypt(&postcard::to_stdvec(&marker)?)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(&encrypted)?;
    file.as_file().sync_all()?;
    sync_dir(parent)?;
    file.persist_noclobber(marker_path(path))?;
    // Once the marker is visible recovery owns the staging directory.
    let _ = temp.keep();
    sync_dir(parent)?;
    Ok(marker)
}

fn file_type(path: &Path) -> io::Result<Option<fs::FileType>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta.file_type())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn verify_digest(path: &Path, expected: &[u8; 32]) -> Result<()> {
    use std::io::Read;

    if !fs::symlink_metadata(path)?.is_file() {
        return Err("Missing or linked migration input".into());
    }
    let mut file = fs::File::open(path)?;
    let mut digest = Blake2s256::new();
    let mut chunk = vec![0; CHUNK as usize];
    loop {
        let read = file.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        digest.update(&chunk[..read]);
    }
    if digest.finalize()[..] != expected[..] {
        return Err(format!(
            "Migration input '{}' has changed. Preserving both copies.",
            path.display()
        )
        .into());
    }
    Ok(())
}

fn verify_stage(dir: &Path, secret: &str, marker: &Marker) -> Result<()> {
    check_dir(dir)?;
    verify_digest(&dir.join("vault.mbx"), &marker.index)?;
    if file_type(&dir.join("pending.mbx"))?.is_some() {
        return Err("Unexpected pending save while installing a migrated vault".into());
    }
    let (key, vfs, _) = open_vault(dir, secret)?;
    let store = BlobStore::new(dir, key)?;
    for (id, size) in vfs.files() {
        for i in 0..size.div_ceil(CHUNK) {
            let _plain = store.read(id, size, i * CHUNK, CHUNK as usize)?;
        }
    }
    Ok(())
}

fn install(path: &Path, secret: &str) -> Result<PathBuf> {
    if path.file_name().is_none() {
        return Err("Missing vault name".into());
    }
    let parent = path.parent().ok_or("Missing vault parent")?;
    let recovering = file_type(&marker_path(path))?.is_some();
    let marker = if recovering {
        Marker::read(path, secret)?
    } else {
        prepare(path, parent, secret)?
    };
    let backup = marker.backup(path);
    let stage = marker.stage(path);

    // Accept exactly the three states along the two-rename sequence.
    // In particular, never infer recency from modification times.
    let (old, installed) = match (file_type(path)?, file_type(&backup)?, file_type(&stage)?) {
        (Some(src), None, Some(tmp)) if src.is_file() && tmp.is_dir() => (true, false),
        (None, Some(bak), Some(tmp)) if bak.is_file() && tmp.is_dir() => (false, false),
        (Some(dir), Some(bak), None) if dir.is_dir() && bak.is_file() => (false, true),
        _ => return Err("Incomplete or conflicting migration. Preserve the backup and staging directory and check synchronization.".into()),
    };

    verify_digest(if old { path } else { &backup }, &marker.original)?;
    if recovering {
        verify_stage(if installed { path } else { &stage }, secret, &marker)?;
    }
    if old {
        move_exclusive(path, &backup)?;
        sync_dir(parent)?;
    }
    if !installed {
        if let Err(install_error) = move_exclusive(&stage, path) {
            // Do not touch anything that appeared at the target after our
            // initial check. All files and the marker survive a failed restore.
            move_exclusive(&backup, path).map_err(|restore| {
                format!(
                    "Installation failed ({install_error}). Could not restore '{}' ({restore}).",
                    backup.display()
                )
            })?;
            sync_dir(parent)?;
            return Err(install_error.into());
        }
        sync_dir(parent)?;
    }
    verify_digest(&path.join("vault.mbx"), &marker.index)?;
    fs::remove_file(marker_path(path))?;
    sync_dir(parent)?;
    Ok(backup)
}

/// Convert a single MBX1 file or resume the marked installation. On success
/// the caller can open the installed directory with the original credential.
pub fn migrate(path: &Path, secret: &str) -> std::result::Result<PathBuf, String> {
    install(path, secret).map_err(|e| format!("Cannot upgrade '{}': {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{crypto::inspect, vault_lock::SiblingLock};
    use std::process::Command;

    const RAW: &[u8] = include_bytes!("../tests/fixtures/raw.mbx1");
    const PASS: &[u8] = include_bytes!("../tests/fixtures/pass.mbx1");
    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn check_fixture(path: &Path, secret: &str) {
        let (key, vfs, _) = load_mbx2(path, secret).unwrap();
        let file = vfs.lookup_path("/docs/legacy.txt").unwrap();
        let (id, size) = vfs.file_blob_info(file.ino).unwrap();
        let store = BlobStore::new(path, key).unwrap();
        assert_eq!(
            store.read(id, size, 0, 4096).unwrap().as_slice(),
            b"legacy fixture\n"
        );
        assert_eq!(
            vfs.getxattr(file.ino, "user.demo").unwrap().unwrap(),
            b"hello"
        );
        let link = vfs.lookup_path("/link").unwrap();
        assert!(vfs.readlink(link.ino).unwrap().ends_with("docs/legacy.txt"));
        assert!(!recovery_required(path).unwrap());
    }

    #[test]
    fn migrates_existing_vaults_preserving_credentials_data_and_backups() {
        for (original, secret, mode) in
            [(RAW, KEY, "key"), (PASS, "fixture password", "passphrase")]
        {
            let home = tempfile::tempdir().unwrap();
            let path = home.path().join(".manualbox");
            let previous = sibling(&path, ".mbx1.bak");
            fs::write(&path, original).unwrap();
            fs::write(&previous, b"pre-existing").unwrap();
            let backup = migrate(&path, secret).unwrap();
            assert_eq!(inspect(&path).unwrap().auth_mode, Some(mode));
            assert!(backup
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".manualbox.mbx1.bak."));
            assert_eq!(fs::read(previous).unwrap(), b"pre-existing");
            assert_eq!(fs::read(backup).unwrap(), original);
            check_fixture(&path, secret);
        }
    }

    #[test]
    fn wrong_secret_and_conflicting_recovery_preserve_original() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("vault");
        fs::write(&path, RAW).unwrap();
        assert!(migrate(&path, "bad").is_err());
        assert_eq!(fs::read(&path).unwrap(), RAW);
        assert!(!recovery_required(&path).unwrap());
        let marker = prepare(&path, temp.path(), KEY).unwrap();
        let backup = marker.backup(&path);
        fs::write(&backup, b"foreign").unwrap();
        assert!(migrate(&path, KEY).is_err());
        assert_eq!(fs::read(&backup).unwrap(), b"foreign");
        fs::remove_file(&backup).unwrap();
        fs::write(marker.stage(&path).join("vault.mbx"), b"partial sync").unwrap();
        assert!(migrate(&path, KEY).is_err());
        assert_eq!(fs::read(&path).unwrap(), RAW);
        assert!(recovery_required(&path).unwrap());
    }

    #[test]
    fn refuse_corrupt_marker_or_backup_after_installation() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("vault");
        fs::write(&path, RAW).unwrap();
        let marker = prepare(&path, home.path(), KEY).unwrap();
        let backup = marker.backup(&path);
        move_exclusive(&path, &backup).unwrap();
        move_exclusive(&marker.stage(&path), &path).unwrap();

        let marker_file = marker_path(&path);
        let mut bytes = fs::read(&marker_file).unwrap();
        bytes[48] ^= 1;
        fs::write(&marker_file, &bytes).unwrap();
        assert!(migrate(&path, KEY).is_err());
        bytes[48] ^= 1;
        fs::write(&marker_file, &bytes).unwrap();
        fs::write(&backup, b"conflict").unwrap();
        assert!(migrate(&path, KEY).is_err());
        assert_eq!(fs::read(&backup).unwrap(), b"conflict");
        assert!(recovery_required(&path).unwrap());

        fs::write(&backup, RAW).unwrap();
        assert_eq!(migrate(&path, KEY).unwrap(), backup);
        check_fixture(&path, KEY);
    }

    #[test]
    fn restart_after_each_migration_rename() {
        const CHILD_PATH: &str = "MANUALBOX_TEST_MIGRATION";
        const COUNT: &str = "MANUALBOX_TEST_RENAMES";
        if let Some(path) = std::env::var_os(CHILD_PATH) {
            let path = PathBuf::from(path);
            let _guard = SiblingLock::acquire(&path).unwrap();
            let marker = prepare(&path, path.parent().unwrap(), KEY).unwrap();
            let count = std::env::var(COUNT).unwrap().parse::<usize>().unwrap();
            if count >= 1 {
                move_exclusive(&path, &marker.backup(&path)).unwrap();
            }
            if count >= 2 {
                move_exclusive(&marker.stage(&path), &path).unwrap();
            }
            std::process::exit(42);
        }
        for count in 0..=2 {
            let temp = tempfile::tempdir().unwrap();
            let path = temp.path().join("vault");
            fs::write(&path, RAW).unwrap();
            let status = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "migration::tests::restart_after_each_migration_rename",
                ])
                .env(CHILD_PATH, &path)
                .env(COUNT, count.to_string())
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(42));
            assert_eq!(inspect(&path).unwrap().status, "recoveryRequired");
            let _guard = SiblingLock::acquire(&path).unwrap();
            assert!(migrate(&path, "wrong").is_err());
            let backup = migrate(&path, KEY).unwrap();
            assert_eq!(fs::read(backup).unwrap(), RAW);
            check_fixture(&path, KEY);
        }
    }
}
