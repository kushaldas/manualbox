//! OS locks protect a single filesystem. Owner metadata only warns about synced copies.

use std::{
    collections::HashMap,
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};

use blake2::{Blake2s256, Digest};
use serde::{Deserialize, Serialize, Serializer};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum LockError {
    #[error("Another application instance is using this vault or registry.")]
    AlreadyLockedLocally,
    #[error("This vault was in use on {hostname} (PID {pid}) since {started_at}.")]
    ForeignHostLock {
        hostname: String,
        pid: u32,
        started_at: String,
    },
    #[error(transparent)]
    Io(#[from] io::Error),
}

impl Serialize for LockError {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::ForeignHostLock {
                hostname,
                pid,
                started_at,
            } => serde_json::json!({
                "kind": "foreignHostLock",
                "hostname": hostname,
                "pid": pid,
                "startedAt": started_at,
            })
            .serialize(serializer),
            _ => serializer.serialize_str(&self.to_string()),
        }
    }
}

#[cfg(unix)]
fn hostname() -> io::Result<String> {
    let mut name = [0u8; 256];
    // SAFETY: name is writable for exactly name.len() bytes.
    if unsafe { libc::gethostname(name.as_mut_ptr().cast(), name.len()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
    Ok(String::from_utf8_lossy(&name[..end]).into_owned())
}

#[cfg(windows)]
fn hostname() -> io::Result<String> {
    use windows::{core::PWSTR, Win32::System::WindowsProgramming::GetComputerNameW};

    let mut name = [0u16; 256];
    let mut len = name.len() as u32;
    // SAFETY: len is initialized to the number of writable UTF-16 code units.
    unsafe { GetComputerNameW(Some(PWSTR(name.as_mut_ptr())), &mut len)? };
    Ok(String::from_utf16_lossy(&name[..len as usize]))
}

/// Never replace or delete a lock file. A process could have already opened the
/// old inode while a third acquires a new lock at the same path.
#[derive(Debug)]
struct LockedFile(File);

impl LockedFile {
    #[cfg(unix)]
    fn open(path: &Path) -> Result<Self, LockError> {
        use std::os::unix::{
            fs::{MetadataExt, OpenOptionsExt},
            io::AsRawFd,
        };

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.nlink() != 1 {
            return Err(io::Error::other("Unsafe lock file").into());
        }
        // SAFETY: file owns the live descriptor for the whole call. Closing
        // the descriptor also releases the lock on abnormal termination.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let err = io::Error::last_os_error();
            return Err(if err.kind() == io::ErrorKind::WouldBlock {
                LockError::AlreadyLockedLocally
            } else {
                err.into()
            });
        }
        Ok(Self(file))
    }

    #[cfg(windows)]
    fn open(path: &Path) -> Result<Self, LockError> {
        use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
        use windows::Win32::{
            Foundation::{ERROR_LOCK_VIOLATION, HANDLE},
            Storage::FileSystem::{
                GetFileInformationByHandle, LockFileEx, BY_HANDLE_FILE_INFORMATION,
                FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
                FILE_SHARE_WRITE, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
            },
            System::IO::OVERLAPPED,
        };

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE).0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(path)?;
        let handle = HANDLE(file.as_raw_handle());
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: file keeps handle live, info is writable.
        unsafe { GetFileInformationByHandle(handle, &mut info).map_err(io::Error::from)? };
        if !file.metadata()?.is_file()
            || info.nNumberOfLinks != 1
            || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
        {
            return Err(io::Error::other("Unsafe lock file").into());
        }
        // SAFETY: the handle is synchronous and the zero offset is valid even
        // in an empty file. The same range is released by Drop.
        let result = unsafe {
            LockFileEx(
                handle,
                LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                None,
                u32::MAX,
                0,
                &mut OVERLAPPED::default(),
            )
        };
        match result {
            Ok(()) => Ok(Self(file)),
            Err(e) if e.code() == ERROR_LOCK_VIOLATION.to_hresult() => {
                Err(LockError::AlreadyLockedLocally)
            }
            Err(e) => Err(io::Error::from(e).into()),
        }
    }
}

#[cfg(windows)]
impl Drop for LockedFile {
    fn drop(&mut self) {
        use std::os::windows::io::AsRawHandle;
        use windows::Win32::{
            Foundation::HANDLE, Storage::FileSystem::UnlockFileEx, System::IO::OVERLAPPED,
        };
        // SAFETY: self owns the original synchronous handle and range.
        unsafe {
            let _ = UnlockFileEx(
                HANDLE(self.0.as_raw_handle()),
                None,
                u32::MAX,
                0,
                &mut OVERLAPPED::default(),
            );
        }
    }
}

/// Covers a path even when it changes from an MBX1 file into an MBX2
/// directory, or when it is absent between the two migration renames.
#[derive(Debug)]
pub struct SiblingLock {
    _lock: LockedFile,
}

impl SiblingLock {
    pub fn acquire(path: &Path) -> Result<Self, LockError> {
        let mut name = path
            .file_name()
            .ok_or_else(|| io::Error::other("Invalid lock target"))?
            .to_owned();
        name.push(".manualbox.lock");
        Ok(Self {
            _lock: LockedFile::open(&path.with_file_name(name))?,
        })
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct Owner {
    hostname: String,
    pid: u32,
    started_at: String,
}

// Each slot occupies a separate 4 KiB region of the locked inode. The
// previous plain JSON format fits in slot zero. Generation one therefore
// goes in slot one, preserving even a maximum-length legacy owner.
const SLOT_SIZE: usize = 4096;
const MAGIC: &[u8; 4] = b"MBL1";
const HEADER: usize = MAGIC.len() + 8;
const CHECKSUM_AT: usize = SLOT_SIZE - 32;

#[derive(Clone, Debug, PartialEq, Eq)]
struct OwnerRecord {
    generation: u64,
    owner: Option<Owner>,
}

/// Encodes a fixed-size slot so a shorter hostname cannot leave an old
/// suffix. The checksum detects torn writes, including a torn generation.
fn encode_slot(owner: &Owner, generation: u64) -> io::Result<[u8; SLOT_SIZE]> {
    let mut slot = [b' '; SLOT_SIZE];
    slot[..MAGIC.len()].copy_from_slice(MAGIC);
    slot[MAGIC.len()..HEADER].copy_from_slice(&generation.to_le_bytes());
    serde_json::to_writer(&mut slot[HEADER..CHECKSUM_AT], owner).map_err(io::Error::other)?;
    let (body, checksum) = slot.split_at_mut(CHECKSUM_AT);
    checksum.copy_from_slice(&Blake2s256::digest(body));
    Ok(slot)
}

/// Accepts only a complete generation in its assigned slot. Each checksum
/// covers the version, generation, JSON and all padding.
fn decode_slot(slot: &[u8], position: usize) -> Option<OwnerRecord> {
    if slot.len() != SLOT_SIZE || !slot.starts_with(MAGIC) {
        return None;
    }
    let (body, checksum) = slot.split_at(CHECKSUM_AT);
    if Blake2s256::digest(body)[..] != *checksum {
        return None;
    }
    let generation = u64::from_le_bytes(body[MAGIC.len()..HEADER].try_into().ok()?);
    if generation == 0 || generation % 2 != position as u64 {
        return None;
    }
    Some(OwnerRecord {
        generation,
        owner: Some(serde_json::from_slice(&body[HEADER..]).ok()?),
    })
}

/// Reads the newest intact owner. During the first publication the
/// zero-extended original record is the fallback until slot one validates.
fn read_owner(file: &mut File) -> io::Result<OwnerRecord> {
    file.rewind()?;
    let mut bytes = Vec::new();
    file.take((2 * SLOT_SIZE + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 2 * SLOT_SIZE {
        return Err(io::Error::other("Oversized lock record"));
    }
    if let Some(record) = bytes
        .chunks(SLOT_SIZE)
        .enumerate()
        .filter_map(|(i, slot)| decode_slot(slot, i))
        .max_by_key(|r| r.generation)
    {
        return Ok(record);
    }

    let invalid = || io::Error::other("Invalid vault.lock. Verify the vault has finished syncing.");
    let legacy = if bytes.len() == 2 * SLOT_SIZE {
        let (first, second) = bytes.split_at(SLOT_SIZE);
        // Sectors can reach disk out of order. Even if the tail was
        // persisted first, the header can only contain the reserved
        // zeros or bytes from the generation-one header.
        let initial_header = MAGIC.iter().copied().chain(1u64.to_le_bytes());
        if second
            .iter()
            .zip(initial_header)
            .any(|(&byte, expected)| byte != 0 && byte != expected)
        {
            return Err(invalid());
        }
        let end = first.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
        &first[..end]
    } else if bytes.len() <= SLOT_SIZE {
        &bytes[..]
    } else {
        return Err(invalid());
    };
    let owner = if legacy.is_empty() {
        None
    } else {
        Some(serde_json::from_slice(legacy).map_err(|_| invalid())?)
    };
    Ok(OwnerRecord {
        generation: 0,
        owner,
    })
}

// A takeover confirms only the specific warning the user just saw. A synced
// replacement since that warning must be presented for fresh confirmation.
static WARNINGS: LazyLock<Mutex<HashMap<PathBuf, (OwnerRecord, Instant)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

#[derive(Debug)]
pub struct VaultLock {
    lock: LockedFile,
    observed: OwnerRecord,
    local: Owner,
    confirmed: bool,
}

impl VaultLock {
    pub fn acquire(dir: &Path, force_takeover: bool) -> Result<Self, LockError> {
        let path = dir.join("vault.lock");
        let mut lock = LockedFile::open(&path)?;
        let observed = read_owner(&mut lock.0)?;
        let hostname = hostname()?;
        if let Some(owner) = &observed.owner {
            if owner.hostname != hostname {
                let mut warnings = WARNINGS.lock().unwrap();
                warnings.retain(|_, (_, when)| when.elapsed() < Duration::from_secs(300));
                let previous = warnings.remove(&path);
                if !force_takeover || previous.as_ref().map(|(who, _)| who) != Some(&observed) {
                    warnings.insert(path, (observed.clone(), Instant::now()));
                    return Err(LockError::ForeignHostLock {
                        hostname: owner.hostname.clone(),
                        pid: owner.pid,
                        started_at: owner.started_at.clone(),
                    });
                }
            } else {
                log::info!("Reclaiming an abandoned local lock from PID {}", owner.pid);
            }
        }
        let local = Owner {
            hostname,
            pid: std::process::id(),
            started_at: chrono::Utc::now().to_rfc3339(),
        };
        Ok(Self {
            lock,
            observed,
            local,
            confirmed: false,
        })
    }

    /// Publish ownership only after authentication. A wrong password must
    /// leave even a confirmed takeover warning intact on disk.
    pub fn confirm(&mut self) -> Result<(), LockError> {
        if self.confirmed {
            return Ok(());
        }
        let file = &mut self.lock.0;
        if read_owner(file)? != self.observed {
            return Err(io::Error::other("Vault owner changed during unlock. Retry.").into());
        }
        let generation = self
            .observed
            .generation
            .checked_add(1)
            .ok_or_else(|| io::Error::other("Lock generation exhausted"))?;
        let slot = encode_slot(&self.local, generation)?;
        if self.observed.generation == 0 {
            // Reserve both slots before writing. A crash here leaves the
            // original JSON or the original empty state in slot zero.
            file.set_len((2 * SLOT_SIZE) as u64)?;
            file.sync_all()?;
        }
        file.seek(SeekFrom::Start((generation % 2) * SLOT_SIZE as u64))?;
        #[cfg(test)]
        if let Ok(count) = std::env::var("MANUALBOX_TEST_OWNER_PREFIX") {
            // Persist only the prefix and exit without clearing the OS lock
            // or running VaultLock::drop, as in an interrupted write_all.
            file.write_all(&slot[..count.parse::<usize>().unwrap()])?;
            file.sync_all()?;
            std::process::exit(43);
        }
        file.write_all(&slot)?;
        file.sync_all()?;
        self.observed = OwnerRecord {
            generation,
            owner: Some(self.local.clone()),
        };
        self.confirmed = true;
        Ok(())
    }
}

impl Drop for VaultLock {
    fn drop(&mut self) {
        let file = &mut self.lock.0;
        if self.confirmed && read_owner(file).is_ok_and(|record| record == self.observed) {
            if let Err(error) = file.set_len(0).and_then(|_| file.sync_all()) {
                log::warn!("Could not clear vault owner record: {error}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, process::Command};

    #[test]
    fn exclusive_through_backup_and_directory_swap() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("vault");
        fs::write(&path, "MBX1").unwrap();
        let sibling = SiblingLock::acquire(&path).unwrap();
        fs::rename(&path, temp.path().join("backup")).unwrap();
        assert!(matches!(
            SiblingLock::acquire(&path),
            Err(LockError::AlreadyLockedLocally)
        ));
        fs::create_dir(&path).unwrap();
        let mut lock = VaultLock::acquire(&path, false).unwrap();
        lock.confirm().unwrap();
        drop(sibling);
        let _competitor = SiblingLock::acquire(&path).unwrap();
        assert!(matches!(
            VaultLock::acquire(&path, true),
            Err(LockError::AlreadyLockedLocally)
        ));
        drop(lock);
        assert_eq!(fs::read(path.join("vault.lock")).unwrap(), Vec::<u8>::new());
        assert!(VaultLock::acquire(&path, false).is_ok());
    }

    #[test]
    fn process_death_releases_lock() {
        const CHILD_DIR: &str = "MANUALBOX_TEST_LOCK_CHILD_DIR";
        if let Some(dir) = std::env::var_os(CHILD_DIR) {
            let mut lock = VaultLock::acquire(Path::new(&dir), false).unwrap();
            lock.confirm().unwrap();
            // Exit without running destructors.
            std::process::exit(42);
        }
        let temp = tempfile::tempdir().unwrap();
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "vault_lock::tests::process_death_releases_lock"])
            .env(CHILD_DIR, temp.path())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(42));
        assert!(temp.path().join("vault.lock").metadata().unwrap().len() > 0);
        let mut lock = VaultLock::acquire(temp.path(), false).unwrap();
        lock.confirm().unwrap();
    }

    #[test]
    fn interrupted_publication_preserves_previous_owner_and_exclusion() {
        const CHILD_DIR: &str = "MANUALBOX_TEST_OWNER_DIR";
        if let Some(dir) = std::env::var_os(CHILD_DIR) {
            let dir = Path::new(&dir);
            let mut lock = match VaultLock::acquire(dir, false) {
                Err(LockError::ForeignHostLock { .. }) => VaultLock::acquire(dir, true).unwrap(),
                other => other.unwrap(),
            };
            lock.confirm().unwrap();
            panic!("expected interruption");
        }

        let foreign = Owner {
            hostname: format!("foreign-{}", "x".repeat(180)),
            pid: 73,
            started_at: "2026-01-01".into(),
        };
        let legacy = serde_json::to_vec(&foreign).unwrap();
        let mut first = vec![0; SLOT_SIZE];
        first.extend(encode_slot(&foreign, 1).unwrap());
        let mut second = first.clone();
        second[..SLOT_SIZE].copy_from_slice(&encode_slot(&foreign, 2).unwrap());

        // Cover initial allocation, a short magic prefix, legacy takeover,
        // both alternating slots, and new JSON with a stale checksum.
        for (original, generation, cut) in [
            (&[][..], 0, 0),
            (&[][..], 0, 2),
            (legacy.as_slice(), 0, HEADER + 10),
            (first.as_slice(), 1, HEADER + 20),
            (second.as_slice(), 2, CHECKSUM_AT),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let dir = temp.path();
            let path = dir.join("vault.lock");
            fs::write(&path, original).unwrap();
            #[cfg(unix)]
            let inode = {
                use std::os::unix::fs::MetadataExt;
                fs::metadata(&path).unwrap().ino()
            };
            let status = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "vault_lock::tests::interrupted_publication_preserves_previous_owner_and_exclusion"])
                .env(CHILD_DIR, dir)
                .env("MANUALBOX_TEST_OWNER_PREFIX", cut.to_string())
                .status().unwrap();
            assert_eq!(status.code(), Some(43));

            let takeover = !original.is_empty();
            if takeover {
                assert!(matches!(
                    VaultLock::acquire(dir, false),
                    Err(LockError::ForeignHostLock { pid: 73, .. })
                ));
            }
            let mut retry = VaultLock::acquire(dir, takeover).unwrap();
            assert_eq!(retry.observed.generation, generation);
            assert_eq!(retry.observed.owner.as_ref(), takeover.then_some(&foreign));
            retry.confirm().unwrap();
            assert_eq!(retry.observed.generation, generation + 1);
            assert_eq!(read_owner(&mut retry.lock.0).unwrap(), retry.observed);
            assert!(matches!(
                VaultLock::acquire(dir, true),
                Err(LockError::AlreadyLockedLocally)
            ));
            drop(retry);
            assert_eq!(fs::metadata(&path).unwrap().len(), 0);
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                assert_eq!(fs::metadata(&path).unwrap().ino(), inode);
            }
        }
    }

    #[test]
    fn first_publication_can_persist_the_tail_before_the_header() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let owner = Owner {
            hostname: format!("other-{}", hostname().unwrap()),
            pid: 73,
            started_at: "2026-01-01".into(),
        };
        let mut bytes = serde_json::to_vec(&owner).unwrap();
        bytes.resize(SLOT_SIZE, 0);
        bytes.extend(encode_slot(&owner, 1).unwrap());
        bytes[SLOT_SIZE..SLOT_SIZE + 512].fill(0);
        fs::write(dir.join("vault.lock"), bytes).unwrap();
        assert!(matches!(
            VaultLock::acquire(dir, false),
            Err(LockError::ForeignHostLock { pid: 73, .. })
        ));
        let mut retry = VaultLock::acquire(dir, true).unwrap();
        assert_eq!(retry.observed.generation, 0);
        retry.confirm().unwrap();
    }

    #[test]
    fn changed_generation_requires_new_takeover_and_corrupt_slots_fail_closed() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let path = dir.join("vault.lock");
        let owner = Owner {
            hostname: format!("other-{}", hostname().unwrap()),
            pid: 24,
            started_at: "2026-01-01".into(),
        };
        let mut slots = vec![0; SLOT_SIZE];
        slots.extend(encode_slot(&owner, 1).unwrap());
        fs::write(&path, &slots).unwrap();
        assert!(matches!(
            VaultLock::acquire(dir, false),
            Err(LockError::ForeignHostLock { .. })
        ));
        slots[..SLOT_SIZE].copy_from_slice(&encode_slot(&owner, 2).unwrap());
        fs::write(&path, &slots).unwrap();
        assert!(matches!(
            VaultLock::acquire(dir, true),
            Err(LockError::ForeignHostLock { .. })
        ));
        slots[CHECKSUM_AT] ^= 1;
        slots[SLOT_SIZE + CHECKSUM_AT] ^= 1;
        fs::write(&path, &slots).unwrap();
        assert!(matches!(
            VaultLock::acquire(dir, true),
            Err(LockError::Io(_))
        ));
        assert_eq!(fs::read(path).unwrap(), slots);
    }

    #[test]
    fn takeover_is_bound_to_the_warning_and_requires_confirmation() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let path = dir.join("vault.lock");
        let mut owner = Owner {
            hostname: format!("different-{}", hostname().unwrap()),
            pid: 1,
            started_at: "2026-01-01".into(),
        };
        fs::write(&path, serde_json::to_vec(&owner).unwrap()).unwrap();
        let warning = VaultLock::acquire(dir, false).unwrap_err();
        let json = serde_json::to_value(warning).unwrap();
        assert_eq!(json["kind"], "foreignHostLock");
        assert_eq!(json["startedAt"], owner.started_at);

        owner.pid = 2;
        let new_record = serde_json::to_vec(&owner).unwrap();
        fs::write(&path, &new_record).unwrap();
        assert!(matches!(
            VaultLock::acquire(dir, true),
            Err(LockError::ForeignHostLock { pid: 2, .. })
        ));
        drop(VaultLock::acquire(dir, true).unwrap());
        assert_eq!(fs::read(&path).unwrap(), new_record);
        assert!(VaultLock::acquire(dir, false).is_err());
        let mut lock = VaultLock::acquire(dir, true).unwrap();
        lock.confirm().unwrap();
        drop(lock);
        assert_eq!(fs::metadata(path).unwrap().len(), 0);
    }

    #[test]
    fn unsafe_and_invalid_lock_files_are_preserved() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let path = dir.join("vault.lock");
        fs::write(&path, b"incomplete").unwrap();
        assert!(VaultLock::acquire(dir, true).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"incomplete");
        fs::write(&path, b"").unwrap();
        fs::hard_link(&path, dir.join("unrelated")).unwrap();
        assert!(VaultLock::acquire(dir, true).is_err());
    }
}
