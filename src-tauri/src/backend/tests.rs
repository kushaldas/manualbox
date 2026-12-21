//! Exercise the real kernel callbacks with a deterministic approval helper.
//! Set MANUALBOX_REQUIRE_LIVE_MOUNTS=1 on runners equipped with the driver.
use super::*;
use crate::{
    access::{AccessOp, AccessPrompter, ApprovalScope, PromptDecision, PromptRequest},
    crypto::{generate_raw_key, Mbx2Key, VaultKey},
    migration::load_mbx2,
};
use std::fs;
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

#[derive(Default)]
struct Approvals(Mutex<Option<AccessOp>>);
impl AccessPrompter for Approvals {
    fn request_approval(&self, req: PromptRequest) -> PromptDecision {
        if *self.0.lock().unwrap() == Some(req.operation) {
            return PromptDecision::DENY;
        }
        PromptDecision {
            allow: true,
            scope: ApprovalScope::SingleTarget,
            ttl: Some(Duration::from_secs(req.default_ttl_secs)),
        }
    }
}

struct Volume {
    root: PathBuf,
    storage: PathBuf,
    key: zeroize::Zeroizing<String>,
    approvals: Arc<Approvals>,
    access: Arc<AccessController>,
    saver: Arc<VaultSaver>,
    handle: MountedHandle,
}

impl Volume {
    fn mount(parent: &Path, name: &str, existing: Option<String>) -> Result<Self, String> {
        let root = parent.join(name);
        if !root.exists() {
            fs::create_dir(&root).unwrap();
        }
        Self::mount_at(parent, name, existing, root, MountMode::Directory)
    }

    fn mount_at(
        parent: &Path,
        name: &str,
        existing: Option<String>,
        root: PathBuf,
        mode: MountMode,
    ) -> Result<Self, String> {
        let storage = parent.join(format!("{name}.vault"));
        let key = existing
            .map(zeroize::Zeroizing::new)
            .unwrap_or_else(generate_raw_key);
        let (master, vfs) = if storage.exists() {
            let (key, vfs, _) = load_mbx2(&storage, &key).unwrap();
            (key, vfs)
        } else {
            fs::create_dir(&storage).unwrap();
            let (uid, gid) = current_uid_gid();
            let master = Mbx2Key::new(VaultKey::from_raw_key_str(&key).unwrap()).unwrap();
            (master, Vfs::new(uid, gid, is_case_insensitive_platform()))
        };
        let vfs = Arc::new(RwLock::new(vfs));
        let saver = VaultSaver::start_for_test(vfs.clone(), master, storage.clone(), None).unwrap();
        let approvals = Arc::new(Approvals::default());
        let access = Arc::new(AccessController::new(
            name.into(),
            name.into(),
            1,
            Duration::from_secs(30),
            true,
            approvals.clone(),
            None,
        ));
        let handle = mount_vfs(
            root.to_str().unwrap(),
            mode,
            vfs,
            saver.clone(),
            access.clone(),
        )?;
        Ok(Self {
            root,
            storage,
            key,
            approvals,
            access,
            saver,
            handle,
        })
    }

    fn deny(&self, op: Option<AccessOp>) {
        *self.approvals.0.lock().unwrap() = op;
        self.access
            .set_policy("test".into(), Duration::from_secs(30), true);
    }

    fn finish(self) {
        self.access.close();
        self.saver.flush_now().unwrap();
        self.handle.unmount().unwrap();
        self.saver.shutdown().unwrap();
    }
}

fn first_volume(parent: &Path) -> Option<Volume> {
    let prereqs = check_prereqs();
    let result = if prereqs.available {
        Volume::mount(parent, "mnt_a", None)
    } else {
        Err(prereqs.message)
    };
    match result {
        Ok(v) => Some(v),
        Err(e) if std::env::var_os("MANUALBOX_REQUIRE_LIVE_MOUNTS").is_none() => {
            eprintln!("SKIPPED live mount test: {e}");
            None
        }
        Err(e) => panic!("Live mount required: {e}"),
    }
}

#[test]
fn live_dual_mount_mutation_policy_and_remount() {
    use AccessOp::*;
    let temp = tempfile::tempdir().unwrap();
    let Some(a) = first_volume(temp.path()) else {
        return;
    };
    let b = Volume::mount(temp.path(), "mnt_b", None).unwrap();
    let path = a.root.join("item");
    let target = a.root.join("new");
    let folder = a.root.join("empty");
    let other = b.root.join("item");
    let mut bytes = vec![42; 65536 * 9 + 1];

    a.deny(Some(Create));
    assert!(fs::write(&path, b"denied").is_err());
    assert!(fs::create_dir(&folder).is_err());
    fs::write(&other, b"other").unwrap();
    a.deny(None);
    fs::write(&path, &bytes).unwrap();
    fs::create_dir(&folder).unwrap();
    let mut handle = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    a.deny(Some(Write));
    assert!(handle.set_len(0).is_err());
    assert!(handle.write_all(b"denied").is_err());
    a.deny(None);
    handle.set_len(65537).unwrap();
    handle.set_len(bytes.len() as u64).unwrap();
    bytes[65537..].fill(0);
    handle.sync_all().unwrap();
    drop(handle);
    assert_eq!(fs::read(&path).unwrap(), bytes);
    a.deny(Some(Rename));
    assert!(fs::rename(&path, &target).is_err());
    fs::write(&target, b"keep").unwrap();
    a.deny(Some(Delete));
    assert!(fs::rename(&path, &target).is_err());
    assert_eq!(fs::read(&target).unwrap(), b"keep");
    assert!(fs::remove_file(&path).is_err());
    assert!(fs::remove_dir(&folder).is_err());
    a.deny(None);
    fs::remove_dir(&folder).unwrap();
    fs::rename(&path, &target).unwrap();
    fs::rename(&target, &path).unwrap();
    fs::rename(&path, &target).unwrap();
    fs::write(&path, b"temporary").unwrap();
    fs::remove_file(&path).unwrap();
    let new_secret = "a fresh test passphrase";
    a.saver
        .change_secret(&a.key, VaultKey::from_new_passphrase(new_secret).unwrap())
        .unwrap();
    let storage = a.storage.clone();
    let old = a.key.clone();
    a.finish();
    assert_eq!(fs::read(&other).unwrap(), b"other");
    assert!(load_mbx2(&storage, &old).is_err());
    let a = Volume::mount(temp.path(), "mnt_a", Some(new_secret.into())).unwrap();
    assert_eq!(fs::read(&target).unwrap(), bytes);
    a.finish();
    b.finish();
}

#[cfg(target_os = "linux")]
#[test]
fn live_repeat_reads_require_same_parent_executable_and_file() {
    use std::process::Command;

    let temp = tempfile::tempdir().unwrap();
    let Some(volume) = first_volume(temp.path()) else {
        return;
    };
    let path = volume.root.join("hello.txt");
    let other = volume.root.join("other.txt");
    fs::write(&path, "hello").unwrap();
    fs::write(&other, "other").unwrap();
    let cat = |path: &Path| Command::new("cat").arg(path).output().unwrap();

    assert_eq!(cat(&path).stdout, b"hello");
    // Refuse new prompts without invalidating the existing 30-second grant.
    *volume.approvals.0.lock().unwrap() = Some(AccessOp::Read);
    assert_eq!(cat(&path).stdout, b"hello");
    assert!(!cat(&other).status.success());
    assert!(!Command::new("head")
        .arg(&path)
        .output()
        .unwrap()
        .status
        .success());
    assert!(!Command::new("sh")
        .args(["-c", r#"cat "$1"; exit $?"#, "sh"])
        .arg(&path)
        .output()
        .unwrap()
        .status
        .success());
    assert_eq!(cat(&path).stdout, b"hello");

    volume.deny(Some(AccessOp::Read));
    assert!(!cat(&path).status.success());
    volume.finish();
}

#[test]
fn live_expiry_on_open_file() {
    let temp = tempfile::tempdir().unwrap();
    let Some(volume) = first_volume(temp.path()) else {
        return;
    };
    let path = volume.root.join("open");
    fs::write(&path, b"retained").unwrap();
    volume
        .access
        .set_policy("test".into(), Duration::from_secs(1), true);
    let mut handle = fs::File::open(&path).unwrap();
    let mut buf = [0; 8];
    handle.read_exact(&mut buf).unwrap();
    *volume.approvals.0.lock().unwrap() = Some(AccessOp::Read);
    handle.rewind().unwrap();
    std::thread::sleep(Duration::from_millis(1100));
    assert!(handle.read_exact(&mut buf).is_err());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        volume.deny(None);
        fs::remove_file(&path).unwrap();
        assert_eq!(handle.metadata().unwrap().nlink(), 0);
        volume.saver.flush_now().unwrap();
        handle.rewind().unwrap();
        handle.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"retained");
    }
    drop(handle);
    volume.finish();
}

#[cfg(windows)]
#[test]
fn live_drive_letter_delete_on_close_and_cancelled_disposition() {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    use windows::Win32::{
        Foundation::HANDLE,
        Storage::FileSystem::{
            FileDispositionInfo, SetFileInformationByHandle, DELETE, FILE_DISPOSITION_INFO,
            FILE_FLAG_DELETE_ON_CLOSE,
        },
    };

    let temp = tempfile::tempdir().unwrap();
    if !check_prereqs().available && std::env::var_os("MANUALBOX_REQUIRE_LIVE_MOUNTS").is_none() {
        eprintln!("SKIPPED drive test: WinFsp unavailable");
        return;
    }
    let letter = list_available_drive_letters()
        .into_iter()
        .next()
        .expect("free drive letter");
    let root = PathBuf::from(format!(r"{letter}\"));
    let volume =
        Volume::mount_at(temp.path(), "drive", None, root, MountMode::DriveLetter).unwrap();
    let path = volume.root.join("item");
    fs::write(&path, b"keep").unwrap();
    let delete_on_close = || {
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_DELETE_ON_CLOSE.0)
            .open(&path)
    };
    volume.deny(Some(AccessOp::Delete));
    assert!(delete_on_close().is_err());
    let refused = volume.root.join("refused");
    assert!(fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE.0)
        .open(&refused)
        .is_err());
    assert!(!refused.exists());
    volume.deny(None);
    let handle = fs::OpenOptions::new()
        .access_mode(DELETE.0)
        .open(&path)
        .unwrap();
    for delete in [true, false] {
        let disposition = FILE_DISPOSITION_INFO { DeleteFile: delete };
        // The borrowed OS handle and disposition stay live for the call.
        unsafe {
            SetFileInformationByHandle(
                HANDLE(handle.as_raw_handle()),
                FileDispositionInfo,
                std::ptr::from_ref(&disposition).cast(),
                std::mem::size_of_val(&disposition) as u32,
            )
            .unwrap();
        }
    }
    drop(handle);
    assert_eq!(fs::read(&path).unwrap(), b"keep");
    drop(delete_on_close().unwrap());
    assert!(!path.exists());
    volume.finish();
}
