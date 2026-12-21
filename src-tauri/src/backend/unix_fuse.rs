use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use fuser::{
    BackgroundSession, Config, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags,
    Generation, INodeNo, LockOwner, Mode, MountOption, OpenFlags, Owner, RenameFlags, ReplyAttr,
    ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs,
    ReplyWrite, ReplyXattr, Request, SecurityContext, SessionACL, SetAttr, TimeOrNow, WriteFlags,
    XattrFlags,
};

use crate::access::AccessController;
use crate::backend::PrereqStatus;
use crate::saver::VaultSaver;
use crate::vfs::{AttrChanges, Node, NodeType, Timestamp, Vfs, VfsError};

const ATTR_TTL: Duration = Duration::from_secs(0);

pub struct UnixMountHandle {
    mount_path: PathBuf,
    mount_display: String,
    session: Option<BackgroundSession>,
}

impl UnixMountHandle {
    pub fn mount_display(&self) -> &str {
        &self.mount_display
    }

    pub fn unmount(mut self) -> Result<(), String> {
        if let Some(session) = self.session.take() {
            session.umount_and_join().map_err(|e| {
                format!(
                    "Could not unmount {}: {e}. Close any open terminals or file managers using this folder and try again.",
                    self.mount_path.display()
                )
            })?;
        }
        Ok(())
    }
}

pub fn check_prereqs() -> PrereqStatus {
    #[cfg(target_os = "linux")]
    {
        let dev_fuse = Path::new("/dev/fuse").exists();
        let has_helper = find_in_path("fusermount3") || find_in_path("fusermount");
        if dev_fuse && has_helper {
            PrereqStatus {
                available: true,
                backend_name: "Linux FUSE3".into(),
                message: "FUSE is available.".into(),
                install_url: None,
            }
        } else {
            PrereqStatus {
                available: false,
                backend_name: "Linux FUSE3".into(),
                message: "FUSE3 (fusermount3 / /dev/fuse) was not found. Install the fuse3 package (e.g. `sudo dnf install fuse3` or `sudo apt install fuse3`).".into(),
                install_url: Some("https://github.com/libfuse/libfuse".into()),
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        let macfuse = Path::new("/Library/Filesystems/macfuse.fs").exists();
        if macfuse {
            PrereqStatus {
                available: true,
                backend_name: "macFUSE".into(),
                message: "macFUSE is installed.".into(),
                install_url: None,
            }
        } else {
            PrereqStatus {
                available: false,
                backend_name: "macFUSE".into(),
                message: "macFUSE was not detected. Install macFUSE and allow its extension in System Settings → General → Login Items & Extensions.".into(),
                install_url: Some("https://macfuse.github.io/".into()),
            }
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        PrereqStatus {
            available: true,
            backend_name: "Unix FUSE".into(),
            message: "FUSE backend ready.".into(),
            install_url: None,
        }
    }
}

#[cfg(target_os = "linux")]
fn find_in_path(binary: &str) -> bool {
    let Some(paths) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&paths).any(|dir| dir.join(binary).is_file())
}

fn vfs_err_to_errno(err: VfsError) -> Errno {
    match err {
        VfsError::NotFound => Errno::ENOENT,
        VfsError::AlreadyExists => Errno::EEXIST,
        VfsError::NotDir => Errno::ENOTDIR,
        VfsError::IsDir => Errno::EISDIR,
        VfsError::NotEmpty => Errno::ENOTEMPTY,
        VfsError::InvalidArgument(_) => Errno::EINVAL,
        VfsError::Serialization(_) => Errno::EIO,
    }
}

fn node_type_to_fuse(nt: NodeType) -> FileType {
    match nt {
        NodeType::File => FileType::RegularFile,
        NodeType::Directory => FileType::Directory,
        NodeType::Symlink => FileType::Symlink,
    }
}

fn node_to_file_attr(node: &Node) -> FileAttr {
    let size = node.size();
    let blocks = size.div_ceil(512);
    FileAttr {
        ino: INodeNo(node.ino),
        size,
        blocks,
        atime: node.attr.atime.to_system_time(),
        mtime: node.attr.mtime.to_system_time(),
        ctime: node.attr.ctime.to_system_time(),
        crtime: node.attr.crtime.to_system_time(),
        kind: node_type_to_fuse(node.node_type()),
        perm: node.attr.mode,
        nlink: node.attr.nlink,
        uid: node.attr.uid,
        gid: node.attr.gid,
        rdev: 0,
        blksize: 4096,
        flags: 0,
    }
}

fn os_str_to_utf8(s: &OsStr) -> Result<&str, Errno> {
    s.to_str().ok_or(Errno::EINVAL)
}

pub struct ManualBoxFuseFs {
    vfs: Arc<RwLock<Vfs>>,
    saver: Arc<VaultSaver>,
    access: Arc<AccessController>,
    mount_path: PathBuf,
    next_fh: AtomicU64,
}

impl ManualBoxFuseFs {
    pub fn new(
        vfs: Arc<RwLock<Vfs>>,
        saver: Arc<VaultSaver>,
        access: Arc<AccessController>,
        mount_path: PathBuf,
    ) -> Self {
        Self {
            vfs,
            saver,
            access,
            mount_path,
            next_fh: AtomicU64::new(1025),
        }
    }

    fn alloc_fh(&self) -> FileHandle {
        FileHandle(self.next_fh.fetch_add(1, Ordering::Relaxed))
    }

    fn authorize_ino(&self, ino: u64, pid: u32) -> Result<(), Errno> {
        let display_path = {
            let vfs = self.vfs.read().unwrap();
            let node = vfs.get_node(ino).map_err(vfs_err_to_errno)?;
            if node.node_type() != NodeType::File {
                return Ok(());
            }
            vfs.display_path(ino, &self.mount_path)
                .unwrap_or_else(|| self.mount_path.to_string_lossy().to_string())
        };

        if self.access.authorize(ino, display_path, pid) {
            Ok(())
        } else {
            Err(Errno::EIO)
        }
    }
}

impl Filesystem for ManualBoxFuseFs {
    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let Ok(name) = os_str_to_utf8(name) else {
            reply.error(Errno::EINVAL);
            return;
        };
        let vfs = self.vfs.read().unwrap();
        match vfs.lookup(parent.0, name) {
            Ok(node) => reply.entry(&ATTR_TTL, &node_to_file_attr(node), Generation(0)),
            Err(e) => reply.error(vfs_err_to_errno(e)),
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        let vfs = self.vfs.read().unwrap();
        match vfs.get_node(ino.0) {
            Ok(node) => reply.attr(&ATTR_TTL, &node_to_file_attr(node)),
            Err(e) => reply.error(vfs_err_to_errno(e)),
        }
    }

    fn setattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        changes: SetAttr,
        _fh: Option<FileHandle>,
        _kill_suid_gid: bool,
        reply: ReplyAttr,
    ) {
        let now = SystemTime::now();
        let convert_time = |t: TimeOrNow| match t {
            TimeOrNow::SpecificTime(st) => Timestamp::from_system_time(st),
            TimeOrNow::Now => Timestamp::from_system_time(now),
        };
        let vfs_changes = AttrChanges {
            mode: changes.mode.map(|m| m.bits()),
            uid: changes.uid,
            gid: changes.gid,
            readonly: None,
            size: changes.size,
            atime: changes.atime.map(convert_time),
            mtime: changes.mtime.map(convert_time),
            ctime: changes.ctime.map(Timestamp::from_system_time),
            crtime: changes.crtime.map(Timestamp::from_system_time),
        };

        let result = {
            let mut vfs = self.vfs.write().unwrap();
            vfs.setattr(ino.0, vfs_changes)
        };
        match result {
            Ok(node) => {
                self.saver.notify_dirty();
                reply.attr(&ATTR_TTL, &node_to_file_attr(&node));
            }
            Err(e) => reply.error(vfs_err_to_errno(e)),
        }
    }

    fn readlink(&self, _req: &Request, ino: INodeNo, reply: ReplyData) {
        let vfs = self.vfs.read().unwrap();
        match vfs.readlink(ino.0) {
            Ok(target) => reply.data(target.as_bytes()),
            Err(e) => reply.error(vfs_err_to_errno(e)),
        }
    }

    fn mknod(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        kind: FileType,
        mode: Mode,
        _umask: Mode,
        _rdev: u32,
        owner: Owner,
        _security_contexts: &[SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        if kind != FileType::RegularFile {
            reply.error(Errno::EPERM);
            return;
        }
        let Ok(name) = os_str_to_utf8(name) else {
            reply.error(Errno::EINVAL);
            return;
        };
        let result = {
            let mut vfs = self.vfs.write().unwrap();
            vfs.create_file(parent.0, name, mode.bits(), owner.uid, owner.gid)
        };
        match result {
            Ok(node) => {
                self.saver.notify_dirty();
                reply.entry(&ATTR_TTL, &node_to_file_attr(&node), Generation(0));
            }
            Err(e) => reply.error(vfs_err_to_errno(e)),
        }
    }

    fn mkdir(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: Mode,
        _umask: Mode,
        owner: Owner,
        _security_contexts: &[SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        let Ok(name) = os_str_to_utf8(name) else {
            reply.error(Errno::EINVAL);
            return;
        };
        let result = {
            let mut vfs = self.vfs.write().unwrap();
            vfs.mkdir(parent.0, name, mode.bits(), owner.uid, owner.gid)
        };
        match result {
            Ok(node) => {
                self.saver.notify_dirty();
                reply.entry(&ATTR_TTL, &node_to_file_attr(&node), Generation(0));
            }
            Err(e) => reply.error(vfs_err_to_errno(e)),
        }
    }

    fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let Ok(name) = os_str_to_utf8(name) else {
            reply.error(Errno::EINVAL);
            return;
        };
        let result = {
            let mut vfs = self.vfs.write().unwrap();
            vfs.unlink(parent.0, name)
        };
        match result {
            Ok(()) => {
                self.saver.notify_dirty();
                reply.ok();
            }
            Err(e) => reply.error(vfs_err_to_errno(e)),
        }
    }

    fn rmdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let Ok(name) = os_str_to_utf8(name) else {
            reply.error(Errno::EINVAL);
            return;
        };
        let result = {
            let mut vfs = self.vfs.write().unwrap();
            vfs.rmdir(parent.0, name)
        };
        match result {
            Ok(()) => {
                self.saver.notify_dirty();
                reply.ok();
            }
            Err(e) => reply.error(vfs_err_to_errno(e)),
        }
    }

    fn symlink(
        &self,
        _req: &Request,
        parent: INodeNo,
        link_name: &OsStr,
        target: &Path,
        owner: Owner,
        _security_contexts: &[SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        let Ok(name) = os_str_to_utf8(link_name) else {
            reply.error(Errno::EINVAL);
            return;
        };
        let target_str = target.to_string_lossy().to_string();
        let result = {
            let mut vfs = self.vfs.write().unwrap();
            vfs.symlink(parent.0, name, target_str, owner.uid, owner.gid)
        };
        match result {
            Ok(node) => {
                self.saver.notify_dirty();
                reply.entry(&ATTR_TTL, &node_to_file_attr(&node), Generation(0));
            }
            Err(e) => reply.error(vfs_err_to_errno(e)),
        }
    }

    fn rename(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        flags: RenameFlags,
        _owner: Option<Owner>,
        reply: ReplyEmpty,
    ) {
        let (Ok(name), Ok(newname)) = (os_str_to_utf8(name), os_str_to_utf8(newname)) else {
            reply.error(Errno::EINVAL);
            return;
        };

        #[cfg(target_os = "linux")]
        let replace = !flags.contains(RenameFlags::RENAME_NOREPLACE);
        #[cfg(target_os = "macos")]
        let replace = !flags.contains(RenameFlags::RENAME_EXCL);
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let replace = {
            let _ = flags;
            true
        };

        let result = {
            let mut vfs = self.vfs.write().unwrap();
            vfs.rename(parent.0, name, newparent.0, newname, replace)
        };
        match result {
            Ok(()) => {
                self.saver.notify_dirty();
                reply.ok();
            }
            Err(e) => reply.error(vfs_err_to_errno(e)),
        }
    }

    fn open(
        &self,
        req: &Request,
        ino: INodeNo,
        _flags: OpenFlags,
        _kill_suid_gid: bool,
        reply: ReplyOpen,
    ) {
        {
            let vfs = self.vfs.read().unwrap();
            if let Err(e) = vfs.get_node(ino.0) {
                reply.error(vfs_err_to_errno(e));
                return;
            }
        }

        // On macOS, also authorize on open() because Finder/macOS may cache aggressively.
        #[cfg(target_os = "macos")]
        if let Err(errno) = self.authorize_ino(ino.0, req.pid()) {
            reply.error(errno);
            return;
        }
        #[cfg(not(target_os = "macos"))]
        let _ = req;

        let fh = self.alloc_fh();
        // FOPEN_DIRECT_IO disables kernel page cache so reads always reach ManualBox.
        reply.opened(fh, FopenFlags::FOPEN_DIRECT_IO);
    }

    fn create(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: Mode,
        _umask: Mode,
        _flags: OpenFlags,
        _kill_suid_gid: bool,
        owner: Owner,
        _security_contexts: &[SecurityContext<'_>],
        reply: ReplyCreate,
    ) {
        let Ok(name) = os_str_to_utf8(name) else {
            reply.error(Errno::EINVAL);
            return;
        };
        let result = {
            let mut vfs = self.vfs.write().unwrap();
            vfs.create_file(parent.0, name, mode.bits(), owner.uid, owner.gid)
        };
        match result {
            Ok(node) => {
                self.saver.notify_dirty();
                let fh = self.alloc_fh();
                reply.created(
                    &ATTR_TTL,
                    &node_to_file_attr(&node),
                    Generation(0),
                    fh,
                    FopenFlags::FOPEN_DIRECT_IO,
                );
            }
            Err(e) => reply.error(vfs_err_to_errno(e)),
        }
    }

    fn read(
        &self,
        req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
        if let Err(errno) = self.authorize_ino(ino.0, req.pid()) {
            reply.error(errno);
            return;
        }

        let vfs = self.vfs.read().unwrap();
        match vfs.read(ino.0, offset, size as usize) {
            Ok(bytes) => reply.data(&bytes),
            Err(e) => reply.error(vfs_err_to_errno(e)),
        }
    }

    fn write(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        let result = {
            let mut vfs = self.vfs.write().unwrap();
            vfs.write(ino.0, offset, data)
        };
        match result {
            Ok(written) => {
                self.saver.notify_dirty();
                reply.written(written as u32);
            }
            Err(e) => reply.error(vfs_err_to_errno(e)),
        }
    }

    fn flush(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _lock_owner: LockOwner,
        reply: ReplyEmpty,
    ) {
        reply.ok();
    }

    fn fsync(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        match self.saver.flush_now() {
            Ok(_) => reply.ok(),
            Err(_) => reply.error(Errno::EIO),
        }
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let entries = {
            let vfs = self.vfs.read().unwrap();
            let parent_ino = match vfs.get_node(ino.0) {
                Ok(Node {
                    kind: crate::vfs::NodeKind::Directory { parent, .. },
                    ..
                }) => *parent,
                Ok(_) => {
                    reply.error(Errno::ENOTDIR);
                    return;
                }
                Err(e) => {
                    reply.error(vfs_err_to_errno(e));
                    return;
                }
            };
            let mut list = vec![
                (ino.0, FileType::Directory, ".".to_string()),
                (parent_ino, FileType::Directory, "..".to_string()),
            ];
            match vfs.readdir(ino.0) {
                Ok(children) => {
                    for entry in children {
                        list.push((entry.ino, node_type_to_fuse(entry.node_type), entry.name));
                    }
                }
                Err(e) => {
                    reply.error(vfs_err_to_errno(e));
                    return;
                }
            }
            list
        };

        for (idx, (child_ino, kind, name)) in entries.into_iter().enumerate().skip(offset as usize) {
            if reply.add(INodeNo(child_ino), (idx + 1) as u64, kind, &name) {
                break;
            }
        }
        reply.ok();
    }

    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"));
        if let Ok(c_path) = std::ffi::CString::new(home.to_string_lossy().as_bytes()) {
            let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
            let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut st) };
            if rc == 0 {
                reply.statfs(
                    st.f_blocks as u64,
                    st.f_bfree as u64,
                    st.f_bavail as u64,
                    st.f_files as u64,
                    st.f_ffree as u64,
                    st.f_bsize as u32,
                    st.f_namemax as u32,
                    st.f_frsize as u32,
                );
                return;
            }
        }
        reply.statfs(1_048_576, 1_048_576, 1_048_576, 100_000, 100_000, 4096, 255, 4096);
    }

    fn setxattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        name: &OsStr,
        value: &[u8],
        _flags: XattrFlags,
        _position: u32,
        _kill_sgid: bool,
        reply: ReplyEmpty,
    ) {
        let Ok(name) = os_str_to_utf8(name) else {
            reply.error(Errno::EINVAL);
            return;
        };
        let result = {
            let mut vfs = self.vfs.write().unwrap();
            vfs.setxattr(ino.0, name.to_string(), value.to_vec())
        };
        match result {
            Ok(()) => {
                self.saver.notify_dirty();
                reply.ok();
            }
            Err(e) => reply.error(vfs_err_to_errno(e)),
        }
    }

    fn getxattr(&self, _req: &Request, ino: INodeNo, name: &OsStr, size: u32, reply: ReplyXattr) {
        let Ok(name) = os_str_to_utf8(name) else {
            reply.error(Errno::EINVAL);
            return;
        };
        let vfs = self.vfs.read().unwrap();
        match vfs.getxattr(ino.0, name) {
            Ok(Some(val)) => {
                if size == 0 {
                    reply.size(val.len() as u32);
                } else if (size as usize) < val.len() {
                    reply.error(Errno::ERANGE);
                } else {
                    reply.data(val);
                }
            }
            Ok(None) => {
                #[cfg(target_os = "macos")]
                reply.error(Errno::from_i32(libc::ENOATTR));
                #[cfg(not(target_os = "macos"))]
                reply.error(Errno::ENODATA);
            }
            Err(e) => reply.error(vfs_err_to_errno(e)),
        }
    }

    fn listxattr(&self, _req: &Request, ino: INodeNo, size: u32, reply: ReplyXattr) {
        let vfs = self.vfs.read().unwrap();
        match vfs.listxattr(ino.0) {
            Ok(keys) => {
                let mut buf = Vec::new();
                for k in keys {
                    buf.extend_from_slice(k.as_bytes());
                    buf.push(0);
                }
                if size == 0 {
                    reply.size(buf.len() as u32);
                } else if (size as usize) < buf.len() {
                    reply.error(Errno::ERANGE);
                } else {
                    reply.data(&buf);
                }
            }
            Err(e) => reply.error(vfs_err_to_errno(e)),
        }
    }

    fn removexattr(&self, _req: &Request, ino: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let Ok(name) = os_str_to_utf8(name) else {
            reply.error(Errno::EINVAL);
            return;
        };
        let result = {
            let mut vfs = self.vfs.write().unwrap();
            vfs.removexattr(ino.0, name)
        };
        match result {
            Ok(true) => {
                self.saver.notify_dirty();
                reply.ok();
            }
            Ok(false) => {
                #[cfg(target_os = "macos")]
                reply.error(Errno::from_i32(libc::ENOATTR));
                #[cfg(not(target_os = "macos"))]
                reply.error(Errno::ENODATA);
            }
            Err(e) => reply.error(vfs_err_to_errno(e)),
        }
    }
}

pub fn mount_unix(
    mount_path: PathBuf,
    vfs: Arc<RwLock<Vfs>>,
    saver: Arc<VaultSaver>,
    access: Arc<AccessController>,
) -> Result<UnixMountHandle, String> {
    if !mount_path.exists() {
        return Err(format!(
            "Mount path '{}' does not exist.",
            mount_path.display()
        ));
    }
    if !mount_path.is_dir() {
        return Err(format!(
            "Mount path '{}' is not a directory.",
            mount_path.display()
        ));
    }
    let mut entries = fs::read_dir(&mount_path)
        .map_err(|e| format!("Cannot inspect mount path '{}': {e}", mount_path.display()))?;
    if entries.next().is_some() {
        return Err(format!(
            "Mount path '{}' is not empty. Please select an empty directory.",
            mount_path.display()
        ));
    }

    let mut config = Config::default();
    config.mount_options = vec![MountOption::FSName("manualbox".into()), MountOption::RW];
    config.n_threads = Some(4);
    #[cfg(target_os = "macos")]
    {
        config.acl = SessionACL::All;
    }
    #[cfg(not(target_os = "macos"))]
    {
        config.acl = SessionACL::Owner;
    }

    let fs_impl = ManualBoxFuseFs::new(vfs, saver, access, mount_path.clone());
    let session = fuser::spawn_mount(fs_impl, &mount_path, &config)
        .map_err(|e| format!("Failed to mount FUSE filesystem at '{}': {e}", mount_path.display()))?;

    let mount_display = mount_path.to_string_lossy().to_string();
    Ok(UnixMountHandle {
        mount_path,
        mount_display,
        session: Some(session),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::{AccessPrompter, PromptRequest};
    use crate::crypto::{generate_raw_key, VaultKey};
    use std::sync::atomic::AtomicBool;

    struct StaticPrompter(Arc<AtomicBool>);
    impl AccessPrompter for StaticPrompter {
        fn request_approval(&self, _req: PromptRequest) -> bool {
            self.0.load(Ordering::SeqCst)
        }
    }

    #[test]
    fn fuse_mount_read_write_allow_and_deny() {
        // Only run live FUSE test if /dev/fuse + fusermount3 are accessible in this environment.
        if !check_prereqs().available {
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let mount_dir = dir.path().join("mnt");
        fs::create_dir(&mount_dir).unwrap();
        let vault_file = dir.path().join(".manualbox");

        let raw_key = generate_raw_key();
        let vk = VaultKey::from_raw_key_str(&raw_key).unwrap();
        let (uid, gid) = crate::backend::current_uid_gid();
        let vfs = Arc::new(RwLock::new(Vfs::new(uid, gid, false)));
        let saver = VaultSaver::start(Arc::clone(&vfs), vk, vault_file.clone(), 0, None);

        let allow_flag = Arc::new(AtomicBool::new(true));
        let prompter = Arc::new(StaticPrompter(Arc::clone(&allow_flag)));
        let access = Arc::new(AccessController::new(
            Duration::from_millis(100),
            prompter,
            None,
        ));

        let handle = match mount_unix(
            mount_dir.clone(),
            Arc::clone(&vfs),
            Arc::clone(&saver),
            Arc::clone(&access),
        ) {
            Ok(h) => h,
            Err(e) => {
                // In restricted containers /dev/fuse may exist without CAP_SYS_ADMIN / fusermount permission
                eprintln!("Skipping live FUSE integration test: {e}");
                saver.shutdown().unwrap();
                return;
            }
        };

        // Write and read while allowed
        let secret_file = mount_dir.join("hello.txt");
        fs::write(&secret_file, b"classified").unwrap();
        assert_eq!(fs::read(&secret_file).unwrap(), b"classified");

        // Switch prompter to deny and wait for short TTL to expire
        allow_flag.store(false, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(150));
        assert!(fs::read(&secret_file).is_err());

        // Cleanup & verify persistence
        handle.unmount().unwrap();
        saver.shutdown().unwrap();

        let disk = fs::read(&vault_file).unwrap();
        let (_, plain) = VaultKey::decrypt_and_unlock(&disk, &raw_key).unwrap();
        let restored = Vfs::from_snapshot_bytes(&plain, false).unwrap();
        let node = restored.lookup_path("/hello.txt").unwrap();
        assert_eq!(restored.read(node.ino, 0, 64).unwrap(), b"classified");
    }
}
