//! WinFsp callbacks. Capture a verified opener where WinFsp supplies the
//! request PID and retain it with the inode. See ADR 0007 for attribution
//! limits and the split between delete authorization and cleanup.

#![cfg(windows)]

use std::ffi::c_void;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use widestring::U16CStr;
use windows::Wdk::Storage::FileSystem::{
    FILE_DELETE_ON_CLOSE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE,
};
use windows::Win32::Foundation::{
    STATUS_ACCESS_DENIED, STATUS_CANNOT_DELETE, STATUS_DIRECTORY_NOT_EMPTY, STATUS_DISK_FULL,
    STATUS_END_OF_FILE, STATUS_FILE_IS_A_DIRECTORY, STATUS_INVALID_PARAMETER,
    STATUS_IO_DEVICE_ERROR, STATUS_NOT_A_DIRECTORY, STATUS_OBJECT_NAME_COLLISION,
    STATUS_OBJECT_NAME_NOT_FOUND,
};
use windows::Win32::Storage::FileSystem::{
    GetLogicalDrives, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY,
};
use winfsp::filesystem::{
    DirBuffer, DirInfo, DirMarker, FileInfo, FileSecurity, FileSystemContext, OpenFileInfo,
    VolumeInfo, WideNameInfo,
};
use winfsp::host::{FileSystemHost, VolumeParams};
use winfsp::{FspError, Result as FspResult};
use winfsp_sys::{FILE_ACCESS_RIGHTS, FILE_FLAGS_AND_ATTRIBUTES};

use super::operations::{caller, Error, Operations};
use crate::access::{AccessController, AccessOp, Entry, Policy};
use crate::backend::{MountMode, PrereqStatus};
use crate::process::ProcessInfo;
use crate::saver::VaultSaver;
use crate::vfs::{AttrChanges, Node, NodeType, Timestamp, Vfs, VfsError, ROOT_INO};

pub struct WindowsMountHandle {
    mount_display: String,
    host: Option<FileSystemHost<ManualBoxWinFsp>>,
    recreate_empty_dir: Option<PathBuf>,
}

impl WindowsMountHandle {
    pub fn mount_display(&self) -> &str {
        &self.mount_display
    }

    pub fn unmount(mut self) -> Result<(), String> {
        if let Some(mut host) = self.host.take() {
            host.unmount();
            host.stop();
            drop(host);
        }
        if let Some(dir) = self.recreate_empty_dir.take() {
            let _ = fs::create_dir(&dir);
        }
        Ok(())
    }
}

pub fn check_prereqs() -> PrereqStatus {
    match winfsp::winfsp_init() {
        Ok(_) => PrereqStatus {
            available: true,
            backend_name: "WinFsp".into(),
            message: "WinFsp is installed and ready.".into(),
            install_url: None,
        },
        Err(_) => PrereqStatus {
            available: false,
            backend_name: "WinFsp".into(),
            message: "WinFsp was not detected. Install WinFsp (x64 or ARM64) to mount encrypted drives on Windows.".into(),
            install_url: Some("https://winfsp.dev/rel/".into()),
        },
    }
}

pub fn list_available_drive_letters() -> Vec<String> {
    let mask = unsafe { GetLogicalDrives() };
    let mut free = Vec::new();
    // Prefer M..Z first, then D..L
    for letter in ('M'..='Z').chain('D'..='L') {
        let bit = 1u32 << ((letter as u8) - b'A');
        if (mask & bit) == 0 {
            free.push(format!("{letter}:"));
        }
    }
    free
}

fn op_error(err: Error) -> FspError {
    match err {
        Error::Denied => STATUS_ACCESS_DENIED.into(),
        Error::Vfs(err) => vfs_err_to_fsp(err),
    }
}

fn vfs_err_to_fsp(err: VfsError) -> FspError {
    match err {
        VfsError::NotFound => STATUS_OBJECT_NAME_NOT_FOUND.into(),
        VfsError::AlreadyExists => STATUS_OBJECT_NAME_COLLISION.into(),
        VfsError::NotDir => STATUS_NOT_A_DIRECTORY.into(),
        VfsError::IsDir => STATUS_FILE_IS_A_DIRECTORY.into(),
        VfsError::NotEmpty => STATUS_DIRECTORY_NOT_EMPTY.into(),
        VfsError::InvalidArgument(_) => STATUS_INVALID_PARAMETER.into(),
        VfsError::NoSpace => STATUS_DISK_FULL.into(),
        VfsError::Io(_) | VfsError::Serialization(_) => STATUS_IO_DEVICE_ERROR.into(),
    }
}

fn fill_file_info(node: &Node, info: &mut FileInfo) {
    let is_dir = node.node_type() == NodeType::Directory;
    let mut attrs = if is_dir {
        FILE_ATTRIBUTE_DIRECTORY.0
    } else {
        FILE_ATTRIBUTE_NORMAL.0
    };
    if node.attr.readonly {
        attrs |= FILE_ATTRIBUTE_READONLY.0;
    }

    let size = node.size();
    let alloc = size.div_ceil(4096).saturating_mul(4096);
    info.file_attributes = attrs;
    info.reparse_tag = 0;
    info.file_size = size;
    info.allocation_size = alloc;
    info.creation_time = node.attr.crtime.to_windows_filetime();
    info.last_access_time = node.attr.atime.to_windows_filetime();
    info.last_write_time = node.attr.mtime.to_windows_filetime();
    info.change_time = node.attr.ctime.to_windows_filetime();
    info.index_number = node.ino;
    info.hard_links = 0;
    info.ea_size = 0;
}

fn current_operation_pid() -> u32 {
    unsafe { winfsp_sys::FspFileSystemOperationProcessIdF() }
}

pub struct WinFspFileContext {
    ino: u64,
    // WinFsp cannot report a PID for most I/O callbacks. Duplicated
    // handles are attributed to the process which opened the file.
    opener: ProcessInfo,
    delete_on_close: AtomicBool,
    dir_buffer: DirBuffer,
}

pub struct ManualBoxWinFsp {
    ops: Operations,
}

impl ManualBoxWinFsp {
    fn new(
        vfs: Arc<RwLock<Vfs>>,
        saver: Arc<VaultSaver>,
        access: Arc<AccessController>,
        mount_root: PathBuf,
    ) -> Self {
        Self {
            ops: Operations::new(vfs, saver, access, mount_root),
        }
    }

    fn path_str(name: &U16CStr) -> FspResult<String> {
        name.to_string()
            .map_err(|_| FspError::from(STATUS_INVALID_PARAMETER))
    }

    fn entry(&self, path: &str) -> FspResult<Entry> {
        let (parent, name) = self
            .ops
            .vfs
            .read()
            .unwrap()
            .resolve_parent_and_name(path)
            .map_err(vfs_err_to_fsp)?;
        self.ops.entry(parent, &name).map_err(op_error)
    }

    fn file_access(
        &self,
        ctx: &WinFspFileContext,
        op: AccessOp,
    ) -> FspResult<std::sync::RwLockReadGuard<'_, Policy>> {
        let grant = self
            .ops
            .file_grant(ctx.ino, &ctx.opener, op)
            .map_err(op_error)?;
        self.ops.enter(&[grant]).map_err(op_error)
    }

    fn check_deletable(vfs: &Vfs, ino: u64) -> Result<(), VfsError> {
        if let crate::vfs::NodeKind::Directory { children, .. } = &vfs.get_node(ino)?.kind {
            if !children.is_empty() {
                return Err(VfsError::NotEmpty);
            }
        }
        Ok(())
    }
}

impl FileSystemContext for ManualBoxWinFsp {
    type FileContext = WinFspFileContext;

    fn get_security_by_name(
        &self,
        file_name: &U16CStr,
        _security_descriptor: Option<&mut [c_void]>,
        _reparse_point_resolver: impl FnOnce(&U16CStr) -> Option<FileSecurity>,
    ) -> FspResult<FileSecurity> {
        let path = Self::path_str(file_name)?;
        let vfs = self.ops.vfs.read().unwrap();
        let node = vfs.lookup_path(&path).map_err(vfs_err_to_fsp)?;
        let mut attrs = if node.node_type() == NodeType::Directory {
            FILE_ATTRIBUTE_DIRECTORY.0
        } else {
            FILE_ATTRIBUTE_NORMAL.0
        };
        if node.attr.readonly {
            attrs |= FILE_ATTRIBUTE_READONLY.0;
        }
        Ok(FileSecurity {
            reparse: false,
            sz_security_descriptor: 0,
            attributes: attrs,
        })
    }

    fn open(
        &self,
        file_name: &U16CStr,
        create_options: u32,
        _granted_access: FILE_ACCESS_RIGHTS,
        file_info: &mut OpenFileInfo,
    ) -> FspResult<Self::FileContext> {
        let path = Self::path_str(file_name)?;
        let opener = caller(current_operation_pid()).map_err(op_error)?;
        let delete = create_options & FILE_DELETE_ON_CLOSE.0 != 0;
        let open = |vfs: &mut Vfs| {
            let node = vfs.lookup_path(&path)?;
            let ino = node.ino;
            let is_dir = node.node_type() == NodeType::Directory;
            if (create_options & FILE_DIRECTORY_FILE.0) != 0 && !is_dir {
                return Err(VfsError::NotDir);
            }
            if (create_options & FILE_NON_DIRECTORY_FILE.0) != 0 && is_dir {
                return Err(VfsError::IsDir);
            }
            if delete {
                Self::check_deletable(vfs, ino)?;
            }
            fill_file_info(node, file_info.as_mut());
            vfs.retain_open(ino)?;
            Ok(ino)
        };
        // FILE_DELETE_ON_CLOSE bypasses SetDelete. Check before retaining
        // the handle, when we can still return a denial to the caller.
        let ino = if delete {
            let entry = self.entry(&path)?;
            self.ops.delete(&entry, &opener, open).map_err(op_error)?
        } else {
            let _permit = self.ops.enter(&[]).map_err(op_error)?;
            let mut open = open;
            open(&mut self.ops.vfs.write().unwrap()).map_err(vfs_err_to_fsp)?
        };
        Ok(WinFspFileContext {
            ino,
            opener,
            delete_on_close: AtomicBool::new(delete),
            dir_buffer: DirBuffer::new(),
        })
    }

    fn create(
        &self,
        file_name: &U16CStr,
        create_options: u32,
        _granted_access: FILE_ACCESS_RIGHTS,
        file_attributes: FILE_FLAGS_AND_ATTRIBUTES,
        _security_descriptor: Option<&[c_void]>,
        _allocation_size: u64,
        _extra_buffer: Option<&[u8]>,
        _extra_buffer_is_reparse_point: bool,
        file_info: &mut OpenFileInfo,
    ) -> FspResult<Self::FileContext> {
        let path = Self::path_str(file_name)?;
        let opener = caller(current_operation_pid()).map_err(op_error)?;
        let delete = create_options & FILE_DELETE_ON_CLOSE.0 != 0;
        let is_dir = create_options & FILE_DIRECTORY_FILE.0 != 0;
        let entry = self.entry(&path)?;
        let node = self
            .ops
            .create(&entry, &opener, true, delete, || {
                let created = if is_dir {
                    self.ops
                        .vfs
                        .write()
                        .unwrap()
                        .mkdir(entry.parent, &entry.name, 0o755, 0, 0)?
                } else {
                    self.ops
                        .saver
                        .create_file(entry.parent, &entry.name, 0o644, 0, 0)?
                };
                if file_attributes & FILE_ATTRIBUTE_READONLY.0 != 0 {
                    let node = self.ops.vfs.write().unwrap().setattr(
                        created.ino,
                        AttrChanges {
                            readonly: Some(true),
                            ..Default::default()
                        },
                    )?;
                    self.ops.saver.notify_dirty();
                    Ok(node)
                } else {
                    Ok(created)
                }
            })
            .map_err(op_error)?;
        fill_file_info(&node, file_info.as_mut());
        Ok(WinFspFileContext {
            ino: node.ino,
            opener,
            delete_on_close: AtomicBool::new(delete),
            dir_buffer: DirBuffer::new(),
        })
    }

    fn close(&self, context: Self::FileContext) {
        self.ops.release(context.ino);
    }

    fn cleanup(&self, context: &Self::FileContext, file_name: Option<&U16CStr>, flags: u32) {
        if flags & (winfsp_sys::FspCleanupDelete as u32) != 0
            && context.delete_on_close.swap(false, Ordering::SeqCst)
        {
            if let Some(path) = file_name.and_then(|name| Self::path_str(name).ok()) {
                self.ops.cleanup_delete(&path, context.ino);
            }
        }
    }

    fn flush(
        &self,
        context: Option<&Self::FileContext>,
        file_info: &mut FileInfo,
    ) -> FspResult<()> {
        self.ops
            .saver
            .flush_now()
            .map_err(|_| FspError::from(STATUS_IO_DEVICE_ERROR))?;
        if let Some(ctx) = context {
            let vfs = self.ops.vfs.read().unwrap();
            if let Ok(node) = vfs.get_node(ctx.ino) {
                fill_file_info(node, file_info);
            }
        }
        Ok(())
    }

    fn get_file_info(
        &self,
        context: &Self::FileContext,
        file_info: &mut FileInfo,
    ) -> FspResult<()> {
        let vfs = self.ops.vfs.read().unwrap();
        let node = vfs.get_node(context.ino).map_err(vfs_err_to_fsp)?;
        fill_file_info(node, file_info);
        Ok(())
    }

    fn get_security(
        &self,
        _context: &Self::FileContext,
        _security_descriptor: Option<&mut [c_void]>,
    ) -> FspResult<u64> {
        Ok(0)
    }

    fn overwrite(
        &self,
        context: &Self::FileContext,
        file_attributes: FILE_FLAGS_AND_ATTRIBUTES,
        replace_file_attributes: bool,
        _allocation_size: u64,
        _extra_buffer: Option<&[u8]>,
        file_info: &mut FileInfo,
    ) -> FspResult<()> {
        let _permit = self.file_access(context, AccessOp::Write)?;
        let read_only = file_attributes & FILE_ATTRIBUTE_READONLY.0 != 0;
        let readonly = (replace_file_attributes || read_only).then_some(read_only);
        let node = self
            .ops
            .saver
            .setattr(
                context.ino,
                AttrChanges {
                    size: Some(0),
                    readonly,
                    ..Default::default()
                },
            )
            .map_err(vfs_err_to_fsp)?;
        fill_file_info(&node, file_info);
        Ok(())
    }

    fn read(&self, context: &Self::FileContext, buffer: &mut [u8], offset: u64) -> FspResult<u32> {
        let _permit = self.file_access(context, AccessOp::Read)?;
        let data = self
            .ops
            .saver
            .read(context.ino, offset, buffer.len())
            .map_err(vfs_err_to_fsp)?;
        if data.is_empty() {
            return Err(STATUS_END_OF_FILE.into());
        }
        buffer[..data.len()].copy_from_slice(&data);
        Ok(data.len() as u32)
    }

    fn write(
        &self,
        context: &Self::FileContext,
        buffer: &[u8],
        offset: u64,
        write_to_eof: bool,
        constrained_io: bool,
        file_info: &mut FileInfo,
    ) -> FspResult<u32> {
        let _permit = self.file_access(context, AccessOp::Write)?;
        let written = if constrained_io && write_to_eof {
            0
        } else if constrained_io {
            self.ops
                .saver
                .write_constrained(context.ino, offset, buffer)
                .map_err(vfs_err_to_fsp)?
        } else {
            self.ops
                .saver
                .write(context.ino, (!write_to_eof).then_some(offset), buffer)
                .map_err(vfs_err_to_fsp)?
        };
        self.get_file_info(context, file_info)?;
        Ok(written as u32)
    }

    fn read_directory(
        &self,
        context: &Self::FileContext,
        _pattern: Option<&U16CStr>,
        marker: DirMarker,
        buffer: &mut [u8],
    ) -> FspResult<u32> {
        if let Ok(lock) = context.dir_buffer.acquire(marker.is_none(), None) {
            let vfs = self.ops.vfs.read().unwrap();
            let current = vfs.get_node(context.ino).map_err(vfs_err_to_fsp)?;
            let parent_ino = match &current.kind {
                crate::vfs::NodeKind::Directory { parent, .. } => *parent,
                _ => return Err(STATUS_NOT_A_DIRECTORY.into()),
            };

            if context.ino != ROOT_INO {
                let mut dot = DirInfo::<255>::new();
                fill_file_info(current, dot.file_info_mut());
                dot.set_name(".")?;
                lock.write(&mut dot)?;

                if let Ok(parent_node) = vfs.get_node(parent_ino) {
                    let mut dotdot = DirInfo::<255>::new();
                    fill_file_info(parent_node, dotdot.file_info_mut());
                    dotdot.set_name("..")?;
                    lock.write(&mut dotdot)?;
                }
            }

            let children = vfs.readdir(context.ino).map_err(vfs_err_to_fsp)?;
            for entry in children {
                if let Ok(child) = vfs.get_node(entry.ino) {
                    let mut info = DirInfo::<255>::new();
                    fill_file_info(child, info.file_info_mut());
                    info.set_name(&entry.name)?;
                    lock.write(&mut info)?;
                }
            }
        }
        Ok(context.dir_buffer.read(marker, buffer))
    }

    fn rename(
        &self,
        context: &Self::FileContext,
        file_name: &U16CStr,
        new_file_name: &U16CStr,
        replace_if_exists: bool,
    ) -> FspResult<()> {
        let from = self.entry(&Self::path_str(file_name)?)?;
        let to = self.entry(&Self::path_str(new_file_name)?)?;
        if from.ino != Some(context.ino) {
            return Err(STATUS_ACCESS_DENIED.into());
        }
        // When the destination is absent WinFsp may omit the request PID.
        let pid = current_operation_pid();
        let process = if pid == 0 {
            context.opener.clone()
        } else {
            caller(pid).map_err(op_error)?
        };
        self.ops
            .rename(&from, &to, replace_if_exists, &process)
            .map_err(op_error)
    }

    fn set_basic_info(
        &self,
        context: &Self::FileContext,
        file_attributes: u32,
        creation_time: u64,
        last_access_time: u64,
        last_write_time: u64,
        change_time: u64,
        file_info: &mut FileInfo,
    ) -> FspResult<()> {
        let _permit = self.ops.enter(&[]).map_err(op_error)?;
        let changes = AttrChanges {
            readonly: if file_attributes != u32::MAX && file_attributes != 0 {
                Some((file_attributes & FILE_ATTRIBUTE_READONLY.0) != 0)
            } else {
                None
            },
            crtime: (creation_time != 0).then(|| Timestamp::from_windows_filetime(creation_time)),
            atime: (last_access_time != 0)
                .then(|| Timestamp::from_windows_filetime(last_access_time)),
            mtime: (last_write_time != 0)
                .then(|| Timestamp::from_windows_filetime(last_write_time)),
            ctime: (change_time != 0).then(|| Timestamp::from_windows_filetime(change_time)),
            ..Default::default()
        };

        let node = {
            let mut vfs = self.ops.vfs.write().unwrap();
            vfs.setattr(context.ino, changes).map_err(vfs_err_to_fsp)?
        };
        self.ops.saver.notify_dirty();
        fill_file_info(&node, file_info);
        Ok(())
    }

    fn set_delete(
        &self,
        context: &Self::FileContext,
        file_name: &U16CStr,
        delete_file: bool,
    ) -> FspResult<()> {
        if !delete_file {
            context.delete_on_close.store(false, Ordering::SeqCst);
            return Ok(());
        }
        if context.ino == ROOT_INO {
            return Err(STATUS_CANNOT_DELETE.into());
        }
        let entry = self.entry(&Self::path_str(file_name)?)?;
        if entry.ino != Some(context.ino) {
            return Err(STATUS_CANNOT_DELETE.into());
        }
        self.ops
            .delete(&entry, &context.opener, |vfs| {
                Self::check_deletable(vfs, context.ino)?;
                context.delete_on_close.store(true, Ordering::SeqCst);
                Ok(())
            })
            .map_err(op_error)
    }

    fn set_file_size(
        &self,
        context: &Self::FileContext,
        new_size: u64,
        set_allocation_size: bool,
        file_info: &mut FileInfo,
    ) -> FspResult<()> {
        let _permit = self.file_access(context, AccessOp::Write)?;
        let node = if set_allocation_size {
            self.ops.saver.shrink_to(context.ino, new_size)
        } else {
            self.ops.saver.setattr(
                context.ino,
                AttrChanges {
                    size: Some(new_size),
                    ..Default::default()
                },
            )
        }
        .map_err(vfs_err_to_fsp)?;
        fill_file_info(&node, file_info);
        Ok(())
    }

    fn get_volume_info(&self, out_volume_info: &mut VolumeInfo) -> FspResult<()> {
        let (total, available) = crate::migration::disk_space(self.ops.saver.vault_dir())?;
        out_volume_info.total_size = total;
        out_volume_info.free_size = available;
        out_volume_info.set_volume_label("ManualBox");
        Ok(())
    }
}

pub fn mount_windows(
    mount_target: &str,
    mount_mode: MountMode,
    vfs: Arc<RwLock<Vfs>>,
    saver: Arc<VaultSaver>,
    access: Arc<AccessController>,
) -> Result<WindowsMountHandle, String> {
    winfsp::winfsp_init().map_err(|_| {
        "WinFsp is not installed. Please install WinFsp from https://winfsp.dev/rel/ and try again."
            .to_string()
    })?;

    let trimmed = mount_target.trim();
    let (normalized_target, mount_root, recreate_empty_dir) = match mount_mode {
        MountMode::DriveLetter => {
            let clean = trimmed.trim_end_matches(['\\', '/']).to_uppercase();
            let drive = if clean.len() == 1 && clean.chars().all(|c| c.is_ascii_alphabetic()) {
                format!("{clean}:")
            } else if clean.len() == 2
                && clean.as_bytes()[0].is_ascii_alphabetic()
                && clean.ends_with(':')
            {
                clean
            } else {
                return Err(format!(
                    "Invalid Windows drive letter '{mount_target}'. Use a format like 'M:'."
                ));
            };
            let root = PathBuf::from(format!("{drive}\\"));
            (drive, root, None)
        }
        MountMode::Directory => {
            if trimmed.is_empty() {
                return Err("Please select a mount folder path.".into());
            }
            let path = PathBuf::from(trimmed);
            let parent = path
                .parent()
                .ok_or_else(|| format!("Invalid folder path '{trimmed}'."))?;
            if !parent.is_dir() {
                return Err(format!(
                    "Parent directory '{}' does not exist.",
                    parent.display()
                ));
            }
            // WinFsp requires directory mount targets NOT to exist on disk when mounting.
            // If the user selected an existing *empty* directory, temporarily remove it
            // and recreate it on unmount.
            let mut recreate = None;
            if path.exists() {
                if !path.is_dir() {
                    return Err(format!("'{}' is not a directory.", path.display()));
                }
                let mut iter = fs::read_dir(&path)
                    .map_err(|e| format!("Cannot inspect '{}': {e}", path.display()))?;
                if iter.next().is_some() {
                    return Err(format!(
                        "Directory '{}' is not empty. Choose an empty or non-existent folder.",
                        path.display()
                    ));
                }
                fs::remove_dir(&path).map_err(|e| {
                    format!(
                        "Could not prepare empty mount folder '{}': {e}",
                        path.display()
                    )
                })?;
                recreate = Some(path.clone());
            }
            (trimmed.to_string(), path, recreate)
        }
    };

    let mut params = VolumeParams::new();
    params
        .sector_size(512)
        .sectors_per_allocation_unit(8)
        .max_component_length(255)
        .case_preserved_names(true)
        .case_sensitive_search(false)
        .unicode_on_disk(true)
        .file_info_timeout(0)
        .flush_and_purge_on_cleanup(true)
        .filesystem_name("ManualBox");

    let fs_ctx = ManualBoxWinFsp::new(vfs, saver, access, mount_root);
    let mut host = FileSystemHost::<ManualBoxWinFsp>::new(params, fs_ctx).map_err(|e| {
        if let Some(dir) = &recreate_empty_dir {
            let _ = fs::create_dir(dir);
        }
        format!("Failed to initialize WinFsp host: {e:?}")
    })?;

    if let Err(e) = host.mount(normalized_target.as_str()) {
        if let Some(dir) = recreate_empty_dir {
            let _ = fs::create_dir(&dir);
        }
        return Err(format!("Failed to mount at '{normalized_target}': {e:?}"));
    }

    if let Err(e) = host.start() {
        host.unmount();
        if let Some(dir) = recreate_empty_dir {
            let _ = fs::create_dir(&dir);
        }
        return Err(format!(
            "Failed to start WinFsp dispatcher for '{normalized_target}': {e:?}"
        ));
    }

    Ok(WindowsMountHandle {
        mount_display: normalized_target,
        host: Some(host),
        recreate_empty_dir,
    })
}
