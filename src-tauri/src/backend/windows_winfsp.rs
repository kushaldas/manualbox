#![cfg(windows)]

use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use widestring::U16CStr;
use windows::Win32::Foundation::{
    STATUS_ACCESS_DENIED, STATUS_CANNOT_DELETE, STATUS_DIRECTORY_NOT_EMPTY,
    STATUS_END_OF_FILE, STATUS_FILE_IS_A_DIRECTORY, STATUS_INVALID_PARAMETER,
    STATUS_NOT_A_DIRECTORY, STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_NOT_FOUND,
};
use windows::Win32::Storage::FileSystem::{
    GetLogicalDrives, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY,
    FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE,
};
use winfsp::filesystem::{
    DirBuffer, DirInfo, DirMarker, FileInfo, FileSecurity, FileSystemContext, OpenFileInfo,
    VolumeInfo, WideNameInfo,
};
use winfsp::host::{FileSystemHost, VolumeParams};
use winfsp::{FspError, Result as FspResult};
use winfsp_sys::{FILE_ACCESS_RIGHTS, FILE_FLAGS_AND_ATTRIBUTES};

use crate::access::AccessController;
use crate::backend::{MountMode, PrereqStatus};
use crate::saver::VaultSaver;
use crate::vfs::{AttrChanges, Node, NodeType, Timestamp, Vfs, VfsError, ROOT_INO};

const FSP_CLEANUP_DELETE: u32 = 0x01;
const FSP_CLEANUP_SET_ALLOCATION_SIZE: u32 = 0x02;
const FSP_CLEANUP_SET_ARCHIVE_BIT: u32 = 0x10;
const FSP_CLEANUP_SET_LAST_ACCESS_TIME: u32 = 0x20;
const FSP_CLEANUP_SET_LAST_WRITE_TIME: u32 = 0x40;
const FSP_CLEANUP_SET_CHANGE_TIME: u32 = 0x80;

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

fn vfs_err_to_fsp(err: VfsError) -> FspError {
    match err {
        VfsError::NotFound => STATUS_OBJECT_NAME_NOT_FOUND.into(),
        VfsError::AlreadyExists => STATUS_OBJECT_NAME_COLLISION.into(),
        VfsError::NotDir => STATUS_NOT_A_DIRECTORY.into(),
        VfsError::IsDir => STATUS_FILE_IS_A_DIRECTORY.into(),
        VfsError::NotEmpty => STATUS_DIRECTORY_NOT_EMPTY.into(),
        VfsError::InvalidArgument(_) => STATUS_INVALID_PARAMETER.into(),
        VfsError::Serialization(_) => STATUS_ACCESS_DENIED.into(),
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
    let alloc = if size == 0 {
        0
    } else {
        ((size + 4095) / 4096) * 4096
    };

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
    is_dir: bool,
    opener_pid: u32,
    delete_on_close: AtomicBool,
    dir_buffer: DirBuffer,
}

pub struct ManualBoxWinFsp {
    vfs: Arc<RwLock<Vfs>>,
    saver: Arc<VaultSaver>,
    access: Arc<AccessController>,
    mount_root: PathBuf,
}

impl ManualBoxWinFsp {
    fn new(
        vfs: Arc<RwLock<Vfs>>,
        saver: Arc<VaultSaver>,
        access: Arc<AccessController>,
        mount_root: PathBuf,
    ) -> Self {
        Self {
            vfs,
            saver,
            access,
            mount_root,
        }
    }

    fn path_str(name: &U16CStr) -> FspResult<String> {
        name.to_string()
            .map_err(|_| FspError::from(STATUS_INVALID_PARAMETER))
    }

    fn authorize_read(&self, context: &WinFspFileContext) -> FspResult<()> {
        if context.is_dir {
            return Ok(());
        }
        let display_path = {
            let vfs = self.vfs.read().unwrap();
            vfs.display_path(context.ino, &self.mount_root)
                .unwrap_or_else(|| self.mount_root.to_string_lossy().to_string())
        };
        if self.access.authorize(context.ino, display_path, context.opener_pid) {
            Ok(())
        } else {
            Err(STATUS_ACCESS_DENIED.into())
        }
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
        let vfs = self.vfs.read().unwrap();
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
        let opener_pid = current_operation_pid();
        let vfs = self.vfs.read().unwrap();
        let node = vfs.lookup_path(&path).map_err(vfs_err_to_fsp)?;
        let is_dir = node.node_type() == NodeType::Directory;

        if (create_options & FILE_DIRECTORY_FILE.0) != 0 && !is_dir {
            return Err(STATUS_NOT_A_DIRECTORY.into());
        }
        if (create_options & FILE_NON_DIRECTORY_FILE.0) != 0 && is_dir {
            return Err(STATUS_FILE_IS_A_DIRECTORY.into());
        }

        fill_file_info(node, file_info.as_mut());
        Ok(WinFspFileContext {
            ino: node.ino,
            is_dir,
            opener_pid,
            delete_on_close: AtomicBool::new(false),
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
        let opener_pid = current_operation_pid();
        let is_dir = (create_options & FILE_DIRECTORY_FILE.0) != 0;

        let node = {
            let mut vfs = self.vfs.write().unwrap();
            let (parent, leaf) = vfs.resolve_parent_and_name(&path).map_err(vfs_err_to_fsp)?;
            let mut created = if is_dir {
                vfs.mkdir(parent, &leaf, 0o755, 0, 0)
            } else {
                vfs.create_file(parent, &leaf, 0o644, 0, 0)
            }
            .map_err(vfs_err_to_fsp)?;

            if (file_attributes & FILE_ATTRIBUTE_READONLY.0) != 0 {
                created = vfs
                    .setattr(
                        created.ino,
                        AttrChanges {
                            readonly: Some(true),
                            ..Default::default()
                        },
                    )
                    .map_err(vfs_err_to_fsp)?;
            }
            created
        };

        self.saver.notify_dirty();
        fill_file_info(&node, file_info.as_mut());
        Ok(WinFspFileContext {
            ino: node.ino,
            is_dir,
            opener_pid,
            delete_on_close: AtomicBool::new(false),
            dir_buffer: DirBuffer::new(),
        })
    }

    fn close(&self, _context: Self::FileContext) {}

    fn cleanup(&self, context: &Self::FileContext, file_name: Option<&U16CStr>, flags: u32) {
        if (flags & FSP_CLEANUP_DELETE) != 0 || context.delete_on_close.load(Ordering::SeqCst) {
            if let Some(name) = file_name {
                if let Ok(path) = Self::path_str(name) {
                    let mut vfs = self.vfs.write().unwrap();
                    if let Ok((parent, leaf)) = vfs.resolve_parent_and_name(&path) {
                        if vfs.remove_any(parent, &leaf).is_ok() {
                            drop(vfs);
                            self.saver.notify_dirty();
                            return;
                        }
                    }
                }
            }
        }
        if (flags
            & (FSP_CLEANUP_SET_ALLOCATION_SIZE
                | FSP_CLEANUP_SET_ARCHIVE_BIT
                | FSP_CLEANUP_SET_LAST_ACCESS_TIME
                | FSP_CLEANUP_SET_LAST_WRITE_TIME
                | FSP_CLEANUP_SET_CHANGE_TIME))
            != 0
        {
            self.saver.notify_dirty();
        }
    }

    fn flush(
        &self,
        context: Option<&Self::FileContext>,
        file_info: &mut FileInfo,
    ) -> FspResult<()> {
        let _ = self.saver.flush_now();
        if let Some(ctx) = context {
            let vfs = self.vfs.read().unwrap();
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
        let vfs = self.vfs.read().unwrap();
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
        let node = {
            let mut vfs = self.vfs.write().unwrap();
            vfs.truncate(context.ino, 0).map_err(vfs_err_to_fsp)?;
            let readonly = if replace_file_attributes {
                Some((file_attributes & FILE_ATTRIBUTE_READONLY.0) != 0)
            } else if (file_attributes & FILE_ATTRIBUTE_READONLY.0) != 0 {
                Some(true)
            } else {
                None
            };
            vfs.setattr(
                context.ino,
                AttrChanges {
                    readonly,
                    ..Default::default()
                },
            )
            .map_err(vfs_err_to_fsp)?
        };
        self.saver.notify_dirty();
        fill_file_info(&node, file_info);
        Ok(())
    }

    fn read(
        &self,
        context: &Self::FileContext,
        buffer: &mut [u8],
        offset: u64,
    ) -> FspResult<u32> {
        self.authorize_read(context)?;

        let data = {
            let vfs = self.vfs.read().unwrap();
            vfs.read(context.ino, offset, buffer.len())
                .map_err(vfs_err_to_fsp)?
        };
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
        let (written, node) = {
            let mut vfs = self.vfs.write().unwrap();
            let current_size = vfs.get_node(context.ino).map_err(vfs_err_to_fsp)?.size();
            let effective_offset = if write_to_eof { current_size } else { offset };
            let slice = if constrained_io {
                if effective_offset >= current_size {
                    let node = vfs.get_node(context.ino).map_err(vfs_err_to_fsp)?.clone();
                    fill_file_info(&node, file_info);
                    return Ok(0);
                }
                let max_len = (current_size - effective_offset) as usize;
                &buffer[..buffer.len().min(max_len)]
            } else {
                buffer
            };
            let n = vfs
                .write(context.ino, effective_offset, slice)
                .map_err(vfs_err_to_fsp)?;
            let node = vfs.get_node(context.ino).map_err(vfs_err_to_fsp)?.clone();
            (n, node)
        };
        self.saver.notify_dirty();
        fill_file_info(&node, file_info);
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
            let vfs = self.vfs.read().unwrap();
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
        _context: &Self::FileContext,
        file_name: &U16CStr,
        new_file_name: &U16CStr,
        replace_if_exists: bool,
    ) -> FspResult<()> {
        let old_path = Self::path_str(file_name)?;
        let new_path = Self::path_str(new_file_name)?;
        {
            let mut vfs = self.vfs.write().unwrap();
            let (old_parent, old_leaf) =
                vfs.resolve_parent_and_name(&old_path).map_err(vfs_err_to_fsp)?;
            let (new_parent, new_leaf) =
                vfs.resolve_parent_and_name(&new_path).map_err(vfs_err_to_fsp)?;
            vfs.rename(old_parent, &old_leaf, new_parent, &new_leaf, replace_if_exists)
                .map_err(vfs_err_to_fsp)?;
        }
        self.saver.notify_dirty();
        Ok(())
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
            let mut vfs = self.vfs.write().unwrap();
            vfs.setattr(context.ino, changes).map_err(vfs_err_to_fsp)?
        };
        self.saver.notify_dirty();
        fill_file_info(&node, file_info);
        Ok(())
    }

    fn set_delete(
        &self,
        context: &Self::FileContext,
        _file_name: &U16CStr,
        delete_file: bool,
    ) -> FspResult<()> {
        if delete_file {
            if context.ino == ROOT_INO {
                return Err(STATUS_CANNOT_DELETE.into());
            }
            let vfs = self.vfs.read().unwrap();
            if let Ok(node) = vfs.get_node(context.ino) {
                if let crate::vfs::NodeKind::Directory { children, .. } = &node.kind {
                    if !children.is_empty() {
                        return Err(STATUS_DIRECTORY_NOT_EMPTY.into());
                    }
                }
            }
        }
        context.delete_on_close.store(delete_file, Ordering::SeqCst);
        Ok(())
    }

    fn set_file_size(
        &self,
        context: &Self::FileContext,
        new_size: u64,
        set_allocation_size: bool,
        file_info: &mut FileInfo,
    ) -> FspResult<()> {
        let node = {
            let mut vfs = self.vfs.write().unwrap();
            if !set_allocation_size {
                vfs.truncate(context.ino, new_size).map_err(vfs_err_to_fsp)?;
            } else {
                let current = vfs.get_node(context.ino).map_err(vfs_err_to_fsp)?.size();
                if new_size < current {
                    vfs.truncate(context.ino, new_size).map_err(vfs_err_to_fsp)?;
                }
            }
            vfs.get_node(context.ino).map_err(vfs_err_to_fsp)?.clone()
        };
        self.saver.notify_dirty();
        fill_file_info(&node, file_info);
        Ok(())
    }

    fn get_volume_info(&self, out_volume_info: &mut VolumeInfo) -> FspResult<()> {
        out_volume_info.total_size = 4 * 1024 * 1024 * 1024;
        out_volume_info.free_size = 4 * 1024 * 1024 * 1024;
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
            } else if clean.len() == 2 && clean.ends_with(':') {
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
    let mut host = FileSystemHost::new(params, fs_ctx)
        .map_err(|e| format!("Failed to initialize WinFsp host: {e:?}"))?;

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
