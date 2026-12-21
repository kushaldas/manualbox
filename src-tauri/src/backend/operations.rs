//! Operations shared by FUSE and WinFsp.
//!
//! Directory entries can change while a human considers a prompt. Capture
//! their identities first, then check them again under the namespace mutex.
//! Keep prompts outside the namespace, policy and VFS locks. Ordinary reads
//! and writes identify the file by inode and need no namespace mutex.

use crate::access::{AccessController, AccessOp, Entry, Grant, Policy, Target};
use crate::process::{lookup_process, ProcessInfo};
use crate::saver::VaultSaver;
use crate::vfs::{Node, NodeType, Vfs, VfsError};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard};

#[derive(Debug)]
pub(super) enum Error {
    Denied,
    Vfs(VfsError),
}
impl From<VfsError> for Error {
    fn from(error: VfsError) -> Self {
        Self::Vfs(error)
    }
}
type Result<T> = std::result::Result<T, Error>;

pub(super) fn caller(pid: u32) -> Result<ProcessInfo> {
    lookup_process(pid).ok_or(Error::Denied)
}

pub(super) struct Operations {
    pub vfs: Arc<RwLock<Vfs>>,
    pub saver: Arc<VaultSaver>,
    access: Arc<AccessController>,
    root: PathBuf,
    namespace: Mutex<()>,
}

impl Operations {
    pub fn new(
        vfs: Arc<RwLock<Vfs>>,
        saver: Arc<VaultSaver>,
        access: Arc<AccessController>,
        root: PathBuf,
    ) -> Self {
        Self {
            vfs,
            saver,
            access,
            root,
            namespace: Mutex::new(()),
        }
    }

    /// Keep the returned guard until the operation completes.
    pub fn enter(&self, grants: &[Grant]) -> Result<RwLockReadGuard<'_, Policy>> {
        self.access.enter(grants).ok_or(Error::Denied)
    }

    pub fn file_grant(&self, ino: u64, process: &ProcessInfo, op: AccessOp) -> Result<Grant> {
        // Reconstruct paths only when a prompt is needed. A cache hit for
        // a chunk read should never traverse the directory tree.
        self.access
            .authorize(process, op, Target::File(ino), || {
                self.vfs.read().unwrap().display_path(ino, &self.root)
            })
            .ok_or(Error::Denied)
    }

    pub fn entry(&self, parent: u64, name: &str) -> Result<Entry> {
        Vfs::validate_name(name)?;
        let vfs = self.vfs.read().unwrap();
        let ino = match vfs.lookup(parent, name) {
            Ok(node) => Some(node.ino),
            Err(VfsError::NotFound) => None,
            Err(e) => return Err(e.into()),
        };
        let dir = vfs
            .display_path(parent, &self.root)
            .ok_or(VfsError::NotFound)?;
        let path = PathBuf::from(dir).join(name).to_string_lossy().into_owned();
        Ok(Entry {
            parent,
            name: name.into(),
            ino,
            path,
        })
    }

    fn verify(&self, entry: &Entry) -> Result<()> {
        if self.entry(entry.parent, &entry.name)? != *entry {
            return Err(Error::Denied);
        }
        Ok(())
    }

    fn grant_entry(
        &self,
        process: &ProcessInfo,
        entry: &Entry,
        operation: AccessOp,
    ) -> Result<Grant> {
        self.access
            .authorize(process, operation, Target::Entry(entry.clone()), || {
                Some(entry.path.clone())
            })
            .ok_or(Error::Denied)
    }

    /// A Windows create with delete-on-close needs both decisions before
    /// creating any data. Only a successful file create grants Write.
    pub fn create(
        &self,
        entry: &Entry,
        process: &ProcessInfo,
        open: bool,
        delete_on_close: bool,
        create: impl FnOnce() -> std::result::Result<Node, VfsError>,
    ) -> Result<Node> {
        if entry.ino.is_some() {
            return Err(VfsError::AlreadyExists.into());
        }
        let mut grants = vec![self.grant_entry(process, entry, AccessOp::Create)?];
        if delete_on_close {
            grants.push(self.grant_entry(process, entry, AccessOp::Delete)?);
        }
        let _namespace = self.namespace.lock().unwrap();
        let _permit = self.enter(&grants)?;
        self.verify(entry)?;
        let node = create()?;
        if node.node_type() == NodeType::File {
            self.access.grant_created_write(node.ino, &grants[0]);
        } else {
            self.saver.notify_dirty();
        }
        if open {
            self.vfs.write().unwrap().retain_open(node.ino)?;
        }
        Ok(node)
    }

    /// Run a delete or record delete disposition while the entry is stable.
    pub fn delete<T>(
        &self,
        entry: &Entry,
        process: &ProcessInfo,
        action: impl FnOnce(&mut Vfs) -> std::result::Result<T, VfsError>,
    ) -> Result<T> {
        entry.ino.ok_or(VfsError::NotFound)?;
        let grant = self.grant_entry(process, entry, AccessOp::Delete)?;
        let _namespace = self.namespace.lock().unwrap();
        let _permit = self.enter(&[grant])?;
        self.verify(entry)?;
        Ok(action(&mut self.vfs.write().unwrap())?)
    }

    /// Replacement removes an independent inode. A Rename or a vault-wide
    /// mutation grant alone cannot authorize that deletion.
    pub fn rename(
        &self,
        from: &Entry,
        to: &Entry,
        replace: bool,
        process: &ProcessInfo,
    ) -> Result<()> {
        from.ino.ok_or(VfsError::NotFound)?;
        let overwrites = to.ino.is_some() && to.ino != from.ino;
        if overwrites && !replace {
            return Err(VfsError::AlreadyExists.into());
        }
        let rename = self
            .access
            .authorize(
                process,
                AccessOp::Rename,
                Target::Rename(from.clone(), to.clone()),
                || Some(from.path.clone()),
            )
            .ok_or(Error::Denied)?;
        let mut grants = vec![rename];
        if overwrites {
            grants.push(self.grant_entry(process, to, AccessOp::Delete)?);
        }
        let _namespace = self.namespace.lock().unwrap();
        let _permit = self.enter(&grants)?;
        self.verify(from)?;
        self.verify(to)?;
        self.vfs
            .write()
            .unwrap()
            .rename(from.parent, &from.name, to.parent, &to.name, replace)?;
        self.saver.notify_dirty();
        Ok(())
    }

    /// Cleanup cannot prompt or return an error. It may only complete the
    /// previously approved disposition on the original inode.
    #[cfg(windows)]
    pub fn cleanup_delete(&self, path: &str, ino: u64) {
        let _namespace = self.namespace.lock().unwrap();
        let mut vfs = self.vfs.write().unwrap();
        let Ok((parent, name)) = vfs.resolve_parent_and_name(path) else {
            return;
        };
        if vfs.lookup(parent, &name).is_ok_and(|node| node.ino == ino)
            && vfs.remove_any(parent, &name).is_ok()
        {
            drop(vfs);
            self.saver.notify_dirty();
        }
    }

    pub fn release(&self, ino: u64) {
        let mut vfs = self.vfs.write().unwrap();
        let before = vfs.revision();
        vfs.release_open(ino);
        if vfs.revision() != before {
            drop(vfs);
            self.saver.notify_dirty();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::{
        AccessPrompter, ApprovalScope, PromptDecision, PromptRequest, DEFAULT_CACHE_TTL,
    };
    use crate::crypto::{generate_raw_key, Mbx2Key, VaultKey};
    use crate::vfs::ROOT_INO;

    /// A concurrent request replaces the destination while the first
    /// request waits on its Delete prompt.
    struct ReplaceDuringApproval(Arc<RwLock<Vfs>>);
    impl AccessPrompter for ReplaceDuringApproval {
        fn request_approval(&self, req: PromptRequest) -> PromptDecision {
            if req.operation == AccessOp::Delete {
                let mut vfs = self
                    .0
                    .try_write()
                    .expect("prompt must run outside the VFS lock");
                vfs.rmdir(ROOT_INO, "dst").unwrap();
                vfs.mkdir(ROOT_INO, "dst", 0o700, 0, 0).unwrap();
            }
            PromptDecision {
                allow: true,
                scope: ApprovalScope::SingleTarget,
                ttl: Some(DEFAULT_CACHE_TTL),
            }
        }
    }

    #[test]
    fn rename_rejects_replaced_destination_after_prompt() {
        let dir = tempfile::tempdir().unwrap();
        let mut vfs = Vfs::new(0, 0, false);
        vfs.mkdir(ROOT_INO, "src", 0o700, 0, 0).unwrap();
        vfs.mkdir(ROOT_INO, "dst", 0o700, 0, 0).unwrap();
        let vfs = Arc::new(RwLock::new(vfs));
        let key = Mbx2Key::new(VaultKey::from_raw_key_str(&generate_raw_key()).unwrap()).unwrap();
        let saver =
            VaultSaver::start_for_test(vfs.clone(), key, dir.path().to_owned(), None).unwrap();
        let access = AccessController::new(
            "id".into(),
            "name".into(),
            1,
            DEFAULT_CACHE_TTL,
            true,
            Arc::new(ReplaceDuringApproval(vfs.clone())),
            None,
        );
        let ops = Operations::new(vfs, saver, Arc::new(access), "mount".into());
        let src = ops.entry(ROOT_INO, "src").unwrap();
        let dst = ops.entry(ROOT_INO, "dst").unwrap();
        let requester = caller(std::process::id()).unwrap();
        assert!(matches!(
            ops.rename(&src, &dst, true, &requester),
            Err(Error::Denied)
        ));
        assert_eq!(src, ops.entry(ROOT_INO, "src").unwrap());
        assert_ne!(dst, ops.entry(ROOT_INO, "dst").unwrap());
        ops.saver.shutdown().unwrap();
    }
}
