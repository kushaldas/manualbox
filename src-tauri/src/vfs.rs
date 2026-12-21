//! Metadata-only inode tree for both mount drivers.
//!
//! Persist only reachable nodes. Unlink removes a name immediately, while
//! open handles pin the inode until release. A separate authenticated list
//! records those blob IDs so a restart can reclaim them without guessing
//! whether unknown files belong to a different synchronized copy.
use crate::crypto::Id;
use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const ROOT_INO: u64 = 1;

/// Windows FILETIME epoch offset from Unix epoch (1601-01-01 to 1970-01-01) in 100ns intervals.
const WINDOWS_TICK_OFFSET: u64 = 116_444_736_000_000_000;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum VfsError {
    #[error("Storage error: {0}")]
    Io(String),
    #[error("No space left on device")]
    NoSpace,
    #[error("No such file or directory")]
    NotFound,
    #[error("File or directory already exists")]
    AlreadyExists,
    #[error("Not a directory")]
    NotDir,
    #[error("Is a directory")]
    IsDir,
    #[error("Directory not empty")]
    NotEmpty,
    #[error("Invalid argument: {0}")]
    InvalidArgument(String),
    #[error("Snapshot serialization failed: {0}")]
    Serialization(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Timestamp {
    pub secs: i64,
    pub nanos: u32,
}

impl Timestamp {
    pub fn now() -> Self {
        Self::from_system_time(SystemTime::now())
    }

    pub fn from_system_time(st: SystemTime) -> Self {
        match st.duration_since(UNIX_EPOCH) {
            Ok(d) => Self {
                secs: d.as_secs() as i64,
                nanos: d.subsec_nanos(),
            },
            Err(e) => {
                let d = e.duration();
                Self {
                    secs: -(d.as_secs() as i64),
                    nanos: d.subsec_nanos(),
                }
            }
        }
    }

    pub fn to_system_time(self) -> SystemTime {
        if self.secs >= 0 {
            UNIX_EPOCH + Duration::new(self.secs as u64, self.nanos)
        } else {
            UNIX_EPOCH
                .checked_sub(Duration::new(self.secs.unsigned_abs(), self.nanos))
                .unwrap_or(UNIX_EPOCH)
        }
    }

    pub fn to_windows_filetime(self) -> u64 {
        let ticks = (self.secs.max(0) as u64)
            .saturating_mul(10_000_000)
            .saturating_add((self.nanos / 100) as u64);
        WINDOWS_TICK_OFFSET.saturating_add(ticks)
    }

    pub fn from_windows_filetime(ft: u64) -> Self {
        if ft <= WINDOWS_TICK_OFFSET {
            return Self { secs: 0, nanos: 0 };
        }
        let ticks = ft - WINDOWS_TICK_OFFSET;
        Self {
            secs: (ticks / 10_000_000) as i64,
            nanos: ((ticks % 10_000_000) * 100) as u32,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeType {
    File,
    Directory,
    Symlink,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeKind {
    File {
        blob_id: Id,
        size: u64,
    },
    Directory {
        children: BTreeMap<String, u64>,
        parent: u64,
    },
    Symlink {
        target: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeAttr {
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub readonly: bool,
    pub atime: Timestamp,
    pub mtime: Timestamp,
    pub ctime: Timestamp,
    pub crtime: Timestamp,
    pub nlink: u32,
    pub xattrs: BTreeMap<String, crate::crypto::Plaintext>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node {
    pub ino: u64,
    pub attr: NodeAttr,
    pub kind: NodeKind,
}

impl Node {
    pub fn node_type(&self) -> NodeType {
        match &self.kind {
            NodeKind::File { .. } => NodeType::File,
            NodeKind::Directory { .. } => NodeType::Directory,
            NodeKind::Symlink { .. } => NodeType::Symlink,
        }
    }

    pub fn size(&self) -> u64 {
        match &self.kind {
            NodeKind::File { size, .. } => *size,
            NodeKind::Directory { .. } => 0,
            NodeKind::Symlink { target } => target.len() as u64,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct VfsSnapshot<N = Node> {
    pub(crate) next_ino: u64,
    pub(crate) unlinked: Vec<Id>,
    pub(crate) nodes: BTreeMap<u64, N>,
}

#[derive(Debug, Clone)]
pub struct DirEntry {
    pub name: String,
    pub ino: u64,
    pub node_type: NodeType,
}

#[derive(Debug, Clone, Default)]
pub struct AttrChanges {
    pub mode: Option<u16>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub readonly: Option<bool>,
    pub size: Option<u64>,
    pub atime: Option<Timestamp>,
    pub mtime: Option<Timestamp>,
    pub ctime: Option<Timestamp>,
    pub crtime: Option<Timestamp>,
}

#[derive(Debug)]
pub struct Vfs {
    next_ino: u64,
    nodes: BTreeMap<u64, Node>,
    revision: u64,
    opened: BTreeMap<u64, usize>,
    detached: BTreeMap<u64, Vec<String>>,
    retired: Vec<(u64, Id)>,
    orphans: Vec<Id>,
    case_insensitive: bool,
}

impl Vfs {
    pub fn new(uid: u32, gid: u32, case_insensitive: bool) -> Self {
        let now = Timestamp::now();
        let root = Node {
            ino: ROOT_INO,
            attr: NodeAttr {
                mode: 0o755,
                uid,
                gid,
                readonly: false,
                atime: now,
                mtime: now,
                ctime: now,
                crtime: now,
                nlink: 2,
                xattrs: BTreeMap::new(),
            },
            kind: NodeKind::Directory {
                children: BTreeMap::new(),
                parent: ROOT_INO,
            },
        };
        let mut nodes = BTreeMap::new();
        nodes.insert(ROOT_INO, root);
        Self {
            next_ino: ROOT_INO + 1,
            nodes,
            revision: 0,
            opened: BTreeMap::new(),
            detached: BTreeMap::new(),
            retired: Vec::new(),
            orphans: Vec::new(),
            case_insensitive,
        }
    }

    pub fn from_snapshot_bytes(bytes: &[u8], case_insensitive: bool) -> Result<Self, VfsError> {
        let (snap, rest): (VfsSnapshot, _) =
            postcard::take_from_bytes(bytes).map_err(|e| VfsError::Serialization(e.to_string()))?;
        if !rest.is_empty() || !snap.nodes.contains_key(&ROOT_INO) {
            return Err(VfsError::Serialization("Missing root inode".into()));
        }
        Self::from_snapshot(snap, case_insensitive)
    }

    pub(crate) fn from_snapshot(
        snap: VfsSnapshot,
        case_insensitive: bool,
    ) -> Result<Self, VfsError> {
        let invalid = || VfsError::Serialization("Invalid inode tree".into());
        if snap.next_ino == u64::MAX
            || snap
                .nodes
                .last_key_value()
                .is_none_or(|(&ino, _)| ino >= snap.next_ino)
            || !matches!(
                snap.nodes.get(&ROOT_INO).map(|n| &n.kind),
                Some(NodeKind::Directory {
                    parent: ROOT_INO,
                    ..
                })
            )
        {
            return Err(invalid());
        }
        let mut todo = vec![(ROOT_INO, ROOT_INO)];
        let mut visited = HashSet::new();
        let mut ids = HashSet::new();
        while let Some((ino, expected)) = todo.pop() {
            let node = snap.nodes.get(&ino).ok_or_else(invalid)?;
            if !visited.insert(ino) || node.ino != ino || ino == 0 {
                return Err(invalid());
            }
            match &node.kind {
                NodeKind::Directory { children, parent } => {
                    if *parent != expected {
                        return Err(invalid());
                    }
                    let mut names = HashSet::new();
                    for (name, child) in children {
                        Self::validate_name(name)?;
                        if case_insensitive && !names.insert(name.to_lowercase()) {
                            return Err(invalid());
                        }
                        todo.push((*child, ino));
                    }
                }
                NodeKind::File { blob_id, .. } if !ids.insert(*blob_id) => return Err(invalid()),
                _ => {}
            }
        }
        if visited.len() != snap.nodes.len() || snap.unlinked.iter().any(|id| !ids.insert(*id)) {
            return Err(invalid());
        }
        Ok(Self {
            next_ino: snap.next_ino,
            nodes: snap.nodes,
            orphans: snap.unlinked,
            revision: 0,
            opened: BTreeMap::new(),
            detached: BTreeMap::new(),
            retired: Vec::new(),
            case_insensitive,
        })
    }

    /// Serialize only the reachable tree and IDs needed to reclaim open
    /// but unlinked files on restart. Runtime locks and handles stay local.
    pub fn snapshot_bytes(&self) -> Result<(u64, crate::crypto::Plaintext), VfsError> {
        let snap = VfsSnapshot {
            next_ino: self.next_ino,
            unlinked: self
                .detached
                .keys()
                .filter_map(|ino| self.file_blob_info(*ino).ok().map(|(id, _)| id))
                .collect(),
            nodes: self
                .nodes
                .iter()
                .filter(|(ino, _)| !self.detached.contains_key(ino))
                .map(|(&ino, n)| (ino, n))
                .collect(),
        };
        // Borrow nodes and size the allocation up front. Growing a Vec
        // could leave plaintext metadata in freed allocations.
        let error = |e: postcard::Error| VfsError::Serialization(e.to_string());
        let len = postcard::experimental::serialized_size(&snap).map_err(error)?;
        let mut bytes = zeroize::Zeroizing::new(vec![0; len]);
        postcard::to_slice(&snap, &mut bytes).map_err(error)?;
        Ok((self.revision, bytes))
    }

    /// Identifies a freshly initialized tree, even when an older vault
    /// that once held files would also have an empty root directory.
    pub(crate) fn is_initial_tree(&self) -> bool {
        self.next_ino == ROOT_INO + 1 && self.nodes.len() == 1 && self.orphans.is_empty()
    }

    pub fn orphans(&self) -> &[Id] {
        &self.orphans
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    fn bump_revision(&mut self) {
        self.revision = self.revision.saturating_add(1);
    }

    pub fn validate_name(name: &str) -> Result<(), VfsError> {
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('/')
            || name.contains('\\')
            || name.contains('\0')
        {
            return Err(VfsError::InvalidArgument(format!("Invalid name: {name:?}")));
        }
        Ok(())
    }

    fn find_child_key(
        &self,
        children: &BTreeMap<String, u64>,
        name: &str,
    ) -> Option<(String, u64)> {
        if let Some(&ino) = children.get(name) {
            return Some((name.to_string(), ino));
        }
        if self.case_insensitive {
            let needle = name.to_lowercase();
            for (k, &v) in children {
                if k.to_lowercase() == needle {
                    return Some((k.clone(), v));
                }
            }
        }
        None
    }

    pub fn get_node(&self, ino: u64) -> Result<&Node, VfsError> {
        self.nodes.get(&ino).ok_or(VfsError::NotFound)
    }

    pub fn lookup(&self, parent: u64, name: &str) -> Result<&Node, VfsError> {
        if name == "." {
            return self.get_node(parent);
        }
        let parent_node = self.get_node(parent)?;
        match &parent_node.kind {
            NodeKind::Directory {
                children,
                parent: grand_parent,
            } => {
                if name == ".." {
                    return self.get_node(*grand_parent);
                }
                let (_, child_ino) = self
                    .find_child_key(children, name)
                    .ok_or(VfsError::NotFound)?;
                self.get_node(child_ino)
            }
            _ => Err(VfsError::NotDir),
        }
    }

    /// Resolve a slash or backslash-separated path (e.g. `"/dir/file.txt"` or `"\dir\file.txt"`).
    pub fn lookup_path(&self, path: &str) -> Result<&Node, VfsError> {
        let mut current = ROOT_INO;
        for part in path.split(['/', '\\']).filter(|p| !p.is_empty()) {
            current = self.lookup(current, part)?.ino;
        }
        self.get_node(current)
    }

    /// Split a path like `"/a/b/c.txt"` or `"\a\b\c.txt"` into `(parent_ino, leaf_name)`.
    pub fn resolve_parent_and_name(&self, path: &str) -> Result<(u64, String), VfsError> {
        let parts: Vec<&str> = path.split(['/', '\\']).filter(|p| !p.is_empty()).collect();
        let Some((leaf, parents)) = parts.split_last() else {
            return Err(VfsError::InvalidArgument("Path refers to root".into()));
        };
        Self::validate_name(leaf)?;
        let mut current = ROOT_INO;
        for part in parents {
            let node = self.lookup(current, part)?;
            if node.node_type() != NodeType::Directory {
                return Err(VfsError::NotDir);
            }
            current = node.ino;
        }
        Ok((current, (*leaf).to_string()))
    }

    pub fn create_file(
        &mut self,
        parent: u64,
        name: &str,
        mode: u16,
        uid: u32,
        gid: u32,
        blob_id: Id,
    ) -> Result<Node, VfsError> {
        Self::validate_name(name)?;
        {
            let parent_node = self.get_node(parent)?;
            match &parent_node.kind {
                NodeKind::Directory { children, .. } => {
                    if self.find_child_key(children, name).is_some() {
                        return Err(VfsError::AlreadyExists);
                    }
                }
                _ => return Err(VfsError::NotDir),
            }
        }

        let now = Timestamp::now();
        let ino = self.next_ino;
        self.next_ino = self
            .next_ino
            .checked_add(1)
            .filter(|n| *n != u64::MAX)
            .ok_or(VfsError::NoSpace)?;

        let node = Node {
            ino,
            attr: NodeAttr {
                mode: mode & 0o7777,
                uid,
                gid,
                readonly: false,
                atime: now,
                mtime: now,
                ctime: now,
                crtime: now,
                nlink: 1,
                xattrs: BTreeMap::new(),
            },
            kind: NodeKind::File { blob_id, size: 0 },
        };

        self.nodes.insert(ino, node.clone());
        if let Some(parent_node) = self.nodes.get_mut(&parent) {
            if let NodeKind::Directory { children, .. } = &mut parent_node.kind {
                children.insert(name.to_string(), ino);
                parent_node.attr.mtime = now;
                parent_node.attr.ctime = now;
            }
        }
        self.bump_revision();
        Ok(node)
    }

    pub fn mkdir(
        &mut self,
        parent: u64,
        name: &str,
        mode: u16,
        uid: u32,
        gid: u32,
    ) -> Result<Node, VfsError> {
        Self::validate_name(name)?;
        {
            let parent_node = self.get_node(parent)?;
            match &parent_node.kind {
                NodeKind::Directory { children, .. } => {
                    if self.find_child_key(children, name).is_some() {
                        return Err(VfsError::AlreadyExists);
                    }
                }
                _ => return Err(VfsError::NotDir),
            }
        }

        let now = Timestamp::now();
        let ino = self.next_ino;
        self.next_ino = self
            .next_ino
            .checked_add(1)
            .filter(|n| *n != u64::MAX)
            .ok_or(VfsError::NoSpace)?;

        let node = Node {
            ino,
            attr: NodeAttr {
                mode: mode & 0o7777,
                uid,
                gid,
                readonly: false,
                atime: now,
                mtime: now,
                ctime: now,
                crtime: now,
                nlink: 2,
                xattrs: BTreeMap::new(),
            },
            kind: NodeKind::Directory {
                children: BTreeMap::new(),
                parent,
            },
        };

        self.nodes.insert(ino, node.clone());
        if let Some(parent_node) = self.nodes.get_mut(&parent) {
            if let NodeKind::Directory { children, .. } = &mut parent_node.kind {
                children.insert(name.to_string(), ino);
                parent_node.attr.nlink = parent_node.attr.nlink.saturating_add(1);
                parent_node.attr.mtime = now;
                parent_node.attr.ctime = now;
            }
        }
        self.bump_revision();
        Ok(node)
    }

    pub fn symlink(
        &mut self,
        parent: u64,
        name: &str,
        target: String,
        uid: u32,
        gid: u32,
    ) -> Result<Node, VfsError> {
        Self::validate_name(name)?;
        {
            let parent_node = self.get_node(parent)?;
            match &parent_node.kind {
                NodeKind::Directory { children, .. } => {
                    if self.find_child_key(children, name).is_some() {
                        return Err(VfsError::AlreadyExists);
                    }
                }
                _ => return Err(VfsError::NotDir),
            }
        }

        let now = Timestamp::now();
        let ino = self.next_ino;
        self.next_ino = self
            .next_ino
            .checked_add(1)
            .filter(|n| *n != u64::MAX)
            .ok_or(VfsError::NoSpace)?;

        let node = Node {
            ino,
            attr: NodeAttr {
                mode: 0o777,
                uid,
                gid,
                readonly: false,
                atime: now,
                mtime: now,
                ctime: now,
                crtime: now,
                nlink: 1,
                xattrs: BTreeMap::new(),
            },
            kind: NodeKind::Symlink { target },
        };

        self.nodes.insert(ino, node.clone());
        if let Some(parent_node) = self.nodes.get_mut(&parent) {
            if let NodeKind::Directory { children, .. } = &mut parent_node.kind {
                children.insert(name.to_string(), ino);
                parent_node.attr.mtime = now;
                parent_node.attr.ctime = now;
            }
        }
        self.bump_revision();
        Ok(node)
    }

    pub fn readlink(&self, ino: u64) -> Result<&str, VfsError> {
        let node = self.get_node(ino)?;
        match &node.kind {
            NodeKind::Symlink { target } => Ok(target.as_str()),
            _ => Err(VfsError::InvalidArgument("Not a symlink".into())),
        }
    }

    pub fn file_blob_info(&self, ino: u64) -> Result<(Id, u64), VfsError> {
        match self.get_node(ino)?.kind {
            NodeKind::File { blob_id, size } => Ok((blob_id, size)),
            NodeKind::Directory { .. } => Err(VfsError::IsDir),
            _ => Err(VfsError::InvalidArgument("Not a regular file".into())),
        }
    }

    pub fn files(&self) -> impl Iterator<Item = (Id, u64)> + '_ {
        self.nodes.values().filter_map(|n| match n.kind {
            NodeKind::File { blob_id, size } => Some((blob_id, size)),
            _ => None,
        })
    }

    pub fn retain_open(&mut self, ino: u64) -> Result<(), VfsError> {
        self.get_node(ino)?;
        *self.opened.entry(ino).or_default() += 1;
        Ok(())
    }

    pub fn release_open(&mut self, ino: u64) {
        if let Some(count) = self.opened.get_mut(&ino) {
            *count -= 1;
            if *count == 0 {
                self.opened.remove(&ino);
                if self.detached.remove(&ino).is_some() {
                    self.retire(ino);
                    self.bump_revision();
                }
            }
        }
    }

    /// Call before removing the name so an open handle retains its display
    /// path for later prompts. The caller advances the revision on success.
    fn retire(&mut self, ino: u64) {
        if self.opened.contains_key(&ino) {
            // Handles keep the inode alive, but its final directory entry
            // is gone. This also applies to the destination of a rename.
            let node = self.nodes.get_mut(&ino).expect("open inode must exist");
            node.attr.nlink = 0;
            node.attr.ctime = Timestamp::now();
            self.detached
                .insert(ino, self.resolve_components(ino).unwrap_or_default());
        } else if let Some(Node {
            kind: NodeKind::File { blob_id, .. },
            ..
        }) = self.nodes.remove(&ino)
        {
            self.retired.push((self.revision + 1, blob_id));
        }
    }

    pub fn retired_through(&self, rev: u64) -> Vec<Id> {
        self.retired
            .iter()
            .filter_map(|&(r, id)| (r <= rev).then_some(id))
            .collect()
    }

    pub fn acknowledge(&mut self, rev: u64) {
        self.retired.retain(|(r, _)| *r > rev);
    }

    pub fn setattr(&mut self, ino: u64, changes: AttrChanges) -> Result<Node, VfsError> {
        let now = Timestamp::now();
        let node = self.nodes.get_mut(&ino).ok_or(VfsError::NotFound)?;
        let mut mutated = false;

        if let Some(size) = changes.size {
            match &mut node.kind {
                NodeKind::File { size: current, .. } => {
                    *current = size;
                    node.attr.mtime = now;
                    mutated = true;
                }
                NodeKind::Directory { .. } => return Err(VfsError::IsDir),
                NodeKind::Symlink { .. } => {
                    return Err(VfsError::InvalidArgument("Cannot resize symlink".into()))
                }
            }
        }
        if let Some(mode) = changes.mode {
            node.attr.mode = mode & 0o7777;
            mutated = true;
        }
        if let Some(uid) = changes.uid {
            node.attr.uid = uid;
            mutated = true;
        }
        if let Some(gid) = changes.gid {
            node.attr.gid = gid;
            mutated = true;
        }
        if let Some(readonly) = changes.readonly {
            node.attr.readonly = readonly;
            mutated = true;
        }
        if let Some(atime) = changes.atime {
            node.attr.atime = atime;
            mutated = true;
        }
        if let Some(mtime) = changes.mtime {
            node.attr.mtime = mtime;
            mutated = true;
        }
        if let Some(crtime) = changes.crtime {
            node.attr.crtime = crtime;
            mutated = true;
        }
        if let Some(ctime) = changes.ctime {
            node.attr.ctime = ctime;
            mutated = true;
        } else if mutated {
            node.attr.ctime = now;
        }

        let cloned = node.clone();
        if mutated {
            self.bump_revision();
        }
        Ok(cloned)
    }

    pub fn unlink(&mut self, parent: u64, name: &str) -> Result<(), VfsError> {
        let (key, child_ino) = {
            let parent_node = self.get_node(parent)?;
            match &parent_node.kind {
                NodeKind::Directory { children, .. } => self
                    .find_child_key(children, name)
                    .ok_or(VfsError::NotFound)?,
                _ => return Err(VfsError::NotDir),
            }
        };

        if self.get_node(child_ino)?.node_type() == NodeType::Directory {
            return Err(VfsError::IsDir);
        }

        self.retire(child_ino);
        let now = Timestamp::now();
        if let Some(parent_node) = self.nodes.get_mut(&parent) {
            if let NodeKind::Directory { children, .. } = &mut parent_node.kind {
                children.remove(&key);
                parent_node.attr.mtime = now;
                parent_node.attr.ctime = now;
            }
        }

        self.bump_revision();
        Ok(())
    }

    pub fn rmdir(&mut self, parent: u64, name: &str) -> Result<(), VfsError> {
        let (key, child_ino) = {
            let parent_node = self.get_node(parent)?;
            match &parent_node.kind {
                NodeKind::Directory { children, .. } => self
                    .find_child_key(children, name)
                    .ok_or(VfsError::NotFound)?,
                _ => return Err(VfsError::NotDir),
            }
        };

        match &self.get_node(child_ino)?.kind {
            NodeKind::Directory { children, .. } => {
                if !children.is_empty() {
                    return Err(VfsError::NotEmpty);
                }
            }
            _ => return Err(VfsError::NotDir),
        }

        self.retire(child_ino);
        let now = Timestamp::now();
        if let Some(parent_node) = self.nodes.get_mut(&parent) {
            if let NodeKind::Directory { children, .. } = &mut parent_node.kind {
                children.remove(&key);
                parent_node.attr.nlink = parent_node.attr.nlink.saturating_sub(1).max(2);
                parent_node.attr.mtime = now;
                parent_node.attr.ctime = now;
            }
        }

        self.bump_revision();
        Ok(())
    }

    /// Delete either a file/symlink or an empty directory (used by Windows `cleanup` delete).
    pub fn remove_any(&mut self, parent: u64, name: &str) -> Result<(), VfsError> {
        let node_type = self.lookup(parent, name)?.node_type();
        match node_type {
            NodeType::Directory => self.rmdir(parent, name),
            NodeType::File | NodeType::Symlink => self.unlink(parent, name),
        }
    }

    fn is_descendant(&self, ancestor: u64, mut candidate: u64) -> bool {
        while candidate != ROOT_INO {
            if candidate == ancestor {
                return true;
            }
            match self.nodes.get(&candidate) {
                Some(Node {
                    kind: NodeKind::Directory { parent, .. },
                    ..
                }) => {
                    if *parent == candidate {
                        break;
                    }
                    candidate = *parent;
                }
                _ => break,
            }
        }
        ancestor == ROOT_INO && candidate == ROOT_INO
    }

    pub fn rename(
        &mut self,
        old_parent: u64,
        old_name: &str,
        new_parent: u64,
        new_name: &str,
        replace_if_exists: bool,
    ) -> Result<(), VfsError> {
        Self::validate_name(new_name)?;

        let (old_key, src_ino) = {
            let old_dir = self.get_node(old_parent)?;
            match &old_dir.kind {
                NodeKind::Directory { children, .. } => self
                    .find_child_key(children, old_name)
                    .ok_or(VfsError::NotFound)?,
                _ => return Err(VfsError::NotDir),
            }
        };

        let src_is_dir = self.get_node(src_ino)?.node_type() == NodeType::Directory;

        // Prevent moving a directory inside itself
        if src_is_dir && self.is_descendant(src_ino, new_parent) {
            return Err(VfsError::InvalidArgument(
                "Cannot move directory into itself".into(),
            ));
        }

        let existing_target = {
            let new_dir = self.get_node(new_parent)?;
            match &new_dir.kind {
                NodeKind::Directory { children, .. } => self.find_child_key(children, new_name),
                _ => return Err(VfsError::NotDir),
            }
        };

        if let Some((ref target_key, target_ino)) = existing_target {
            if target_ino == src_ino {
                // Same node (possibly case-only rename on case-insensitive FS)
                if old_parent == new_parent && target_key == new_name {
                    return Ok(());
                }
            } else {
                if !replace_if_exists {
                    return Err(VfsError::AlreadyExists);
                }
                match &self.get_node(target_ino)?.kind {
                    NodeKind::Directory { children, .. } => {
                        if !src_is_dir {
                            return Err(VfsError::IsDir);
                        }
                        if !children.is_empty() {
                            return Err(VfsError::NotEmpty);
                        }
                    }
                    _ => {
                        if src_is_dir {
                            return Err(VfsError::NotDir);
                        }
                    }
                }
            }
        }

        let now = Timestamp::now();

        // Remove from old parent
        if let Some(old_dir) = self.nodes.get_mut(&old_parent) {
            if let NodeKind::Directory { children, .. } = &mut old_dir.kind {
                children.remove(&old_key);
                if src_is_dir && old_parent != new_parent {
                    old_dir.attr.nlink = old_dir.attr.nlink.saturating_sub(1).max(2);
                }
                old_dir.attr.mtime = now;
                old_dir.attr.ctime = now;
            }
        }

        // Remove replaced target if distinct
        let mut replaced_dir = false;
        if let Some((target_key, target_ino)) = existing_target {
            if target_ino != src_ino {
                replaced_dir = self.get_node(target_ino)?.node_type() == NodeType::Directory;
                self.retire(target_ino);
                if let Some(new_dir) = self.nodes.get_mut(&new_parent) {
                    if let NodeKind::Directory { children, .. } = &mut new_dir.kind {
                        children.remove(&target_key);
                    }
                }
            }
        }

        // Insert into new parent
        if let Some(new_dir) = self.nodes.get_mut(&new_parent) {
            if let NodeKind::Directory { children, .. } = &mut new_dir.kind {
                children.insert(new_name.to_string(), src_ino);
                if src_is_dir && old_parent != new_parent && !replaced_dir {
                    new_dir.attr.nlink = new_dir.attr.nlink.saturating_add(1);
                }
                new_dir.attr.mtime = now;
                new_dir.attr.ctime = now;
            }
        }

        // Update moved node's parent pointer and ctime
        if let Some(src_node) = self.nodes.get_mut(&src_ino) {
            if let NodeKind::Directory { parent, .. } = &mut src_node.kind {
                *parent = new_parent;
            }
            src_node.attr.ctime = now;
        }

        self.bump_revision();
        Ok(())
    }

    pub fn readdir(&self, ino: u64) -> Result<Vec<DirEntry>, VfsError> {
        let node = self.get_node(ino)?;
        match &node.kind {
            NodeKind::Directory { children, .. } => {
                let mut out = Vec::with_capacity(children.len());
                for (name, &child_ino) in children {
                    if let Some(child) = self.nodes.get(&child_ino) {
                        out.push(DirEntry {
                            name: name.clone(),
                            ino: child_ino,
                            node_type: child.node_type(),
                        });
                    }
                }
                Ok(out)
            }
            _ => Err(VfsError::NotDir),
        }
    }

    pub fn setxattr(&mut self, ino: u64, name: String, value: Vec<u8>) -> Result<(), VfsError> {
        let node = self.nodes.get_mut(&ino).ok_or(VfsError::NotFound)?;
        node.attr
            .xattrs
            .insert(name, zeroize::Zeroizing::new(value));
        node.attr.ctime = Timestamp::now();
        self.bump_revision();
        Ok(())
    }

    pub fn getxattr(&self, ino: u64, name: &str) -> Result<Option<&[u8]>, VfsError> {
        let node = self.get_node(ino)?;
        Ok(node.attr.xattrs.get(name).map(|v| v.as_slice()))
    }

    pub fn listxattr(&self, ino: u64) -> Result<Vec<String>, VfsError> {
        let node = self.get_node(ino)?;
        Ok(node.attr.xattrs.keys().cloned().collect())
    }

    pub fn removexattr(&mut self, ino: u64, name: &str) -> Result<bool, VfsError> {
        let node = self.nodes.get_mut(&ino).ok_or(VfsError::NotFound)?;
        let existed = node.attr.xattrs.remove(name).is_some();
        if existed {
            node.attr.ctime = Timestamp::now();
            self.bump_revision();
        }
        Ok(existed)
    }

    /// Reconstruct the relative path components from root to `ino`.
    pub fn resolve_components(&self, target_ino: u64) -> Option<Vec<String>> {
        if let Some(parts) = self.detached.get(&target_ino) {
            return Some(parts.clone());
        }
        if target_ino == ROOT_INO {
            return Some(Vec::new());
        }
        // Only directories store parent IDs. Resolve other nodes from the names in the tree.
        let mut child_to_parent: BTreeMap<u64, (u64, &str)> = BTreeMap::new();
        for (&dir_ino, node) in &self.nodes {
            if let NodeKind::Directory { children, .. } = &node.kind {
                for (name, &c_ino) in children {
                    child_to_parent.insert(c_ino, (dir_ino, name.as_str()));
                }
            }
        }
        let mut parts = Vec::new();
        let mut cur = target_ino;
        let mut guard = 0;
        while cur != ROOT_INO {
            let &(parent, name) = child_to_parent.get(&cur)?;
            parts.push(name.to_string());
            cur = parent;
            guard += 1;
            if guard > 4096 {
                return None;
            }
        }
        parts.reverse();
        Some(parts)
    }

    pub fn display_path(&self, target_ino: u64, mount_root: &Path) -> Option<String> {
        let parts = self.resolve_components(target_ino)?;
        let mut path = mount_root.to_path_buf();
        for part in parts {
            path.push(part);
        }
        Some(path.to_string_lossy().to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_directory_crud_and_snapshot() {
        let mut vfs = Vfs::new(1000, 1000, false);
        let dir = vfs.mkdir(ROOT_INO, "docs", 0o755, 1000, 1000).unwrap();
        let file = vfs
            .create_file(dir.ino, "secret.txt", 0o600, 1000, 1000, [1; 16])
            .unwrap();

        vfs.setattr(
            file.ino,
            AttrChanges {
                size: Some(13),
                ..Default::default()
            },
        )
        .unwrap();

        let disp = vfs
            .display_path(file.ino, Path::new("/home/u/secured"))
            .unwrap();
        assert_eq!(
            Path::new(&disp),
            Path::new("/home/u/secured/docs/secret.txt")
        );

        // Non-empty rmdir fails
        assert_eq!(vfs.rmdir(ROOT_INO, "docs"), Err(VfsError::NotEmpty));

        // Snapshot roundtrip
        let (rev, bytes) = vfs.snapshot_bytes().unwrap();
        assert!(rev > 0);
        let restored = Vfs::from_snapshot_bytes(&bytes, false).unwrap();
        let restored_node = restored.lookup_path("/docs/secret.txt").unwrap();
        assert_eq!(
            restored.file_blob_info(restored_node.ino).unwrap(),
            ([1; 16], 13)
        );

        // Rename across directories
        let dir2 = vfs.mkdir(ROOT_INO, "archive", 0o755, 1000, 1000).unwrap();
        vfs.rename(dir.ino, "secret.txt", dir2.ino, "moved.txt", true)
            .unwrap();
        assert_eq!(vfs.lookup_path("/docs/secret.txt"), Err(VfsError::NotFound));
        assert_eq!(
            Path::new(&vfs.display_path(file.ino, Path::new("/mnt")).unwrap()),
            Path::new("/mnt/archive/moved.txt")
        );

        // Now docs is empty and removable
        vfs.rmdir(ROOT_INO, "docs").unwrap();
        vfs.unlink(dir2.ino, "moved.txt").unwrap();
        vfs.rmdir(ROOT_INO, "archive").unwrap();
    }

    #[test]
    fn open_handles_report_final_unlink_and_rename_replacement() {
        for replace in [false, true] {
            let mut vfs = Vfs::new(0, 0, false);
            let ino = vfs
                .create_file(ROOT_INO, "old", 0o600, 0, 0, [1; 16])
                .unwrap()
                .ino;
            vfs.retain_open(ino).unwrap();
            let past = Timestamp::from_system_time(UNIX_EPOCH);
            vfs.nodes.get_mut(&ino).unwrap().attr.ctime = past;
            if replace {
                let new = vfs
                    .create_file(ROOT_INO, "new", 0o600, 0, 0, [2; 16])
                    .unwrap();
                vfs.rename(ROOT_INO, "new", ROOT_INO, "old", true).unwrap();
                let named = vfs.lookup(ROOT_INO, "old").unwrap();
                assert_eq!(named.ino, new.ino);
                assert_eq!(named.attr.nlink, 1);
            } else {
                vfs.unlink(ROOT_INO, "old").unwrap();
            }
            let detached = vfs.get_node(ino).unwrap();
            assert_eq!(detached.attr.nlink, 0);
            assert_ne!(detached.attr.ctime, past);
            vfs.release_open(ino);
            assert_eq!(vfs.get_node(ino), Err(VfsError::NotFound));
        }
    }

    #[test]
    fn case_insensitive_lookup_for_windows() {
        let mut vfs = Vfs::new(0, 0, true);
        let dir = vfs.mkdir(ROOT_INO, "Docs", 0o755, 0, 0).unwrap();
        let file = vfs
            .create_file(dir.ino, "Notes.TXT", 0o644, 0, 0, [2; 16])
            .unwrap();
        assert_eq!(vfs.lookup_path("\\docs\\notes.txt").unwrap().ino, file.ino);
        assert_eq!(
            vfs.create_file(dir.ino, "notes.txt", 0o644, 0, 0, [2; 16]),
            Err(VfsError::AlreadyExists)
        );
    }

    #[test]
    fn filetime_roundtrip() {
        let ts = Timestamp {
            secs: 1_700_000_000,
            nanos: 123_456_700,
        };
        let ft = ts.to_windows_filetime();
        let back = Timestamp::from_windows_filetime(ft);
        assert_eq!(back.secs, ts.secs);
        assert_eq!(back.nanos, ts.nanos);
    }
}
