//! Non-secret vault preferences. A registry ID identifies a local entry even
//! before a new vault has an authenticated on-disk ID.
use std::{
    collections::HashSet,
    fs, io,
    path::{Component, Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::{
    backend::{default_mount_target, MountMode},
    crypto::{atomic_write_file, hex_id, inspect, random_id},
    vault_lock::SiblingLock,
};

const VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VaultConfig {
    pub id: String,
    pub name: String,
    pub vault_path: String,
    pub mount_path: String,
    pub mount_mode: MountMode,
    pub default_ttl_secs: u64,
    pub trap_mutations: bool,
    /// Never offer creation just because a previously opened volume went offline.
    pub existing: bool,
}

impl VaultConfig {
    fn validate_fields(&self) -> Result<(), String> {
        if self.name.trim().is_empty()
            || self.name.chars().any(char::is_control)
            || self.name.len() > 256
        {
            return Err(
                "Choose a vault name between 1 and 256 bytes without control characters.".into(),
            );
        }
        if !(1..=86400).contains(&self.default_ttl_secs) {
            return Err("Default approval duration must be between 1 and 86400 seconds.".into());
        }
        validate_path(&self.vault_path)?;
        match self.mount_mode {
            MountMode::Directory => validate_path(&self.mount_path)?,
            MountMode::DriveLetter => {
                drive_letter(&self.mount_path)?;
            }
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), String> {
        self.paths().map(|_| ())
    }

    /// Resolve on a worker before reserving under the session mutex.
    pub fn paths(&self) -> Result<VaultPaths, String> {
        let paths = self.resolve_paths(Resolution::Strict)?;
        if overlap(&paths.vault, &paths.mount) {
            return Err("The vault and mount paths must be separate, non-nested locations.".into());
        }
        Ok(paths)
    }

    /// Resolve the endpoints independently. A disconnected storage volume
    /// must not hide a reachable mount directory or its aliases.
    fn resolve_paths(&self, mode: Resolution) -> Result<VaultPaths, String> {
        self.validate_fields()?;
        let vault = resolved(Path::new(&self.vault_path), mode)?;
        let mount = match self.mount_mode {
            MountMode::Directory => resolved(Path::new(&self.mount_path), mode)?,
            MountMode::DriveLetter => {
                let letter = drive_letter(&self.mount_path)?;
                PathBuf::from(format!("{letter}:\\"))
            }
        };
        Ok(VaultPaths { vault, mount })
    }
}

fn drive_letter(value: &str) -> Result<char, String> {
    let drive = value.trim_end_matches(['\\', '/']);
    let letter = drive.strip_suffix(':').unwrap_or(drive);
    if !cfg!(windows) || letter.len() != 1 || !letter.as_bytes()[0].is_ascii_alphabetic() {
        return Err("Select a valid Windows drive letter.".into());
    }
    Ok(letter.as_bytes()[0].to_ascii_lowercase() as char)
}

fn validate_path(value: &str) -> Result<(), String> {
    let path = Path::new(value);
    if !path.is_absolute()
        || path.file_name().is_none()
        || value.contains('\0')
        || value.trim() != value
        || path.components().any(|c| c == Component::ParentDir)
    {
        return Err(format!(
            "Use an absolute, non-root path without parent traversal: {value}"
        ));
    }
    #[cfg(windows)]
    for component in path.components() {
        if let Component::Normal(part) = component {
            let part = part.to_string_lossy();
            if part.ends_with(['.', ' ']) || part.contains(':') {
                return Err("Invalid Windows path component.".into());
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Resolution {
    /// New paths and live reservations must resolve on this machine.
    Strict,
    /// Existing entries still reserve their names while storage is offline.
    Registered,
}

/// Resolves the deepest accessible ancestor of an already validated path.
/// Keep missing components, including the drive or share when even its
/// root is unavailable. Never apply this fallback to a mount request.
fn resolved(path: &Path, mode: Resolution) -> Result<PathBuf, String> {
    for parent in path.ancestors().take_while(|p| p.is_absolute()) {
        match fs::canonicalize(parent) {
            Ok(base) => {
                let suffix = path
                    .strip_prefix(parent)
                    .expect("ancestor must be a prefix");
                // Some platforms report NotFound for a child of a file.
                // That ancestor can reserve a stored name, but cannot host
                // a new vault or mount directory.
                if matches!(mode, Resolution::Strict)
                    && !suffix.as_os_str().is_empty()
                    && !base.is_dir()
                {
                    return Err(format!(
                        "'{}' is not an accessible directory.",
                        parent.display()
                    ));
                }
                return Ok(comparison_path(base.join(suffix)));
            }
            Err(_) if matches!(mode, Resolution::Registered) => continue,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if fs::symlink_metadata(parent).is_ok() {
                    return Err(format!("Cannot resolve link at '{}'.", parent.display()));
                }
            }
            Err(err) => return Err(format!("Cannot resolve '{}': {err}", parent.display())),
        }
    }
    if matches!(mode, Resolution::Registered) {
        return Ok(comparison_path(path.to_owned()));
    }
    Err(format!(
        "Cannot resolve '{}'. Check the volume is connected.",
        path.display()
    ))
}

#[cfg(windows)]
fn comparison_path(path: PathBuf) -> PathBuf {
    // canonicalize uses extended-length prefixes, unlike drive mount targets.
    let lower = path.to_string_lossy().to_lowercase();
    if let Some(unc) = lower.strip_prefix(r"\\?\unc\") {
        PathBuf::from(format!(r"\\{unc}"))
    } else {
        PathBuf::from(lower.strip_prefix(r"\\?\").unwrap_or(&lower))
    }
}

#[cfg(target_os = "macos")]
fn comparison_path(path: PathBuf) -> PathBuf {
    PathBuf::from(path.to_string_lossy().to_lowercase())
}

#[cfg(not(any(windows, target_os = "macos")))]
fn comparison_path(path: PathBuf) -> PathBuf {
    path
}

fn overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultPaths {
    vault: PathBuf,
    mount: PathBuf,
}

impl VaultPaths {
    pub fn check_conflict(&self, other: &Self) -> Result<(), String> {
        for candidate in [&self.vault, &self.mount] {
            if overlap(candidate, &other.vault) || overlap(candidate, &other.mount) {
                return Err(format!(
                    "'{}' overlaps another vault or mount.",
                    candidate.display()
                ));
            }
        }
        Ok(())
    }
}

pub fn suggested_vault_root() -> String {
    dirs::home_dir()
        .map(|home| {
            home.join(".manualbox-vaults")
                .to_string_lossy()
                .into_owned()
        })
        .unwrap_or_default()
}

/// Versioned local registry. The path is never supplied by JSON input.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultRegistry {
    version: u32,
    pub vaults: Vec<VaultConfig>,
    #[serde(skip)]
    path: PathBuf,
}

fn new_id() -> String {
    hex_id(&random_id())
}

impl VaultRegistry {
    /// Seed only an absent registry. Removing the last entry must leave a
    /// valid empty list, including across application restarts.
    pub fn load() -> Result<Self, String> {
        let home = dirs::home_dir().ok_or("Cannot locate your home directory.")?;
        let path = dirs::config_dir()
            .unwrap_or_else(|| home.join(".config"))
            .join("manualbox")
            .join("vaults.json");
        Self::load_at(path, &home)
    }

    pub(crate) fn load_at(path: PathBuf, home: &Path) -> Result<Self, String> {
        let parent = path.parent().ok_or("Registry path has no parent.")?;
        fs::create_dir_all(parent).map_err(|e| format!("Cannot create registry directory: {e}"))?;
        let _lock = SiblingLock::acquire(&path).map_err(|e| e.to_string())?;
        match fs::symlink_metadata(&path) {
            Ok(_) => return Self::read(&path),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("Cannot inspect registry: {e}")),
        }
        let storage = home.join(".manualbox");
        let (mount_mode, mount_path) = default_mount_target();
        let config = VaultConfig {
            id: new_id(),
            name: "Default Vault".into(),
            existing: !matches!(inspect(&storage), Ok(i) if matches!(i.status, "missing" | "emptyDirectory")),
            vault_path: storage.to_str().ok_or("Home path must be UTF-8.")?.into(),
            mount_mode,
            mount_path,
            default_ttl_secs: 30,
            trap_mutations: true,
        };
        let registry = Self {
            version: VERSION,
            vaults: vec![config],
            path,
        };
        registry.save()?;
        Ok(registry)
    }

    fn read(path: &Path) -> Result<Self, String> {
        let meta =
            fs::symlink_metadata(path).map_err(|e| format!("Cannot inspect registry: {e}"))?;
        if !meta.is_file() {
            return Err("The vault registry must be a regular file.".into());
        }
        let file = fs::File::open(path).map_err(|e| format!("Cannot open registry: {e}"))?;
        let mut registry: Self = serde_json::from_reader(io::BufReader::new(file))
            .map_err(|e| format!("Invalid registry '{}': {e}", path.display()))?;
        if registry.version != VERSION {
            return Err(format!(
                "Unsupported registry version {}.",
                registry.version
            ));
        }
        let mut ids = HashSet::new();
        for vault in &registry.vaults {
            if vault.id.len() != 32
                || !vault.id.bytes().all(|b| b.is_ascii_hexdigit())
                || !ids.insert(&vault.id)
            {
                return Err("Invalid or duplicate ID in the vault registry.".into());
            }
            vault.validate_fields()?;
        }
        registry.path = path.to_owned();
        Ok(registry)
    }

    /// Reads the latest complete registry published by any instance.
    /// Writers replace it atomically, so readers need no exclusive lock.
    /// A failed read must never fall back to a cached approval policy.
    pub(crate) fn snapshot(&self) -> Result<Self, String> {
        Self::read(&self.path)
    }

    fn save(&self) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        atomic_write_file(&self.path, &bytes).map_err(|e| format!("Cannot save registry: {e}"))
    }

    /// Re-read under the OS lock so independent GUI instances don't lose
    /// each other's edits. Publish in memory only after durable replacement.
    fn edit<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T, String>) -> Result<T, String> {
        let _lock = SiblingLock::acquire(&self.path).map_err(|e| e.to_string())?;
        let mut next = self.snapshot()?;
        let result = f(&mut next)?;
        next.save()?;
        *self = next;
        Ok(result)
    }

    fn index(&self, id: &str) -> Result<usize, String> {
        self.vaults
            .iter()
            .position(|v| v.id == id)
            .ok_or_else(|| "Vault is no longer registered.".into())
    }

    pub fn get(&self, id: &str) -> Result<VaultConfig, String> {
        Ok(self.vaults[self.index(id)?].clone())
    }

    fn check_paths(&self, config: &VaultConfig) -> Result<(), String> {
        let candidate = config.paths()?;
        for entry in &self.vaults {
            if entry.id != config.id {
                candidate.check_conflict(&entry.resolve_paths(Resolution::Registered)?)?;
            }
        }
        Ok(())
    }

    pub fn add(&mut self, mut config: VaultConfig) -> Result<String, String> {
        self.edit(|next| {
            let id = new_id();
            config.id = id.clone();
            next.check_paths(&config)?;
            next.vaults.push(config);
            Ok(id)
        })
    }

    pub fn update(&mut self, mut config: VaultConfig) -> Result<(), String> {
        self.edit(|next| {
            let i = next.index(&config.id)?;
            let previous = &next.vaults[i];
            if previous.vault_path != config.vault_path {
                return Err("Vault storage paths cannot be changed in place.".into());
            }
            config.existing = previous.existing;
            config.validate_fields()?;
            if previous.mount_path != config.mount_path
                || std::mem::discriminant(&previous.mount_mode)
                    != std::mem::discriminant(&config.mount_mode)
            {
                next.check_paths(&config)?;
            }
            next.vaults[i] = config;
            Ok(())
        })
    }

    /// Keep a created vault registered as existing even if the driver fails
    /// to mount it or its backing volume later disappears.
    pub fn mark_existing(&mut self, id: &str) -> Result<(), String> {
        self.edit(|next| {
            let i = next.index(id)?;
            next.vaults[i].existing = true;
            Ok(())
        })
    }

    /// Forget a local entry. The vault, backups and mount directory stay intact.
    pub fn remove(&mut self, id: &str) -> Result<(), String> {
        self.edit(|next| {
            let i = next.index(id)?;
            next.vaults.remove(i);
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(root: &Path, name: &str) -> VaultConfig {
        VaultConfig {
            id: String::new(),
            name: name.into(),
            vault_path: root.join(format!("data-{name}")).to_str().unwrap().into(),
            mount_path: root.join(format!("mount-{name}")).to_str().unwrap().into(),
            mount_mode: MountMode::Directory,
            default_ttl_secs: 30,
            trap_mutations: true,
            existing: false,
        }
    }

    #[test]
    fn bootstrap_crud_and_preserve_unregistered_data() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path();
        let path = root.join("config/vaults.json");
        fs::write(root.join(".manualbox"), b"MBX1").unwrap();
        let mut registry = VaultRegistry::load_at(path.clone(), root).unwrap();
        let default = registry.vaults[0].clone();
        assert_eq!(default.name, "Default Vault");
        assert!(default.existing);
        assert!(default.trap_mutations);
        assert_eq!(default.default_ttl_secs, 30);
        let id = registry.add(config(root, "work")).unwrap();
        let mut work = registry.get(&id).unwrap();
        work.default_ttl_secs = 900;
        work.trap_mutations = false;
        registry.mark_existing(&id).unwrap();
        registry.update(work).unwrap();
        let mut registry = VaultRegistry::load_at(path.clone(), root).unwrap();
        let work = registry.get(&id).unwrap();
        assert!(work.existing);
        assert_eq!(work.default_ttl_secs, 900);
        assert!(!work.trap_mutations);
        registry.remove(&id).unwrap();
        registry.remove(&default.id).unwrap();
        assert!(VaultRegistry::load_at(path.clone(), root)
            .unwrap()
            .vaults
            .is_empty());
        assert_eq!(fs::read(root.join(".manualbox")).unwrap(), b"MBX1");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn concurrent_editors_reload_and_invalid_registry_is_preserved() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path();
        let path = root.join("registry.json");
        let mut one = VaultRegistry::load_at(path.clone(), root).unwrap();
        let mut two = one.clone();
        let id = one.add(config(root, "first")).unwrap();
        two.add(config(root, "second")).unwrap();
        assert_eq!(two.get(&id).unwrap().name, "first");
        let guard = SiblingLock::acquire(&path).unwrap();
        assert!(one.remove(&id).is_err());
        drop(guard);
        fs::write(&path, b"{").unwrap();
        assert!(one.remove(&id).is_err());
        assert!(VaultRegistry::load_at(path.clone(), root).is_err());
        assert_eq!(fs::read(path).unwrap(), b"{");
    }

    #[test]
    fn duplicate_paths_aliases_and_cross_mount_nesting_are_rejected() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path();
        let mut reg = VaultRegistry::load_at(root.join("registry.json"), root).unwrap();
        let work = config(root, "work");
        reg.add(work.clone()).unwrap();
        let mut second = config(root, "workshop");
        let original = second.clone();
        second.vault_path = work.vault_path.clone();
        assert!(reg.add(second.clone()).is_err());
        second.vault_path = original.vault_path.clone();
        second.mount_path = work.mount_path.clone();
        assert!(reg.add(second.clone()).is_err());
        second.mount_path = root.join("data-work/nested").to_str().unwrap().into();
        assert!(reg.add(second.clone()).is_err());
        second.mount_path = root.join("data-workshop/nested").to_str().unwrap().into();
        assert!(second.validate().is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root, root.join("alias")).unwrap();
            second.mount_path = root.join("alias/mount-work/sub").to_str().unwrap().into();
            assert!(reg.add(second).is_err());
        }
        reg.add(original).unwrap();
    }

    #[test]
    fn offline_storage_does_not_block_unrelated_add_or_retarget() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path();
        let path = root.join("registry.json");
        let mut registry = VaultRegistry::load_at(path.clone(), root).unwrap();
        let volume = root.join("removable");
        fs::create_dir(&volume).unwrap();
        let offline = config(&volume, "offline");
        let offline_id = registry.add(offline.clone()).unwrap();

        // A non-directory ancestor makes canonicalization fail even when
        // the tests run as root. No actual removable media is required.
        fs::remove_dir(&volume).unwrap();
        fs::write(&volume, b"offline").unwrap();
        assert!(offline.paths().is_err());
        let id = registry.add(config(root, "online")).unwrap();
        let mut online = registry.get(&id).unwrap();
        online.mount_path = root.join("retargeted").to_string_lossy().into();
        registry.update(online.clone()).unwrap();
        let stored = registry.snapshot().unwrap();
        assert_eq!(stored.get(&id).unwrap().mount_path, online.mount_path);
        assert_eq!(
            stored.get(&offline_id).unwrap().vault_path,
            offline.vault_path
        );

        // The unavailable subtree still conflicts with a reachable ancestor.
        let before = fs::read(&path).unwrap();
        online.mount_path = volume.to_string_lossy().into();
        assert!(registry.update(online).unwrap_err().contains("overlaps"));
        assert_eq!(fs::read(path).unwrap(), before);
    }

    #[cfg(unix)]
    #[test]
    fn offline_entry_keeps_alias_checks_for_both_endpoints() {
        use std::os::unix::fs::symlink;
        let home = tempfile::tempdir().unwrap();
        let root = home.path();
        let mut registry = VaultRegistry::load_at(root.join("registry.json"), root).unwrap();
        let storage = root.join("storage");
        let mount = root.join("mount");
        fs::create_dir(&storage).unwrap();
        fs::create_dir(&mount).unwrap();
        symlink(&storage, root.join("storage-alias")).unwrap();
        symlink(&mount, root.join("mount-alias")).unwrap();
        let mut offline = config(root, "offline");
        offline.vault_path = root
            .join("storage-alias/volume/data")
            .to_string_lossy()
            .into();
        offline.mount_path = root.join("mount-alias/vault").to_string_lossy().into();
        registry.add(offline.clone()).unwrap();
        symlink(root.join("absent"), storage.join("volume")).unwrap();
        assert!(offline.paths().is_err());
        registry.add(config(root, "unrelated")).unwrap();

        for conflict in [storage, mount.join("vault/nested")] {
            let mut candidate = config(root, "other");
            candidate.vault_path = conflict.to_string_lossy().into();
            assert!(registry.add(candidate).unwrap_err().contains("overlaps"));
        }
    }

    #[test]
    fn invalid_ttl_and_paths_do_not_replace_settings() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let path = root.join("vaults.json");
        let mut reg = VaultRegistry::load_at(path.clone(), root).unwrap();
        let original = fs::read(&path).unwrap();
        let mut default = reg.vaults[0].clone();
        for seconds in [0, 86401, u64::MAX] {
            default.default_ttl_secs = seconds;
            assert!(reg.update(default.clone()).is_err());
        }
        default.default_ttl_secs = 30;
        default.mount_path = "relative".into();
        assert!(reg.update(default).is_err());
        assert_eq!(fs::read(path).unwrap(), original);
    }

    #[cfg(windows)]
    #[test]
    fn unavailable_drive_still_reserves_its_letter() {
        let Some(drive) = crate::backend::list_available_drive_letters()
            .into_iter()
            .next()
        else {
            return;
        };
        let home = tempfile::tempdir().unwrap();
        let root = home.path();
        let mut registry = VaultRegistry::load_at(root.join("registry.json"), root).unwrap();
        // Simulate a registry saved when this drive was attached.
        let mut offline = config(root, "external");
        offline.id = new_id();
        offline.vault_path = format!(r"{drive}\storage");
        registry.vaults = vec![offline];
        registry.save().unwrap();
        let id = registry.add(config(root, "local")).unwrap();
        let mut local = registry.get(&id).unwrap();
        local.mount_mode = MountMode::DriveLetter;
        local.mount_path = drive.to_lowercase();
        assert!(registry.update(local).unwrap_err().contains("overlaps"));
    }

    #[cfg(windows)]
    #[test]
    fn drive_paths_are_case_insensitive() {
        assert_eq!(drive_letter("M:\\").unwrap(), drive_letter("m:").unwrap());
        assert!(drive_letter("12:").is_err());
        assert!(overlap(
            &comparison_path(r"\\?\M:\vault".into()),
            Path::new("m:\\")
        ));
    }
}
