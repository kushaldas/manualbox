//! One access controller per mount. Approval is deliberately separate from
//! admission to I/O so prompts never block policy updates or unmount.
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard};
use std::time::{Duration, Instant};

use crate::process::{ProcessInfo, ReadOrigin};
use serde::{Deserialize, Serialize};

pub const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AccessOp {
    Read,
    Create,
    Write,
    Delete,
    Rename,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Group {
    Read,
    Mutate,
    Delete,
}
impl AccessOp {
    fn group(self) -> Group {
        match self {
            Self::Read => Group::Read,
            Self::Delete => Group::Delete,
            Self::Create | Self::Write | Self::Rename => Group::Mutate,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ApprovalScope {
    SingleTarget,
    VaultProcess,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PromptDecision {
    pub allow: bool,
    pub ttl: Option<Duration>,
    pub scope: ApprovalScope,
}
impl PromptDecision {
    pub const DENY: Self = Self {
        allow: false,
        ttl: None,
        scope: ApprovalScope::SingleTarget,
    };
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PromptRequest {
    pub id: u64,
    pub vault_id: String,
    pub vault_name: String,
    pub operation: AccessOp,
    pub display_path: String,
    pub target_path: Option<String>,
    pub process_name: String,
    pub exe_path: String,
    pub pid: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_parent_pid: Option<u32>,
    pub default_ttl_secs: u64,
    #[serde(skip)]
    pub generation: u64,
    // Shared by requests issued under one instance of the mount policy.
    #[serde(skip)]
    pub(crate) cancelled: Arc<AtomicBool>,
}

#[derive(Debug, Clone)]
pub struct AccessAuditEvent {
    pub operation: AccessOp,
    pub display_path: String,
    pub process_name: String,
    pub pid: u32,
    pub allowed: bool,
    pub cached: bool,
}
pub type AuditCallback = Arc<dyn Fn(AccessAuditEvent) + Send + Sync>;

pub trait AccessPrompter: Send + Sync {
    fn request_approval(&self, req: PromptRequest) -> PromptDecision;
    fn cancel_for_vault(&self, _vault_id: &str, _generation: u64) {}
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Entry {
    pub parent: u64,
    pub name: String,
    pub ino: Option<u64>,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Target {
    File(u64),
    Entry(Entry),
    Rename(Entry, Entry),
}

impl Target {
    /// Match Windows lookup semantics without changing either displayed
    /// spelling or the name eventually written to the directory.
    fn cache_key(self) -> Self {
        #[cfg(windows)]
        {
            fn folded(mut entry: Entry) -> Entry {
                entry.name = entry.name.to_lowercase();
                entry.path = entry.path.to_lowercase();
                entry
            }
            match self {
                Self::Entry(entry) => Self::Entry(folded(entry)),
                Self::Rename(from, to) => Self::Rename(folded(from), folded(to)),
                file => file,
            }
        }
        #[cfg(not(windows))]
        {
            self
        }
    }
}

#[derive(Default)]
struct Cache {
    targets: HashMap<(ProcessInfo, AccessOp, Target), (Instant, bool)>,
    vault: HashMap<(ProcessInfo, Group), Instant>,
    repeat_reads: HashMap<(ReadOrigin, u64), Instant>,
}

pub(crate) struct Policy {
    name: String,
    ttl: Duration,
    trap_mutations: bool,
    cancelled: Arc<AtomicBool>,
}

pub(crate) struct Grant {
    process: ProcessInfo,
    origin: Option<ReadOrigin>,
    expires: Instant,
    cancelled: Arc<AtomicBool>,
}

pub struct AccessController {
    vault_id: String,
    generation: u64,
    policy: RwLock<Policy>,
    cache: Mutex<Cache>,
    prompter: Arc<dyn AccessPrompter>,
    audit_cb: Option<AuditCallback>,
    next_id: AtomicU64,
}

impl AccessController {
    pub fn new(
        vault_id: String,
        name: String,
        generation: u64,
        ttl: Duration,
        trap_mutations: bool,
        prompter: Arc<dyn AccessPrompter>,
        audit_cb: Option<AuditCallback>,
    ) -> Self {
        Self {
            vault_id,
            generation,
            prompter,
            audit_cb,
            policy: RwLock::new(Policy {
                name,
                ttl,
                trap_mutations,
                cancelled: Arc::default(),
            }),
            cache: Mutex::default(),
            next_id: AtomicU64::new(1),
        }
    }

    fn invalidate(&self, policy: &Policy) {
        policy.cancelled.store(true, Ordering::Release);
        self.prompter
            .cancel_for_vault(&self.vault_id, self.generation);
        *self.cache.lock().unwrap() = Cache::default();
    }

    pub fn set_policy(&self, name: String, ttl: Duration, trap_mutations: bool) {
        let mut policy = self.policy.write().unwrap();
        let closed = policy.cancelled.load(Ordering::Acquire);
        self.invalidate(&policy);
        *policy = Policy {
            name,
            ttl,
            trap_mutations,
            cancelled: Arc::new(AtomicBool::new(closed)),
        };
    }

    /// Drain admitted I/O before flushing. Outstanding prompts hold no guard.
    #[expect(
        clippy::readonly_write_lock,
        reason = "Wait for all in-flight operations to release their read guards"
    )]
    pub fn close(&self) {
        let policy = self.policy.write().unwrap();
        self.invalidate(&policy);
    }

    /// A failed pre-unmount flush can keep the mount running. A fresh token
    /// ensures delayed responses from before the failed flush stay invalid.
    pub fn resume(&self) {
        self.policy.write().unwrap().cancelled = Arc::default();
    }

    // Keep this shared guard for the duration of a callback's actual I/O.
    // Unmount and policy changes take the exclusive side, never during a prompt.
    pub(crate) fn enter(&self, grants: &[Grant]) -> Option<RwLockReadGuard<'_, Policy>> {
        let policy = self.policy.read().unwrap();
        if policy.cancelled.load(Ordering::Acquire)
            || grants.iter().any(|g| {
                g.cancelled.load(Ordering::Acquire)
                    || !g.process.is_current()
                    || g.origin
                        .as_ref()
                        .is_some_and(|origin| g.process.read_origin().as_ref() != Some(origin))
                    || Instant::now() >= g.expires
            })
        {
            return None;
        }
        Some(policy)
    }

    /// Decide whether to proceed, but leave final admission to enter(). The
    /// display callback runs only on a cache miss. Its lock must be released
    /// before the prompt is queued, even if another thread changes the policy.
    pub(crate) fn authorize(
        &self,
        process: &ProcessInfo,
        op: AccessOp,
        target: Target,
        display_path: impl FnOnce() -> Option<String>,
    ) -> Option<Grant> {
        if !process.is_current() {
            return None;
        }
        let policy = self.policy.read().unwrap();
        if policy.cancelled.load(Ordering::Acquire) || !(1..=86400).contains(&policy.ttl.as_secs())
        {
            return None;
        }
        let grant = |expires| Grant {
            process: process.clone(),
            origin: None,
            expires,
            cancelled: policy.cancelled.clone(),
        };
        let now = Instant::now();
        if !policy.trap_mutations && op != AccessOp::Read {
            return Some(grant(now + policy.ttl));
        }
        let target_path = match &target {
            Target::Rename(_, dest) => Some(dest.path.clone()),
            _ => None,
        };
        // A specific denial takes priority over a broader grant.
        let key = (process.clone(), op, target.cache_key());
        let scope_key = (process.clone(), op.group());
        {
            let cache = self.cache.lock().unwrap();
            if let Some(&(expires, allowed)) = cache.targets.get(&key) {
                if expires > now {
                    return allowed.then(|| grant(expires));
                }
            }
            if let Some(&expires) = cache.vault.get(&scope_key) {
                if expires > now {
                    return Some(grant(expires));
                }
            }
        }
        // Avoid parent lookups on ordinary process hits. Only a positive
        // single-file read may be reused by a different process instance.
        let repeat_key = match (op, &key.2) {
            (AccessOp::Read, Target::File(ino)) => {
                process.read_origin().map(|origin| (origin, *ino))
            }
            _ => None,
        };
        {
            let mut cache = self.cache.lock().unwrap();
            if let Some(repeat) = &repeat_key {
                if let Some(&expires) = cache.repeat_reads.get(repeat) {
                    if expires > Instant::now() {
                        return Some(Grant {
                            origin: Some(repeat.0.clone()),
                            ..grant(expires)
                        });
                    }
                }
            }
            // Prune on misses only so large sequential copies stay cheap.
            cache.targets.retain(|_, (expires, _)| *expires > now);
            cache.vault.retain(|_, expires| *expires > now);
            cache.repeat_reads.retain(|_, expires| *expires > now);
        }
        let display_path = display_path()?;
        let req = PromptRequest {
            id: self.next_id.fetch_add(1, Ordering::Relaxed),
            vault_id: self.vault_id.clone(),
            vault_name: policy.name.clone(),
            generation: self.generation,
            cancelled: policy.cancelled.clone(),
            operation: op,
            display_path: display_path.clone(),
            target_path,
            process_name: process.name(),
            pid: process.pid,
            read_parent_pid: repeat_key.as_ref().map(|(origin, _)| origin.parent.pid),
            exe_path: process.exe_path.to_string_lossy().into_owned(),
            default_ttl_secs: policy.ttl.as_secs(),
        };
        let cancelled = policy.cancelled.clone();
        drop(policy);

        let decision = self.prompter.request_approval(req);
        let policy = self.policy.read().unwrap();
        if cancelled.load(Ordering::Acquire) || !process.is_current() {
            return None;
        }
        let ttl = decision.ttl.unwrap_or(policy.ttl);
        let allowed = decision.allow
            && decision.ttl.is_some()
            && [
                policy.ttl,
                Duration::from_secs(600),
                Duration::from_secs(3600),
            ]
            .contains(&ttl);
        // A denial suppresses prompt storms only for the requested target.
        let duration = if allowed {
            ttl
        } else {
            policy.ttl.min(DEFAULT_CACHE_TTL)
        };
        let expires = Instant::now() + duration;
        let repeat_key = repeat_key.filter(|(origin, _)| {
            allowed
                && decision.scope == ApprovalScope::SingleTarget
                && process.read_origin().as_ref() == Some(origin)
        });
        {
            let mut cache = self.cache.lock().unwrap();
            if allowed && decision.scope == ApprovalScope::VaultProcess {
                cache.vault.insert(scope_key, expires);
            } else {
                cache.targets.insert(key, (expires, allowed));
                if let Some(repeat) = repeat_key {
                    cache.repeat_reads.insert(repeat, expires);
                }
            }
        }
        drop(policy);
        if let Some(cb) = &self.audit_cb {
            cb(AccessAuditEvent {
                operation: op,
                display_path,
                process_name: process.name(),
                pid: process.pid,
                allowed,
                cached: false,
            });
        }
        allowed.then(|| Grant {
            process: process.clone(),
            origin: None,
            expires,
            cancelled,
        })
    }

    /// Called only from the successful regular-file create path under enter().
    pub(crate) fn grant_created_write(&self, ino: u64, grant: &Grant) {
        self.cache.lock().unwrap().targets.insert(
            (grant.process.clone(), AccessOp::Write, Target::File(ino)),
            (grant.expires, true),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::lookup_process;
    use std::collections::VecDeque;
    use AccessOp::*;
    use ApprovalScope::*;

    struct Planned(Mutex<VecDeque<PromptDecision>>);
    impl AccessPrompter for Planned {
        fn request_approval(&self, _: PromptRequest) -> PromptDecision {
            self.0
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected prompt")
        }
    }
    fn controller(replies: Vec<PromptDecision>) -> AccessController {
        AccessController::new(
            "vault".into(),
            "Vault".into(),
            1,
            DEFAULT_CACHE_TTL,
            true,
            Arc::new(Planned(Mutex::new(replies.into()))),
            None,
        )
    }
    fn allow(ttl: u64, scope: ApprovalScope) -> PromptDecision {
        PromptDecision {
            allow: true,
            ttl: Some(Duration::from_secs(ttl)),
            scope,
        }
    }

    #[test]
    fn separate_groups_and_target_denial_precedence() {
        let c = controller(vec![
            PromptDecision::DENY,
            allow(600, VaultProcess),
            allow(3600, VaultProcess),
            PromptDecision::DENY,
        ]);
        let p = lookup_process(std::process::id()).unwrap();
        let ask = |op, ino| c.authorize(&p, op, Target::File(ino), || Some("test".into()));
        assert!(ask(Read, 1).is_none());
        let grant = ask(Read, 2).unwrap();
        assert_eq!(ask(Read, 3).unwrap().expires, grant.expires);
        assert!(ask(Read, 1).is_none());
        let create = ask(Create, 4).unwrap();
        assert_eq!(ask(Write, 2).unwrap().expires, create.expires);
        assert_eq!(ask(Rename, 1).unwrap().expires, create.expires);
        assert!(ask(Delete, 3).is_none());
        c.set_policy("name".into(), DEFAULT_CACHE_TTL, false);
        assert!(c.enter(&[grant]).is_none());
        assert!(ask(Delete, 3).is_some());
        c.close();
        assert!(ask(Delete, 3).is_none());
    }

    #[test]
    fn creation_reuses_remaining_deadline_and_expiry_reprompts() {
        let c = controller(vec![allow(30, SingleTarget), PromptDecision::DENY]);
        let p = lookup_process(std::process::id()).unwrap();
        let grant = c
            .authorize(&p, Create, Target::File(2), || Some("test".into()))
            .unwrap();
        c.grant_created_write(3, &grant);
        let ask = || c.authorize(&p, Write, Target::File(3), || Some("test".into()));
        assert_eq!(ask().unwrap().expires, grant.expires);
        c.cache
            .lock()
            .unwrap()
            .targets
            .values_mut()
            .for_each(|entry| entry.0 = Instant::now());
        assert!(ask().is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sibling_grants_share_only_single_file_reads_and_never_renew() {
        use std::process::{Command, Stdio};

        // Keep both instances alive so enter() can verify the actual caller.
        let spawn = || Command::new("cat").stdin(Stdio::piped()).spawn().unwrap();
        let mut first = spawn();
        let mut second = spawn();
        let a = lookup_process(first.id()).unwrap();
        let b = lookup_process(second.id()).unwrap();
        let c = controller(vec![
            allow(30, SingleTarget),
            PromptDecision::DENY,
            allow(30, SingleTarget),
            PromptDecision::DENY,
            allow(600, VaultProcess),
            PromptDecision::DENY,
        ]);
        let ask = |p, op, ino| c.authorize(p, op, Target::File(ino), || Some("item".into()));
        let original = ask(&a, Read, 1).unwrap();
        let repeat = ask(&b, Read, 1).unwrap();
        assert_eq!(repeat.expires, original.expires);
        assert!(c.enter(&[repeat]).is_some());
        c.cache
            .lock()
            .unwrap()
            .repeat_reads
            .values_mut()
            .for_each(|deadline| *deadline = Instant::now());
        assert!(ask(&b, Read, 1).is_none());
        assert!(ask(&a, Write, 1).is_some());
        assert!(ask(&b, Write, 1).is_none());
        assert!(ask(&a, Read, 2).is_some());
        assert!(ask(&b, Read, 2).is_none());
        first.wait().unwrap();
        second.wait().unwrap();
    }
}
