use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::process::lookup_process;

pub const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PromptRequest {
    pub id: u64,
    pub display_path: String,
    pub process_name: String,
    pub exe_path: Option<String>,
    pub pid: u32,
}

#[derive(Debug, Clone)]
pub struct AccessAuditEvent {
    pub display_path: String,
    pub process_name: String,
    pub pid: u32,
    pub allowed: bool,
    pub cached: bool,
}

pub type AuditCallback = Arc<dyn Fn(AccessAuditEvent) + Send + Sync>;

/// Trait abstracting the interactive user prompt so tests can plug in mock approvers.
pub trait AccessPrompter: Send + Sync {
    fn request_approval(&self, req: PromptRequest) -> bool;
}

pub struct AccessController {
    ttl: Duration,
    cache: Mutex<HashMap<(u64, u32), (Instant, bool)>>,
    prompter: Arc<dyn AccessPrompter>,
    audit_cb: Option<AuditCallback>,
    next_id: AtomicU64,
}

impl AccessController {
    pub fn new(
        ttl: Duration,
        prompter: Arc<dyn AccessPrompter>,
        audit_cb: Option<AuditCallback>,
    ) -> Self {
        Self {
            ttl,
            cache: Mutex::new(HashMap::new()),
            prompter,
            audit_cb,
            next_id: AtomicU64::new(1),
        }
    }

    /// Authorize an access by `pid` to `ino` (`display_path`).
    /// Must be called WITHOUT holding any VFS lock!
    pub fn authorize(&self, ino: u64, display_path: String, pid: u32) -> bool {
        let Some(proc_info) = lookup_process(pid) else {
            return false;
        };

        let cache_key = (ino, pid);
        let now = Instant::now();

        {
            let cache = self.cache.lock().unwrap();
            if let Some(&(ts, allowed)) = cache.get(&cache_key) {
                if now.duration_since(ts) < self.ttl {
                    return allowed;
                }
            }
        }

        let req = PromptRequest {
            id: self.next_id.fetch_add(1, Ordering::Relaxed),
            display_path: display_path.clone(),
            process_name: proc_info.name.clone(),
            exe_path: proc_info.exe_path,
            pid,
        };

        let allowed = self.prompter.request_approval(req);

        {
            let mut cache = self.cache.lock().unwrap();
            cache.insert(cache_key, (Instant::now(), allowed));
        }

        if let Some(cb) = &self.audit_cb {
            cb(AccessAuditEvent {
                display_path,
                process_name: proc_info.name,
                pid,
                allowed,
                cached: false,
            });
        }

        allowed
    }

    pub fn clear_cache(&self) {
        self.cache.lock().unwrap().clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    struct CountingPrompter {
        allow: bool,
        calls: AtomicUsize,
    }

    impl AccessPrompter for CountingPrompter {
        fn request_approval(&self, _req: PromptRequest) -> bool {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.allow
        }
    }

    #[test]
    fn caches_decision_until_ttl_expires() {
        let prompter = Arc::new(CountingPrompter {
            allow: true,
            calls: AtomicUsize::new(0),
        });
        let ctrl = AccessController::new(Duration::from_millis(120), prompter.clone(), None);
        let pid = std::process::id();

        assert!(ctrl.authorize(2, "/mnt/a.txt".into(), pid));
        assert!(ctrl.authorize(2, "/mnt/a.txt".into(), pid));
        assert_eq!(prompter.calls.load(Ordering::SeqCst), 1);

        std::thread::sleep(Duration::from_millis(150));
        assert!(ctrl.authorize(2, "/mnt/a.txt".into(), pid));
        assert_eq!(prompter.calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn denies_missing_process() {
        let prompter = Arc::new(CountingPrompter {
            allow: true,
            calls: AtomicUsize::new(0),
        });
        let ctrl = AccessController::new(DEFAULT_CACHE_TTL, prompter.clone(), None);
        assert!(!ctrl.authorize(2, "/mnt/a.txt".into(), 0));
        assert_eq!(prompter.calls.load(Ordering::SeqCst), 0);
    }
}
