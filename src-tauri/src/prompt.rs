//! A single FIFO dispatcher shows prompts from all mounted vaults. The
//! parent owns the deadline, cancellation and verification of each response.
//! Only the helper reads stdin. No secret or encryption key enters this queue.
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use tauri::AppHandle;
use tauri_plugin_notification::NotificationExt;

use crate::access::{AccessPrompter, ApprovalScope, PromptDecision, PromptRequest};

#[cfg(windows)]
const PROMPT_BIN_NAME: &str = "manualbox-prompt.exe";
#[cfg(not(windows))]
const PROMPT_BIN_NAME: &str = "manualbox-prompt";
const TIMEOUT: Duration = Duration::from_secs(120);
const MAX_INPUT: usize = 64 * 1024;
const MAX_OUTPUT: u64 = 4096;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PromptStdinPayload<'a> {
    #[serde(flatten)]
    request: &'a PromptRequest,
    nonce: &'a str,
    queue_len: usize,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PromptStdoutDecision {
    id: u64,
    nonce: String,
    allow: bool,
    ttl_secs: Option<u64>,
    scope: Option<ApprovalScope>,
}

struct PendingPrompt {
    request: PromptRequest,
    deadline: Instant,
    responder: mpsc::Sender<PromptDecision>,
}

#[derive(Default)]
struct Queue {
    pending: VecDeque<PendingPrompt>,
    active: Option<PromptRequest>,
    shutdown: bool,
}

type NotifyCallback = Arc<dyn Fn(&PromptRequest) + Send + Sync>;

/// The dispatcher owns the child. A cancellation token remains visible while
/// spawning, writing input, waiting for exit and reading the decision.
pub struct PromptManager {
    state: Arc<(Mutex<Queue>, Condvar)>,
}
struct Dispatcher {
    binary_override: Option<PathBuf>,
    notify_cb: Option<NotifyCallback>,
}

impl PromptManager {
    pub fn new(app: AppHandle) -> Arc<Self> {
        Self::new_with_config(
            None,
            Some(Arc::new(move |req| {
                let _ = app
                    .notification()
                    .builder()
                    .title("ManualBox")
                    .body(format!(
                        "{} requests {:?} access in {}",
                        req.process_name, req.operation, req.vault_name
                    ))
                    .show();
            })),
        )
    }

    pub fn new_with_config(
        binary_override: Option<PathBuf>,
        notify_cb: Option<NotifyCallback>,
    ) -> Arc<Self> {
        let mgr = Arc::new(Self {
            state: Arc::default(),
        });
        let state = mgr.state.clone();
        let dispatcher = Dispatcher {
            binary_override,
            notify_cb,
        };
        if let Err(e) = thread::Builder::new()
            .name("manualbox-prompt-dispatcher".into())
            .spawn(move || dispatcher.run(&state))
        {
            log::error!("Could not start prompt dispatcher: {e}");
            mgr.state.0.lock().unwrap().shutdown = true;
        }
        mgr
    }

    fn cancel(&self, matches: impl Fn(&PromptRequest) -> bool) {
        let mut st = self.state.0.lock().unwrap();
        st.pending.retain(|p| {
            if !matches(&p.request) {
                return true;
            }
            p.request.cancelled.store(true, Ordering::Release);
            let _ = p.responder.send(PromptDecision::DENY);
            false
        });
        if let Some(req) = st.active.as_ref().filter(|req| matches(req)) {
            req.cancelled.store(true, Ordering::Release);
        }
    }

    pub fn cancel_all(&self) {
        self.cancel(|_| true);
    }
}

impl Drop for PromptManager {
    fn drop(&mut self) {
        self.state.0.lock().unwrap().shutdown = true;
        self.cancel_all();
        self.state.1.notify_all();
    }
}

impl AccessPrompter for PromptManager {
    fn request_approval(&self, request: PromptRequest) -> PromptDecision {
        let (responder, rx) = mpsc::channel();
        {
            let mut st = self.state.0.lock().unwrap();
            if st.shutdown || request.cancelled.load(Ordering::Acquire) {
                return PromptDecision::DENY;
            }
            st.pending.push_back(PendingPrompt {
                request,
                deadline: Instant::now() + TIMEOUT,
                responder,
            });
            self.state.1.notify_one();
        }
        rx.recv_timeout(TIMEOUT).unwrap_or(PromptDecision::DENY)
    }

    fn cancel_for_vault(&self, vault_id: &str, generation: u64) {
        self.cancel(|req| req.vault_id == vault_id && req.generation == generation);
    }
}

impl Dispatcher {
    fn run(&self, (lock, cvar): &(Mutex<Queue>, Condvar)) {
        loop {
            let (item, queue_len) = {
                let mut st = lock.lock().unwrap();
                while st.pending.is_empty() && !st.shutdown {
                    st = cvar.wait(st).unwrap();
                }
                if st.shutdown {
                    return;
                }
                let item = st.pending.pop_front().unwrap();
                st.active = Some(item.request.clone());
                (item, st.pending.len() + 1)
            };
            let decision = self.execute(&item, queue_len);
            let mut st = lock.lock().unwrap();
            st.active = None;
            let response = if item.request.cancelled.load(Ordering::Acquire) {
                None
            } else {
                decision
            };
            let _ = item
                .responder
                .send(response.unwrap_or(PromptDecision::DENY));
        }
    }

    fn execute(&self, item: &PendingPrompt, queue_len: usize) -> Option<PromptDecision> {
        let request = &item.request;
        let expired =
            || request.cancelled.load(Ordering::Acquire) || Instant::now() >= item.deadline;
        if expired() {
            return None;
        }
        let path = self
            .resolve_prompt_binary()
            .map_err(|e| log::error!("{e}"))
            .ok()?;
        let nonce = format!(
            "{:032x}",
            (u128::from(OsRng.next_u64()) << 64) | u128::from(OsRng.next_u64())
        );
        let mut input = serde_json::to_vec(&PromptStdinPayload {
            request,
            nonce: &nonce,
            queue_len,
        })
        .ok()?;
        input.push(b'\n');
        if input.len() > MAX_INPUT {
            return None;
        }
        if let Some(notify) = &self.notify_cb {
            notify(request);
        }
        if expired() {
            return None;
        }
        let mut child = Command::new(path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let mut stdin = child.stdin.take()?;
        let stdout = child.stdout.take()?;
        // Pipe I/O can block on an unresponsive helper. Watch the deadline
        // independently, even if a descendant inherits an open pipe.
        let (tx, rx) = mpsc::channel();
        let pipe = thread::Builder::new().spawn(move || {
            if stdin.write_all(&input).is_err() {
                return;
            }
            drop(stdin);
            let mut output = String::new();
            if stdout
                .take(MAX_OUTPUT + 1)
                .read_to_string(&mut output)
                .is_ok()
                && output.len() <= MAX_OUTPUT as usize
            {
                let _ = tx.send(output);
            }
        });
        loop {
            if expired() || pipe.is_err() {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            match child.try_wait() {
                Ok(Some(status)) if status.success() => break,
                Ok(Some(_)) => return None,
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                Ok(None) => thread::sleep(Duration::from_millis(20)),
            }
        }
        let output = rx.recv_timeout(Duration::from_millis(500)).ok()?;
        if expired() {
            return None;
        }
        parse_verified_decision(&output, request, &nonce)
    }

    fn resolve_prompt_binary(&self) -> Result<PathBuf, String> {
        if let Some(ref custom) = self.binary_override {
            return Ok(custom.clone());
        }
        if let Ok(env_path) = std::env::var("MANUALBOX_PROMPT_BIN") {
            let trimmed = env_path.trim();
            if !trimmed.is_empty() {
                let p = PathBuf::from(trimmed);
                if p.is_file() {
                    return Ok(p);
                }
            }
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let sibling = dir.join(PROMPT_BIN_NAME);
                if sibling.is_file() {
                    return Ok(sibling);
                }
                // Check target-triple sidecar name if present alongside exe.
                if let Ok(entries) = std::fs::read_dir(dir) {
                    for entry in entries.flatten() {
                        let name = entry.file_name();
                        let s = name.to_string_lossy();
                        if s.starts_with("manualbox-prompt-") && entry.path().is_file() {
                            return Ok(entry.path());
                        }
                    }
                }
            }
        }
        if let Some(paths) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&paths) {
                let candidate = dir.join(PROMPT_BIN_NAME);
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
        }
        Err(format!(
            "Could not locate separate prompt binary '{PROMPT_BIN_NAME}' next to the ManualBox executable."
        ))
    }
}

fn parse_verified_decision(
    output: &str,
    req: &PromptRequest,
    nonce: &str,
) -> Option<PromptDecision> {
    let resp: PromptStdoutDecision = serde_json::from_str(output).ok()?;
    if resp.id != req.id || resp.nonce != nonce || !resp.allow {
        return None;
    }
    let secs = resp.ttl_secs?;
    if !(1..=86400).contains(&secs) || ![req.default_ttl_secs, 600, 3600].contains(&secs) {
        return None;
    }
    Some(PromptDecision {
        allow: true,
        ttl: Some(Duration::from_secs(secs)),
        scope: resp.scope?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::AccessOp;
    fn request(id: u64, generation: u64) -> PromptRequest {
        PromptRequest {
            id,
            generation,
            vault_id: "A".into(),
            vault_name: "Test".into(),
            operation: AccessOp::Read,
            display_path: "/tmp/secured/secret".into(),
            target_path: None,
            process_name: "cat".into(),
            exe_path: "/usr/bin/cat".into(),
            pid: std::process::id(),
            default_ttl_secs: 30,
            cancelled: Arc::default(),
        }
    }

    #[test]
    fn checks_entire_decision() {
        let req = request(7, 1);
        let ok = r#"{"id":7,"nonce":"abc","allow":true,"ttlSecs":600,"scope":"vaultProcess"}"#;
        let parse = |s: &str| parse_verified_decision(s, &req, "abc");
        assert_eq!(parse(ok).unwrap().scope, ApprovalScope::VaultProcess);
        for bad in [
            ok.replace("600", "601"),
            ok.replace("600", "0"),
            ok.replace("600", "null"),
            ok.replace("abc", "def"),
            ok.replace('7', "8"),
            ok.replace("vaultProcess", "all"),
            ok.replace("true", "false"),
            format!("{ok}{ok}"),
        ] {
            assert!(parse(&bad).is_none());
        }
    }

    #[cfg(unix)]
    #[test]
    fn cancellation_isolates_starting_active_and_remounted_sessions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let helper = dir.path().join("mock.py");
        std::fs::write(
            &helper,
            r#"#!/usr/bin/env python3
import sys, json, time
r = json.load(sys.stdin)
if r["id"] == 2: time.sleep(20)
print(json.dumps(dict(id=r["id"],nonce=r["nonce"],allow=True,scope='singleTarget',ttlSecs=30)))
"#,
        )
        .unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
        let (tx, rx) = mpsc::channel();
        let mgr = PromptManager::new_with_config(
            Some(helper),
            Some(Arc::new(move |req| {
                tx.send(req.id).unwrap();
                if req.id == 1 {
                    thread::sleep(Duration::from_millis(100));
                }
            })),
        );
        for id in 1..=2 {
            let m = mgr.clone();
            let pending = thread::spawn(move || m.request_approval(request(id, id)));
            assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), id);
            if id == 1 {
                mgr.cancel_for_vault("A", id);
            } else {
                let queue = |req| {
                    let mgr = mgr.clone();
                    thread::spawn(move || mgr.request_approval(req))
                };
                let queued = queue(request(10, id));
                let mut other = request(11, id);
                other.vault_id = "B".into();
                let independent = queue(other);
                let limit = Instant::now() + Duration::from_secs(2);
                while mgr.state.0.lock().unwrap().pending.len() < 2 {
                    assert!(Instant::now() < limit);
                    thread::sleep(Duration::from_millis(5));
                }
                mgr.cancel_for_vault("A", id);
                assert!(!queued.join().unwrap().allow);
                assert!(independent.join().unwrap().allow);
            }
            assert!(!pending.join().unwrap().allow);
        }
        assert!(mgr.request_approval(request(3, 3)).allow);
    }
}
