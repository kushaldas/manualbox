use std::collections::VecDeque;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;

use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tauri::AppHandle;
use tauri_plugin_notification::NotificationExt;

use crate::access::{AccessPrompter, PromptRequest};

#[cfg(windows)]
const PROMPT_BIN_NAME: &str = "manualbox-prompt.exe";
#[cfg(not(windows))]
const PROMPT_BIN_NAME: &str = "manualbox-prompt";

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct PromptStdinPayload {
    id: u64,
    nonce: String,
    display_path: String,
    process_name: String,
    exe_path: Option<String>,
    pid: u32,
    queue_len: usize,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PromptStdoutDecision {
    id: u64,
    nonce: String,
    allow: bool,
}

struct PendingPrompt {
    request: PromptRequest,
    responder: SyncSender<bool>,
}

struct QueueState {
    queue: VecDeque<PendingPrompt>,
    shutdown: bool,
}

type NotifyCallback = Arc<dyn Fn(&PromptRequest) + Send + Sync>;

/// Executes the isolated `manualbox-prompt` binary one request at a time in FIFO order.
///
/// Security properties:
/// - Prompt payloads are passed over `stdin` (never CLI args, avoiding process-list path leaks).
/// - Each request carries a random 128-bit `nonce` that must be echoed back with `id` on `stdout`.
/// - Any crash, non-zero exit, window close, missing binary, or nonce mismatch fails closed (`false`).
/// - `cancel_all()` kills any active child process immediately and denies all queued requests.
pub struct PromptManager {
    state: Arc<(Mutex<QueueState>, Condvar)>,
    active_child: Arc<Mutex<Option<Child>>>,
    binary_override: Option<PathBuf>,
    notify_cb: Option<NotifyCallback>,
}

impl PromptManager {
    pub fn new(app: AppHandle) -> Arc<Self> {
        let notify_cb: NotifyCallback = Arc::new(move |req: &PromptRequest| {
            let _ = app
                .notification()
                .builder()
                .title("ManualBox")
                .body(format!(
                    "{} is accessing {}",
                    req.process_name, req.display_path
                ))
                .show();
        });
        Self::new_with_config(None, Some(notify_cb))
    }

    pub fn new_with_config(
        binary_override: Option<PathBuf>,
        notify_cb: Option<NotifyCallback>,
    ) -> Arc<Self> {
        let mgr = Arc::new(Self {
            state: Arc::new((
                Mutex::new(QueueState {
                    queue: VecDeque::new(),
                    shutdown: false,
                }),
                Condvar::new(),
            )),
            active_child: Arc::new(Mutex::new(None)),
            binary_override,
            notify_cb,
        });

        let bg = Arc::clone(&mgr);
        let _ = thread::Builder::new()
            .name("manualbox-prompt-dispatcher".into())
            .spawn(move || bg.dispatcher_loop());

        mgr
    }

    /// Cancel any running `manualbox-prompt` child process and deny all queued prompts.
    pub fn cancel_all(&self) {
        let drained: Vec<PendingPrompt> = {
            let (lock, _) = &*self.state;
            let mut st = lock.lock().unwrap();
            st.queue.drain(..).collect()
        };
        for item in drained {
            let _ = item.responder.send(false);
        }
        if let Some(child) = self.active_child.lock().unwrap().as_mut() {
            let _ = child.kill();
        }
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

    fn dispatcher_loop(&self) {
        let (lock, cvar) = &*self.state;
        loop {
            let (item, queue_len) = {
                let mut st = lock.lock().unwrap();
                loop {
                    if st.shutdown {
                        return;
                    }
                    if let Some(front) = st.queue.pop_front() {
                        let total = st.queue.len() + 1;
                        break (front, total);
                    }
                    st = cvar.wait(st).unwrap();
                }
            };

            if let Some(cb) = &self.notify_cb {
                cb(&item.request);
            }

            let decision = self.execute_prompt_binary(&item.request, queue_len);
            let _ = item.responder.send(decision);
        }
    }

    fn execute_prompt_binary(&self, req: &PromptRequest, queue_len: usize) -> bool {
        let bin_path = match self.resolve_prompt_binary() {
            Ok(p) => p,
            Err(err) => {
                log::error!("{err}");
                return false;
            }
        };

        let nonce = generate_nonce_hex();
        let payload = PromptStdinPayload {
            id: req.id,
            nonce: nonce.clone(),
            display_path: req.display_path.clone(),
            process_name: req.process_name.clone(),
            exe_path: req.exe_path.clone(),
            pid: req.pid,
            queue_len,
        };
        let Ok(json_line) = serde_json::to_string(&payload) else {
            return false;
        };

        run_prompt_child(&bin_path, &json_line, req.id, &nonce, &self.active_child)
    }
}

impl Drop for PromptManager {
    fn drop(&mut self) {
        self.cancel_all();
        let (lock, cvar) = &*self.state;
        let mut st = lock.lock().unwrap();
        st.shutdown = true;
        cvar.notify_all();
    }
}

impl AccessPrompter for PromptManager {
    fn request_approval(&self, req: PromptRequest) -> bool {
        let (tx, rx) = mpsc::sync_channel::<bool>(1);
        {
            let (lock, cvar) = &*self.state;
            let mut st = lock.lock().unwrap();
            if st.shutdown {
                return false;
            }
            st.queue.push_back(PendingPrompt {
                request: req,
                responder: tx,
            });
            cvar.notify_one();
        }
        // Block only this OS filesystem worker thread until the child prompt exits.
        rx.recv().unwrap_or(false)
    }
}

fn generate_nonce_hex() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    let mut out = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn parse_verified_decision(stdout_text: &str, expected_id: u64, expected_nonce: &str) -> bool {
    // Check lines from the end so any stray GUI toolkit log line cannot break parsing,
    // while strictly requiring exact id + nonce match.
    for line in stdout_text.lines().rev() {
        let trimmed = line.trim();
        if trimmed.is_empty() || !trimmed.starts_with('{') {
            continue;
        }
        if let Ok(resp) = serde_json::from_str::<PromptStdoutDecision>(trimmed) {
            return resp.id == expected_id && resp.nonce == expected_nonce && resp.allow;
        }
    }
    false
}

fn run_prompt_child(
    bin_path: &Path,
    stdin_json: &str,
    expected_id: u64,
    expected_nonce: &str,
    active_slot: &Arc<Mutex<Option<Child>>>,
) -> bool {
    let mut cmd = Command::new(bin_path);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            log::error!("Failed to spawn prompt binary '{}': {err}", bin_path.display());
            return false;
        }
    };

    if let Some(mut stdin) = child.stdin.take() {
        let write_ok = stdin.write_all(stdin_json.as_bytes()).is_ok()
            && stdin.write_all(b"\n").is_ok()
            && stdin.flush().is_ok();
        drop(stdin);
        if !write_ok {
            let _ = child.kill();
            let _ = child.wait();
            return false;
        }
    }

    let mut stdout_pipe = child.stdout.take();
    *active_slot.lock().unwrap() = Some(child);

    // Read stdout while the child runs; EOF occurs once the child exits or is killed.
    let mut stdout_buf = String::new();
    if let Some(pipe) = stdout_pipe.take() {
        let _ = pipe.take(64 * 1024).read_to_string(&mut stdout_buf);
    }

    let exit_ok = {
        let mut guard = active_slot.lock().unwrap();
        if let Some(mut c) = guard.take() {
            c.wait().map(|s| s.success()).unwrap_or(false)
        } else {
            false
        }
    };

    if !exit_ok {
        return false;
    }

    parse_verified_decision(&stdout_buf, expected_id, expected_nonce)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_matching_id_and_nonce() {
        let ok = r#"{"id":7,"nonce":"abcdef0123456789abcdef0123456789","allow":true}"#;
        assert!(parse_verified_decision(
            ok,
            7,
            "abcdef0123456789abcdef0123456789"
        ));
        // Wrong nonce fails closed
        assert!(!parse_verified_decision(ok, 7, "wrong"));
        // Wrong id fails closed
        assert!(!parse_verified_decision(
            ok,
            8,
            "abcdef0123456789abcdef0123456789"
        ));
        // Explicit deny returns false
        let deny = r#"{"id":7,"nonce":"abcdef0123456789abcdef0123456789","allow":false}"#;
        assert!(!parse_verified_decision(
            deny,
            7,
            "abcdef0123456789abcdef0123456789"
        ));
    }

    #[cfg(unix)]
    #[test]
    fn executes_external_prompt_binary_and_handles_cancel() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();

        // 1) Mock external prompt binary that echoes back allow=true with matching id & nonce.
        let allow_script = dir.path().join("mock-allow.py");
        std::fs::write(
            &allow_script,
            "#!/usr/bin/env python3\nimport json, sys\nreq = json.loads(sys.stdin.read())\nprint(json.dumps({'id': req['id'], 'nonce': req['nonce'], 'allow': True}))\n",
        )
        .unwrap();
        std::fs::set_permissions(&allow_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mgr = PromptManager::new_with_config(Some(allow_script), None);
        let allowed = mgr.request_approval(PromptRequest {
            id: 101,
            display_path: "/tmp/secured/file.txt".into(),
            process_name: "cat".into(),
            exe_path: Some("/usr/bin/cat".into()),
            pid: std::process::id(),
        });
        assert!(allowed);

        // 2) Mock external prompt binary that sleeps; cancel_all() must kill it & return false.
        let sleep_script = dir.path().join("mock-sleep.py");
        std::fs::write(
            &sleep_script,
            "#!/usr/bin/env python3\nimport sys, time\nsys.stdin.read()\ntime.sleep(30)\n",
        )
        .unwrap();
        std::fs::set_permissions(&sleep_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mgr2 = PromptManager::new_with_config(Some(sleep_script), None);
        let mgr2_cancel = Arc::clone(&mgr2);
        let handle = thread::spawn(move || {
            mgr2.request_approval(PromptRequest {
                id: 102,
                display_path: "/tmp/secured/wait.txt".into(),
                process_name: "cat".into(),
                exe_path: None,
                pid: std::process::id(),
            })
        });

        thread::sleep(std::time::Duration::from_millis(150));
        mgr2_cancel.cancel_all();
        assert!(!handle.join().unwrap());
    }
}
