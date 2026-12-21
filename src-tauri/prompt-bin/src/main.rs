//! Isolated, single-use approval window. The parent provides a bounded
//! request over stdin. Only the Rust helper sees the reply nonce. A valid
//! response is written once to stdout before the process exits.

// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State, WindowEvent};

/// Maximum stdin payload size (64 KiB) to prevent abuse.
const MAX_STDIN_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct PromptInput {
    id: u64,
    #[serde(skip_serializing)]
    nonce: String,
    vault_id: String,
    vault_name: String,
    operation: String,
    target_path: Option<String>,
    default_ttl_secs: u64,
    display_path: String,
    process_name: String,
    exe_path: Option<String>,
    pid: u32,
    queue_len: usize,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Scope {
    SingleTarget,
    VaultProcess,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PromptOutput<'a> {
    id: u64,
    nonce: &'a str,
    allow: bool,
    ttl_secs: Option<u64>,
    scope: Option<Scope>,
}

struct PromptState {
    input: PromptInput,
    decided: AtomicBool,
}

impl PromptState {
    fn emit_decision_once(&self, allow: bool, ttl_secs: Option<u64>, scope: Option<Scope>) {
        if self.decided.swap(true, Ordering::SeqCst) {
            return;
        }
        let out = PromptOutput {
            id: self.input.id,
            nonce: &self.input.nonce,
            allow,
            ttl_secs,
            scope,
        };
        if let Ok(line) = serde_json::to_string(&out) {
            let mut stdout = io::stdout().lock();
            let _ = writeln!(stdout, "{line}");
            let _ = stdout.flush();
        }
    }
}

#[tauri::command]
fn get_pending_prompt(state: State<'_, PromptState>) -> PromptInput {
    state.input.clone()
}

#[tauri::command]
fn respond_access_prompt(
    app: AppHandle,
    state: State<'_, PromptState>,
    id: u64,
    allow: bool,
    ttl_secs: Option<u64>,
    scope: Option<Scope>,
) -> Result<bool, String> {
    if id != state.input.id {
        return Err("Prompt ID mismatch.".into());
    }
    let allowed = allow
        && scope.is_some()
        && ttl_secs.is_some_and(|secs| {
            (1..=86400).contains(&secs) && [state.input.default_ttl_secs, 600, 3600].contains(&secs)
        });
    state.emit_decision_once(allowed, ttl_secs, scope);
    app.exit(0);
    Ok(true)
}

fn read_prompt_from_stdin() -> Result<PromptInput, String> {
    let mut raw = String::new();
    io::stdin()
        .take(MAX_STDIN_BYTES + 1)
        .read_to_string(&mut raw)
        .map_err(|e| format!("Failed to read prompt input from stdin: {e}"))?;
    if raw.len() > MAX_STDIN_BYTES as usize {
        return Err("Prompt input too large.".into());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Empty prompt input on stdin.".into());
    }
    serde_json::from_str::<PromptInput>(trimmed)
        .map_err(|e| format!("Invalid prompt JSON on stdin: {e}"))
}

fn main() {
    let input = match read_prompt_from_stdin() {
        Ok(inp) => inp,
        Err(err) => {
            eprintln!("manualbox-prompt: {err}");
            std::process::exit(1);
        }
    };

    let state = PromptState {
        input,
        decided: AtomicBool::new(false),
    };

    tauri::Builder::default()
        .manage(state)
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { .. } = event {
                let st = window.app_handle().state::<PromptState>();
                st.emit_decision_once(false, None, None);
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_pending_prompt,
            respond_access_prompt,
        ])
        .run(tauri::generate_context!())
        .expect("error while running manualbox-prompt");
}
