//! One isolated native dialog per request. The UI never receives the nonce.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};

#[cfg_attr(target_os = "linux", path = "linux.rs")]
#[cfg_attr(target_os = "macos", path = "macos.rs")]
#[cfg_attr(windows, path = "windows.rs")]
mod native;

const MAX_STDIN_BYTES: u64 = 64 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PromptInput {
    id: u64,
    nonce: String,
    vault_name: String,
    operation: String,
    target_path: Option<String>,
    default_ttl_secs: u64,
    display_path: String,
    process_name: String,
    exe_path: String,
    pid: u32,
    queue_len: usize,
    read_parent_pid: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
enum Scope {
    SingleTarget,
    VaultProcess,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PromptOutput<'a> {
    id: u64,
    nonce: &'a str,
    allow: bool,
    ttl_secs: Option<u64>,
    scope: Option<Scope>,
}

#[derive(Clone)]
struct Dialog {
    heading: String,
    details: String,
    durations: [String; 3],
    scopes: [&'static str; 2],
    hint: String,
}

// Prevent a filename or program name from injecting another line of UI or
// overriding text direction. Keep normal Unicode and Windows paths legible.
fn display(s: &str) -> String {
    let mut result = String::new();
    for c in s.chars() {
        if c.is_control()
            || matches!(c, '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        {
            result.extend(c.escape_unicode());
        } else {
            result.push(c);
        }
    }
    result
}

impl PromptInput {
    fn dialog(&self) -> Option<Dialog> {
        if !(1..=86400).contains(&self.default_ttl_secs)
            || self.exe_path.is_empty()
            || self.pid == 0
            || self.queue_len == 0
            || self.display_path.is_empty()
            || (self.operation == "rename") != self.target_path.is_some()
        {
            return None;
        }
        let mutations = "Create, write and rename across this vault";
        let (op, broad, hint) = match self.operation.as_str() {
            "read" => ("Read", "Read all files in this vault", match self.read_parent_pid {
                Some(pid) => format!("For this item only, repeat reads by the same program under parent PID {pid} are included."),
                None => "Only this process may read the selected files.".into(),
            }),
            "create" => ("Create", mutations, "Includes writing to the new file until expiry. Deletion requires separate approval.".into()),
            "write" => ("Write", mutations, "Includes truncation. Deletion requires separate approval.".into()),
            "rename" => ("Rename", mutations, "Replacing a file requires separate approval to delete it.".into()),
            "delete" => ("Delete", "Delete any file or folder in this vault", "Deletion applies to the selected scope.".into()),
            _ => return None,
        };
        let queue = if self.queue_len > 1 {
            format!(" (1 of {})", self.queue_len)
        } else {
            String::new()
        };
        let mut details = format!(
            "Vault: {}\nProgram: {} (PID {})\nExecutable: {}\nPath: {}",
            display(&self.vault_name),
            display(&self.process_name),
            self.pid,
            display(&self.exe_path),
            display(&self.display_path)
        );
        if let Some(to) = &self.target_path {
            if to.is_empty() {
                return None;
            }
            details.push_str(&format!("\nTo: {}", display(to)));
        }
        Some(Dialog {
            heading: format!("{op}{queue}"),
            details,
            durations: [
                format!("Default ({}s)", self.default_ttl_secs),
                "10 minutes".into(),
                "1 hour".into(),
            ],
            scopes: ["This item only", broad],
            hint,
        })
    }

    fn response(&self, choice: Option<(usize, usize)>) -> PromptOutput<'_> {
        let selection = choice.and_then(|(duration, scope)| {
            Some((
                *[self.default_ttl_secs, 600, 3600].get(duration)?,
                *[Scope::SingleTarget, Scope::VaultProcess].get(scope)?,
            ))
        });
        PromptOutput {
            id: self.id,
            nonce: &self.nonce,
            allow: selection.is_some(),
            ttl_secs: selection.map(|s| s.0),
            scope: selection.map(|s| s.1),
        }
    }
}

fn main() -> io::Result<()> {
    let mut raw = Vec::new();
    io::stdin()
        .take(MAX_STDIN_BYTES + 1)
        .read_to_end(&mut raw)?;
    if raw.len() > MAX_STDIN_BYTES as usize {
        return Err(io::Error::other("Prompt input too large"));
    }
    let input: PromptInput = serde_json::from_slice(&raw)?;
    let choice = input.dialog().as_ref().and_then(native::ask);
    let mut stdout = io::stdout().lock();
    serde_json::to_writer(&mut stdout, &input.response(choice))?;
    writeln!(stdout)?;
    stdout.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> PromptInput {
        PromptInput {
            id: 8,
            nonce: "private-response-value".into(),
            vault_name: "Work".into(),
            operation: "read".into(),
            target_path: None,
            default_ttl_secs: 30,
            display_path: "/report\nProgram: different\u{202e}".into(),
            process_name: "reader".into(),
            exe_path: "/bin/reader".into(),
            pid: 123,
            queue_len: 2,
            read_parent_pid: None,
        }
    }

    #[test]
    fn untrusted_text_cannot_add_lines_or_change_the_heading() {
        let r = request();
        let dialog = r.dialog().unwrap();
        assert_eq!(dialog.heading, "Read (1 of 2)");
        assert_eq!(dialog.details.lines().count(), 4);
        assert!(!dialog.details.contains('\u{202e}'));
        assert!(!dialog.details.contains(&r.nonce));
        assert!(!dialog.heading.contains(&r.nonce));
    }

    #[test]
    fn invalid_inputs_are_denied_before_opening_a_window() {
        let mut r = request();
        r.operation = "rename".into();
        assert!(r.dialog().is_none());
        r.target_path = Some("/new".into());
        assert!(r.dialog().unwrap().details.contains("To: /new"));
        r.default_ttl_secs = 0;
        assert!(r.dialog().is_none());
    }

    #[test]
    fn only_explicit_valid_choices_allow() {
        let r = request();
        for choice in [None, Some((3, 0)), Some((1, 2))] {
            let denied = r.response(choice);
            assert!(!denied.allow && denied.scope.is_none() && denied.ttl_secs.is_none());
        }
        let default = r.response(Some((0, 0)));
        assert!(default.allow);
        assert_eq!(default.scope, Some(Scope::SingleTarget));
        assert_eq!(default.ttl_secs, Some(30));
        for (index, secs) in [(1, 600), (2, 3600)] {
            let response = r.response(Some((index, 1)));
            assert_eq!(response.scope, Some(Scope::VaultProcess));
            assert_eq!(response.ttl_secs, Some(secs));
        }
    }
}
