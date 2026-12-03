//! The review hook's entry in each coding agent's hook settings: one entry
//! added or removed, with every other setting kept raw and in order.

use std::path::Path;

use clap::ValueEnum as _;
use serde::Serialize;
use serde_json::Value;
use serde_json::value::{RawValue, to_raw_value};

use super::{RawObject, UniqueJson, Update, executable};
use crate::agent::{Client, InstallError};
use crate::origin::Origin;

/// The agent's time limit for the review hook, in seconds. It stays above
/// the hook's own 1800-second cap, so the hook always answers first and a
/// new limit never needs a reinstall.
const REVIEW_HOOK_TIMEOUT: u64 = 1_860;

/// Where and how one agent keeps its stop hooks.
#[derive(Debug, Clone, Copy)]
struct Layout {
    /// The user settings file, relative to the home directory.
    file: &'static str,
    /// The key under `hooks` that holds stop hooks.
    event: &'static str,
    /// Whether entries sit in `{"hooks": [...]}` groups or directly in the
    /// event's array.
    grouped: bool,
    /// Whether the file needs a top-level `"version": 1`.
    versioned: bool,
}

const fn layout(client: Client) -> Option<Layout> {
    let (file, event, grouped, versioned) = match client {
        Client::ClaudeCode => (".claude/settings.json", "Stop", true, false),
        Client::Codex => (".codex/hooks.json", "Stop", true, false),
        Client::Gemini => (".gemini/settings.json", "AfterAgent", true, false),
        Client::Cursor => (".cursor/hooks.json", "stop", false, true),
        // Kiro's stop hook documents no way for a command to continue the agent.
        Client::Kiro => return None,
    };
    Some(Layout {
        file,
        event,
        grouped,
        versioned,
    })
}

/// The settings file that holds `client`'s review hook, or `None` when the
/// review hook does not support `client`.
pub(in crate::agent) fn hook_file(client: Client) -> Option<&'static str> {
    layout(client).map(|layout| layout.file)
}

/// Whether `client` takes its hook as one shell string, whose quoting is
/// not documented on Windows for every such agent.
pub(in crate::agent) fn takes_a_shell_string(client: Client) -> bool {
    !matches!(client, Client::ClaudeCode)
}

/// `part` quoted for a POSIX shell, so spaces and quotes reach the program
/// as written.
fn quote(part: &str) -> String {
    format!("'{}'", part.replace('\'', r"'\''"))
}

/// The review hook entry this executable writes for `client`, with no
/// credential. Claude Code takes a program and arguments; the others take
/// one shell string.
fn review_hook(
    client: Client,
    origin: &Origin,
    max_findings: Option<u8>,
) -> Result<Value, InstallError> {
    let mut args = vec![
        "--base-url".to_owned(),
        origin.as_key(),
        "hook".to_owned(),
        "agent-stop".to_owned(),
    ];
    if client != Client::ClaudeCode {
        let name = client
            .to_possible_value()
            .map(|value| value.get_name().to_owned())
            .ok_or(InstallError::ReviewHookClient)?;
        args.extend(["--agent".to_owned(), name]);
    }
    if let Some(max) = max_findings {
        args.extend(["--max-findings".to_owned(), max.to_string()]);
    }
    let program = executable()?;
    let line = || {
        std::iter::once(program.as_str())
            .chain(args.iter().map(String::as_str))
            .map(quote)
            .collect::<Vec<_>>()
            .join(" ")
    };
    Ok(match client {
        Client::ClaudeCode => serde_json::json!({
            "type": "command",
            "command": program,
            "args": args,
            "timeout": REVIEW_HOOK_TIMEOUT,
        }),
        Client::Codex => serde_json::json!({
            "type": "command",
            "command": line(),
            "timeout": REVIEW_HOOK_TIMEOUT,
        }),
        Client::Gemini => serde_json::json!({
            "name": "proofline-review",
            "type": "command",
            "command": line(),
            // Gemini CLI counts hook time in milliseconds.
            "timeout": REVIEW_HOOK_TIMEOUT * 1_000,
        }),
        Client::Cursor => serde_json::json!({
            "command": line(),
            "timeout": REVIEW_HOOK_TIMEOUT,
            // The hook holds a stop sequence at most once anyway.
            "loop_limit": 1,
        }),
        Client::Kiro => return Err(InstallError::ReviewHookClient),
    })
}

/// `client`'s name on the command line, such as `claude-code`.
fn cli_name(client: Client) -> String {
    client
        .to_possible_value()
        .map_or_else(|| client.to_string(), |value| value.get_name().to_owned())
}

/// Whether a hook entry runs `hook agent-stop`, whoever wrote it.
fn is_review_hook(hook: &Value) -> bool {
    hook["args"].as_array().map_or_else(
        || {
            hook["command"].as_str().is_some_and(|command| {
                command.contains("'hook' 'agent-stop'") || command.contains(" hook agent-stop")
            })
        },
        |args| args.iter().any(|arg| arg == "agent-stop"),
    )
}

pub(in crate::agent) fn review_hook_snippet(
    client: Client,
    origin: &Origin,
    max_findings: Option<u8>,
) -> Result<String, InstallError> {
    let file = hook_file(client).ok_or(InstallError::ReviewHookClient)?;
    match add_review_hook(client, None, Path::new(file), origin, max_findings)? {
        Update::Change(bytes) => {
            String::from_utf8(bytes).map_err(|_| InstallError::InvalidConfig(client))
        }
        Update::Existing => Err(InstallError::InvalidConfig(client)),
    }
}

/// The settings document and its stop-hook items, each kept raw.
struct StopItems {
    client: Client,
    layout: Layout,
    document: RawObject,
    hooks: RawObject,
    items: Vec<Box<RawValue>>,
}

impl StopItems {
    fn read(client: Client, original: Option<&[u8]>, path: &Path) -> Result<Self, InstallError> {
        let layout = layout(client).ok_or(InstallError::ReviewHookClient)?;
        let shape = |problem: String| InstallError::Settings {
            path: path.to_owned(),
            problem,
        };
        let document = match original {
            None => RawObject(Vec::new()),
            Some(raw) => {
                serde_json::from_slice::<UniqueJson>(raw)
                    .map_err(|_| shape("it is not valid JSON or repeats a member".to_owned()))?;
                serde_json::from_slice(raw)
                    .map_err(|_| shape("its root must be an object".to_owned()))?
            }
        };
        let hooks = match document.0.iter().find(|(key, _)| key == "hooks") {
            Some((_, raw)) => serde_json::from_str::<RawObject>(raw.get())
                .map_err(|_| shape("hooks must be an object".to_owned()))?,
            None => RawObject(Vec::new()),
        };
        let items = match hooks.0.iter().find(|(key, _)| key == layout.event) {
            Some((_, raw)) => serde_json::from_str::<Vec<Box<RawValue>>>(raw.get())
                .map_err(|_| shape(format!("hooks.{} must be an array", layout.event)))?,
            None => Vec::new(),
        };
        Ok(Self {
            client,
            layout,
            document,
            hooks,
            items,
        })
    }

    /// The hook entries one item holds: a group's `hooks`, or the item.
    fn entries(&self, item: &RawValue) -> Vec<Value> {
        let Ok(parsed) = serde_json::from_str::<Value>(item.get()) else {
            return Vec::new();
        };
        if self.layout.grouped {
            parsed["hooks"].as_array().cloned().unwrap_or_default()
        } else {
            vec![parsed]
        }
    }

    fn bytes(mut self) -> Result<Update, InstallError> {
        let event = self.layout.event;
        if self.items.is_empty() {
            self.hooks.0.retain(|(key, _)| key != event);
        } else {
            set(&mut self.hooks, event, raw(self.client, &self.items)?);
        }
        if self.hooks.0.is_empty() {
            self.document.0.retain(|(key, _)| key != "hooks");
            // A file left holding only the version install added ends empty.
            if self.layout.versioned
                && matches!(self.document.0.as_slice(), [(key, value)] if key == "version" && value.get() == "1")
            {
                self.document.0.clear();
            }
        } else {
            set(&mut self.document, "hooks", raw(self.client, &self.hooks)?);
            if self.layout.versioned && !self.document.0.iter().any(|(key, _)| key == "version") {
                self.document
                    .0
                    .insert(0, ("version".to_owned(), raw(self.client, &1)?));
            }
        }
        let mut bytes = serde_json::to_vec_pretty(&self.document)
            .map_err(|_| InstallError::InvalidConfig(self.client))?;
        bytes.push(b'\n');
        Ok(Update::Change(bytes))
    }
}

/// Sets `key` in `object` to `value`, in place when present, else last.
fn set(object: &mut RawObject, key: &str, value: Box<RawValue>) {
    match object.0.iter_mut().find(|(existing, _)| existing == key) {
        Some((_, slot)) => *slot = value,
        None => object.0.push((key.to_owned(), value)),
    }
}

fn raw(client: Client, value: &impl Serialize) -> Result<Box<RawValue>, InstallError> {
    to_raw_value(value).map_err(|_| InstallError::InvalidConfig(client))
}

/// The settings with the review hook added, or `Existing` when that exact
/// hook is already there.
pub(in crate::agent) fn add_review_hook(
    client: Client,
    original: Option<&[u8]>,
    path: &Path,
    origin: &Origin,
    max_findings: Option<u8>,
) -> Result<Update, InstallError> {
    let hook = review_hook(client, origin, max_findings)?;
    let mut stop = StopItems::read(client, original, path)?;
    let installed: Vec<Value> = stop
        .items
        .iter()
        .flat_map(|item| stop.entries(item))
        .filter(is_review_hook)
        .collect();
    if installed.contains(&hook) {
        return Ok(Update::Existing);
    }
    // A second entry would run a second review at every stop.
    if !installed.is_empty() {
        return Err(InstallError::ReviewHookDiffers(cli_name(client)));
    }
    let item = if stop.layout.grouped {
        serde_json::json!({ "hooks": [hook] })
    } else {
        hook
    };
    stop.items.push(raw(client, &item)?);
    stop.bytes()
}

/// What removing the review hook found.
#[derive(Debug)]
pub(in crate::agent) enum Removal {
    /// No `hook agent-stop` entry at all.
    Absent,
    /// A `hook agent-stop` entry that is not exactly what install writes.
    Edited,
    Change(Vec<u8>),
}

/// The settings without the exact review hook install writes. A group left
/// empty goes, and so do the event and `hooks` when nothing is left in them.
pub(in crate::agent) fn remove_review_hook(
    client: Client,
    original: Option<&[u8]>,
    path: &Path,
    origin: &Origin,
    max_findings: Option<u8>,
) -> Result<Removal, InstallError> {
    if original.is_none() {
        return Ok(Removal::Absent);
    }
    let hook = review_hook(client, origin, max_findings)?;
    let mut stop = StopItems::read(client, original, path)?;
    let mut removed = false;
    let mut other = false;
    let mut items = Vec::with_capacity(stop.items.len());
    for item in std::mem::take(&mut stop.items) {
        let entries = stop.entries(&item);
        if !entries.contains(&hook) {
            other |= entries.iter().any(is_review_hook);
            items.push(item);
            continue;
        }
        removed = true;
        if stop.layout.grouped {
            let mut group: Value = serde_json::from_str(item.get())
                .map_err(|_| InstallError::InvalidConfig(client))?;
            if let Some(hooks) = group["hooks"].as_array_mut() {
                hooks.retain(|entry| *entry != hook);
                if !hooks.is_empty() {
                    items.push(raw(client, &group)?);
                }
            }
        }
    }
    if !removed {
        return Ok(if other {
            Removal::Edited
        } else {
            Removal::Absent
        });
    }
    stop.items = items;
    match stop.bytes()? {
        Update::Change(bytes) => Ok(Removal::Change(bytes)),
        Update::Existing => Ok(Removal::Absent),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting_keeps_spaces_and_quotes_literal() {
        assert_eq!(
            quote("/opt/my tools/proofline"),
            "'/opt/my tools/proofline'"
        );
        assert_eq!(quote("it's"), r"'it'\''s'");
        assert_eq!(quote("$HOME"), "'$HOME'");
    }

    #[test]
    fn only_the_hook_agent_stop_words_mark_a_review_hook() {
        let command = |line: &str| serde_json::json!({ "command": line });
        assert!(is_review_hook(&command(
            "'/p' '--base-url' 'u' 'hook' 'agent-stop'"
        )));
        assert!(is_review_hook(&command(
            "proofline hook agent-stop --agent cursor"
        )));
        assert!(!is_review_hook(&command("~/bin/notify-agent-stop.sh")));
        assert!(is_review_hook(
            &serde_json::json!({ "command": "/p", "args": ["hook", "agent-stop"] })
        ));
    }

    #[test]
    fn only_claude_code_takes_a_program_and_arguments() {
        assert!(!takes_a_shell_string(Client::ClaudeCode));
        for client in [Client::Codex, Client::Gemini, Client::Cursor] {
            assert!(takes_a_shell_string(client));
            assert!(hook_file(client).is_some());
        }
        assert!(hook_file(Client::Kiro).is_none());
    }
}
