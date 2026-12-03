//! The Claude Code review hook's entry in ~/.claude/settings.json: one Stop
//! group added or removed, with every other setting kept raw and in order.

use std::path::Path;

use serde::Serialize;
use serde_json::Value;
use serde_json::value::{RawValue, to_raw_value};

use super::{RawObject, UniqueJson, Update, executable};
use crate::agent::{Client, InstallError};
use crate::origin::Origin;

/// Claude Code's user settings file, which holds hooks.
pub(in crate::agent) const CLAUDE_SETTINGS: &str = ".claude/settings.json";
/// Claude Code's time limit for the review hook, in seconds. It stays above
/// the hook's own 1800-second cap, so the hook always answers first and a
/// new limit never needs a reinstall.
const REVIEW_HOOK_TIMEOUT: u64 = 1_860;

/// The Stop hook entry this executable writes: exec form, so a path with
/// spaces needs no shell quoting, and no credential.
fn review_hook(origin: &Origin, max_findings: Option<u8>) -> Result<Value, InstallError> {
    let mut args = vec![
        "--base-url".to_owned(),
        origin.as_key(),
        "hook".to_owned(),
        "agent-stop".to_owned(),
    ];
    if let Some(max) = max_findings {
        args.extend(["--max-findings".to_owned(), max.to_string()]);
    }
    Ok(serde_json::json!({
        "type": "command",
        "command": executable()?,
        "args": args,
        "timeout": REVIEW_HOOK_TIMEOUT,
    }))
}

/// Whether a hook entry runs `hook agent-stop`, whoever wrote it.
fn is_review_hook(hook: &Value) -> bool {
    hook["args"]
        .as_array()
        .is_some_and(|args| args.iter().any(|arg| arg == "agent-stop"))
}

pub(in crate::agent) fn review_hook_snippet(
    origin: &Origin,
    max_findings: Option<u8>,
) -> Result<String, InstallError> {
    match add_review_hook(None, Path::new(CLAUDE_SETTINGS), origin, max_findings)? {
        Update::Change(bytes) => {
            String::from_utf8(bytes).map_err(|_| InstallError::InvalidConfig(Client::ClaudeCode))
        }
        Update::Existing => Err(InstallError::InvalidConfig(Client::ClaudeCode)),
    }
}

/// The settings document and its `hooks.Stop` groups, each kept raw.
struct StopGroups {
    document: RawObject,
    hooks: RawObject,
    groups: Vec<Box<RawValue>>,
}

fn stop_groups(original: Option<&[u8]>, path: &Path) -> Result<StopGroups, InstallError> {
    let shape = |problem| InstallError::Settings {
        path: path.to_owned(),
        problem,
    };
    let document = match original {
        None => RawObject(Vec::new()),
        Some(raw) => {
            serde_json::from_slice::<UniqueJson>(raw)
                .map_err(|_| shape("it is not valid JSON or repeats a member"))?;
            serde_json::from_slice(raw).map_err(|_| shape("its root must be an object"))?
        }
    };
    let hooks = match document.0.iter().find(|(key, _)| key == "hooks") {
        Some((_, raw)) => serde_json::from_str::<RawObject>(raw.get())
            .map_err(|_| shape("hooks must be an object"))?,
        None => RawObject(Vec::new()),
    };
    let groups = match hooks.0.iter().find(|(key, _)| key == "Stop") {
        Some((_, raw)) => serde_json::from_str::<Vec<Box<RawValue>>>(raw.get())
            .map_err(|_| shape("hooks.Stop must be an array"))?,
        None => Vec::new(),
    };
    Ok(StopGroups {
        document,
        hooks,
        groups,
    })
}

/// Sets `key` in `object` to `value`, in place when present, else last.
fn set(object: &mut RawObject, key: &str, value: Box<RawValue>) {
    match object.0.iter_mut().find(|(existing, _)| existing == key) {
        Some((_, slot)) => *slot = value,
        None => object.0.push((key.to_owned(), value)),
    }
}

fn raw(value: &impl Serialize) -> Result<Box<RawValue>, InstallError> {
    to_raw_value(value).map_err(|_| InstallError::InvalidConfig(Client::ClaudeCode))
}

fn settings_bytes(mut stop: StopGroups) -> Result<Update, InstallError> {
    if stop.groups.is_empty() {
        stop.hooks.0.retain(|(key, _)| key != "Stop");
    } else {
        set(&mut stop.hooks, "Stop", raw(&stop.groups)?);
    }
    if stop.hooks.0.is_empty() {
        stop.document.0.retain(|(key, _)| key != "hooks");
    } else {
        set(&mut stop.document, "hooks", raw(&stop.hooks)?);
    }
    let mut bytes = serde_json::to_vec_pretty(&stop.document)
        .map_err(|_| InstallError::InvalidConfig(Client::ClaudeCode))?;
    bytes.push(b'\n');
    Ok(Update::Change(bytes))
}

/// The settings with one more Stop group holding only the review hook, or
/// `Existing` when that exact hook is already there.
pub(in crate::agent) fn add_review_hook(
    original: Option<&[u8]>,
    path: &Path,
    origin: &Origin,
    max_findings: Option<u8>,
) -> Result<Update, InstallError> {
    let hook = review_hook(origin, max_findings)?;
    let mut stop = stop_groups(original, path)?;
    let installed: Vec<Value> = stop
        .groups
        .iter()
        .filter_map(|group| serde_json::from_str::<Value>(group.get()).ok())
        .filter_map(|group| group["hooks"].as_array().cloned())
        .flatten()
        .filter(is_review_hook)
        .collect();
    if installed.contains(&hook) {
        return Ok(Update::Existing);
    }
    // A second entry would run a second review at every stop.
    if !installed.is_empty() {
        return Err(InstallError::ReviewHookDiffers);
    }
    stop.groups
        .push(raw(&serde_json::json!({ "hooks": [hook] }))?);
    settings_bytes(stop)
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

/// The settings without the exact review hook install writes. A Stop group
/// left empty goes, and so do `Stop` and `hooks` when nothing is left in them.
pub(in crate::agent) fn remove_review_hook(
    original: Option<&[u8]>,
    path: &Path,
    origin: &Origin,
    max_findings: Option<u8>,
) -> Result<Removal, InstallError> {
    if original.is_none() {
        return Ok(Removal::Absent);
    }
    let hook = review_hook(origin, max_findings)?;
    let mut stop = stop_groups(original, path)?;
    let mut removed = false;
    let mut other = false;
    let mut groups = Vec::with_capacity(stop.groups.len());
    for group in stop.groups {
        let Ok(mut parsed) = serde_json::from_str::<Value>(group.get()) else {
            groups.push(group);
            continue;
        };
        let Some(hooks) = parsed["hooks"].as_array_mut() else {
            groups.push(group);
            continue;
        };
        let before = hooks.len();
        hooks.retain(|entry| *entry != hook);
        if hooks.len() == before {
            other |= hooks.iter().any(is_review_hook);
            groups.push(group);
            continue;
        }
        removed = true;
        if !hooks.is_empty() {
            groups.push(raw(&parsed)?);
        }
    }
    if !removed {
        return Ok(if other {
            Removal::Edited
        } else {
            Removal::Absent
        });
    }
    stop.groups = groups;
    match settings_bytes(stop)? {
        Update::Change(bytes) => Ok(Removal::Change(bytes)),
        Update::Existing => Ok(Removal::Absent),
    }
}
