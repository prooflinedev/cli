//! Add one server while retaining the user's other configuration.

use std::collections::HashSet;
use std::fmt;
use std::path::Path;

use serde::de::{Error as _, MapAccess, SeqAccess, Visitor};
use serde::ser::SerializeMap as _;
use serde::{Deserialize, Serialize};
use serde_json::value::{RawValue, to_raw_value};
use serde_json::{Map, Value};
use toml_edit::{Array, DocumentMut, InlineTable, Item, Table};

use super::{Client, InstallError};
use crate::origin::Origin;

pub(super) enum Update {
    Existing,
    Change(Vec<u8>),
}

impl fmt::Debug for Update {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Existing => formatter.write_str("Existing"),
            Self::Change(bytes) => formatter
                .debug_struct("Change")
                .field("bytes", &bytes.len())
                .finish(),
        }
    }
}

pub(super) fn snippet(client: Client, origin: &Origin) -> Result<String, InstallError> {
    match prepare(client, None, origin)? {
        Update::Change(bytes) => {
            String::from_utf8(bytes).map_err(|_| InstallError::InvalidConfig(client))
        }
        Update::Existing => Err(InstallError::InvalidConfig(client)),
    }
}

pub(super) fn prepare(
    client: Client,
    original: Option<&[u8]>,
    origin: &Origin,
) -> Result<Update, InstallError> {
    match client {
        Client::Codex => codex(original, origin),
        Client::ClaudeCode | Client::Cursor | Client::Gemini | Client::Kiro => {
            json(client, original, origin)
        }
    }
}

fn arguments(origin: &Origin) -> [String; 3] {
    ["--base-url".to_owned(), origin.as_key(), "mcp".to_owned()]
}

fn executable() -> Result<String, InstallError> {
    std::env::current_exe()
        .map_err(InstallError::Executable)?
        .into_os_string()
        .into_string()
        .map_err(|_| InstallError::ExecutableEncoding)
}

fn codex(original: Option<&[u8]>, origin: &Origin) -> Result<Update, InstallError> {
    let raw = std::str::from_utf8(original.unwrap_or_default())
        .map_err(|_| InstallError::InvalidConfig(Client::Codex))?;
    // TOML diagnostics quote private configuration lines. Keep them out of errors.
    let mut document: DocumentMut = raw
        .parse()
        .map_err(|_| InstallError::InvalidConfig(Client::Codex))?;
    let mut args = Array::new();
    for argument in arguments(origin) {
        args.push(argument);
    }
    match document.get_mut("mcp_servers") {
        None => {
            let mut servers = Table::new();
            servers.insert("proofline", Item::Table(codex_server(args)?));
            document.insert("mcp_servers", Item::Table(servers));
        }
        Some(Item::Table(servers)) => {
            if servers.contains_key("proofline") {
                return Ok(Update::Existing);
            }
            servers.insert("proofline", Item::Table(codex_server(args)?));
        }
        Some(Item::Value(toml_edit::Value::InlineTable(servers))) => {
            if servers.contains_key("proofline") {
                return Ok(Update::Existing);
            }
            let mut server = InlineTable::new();
            server.insert("command", executable()?.into());
            server.insert("args", args.into());
            servers.insert("proofline", server.into());
        }
        Some(_) => {
            return Err(InstallError::ConfigShape {
                client: Client::Codex,
                member: "mcp_servers",
            });
        }
    }
    Ok(Update::Change(document.to_string().into_bytes()))
}

fn codex_server(args: Array) -> Result<Table, InstallError> {
    let mut server = Table::new();
    server.insert("command", toml_edit::value(executable()?));
    server.insert("args", toml_edit::value(args));
    Ok(server)
}

fn json(client: Client, original: Option<&[u8]>, origin: &Origin) -> Result<Update, InstallError> {
    let mut document = match original {
        None => RawObject(Vec::new()),
        Some(raw) => {
            // Validate duplicate members recursively before merging. Keep other
            // values raw so numbers and nested client settings are not rewritten.
            serde_json::from_slice::<UniqueJson>(raw)
                .map_err(|_| InstallError::InvalidConfig(client))?;
            serde_json::from_slice(raw).map_err(|_| InstallError::ConfigShape {
                client,
                member: "root",
            })?
        }
    };
    let position = document.0.iter().position(|(key, _)| key == "mcpServers");
    let mut servers = match position {
        Some(index) => {
            serde_json::from_str::<RawObject>(document.0[index].1.get()).map_err(|_| {
                InstallError::ConfigShape {
                    client,
                    member: "mcpServers",
                }
            })?
        }
        None => RawObject(Vec::new()),
    };
    if servers.0.iter().any(|(key, _)| key == "proofline") {
        return Ok(Update::Existing);
    }
    let mut server = Map::new();
    if matches!(client, Client::Cursor | Client::ClaudeCode) {
        server.insert("type".to_owned(), Value::String("stdio".to_owned()));
    }
    server.insert("command".to_owned(), Value::String(executable()?));
    server.insert(
        "args".to_owned(),
        Value::Array(arguments(origin).into_iter().map(Value::String).collect()),
    );
    servers.0.push((
        "proofline".to_owned(),
        to_raw_value(&Value::Object(server)).map_err(|_| InstallError::InvalidConfig(client))?,
    ));
    let value = to_raw_value(&servers).map_err(|_| InstallError::InvalidConfig(client))?;
    match position {
        Some(index) => document.0[index].1 = value,
        None => document.0.push(("mcpServers".to_owned(), value)),
    }
    let mut bytes =
        serde_json::to_vec_pretty(&document).map_err(|_| InstallError::InvalidConfig(client))?;
    bytes.push(b'\n');
    Ok(Update::Change(bytes))
}

/// Claude Code's user settings file, which holds hooks.
pub(super) const CLAUDE_SETTINGS: &str = ".claude/settings.json";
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

pub(super) fn review_hook_snippet(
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
pub(super) fn add_review_hook(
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
pub(super) enum Removal {
    /// No `hook agent-stop` entry at all.
    Absent,
    /// A `hook agent-stop` entry that is not exactly what install writes.
    Edited,
    Change(Vec<u8>),
}

/// The settings without the exact review hook install writes. A Stop group
/// left empty goes, and so do `Stop` and `hooks` when nothing is left in them.
pub(super) fn remove_review_hook(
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

struct RawObject(Vec<(String, Box<RawValue>)>);

impl fmt::Debug for RawObject {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RawObject")
            .field("members", &self.0.len())
            .finish()
    }
}

impl Serialize for RawObject {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut object = serializer.serialize_map(Some(self.0.len()))?;
        for (key, value) in &self.0 {
            object.serialize_entry(key, value)?;
        }
        object.end()
    }
}

impl<'de> Deserialize<'de> for RawObject {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(RawObjectVisitor)
    }
}

#[derive(Debug)]
struct RawObjectVisitor;

impl<'de> Visitor<'de> for RawObjectVisitor {
    type Value = RawObject;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut values: A) -> Result<Self::Value, A::Error> {
        let mut object = Vec::new();
        while let Some(entry) = values.next_entry()? {
            object.push(entry);
        }
        Ok(RawObject(object))
    }
}

#[derive(Debug)]
struct UniqueJson;

impl<'de> Deserialize<'de> for UniqueJson {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(UniqueVisitor)
    }
}

#[derive(Debug)]
struct UniqueVisitor;

impl<'de> Visitor<'de> for UniqueVisitor {
    type Value = UniqueJson;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value with unique object members")
    }

    fn visit_bool<E: serde::de::Error>(self, _value: bool) -> Result<Self::Value, E> {
        Ok(UniqueJson)
    }

    fn visit_i64<E: serde::de::Error>(self, _value: i64) -> Result<Self::Value, E> {
        Ok(UniqueJson)
    }

    fn visit_u64<E: serde::de::Error>(self, _value: u64) -> Result<Self::Value, E> {
        Ok(UniqueJson)
    }

    fn visit_f64<E: serde::de::Error>(self, _value: f64) -> Result<Self::Value, E> {
        Ok(UniqueJson)
    }

    fn visit_str<E: serde::de::Error>(self, _value: &str) -> Result<Self::Value, E> {
        Ok(UniqueJson)
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(UniqueJson)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut values: A) -> Result<Self::Value, A::Error> {
        while values.next_element::<UniqueJson>()?.is_some() {}
        Ok(UniqueJson)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut values: A) -> Result<Self::Value, A::Error> {
        let mut keys = HashSet::new();
        while let Some(key) = values.next_key::<String>()? {
            if !keys.insert(key) {
                return Err(A::Error::custom("duplicate JSON member"));
            }
            values.next_value::<UniqueJson>()?;
        }
        Ok(UniqueJson)
    }
}
