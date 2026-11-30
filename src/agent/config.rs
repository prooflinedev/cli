//! Add one server while retaining the user's other configuration.

use std::collections::HashSet;
use std::fmt;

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

/// The proofline entry found in a configuration and the file without it.
pub(super) struct Removal {
    pub(super) entry: String,
    pub(super) bytes: Vec<u8>,
}

impl fmt::Debug for Removal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Removal")
            .field("entry", &self.entry.len())
            .field("bytes", &self.bytes.len())
            .finish()
    }
}

/// Remove only the proofline server. `None` means there is nothing to remove.
pub(super) fn remove(
    client: Client,
    original: Option<&[u8]>,
) -> Result<Option<Removal>, InstallError> {
    let Some(original) = original else {
        return Ok(None);
    };
    match client {
        Client::Codex => codex_remove(original),
        Client::ClaudeCode | Client::Cursor | Client::Gemini | Client::Kiro => {
            json_remove(client, original)
        }
    }
}

/// The `command` of an existing proofline server, when it has a string one.
pub(super) fn recorded_command(client: Client, original: &[u8]) -> Option<String> {
    let raw = std::str::from_utf8(original).ok()?;
    match client {
        Client::Codex => {
            let document: DocumentMut = raw.parse().ok()?;
            document
                .get("mcp_servers")?
                .get("proofline")?
                .get("command")?
                .as_str()
                .map(str::to_owned)
        }
        Client::ClaudeCode | Client::Cursor | Client::Gemini | Client::Kiro => {
            let document: BorrowedObject<'_> = serde_json::from_str(raw).ok()?;
            let servers: BorrowedObject<'_> =
                serde_json::from_str(document.member("mcpServers")?.get()).ok()?;
            let server: Value = serde_json::from_str(servers.member("proofline")?.get()).ok()?;
            server.get("command")?.as_str().map(str::to_owned)
        }
    }
}

fn codex_remove(original: &[u8]) -> Result<Option<Removal>, InstallError> {
    let raw =
        std::str::from_utf8(original).map_err(|_| InstallError::InvalidConfig(Client::Codex))?;
    // TOML diagnostics quote private configuration lines. Keep them out of errors.
    let mut document: DocumentMut = raw
        .parse()
        .map_err(|_| InstallError::InvalidConfig(Client::Codex))?;
    let removed = match document.get_mut("mcp_servers") {
        None => None,
        Some(Item::Table(servers)) => servers.remove("proofline"),
        Some(Item::Value(toml_edit::Value::InlineTable(servers))) => {
            let last = servers
                .iter()
                .last()
                .is_some_and(|(key, _)| key == "proofline");
            let removed = servers.remove("proofline");
            // The space before `}` belongs to the last value; keep it.
            if last
                && let Some(suffix) = removed
                    .as_ref()
                    .and_then(|server| server.decor().suffix().cloned())
                && let Some((_, value)) = servers.iter_mut().last()
            {
                value.decor_mut().set_suffix(suffix);
            }
            removed.map(Item::Value)
        }
        Some(_) => {
            return Err(InstallError::ConfigShape {
                client: Client::Codex,
                member: "mcp_servers",
            });
        }
    };
    let Some(server) = removed else {
        return Ok(None);
    };
    let mut servers = Table::new();
    servers.set_implicit(true);
    servers.insert("proofline", server);
    let mut entry = DocumentMut::new();
    entry.insert("mcp_servers", Item::Table(servers));
    Ok(Some(Removal {
        entry: entry.to_string().trim_start().to_owned(),
        bytes: document.to_string().into_bytes(),
    }))
}

/// Cut the proofline member's bytes out of `mcpServers` and keep every other
/// byte, so formatting, key order and number spelling stay as they were.
fn json_remove(client: Client, original: &[u8]) -> Result<Option<Removal>, InstallError> {
    let raw = std::str::from_utf8(original).map_err(|_| InstallError::InvalidConfig(client))?;
    serde_json::from_str::<UniqueJson>(raw).map_err(|_| InstallError::InvalidConfig(client))?;
    let document: BorrowedObject<'_> =
        serde_json::from_str(raw).map_err(|_| InstallError::ConfigShape {
            client,
            member: "root",
        })?;
    let Some(object) = document.member("mcpServers") else {
        return Ok(None);
    };
    let servers: BorrowedObject<'_> =
        serde_json::from_str(object.get()).map_err(|_| InstallError::ConfigShape {
            client,
            member: "mcpServers",
        })?;
    let Some(index) = servers.0.iter().position(|(key, _)| key == "proofline") else {
        return Ok(None);
    };
    let server = servers.0[index].1;
    // Both values borrow from `raw`, so their addresses locate them in it.
    let start = |value: &RawValue| value.get().as_ptr().addr() - raw.as_ptr().addr();
    let end = |value: &RawValue| start(value) + value.get().len();
    let (cut_from, cut_to) = match (index.checked_sub(1), servers.0.get(index + 1)) {
        // `"a": 1, "proofline": {…}` loses its separator and member.
        (Some(previous), _) => (end(servers.0[previous].1), end(server)),
        // `{"proofline": {…}, "b": 2` keeps the layout after the comma.
        (None, Some(_)) => {
            let comma = original[end(server)..]
                .iter()
                .position(|byte| *byte == b',')
                .ok_or(InstallError::InvalidConfig(client))?;
            (start(object) + 1, end(server) + comma + 1)
        }
        // The only member leaves `{}`.
        (None, None) => (start(object) + 1, end(object) - 1),
    };
    let entry = RawObject(vec![(
        "mcpServers".to_owned(),
        to_raw_value(&RawObject(vec![(
            "proofline".to_owned(),
            server.to_owned(),
        )]))
        .map_err(|_| InstallError::InvalidConfig(client))?,
    )]);
    let mut entry =
        serde_json::to_string_pretty(&entry).map_err(|_| InstallError::InvalidConfig(client))?;
    entry.push('\n');
    Ok(Some(Removal {
        entry,
        bytes: [&original[..cut_from], &original[cut_to..]].concat(),
    }))
}

/// Object members that borrow their raw values from the parsed text.
struct BorrowedObject<'a>(Vec<(String, &'a RawValue)>);

impl<'a> BorrowedObject<'a> {
    fn member(&self, name: &str) -> Option<&'a RawValue> {
        self.0
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| *value)
    }
}

impl fmt::Debug for BorrowedObject<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BorrowedObject")
            .field("members", &self.0.len())
            .finish()
    }
}

impl<'de> Deserialize<'de> for BorrowedObject<'de> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(BorrowedObjectVisitor)
    }
}

#[derive(Debug)]
struct BorrowedObjectVisitor;

impl<'de> Visitor<'de> for BorrowedObjectVisitor {
    type Value = BorrowedObject<'de>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut values: A) -> Result<Self::Value, A::Error> {
        let mut object = Vec::new();
        while let Some(entry) = values.next_entry::<String, &'de RawValue>()? {
            object.push(entry);
        }
        Ok(BorrowedObject(object))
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
