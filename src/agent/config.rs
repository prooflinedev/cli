//! Add one server while retaining the user's other configuration.

use std::ffi::OsStr;
use std::fmt;
use std::path::Path;

use serde::de::{MapAccess, Visitor};
use serde::ser::SerializeMap as _;
use serde::{Deserialize, Serialize};
use serde_json::value::{RawValue, to_raw_value};
use serde_json::{Map, Value};
use toml_edit::{Array, DocumentMut, InlineTable, Item, Table};

use super::{Client, InstallError};
use crate::origin::Origin;
use crate::unique_json::UniqueJson;

pub(super) enum Update {
    Existing(Option<ClaudeEntry>),
    Change(Vec<u8>),
}

impl fmt::Debug for Update {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Existing(_) => formatter.write_str("Existing"),
            Self::Change(bytes) => formatter
                .debug_struct("Change")
                .field("bytes", &bytes.len())
                .finish(),
        }
    }
}

/// What the registered server command reaches and trusts.
pub(super) struct Launch<'a> {
    pub(super) origin: &'a Origin,
    /// The absolute path of a root bundle given by `--ca-cert` or
    /// `PROOFLINE_CA_CERT`. The agent starts the server without this
    /// shell's environment, so the entry names the file itself.
    pub(super) ca_cert: Option<&'a str>,
}

pub(super) fn snippet(client: Client, launch: &Launch<'_>) -> Result<String, InstallError> {
    match prepare(client, None, launch)? {
        Update::Change(bytes) => {
            String::from_utf8(bytes).map_err(|_| InstallError::InvalidConfig(client))
        }
        Update::Existing(_) => Err(InstallError::InvalidConfig(client)),
    }
}

pub(super) fn prepare(
    client: Client,
    original: Option<&[u8]>,
    launch: &Launch<'_>,
) -> Result<Update, InstallError> {
    match client {
        Client::Codex => codex(original, launch),
        Client::ClaudeCode | Client::Cursor | Client::Gemini | Client::Kiro => {
            json(client, original, launch)
        }
    }
}

fn arguments(launch: &Launch<'_>) -> Vec<String> {
    let mut arguments = vec!["--base-url".to_owned(), launch.origin.as_key()];
    if let Some(ca_cert) = launch.ca_cert {
        arguments.extend(["--ca-cert".to_owned(), ca_cert.to_owned()]);
    }
    arguments.push("mcp".to_owned());
    arguments
}

fn executable() -> Result<String, InstallError> {
    let executable = std::env::current_exe()
        .map_err(InstallError::Executable)?
        .canonicalize()
        .map_err(InstallError::Executable)?;
    executable
        .into_os_string()
        .into_string()
        .map_err(|_| InstallError::ExecutableEncoding)
}

fn codex(original: Option<&[u8]>, launch: &Launch<'_>) -> Result<Update, InstallError> {
    let raw = std::str::from_utf8(original.unwrap_or_default())
        .map_err(|_| InstallError::InvalidConfig(Client::Codex))?;
    // TOML diagnostics quote private configuration lines. Keep them out of errors.
    let mut document: DocumentMut = raw
        .parse()
        .map_err(|_| InstallError::InvalidConfig(Client::Codex))?;
    let mut args = Array::new();
    for argument in arguments(launch) {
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
                return Ok(Update::Existing(None));
            }
            servers.insert("proofline", Item::Table(codex_server(args)?));
        }
        Some(Item::Value(toml_edit::Value::InlineTable(servers))) => {
            if servers.contains_key("proofline") {
                return Ok(Update::Existing(None));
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

fn json_servers(
    client: Client,
    original: Option<&[u8]>,
) -> Result<(RawObject, Option<usize>, RawObject), InstallError> {
    let document = match original {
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
    let servers = match position {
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
    Ok((document, position, servers))
}

/// Claude Code's `proofline` server entry in one configuration file.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) enum ClaudeEntry {
    Missing,
    /// `command` is the executable a stdio entry launches, and `None` for a
    /// remote entry or one without a string command.
    Present {
        command: Option<String>,
        /// Omitted arguments mean an empty list. Malformed arguments are unknown.
        args: Option<Vec<String>>,
    },
}

impl ClaudeEntry {
    /// Parses an installer-shaped Proofline stdio launch into its normalized
    /// service origin and optional `--ca-cert` argument, matching [`arguments`].
    /// Returns `None` for missing, remote, indirect, variable-expanded or
    /// malformed launches without touching the filesystem or network.
    pub(crate) fn installer_launch(
        &self,
        running: Option<&Path>,
    ) -> Option<(Origin, Option<&str>)> {
        let Self::Present {
            command: Some(command),
            args: Some(args),
        } = self
        else {
            return None;
        };
        if !is_proofline_command(command, running) {
            return None;
        }
        let (service, ca_cert) = match args.as_slice() {
            [flag, service, subcommand] if flag == "--base-url" && subcommand == "mcp" => {
                (service.as_str(), None)
            }
            [flag, service, ca_flag, ca_cert, subcommand]
                if flag == "--base-url" && ca_flag == "--ca-cert" && subcommand == "mcp" =>
            {
                if ca_cert.is_empty() || ca_cert.contains("${") {
                    return None;
                }
                (service.as_str(), Some(ca_cert.as_str()))
            }
            _ => return None,
        };
        if service.contains("${") {
            return None;
        }
        let origin = Origin::parse(service).ok()?;
        Some((origin, ca_cert))
    }
}

fn is_proofline_command(command: &str, running: Option<&Path>) -> bool {
    if command.is_empty() || command.contains("${") || command.ends_with(['/', '\\']) {
        return false;
    }
    let path = Path::new(command);
    if running.is_some_and(|binary| path == binary) {
        return true;
    }
    let Some(name) = path.file_name().and_then(OsStr::to_str) else {
        return false;
    };
    if cfg!(windows) {
        name.eq_ignore_ascii_case("proofline") || name.eq_ignore_ascii_case("proofline.exe")
    } else {
        name == "proofline"
    }
}

pub(super) fn claude_entry(bytes: &[u8]) -> Result<ClaudeEntry, InstallError> {
    let (_, _, servers) = json_servers(Client::ClaudeCode, Some(bytes))?;
    Ok(servers
        .proofline()
        .map_or(ClaudeEntry::Missing, claude_server))
}

fn claude_server(raw: &RawValue) -> ClaudeEntry {
    // The raw value already parsed as JSON, so only a non-object yields no command.
    let server: Value = serde_json::from_str(raw.get()).unwrap_or(Value::Null);
    let stdio = server
        .get("type")
        .is_none_or(|kind| kind.as_str() == Some("stdio"));
    let command = server
        .get("command")
        .and_then(Value::as_str)
        .filter(|_| stdio)
        .map(str::to_owned);
    let args = server.get("args").map_or_else(
        || Some(Vec::new()),
        |value| Vec::<String>::deserialize(value).ok(),
    );
    ClaudeEntry::Present { command, args }
}

fn json(
    client: Client,
    original: Option<&[u8]>,
    launch: &Launch<'_>,
) -> Result<Update, InstallError> {
    let (mut document, position, mut servers) = json_servers(client, original)?;
    if let Some(server) = servers.proofline() {
        let entry = (client == Client::ClaudeCode).then(|| claude_server(server));
        return Ok(Update::Existing(entry));
    }
    let mut server = Map::new();
    if matches!(client, Client::Cursor | Client::ClaudeCode) {
        server.insert("type".to_owned(), Value::String("stdio".to_owned()));
    }
    server.insert("command".to_owned(), Value::String(executable()?));
    server.insert(
        "args".to_owned(),
        Value::Array(arguments(launch).into_iter().map(Value::String).collect()),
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

struct RawObject(Vec<(String, Box<RawValue>)>);

impl RawObject {
    fn proofline(&self) -> Option<&RawValue> {
        self.0
            .iter()
            .find(|(key, _)| key == "proofline")
            .map(|(_, raw)| raw.as_ref())
    }
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claude_installer_launch_round_trips_generated_entries_and_normalizes_origins() {
        let running = std::env::current_exe().unwrap();
        let origin = Origin::parse("https://private.example:8443").unwrap();
        for ca_cert in [None, Some("/etc/ssl/team root.pem")] {
            let rendered = snippet(
                Client::ClaudeCode,
                &Launch {
                    origin: &origin,
                    ca_cert,
                },
            )
            .unwrap();
            let entry = claude_entry(rendered.as_bytes()).unwrap();
            assert_eq!(
                entry.installer_launch(Some(&running)),
                Some((origin.clone(), ca_cert))
            );
        }

        let normalized = claude_entry(
            br#"{"mcpServers":{"proofline":{"command":"/opt/proofline","args":["--base-url","HTTPS://PRIVATE.EXAMPLE:443/","mcp"]}}}"#,
        )
        .unwrap();
        assert_eq!(
            normalized.installer_launch(None),
            Some((Origin::parse("https://private.example").unwrap(), None))
        );
    }

    #[test]
    fn claude_installer_launch_leaves_remote_indirect_and_malformed_entries_unclassified() {
        let cases = [
            r#"{"mcpServers":{}}"#,
            r#"{"mcpServers":{"proofline":{"type":"http","url":"https://old.example","command":"proofline","args":["--base-url","https://old.example","mcp"]}}}"#,
            r#"{"mcpServers":{"proofline":{"command":"/bin/sh","args":["-c","proofline --base-url https://old.example mcp"]}}}"#,
            r#"{"mcpServers":{"proofline":{"command":"/usr/bin/env","args":["proofline","--base-url","https://old.example","mcp"]}}}"#,
            r#"{"mcpServers":{"proofline":{"command":"/opt/proofline-wrapper","args":["--base-url","https://old.example","mcp"]}}}"#,
            r#"{"mcpServers":{"proofline":{"command":"${PROOFLINE_BIN}","args":["--base-url","https://old.example","mcp"]}}}"#,
            r#"{"mcpServers":{"proofline":{"command":"proofline/","args":["--base-url","https://old.example","mcp"]}}}"#,
            r#"{"mcpServers":{"proofline":{"command":"proofline"}}}"#,
            r#"{"mcpServers":{"proofline":{"command":"proofline","args":["mcp"]}}}"#,
            r#"{"mcpServers":{"proofline":{"command":"proofline","args":"mcp"}}}"#,
            r#"{"mcpServers":{"proofline":{"command":"proofline","args":[1]}}}"#,
            r#"{"mcpServers":{"proofline":{"command":"proofline","args":["--base-url","not-an-origin","mcp"]}}}"#,
            r#"{"mcpServers":{"proofline":{"command":"proofline","args":["--base-url","http://remote.example","mcp"]}}}"#,
            r#"{"mcpServers":{"proofline":{"command":"proofline","args":["--base-url","https://user:secret@old.example","mcp"]}}}"#,
            r#"{"mcpServers":{"proofline":{"command":"proofline","args":["--base-url","${PROOFLINE_BASE_URL}","mcp"]}}}"#,
            r#"{"mcpServers":{"proofline":{"command":"proofline","args":["--base-url","https://old.example","--ca-cert","${CA}","mcp"]}}}"#,
            r#"{"mcpServers":{"proofline":{"command":"proofline","args":["--base-url","https://old.example","--ca-cert","","mcp"]}}}"#,
            r#"{"mcpServers":{"proofline":{"command":"proofline","args":["--base-url","https://old.example","--org","1","mcp"]}}}"#,
            r#"{"mcpServers":{"proofline":[]}}"#,
        ];
        for raw in cases {
            let entry = claude_entry(raw.as_bytes()).unwrap();
            assert_eq!(entry.installer_launch(None), None, "{raw}");
        }
    }
}
