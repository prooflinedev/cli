//! Add one hosted MCP server while retaining the user's other configuration,
//! replacing an installer-written entry for the retired stdio bridge.

use std::ffi::OsStr;
use std::fmt;
use std::path::Path;

use serde::de::{MapAccess, Visitor};
use serde::ser::SerializeMap as _;
use serde::{Deserialize, Serialize};
use serde_json::value::{RawValue, to_raw_value};
use serde_json::{Map, Value};
use toml_edit::{DocumentMut, InlineTable, Item, Table};

use super::{Client, InstallError};
use crate::origin::Origin;
use crate::unique_json::UniqueJson;

pub(super) enum Update {
    Existing(Option<ClaudeEntry>),
    /// `legacy` is true when the change replaces an installer-written entry
    /// for the retired `proofline mcp` stdio bridge.
    Change {
        bytes: Vec<u8>,
        legacy: bool,
    },
}

impl fmt::Debug for Update {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Existing(_) => formatter.write_str("Existing"),
            Self::Change { bytes, legacy } => formatter
                .debug_struct("Change")
                .field("bytes", &bytes.len())
                .field("legacy", legacy)
                .finish(),
        }
    }
}

/// The hosted Streamable HTTP MCP endpoint of a Proofline deployment. The
/// coding agent signs in to it with OAuth, so the entry holds no credential.
pub(crate) fn endpoint(origin: &Origin) -> String {
    format!("{}/mcp", origin.as_key())
}

pub(super) fn snippet(client: Client, origin: &Origin) -> Result<String, InstallError> {
    match prepare(client, None, origin)? {
        Update::Change { bytes, .. } => {
            String::from_utf8(bytes).map_err(|_| InstallError::InvalidConfig(client))
        }
        Update::Existing(_) => Err(InstallError::InvalidConfig(client)),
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

/// Whether a stdio launch is one this installer wrote for the retired bridge:
/// the Proofline executable with `--base-url ORIGIN`, an optional
/// `--ca-cert PATH`, then `mcp`.
fn is_legacy_launch(command: &str, args: &[String], running: Option<&Path>) -> bool {
    legacy_origin(command, args, running).is_some()
}

fn legacy_origin(command: &str, args: &[String], running: Option<&Path>) -> Option<Origin> {
    if !is_proofline_command(command, running) {
        return None;
    }
    let service = match args {
        [flag, service, subcommand] if flag == "--base-url" && subcommand == "mcp" => service,
        [flag, service, ca_flag, ca_cert, subcommand]
            if flag == "--base-url"
                && ca_flag == "--ca-cert"
                && subcommand == "mcp"
                && !ca_cert.is_empty()
                && !ca_cert.contains("${") =>
        {
            service
        }
        _ => return None,
    };
    if service.contains("${") {
        return None;
    }
    Origin::parse(service).ok()
}

fn running() -> Option<std::path::PathBuf> {
    std::env::current_exe().ok()
}

fn codex(original: Option<&[u8]>, origin: &Origin) -> Result<Update, InstallError> {
    let raw = std::str::from_utf8(original.unwrap_or_default())
        .map_err(|_| InstallError::InvalidConfig(Client::Codex))?;
    // TOML diagnostics quote private configuration lines. Keep them out of errors.
    let mut document: DocumentMut = raw
        .parse()
        .map_err(|_| InstallError::InvalidConfig(Client::Codex))?;
    let url = endpoint(origin);
    let mut legacy = false;
    match document.get_mut("mcp_servers") {
        None => {
            let mut servers = Table::new();
            servers.set_implicit(true);
            servers.insert("proofline", Item::Table(codex_server(&url)));
            document.insert("mcp_servers", Item::Table(servers));
        }
        Some(Item::Table(servers)) => {
            if let Some(existing) = servers.get("proofline") {
                if !codex_legacy(existing) {
                    return Ok(Update::Existing(None));
                }
                legacy = true;
            }
            servers.insert("proofline", Item::Table(codex_server(&url)));
        }
        Some(Item::Value(toml_edit::Value::InlineTable(servers))) => {
            if let Some(existing) = servers.get("proofline") {
                if !existing.as_inline_table().is_some_and(|server| {
                    codex_launch_legacy(server.get("command"), server.get("args"))
                }) {
                    return Ok(Update::Existing(None));
                }
                legacy = true;
            }
            let mut server = InlineTable::new();
            server.insert("url", url.into());
            servers.insert("proofline", server.into());
        }
        Some(_) => {
            return Err(InstallError::ConfigShape {
                client: Client::Codex,
                member: "mcp_servers",
            });
        }
    }
    Ok(Update::Change {
        bytes: document.to_string().into_bytes(),
        legacy,
    })
}

fn codex_legacy(existing: &Item) -> bool {
    match existing {
        Item::Table(server) => codex_launch_legacy(
            server.get("command").and_then(Item::as_value),
            server.get("args").and_then(Item::as_value),
        ),
        Item::Value(toml_edit::Value::InlineTable(server)) => {
            codex_launch_legacy(server.get("command"), server.get("args"))
        }
        _ => false,
    }
}

fn codex_launch_legacy(
    command: Option<&toml_edit::Value>,
    args: Option<&toml_edit::Value>,
) -> bool {
    let (Some(command), Some(args)) = (
        command.and_then(toml_edit::Value::as_str),
        args.and_then(toml_edit::Value::as_array),
    ) else {
        return false;
    };
    let Some(args) = args
        .iter()
        .map(|arg| arg.as_str().map(str::to_owned))
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    is_legacy_launch(command, &args, running().as_deref())
}

fn codex_server(url: &str) -> Table {
    let mut server = Table::new();
    server.insert("url", toml_edit::value(url));
    server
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
    Present {
        /// The executable a stdio entry launches, and `None` for a remote
        /// entry or one without a string command.
        command: Option<String>,
        /// Omitted arguments mean an empty list. Malformed arguments are unknown.
        args: Option<Vec<String>>,
        /// The URL of a remote entry, and `None` for a stdio entry.
        url: Option<String>,
        /// Whether the command, an argument, the URL or a header value uses
        /// `${VAR}` expansion. Claude Code also expands `env`, which never
        /// decides whether a managed server needs an allowlist entry.
        expands: bool,
    },
}

impl ClaudeEntry {
    /// The normalized service origin of an installer-written entry for the
    /// retired `proofline mcp` stdio bridge. Returns `None` for missing,
    /// remote, indirect, variable-expanded or malformed launches without
    /// touching the filesystem or network.
    pub(crate) fn legacy_origin(&self, running: Option<&Path>) -> Option<Origin> {
        let Self::Present {
            command: Some(command),
            args: Some(args),
            ..
        } = self
        else {
            return None;
        };
        legacy_origin(command, args, running)
    }

    /// Whether this entry starts the retired `proofline mcp` bridge: an
    /// installer-written launch, or a hand-written one that runs the known
    /// Proofline command or the running binary with only `mcp`, which the CLI
    /// now refuses. Diagnostic only: the installer replaces just the entries
    /// [`Self::legacy_origin`] recognizes, because a bare launch names no
    /// deployment.
    pub(crate) fn launches_retired_bridge(&self, running: Option<&Path>) -> bool {
        if self.legacy_origin(running).is_some() {
            return true;
        }
        let Self::Present {
            command: Some(command),
            args: Some(args),
            ..
        } = self
        else {
            return false;
        };
        matches!(args.as_slice(), [subcommand] if subcommand == "mcp")
            && is_proofline_command(command, running)
    }

    /// The deployment a remote entry's literal `ORIGIN/mcp` URL reaches.
    pub(crate) fn hosted_origin(&self) -> Option<Origin> {
        let Self::Present { url: Some(url), .. } = self else {
            return None;
        };
        let service = url.strip_suffix("/mcp")?;
        if service.contains("${") {
            return None;
        }
        Origin::parse(service).ok()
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
        .map_or(ClaudeEntry::Missing, |(_, raw)| claude_server(raw)))
}

/// What Claude Code records for one project directory in the user
/// `.claude.json`: its local-scope server and its answers about the
/// project's `.mcp.json` servers.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) struct ClaudeProject {
    /// The local-scope `proofline` server.
    pub(crate) entry: ClaudeEntry,
    /// Whether `disabledMcpjsonServers` declines the project's `proofline` server.
    pub(crate) declined: bool,
}

/// Reads `projects[<project>]`, keyed by the directory Claude Code starts in.
pub(super) fn claude_project(bytes: &[u8], project: &Path) -> Result<ClaudeProject, InstallError> {
    let shape = || InstallError::ConfigShape {
        client: Client::ClaudeCode,
        member: "projects",
    };
    let root: Map<String, Value> = serde_json::from_slice(bytes).map_err(|_| shape())?;
    let record = match root.get("projects") {
        None => None,
        Some(Value::Object(projects)) => project.to_str().and_then(|key| projects.get(key)),
        Some(_) => return Err(shape()),
    };
    let Some(record) = record else {
        return Ok(ClaudeProject {
            entry: ClaudeEntry::Missing,
            declined: false,
        });
    };
    let record = record.as_object().ok_or_else(shape)?;
    let entry = match record.get("mcpServers") {
        None => ClaudeEntry::Missing,
        Some(Value::Object(servers)) => servers
            .get("proofline")
            .map_or(ClaudeEntry::Missing, claude_value),
        Some(_) => return Err(shape()),
    };
    let declined = match record.get("disabledMcpjsonServers") {
        None => false,
        Some(Value::Array(names)) => names.iter().any(|name| name == "proofline"),
        Some(_) => return Err(shape()),
    };
    Ok(ClaudeProject { entry, declined })
}

fn claude_server(raw: &RawValue) -> ClaudeEntry {
    // The raw value already parsed as JSON, so only a non-object yields no command.
    claude_value(&serde_json::from_str(raw.get()).unwrap_or(Value::Null))
}

fn claude_value(server: &Value) -> ClaudeEntry {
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
    // Cursor and Kiro name the endpoint `url`, and Gemini CLI `httpUrl`.
    let url = ["url", "httpUrl"]
        .into_iter()
        .find_map(|key| server.get(key).and_then(Value::as_str))
        .filter(|_| command.is_none())
        .map(str::to_owned);
    let expands = ["command", "args", "url", "headers"]
        .into_iter()
        .filter_map(|key| server.get(key))
        .any(uses_variable);
    ClaudeEntry::Present {
        command,
        args,
        url,
        expands,
    }
}

/// Whether a string in `value` holds a `${VAR}` reference.
fn uses_variable(value: &Value) -> bool {
    match value {
        Value::String(text) => text.contains("${"),
        Value::Array(items) => items.iter().any(uses_variable),
        Value::Object(fields) => fields.values().any(uses_variable),
        _ => false,
    }
}

/// The client's remote server entry: Claude Code needs the `http` type,
/// Gemini CLI names a Streamable HTTP endpoint `httpUrl`, and Cursor and Kiro
/// take a bare `url`.
fn hosted_server(client: Client, url: String) -> Map<String, Value> {
    let mut server = Map::new();
    if client == Client::ClaudeCode {
        server.insert("type".to_owned(), Value::String("http".to_owned()));
    }
    let key = if client == Client::Gemini {
        "httpUrl"
    } else {
        "url"
    };
    server.insert(key.to_owned(), Value::String(url));
    server
}

fn json(client: Client, original: Option<&[u8]>, origin: &Origin) -> Result<Update, InstallError> {
    let (mut document, position, mut servers) = json_servers(client, original)?;
    let mut legacy = None;
    if let Some((index, raw)) = servers.proofline() {
        let entry = claude_server(raw);
        if entry.legacy_origin(running().as_deref()).is_none() {
            return Ok(Update::Existing(
                (client == Client::ClaudeCode).then_some(entry),
            ));
        }
        legacy = Some(index);
    }
    let server = to_raw_value(&Value::Object(hosted_server(client, endpoint(origin))))
        .map_err(|_| InstallError::InvalidConfig(client))?;
    match legacy {
        Some(index) => servers.0[index].1 = server,
        None => servers.0.push(("proofline".to_owned(), server)),
    }
    let value = to_raw_value(&servers).map_err(|_| InstallError::InvalidConfig(client))?;
    match position {
        Some(index) => document.0[index].1 = value,
        None => document.0.push(("mcpServers".to_owned(), value)),
    }
    let mut bytes =
        serde_json::to_vec_pretty(&document).map_err(|_| InstallError::InvalidConfig(client))?;
    bytes.push(b'\n');
    Ok(Update::Change {
        bytes,
        legacy: legacy.is_some(),
    })
}

struct RawObject(Vec<(String, Box<RawValue>)>);

impl RawObject {
    fn proofline(&self) -> Option<(usize, &RawValue)> {
        self.0
            .iter()
            .position(|(key, _)| key == "proofline")
            .map(|index| (index, self.0[index].1.as_ref()))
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

    const LEGACY: &str = r#"{"mcpServers":{"other":{"command":"x"},"proofline":{"type":"stdio","command":"/opt/bin/proofline","args":["--base-url","https://old.example","--ca-cert","/etc/ssl/root.pem","mcp"]}},"theme":"dark"}"#;

    fn change(update: Update) -> (String, bool) {
        match update {
            Update::Change { bytes, legacy } => (String::from_utf8(bytes).unwrap(), legacy),
            Update::Existing(_) => panic!("expected a change"),
        }
    }

    #[test]
    fn each_client_gets_the_hosted_endpoint_of_a_custom_deployment() {
        let origin = Origin::parse("https://private.example:8443/").unwrap();
        let url = "https://private.example:8443/mcp";
        let json = |client| {
            serde_json::from_str::<Value>(&snippet(client, &origin).unwrap()).unwrap()["mcpServers"]
                ["proofline"]
                .clone()
        };
        assert_eq!(
            json(Client::ClaudeCode),
            serde_json::json!({"type": "http", "url": url})
        );
        assert_eq!(json(Client::Cursor), serde_json::json!({"url": url}));
        assert_eq!(json(Client::Kiro), serde_json::json!({"url": url}));
        assert_eq!(json(Client::Gemini), serde_json::json!({"httpUrl": url}));
        assert_eq!(
            snippet(Client::Codex, &origin).unwrap(),
            format!("[mcp_servers.proofline]\nurl = \"{url}\"\n")
        );
        let entry = claude_entry(snippet(Client::ClaudeCode, &origin).unwrap().as_bytes()).unwrap();
        assert_eq!(entry.hosted_origin(), Some(origin));
        assert_eq!(entry.legacy_origin(None), None);
    }

    #[test]
    fn a_legacy_stdio_entry_is_replaced_in_place_and_other_entries_stay() {
        let origin = Origin::parse("https://proofline.sh").unwrap();
        let (bytes, legacy) =
            change(prepare(Client::ClaudeCode, Some(LEGACY.as_bytes()), &origin).unwrap());
        assert!(legacy);
        let value: Value = serde_json::from_str(&bytes).unwrap();
        assert_eq!(
            value,
            serde_json::json!({"mcpServers": {"other": {"command": "x"}, "proofline": {"type": "http", "url": "https://proofline.sh/mcp"}}, "theme": "dark"})
        );
        let keys: Vec<_> = value["mcpServers"].as_object().unwrap().keys().collect();
        assert_eq!(keys, ["other", "proofline"]);

        let gemini = LEGACY.replace(r#""type":"stdio","#, "");
        let (bytes, legacy) =
            change(prepare(Client::Gemini, Some(gemini.as_bytes()), &origin).unwrap());
        assert!(legacy);
        assert_eq!(
            serde_json::from_str::<Value>(&bytes).unwrap()["mcpServers"]["proofline"],
            serde_json::json!({"httpUrl": "https://proofline.sh/mcp"})
        );

        let codex = "[mcp_servers.proofline]\ncommand = \"/opt/bin/proofline\"\nargs = [\"--base-url\", \"https://old.example\", \"mcp\"]\n\n[other]\nkey = 1\n";
        let (bytes, legacy) =
            change(prepare(Client::Codex, Some(codex.as_bytes()), &origin).unwrap());
        assert!(legacy);
        assert_eq!(
            bytes,
            "[mcp_servers.proofline]\nurl = \"https://proofline.sh/mcp\"\n\n[other]\nkey = 1\n"
        );
        let inline = "mcp_servers = { proofline = { command = \"proofline\", args = [\"--base-url\", \"https://old.example\", \"mcp\"] } }\n";
        let (bytes, legacy) =
            change(prepare(Client::Codex, Some(inline.as_bytes()), &origin).unwrap());
        assert!(legacy);
        assert!(
            bytes.contains("url = \"https://proofline.sh/mcp\""),
            "{bytes}"
        );
        assert!(!bytes.contains("command"), "{bytes}");
    }

    #[test]
    fn a_hosted_hand_written_or_indirect_entry_stays_unchanged() {
        let origin = Origin::parse("https://proofline.sh").unwrap();
        let json_cases = [
            r#"{"mcpServers":{"proofline":{"type":"http","url":"https://other.example/mcp"}}}"#,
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
            r#"{"mcpServers":{"proofline":{"command":"proofline","args":["--base-url","${PROOFLINE_BASE_URL}","mcp"]}}}"#,
            r#"{"mcpServers":{"proofline":{"command":"proofline","args":["--base-url","https://old.example","--ca-cert","${CA}","mcp"]}}}"#,
            r#"{"mcpServers":{"proofline":{"command":"proofline","args":["--base-url","https://old.example","--org","1","mcp"]}}}"#,
            r#"{"mcpServers":{"proofline":[]}}"#,
        ];
        for raw in json_cases {
            assert!(
                matches!(
                    prepare(Client::ClaudeCode, Some(raw.as_bytes()), &origin).unwrap(),
                    Update::Existing(Some(_))
                ),
                "{raw}"
            );
            assert_eq!(
                claude_entry(raw.as_bytes()).unwrap().legacy_origin(None),
                None,
                "{raw}"
            );
        }
        // The installer never rewrites a bare launch, which names no deployment.
        assert!(matches!(
            prepare(
                Client::ClaudeCode,
                Some(br#"{"mcpServers":{"proofline":{"command":"proofline","args":["mcp"]}}}"#),
                &origin
            )
            .unwrap(),
            Update::Existing(Some(_))
        ));
        for raw in [
            "[mcp_servers.proofline]\nurl = \"https://other.example/mcp\"\n",
            "[mcp_servers.proofline]\ncommand = \"/bin/sh\"\nargs = [\"-c\", \"proofline mcp\"]\n",
        ] {
            assert!(
                matches!(
                    prepare(Client::Codex, Some(raw.as_bytes()), &origin).unwrap(),
                    Update::Existing(None)
                ),
                "{raw}"
            );
        }
    }

    #[test]
    fn legacy_origins_normalize_and_hosted_origins_need_a_literal_mcp_url() {
        let normalized = claude_entry(
            br#"{"mcpServers":{"proofline":{"command":"/opt/proofline","args":["--base-url","HTTPS://PRIVATE.EXAMPLE:443/","mcp"]}}}"#,
        )
        .unwrap();
        assert_eq!(
            normalized.legacy_origin(None),
            Some(Origin::parse("https://private.example").unwrap())
        );
        let running = std::env::current_exe().unwrap();
        let renamed = claude_entry(
            format!(
                r#"{{"mcpServers":{{"proofline":{{"command":{},"args":["--base-url","https://old.example","mcp"]}}}}}}"#,
                serde_json::to_string(running.to_str().unwrap()).unwrap()
            )
            .as_bytes(),
        )
        .unwrap();
        assert!(renamed.legacy_origin(Some(&running)).is_some());
        for url in [
            "https://other.example/",
            "${PROOFLINE_BASE_URL}/mcp",
            "https://other.example/x/mcp",
        ] {
            let raw =
                format!(r#"{{"mcpServers":{{"proofline":{{"type":"http","url":"{url}"}}}}}}"#);
            assert_eq!(
                claude_entry(raw.as_bytes()).unwrap().hosted_origin(),
                None,
                "{url}"
            );
        }
    }

    #[test]
    fn a_bare_mcp_launch_of_the_known_command_starts_the_retired_bridge() {
        let running_path = std::env::current_exe().unwrap();
        let running = serde_json::to_string(running_path.to_str().unwrap()).unwrap();
        let entry = |server: &str| {
            claude_entry(format!(r#"{{"mcpServers":{{"proofline":{server}}}}}"#).as_bytes())
                .unwrap()
        };
        for server in [
            r#"{"command":"proofline","args":["mcp"]}"#.to_owned(),
            r#"{"type":"stdio","command":"/opt/bin/proofline","args":["mcp"]}"#.to_owned(),
            format!(r#"{{"command":{running},"args":["mcp"]}}"#),
            r#"{"command":"proofline","args":["--base-url","https://old.example","mcp"]}"#
                .to_owned(),
        ] {
            assert!(
                entry(&server).launches_retired_bridge(Some(&running_path)),
                "{server}"
            );
        }
        for server in [
            r#"{"command":"/opt/proofline-wrapper","args":["mcp"]}"#,
            r#"{"command":"${PROOFLINE_BIN}","args":["mcp"]}"#,
            r#"{"command":"/usr/bin/env","args":["proofline","mcp"]}"#,
            r#"{"command":"/bin/sh","args":["-c","proofline mcp"]}"#,
            r#"{"command":"proofline","args":["${SUBCOMMAND}"]}"#,
            r#"{"command":"proofline","args":["mcp","--verbose"]}"#,
            r#"{"command":"proofline","args":"mcp"}"#,
            r#"{"command":"proofline"}"#,
            r#"{"type":"http","url":"https://proofline.sh/mcp","command":"proofline","args":["mcp"]}"#,
        ] {
            assert!(
                !entry(server).launches_retired_bridge(Some(&running_path)),
                "{server}"
            );
        }
    }
}
