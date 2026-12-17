//! The Claude Code settings that decide whether it starts Proofline's plugin
//! server or declines the project's server.

use std::io;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

/// The plugin's `enabledPlugins` key: plugin `proofline` from the marketplace
/// `proofline`.
pub(super) const PLUGIN: &str = "proofline@proofline";
/// The repository `/plugin marketplace add` takes for that marketplace.
pub(super) const MARKETPLACE: &str = "prooflinedev/skills";

/// The URL Claude Code expands from the plugin's
/// `${PROOFLINE_BASE_URL:-https://proofline.sh}/mcp` server
/// (`clients/agent-plugins/claude-code/.mcp.json`).
pub(super) fn plugin_url(base: Option<&str>) -> String {
    let base = base
        .filter(|base| !base.is_empty())
        .unwrap_or("https://proofline.sh");
    format!("{base}/mcp")
}

/// What the user, project and local settings files decide together.
#[derive(Default)]
pub(super) struct Settings {
    /// The file whose `enabledPlugins` decides the plugin, and whether it
    /// enables it.
    pub(super) plugin: Option<(PathBuf, bool)>,
    /// A file whose `disabledMcpjsonServers` declines the project's server.
    pub(super) declined: Option<PathBuf>,
}

#[derive(serde::Deserialize)]
struct SettingsFile {
    #[serde(rename = "enabledPlugins")]
    enabled_plugins: Option<Map<String, Value>>,
    #[serde(rename = "disabledMcpjsonServers")]
    disabled: Option<Vec<String>>,
}

/// Reads settings files in Claude Code's ascending precedence, so a later
/// file's `enabledPlugins` answer replaces an earlier one. An absent file
/// contributes nothing.
pub(super) fn settings(files: &[PathBuf]) -> Result<Settings, (PathBuf, String)> {
    let mut settings = Settings::default();
    for path in files {
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err((path.clone(), error.to_string())),
        };
        let file: SettingsFile = serde_json::from_slice(&bytes).map_err(|_| {
            (
                path.clone(),
                "not a JSON object whose enabledPlugins is an object and disabledMcpjsonServers a list of names"
                    .to_owned(),
            )
        })?;
        if let Some(enabled) = file
            .enabled_plugins
            .as_ref()
            .and_then(|map| map.get(PLUGIN))
        {
            settings.plugin = Some((path.clone(), *enabled == Value::Bool(true)));
        }
        if file
            .disabled
            .is_some_and(|names| names.iter().any(|name| name == "proofline"))
        {
            settings.declined = Some(path.clone());
        }
    }
    Ok(settings)
}

/// What the managed `strictKnownMarketplaces` decides for the Proofline
/// marketplace.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Marketplaces {
    Unrestricted,
    Admits,
    Excludes,
    /// A `hostPattern` rule is a regular expression this CLI does not evaluate.
    Unverified,
    Unreadable(String),
}

/// Claude Code admits a marketplace only through an exactly matching source,
/// so a GitHub rule with a `ref` or `path` does not admit `prooflinedev/skills`.
pub(super) fn marketplaces(managed_settings: &Path) -> Marketplaces {
    let bytes = match std::fs::read(managed_settings) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Marketplaces::Unrestricted,
        Err(error) => return Marketplaces::Unreadable(error.to_string()),
    };
    let Ok(Value::Object(root)) = serde_json::from_slice::<Value>(&bytes) else {
        return Marketplaces::Unreadable("not a JSON object".to_owned());
    };
    let sources = match root.get("strictKnownMarketplaces") {
        None => return Marketplaces::Unrestricted,
        Some(Value::Array(sources)) => sources,
        Some(_) => {
            return Marketplaces::Unreadable(
                "strictKnownMarketplaces is not a list of marketplace sources".to_owned(),
            );
        }
    };
    let mut unverified = false;
    for source in sources {
        match source.get("source").and_then(Value::as_str) {
            Some("github")
                if source
                    .get("repo")
                    .and_then(Value::as_str)
                    .is_some_and(|repo| repo.eq_ignore_ascii_case(MARKETPLACE))
                    && source.get("ref").is_none()
                    && source.get("path").is_none() =>
            {
                return Marketplaces::Admits;
            }
            Some("hostPattern") => unverified = true,
            _ => {}
        }
    }
    if unverified {
        Marketplaces::Unverified
    } else {
        Marketplaces::Excludes
    }
}
