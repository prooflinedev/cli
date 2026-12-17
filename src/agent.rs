//! User and project configuration for Proofline's hosted MCP server.

mod config;
mod store;

#[cfg(test)]
mod tests;

use std::ffi::OsStr;
use std::fmt;
use std::io::{self, BufRead, Read as _, Write};
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand, ValueEnum};

use crate::origin::Origin;
pub(crate) use config::{ClaudeEntry, ClaudeProject};

#[derive(Debug, Args)]
pub(crate) struct AgentArgs {
    #[command(subcommand)]
    command: AgentCommand,
}

#[derive(Debug, Subcommand)]
enum AgentCommand {
    /// Add Proofline to a coding agent's configuration after confirmation.
    Install(InstallArgs),
}

#[derive(Debug, Args)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each bool is an independent command-line flag"
)]
struct InstallArgs {
    /// Coding agent whose configuration receives the MCP server.
    #[arg(value_enum)]
    client: Client,
    /// Install for the user, or in this project for Claude Code.
    #[arg(long, value_enum, default_value_t = Scope::User)]
    scope: Scope,
    /// Print the hosted server entry without writing any file.
    #[arg(long)]
    print: bool,
    /// Save the previewed entry without an interactive confirmation.
    #[arg(long, conflicts_with = "print")]
    yes: bool,
    /// Write nothing, and succeed, when the agent's profile does not exist.
    #[arg(long, conflicts_with = "print")]
    if_present: bool,
    /// Skip the preview and report the result in one line; requires --yes.
    #[arg(long, requires = "yes")]
    quiet: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Scope {
    User,
    Project,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Client {
    #[value(alias = "claude")]
    ClaudeCode,
    Codex,
    Cursor,
    Gemini,
    Kiro,
}

impl Client {
    const fn relative_path(self) -> &'static str {
        match self {
            Self::ClaudeCode => ".claude.json",
            Self::Codex => ".codex/config.toml",
            Self::Cursor => ".cursor/mcp.json",
            Self::Gemini => ".gemini/settings.json",
            Self::Kiro => ".kiro/settings/mcp.json",
        }
    }

    /// Entries in the user home that show the agent is set up on this machine.
    const fn markers(self) -> &'static [&'static str] {
        match self {
            Self::ClaudeCode => &[".claude.json", ".claude"],
            Self::Codex => &[".codex"],
            Self::Cursor => &[".cursor"],
            Self::Gemini => &[".gemini"],
            Self::Kiro => &[".kiro"],
        }
    }

    /// An entry that exists but cannot be inspected counts as present, so the
    /// installer's own checks report it.
    fn present(self, home: &Path) -> bool {
        self.markers()
            .iter()
            .any(|marker| present(&home.join(marker)))
    }
}

fn present(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map_or_else(|error| error.kind() != io::ErrorKind::NotFound, |_| true)
}

impl fmt::Display for Client {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::ClaudeCode => "Claude Code",
            Self::Codex => "Codex",
            Self::Cursor => "Cursor",
            Self::Gemini => "Gemini CLI",
            Self::Kiro => "Kiro",
        })
    }
}

#[derive(Debug, thiserror::Error)]
enum InstallError {
    #[error("--scope project is supported for Claude Code only")]
    ProjectClient,
    #[error("Claude Code uses the managed MCP configuration at {}. Ask your administrator to add the printed server entry there.", .0.display())]
    Managed(PathBuf),
    #[error("could not find an absolute user home directory")]
    Home,
    #[error(
        "CODEX_HOME selects a different directory; use --print and add the entry to that user configuration manually"
    )]
    CustomCodexHome,
    #[error(
        "could not parse the {0} configuration; leave it unchanged and use --print for the server entry"
    )]
    InvalidConfig(Client),
    #[error(
        "the {client} configuration's {member} must be an object or table; the file stays unchanged"
    )]
    ConfigShape {
        client: Client,
        member: &'static str,
    },
    #[error(
        "the configuration exceeds the 1 MiB installer limit; use --print and add the entry manually"
    )]
    TooLarge,
    #[error("refusing to write a configuration inside a Git working tree: {}", .0.display())]
    Repository(PathBuf),
    #[error("could not determine whether {} is inside a Git working tree; no configuration was written", .0.display())]
    GitProbe(PathBuf),
    #[error("git is not installed or not on PATH, and Proofline needs it to check that {} is outside a Git working tree; install Git and run this command again. No configuration was written", .0.display())]
    GitMissing(PathBuf),
    #[error("refusing a symlink or non-directory configuration path: {}", .0.display())]
    Directory(PathBuf),
    #[error("refusing a symlink or non-regular configuration file: {}", .0.display())]
    File(PathBuf),
    #[error("the configuration is read-only: {}", .0.display())]
    ReadOnly(PathBuf),
    #[error("another Proofline installer holds the configuration lock: {}; retry after it finishes", .0.display())]
    Busy(PathBuf),
    #[error("the configuration or its directory changed during installation: {}; run the command again for a fresh preview", .0.display())]
    Changed(PathBuf),
    #[error("could not {operation} {}: {source}", .path.display())]
    Io {
        operation: &'static str,
        path: PathBuf,
        source: io::Error,
    },
    #[error("could not {operation}: {source}")]
    Console {
        operation: &'static str,
        source: io::Error,
    },
    #[error("the configuration installer could not finish: {0}")]
    Task(tokio::task::JoinError),
}

impl InstallError {
    fn io(operation: &'static str, path: &Path, source: io::Error) -> Self {
        Self::Io {
            operation,
            path: path.to_owned(),
            source,
        }
    }

    const fn console(operation: &'static str, source: io::Error) -> Self {
        Self::Console { operation, source }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Printed,
    Cancelled,
    Existing,
    Installed,
    Absent,
}

/// Claude Code reads this system policy independently of the selected user profile.
pub(crate) fn managed_mcp_path() -> &'static Path {
    Path::new(if cfg!(target_os = "macos") {
        "/Library/Application Support/ClaudeCode/managed-mcp.json"
    } else if cfg!(windows) {
        r"C:\Program Files\ClaudeCode\managed-mcp.json"
    } else {
        "/etc/claude-code/managed-mcp.json"
    })
}

/// Claude Code reads `allowedMcpServers` and `deniedMcpServers` from this
/// administrator policy, beside the managed MCP configuration.
pub(crate) fn managed_settings_path() -> &'static Path {
    Path::new(if cfg!(target_os = "macos") {
        "/Library/Application Support/ClaudeCode/managed-settings.json"
    } else if cfg!(windows) {
        r"C:\Program Files\ClaudeCode\managed-settings.json"
    } else {
        "/etc/claude-code/managed-settings.json"
    })
}

/// What Claude Code's managed MCP server lists decide for the `proofline` server.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum McpPolicy {
    Absent,
    /// The reason never quotes the file, which may hold other private settings.
    Unreadable(String),
    /// A variable in the entry or a rule keeps the match unknown.
    Unverified,
    Admits,
    /// Names the list that excludes Proofline.
    Blocks(&'static str),
}

#[derive(serde::Deserialize)]
struct ManagedSettings {
    #[serde(rename = "allowedMcpServers")]
    allowed: Option<Vec<ServerRule>>,
    #[serde(rename = "deniedMcpServers")]
    denied: Option<Vec<ServerRule>>,
}

#[derive(serde::Deserialize)]
struct ServerRule {
    #[serde(rename = "serverName")]
    name: Option<String>,
    #[serde(rename = "serverCommand")]
    command: Option<Vec<String>>,
    #[serde(rename = "serverUrl")]
    url: Option<String>,
}

impl ServerRule {
    /// Whether the rule constrains this kind of server: a command rule a
    /// stdio server, a URL rule a remote one.
    const fn constrains(&self, remote: bool) -> bool {
        if remote {
            self.url.is_some()
        } else {
            self.command.is_some()
        }
    }
}

const fn is_remote(entry: Option<&ClaudeEntry>) -> bool {
    matches!(entry, Some(ClaudeEntry::Present { url: Some(_), .. }))
}

/// Matches a `serverUrl` pattern, where `*` stands for any run of characters.
fn url_pattern_matches(pattern: &str, url: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or_default();
    let Some(mut rest) = url.strip_prefix(first) else {
        return false;
    };
    let parts: Vec<_> = parts.collect();
    let Some((last, middle)) = parts.split_last() else {
        return rest.is_empty();
    };
    for part in middle {
        match rest.split_once(part) {
            Some((_, after)) => rest = after,
            None => return false,
        }
    }
    rest.ends_with(last)
}

fn url_match(rules: &[ServerRule], entry: Option<&ClaudeEntry>) -> Option<bool> {
    let mut urls = rules
        .iter()
        .filter_map(|rule| rule.url.as_deref())
        .peekable();
    if urls.peek().is_none() {
        return Some(false);
    }
    let Some(ClaudeEntry::Present { url: Some(url), .. }) = entry else {
        return None;
    };
    if url.contains("${") {
        return None;
    }
    let mut matched = Some(false);
    for pattern in urls {
        if pattern.contains("${") {
            matched = None;
        } else if url_pattern_matches(pattern, url) {
            return Some(true);
        }
    }
    matched
}

fn kind_match(rules: &[ServerRule], entry: Option<&ClaudeEntry>) -> Option<bool> {
    if is_remote(entry) {
        url_match(rules, entry)
    } else {
        command_match(rules, entry)
    }
}

/// A literal match settles the list even if another rule needs expansion.
/// Claude Code can expand variables from a different environment on each side.
fn command_match(rules: &[ServerRule], entry: Option<&ClaudeEntry>) -> Option<bool> {
    let mut commands = rules
        .iter()
        .filter_map(|rule| rule.command.as_ref())
        .peekable();
    if commands.peek().is_none() {
        return Some(false);
    }
    let Some(ClaudeEntry::Present {
        command: Some(program),
        args: Some(args),
        ..
    }) = entry
    else {
        return None;
    };
    if program.is_empty() || program.contains("${") || args.iter().any(|arg| arg.contains("${")) {
        return None;
    }
    let mut matched = Some(false);
    for rule in commands {
        if rule.iter().any(|arg| arg.contains("${")) {
            matched = None;
        } else if rule.split_first() == Some((program, args.as_slice())) {
            return Some(true);
        }
    }
    matched
}

/// Applies Claude Code's rules: a denylist match always blocks, an absent
/// allowlist admits every server, and an allowlist with command rules admits a
/// stdio server, or one with URL rules a remote server, only through one of them.
pub(crate) fn claude_mcp_policy(path: &Path, entry: Option<&ClaudeEntry>) -> McpPolicy {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return McpPolicy::Absent,
        Err(error) => return McpPolicy::Unreadable(error.to_string()),
    };
    let Ok(settings) = serde_json::from_slice::<ManagedSettings>(&bytes) else {
        return McpPolicy::Unreadable(
            "not a JSON object whose allowedMcpServers and deniedMcpServers are lists of server rules"
                .to_owned(),
        );
    };
    let names_proofline = |rule: &ServerRule| rule.name.as_deref() == Some("proofline");
    let denied = settings.denied.as_deref().unwrap_or_default();
    let remote = is_remote(entry);
    let denied_kind = kind_match(denied, entry);
    if denied.iter().any(names_proofline) || denied_kind == Some(true) {
        return McpPolicy::Blocks("deniedMcpServers");
    }
    let admitted = match settings.allowed.as_deref() {
        None => Some(true),
        Some(rules) if rules.iter().any(|rule| rule.constrains(remote)) => kind_match(rules, entry),
        Some(rules) => Some(rules.iter().any(names_proofline)),
    };
    match (admitted, denied_kind) {
        (Some(false), _) => McpPolicy::Blocks("allowedMcpServers"),
        (Some(true), Some(false)) => McpPolicy::Admits,
        _ => McpPolicy::Unverified,
    }
}

pub(crate) fn claude_config_dir() -> Option<PathBuf> {
    std::env::var_os("CLAUDE_CONFIG_DIR")
        .filter(|dir| !dir.is_empty())
        .map(PathBuf::from)
}

pub(crate) fn claude_user_path(home: &Path, profile: Option<&Path>) -> io::Result<PathBuf> {
    std::path::absolute(
        profile
            .unwrap_or(home)
            .join(Client::ClaudeCode.relative_path()),
    )
}

/// The `proofline` entry in a Claude Code configuration, or `None` when the
/// file is absent.
pub(crate) fn claude_registration(path: &Path) -> anyhow::Result<Option<ClaudeEntry>> {
    Ok(store::claude_registration(path)?)
}

/// Claude Code's record for the `project` directory in the user
/// `.claude.json`, or `None` when the file is absent.
pub(crate) fn claude_project(path: &Path, project: &Path) -> anyhow::Result<Option<ClaudeProject>> {
    Ok(store::claude_project(path, project)?)
}

struct InstallEnvironment<'a> {
    home: &'a Path,
    codex_home: Option<&'a OsStr>,
    claude_profile: Option<&'a Path>,
    managed: &'a Path,
    managed_settings: &'a Path,
}

pub(crate) async fn run(args: AgentArgs, origin: Origin) -> anyhow::Result<()> {
    tokio::task::spawn_blocking(move || {
        let AgentCommand::Install(args) = args.command;
        let home = std::env::home_dir().ok_or(InstallError::Home)?;
        let codex_home = std::env::var_os("CODEX_HOME");
        let claude_profile = claude_config_dir();
        let stdin = io::stdin();
        let stdout = io::stdout();
        let stderr = io::stderr();
        install(
            &InstallEnvironment {
                home: &home,
                codex_home: codex_home.as_deref(),
                claude_profile: claude_profile.as_deref(),
                managed: managed_mcp_path(),
                managed_settings: managed_settings_path(),
            },
            &args,
            &origin,
            &mut stdin.lock(),
            &mut stdout.lock(),
            &mut stderr.lock(),
        )
    })
    .await
    .map_err(InstallError::Task)??;
    Ok(())
}

fn install(
    environment: &InstallEnvironment<'_>,
    args: &InstallArgs,
    origin: &Origin,
    input: &mut impl BufRead,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> Result<Outcome, InstallError> {
    if args.scope == Scope::Project && args.client != Client::ClaudeCode {
        return Err(InstallError::ProjectClient);
    }
    let home = environment.home;
    let snippet = config::snippet(args.client, origin)?;
    if args.print {
        output
            .write_all(snippet.as_bytes())
            .map_err(|error| InstallError::console("print the server entry", error))?;
        return Ok(Outcome::Printed);
    }
    if !home.is_absolute() {
        return Err(InstallError::Home);
    }
    if args.client == Client::Codex
        && environment
            .codex_home
            .is_some_and(|selected| Path::new(selected) != home.join(".codex"))
    {
        return Err(InstallError::CustomCodexHome);
    }
    let policy =
        (args.client == Client::ClaudeCode && !args.quiet).then_some(environment.managed_settings);
    let profile = environment
        .claude_profile
        .filter(|_| args.client == Client::ClaudeCode);
    if args.client == Client::ClaudeCode
        && environment.managed.try_exists().map_err(|error| {
            InstallError::io(
                "inspect the managed MCP configuration",
                environment.managed,
                error,
            )
        })?
    {
        if let Ok(Some(entry @ ClaudeEntry::Present { .. })) =
            store::claude_registration(environment.managed)
        {
            return existing(environment.managed, policy, Some(&entry), diagnostics);
        }
        warn_proposed(policy, &snippet, diagnostics)?;
        output
            .write_all(snippet.as_bytes())
            .map_err(|error| InstallError::console("print the managed server entry", error))?;
        return Err(InstallError::Managed(environment.managed.to_owned()));
    }
    if args.if_present && !profile.map_or_else(|| args.client.present(home), present) {
        if !args.quiet {
            writeln!(
                diagnostics,
                "No {} configuration in {}; nothing was written.",
                args.client,
                profile.unwrap_or(home).display()
            )
            .map_err(|error| InstallError::console("report the absent agent", error))?;
        }
        return Ok(Outcome::Absent);
    }
    let layout = store::Layout::new(home, args.client, args.scope, profile)?;
    let before = layout.read()?;
    let (bytes, legacy) = match config::prepare(args.client, before.bytes(), origin)? {
        config::Update::Existing(entry) => {
            return existing(layout.target(), policy, entry.as_ref(), diagnostics);
        }
        config::Update::Change { bytes, legacy } => (bytes, legacy),
    };
    warn_proposed(policy, &snippet, diagnostics)?;
    layout.writable(&before)?;
    if !args.quiet {
        let (client, target) = (args.client, layout.target().display());
        let action = if legacy {
            format!(
                "Replace the retired proofline stdio entry in {target} with this {client} server"
            )
        } else {
            format!("Add this {client} server to {target}")
        };
        writeln!(diagnostics, "{action}:\n{snippet}")
            .map_err(|error| InstallError::console("show the proposed server entry", error))?;
    }
    if !args.yes {
        write!(diagnostics, "Write this entry? [y/N] ")
            .and_then(|()| diagnostics.flush())
            .map_err(|error| InstallError::console("ask for confirmation", error))?;
        let mut answer = String::new();
        input
            .take(65)
            .read_line(&mut answer)
            .map_err(|error| InstallError::console("read confirmation", error))?;
        if answer.len() > 64
            || !answer.ends_with('\n')
            || !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
        {
            writeln!(diagnostics, "No configuration was written.").map_err(|error| {
                InstallError::console("report the unchanged configuration", error)
            })?;
            return Ok(Outcome::Cancelled);
        }
    }
    match layout.save(&before, &bytes, origin)? {
        store::Saved::Existing(entry) => {
            existing(layout.target(), policy, entry.as_ref(), diagnostics)
        }
        store::Saved::Installed if args.quiet => {
            writeln!(
                diagnostics,
                "Added Proofline to {}.",
                layout.target().display()
            )
            .map_err(|error| InstallError::console("report the saved configuration", error))?;
            Ok(Outcome::Installed)
        }
        store::Saved::Installed => {
            let target = layout.target().display();
            let sign_in = sign_in_hint(args.client, origin);
            writeln!(diagnostics, "Added Proofline to {target}. {sign_in}")
                .map_err(|error| InstallError::console("report the saved configuration", error))?;
            Ok(Outcome::Installed)
        }
    }
}

/// The sentence after a new registration that says how the coding agent signs
/// in to the hosted server, which asks for the person's browser consent.
fn sign_in_hint(client: Client, origin: &Origin) -> String {
    let url = config::endpoint(origin);
    match client {
        Client::ClaudeCode => format!(
            "Claude Code connects to {url}; run /mcp in Claude Code and choose proofline to sign in."
        ),
        Client::Codex => {
            format!("Codex connects to {url}; run `codex mcp login proofline` to sign in.")
        }
        Client::Gemini => format!(
            "Gemini CLI connects to {url}; run /mcp auth proofline in Gemini CLI to sign in."
        ),
        Client::Cursor | Client::Kiro => format!(
            "{client} connects to {url} and opens your browser to sign in when it first uses Proofline."
        ),
    }
}

fn warn_proposed(
    policy: Option<&Path>,
    snippet: &str,
    diagnostics: &mut impl Write,
) -> Result<(), InstallError> {
    if let Some(path) = policy {
        let entry = config::claude_entry(snippet.as_bytes())?;
        warn_policy(path, &entry, diagnostics)?;
    }
    Ok(())
}

fn existing(
    target: &Path,
    policy: Option<&Path>,
    entry: Option<&ClaudeEntry>,
    diagnostics: &mut impl Write,
) -> Result<Outcome, InstallError> {
    if let (Some(path), Some(entry)) = (policy, entry) {
        warn_policy(path, entry, diagnostics)?;
    }
    writeln!(
        diagnostics,
        "A proofline entry already exists in {}; it stays unchanged.",
        target.display()
    )
    .map_err(|error| InstallError::console("report the existing entry", error))?;
    Ok(Outcome::Existing)
}

/// The administrator's repair for a list that excludes the entry: a remote
/// entry is allowed by URL and a stdio entry by its exact command.
pub(crate) fn policy_fix(list: &str, entry: Option<&ClaudeEntry>) -> &'static str {
    if list == "deniedMcpServers" {
        "Ask your administrator to remove the matching proofline name, URL or command from deniedMcpServers in the managed settings."
    } else if is_remote(entry) {
        "Ask your administrator to add the proofline server URL to allowedMcpServers if it contains serverUrl rules. Otherwise, ask them to allow the server name proofline."
    } else {
        "Ask your administrator to add the exact executable and ordered arguments to allowedMcpServers if it contains serverCommand rules. Otherwise, ask them to allow the server name proofline."
    }
}

/// A policy change can unblock the server without a new registration.
fn warn_policy(
    path: &Path,
    entry: &ClaudeEntry,
    diagnostics: &mut impl Write,
) -> Result<(), InstallError> {
    let location = path.display();
    let warning = match claude_mcp_policy(path, Some(entry)) {
        McpPolicy::Absent | McpPolicy::Admits => return Ok(()),
        McpPolicy::Blocks(list) => format!(
            "{location} excludes the proofline server through {list}, so Claude Code will not start it. {}",
            policy_fix(list, Some(entry))
        ),
        McpPolicy::Unverified => format!(
            "Could not verify the Claude Code proofline entry against {location}. Ask your administrator to compare its URL or command with the serverUrl and serverCommand rules."
        ),
        McpPolicy::Unreadable(reason) => format!(
            "Could not read the Claude Code MCP policy in {location}: {reason}. Run proofline doctor --env after your administrator fixes it."
        ),
    };
    writeln!(diagnostics, "{warning}")
        .map_err(|error| InstallError::console("report the managed MCP policy", error))
}
