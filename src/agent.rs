//! User and project configuration for the existing credential-free MCP launcher.

mod config;
mod policy;
mod store;

#[cfg(test)]
mod tests;

use std::ffi::OsStr;
use std::fmt;
use std::io::{self, BufRead, Read as _, Write};
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand, ValueEnum};
use serde::Deserialize as _;

use crate::origin::Origin;
pub(crate) use config::ClaudeEntry;
pub(crate) use policy::ManagedSettings;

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
    /// Print the credential-free server entry without writing any file.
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
    #[error("could not resolve the running Proofline executable: {0}")]
    Executable(io::Error),
    #[error("the running Proofline executable path is not UTF-8")]
    ExecutableEncoding,
    #[error(
        "the --ca-cert path is not UTF-8; move the bundle to a UTF-8 path and run this command again"
    )]
    CaCertEncoding,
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

/// The administrator's settings file, beside the managed MCP configuration.
fn managed_settings_path() -> &'static Path {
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
    /// The reason never quotes the document, which may hold other private
    /// settings.
    Unreadable(String),
    UnknownCommand,
    Admits,
    /// Names the list that excludes Proofline.
    Blocks(&'static str),
    /// Names why the documents on this device may not be the settings Claude
    /// Code applies.
    Unverified(&'static str),
}

/// One entry of `allowedMcpServers` or `deniedMcpServers`. A URL rule never
/// matches a stdio server, so it keeps neither field.
struct ServerRule {
    name: Option<String>,
    command: Option<Vec<String>>,
}

impl ServerRule {
    /// An entry is a rule when it holds exactly one of a server name, a
    /// command and a URL, whose value has that key's type. Claude Code strips
    /// any other entry and enforces the rest. It keeps a rule that has another
    /// key beside it, as Claude Code 2.1.348 does with a `comment`.
    fn parse(entry: &serde_json::Value) -> Option<Self> {
        const NAME: &str = "serverName";
        const COMMAND: &str = "serverCommand";
        let entry = entry.as_object()?;
        let mut keys = [NAME, COMMAND, "serverUrl"]
            .into_iter()
            .filter(|key| entry.contains_key(*key));
        let (Some(key), None) = (keys.next(), keys.next()) else {
            return None;
        };
        let value = entry.get(key)?;
        match key {
            NAME => value.as_str().map(|name| Self {
                name: Some(name.to_owned()),
                command: None,
            }),
            COMMAND => Vec::deserialize(value).ok().map(|command| Self {
                name: None,
                command: Some(command),
            }),
            _ => value.is_string().then_some(Self {
                name: None,
                command: None,
            }),
        }
    }
}

/// Where Claude Code finds the proofline server, which decides the rules it
/// meets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Registration {
    /// `~/.claude.json` or a project's `.mcp.json`, which users write.
    User,
    /// `managed-mcp.json`, which the organization deploys.
    Managed,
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

/// Why the check cannot tell whether a server that `managed-mcp.json` defines
/// needs an allowlist entry.
const ENTRY_UNREAD: &str = "the managed MCP configuration could not be read, so the check cannot tell whether its proofline entry needs an allowlist entry";

/// Applies Claude Code's rules: a denylist match always blocks, an absent
/// allowlist admits every server, and an allowlist with command rules admits a
/// stdio server only through one of them. A lock to plugins stops the servers
/// that users register, and a server in `managed-mcp.json` that expands no
/// variable outside `env` needs no allowlist entry. Returns the location of the
/// document that decides. Where Claude Code's documentation does not settle
/// which settings apply, or the managed entry is unknown, and the answer
/// depends on it, the answer is that, not a guess.
pub(crate) fn claude_mcp_policy(
    settings: &ManagedSettings,
    entry: Option<&ClaudeEntry>,
    registration: Registration,
) -> (String, McpPolicy) {
    let lists = match settings.lists() {
        Ok(Some(lists)) => lists,
        Ok(None) => return (settings.missing(), McpPolicy::Absent),
        Err(refused) => return (refused.location, McpPolicy::Unreadable(refused.reason)),
    };
    if let Some((location, reason)) = lists.doubt {
        return (location.to_owned(), McpPolicy::Unverified(reason));
    }
    if let (Registration::User, Some(location)) = (registration, lists.plugins_only) {
        return (
            location.to_owned(),
            McpPolicy::Blocks("strictPluginOnlyCustomization"),
        );
    }
    // Whether the entry skips the allowlist, unknown for a managed file that
    // could not be read.
    let own = match (registration, entry) {
        (Registration::User, _) => Some(false),
        (Registration::Managed, None) => None,
        (Registration::Managed, Some(entry)) => Some(matches!(entry, ClaudeEntry::Present {
            command: Some(program),
            args: Some(args),
        } if !program.contains("${") && !args.iter().any(|arg| arg.contains("${")))),
    };
    let names_proofline = |rule: &ServerRule| rule.name.as_deref() == Some("proofline");
    let mut unverified = None;
    // A list that two settings files set differently counts only if Claude
    // Code checks each file before it combines them.
    let mut clashed = None;
    for (location, denied, clash) in &lists.denied {
        let denied_command = command_match(denied, entry);
        if denied.iter().any(names_proofline) || denied_command == Some(true) {
            if !clash {
                return (
                    (*location).to_owned(),
                    McpPolicy::Blocks("deniedMcpServers"),
                );
            }
            clashed = clashed.or(Some(*location));
        } else if denied_command.is_none() {
            unverified = unverified.or(Some(*location));
        }
    }
    let allowed = if own == Some(true) {
        None
    } else {
        lists.allowed.as_ref()
    };
    let (location, admitted) = match allowed {
        None => (lists.location, Some(true)),
        Some((location, None, _)) => {
            return (
                (*location).to_owned(),
                McpPolicy::Unreadable(policy::NOT_A_LIST.to_owned()),
            );
        }
        Some((location, Some(rules), clash)) => {
            let admitted = if rules.iter().any(|rule| rule.command.is_some()) {
                command_match(rules, entry)
            } else {
                Some(rules.iter().any(names_proofline))
            };
            // Read the other way, the allowlist is enforced as empty.
            if *clash && admitted != Some(false) {
                clashed = clashed.or(Some(*location));
            }
            (*location, admitted)
        }
    };
    let (location, policy) = match (admitted, own, clashed, unverified) {
        (Some(false), Some(false), _, _) => (location, McpPolicy::Blocks("allowedMcpServers")),
        (Some(false) | None, None, _, _) => (location, McpPolicy::Unverified(ENTRY_UNREAD)),
        (None, _, _, _) => (location, McpPolicy::UnknownCommand),
        (_, _, Some(clash), _) => (clash, McpPolicy::Unverified(policy::CLASHED)),
        (_, _, None, Some(denying)) => (denying, McpPolicy::UnknownCommand),
        (_, _, None, None) => (location, McpPolicy::Admits),
    };
    (location.to_owned(), policy)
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

struct InstallEnvironment<'a> {
    home: &'a Path,
    /// The root bundle a printed sign-in command names with `--ca-cert`.
    printed_ca_cert: Option<&'a Path>,
    codex_home: Option<&'a OsStr>,
    claude_profile: Option<&'a Path>,
    managed: &'a Path,
    /// Read only when a warning needs it.
    managed_settings: &'a dyn Fn() -> ManagedSettings,
}

/// The sign-in the coding agent's server would use, as the install message
/// names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignIn {
    /// The MCP bridge already has a sign-in for the origin.
    Stored,
    /// None, and the deployment signs in through Clerk, whose MCP bridge
    /// needs its own consent beyond an API sign-in.
    Clerk,
    /// None, and the deployment uses its device sign-in, or could not say.
    Device,
}

/// How long the install waits for the deployment to say whether it signs in
/// through Clerk before naming the device sign-in.
const SIGN_IN_PROBE: std::time::Duration = std::time::Duration::from_secs(5);

/// Whether a new sign-in to `origin` goes through Clerk, as `login` decides.
/// The answer only chooses which commands to name, so a refusal or an
/// unreachable deployment counts as no.
async fn signs_in_through_clerk(origin: &Origin) -> bool {
    let Ok(config) = crate::clerk_sign_in::Config::from_environment() else {
        return false;
    };
    let Ok(http) = crate::api::Http::new(origin.clone()) else {
        return false;
    };
    matches!(
        tokio::time::timeout(SIGN_IN_PROBE, config.for_sign_in(&http)).await,
        Ok(Ok(Some(_)))
    )
}

/// `ca_cert` is the bundle `--ca-cert` or `PROOFLINE_CA_CERT` selected, which
/// the registered server names as an absolute path. `printed_ca_cert` is the
/// one a printed sign-in command repeats, given only on the command line.
pub(crate) async fn run(
    args: AgentArgs,
    origin: Origin,
    ca_cert: Option<PathBuf>,
    printed_ca_cert: Option<PathBuf>,
) -> anyhow::Result<()> {
    tokio::task::spawn_blocking(move || {
        let AgentCommand::Install(args) = args.command;
        let ca_cert = ca_cert.map(ca_cert_argument).transpose()?;
        let home = std::env::home_dir().ok_or(InstallError::Home)?;
        let codex_home = std::env::var_os("CODEX_HOME");
        let claude_profile = claude_config_dir();
        let stdin = io::stdin();
        let stdout = io::stdout();
        let stderr = io::stderr();
        let runtime = tokio::runtime::Handle::current();
        let sign_in = || {
            // The hint only chooses which sign-in to name, so an unreadable
            // store names the commands rather than failing the saved install.
            if runtime
                .block_on(crate::credentials::has_mcp_sign_in(&origin))
                .unwrap_or(false)
            {
                SignIn::Stored
            } else if runtime.block_on(signs_in_through_clerk(&origin)) {
                SignIn::Clerk
            } else {
                SignIn::Device
            }
        };
        install(
            &InstallEnvironment {
                home: &home,
                printed_ca_cert: printed_ca_cert.as_deref(),
                codex_home: codex_home.as_deref(),
                claude_profile: claude_profile.as_deref(),
                managed: managed_mcp_path(),
                managed_settings: &ManagedSettings::on_this_device,
            },
            &args,
            &config::Launch {
                origin: &origin,
                ca_cert: ca_cert.as_deref(),
            },
            &sign_in,
            &mut stdin.lock(),
            &mut stdout.lock(),
            &mut stderr.lock(),
        )
    })
    .await
    .map_err(InstallError::Task)??;
    Ok(())
}

/// The entry `agent install claude-code --print` shows for `origin` and the
/// bundle `ca_cert`, which an administrator adds to a managed configuration.
pub(crate) fn printed_claude_entry(origin: &Origin, ca_cert: Option<&Path>) -> Option<ClaudeEntry> {
    let ca_cert = ca_cert
        .map(|path| ca_cert_argument(path.to_owned()))
        .transpose()
        .ok()?;
    let launch = config::Launch {
        origin,
        ca_cert: ca_cert.as_deref(),
    };
    let snippet = config::snippet(Client::ClaudeCode, &launch).ok()?;
    config::claude_entry(snippet.as_bytes()).ok()
}

/// The bundle as the absolute path the agent's server process resolves from
/// any working directory.
fn ca_cert_argument(path: PathBuf) -> Result<String, InstallError> {
    std::path::absolute(&path)
        .unwrap_or(path)
        .into_os_string()
        .into_string()
        .map_err(|_| InstallError::CaCertEncoding)
}

fn install(
    environment: &InstallEnvironment<'_>,
    args: &InstallArgs,
    launch: &config::Launch<'_>,
    sign_in: &dyn Fn() -> SignIn,
    input: &mut impl BufRead,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> Result<Outcome, InstallError> {
    if args.scope == Scope::Project && args.client != Client::ClaudeCode {
        return Err(InstallError::ProjectClient);
    }
    let home = environment.home;
    let snippet = config::snippet(args.client, launch)?;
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
            return existing(
                environment.managed,
                policy,
                Some(&entry),
                Registration::Managed,
                diagnostics,
            );
        }
        warn_proposed(policy, &snippet, Registration::Managed, diagnostics)?;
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
    let bytes = match config::prepare(args.client, before.bytes(), launch)? {
        config::Update::Existing(entry) => {
            return existing(
                layout.target(),
                policy,
                entry.as_ref(),
                Registration::User,
                diagnostics,
            );
        }
        config::Update::Change(bytes) => bytes,
    };
    warn_proposed(policy, &snippet, Registration::User, diagnostics)?;
    layout.writable(&before)?;
    if !args.quiet {
        writeln!(
            diagnostics,
            "Add this {0} server to {1}:\n{snippet}",
            args.client,
            layout.target().display()
        )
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
    let origin = launch.origin;
    match layout.save(&before, &bytes, launch)? {
        store::Saved::Existing(entry) => existing(
            layout.target(),
            policy,
            entry.as_ref(),
            Registration::User,
            diagnostics,
        ),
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
            let sign_in = sign_in_hint(
                &crate::init::current_program(),
                origin,
                environment.printed_ca_cert,
                sign_in(),
            );
            writeln!(diagnostics, "Added Proofline to {target}. {sign_in}")
                .map_err(|error| InstallError::console("report the saved configuration", error))?;
            Ok(Outcome::Installed)
        }
    }
}

/// The sentence after a new registration that says which sign-in the coding
/// agent uses, and when none is stored, which commands add it. Each command
/// keeps this executable, a non-default origin and the explicit root bundle.
fn sign_in_hint(program: &str, origin: &Origin, ca_cert: Option<&Path>, sign_in: SignIn) -> String {
    let proofline = crate::setup::program_prefix(program, Some(origin), None, ca_cert);
    // `init` asks for the administrator's setup scopes and replaces a sign-in
    // without them, so a member signs in with `login`.
    match sign_in {
        SignIn::Stored => format!("The coding agent uses this CLI's sign-in to {origin}."),
        SignIn::Device => format!(
            "The coding agent uses this CLI's sign-in to {origin}, and none is stored yet. Run `{proofline}login` for review access, or `{proofline}init` if you are an administrator setting up the organization."
        ),
        // The MCP bridge refuses an API sign-in on Clerk, and `login --mcp`
        // needs the organization that `login` chooses and `status` prints.
        SignIn::Clerk => format!(
            "The coding agent uses this CLI's MCP sign-in to {origin}, and none is stored yet. Run `{proofline}login` to choose your organization and `{proofline}status` to read its ID, then `{proofline}login --mcp --org ORGANIZATION_ID` to let the coding agent use it. If you are an administrator setting up the organization, run `{proofline}init` first."
        ),
    }
}

fn warn_proposed(
    policy: Option<&dyn Fn() -> ManagedSettings>,
    snippet: &str,
    registration: Registration,
    diagnostics: &mut impl Write,
) -> Result<(), InstallError> {
    if let Some(settings) = policy {
        let entry = config::claude_entry(snippet.as_bytes())?;
        warn_policy(&settings(), &entry, registration, diagnostics)?;
    }
    Ok(())
}

fn existing(
    target: &Path,
    policy: Option<&dyn Fn() -> ManagedSettings>,
    entry: Option<&ClaudeEntry>,
    registration: Registration,
    diagnostics: &mut impl Write,
) -> Result<Outcome, InstallError> {
    if let (Some(settings), Some(entry)) = (policy, entry) {
        warn_policy(&settings(), entry, registration, diagnostics)?;
    }
    writeln!(
        diagnostics,
        "A proofline entry already exists in {}; it stays unchanged.",
        target.display()
    )
    .map_err(|error| InstallError::console("report the existing entry", error))?;
    Ok(Outcome::Existing)
}

pub(crate) fn policy_fix(list: &str) -> &'static str {
    match list {
        "deniedMcpServers" => {
            "Ask your administrator to remove the matching proofline name or command from deniedMcpServers in the managed settings."
        }
        "strictPluginOnlyCustomization" => {
            "Ask your administrator to leave mcp out of strictPluginOnlyCustomization in the managed settings. While mcp is locked, Claude Code starts only the MCP servers that plugins or the organization provide."
        }
        _ => {
            "Ask your administrator to add the exact executable and ordered arguments to allowedMcpServers if it contains serverCommand rules. Otherwise, ask them to allow the server name proofline."
        }
    }
}

/// Says what stands between the documents on this device and an answer, and
/// where Claude Code shows the settings it applies.
pub(crate) fn unverified_policy(location: &str, reason: &str) -> String {
    format!(
        "Could not verify the proofline server against {location}: {reason}. Run /status in Claude Code to see the managed settings it applies."
    )
}

/// A policy change can unblock the server without a new registration.
fn warn_policy(
    settings: &ManagedSettings,
    entry: &ClaudeEntry,
    registration: Registration,
    diagnostics: &mut impl Write,
) -> Result<(), InstallError> {
    let (location, policy) = claude_mcp_policy(settings, Some(entry), registration);
    let warning = match policy {
        McpPolicy::Absent | McpPolicy::Admits => return Ok(()),
        McpPolicy::Blocks(list) => format!(
            "{location} excludes the proofline server through {list}, so Claude Code will not start it. {}",
            policy_fix(list)
        ),
        McpPolicy::UnknownCommand => format!(
            "Could not verify the Claude Code proofline command against {location}. Ask your administrator to compare the stdio executable and ordered arguments with the serverCommand rules."
        ),
        McpPolicy::Unreadable(reason) => format!(
            "Could not read the Claude Code MCP policy in {location}: {reason}. Run proofline doctor --env after your administrator fixes it."
        ),
        McpPolicy::Unverified(reason) => unverified_policy(&location, reason),
    };
    // The location can hold a file name or a user name.
    writeln!(diagnostics, "{}", crate::text::one_line(&warning))
        .map_err(|error| InstallError::console("report the managed MCP policy", error))
}
