//! User and project configuration for the existing credential-free MCP launcher.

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

pub(crate) fn claude_registration(path: &Path) -> anyhow::Result<Option<bool>> {
    Ok(store::claude_registration(path)?)
}

struct InstallEnvironment<'a> {
    home: &'a Path,
    codex_home: Option<&'a OsStr>,
    claude_profile: Option<&'a Path>,
    managed: &'a Path,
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
        let runtime = tokio::runtime::Handle::current();
        let signed_in = || {
            // The hint only chooses which sign-in to name, so an unreadable
            // store names the commands rather than failing the saved install.
            runtime
                .block_on(crate::credentials::has_mcp_sign_in(&origin))
                .unwrap_or(false)
        };
        install(
            &InstallEnvironment {
                home: &home,
                codex_home: codex_home.as_deref(),
                claude_profile: claude_profile.as_deref(),
                managed: managed_mcp_path(),
            },
            &args,
            &origin,
            &signed_in,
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
    signed_in: &dyn Fn() -> bool,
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
        if matches!(
            store::claude_registration(environment.managed),
            Ok(Some(true))
        ) {
            existing(environment.managed, diagnostics)?;
            return Ok(Outcome::Existing);
        }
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
    let config::Update::Change(bytes) = config::prepare(args.client, before.bytes(), origin)?
    else {
        existing(layout.target(), diagnostics)?;
        return Ok(Outcome::Existing);
    };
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
    match layout.save(&before, &bytes, origin)? {
        store::Saved::Existing => {
            existing(layout.target(), diagnostics)?;
            Ok(Outcome::Existing)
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
            if signed_in() {
                writeln!(
                    diagnostics,
                    "Added Proofline to {target}. The coding agent uses this CLI's sign-in to {origin}."
                )
            } else {
                // `init` asks for the administrator's setup scopes and replaces
                // a sign-in without them, so a member signs in with `login`.
                let proofline = crate::setup::command_prefix(Some(origin), None);
                writeln!(
                    diagnostics,
                    "Added Proofline to {target}. The coding agent uses this CLI's sign-in to {origin}, and none is stored yet. Run `{proofline}login` for review access, or `{proofline}init` if you are an administrator setting up the organization."
                )
            }
            .map_err(|error| InstallError::console("report the saved configuration", error))?;
            Ok(Outcome::Installed)
        }
    }
}

fn existing(target: &Path, diagnostics: &mut impl Write) -> Result<(), InstallError> {
    writeln!(
        diagnostics,
        "A proofline entry already exists in {}; it stays unchanged.",
        target.display()
    )
    .map_err(|error| InstallError::console("report the existing entry", error))
}
