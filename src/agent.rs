//! User-level configuration for the existing credential-free MCP launcher.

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
    /// Add Proofline to a coding agent's user configuration after confirmation.
    Install(InstallArgs),
    /// Remove Proofline from a coding agent's user configuration after confirmation.
    Remove(RemoveArgs),
}

#[derive(Debug, Args)]
struct InstallArgs {
    /// Coding agent whose user configuration receives the MCP server.
    #[arg(value_enum)]
    client: Client,
    /// Print the credential-free server entry without writing any file.
    #[arg(long)]
    print: bool,
    /// Save the previewed entry without an interactive confirmation.
    #[arg(long, conflicts_with = "print")]
    yes: bool,
}

#[derive(Debug, Args)]
struct RemoveArgs {
    /// Coding agent whose user configuration loses the MCP server.
    #[arg(value_enum)]
    client: Client,
    /// Print the server entry that would be removed without writing any file.
    #[arg(long)]
    print: bool,
    /// Remove the previewed entry without an interactive confirmation.
    #[arg(long, conflicts_with = "print")]
    yes: bool,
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

    const fn argument(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::Codex => "codex",
            Self::Cursor => "cursor",
            Self::Gemini => "gemini",
            Self::Kiro => "kiro",
        }
    }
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
        "CLAUDE_CONFIG_DIR selects custom configuration; use --print and configure Claude Code manually"
    )]
    CustomClaudeHome,
    #[error("could not find an absolute user home directory")]
    Home,
    #[error(
        "CODEX_HOME selects a different directory; use --print and add the entry to that user configuration manually"
    )]
    CustomCodexHome,
    #[error(
        "CLAUDE_CONFIG_DIR selects custom configuration; remove the proofline server from that Claude Code configuration manually"
    )]
    RemoveCustomClaudeHome,
    #[error(
        "CODEX_HOME selects a different directory; remove the proofline server from that user configuration manually"
    )]
    RemoveCustomCodexHome,
    #[error(
        "could not parse the {0} configuration; it stays unchanged, so remove the proofline server manually"
    )]
    RemoveInvalidConfig(Client),
    #[error(
        "the configuration exceeds the 1 MiB installer limit; it stays unchanged, so remove the proofline server manually"
    )]
    RemoveTooLarge,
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
    #[error("refusing to write a configuration inside a Git working tree: {0:?}")]
    Repository(PathBuf),
    #[error(
        "could not determine whether {0:?} is inside a Git working tree; no configuration was written"
    )]
    GitProbe(PathBuf),
    #[error(
        "git is not installed or not on PATH, and Proofline needs it to check that {0:?} is outside a Git working tree; install Git and run this command again. No configuration was written"
    )]
    GitMissing(PathBuf),
    #[error("refusing a symlink or non-directory configuration path: {0:?}")]
    Directory(PathBuf),
    #[error("refusing a symlink or non-regular configuration file: {0:?}")]
    File(PathBuf),
    #[error("the configuration is read-only: {0:?}")]
    ReadOnly(PathBuf),
    #[error(
        "another Proofline installer holds the configuration lock: {0:?}; retry after it finishes"
    )]
    Busy(PathBuf),
    #[error(
        "the configuration or its directory changed during installation: {0:?}; run the command again for a fresh preview"
    )]
    Changed(PathBuf),
    #[error("could not {operation} {path:?}: {source}")]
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

    /// Replace install advice that does not apply to a removal.
    fn for_removal(self) -> Self {
        match self {
            Self::InvalidConfig(client) => Self::RemoveInvalidConfig(client),
            Self::TooLarge => Self::RemoveTooLarge,
            other => other,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Printed,
    Cancelled,
    Existing,
    Installed,
    Absent,
    Removed,
}

pub(crate) async fn run(args: AgentArgs, origin: Origin) -> anyhow::Result<()> {
    tokio::task::spawn_blocking(move || {
        let home = std::env::home_dir().ok_or(InstallError::Home)?;
        let codex_home = std::env::var_os("CODEX_HOME");
        let custom_claude = std::env::var_os("CLAUDE_CONFIG_DIR").is_some();
        let stdin = io::stdin();
        let stdout = io::stdout();
        let stderr = io::stderr();
        match args.command {
            AgentCommand::Install(args) => {
                if args.client == Client::ClaudeCode && !args.print && custom_claude {
                    return Err(InstallError::CustomClaudeHome);
                }
                install(
                    &home,
                    codex_home.as_deref(),
                    &args,
                    &origin,
                    &mut stdin.lock(),
                    &mut stdout.lock(),
                    &mut stderr.lock(),
                )
            }
            AgentCommand::Remove(args) => {
                // Even the preview reads ~/.claude.json, which Claude Code
                // ignores while CLAUDE_CONFIG_DIR is set.
                if args.client == Client::ClaudeCode && custom_claude {
                    return Err(InstallError::RemoveCustomClaudeHome);
                }
                remove(
                    &home,
                    codex_home.as_deref(),
                    &args,
                    &mut stdin.lock(),
                    &mut stdout.lock(),
                    &mut stderr.lock(),
                )
            }
        }
    })
    .await
    .map_err(InstallError::Task)??;
    Ok(())
}

fn install(
    home: &Path,
    codex_home: Option<&OsStr>,
    args: &InstallArgs,
    origin: &Origin,
    input: &mut impl BufRead,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> Result<Outcome, InstallError> {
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
        && codex_home.is_some_and(|selected| Path::new(selected) != home.join(".codex"))
    {
        return Err(InstallError::CustomCodexHome);
    }
    let layout = store::Layout::new(home, args.client)?;
    let before = layout.read()?;
    let config::Update::Change(bytes) = config::prepare(args.client, before.bytes(), origin)?
    else {
        existing(&layout, args.client, before.bytes(), diagnostics)?;
        return Ok(Outcome::Existing);
    };
    layout.writable(&before)?;
    writeln!(
        diagnostics,
        "Add this {0} server to {1:?}:\n{snippet}",
        args.client,
        layout.target()
    )
    .map_err(|error| InstallError::console("show the proposed server entry", error))?;
    if !args.yes && !confirm("Write this entry?", input, diagnostics)? {
        return Ok(Outcome::Cancelled);
    }
    match layout.save(&before, &bytes, origin)? {
        store::Saved::Existing => {
            let current = layout.read().ok();
            existing(
                &layout,
                args.client,
                current.as_ref().and_then(store::Snapshot::bytes),
                diagnostics,
            )?;
            Ok(Outcome::Existing)
        }
        store::Saved::Installed => {
            writeln!(diagnostics, "Added Proofline to {:?}. Sign in to the same console with `{}`, using the same `--base-url`; the coding agent uses the CLI's existing credential.", layout.target(), crate::config::LOGIN)
                .map_err(|error| InstallError::console("report the saved configuration", error))?;
            Ok(Outcome::Installed)
        }
    }
}

fn remove(
    home: &Path,
    codex_home: Option<&OsStr>,
    args: &RemoveArgs,
    input: &mut impl BufRead,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> Result<Outcome, InstallError> {
    if !home.is_absolute() {
        return Err(InstallError::Home);
    }
    if args.client == Client::Codex
        && codex_home.is_some_and(|selected| Path::new(selected) != home.join(".codex"))
    {
        return Err(InstallError::RemoveCustomCodexHome);
    }
    let layout = store::Layout::new(home, args.client)?;
    let before = layout.read().map_err(InstallError::for_removal)?;
    let Some(removal) =
        config::remove(args.client, before.bytes()).map_err(InstallError::for_removal)?
    else {
        writeln!(
            diagnostics,
            "No proofline entry in {:?}; nothing to remove.",
            layout.target()
        )
        .map_err(|error| InstallError::console("report the missing entry", error))?;
        return Ok(Outcome::Absent);
    };
    if args.print {
        output
            .write_all(removal.entry.as_bytes())
            .map_err(|error| InstallError::console("print the server entry", error))?;
        writeln!(
            diagnostics,
            "This entry would be removed from {:?}. No configuration was written.",
            layout.target()
        )
        .map_err(|error| InstallError::console("name the configuration", error))?;
        return Ok(Outcome::Printed);
    }
    layout.writable(&before)?;
    writeln!(
        diagnostics,
        "Remove this {0} server from {1:?}:\n{2}",
        args.client,
        layout.target(),
        removal.entry
    )
    .map_err(|error| InstallError::console("show the server entry", error))?;
    if !args.yes && !confirm("Remove this entry?", input, diagnostics)? {
        return Ok(Outcome::Cancelled);
    }
    layout
        .replace(&before, &removal.bytes)
        .map_err(InstallError::for_removal)?;
    writeln!(
        diagnostics,
        "Removed the proofline server from {:?}. Sessions that already started may keep it until they restart.",
        layout.target()
    )
    .map_err(|error| InstallError::console("report the saved configuration", error))?;
    Ok(Outcome::Removed)
}

/// Ask a yes/no question; anything but a complete `y` or `yes` line declines.
fn confirm(
    question: &str,
    input: &mut impl BufRead,
    diagnostics: &mut impl Write,
) -> Result<bool, InstallError> {
    write!(diagnostics, "{question} [y/N] ")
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
        writeln!(diagnostics, "No configuration was written.")
            .map_err(|error| InstallError::console("report the unchanged configuration", error))?;
        return Ok(false);
    }
    Ok(true)
}

fn existing(
    layout: &store::Layout,
    client: Client,
    bytes: Option<&[u8]>,
    diagnostics: &mut impl Write,
) -> Result<(), InstallError> {
    writeln!(
        diagnostics,
        "A proofline entry already exists in {:?}; it stays unchanged.",
        layout.target()
    )
    .map_err(|error| InstallError::console("report the existing entry", error))?;
    let Some(recorded) = bytes.and_then(|bytes| config::recorded_command(client, bytes)) else {
        return Ok(());
    };
    if !other_executable(&recorded) {
        return Ok(());
    }
    writeln!(
        diagnostics,
        "It starts {recorded:?}, not this executable. To use this one, run `proofline agent remove {0}` and then `proofline agent install {0}`.",
        client.argument()
    )
    .map_err(|error| InstallError::console("suggest replacing the existing entry", error))
}

/// Whether a recorded command names a different file than the running one.
/// Paths are compared after resolving symlinks, so a symlinked launch path
/// such as macOS `/var` and `/private/var` still counts as the same file.
fn other_executable(recorded: &str) -> bool {
    let Ok(current) = std::env::current_exe() else {
        return false;
    };
    let recorded = Path::new(recorded);
    recorded != current && recorded.canonicalize().ok() != current.canonicalize().ok()
}
