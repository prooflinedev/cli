//! User-level configuration for the existing credential-free MCP launcher,
//! and for the Claude Code Stop hook that runs `proofline hook agent-stop`.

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
    /// Remove the review hook `agent install --review-hook` wrote, after
    /// confirmation.
    Uninstall(UninstallArgs),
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
    /// Add the review hook to Claude Code's settings instead of the MCP
    /// server: Proofline reviews the checkout's changes when the agent stops.
    #[arg(long)]
    review_hook: bool,
    /// The most findings the review hook hands the agent in full, 1 to 100.
    #[arg(long, value_name = "N", requires = "review_hook", value_parser = clap::value_parser!(u8).range(1..=100))]
    max_findings: Option<u8>,
}

#[derive(Debug, Args)]
struct UninstallArgs {
    /// Coding agent whose user configuration holds the entry.
    #[arg(value_enum)]
    client: Client,
    /// Remove the review hook; the MCP server entry is not removed here.
    #[arg(long, required = true)]
    review_hook: bool,
    /// The `--max-findings` the hook was installed with, so the entry matches.
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u8).range(1..=100))]
    max_findings: Option<u8>,
    /// Remove the entry without an interactive confirmation.
    #[arg(long)]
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
    #[error(
        "--review-hook supports claude-code, codex, gemini and cursor; Kiro's stop hook has no documented way for a command to keep the agent working"
    )]
    ReviewHookClient,
    #[error(
        "{0} runs hooks as one shell string, and how to quote a path in it on Windows is not documented; use --print and add the review hook by hand"
    )]
    ShellHookWindows(Client),
    #[error(
        "GEMINI_CLI_HOME selects a different directory; use --print and add the review hook to that user configuration manually"
    )]
    CustomGeminiHome,
    #[error(
        "the agent's settings already run a Proofline review hook with other settings; remove it with `proofline agent uninstall <agent> --review-hook` and the options it was installed with, then install again. The configuration stays unchanged"
    )]
    ReviewHookDiffers,
    #[error(
        "could not use {}: {problem}. The file stays unchanged; use --print and add the review hook by hand",
        path.display()
    )]
    Settings { path: PathBuf, problem: String },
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
    Removed,
}

pub(crate) async fn run(args: AgentArgs, origin: Origin) -> anyhow::Result<()> {
    tokio::task::spawn_blocking(move || {
        let home = std::env::home_dir().ok_or(InstallError::Home)?;
        let custom_claude_home = std::env::var_os("CLAUDE_CONFIG_DIR").is_some();
        let custom_gemini_home = std::env::var_os("GEMINI_CLI_HOME").is_some();
        let codex_home = std::env::var_os("CODEX_HOME");
        let stdin = io::stdin();
        let stdout = io::stdout();
        let stderr = io::stderr();
        let args = match args.command {
            AgentCommand::Install(args) => args,
            AgentCommand::Uninstall(args) => {
                if config::hook_file(args.client).is_none() {
                    return Err(InstallError::ReviewHookClient);
                }
                if args.client == Client::ClaudeCode && custom_claude_home {
                    return Err(InstallError::CustomClaudeHome);
                }
                if args.client == Client::Gemini && custom_gemini_home {
                    return Err(InstallError::CustomGeminiHome);
                }
                if args.client == Client::Codex
                    && codex_home
                        .as_deref()
                        .is_some_and(|selected| Path::new(selected) != home.join(".codex"))
                {
                    return Err(InstallError::CustomCodexHome);
                }
                if cfg!(windows) && config::takes_a_shell_string(args.client) {
                    return Err(InstallError::ShellHookWindows(args.client));
                }
                return uninstall(&home, &args, &origin, &mut stdin.lock(), &mut stderr.lock());
            }
        };
        if args.client == Client::ClaudeCode && !args.print && custom_claude_home {
            return Err(InstallError::CustomClaudeHome);
        }
        if args.review_hook && args.client == Client::Gemini && !args.print && custom_gemini_home {
            return Err(InstallError::CustomGeminiHome);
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
    let hook_file = if args.review_hook {
        Some(config::hook_file(args.client).ok_or(InstallError::ReviewHookClient)?)
    } else {
        None
    };
    let (snippet, relative, what) = if let Some(file) = hook_file {
        (
            config::review_hook_snippet(args.client, origin, args.max_findings)?,
            file,
            "review hook",
        )
    } else {
        (
            config::snippet(args.client, origin)?,
            args.client.relative_path(),
            "server",
        )
    };
    let settings = home.join(relative);
    let prepare = |current: Option<&[u8]>| {
        if args.review_hook {
            config::add_review_hook(args.client, current, &settings, origin, args.max_findings)
        } else {
            config::prepare(args.client, current, origin)
        }
    };
    if args.print {
        output
            .write_all(snippet.as_bytes())
            .map_err(|error| InstallError::console("print the server entry", error))?;
        return Ok(Outcome::Printed);
    }
    if !home.is_absolute() {
        return Err(InstallError::Home);
    }
    if args.review_hook && cfg!(windows) && config::takes_a_shell_string(args.client) {
        return Err(InstallError::ShellHookWindows(args.client));
    }
    if args.client == Client::Codex
        && codex_home.is_some_and(|selected| Path::new(selected) != home.join(".codex"))
    {
        return Err(InstallError::CustomCodexHome);
    }
    let layout = store::Layout::new(home, relative)?;
    let before = layout.read()?;
    let config::Update::Change(bytes) = prepare(before.bytes())? else {
        existing(&layout, diagnostics)?;
        return Ok(Outcome::Existing);
    };
    layout.writable(&before)?;
    writeln!(
        diagnostics,
        "Add this {0} {what} to {1}:\n{snippet}",
        args.client,
        layout.target().display()
    )
    .map_err(|error| InstallError::console("show the proposed server entry", error))?;
    if !args.yes && !confirm(input, diagnostics, "Write this entry?")? {
        return Ok(Outcome::Cancelled);
    }
    match layout.save(&before, &bytes, &prepare)? {
        store::Saved::Existing => {
            existing(&layout, diagnostics)?;
            Ok(Outcome::Existing)
        }
        store::Saved::Installed if args.review_hook => {
            let trust = if args.client == Client::Codex {
                " Codex runs it only once you trust it: open `/hooks` in Codex, and again after any reinstall."
            } else {
                ""
            };
            writeln!(diagnostics, "Added the Proofline review hook to {}. When {} stops in a repository connected to Proofline, the hook reviews its local changes; sign in with `{}` first.{trust}", layout.target().display(), args.client, crate::config::LOGIN)
                .map_err(|error| InstallError::console("report the saved configuration", error))?;
            Ok(Outcome::Installed)
        }
        store::Saved::Installed => {
            writeln!(diagnostics, "Added Proofline to {}. Sign in to the same console with `{}`, using the same `--base-url`; the coding agent uses the CLI's existing credential.", layout.target().display(), crate::config::LOGIN)
                .map_err(|error| InstallError::console("report the saved configuration", error))?;
            Ok(Outcome::Installed)
        }
    }
}

/// Asks `question` and reads a y/yes answer; anything else writes nothing.
fn confirm(
    input: &mut impl BufRead,
    diagnostics: &mut impl Write,
    question: &str,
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

/// Removes the exact review hook `install --review-hook` writes for this
/// executable, base URL and cap, and nothing else.
fn uninstall(
    home: &Path,
    args: &UninstallArgs,
    origin: &Origin,
    input: &mut impl BufRead,
    diagnostics: &mut impl Write,
) -> Result<Outcome, InstallError> {
    if !home.is_absolute() {
        return Err(InstallError::Home);
    }
    let file = config::hook_file(args.client).ok_or(InstallError::ReviewHookClient)?;
    let layout = store::Layout::new(home, file)?;
    let before = layout.read()?;
    let report = |diagnostics: &mut dyn Write, message: String| {
        writeln!(diagnostics, "{message}")
            .map_err(|error| InstallError::console("report the configuration", error))
    };
    let bytes = match config::remove_review_hook(
        args.client,
        before.bytes(),
        layout.target(),
        origin,
        args.max_findings,
    )? {
        config::Removal::Change(bytes) => bytes,
        config::Removal::Absent => {
            report(
                diagnostics,
                format!(
                    "No Proofline review hook is installed in {}.",
                    layout.target().display()
                ),
            )?;
            return Ok(Outcome::Existing);
        }
        config::Removal::Edited => {
            report(
                diagnostics,
                format!(
                    "The Proofline review hook in {} is not the entry this command writes (its path, base URL or --max-findings differ), so it was left unchanged.",
                    layout.target().display()
                ),
            )?;
            return Ok(Outcome::Existing);
        }
    };
    layout.writable(&before)?;
    if !args.yes
        && !confirm(
            input,
            diagnostics,
            &format!(
                "Remove the Proofline review hook from {}?",
                layout.target().display()
            ),
        )?
    {
        return Ok(Outcome::Cancelled);
    }
    // The file can change while the prompt waits; remember why nothing was removed.
    let edited = std::cell::Cell::new(false);
    let prepare = |current: Option<&[u8]>| {
        Ok(
            match config::remove_review_hook(
                args.client,
                current,
                layout.target(),
                origin,
                args.max_findings,
            )? {
                config::Removal::Change(bytes) => config::Update::Change(bytes),
                config::Removal::Absent => config::Update::Existing,
                config::Removal::Edited => {
                    edited.set(true);
                    config::Update::Existing
                }
            },
        )
    };
    match layout.save(&before, &bytes, &prepare)? {
        store::Saved::Existing if edited.get() => {
            report(
                diagnostics,
                format!(
                    "The Proofline review hook in {} changed while waiting and is not the entry this command writes, so it was left unchanged.",
                    layout.target().display()
                ),
            )?;
            Ok(Outcome::Existing)
        }
        store::Saved::Existing => {
            report(
                diagnostics,
                format!(
                    "No Proofline review hook is installed in {}.",
                    layout.target().display()
                ),
            )?;
            Ok(Outcome::Existing)
        }
        store::Saved::Installed => {
            report(
                diagnostics,
                format!(
                    "Removed the Proofline review hook from {}.",
                    layout.target().display()
                ),
            )?;
            Ok(Outcome::Removed)
        }
    }
}

fn existing(layout: &store::Layout, diagnostics: &mut impl Write) -> Result<(), InstallError> {
    writeln!(
        diagnostics,
        "A proofline entry already exists in {}; it stays unchanged.",
        layout.target().display()
    )
    .map_err(|error| InstallError::console("report the existing entry", error))
}
