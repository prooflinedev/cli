//! Read-only inspection of user-level MCP configuration for coding agents.

use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use clap::ValueEnum as _;

use super::{Client, InstallError, config, store};
use crate::Verdict;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Status {
    Missing(&'static str),
    Invalid(&'static str),
    Valid,
    Unverified(&'static str),
}

impl Status {
    pub(super) const fn message(&self) -> (&'static str, &'static str) {
        match self {
            Self::Missing(reason) => ("Missing registration", reason),
            Self::Invalid(reason) => ("Invalid registration", reason),
            Self::Valid => (
                "Configuration valid",
                "Proofline registration structure is valid.",
            ),
            Self::Unverified(reason) => ("Unable to verify", reason),
        }
    }
}

pub(super) fn run(client: Client) -> anyhow::Result<Verdict> {
    let mut output = io::stdout().lock();
    let (status, path_str) = match target(client) {
        Ok(path) => {
            let path_display = format!("{path:?}");
            (inspect(client, &path), path_display)
        }
        Err(reason) => (Status::Unverified(reason), "path unresolved".to_owned()),
    };
    writeln!(output, "User-level configuration ({client}): {path_str}")?;
    let (label, reason) = status.message();
    writeln!(output, "{label}: {reason}")?;
    if matches!(status, Status::Missing(_))
        && let Some(name) = client.to_possible_value()
    {
        if client == Client::Codex && std::env::var_os("CODEX_HOME").is_some() {
            writeln!(
                output,
                "Next: use `proofline agent install codex --print` and add the entry to the inspected CODEX_HOME configuration."
            )?;
        } else {
            writeln!(
                output,
                "Next: use `proofline agent install {}` to add a user-level entry.",
                name.get_name()
            )?;
        }
    }
    writeln!(
        output,
        "User-level configuration only; local/project scopes not inspected. Executable availability and MCP connectivity were not checked."
    )?;
    Ok(
        if matches!(status, Status::Missing(_) | Status::Invalid(_)) {
            Verdict::Blocked
        } else {
            Verdict::Done
        },
    )
}

fn target(client: Client) -> Result<PathBuf, &'static str> {
    target_with(
        client,
        std::env::var_os("CLAUDE_CONFIG_DIR").is_some(),
        std::env::var_os("CODEX_HOME").as_deref(),
        std::env::home_dir().as_deref(),
    )
}

fn target_with(
    client: Client,
    has_claude_dir: bool,
    codex_home: Option<&std::ffi::OsStr>,
    home: Option<&Path>,
) -> Result<PathBuf, &'static str> {
    if client == Client::ClaudeCode && has_claude_dir {
        return Err("CLAUDE_CONFIG_DIR selects custom configuration; inspect it manually.");
    }
    if client == Client::Codex
        && let Some(home) = codex_home
    {
        let path = PathBuf::from(home);
        if !path.is_absolute() {
            return Err(
                "The configuration path is relative; the agent's working directory is unknown.",
            );
        }
        return Ok(path.join("config.toml"));
    }
    let home = home
        .filter(|home| home.is_absolute())
        .ok_or("Could not resolve an absolute user home directory; check the client configuration manually.")?;
    Ok(home.join(client.relative_path()))
}

fn inspect(client: Client, path: &Path) -> Status {
    let bytes = match store::inspect(path) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            return Status::Missing(
                "Configuration file not found in the inspected user-level scope.",
            );
        }
        Err(InstallError::TooLarge) => {
            return Status::Unverified(
                "Configuration exceeds the 1 MiB inspection limit; inspect it manually.",
            );
        }
        Err(InstallError::File(_)) => {
            return Status::Unverified(
                "Configuration is not a readable regular file; check the file or symlink target.",
            );
        }
        Err(InstallError::Changed(_)) => {
            return Status::Unverified("Configuration changed while reading; retry the command.");
        }
        Err(_) => {
            return Status::Unverified(
                "Could not inspect the configuration file; check permissions.",
            );
        }
    };
    config::inspect_registration(client, &bytes)
}

#[cfg(test)]
mod tests;
