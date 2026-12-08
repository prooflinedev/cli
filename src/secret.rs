//! `proofline secret set`: store a value the server keeps write-only.
//!
//! The value comes from an environment variable or a file, never from an
//! argument, so it stays out of shell history and the process list. Nothing
//! here prints it.

use std::io::{Read, Write};
use std::path::PathBuf;

use anyhow::Context;
use clap::{Args, Subcommand};
use secrecy::SecretString;

use crate::Verdict;
use crate::api::Api;

/// The command's name in the generated API v2 bindings.
const COMMAND: &str = "secret set";
const MAX_VALUE_BYTES: usize = 32_768;

/// The token scope the `secret set` binding declares.
pub(crate) fn scope() -> anyhow::Result<String> {
    crate::config::bound_scope(COMMAND, "organization")
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Store a value under a name, replacing any earlier value.
    ///
    /// Needs a sign-in with `org:configure`. The value is never printed and
    /// cannot be read back.
    Set(SetArgs),
}

#[derive(Debug, Args)]
#[command(group(clap::ArgGroup::new("source").required(true).multiple(false).args(["from_env", "from_file"])))]
pub(crate) struct SetArgs {
    /// The secret's name: a letter, then letters, digits, `_` or `-`, up to 64 characters.
    name: String,
    /// Read the value from this environment variable.
    #[arg(long, value_name = "VAR")]
    from_env: Option<String>,
    /// Read the value from this file, without one trailing line ending.
    #[arg(long, value_name = "PATH")]
    from_file: Option<PathBuf>,
}

fn check_value_size(bytes: usize) -> anyhow::Result<()> {
    anyhow::ensure!(
        bytes <= MAX_VALUE_BYTES,
        "the secret value must be at most {MAX_VALUE_BYTES} bytes"
    );
    Ok(())
}

/// Reads and validates the value before any sign-in or request.
pub(crate) fn value(args: &SetArgs) -> anyhow::Result<SecretString> {
    let mut bytes = args.name.bytes();
    let named = args.name.len() <= 64
        && bytes
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-');
    anyhow::ensure!(
        named,
        "a secret name starts with a letter and continues with letters, digits, `_` or `-`, up to 64 characters"
    );
    let text = match (&args.from_env, &args.from_file) {
        (Some(variable), _) => {
            let text = std::env::var(variable).map_err(|error| match error {
                std::env::VarError::NotPresent => {
                    anyhow::anyhow!("the environment variable {variable} is not set")
                }
                std::env::VarError::NotUnicode(_) => {
                    anyhow::anyhow!("the environment variable {variable} is not UTF-8 text")
                }
            })?;
            check_value_size(text.len())?;
            text
        }
        (None, Some(path)) => {
            let mut raw = Vec::new();
            // Allow two bytes for CRLF and one more to detect an oversized value.
            std::fs::File::open(path)
                .and_then(|file| {
                    file.take((MAX_VALUE_BYTES + 3) as u64)
                        .read_to_end(&mut raw)
                })
                .with_context(|| format!("could not read {}", path.display()))?;
            if raw.ends_with(b"\n") {
                raw.pop();
                if raw.ends_with(b"\r") {
                    raw.pop();
                }
            }
            check_value_size(raw.len())?;
            String::from_utf8(raw)
                .map_err(|_| anyhow::anyhow!("{} is not UTF-8 text", path.display()))?
        }
        (None, None) => anyhow::bail!("give --from-env VAR or --from-file PATH"),
    };
    anyhow::ensure!(!text.is_empty(), "the secret value is empty");
    Ok(SecretString::from(text))
}

pub(crate) async fn set(
    api: &Api,
    args: &SetArgs,
    value: &SecretString,
) -> anyhow::Result<Verdict> {
    let route = crate::config::bound_route(
        COMMAND,
        "organization",
        "PUT",
        &[
            ("org_id", &api.organization_id().to_string()),
            ("name", &args.name),
        ],
    )?;
    api.put_secret(&route, value).await?;
    writeln!(std::io::stdout().lock(), "{}", args.name)?;
    Ok(Verdict::Done)
}
