//! Setup from a shell: the hosted setup reads, and the setup instructions.

use std::io::Write as _;

use anyhow::Context as _;
use clap::Subcommand;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    Verdict,
    api::Http,
    credentials::{self, Credential, Source},
    mcp,
    text::one_line,
    tools,
};

/// The versioned brief both coding-agent plugins read from this CLI release.
pub(crate) const GUIDE: &str = include_str!("setup_guide.md");
const STATUS_TOOL: &str = "get_setup_status";

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// List setup gaps and the commands that close them.
    Status {
        /// Print the complete hosted setup status as JSON.
        #[arg(long)]
        json: bool,
    },
    /// List the repositories and environments a setup answer may name, as JSON.
    Candidates {
        /// Keep the candidates whose name matches, 1 to 100 characters.
        #[arg(long)]
        query: Option<String>,
    },
    /// Print this release's setup brief for a coding agent. Needs no sign-in.
    Guide,
}

impl Command {
    /// The hosted tool and arguments of a read, or `None` for the guide.
    pub(crate) fn request(&self) -> Option<(&'static str, Value)> {
        match self {
            Self::Status { .. } => Some((STATUS_TOOL, json!({}))),
            Self::Candidates { query } => {
                let mut arguments = json!({});
                if let Some(query) = query {
                    arguments["query"] = json!(query);
                }
                Some(("list_setup_candidates", arguments))
            }
            Self::Guide => None,
        }
    }

    pub(crate) fn print_result(
        &self,
        result: &Value,
        verdict: Verdict,
        organization: Uuid,
    ) -> anyhow::Result<Verdict> {
        if matches!(self, Self::Status { json: false })
            && verdict == Verdict::Done
            && let Some(lines) = status_lines(status_data(result), organization)?
        {
            let mut stdout = std::io::stdout().lock();
            for line in lines {
                writeln!(stdout, "{line}")?;
            }
        } else {
            // Older servers omit gaps. Their original status still carries readiness and blockers.
            tools::json(result)?;
        }
        Ok(verdict)
    }
}

/// Read gaps, after any GitHub repository import state, for the already
/// resolved sign-in. The hosted tool authorizes the read again, even if the
/// earlier delegation check reported an active grant.
pub(crate) async fn read_gap_lines(
    http: &Http,
    credential: &Credential,
) -> anyhow::Result<Vec<String>> {
    let token = (credential.source == Source::Environment).then(|| credential.token.clone());
    let credential =
        credentials::mcp_credential(http.origin(), token, Some(credential.organization_id)).await?;
    let result = mcp::call(http, &credential, STATUS_TOOL, json!({})).await?;
    if result.get("isError").and_then(Value::as_bool) == Some(true) {
        anyhow::bail!("the server refused setup status");
    }
    anyhow::ensure!(
        result
            .pointer("/structuredContent/ok")
            .and_then(Value::as_bool)
            == Some(true),
        "the server did not confirm setup status"
    );
    status_lines(status_data(&result), credential.organization_id)?
        .context("the server returned no setup gap list")
}

fn status_data(result: &Value) -> &Value {
    result
        .pointer("/structuredContent/data")
        .unwrap_or(&Value::Null)
}

/// The gaps of a status read's data, after the GitHub repository import when
/// one is running or failed. The server emits no gap for either, so an empty
/// gap list then means "wait" or "relay the failure", never "ready". `None`
/// when an older server sends no gap list.
pub(crate) fn status_lines(
    status: &Value,
    organization: Uuid,
) -> anyhow::Result<Option<Vec<String>>> {
    let Some(gaps) = status.get("gaps") else {
        return Ok(None);
    };
    let mut gaps = gap_list_lines(gaps, organization)?;
    let Some(import) = status
        .get("blockers")
        .and_then(Value::as_array)
        .and_then(|blockers| {
            blockers.iter().find(|blocker| {
                matches!(
                    blocker["code"].as_str(),
                    Some("GITHUB_IMPORT_RUNNING" | "GITHUB_IMPORT_FAILED")
                )
            })
        })
    else {
        return Ok(Some(gaps));
    };
    let failed = import["code"] == "GITHUB_IMPORT_FAILED";
    let state = if failed { "failed" } else { "is running" };
    let mut heading = format!("GitHub repository import {state}");
    if let Some(detail) = import["detail"].as_str() {
        heading = format!("{heading}: {}", one_line(detail));
    }
    let mut lines = vec![heading];
    if let Some(label) = import.pointer("/action/label").and_then(Value::as_str) {
        let mut line = format!("Action  {}", one_line(label));
        if let Some(url) = import
            .pointer("/action/external_url")
            .and_then(Value::as_str)
        {
            line = format!("{line}  {}", one_line(url));
        }
        lines.push(line);
    } else if !failed {
        lines.push("Read setup status again once the import finishes.".to_owned());
    }
    let no_gaps = status
        .get("gaps")
        .and_then(Value::as_array)
        .is_some_and(Vec::is_empty);
    if !no_gaps {
        lines.append(&mut gaps);
    }
    Ok(Some(lines))
}

/// One line per gap with its scope, sentence and closing command, or the
/// empty-set line for a confirmed empty list.
pub(crate) fn gap_list_lines(gaps: &Value, organization: Uuid) -> anyhow::Result<Vec<String>> {
    let gaps = Vec::<Gap>::deserialize(gaps).context("could not read setup gaps")?;
    if gaps.is_empty() {
        return Ok(vec!["Setup has no gaps.".to_owned()]);
    }
    let target = format!("proofline --org {organization} ");
    let lines = gaps
        .into_iter()
        .map(|gap| {
            let mut command = match gap.command.as_str() {
                "proofline init"
                | "proofline setup status --json"
                | "proofline doctor --status"
                | "proofline config get"
                | "proofline config get --repo OWNER/REPO" => {
                    gap.command.replacen("proofline ", &target, 1)
                }
                _ => gap.command,
            };
            let scope = match gap.scope {
                Scope::Organization => "Organization".to_owned(),
                Scope::Repository { full_name } => {
                    // Only insert a name that will be one literal shell argument.
                    if command.contains("OWNER/REPO")
                        && full_name.contains('/')
                        && !full_name.starts_with('-')
                        && full_name.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric()
                                || matches!(byte, b'/' | b'-' | b'_' | b'.')
                        })
                    {
                        command = command.replace("OWNER/REPO", &full_name);
                    }
                    one_line(&full_name)
                }
            };
            format!(
                "{scope}  {}  {}",
                one_line(&gap.sentence),
                one_line(&command)
            )
        })
        .collect();
    Ok(lines)
}

#[derive(Deserialize)]
struct Gap {
    scope: Scope,
    sentence: String,
    command: String,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Scope {
    Organization,
    Repository { full_name: String },
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::GUIDE;
    use crate::Cli;

    #[test]
    fn setup_brief_commands_are_available_in_this_release() {
        let (_, reference) = GUIDE
            .split_once("## Commands available today\n")
            .expect("the brief distinguishes shipped commands from the gap-list contract");
        assert!(GUIDE.lines().any(|line| {
            line.strip_prefix("Brief version ")
                .and_then(|version| version.parse::<u32>().ok())
                .is_some_and(|version| version > 0)
        }));
        let mut rows = reference
            .lines()
            .filter_map(|line| line.strip_prefix("| `"))
            .peekable();
        assert!(rows.peek().is_some(), "the command reference is empty");
        for row in rows {
            let (tool, example) = row.split_once("` | `").unwrap();
            let example = example.strip_suffix("` |").unwrap();
            assert!(example.starts_with("proofline "), "{example}");
            let args = example.split_ascii_whitespace().map(|arg| match arg {
                "REPOSITORY_ID" | "APPROVAL_ID" | "CHANGE_ID" | "REVIEW_ID" => {
                    "00000000-0000-0000-0000-000000000003"
                }
                other => other,
            });
            let cli =
                Cli::try_parse_from(args).unwrap_or_else(|error| panic!("{example}: {error}"));
            if let crate::Command::Setup {
                command: Some(setup),
                ..
            } = cli.command
            {
                assert_eq!(setup.request().map(|(name, _)| name), Some(tool));
            }
        }
    }
}
