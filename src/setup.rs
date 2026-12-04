//! Setup from a shell: the hosted setup reads, and the setup instructions.

use std::io::Write as _;

use anyhow::Context as _;
use clap::Subcommand;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{Verdict, text::one_line, tools};

/// The versioned brief both coding-agent plugins read from this CLI release.
pub(crate) const GUIDE: &str = include_str!("setup_guide.md");

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// List setup gaps and the commands that close them.
    Status {
        /// Print the complete hosted setup status as JSON.
        #[arg(long)]
        json: bool,
    },
    /// List the repositories and deployments a setup answer may name, as JSON.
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
            Self::Status { .. } => Some(("get_setup_status", json!({}))),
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

    pub(crate) fn print_result(&self, result: &Value, verdict: Verdict) -> anyhow::Result<Verdict> {
        if matches!(self, Self::Status { json: false })
            && verdict == Verdict::Done
            && let Some(gaps) = result.pointer("/structuredContent/data/gaps")
        {
            let gaps = Vec::<Gap>::deserialize(gaps).context("could not read setup gaps")?;
            let mut stdout = std::io::stdout().lock();
            if gaps.is_empty() {
                writeln!(stdout, "Setup has no gaps.")?;
            }
            for gap in gaps {
                let scope = match gap.scope {
                    Scope::Organization => "Organization".to_owned(),
                    Scope::Repository { full_name } => one_line(&full_name),
                };
                writeln!(
                    stdout,
                    "{scope}  {}  {}",
                    one_line(&gap.sentence),
                    one_line(&gap.command)
                )?;
            }
        } else {
            // Older servers omit gaps. Their original status still carries readiness and blockers.
            tools::json(result)?;
        }
        Ok(verdict)
    }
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
            let cli = Cli::try_parse_from(example.split_ascii_whitespace())
                .unwrap_or_else(|error| panic!("{example}: {error}"));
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
