//! Configuration commands over the hosted MCP authorization boundary.

use std::path::PathBuf;

use anyhow::Context as _;
use clap::{Subcommand, ValueEnum};
use secrecy::SecretString;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    Verdict,
    api::{Http, McpHttpError},
    credentials, mcp,
    origin::Origin,
    tools,
};

/// The one sign-in that the installer, the skills and the documentation name.
/// `/mcp` admits only a token holding `reviews:read`, so the configuration
/// scopes alone are refused before any tool runs.
pub(crate) const LOGIN: &str = "proofline login --scope reviews:read --scope findings:read --scope guidance:read --scope reviews:request --scope setup:write --scope org:configure";

/// The scopes [`LOGIN`] asks for, which `proofline init` requests too.
pub(crate) const SETUP_SCOPES: [&str; 6] = [
    "reviews:read",
    "findings:read",
    "guidance:read",
    "reviews:request",
    "setup:write",
    "org:configure",
];

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Read effective configuration and setup problems as JSON.
    Get {
        /// Read the configuration of this Proofline environment.
        #[arg(long, value_name = "ID")]
        environment: Option<Uuid>,
        /// Read the configuration of this repository.
        #[arg(long, value_name = "OWNER/NAME")]
        repo: Option<String>,
        /// Generate this GKE connection's installer with the organization read.
        #[arg(
            long,
            value_name = "CONNECTION_ID",
            requires = "namespaces",
            conflicts_with_all = ["environment", "repo"]
        )]
        gcp_installer: Option<Uuid>,
        /// Grant the GKE installer this approved namespace; repeat for several.
        #[arg(
            long = "namespace",
            value_name = "NS",
            requires = "gcp_installer",
            conflicts_with_all = ["environment", "repo"]
        )]
        namespaces: Vec<String>,
    },
    /// List configuration operations and their sensitivity as JSON.
    Operations {
        /// Only operations in this area, such as `REPOSITORY_REVIEW_SETTINGS`.
        #[arg(long)]
        area: Option<String>,
        /// Only operations on this subject, such as `repository`.
        #[arg(long)]
        subject: Option<String>,
        /// Only operations an agent reaches this way: `apply` for those it
        /// applies, `approval` for those an administrator approves, or
        /// `console_only` for those a person makes in the console.
        #[arg(long, value_enum)]
        agent_access: Option<AgentAccess>,
    },
    /// Read an operation's schema, current value and revision as JSON.
    Describe {
        operation: String,
        /// Route parameter; repeat for several parameters.
        #[arg(long = "param", value_name = "NAME=VALUE", value_parser = parameter)]
        parameters: Vec<(String, String)>,
    },
    /// Propose a JSON change file without applying it.
    /// A file `organization_id` must match the selected organization.
    Propose { file: PathBuf },
    /// Apply an ordinary proposal, or print its browser approval link.
    Apply { change_id: Uuid },
}

/// How an agent reaches a catalog operation, named as the server names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "snake_case")]
pub(crate) enum AgentAccess {
    Apply,
    Approval,
    ConsoleOnly,
}

fn parameter(value: &str) -> Result<(String, String), String> {
    let (name, value) = value
        .split_once('=')
        .filter(|(name, _)| !name.is_empty())
        .ok_or_else(|| "expected NAME=VALUE".to_owned())?;
    Ok((name.to_owned(), value.to_owned()))
}

impl Command {
    async fn request(self) -> anyhow::Result<(&'static str, Value)> {
        match self {
            Self::Get {
                environment,
                repo,
                gcp_installer,
                namespaces,
            } => {
                let mut arguments = json!({});
                if let Some(id) = environment {
                    arguments["environment_id"] = json!(id);
                }
                if let Some(repository) = repo {
                    arguments["repository"] = json!(repository);
                }
                if let Some(connection_id) = gcp_installer {
                    arguments["gcp_installer"] =
                        json!({"connection_id": connection_id, "namespaces": namespaces});
                }
                Ok(("get_configuration", arguments))
            }
            Self::Operations {
                area,
                subject,
                agent_access,
            } => {
                let mut arguments = json!({});
                if let Some(area) = area {
                    arguments["area"] = json!(area);
                }
                if let Some(subject) = subject {
                    arguments["subject"] = json!(subject);
                }
                if let Some(access) = agent_access.and_then(|access| access.to_possible_value()) {
                    arguments["agent_access"] = json!(access.get_name());
                }
                Ok(("list_operations", arguments))
            }
            Self::Describe {
                operation,
                parameters,
            } => {
                let parameters: serde_json::Map<String, Value> = parameters
                    .into_iter()
                    .map(|(name, value)| (name, Value::String(value)))
                    .collect();
                Ok((
                    "describe_operation",
                    json!({"operation": operation, "parameters": parameters}),
                ))
            }
            Self::Propose { file } => {
                let bytes = tokio::fs::read(&file)
                    .await
                    .with_context(|| format!("could not read {}", file.display()))?;
                let mut arguments: Value = serde_json::from_slice(&bytes).with_context(|| {
                    format!("{} must contain a JSON change object", file.display())
                })?;
                let object = arguments
                    .as_object_mut()
                    .context("the change file must contain a JSON object")?;
                object.insert("request_id".to_owned(), json!(Uuid::now_v7()));
                Ok(("propose_change", arguments))
            }
            Self::Apply { change_id } => Ok(("apply_change", json!({"change_id": change_id}))),
        }
    }
}

pub(crate) async fn run(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    command: Command,
) -> anyhow::Result<Verdict> {
    let (name, arguments) = command.request().await?;
    let (result, verdict) = call(origin, token, org, name, arguments).await?;
    tools::json(&result)?;
    Ok(verdict)
}

/// Call a hosted configuration or setup tool and keep its complete MCP result.
pub(crate) async fn call(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    name: &'static str,
    arguments: Value,
) -> anyhow::Result<(Value, Verdict)> {
    let credential = credentials::load(&origin, token, org)
        .await
        .with_context(|| format!("sign in for configuration with `{LOGIN}`"))?;
    let value = match mcp::call(&Http::new(origin)?, &credential, name, arguments).await {
        // MCP admission refuses a sign-in without `reviews:read` before any
        // tool runs, so no tool refusal names the missing scope.
        Err(error @ mcp::McpError::Http(McpHttpError::Http(401 | 403))) => {
            return Err(anyhow::Error::new(error).context(format!("sign in again with `{LOGIN}`")));
        }
        result => result?,
    };
    let refused = value.get("isError").and_then(Value::as_bool) == Some(true);
    if value
        .pointer("/structuredContent/error/code")
        .and_then(Value::as_str)
        == Some("NOT_AUTHORIZED")
    {
        eprintln!("If a required scope is missing, run `{LOGIN}`.");
    }
    let held = name == "apply_change"
        && value
            .pointer("/structuredContent/data/applied")
            .and_then(Value::as_bool)
            == Some(false);
    let verdict = if refused || held {
        Verdict::Blocked
    } else {
        Verdict::Done
    };
    Ok((value, verdict))
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::{Command, LOGIN, SETUP_SCOPES};

    #[test]
    fn the_named_sign_in_asks_for_the_setup_scopes() {
        let named: Vec<&str> = LOGIN.split(" --scope ").skip(1).collect();
        assert_eq!(named, SETUP_SCOPES);
    }

    #[derive(Debug, Parser)]
    struct Config {
        #[command(subcommand)]
        command: Command,
    }

    const CONNECTION: &str = "0190f3a0-0000-7000-8000-000000000044";

    #[test]
    fn gke_installer_flags_need_each_other_and_an_organization_read() {
        let parse = |args: &[&str]| Config::try_parse_from([&["config", "get"], args].concat());
        assert!(parse(&["--gcp-installer", CONNECTION, "--namespace", "payments"]).is_ok());
        for refused in [
            &["--namespace", "payments"][..],
            &["--gcp-installer", CONNECTION],
            &[
                "--gcp-installer",
                CONNECTION,
                "--namespace",
                "payments",
                "--environment",
                CONNECTION,
            ],
            &[
                "--gcp-installer",
                CONNECTION,
                "--namespace",
                "payments",
                "--repo",
                "owner/name",
            ],
            &["--namespace", "payments", "--repo", "owner/name"],
        ] {
            assert!(parse(refused).is_err(), "{refused:?}");
        }
    }

    #[test]
    fn agent_access_takes_the_server_names_only() {
        let parse =
            |value: &str| Config::try_parse_from(["config", "operations", "--agent-access", value]);
        for accepted in ["apply", "approval", "console_only"] {
            assert!(parse(accepted).is_ok(), "{accepted}");
        }
        for refused in ["console-only", "CONSOLE_ONLY", "admin"] {
            assert!(parse(refused).is_err(), "{refused}");
        }
    }
}
