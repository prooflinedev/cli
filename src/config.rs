//! Configuration commands over the hosted MCP authorization boundary, the
//! API v2 status read of one configuration approval, and the API v2 read of
//! an enterprise's configuration.

use std::path::PathBuf;

use anyhow::{Context as _, bail};
use clap::{Subcommand, ValueEnum};
use reqwest::header;
use secrecy::{ExposeSecret as _, SecretString};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    Verdict,
    api::{Api, ApiError, Http, McpHttpError},
    credentials, mcp,
    origin::Origin,
    tools,
};

/// The one sign-in that the installer, the skills and the documentation name.
/// `/mcp` admits only a token holding `reviews:read`, so the configuration
/// scopes alone are refused before any tool runs.
pub(crate) const LOGIN: &str = "proofline login --scope reviews:read --scope findings:read --scope guidance:read --scope reviews:request --scope setup:write --scope org:configure";

/// The tool `config get --explain` calls. It needs `org:read`, which
/// [`LOGIN`] does not ask for.
const EXPLAINED_READ: &str = "get_config";

/// The sign-in the approval status read needs: `get_configuration_approval`
/// takes `org:read`, which [`LOGIN`] does not ask for.
const APPROVAL_LOGIN: &str = "proofline login --scope org:read";

/// The CLI's API v2 bindings, generated from the public contract by
/// `python3 -m tools.ci.generate_api_v2_bindings`.
const BINDINGS: &str = include_str!("../api-v2-bindings.json");

/// What an enterprise read needs instead of a sign-in: a stored sign-in
/// belongs to one organization, and the server answers an organization token
/// on an enterprise route as if the enterprise did not exist.
const ENTERPRISE_GRANT: &str =
    "`config get --enterprise` reads with an enterprise read grant: set it as PROOFLINE_TOKEN";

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
    #[command(flatten)]
    Tool(Tool),
    /// Read whether a configuration approval is still pending, with its
    /// expiry and redacted change, as JSON. Reads only.
    Approval { approval_id: Uuid },
}

/// The commands that call a hosted MCP tool.
#[derive(Debug, Subcommand)]
pub(crate) enum Tool {
    /// Read effective configuration and setup problems as JSON. With
    /// `--enterprise`, read an enterprise's saved settings, effective
    /// settings and body revision instead.
    Get {
        /// Read this enterprise's configuration with the enterprise read
        /// grant in `PROOFLINE_TOKEN`. Takes no organization, repository or
        /// environment; with `--explain`, each setting names its source and
        /// the owner of any lock.
        #[arg(
            long,
            value_name = "ENTERPRISE_ID",
            conflicts_with_all = ["environment", "repo", "gcp_installer", "namespaces"]
        )]
        enterprise: Option<Uuid>,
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
        /// Read the effective settings document with the source of each
        /// value: a layer, its revision and author, or a file, commit and line.
        #[arg(long, conflicts_with_all = ["environment", "gcp_installer", "namespaces"])]
        explain: bool,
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

impl Tool {
    async fn request(self) -> anyhow::Result<(&'static str, Value)> {
        match self {
            Self::Get {
                environment,
                repo,
                gcp_installer,
                namespaces,
                explain,
                ..
            } => {
                if explain {
                    let mut arguments = json!({"explain": true});
                    if let Some(repository) = repo {
                        arguments["repository"] = json!(repository);
                    }
                    return Ok((EXPLAINED_READ, arguments));
                }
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
    let command = match command {
        Command::Tool(Tool::Get {
            enterprise: Some(enterprise),
            explain,
            ..
        }) => return enterprise_config(origin, token, org, enterprise, explain).await,
        Command::Tool(command) => command,
        Command::Approval { approval_id } => {
            return approval(origin, token, org, approval_id).await;
        }
    };
    let (name, arguments) = command.request().await?;
    let (result, verdict) = call(origin, token, org, name, arguments).await?;
    tools::json(&result)?;
    Ok(verdict)
}

/// Print one approval's status receipt as the server sent it, so a status
/// this CLI does not know yet still reaches the caller.
async fn approval(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    approval_id: Uuid,
) -> anyhow::Result<Verdict> {
    let credential = credentials::load(&origin, token, org)
        .await
        .with_context(|| format!("sign in for the approval read with `{APPROVAL_LOGIN}`"))?;
    let api = Api::new(
        Http::new(origin)?,
        credential.token,
        credential.organization_id,
    );
    let receipt = match api.configuration_approval(approval_id).await {
        Err(
            error @ ApiError::Problem {
                status: 401 | 403, ..
            },
        ) => {
            return Err(anyhow::Error::new(error).context(format!(
                "the approval read needs the org:read scope: run `{APPROVAL_LOGIN}`"
            )));
        }
        Err(error) => {
            let refusal = error
                .problem_type()
                .map(|kind| format!("the approval read was refused ({kind})"));
            return Err(match refusal {
                Some(refusal) => anyhow::Error::new(error).context(refusal),
                None => error.into(),
            });
        }
        Ok(receipt) => receipt,
    };
    tools::json(&receipt)?;
    Ok(Verdict::Done)
}

/// One variant of a generated binding: the public operation a command calls.
#[derive(Debug, Deserialize)]
struct Binding {
    method: String,
    path: String,
    target: Option<String>,
}

#[derive(Deserialize)]
struct Bindings {
    bindings: std::collections::BTreeMap<String, Vec<Binding>>,
}

/// The operation `command` calls for `target`, from the generated bindings.
fn binding(command: &str, target: &str) -> anyhow::Result<Binding> {
    let mut bindings: Bindings =
        serde_json::from_str(BINDINGS).context("the generated API v2 bindings are malformed")?;
    bindings
        .bindings
        .remove(command)
        .into_iter()
        .flatten()
        .find(|binding| binding.target.as_deref() == Some(target))
        .with_context(|| format!("no generated API v2 binding for `{command}` on an {target}"))
}

/// The binding's path with its path parameters filled in, one value each.
fn route(path: &str, parameters: &[(&str, &str)]) -> anyhow::Result<Vec<String>> {
    path.split('/')
        .filter(|segment| !segment.is_empty())
        .map(|segment| {
            let Some(name) = segment
                .strip_prefix('{')
                .and_then(|rest| rest.strip_suffix('}'))
            else {
                return Ok(segment.to_owned());
            };
            parameters
                .iter()
                .find(|(parameter, _)| *parameter == name)
                .map(|(_, value)| (*value).to_owned())
                .with_context(|| format!("no value for the route parameter {name}"))
        })
        .collect()
}

/// Read an enterprise's configuration once and print the API document as the
/// server sent it. A refusal is the command's error: no retry, no fallback
/// to an organization read.
async fn enterprise_config(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    enterprise: Uuid,
    explain: bool,
) -> anyhow::Result<Verdict> {
    if org.is_some() {
        bail!(
            "`config get --enterprise` reads no organization: drop --org and unset PROOFLINE_ORGANIZATION_ID"
        );
    }
    let token = token.context(ENTERPRISE_GRANT)?;
    let binding = binding("config get", "enterprise")?;
    if binding.method != "GET" {
        bail!(
            "the enterprise configuration read must be a GET, not {}",
            binding.method
        );
    }
    let enterprise = enterprise.to_string();
    let segments = route(&binding.path, &[("enterprise", &enterprise)])?;
    let mut url = origin.join(segments.iter().map(String::as_str));
    if explain {
        url.query_pairs_mut().append_pair("explain", "true");
    }
    let http = Http::new(origin)?;
    let (reply, _) = http
        .send(
            http.get(url)
                .bearer_auth(token.expose_secret())
                .header(header::ACCEPT, "application/json"),
        )
        .await?;
    if !reply.status.is_success() {
        let error = http.problem(&reply);
        let refusal = error
            .problem_type()
            .map(|kind| format!("the enterprise configuration read was refused ({kind})"));
        return Err(match refusal {
            Some(refusal) => anyhow::Error::new(error).context(refusal),
            None => error.into(),
        });
    }
    let document: Value =
        serde_json::from_slice(&reply.body).map_err(|error| http.protocol(error.to_string()))?;
    tools::json(&document)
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
        if name == EXPLAINED_READ {
            eprintln!(
                "`config get --explain` needs the org:read scope: run `proofline login --scope reviews:read --scope org:read`. The organization read also needs a token for every repository."
            );
        } else {
            eprintln!("If a required scope is missing, run `{LOGIN}`.");
        }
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
    use serde_json::json;

    use super::{Command as Commands, LOGIN, SETUP_SCOPES, Tool as Command};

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

    #[tokio::test]
    async fn explain_reads_the_settings_document_with_its_sources() {
        let request = |args: &[&str]| {
            let parsed = Config::try_parse_from([&["config", "get"], args].concat());
            async move { parsed.unwrap().command.request().await.unwrap() }
        };
        assert_eq!(
            request(&["--explain"]).await,
            ("get_config", json!({"explain": true}))
        );
        assert_eq!(
            request(&["--repo", "owner/name", "--explain"]).await,
            (
                "get_config",
                json!({"repository": "owner/name", "explain": true})
            )
        );
        // Without the flag the read is the setup one, unchanged.
        assert_eq!(
            request(&["--repo", "owner/name"]).await,
            ("get_configuration", json!({"repository": "owner/name"}))
        );
        let parse = |args: &[&str]| Config::try_parse_from([&["config", "get"], args].concat());
        for refused in [
            &["--explain", "--environment", CONNECTION][..],
            &[
                "--explain",
                "--gcp-installer",
                CONNECTION,
                "--namespace",
                "payments",
            ],
        ] {
            assert!(parse(refused).is_err(), "{refused:?}");
        }
    }

    #[test]
    fn the_enterprise_read_is_the_generated_public_operation() {
        let binding = super::binding("config get", "enterprise").unwrap();
        assert_eq!(binding.method, "GET");
        assert_eq!(binding.path, "/v2/enterprises/{enterprise}/config");
        assert_eq!(
            super::route(&binding.path, &[("enterprise", CONNECTION)]).unwrap(),
            ["v2", "enterprises", CONNECTION, "config"]
        );
        assert!(super::route(&binding.path, &[]).is_err());
        assert!(super::binding("config get", "organization").is_err());
    }

    #[test]
    fn an_enterprise_read_takes_no_other_selection() {
        let parse = |args: &[&str]| Config::try_parse_from([&["config", "get"], args].concat());
        assert!(parse(&["--enterprise", CONNECTION]).is_ok());
        assert!(parse(&["--enterprise", CONNECTION, "--explain"]).is_ok());
        for refused in [
            &["--enterprise", CONNECTION, "--repo", "owner/name"][..],
            &["--enterprise", CONNECTION, "--environment", CONNECTION],
            &[
                "--enterprise",
                CONNECTION,
                "--gcp-installer",
                CONNECTION,
                "--namespace",
                "payments",
            ],
            &["--enterprise", "acme"],
        ] {
            assert!(parse(refused).is_err(), "{refused:?}");
        }
    }

    #[test]
    fn approval_takes_one_approval_id() {
        #[derive(Debug, Parser)]
        struct Config {
            #[command(subcommand)]
            command: Commands,
        }
        let parse = |args: &[&str]| Config::try_parse_from([&["config"], args].concat());
        assert!(matches!(
            parse(&["approval", CONNECTION]).unwrap().command,
            Commands::Approval { .. }
        ));
        assert!(matches!(
            parse(&["get"]).unwrap().command,
            Commands::Tool(Command::Get { .. })
        ));
        for refused in [&["approval"][..], &["approval", "pending"]] {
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
