//! Hosted configuration catalog commands and public API document operations.

use std::io::{IsTerminal as _, Write as _};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context as _, bail};
use clap::{Subcommand, ValueEnum};
use reqwest::header;
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    Verdict,
    api::{ApiError, ConfigurationProblem, Http, McpHttpError},
    credentials, mcp,
    origin::Origin,
    progress,
    render::{self, RuleOwner},
    style::Style,
    tools,
    unique_json::UniqueJson,
};

/// The sign-in the API v2 reads need: the approval status read and the
/// organization and repository configuration reads take `org:read`.
/// Each adds its scope to the stored sign-in's, which `--scope` would replace.
const APPROVAL_LOGIN: &str = "proofline login --add-scope org:read";
pub(crate) const PLAN_LOGIN: &str = "proofline login --add-scope org:configure";
/// `config describe` takes `org:read`, and its current value needs a sign-in
/// a person approved with `org:configure`.
const DESCRIBE_LOGIN: &str = "proofline login --add-scope org:read --add-scope org:configure";

/// The CLI's API v2 bindings, generated from the public contract by
/// `python3 -m tools.ci.generate_api_v2_bindings`.
const BINDINGS: &str = include_str!("../api-v2-bindings.json");

/// The scopes `proofline init` asks for.
pub(crate) const SETUP_SCOPES: [&str; 7] = [
    "reviews:read",
    "findings:read",
    "guidance:read",
    "reviews:request",
    "setup:write",
    "org:read",
    "org:configure",
];

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    #[command(flatten)]
    Tool(Tool),
    /// List visible repositories overriding organization settings, grouped by key.
    Overrides {
        /// List only repositories overriding this setting.
        key: Option<String>,
        /// Print JSON. This is also the default when stdout is not a terminal.
        #[arg(long)]
        json: bool,
    },
    /// Read whether a configuration approval is still pending, with its
    /// expiry and redacted change. Reads only. At a terminal, prints a
    /// summary. With `--json` or when stdout is not a terminal, prints the
    /// JSON receipt.
    ///
    /// With `--wait`, the last receipt is printed and the exit status is:
    ///   0  the change was applied
    ///   2  the last receipt was pending when `--wait` ended
    ///   3  the approval ended any other way: rejected, expired, or with a
    ///      status this CLI does not know
    ///   1  the read failed or no receipt arrived before the deadline
    #[command(verbatim_doc_comment)]
    Approval {
        approval_id: Uuid,
        /// Read this enterprise's approval with its `org:read` grant in
        /// `PROOFLINE_TOKEN`. Takes no organization.
        #[arg(long, value_name = "ENTERPRISE_ID")]
        enterprise: Option<Uuid>,
        /// Read again while the approval is pending, for at most this many
        /// seconds. Without it the command reads once.
        #[arg(long, value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(1..=86_400))]
        wait: Option<u64>,
        /// Seconds between reads while waiting.
        #[arg(
            long,
            value_name = "SECONDS",
            requires = "wait",
            default_value_t = 5,
            value_parser = clap::value_parser!(u64).range(1..=300)
        )]
        interval: u64,
        /// Print the JSON receipt instead of the summary. Output that is not
        /// a terminal is always JSON.
        #[arg(long)]
        json: bool,
    },
    /// Preview a settings change for the selected organization, repository or
    /// enterprise. Writes nothing. At a terminal, prints a summary. With
    /// `--json` or when stdout is not a terminal, prints the JSON plan.
    ///
    /// Exits 0 for a valid plan, including plans that require approval.
    /// Exits 1 for a plan with refused keys or an HTTP problem.
    Plan {
        /// Plan for this enterprise with the enterprise configure grant in
        /// `PROOFLINE_TOKEN`. Takes no organization.
        #[arg(long, value_name = "ENTERPRISE_ID")]
        enterprise: Option<Uuid>,
        /// Plan settings for this repository in the selected organization.
        #[arg(long, value_name = "REPOSITORY_ID", conflicts_with = "enterprise")]
        repo: Option<Uuid>,
        /// The input as one JSON or YAML object. For PUT, supply the target's
        /// full overrides as top-level keys, for example `strictness: HIGH`.
        /// Enterprise PUT also accepts a top-level `locks` list. Omitting it
        /// clears the locks. For PATCH, use `set` or `unset` and, for an
        /// enterprise, an optional `locks` list.
        #[arg(long, value_name = "PATH")]
        file: PathBuf,
        /// PUT previews a replacement. PATCH previews changes to listed keys.
        #[arg(long, value_enum, default_value_t = PlanMethod::Patch)]
        method: PlanMethod,
        /// Print the JSON plan instead of the summary. Output that is not a
        /// terminal is always JSON.
        #[arg(long)]
        json: bool,
    },
    /// Apply a reviewed settings document or an existing proposal by ID.
    Apply {
        /// Apply an existing catalog proposal.
        #[arg(required_unless_present = "file")]
        change_id: Option<Uuid>,
        /// Submit the same JSON or YAML object passed to config plan.
        #[arg(long, value_name = "PATH", requires_all = ["revision", "idempotency_key"])]
        file: Option<PathBuf>,
        /// Apply to this repository in the selected organization.
        #[arg(long, value_name = "REPOSITORY_ID", requires = "file")]
        repo: Option<Uuid>,
        /// PATCH changes listed keys (the default). PUT replaces all overrides.
        #[arg(long, value_enum, requires = "file")]
        method: Option<PlanMethod>,
        /// The unquoted revision from the reviewed plan.
        #[arg(long, value_parser = reviewed_revision, requires = "file")]
        revision: Option<String>,
        /// A UUID to reuse when resending this exact request.
        #[arg(long, value_name = "UUID", requires = "file")]
        idempotency_key: Option<Uuid>,
        /// Print JSON instead of the terminal summary.
        #[arg(long)]
        json: bool,
    },
    /// Set one override in the selected organization or repository.
    Set {
        /// The settings registry key.
        #[arg(value_parser = clap::builder::NonEmptyStringValueParser::new())]
        key: String,
        /// The override as a JSON value, including quotes for strings.
        #[arg(value_parser = json_value, allow_negative_numbers = true)]
        value: Value,
        /// Set the override for this repository in the selected organization.
        #[arg(long, value_name = "REPOSITORY_ID")]
        repo: Option<Uuid>,
        /// The unquoted revision from the reviewed plan.
        #[arg(long, value_parser = reviewed_revision)]
        revision: String,
        /// A UUID to reuse when resending this exact request.
        #[arg(long, value_name = "UUID")]
        idempotency_key: Uuid,
        /// Print JSON instead of the terminal summary.
        #[arg(long)]
        json: bool,
    },
    /// Remove overrides from the selected organization or repository so each
    /// key inherits its value again. The server refuses an unknown,
    /// file-owned or locked key.
    Unset {
        /// The settings registry keys to stop overriding.
        #[arg(required = true, value_parser = clap::builder::NonEmptyStringValueParser::new())]
        keys: Vec<String>,
        /// Remove the overrides of this repository in the selected organization.
        #[arg(long, value_name = "REPOSITORY_ID")]
        repo: Option<Uuid>,
        /// The unquoted revision from the reviewed plan.
        #[arg(long, value_parser = reviewed_revision)]
        revision: String,
        /// A UUID to reuse when resending this exact request.
        #[arg(long, value_name = "UUID")]
        idempotency_key: Uuid,
        /// Print JSON instead of the terminal summary.
        #[arg(long)]
        json: bool,
    },
}

/// How the input changes the selected configuration document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum PlanMethod {
    Put,
    Patch,
}

impl PlanMethod {
    const fn wire(self) -> &'static str {
        match self {
            Self::Put => "PUT",
            Self::Patch => "PATCH",
        }
    }

    const fn write_shape(self) -> &'static str {
        match self {
            Self::Put => "replace",
            Self::Patch => "patch",
        }
    }
}

/// The commands that call a hosted MCP tool.
#[derive(Debug, Subcommand)]
pub(crate) enum Tool {
    /// Read effective configuration and setup problems: a summary in a
    /// terminal, else JSON. With `--enterprise`, read an enterprise's saved
    /// settings, effective settings and body revision instead.
    Get {
        /// Read this enterprise's configuration with the enterprise read
        /// grant in `PROOFLINE_TOKEN`. Takes no organization, repository or
        /// environment. At a terminal, prints each setting the enterprise
        /// saves or locks; with `--explain`, each setting names its source
        /// and the owner of any lock.
        #[arg(
            long,
            value_name = "ENTERPRISE_ID",
            conflicts_with_all = ["environment", "repo", "gcp_installer", "namespaces"]
        )]
        enterprise: Option<Uuid>,
        /// Read the configuration of this Proofline environment.
        #[arg(long, value_name = "ID")]
        environment: Option<Uuid>,
        /// Read a repository's configuration by full repository path, including any
        /// subgroups. With `--explain`, the named API v2 read requires live repository
        /// access. Use a Proofline repository UUID only with `--explain`.
        #[arg(long, value_name = "REPOSITORY_PATH|REPOSITORY_ID")]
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
        /// Limit `--explain` to the named settings, for example
        /// `--explain review_depth strictness`. An unknown key fails the command.
        #[arg(value_name = "KEY", requires = "explain")]
        keys: Vec<String>,
        /// Print the JSON document instead of the summary, the enterprise
        /// view or the `--explain` table. Output that is not a terminal and a
        /// `--gcp-installer` read are always JSON.
        #[arg(long)]
        json: bool,
    },
    /// List setting keys, scopes, types and bounds. Omit keys to list all settings.
    Schema {
        /// Select one or more exact setting names.
        #[arg(value_name = "KEY")]
        keys: Vec<String>,
        /// Print the JSON schema document. Piped output is always JSON.
        #[arg(long)]
        json: bool,
    },
    /// List configuration operations: a table in a terminal, else JSON.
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
        /// Print the JSON document instead of the table. Output that is not
        /// a terminal is always JSON.
        #[arg(long)]
        json: bool,
    },
    /// Read an operation's schema, current value and revision: readable in
    /// a terminal, else JSON.
    Describe {
        operation: String,
        /// Route parameter; repeat for several parameters.
        #[arg(long = "param", value_name = "NAME=VALUE", value_parser = parameter)]
        parameters: Vec<(String, String)>,
        /// Print the JSON document instead of the readable view. Output that
        /// is not a terminal is always JSON.
        #[arg(long)]
        json: bool,
    },
    /// Propose a JSON change file without applying it.
    /// A file `organization_id` must match the selected organization.
    Propose {
        file: PathBuf,
        /// Print the proposal's JSON document instead of its summary. Output
        /// that is not a terminal is always JSON.
        #[arg(long)]
        json: bool,
    },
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

fn json_value(value: &str) -> Result<Value, String> {
    let parsed =
        serde_json::from_str(value).map_err(|error| format!("expected one JSON value: {error}"))?;
    // `Value` keeps only the last of repeated members, so a repeated member
    // would silently drop part of the setting.
    serde_json::from_str::<UniqueJson>(value).map_err(|error| {
        format!(
            "the JSON value is ambiguous: {error}; keep one member with that name in each object"
        )
    })?;
    Ok(parsed)
}

fn reviewed_revision(revision: &str) -> Result<String, String> {
    if revision.is_empty()
        || !revision
            .bytes()
            .all(|byte| matches!(byte, b'!' | b'#'..=b'~'))
    {
        return Err("expected the unquoted revision from config plan".to_owned());
    }
    Ok(revision.to_owned())
}

impl Tool {
    async fn request(self) -> anyhow::Result<(&'static str, Value)> {
        match self {
            Self::Get {
                environment,
                repo,
                gcp_installer,
                namespaces,
                ..
            } => {
                let mut arguments = json!({});
                if let Some(id) = environment {
                    arguments["environment_id"] = json!(id);
                }
                if let Some(repository) = repo {
                    // The setup read looks a repository up by full name only.
                    if Uuid::parse_str(&repository).is_ok() {
                        bail!(
                            "Use a full repository path with `config get --repo`. To read by repository ID, use `config get --repo REPOSITORY_ID --explain`."
                        );
                    }
                    arguments["repository"] = json!(repository);
                }
                if let Some(connection_id) = gcp_installer {
                    arguments["gcp_installer"] =
                        json!({"connection_id": connection_id, "namespaces": namespaces});
                }
                Ok(("get_configuration", arguments))
            }
            Self::Schema { .. } => bail!("`config schema` reads through API v2, not MCP"),
            Self::Operations { .. } => bail!("`config operations` reads through API v2, not MCP"),
            Self::Describe { .. } => bail!("`config describe` reads through API v2, not MCP"),
            Self::Propose { .. } => bail!("`config propose` writes through API v2, not MCP"),
        }
    }
}

#[derive(Deserialize, Serialize)]
pub(crate) struct OverrideGroup {
    pub key: String,
    count: usize,
    pub repositories: Vec<OverrideRepository>,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct OverrideRepository {
    repository_id: Uuid,
    pub full_name: String,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_source: Option<OverrideFile>,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct OverrideFile {
    pub path: String,
    pub line: usize,
    pub commit_sha: String,
}

async fn override_pages<T: serde::de::DeserializeOwned>(
    read: &impl AsyncFn(&[(&str, &str)]) -> anyhow::Result<Value>,
    key: Option<&str>,
) -> anyhow::Result<Vec<T>> {
    #[derive(Deserialize)]
    struct Page<T> {
        items: Vec<T>,
        next_cursor: Option<String>,
    }

    let mut items = Vec::new();
    let mut cursor = None;
    loop {
        // The service visits at most 25 candidates per request. A page can
        // have a continuation even when none of its candidates are visible.
        let query: Vec<_> = [("key", key), ("cursor", cursor.as_deref())]
            .into_iter()
            .filter_map(|(name, value)| Some((name, value?)))
            .collect();
        let document = read(&query).await?;
        let page: Page<T> =
            serde_json::from_value(document).context("invalid repository override page")?;
        items.extend(page.items);
        cursor = page.next_cursor;
        if cursor.is_none() {
            return Ok(items);
        }
    }
}

async fn overrides(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    ca_cert: Option<&std::path::Path>,
    key: Option<String>,
    json: bool,
) -> anyhow::Result<Verdict> {
    // A cursor and every sample expansion belong to the same sign-in, even
    // if another shell replaces the stored credential during the traversal.
    let binding = binding("config overrides", "organization")?;
    if binding.method != "GET" {
        bail!("`config overrides` must be a GET, not {}", binding.method);
    }
    let environment_token = token.is_some();
    let (http, credential, segments) = prepare_organization_operation(
        origin,
        token,
        org,
        "config overrides",
        "organization",
        &binding,
        &[],
    )
    .await?;
    let read = async |query: &[(&str, &str)]| {
        send(&http, &credential.token, &segments, query, JsonRequest::Get)
            .await
            .map_err(|error| {
                let what = "`config overrides` on the organization";
                let program = crate::init::current_program();
                let prefix =
                    crate::setup::program_prefix(&program, Some(http.origin()), org, ca_cert);
                configuration_refusal(
                    error,
                    what,
                    &["org:read"],
                    &prefix,
                    environment_token,
                    |error| {
                        organization_refusal(
                            error,
                            what,
                            "organization",
                            "org:read",
                            APPROVAL_LOGIN,
                        )
                    },
                )
            })
    };
    let as_json = tools::prints_json(json, std::io::stdout().is_terminal());
    let groups = if let Some(key) = key {
        let repositories = override_pages(&read, Some(&key)).await?;
        if as_json {
            return tools::json(&json!({"items": repositories, "next_cursor": null}));
        }
        vec![OverrideGroup {
            key,
            count: repositories.len(),
            repositories,
        }]
    } else {
        let mut groups = std::collections::BTreeMap::new();
        for page in override_pages::<OverrideGroup>(&read, None).await? {
            let group = groups
                .entry(page.key.clone())
                .or_insert_with(|| OverrideGroup {
                    key: page.key,
                    count: 0,
                    repositories: Vec::new(),
                });
            group.count += page.count;
            group.repositories.extend(page.repositories);
        }
        // Summary pages include only five examples per key. A key-specific
        // traversal has its own cursor and replaces the samples entirely.
        for group in groups.values_mut() {
            if group.count > group.repositories.len() {
                group.repositories = override_pages(&read, Some(&group.key)).await?;
                group.count = group.repositories.len();
            }
        }
        let groups: Vec<_> = groups.into_values().collect();
        if as_json {
            return tools::json(&json!({"items": groups, "next_cursor": null}));
        }
        groups
    };
    let mut out = std::io::stdout().lock();
    for line in render::config_overrides(&groups) {
        writeln!(out, "{line}")?;
    }
    Ok(Verdict::Done)
}

/// Prints a `config get --explain` document, which a successful read must
/// carry as an `explain` object: an empty object explains no settings. The
/// check comes before the output choice so a script never takes an
/// unexplained reply as the explained read it asked for. Named `keys` keep
/// only those settings in both the table and the JSON document.
fn read_explained(mut document: Value, keys: &[String], json: bool) -> anyhow::Result<Verdict> {
    let explain = document
        .get_mut("explain")
        .and_then(Value::as_object_mut)
        .context("the service's configuration read has no `explain` object")?;
    only_named(explain, keys)?;
    tools::read(&document, json, render::config_explain)
}

/// Keeps the named settings of an `explain` object in the order the service
/// sent them, or all of them when none is named. A key the read does not
/// explain fails, naming it, so a mistyped key never reads as silence.
fn only_named(explain: &mut serde_json::Map<String, Value>, keys: &[String]) -> anyhow::Result<()> {
    if keys.is_empty() {
        return Ok(());
    }
    let mut unknown: Vec<&str> = Vec::new();
    for key in keys {
        if !explain.contains_key(key) && !unknown.contains(&key.as_str()) {
            unknown.push(key);
        }
    }
    if !unknown.is_empty() {
        bail!(
            "this configuration read has no setting {}; run `config get --explain` to list the keys",
            unknown
                .iter()
                .map(|key| format!("`{key}`"))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    explain.retain(|key, _| keys.contains(key));
    Ok(())
}

pub(crate) async fn run(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    ca_cert: Option<&std::path::Path>,
    command: Command,
    style: Style,
) -> anyhow::Result<Verdict> {
    let (command, summarize) = match command {
        Command::Overrides { key, json } => {
            return overrides(origin, token, org, ca_cert, key, json).await;
        }
        Command::Tool(Tool::Get {
            enterprise: Some(enterprise),
            explain,
            keys,
            json,
            ..
        }) => {
            // The terminal view reads with `explain`, the only form that
            // names locks; JSON output keeps the plain read.
            let table = !tools::prints_json(json, std::io::stdout().is_terminal());
            let query = (explain || table).then_some(("explain", "true"));
            let answer = enterprise_answer(
                origin,
                token,
                org,
                "config get",
                &[("enterprise", &enterprise.to_string())],
                query.as_slice(),
                None,
            )
            .await?;
            let document = match answer {
                Ok(document) => document,
                Err(refusal) => return refusal.print(json),
            };
            if explain {
                return read_explained(document, &keys, json);
            }
            print_view(&document, json, || {
                render::config_enterprise(&document, style)
            })?;
            return Ok(Verdict::Done);
        }
        Command::Tool(Tool::Get {
            explain: true,
            keys,
            repo,
            json,
            ..
        }) => {
            let answer =
                organization_config(origin, token, org, ca_cert, repo.as_deref(), None).await?;
            let document = match answer {
                Ok(document) => document,
                Err(refusal) => return refusal.print(json),
            };
            return read_explained(document, &keys, json);
        }
        Command::Tool(Tool::Schema { keys, json }) => {
            let mut document =
                discovery_document(origin, token, org, ca_cert, "config schema", &[], &[]).await?;
            if !keys.is_empty() {
                let settings = document
                    .get_mut("settings")
                    .and_then(Value::as_array_mut)
                    .context("the service's configuration schema has no settings list")?;
                let mut missing: std::collections::BTreeSet<_> =
                    keys.iter().map(String::as_str).collect();
                settings
                    .retain(|entry| entry["key"].as_str().is_some_and(|key| missing.remove(key)));
                if let Some(key) = missing.first() {
                    bail!("unknown configuration key `{}`", crate::text::one_line(key));
                }
            }
            return readable(&document, json, || render::config_schema(&document, style));
        }
        Command::Tool(Tool::Operations {
            area,
            subject,
            agent_access,
            json,
        }) => {
            let access = agent_access.and_then(|access| access.to_possible_value());
            let query: Vec<(&str, &str)> = [
                ("area", area.as_deref()),
                ("subject", subject.as_deref()),
                (
                    "agent_access",
                    access.as_ref().map(clap::builder::PossibleValue::get_name),
                ),
            ]
            .into_iter()
            .filter_map(|(name, value)| Some((name, value?)))
            .collect();
            let document = discovery_document(
                origin,
                token,
                org,
                ca_cert,
                "config operations",
                &[],
                &query,
            )
            .await?;
            return readable(&document, json, || {
                render::config_operations(&document, &query, style)
            });
        }
        Command::Tool(Tool::Describe {
            operation,
            parameters,
            json,
        }) => {
            let query: Vec<(&str, &str)> = parameters
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str()))
                .collect();
            let document = discovery_document(
                origin,
                token,
                org,
                ca_cert,
                "config describe",
                &[("operation", &operation)],
                &query,
            )
            .await?;
            return readable(&document, json, || {
                render::config_operation(&document, style)
            });
        }
        Command::Tool(Tool::Propose { file, json }) => {
            const MISMATCH: &str = "the change file's organization_id must match the selected organization (--org or stored sign-in)";
            let bytes = tokio::fs::read(&file)
                .await
                .with_context(|| format!("could not read {}", file.display()))?;
            let mut change: serde_json::Map<String, Value> = serde_json::from_slice(&bytes)
                .with_context(|| format!("{} must contain a JSON change object", file.display()))?;
            // A map keeps only the last of repeated members, so a repeated
            // member would silently drop part of the proposal.
            if let Err(error) = serde_json::from_slice::<UniqueJson>(&bytes) {
                bail!(
                    "{} is ambiguous: {error}; keep one member with that name in each object",
                    file.display()
                );
            }
            let target = change
                .remove("organization_id")
                .map(serde_json::from_value::<Uuid>)
                .transpose()
                .map_err(|_| anyhow::anyhow!(MISMATCH))?;

            // The path and bearer must come from the same sign-in we check,
            // even if another shell replaces it before the POST.
            let binding = binding("config propose", "organization")?;
            if binding.method != "POST" {
                bail!("`config propose` must be a POST, not {}", binding.method);
            }
            let environment_token = token.is_some();
            let (http, credential, segments) = prepare_organization_operation(
                origin,
                token,
                org,
                "config propose",
                "organization",
                &binding,
                &[],
            )
            .await?;
            let selected = credential.organization_id;
            if target.is_some_and(|id| id != selected) {
                bail!(MISMATCH);
            }
            // Every invocation is a new proposal.
            change.insert("request_id".to_owned(), json!(Uuid::now_v7()));
            let request = JsonRequest::Post {
                body: Value::Object(change),
                idempotency_key: None,
            };
            let result = answer(&http, &credential.token, &segments, &[], request).await;
            let program = crate::init::current_program();
            let prefix = crate::setup::program_prefix(
                &program,
                Some(http.origin()),
                Some(selected),
                ca_cert,
            );
            let document = match result {
                Ok(document) => document,
                Err(problem) => {
                    let what = "`config propose` on the organization";
                    let scope = binding.token_scope.as_str();
                    let error = configuration_refusal(
                        *problem.error,
                        what,
                        &[scope],
                        &prefix,
                        environment_token,
                        |error| {
                            organization_refusal(error, what, "organization", scope, PLAN_LOGIN)
                        },
                    );
                    return Refusal {
                        error,
                        document: problem.document,
                    }
                    .print(json);
                }
            };
            return tools::read(&document, json, |document| {
                render::config_proposal(document, &prefix)
            });
        }
        Command::Apply {
            change_id: Some(change_id),
            file,
            json,
            ..
        } => {
            if file.is_some() {
                bail!("pass either CHANGE_ID or --file");
            }
            let (result, verdict, _) = call(
                origin,
                token,
                org,
                ca_cert,
                "apply_change",
                json!({"change_id": change_id}),
            )
            .await?;
            // A refusal keeps its JSON document on stdout.
            if result.get("isError").and_then(Value::as_bool) == Some(true) {
                tools::json(&result)?;
            } else {
                tools::read(&result, json, render::config_application)?;
            }
            return Ok(verdict);
        }
        Command::Apply {
            file,
            repo,
            method,
            revision,
            idempotency_key,
            json,
            ..
        } => {
            let file = file.context("config apply needs a change ID or --file")?;
            let input = configuration_input(&file, false).await?;
            return write_configuration(
                origin,
                token,
                org,
                "config apply",
                repo,
                method.unwrap_or(PlanMethod::Patch),
                input,
                &revision.context("config apply --file needs --revision")?,
                idempotency_key.context("config apply --file needs --idempotency-key")?,
                json,
            )
            .await;
        }
        Command::Set {
            key,
            value,
            repo,
            revision,
            idempotency_key,
            json,
        } => {
            return write_configuration(
                origin,
                token,
                org,
                "config set",
                repo,
                PlanMethod::Patch,
                json!({"set": {key: value}}),
                &revision,
                idempotency_key,
                json,
            )
            .await;
        }
        Command::Unset {
            keys,
            repo,
            revision,
            idempotency_key,
            json,
        } => {
            return write_configuration(
                origin,
                token,
                org,
                "config unset",
                repo,
                PlanMethod::Patch,
                json!({ "unset": keys }),
                &revision,
                idempotency_key,
                json,
            )
            .await;
        }
        // An installer read is a script to save, so it stays JSON.
        Command::Tool(
            command @ Tool::Get {
                json,
                gcp_installer,
                ..
            },
        ) => (command, !json && gcp_installer.is_none()),
        Command::Approval {
            approval_id,
            enterprise,
            wait,
            interval,
            json,
        } => {
            let wait = wait.map(|seconds| ApprovalWait {
                seconds,
                interval: Duration::from_secs(interval),
            });
            let view = ApprovalView {
                json,
                style,
                console: None,
            };
            return match enterprise {
                Some(enterprise) => {
                    enterprise_approval(origin, token, org, enterprise, approval_id, wait, view)
                        .await
                }
                None => approval(origin, token, org, ca_cert, approval_id, wait, view).await,
            };
        }
        Command::Plan {
            enterprise,
            repo,
            file,
            method,
            json,
        } => {
            let enterprise_put = enterprise.is_some() && method == PlanMethod::Put;
            let mut input = configuration_input(&file, enterprise_put).await?;
            let filter_bot_apps = match &mut input {
                Value::Object(input) if enterprise.is_none() && method == PlanMethod::Patch => {
                    input.remove("filter_bot_apps")
                }
                _ => None,
            };
            let mut body = json!({"method": method.wire(), "input": input});
            if let Some(apps) = filter_bot_apps {
                body["filter_bot_apps"] = apps;
            }
            let answer = if let Some(enterprise) = enterprise {
                enterprise_answer(
                    origin,
                    token,
                    org,
                    "config plan",
                    &[("enterprise_id", &enterprise.to_string())],
                    &[],
                    Some(body),
                )
                .await?
            } else {
                let repo = repo.map(|id| id.to_string());
                organization_config(origin, token, org, ca_cert, repo.as_deref(), Some(body))
                    .await?
            };
            let plan = match answer {
                Ok(plan) => plan,
                Err(refusal) => return refusal.print(json),
            };
            // Read validity before printing, so a terminal, a pipe and
            // `--json` agree on it and a malformed plan prints nothing.
            let refused = !render::plan_lists(&plan)?.1.is_empty();
            print_view(&plan, json, || render::config_plan(&plan, style))?;
            return Ok(if refused {
                Verdict::Blocked
            } else {
                Verdict::Done
            });
        }
    };
    let (name, arguments) = command.request().await?;
    let (result, verdict, _) = call(origin.clone(), token, org, ca_cert, name, arguments).await?;
    // A refusal keeps its JSON document on stdout.
    if summarize && result.get("isError").and_then(Value::as_bool) != Some(true) {
        print_view(&result, false, || {
            let program = crate::init::current_program();
            let prefix = crate::setup::program_prefix(&program, Some(&origin), org, ca_cert);
            render::config_summary(&result, &prefix, style)
        })?;
    } else {
        tools::json(&result)?;
    }
    Ok(verdict)
}

/// How `config approval` prints a receipt: as JSON, or at a terminal as a
/// summary with the approval's console link when the CLI knows its route.
struct ApprovalView {
    json: bool,
    style: Style,
    console: Option<String>,
}

impl ApprovalView {
    fn print(&self, receipt: &Value) -> anyhow::Result<()> {
        print_view(receipt, self.json, || {
            render::config_approval(receipt, self.console.as_deref(), self.style)
        })
    }
}

/// Prints a document as JSON when `--json` asks or stdout is not a
/// terminal, and otherwise the lines `view` makes of it.
fn print_view(
    document: &Value,
    json: bool,
    view: impl FnOnce() -> anyhow::Result<Vec<String>>,
) -> anyhow::Result<()> {
    if tools::prints_json(json, std::io::stdout().is_terminal()) {
        tools::json(document)?;
        return Ok(());
    }
    let lines = view()?;
    let mut out = std::io::stdout().lock();
    for line in lines {
        writeln!(out, "{line}")?;
    }
    Ok(())
}

async fn write_configuration(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    command: &str,
    repo: Option<Uuid>,
    method: PlanMethod,
    input: Value,
    revision: &str,
    idempotency_key: Uuid,
    json: bool,
) -> anyhow::Result<Verdict> {
    let repo = repo.map(|id| id.to_string());
    let target = if repo.is_some() {
        "repository"
    } else {
        "organization"
    };
    let parameter = repo.as_deref().map(|id| ("repo_id", id));
    // `config unset` sends the same PATCH that `config set` is bound to.
    let operation = if command == "config unset" {
        "config set"
    } else {
        command
    };
    let binding = binding_for_shape(operation, target, Some(method.write_shape()))?;
    let request = JsonRequest::Conditional(ConditionalWrite {
        method: &binding.method,
        body: input,
        headers: vec![
            ("If-Match", format!("\"{revision}\"")),
            ("Idempotency-Key", idempotency_key.to_string()),
        ],
    });
    let environment_token = token.is_some();
    let (_, answer) = send_organization_operation(
        origin.clone(),
        token,
        org,
        command,
        target,
        &binding,
        parameter.as_slice(),
        &[],
        request,
    )
    .await?;
    match answer.map_err(ApiError::from) {
        Ok(receipt) => {
            let revision = receipt["revision"]
                .as_str()
                .filter(|revision| !revision.is_empty())
                .context("the configuration write receipt is missing its saved revision")?;
            print_view(&receipt, json, || {
                let mut lines = vec![format!(
                    "Saved configuration revision {}",
                    crate::text::terminal_safe(revision)
                )];
                lines.extend(render::file_warnings(&receipt));
                Ok(lines)
            })?;
            Ok(Verdict::Done)
        }
        Err(error) => {
            match error.configuration() {
                Some(ConfigurationProblem::ApprovalRequired {
                    approval_id,
                    approval_url,
                    approval_categories,
                }) => {
                    let pending = json!({
                        "type": error.problem_type(),
                        "approval_id": approval_id,
                        "approval_url": approval_url,
                        "approval_categories": approval_categories,
                    });
                    print_view(&pending, json, || {
                        Ok(vec![
                            format!("Approval required for {}", approval_categories.join(", ")),
                            format!("Approve in the browser at {approval_url}"),
                        ])
                    })?;
                    return Ok(Verdict::NotComplete);
                }
                Some(ConfigurationProblem::KeyOwnedByFile { key, owner }) if json => {
                    tools::json(&json!({
                        "type": error.problem_type(),
                        "key": key,
                        "owner": {"path": owner.path, "commit_sha": owner.commit_sha, "line": owner.line},
                    }))?;
                }
                Some(ConfigurationProblem::KeyLocked { key, owner }) if json => {
                    tools::json(&json!({
                        "type": error.problem_type(),
                        "key": key,
                        "owner": {"layer": owner.layer, "resource_id": owner.resource_id},
                    }))?;
                }
                _ => {}
            }
            Err(configuration_write_refusal(
                error,
                command,
                target,
                &binding.token_scope,
                &origin,
                environment_token,
            ))
        }
    }
}

fn configuration_write_refusal(
    error: ApiError,
    command: &str,
    target: &str,
    scope: &str,
    origin: &Origin,
    environment_token: bool,
) -> anyhow::Error {
    let detail = match error.configuration() {
        Some(ConfigurationProblem::InvalidConfiguration { errors }) if !errors.is_empty() => {
            let errors: Vec<_> = errors
                .iter()
                .map(|error| format!("{}: {}", error.key, error.reason))
                .collect();
            Some(errors.join(", "))
        }
        Some(ConfigurationProblem::KeyOwnedByFile { key, owner }) => Some(format!(
            "{key} is controlled by {}:{} at {}",
            owner.path, owner.line, owner.commit_sha
        )),
        Some(ConfigurationProblem::KeyLocked { key, owner }) => Some(format!(
            "{key} is locked by {} {}",
            owner.layer, owner.resource_id
        )),
        _ => None,
    };
    let what = format!("`{command}` on the {target}");
    let prefix = crate::setup::command_prefix(Some(origin), None);
    let refusal = configuration_refusal(
        error,
        &what,
        &[scope],
        &prefix,
        environment_token,
        |error| {
            organization_refusal(
                error,
                &what,
                target,
                scope,
                &format!("proofline login --add-scope {scope}"),
            )
        },
    );
    match detail {
        Some(detail) => refusal.context(detail),
        None => refusal,
    }
}

/// How long `config approval --wait` keeps reading, and how often.
struct ApprovalWait {
    seconds: u64,
    interval: Duration,
}

/// Read an organization's approval with its existing sign-in and the bound
/// route, one GET per read.
async fn approval(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    ca_cert: Option<&std::path::Path>,
    approval_id: Uuid,
    wait: Option<ApprovalWait>,
    mut view: ApprovalView,
) -> anyhow::Result<Verdict> {
    // Naming an environment token's organization takes an MCP call. This
    // command sends only the approval read, so it asks the caller instead.
    if token.is_some() && org.is_none() {
        bail!(
            "`config approval` with PROOFLINE_TOKEN needs its organization: name it with --org or PROOFLINE_ORGANIZATION_ID"
        );
    }
    let binding = binding("config approval", "organization")?;
    if binding.method != "GET" {
        bail!("`config approval` must be a GET, not {}", binding.method);
    }
    let environment_token = token.is_some();
    let prefix = |origin: &Origin, organization| {
        crate::setup::program_prefix(
            &crate::init::current_program(),
            Some(origin),
            organization,
            ca_cert,
        )
    };
    let credential = credentials::load_api(&origin, token, org)
        .await
        .map_err(|error| {
            let login = scope_login(&prefix(&origin, org), &["org:read"]);
            crate::sign_in_for(error, "the approval read", &login)
        })?
        .credential;
    let segments = route(
        &binding.path,
        &[
            ("org_id", &credential.organization_id.to_string()),
            ("approval_id", &approval_id.to_string()),
        ],
    )?;
    view.console = Some(
        origin
            .join([
                "orgs",
                "by-id",
                &credential.organization_id.to_string(),
                "configuration-proposals",
                &approval_id.to_string(),
            ])
            .to_string(),
    );
    let http = Http::new(origin)?;
    read_approval(wait, view, async || {
        send(&http, &credential.token, &segments, &[], JsonRequest::Get)
            .await
            .map_err(|error| {
                let prefix = prefix(http.origin(), Some(credential.organization_id));
                approval_refusal(error, &prefix, environment_token)
            })
    })
    .await
}

/// Read an enterprise's approval with the explicit grant and bound route.
async fn enterprise_approval(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    enterprise: Uuid,
    approval_id: Uuid,
    wait: Option<ApprovalWait>,
    view: ApprovalView,
) -> anyhow::Result<Verdict> {
    let (token, segments) = enterprise_request(
        token,
        org,
        "config approval",
        &[
            ("enterprise", &enterprise.to_string()),
            ("approval_id", &approval_id.to_string()),
        ],
        "GET",
    )?;
    let http = Http::new(origin)?;
    read_approval(wait, view, async || {
        send(&http, &token, &segments, &[], JsonRequest::Get)
            .await
            .map_err(|error| refused(error, "`config approval --enterprise`"))
    })
    .await
}

/// Print the receipt as sent. With a wait, read the same receipt again while
/// it says `pending` and print the last one received before the deadline.
async fn read_approval(
    wait: Option<ApprovalWait>,
    view: ApprovalView,
    read: impl AsyncFn() -> anyhow::Result<Value>,
) -> anyhow::Result<Verdict> {
    let Some(wait) = wait else {
        view.print(&read().await?)?;
        return Ok(Verdict::Done);
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(wait.seconds);
    let mut last = None;
    // Shown once a receipt is pending, and erased before the receipt prints.
    let mut progress: Option<progress::Wait> = None;
    while tokio::time::Instant::now() < deadline {
        let reading = tokio::time::timeout_at(deadline, read());
        let reading = match &progress {
            Some(progress) => progress.during(reading).await,
            None => reading.await,
        };
        let Ok(result) = reading else {
            break;
        };
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        let receipt = result?;
        let pending = receipt.get("status").and_then(Value::as_str) == Some("pending");
        last = Some(receipt);
        if !pending {
            break;
        }
        progress::show(&mut progress, "Approval is pending".to_owned())
            .during(tokio::time::sleep_until(deadline.min(now + wait.interval)))
            .await;
    }
    drop(progress);
    let receipt = last.with_context(|| {
        format!(
            "no approval status was received before the {}-second deadline",
            wait.seconds
        )
    })?;
    view.print(&receipt)?;
    Ok(match receipt.get("status").and_then(Value::as_str) {
        Some("applied") => Verdict::Done,
        Some("pending") => {
            eprintln!(
                "proofline: the last approval receipt was still pending after {} seconds",
                wait.seconds
            );
            Verdict::NotComplete
        }
        Some(ended @ ("rejected" | "expired")) => {
            eprintln!("proofline: the approval is {ended}; nothing was applied");
            Verdict::Refused
        }
        _ => {
            eprintln!(
                "proofline: the approval has a status this CLI does not know, so it is not counted as applied"
            );
            Verdict::Refused
        }
    })
}

pub(crate) fn approval_refusal(
    error: ApiError,
    prefix: &str,
    environment_token: bool,
) -> anyhow::Error {
    const WHAT: &str = "the approval read";
    const SCOPE: &str = "org:read";
    match (error.status(), error.code()) {
        (Some(401), _) | (Some(403), Some("sso_required")) => explain_refusal(
            error,
            WHAT,
            "organization",
            prefix,
            environment_token,
            SCOPE,
        ),
        (Some(403), Some("scope_required")) => crate::hinted(
            refused(error, WHAT),
            format!("{WHAT} needs the {SCOPE} scope"),
            scope_recovery(prefix, environment_token, SCOPE),
        ),
        // Older services identify a missing scope in the problem detail alone.
        (Some(403), None) => {
            configuration_refusal(error, WHAT, &[SCOPE], prefix, environment_token, |error| {
                refused(error, WHAT)
            })
        }
        _ => refused(error, WHAT),
    }
}

/// One variant of a generated binding: the public operation a command calls.
#[derive(Debug, Deserialize)]
struct Binding {
    token_scope: String,
    method: String,
    path: String,
    target: Option<String>,
    write_shape: Option<String>,
}

#[derive(Deserialize)]
struct Bindings {
    bindings: std::collections::BTreeMap<String, Vec<Binding>>,
}

/// The operation `command` calls for `target`, from the generated bindings.
fn binding(command: &str, target: &str) -> anyhow::Result<Binding> {
    binding_for_shape(command, target, None)
}

fn binding_for_shape(command: &str, target: &str, shape: Option<&str>) -> anyhow::Result<Binding> {
    let mut bindings: Bindings =
        serde_json::from_str(BINDINGS).context("the generated API v2 bindings are malformed")?;
    bindings
        .bindings
        .remove(command)
        .into_iter()
        .flatten()
        .find(|binding| {
            binding.target.as_deref() == Some(target) && binding.write_shape.as_deref() == shape
        })
        .with_context(|| format!("no generated API v2 binding for `{command}` on an {target}"))
}

/// The path segments of the `method` request that `command` sends for
/// `target`, from the generated bindings, with its path parameters filled in.
pub(crate) fn bound_route(
    command: &str,
    target: &str,
    method: &str,
    parameters: &[(&str, &str)],
) -> anyhow::Result<Vec<String>> {
    let binding = binding(command, target)?;
    if binding.method != method {
        bail!("`{command}` must be a {method}, not {}", binding.method);
    }
    route(&binding.path, parameters)
}

/// The token scope the generated binding of `command` for `target` declares.
pub(crate) fn bound_scope(command: &str, target: &str) -> anyhow::Result<String> {
    Ok(binding(command, target)?.token_scope)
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

#[derive(Debug, Subcommand)]
pub(crate) enum RulesCommand {
    /// List one page of organization or enterprise rules.
    ///
    /// Needs an `org:read` grant.
    List {
        /// Enterprise ID covered by the `org:read` grant in `PROOFLINE_TOKEN`.
        #[arg(long, value_name = "ENTERPRISE_ID")]
        enterprise: Option<Uuid>,
        /// Read the enterprise rules the selected organization inherits.
        #[arg(long, conflicts_with = "enterprise")]
        inherited: bool,
        /// Rules to return, from 1 to 100. The service defaults to 50.
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..=100))]
        limit: Option<u16>,
        /// The preceding page's `next_cursor`.
        #[arg(long)]
        cursor: Option<String>,
        /// Follow `next_cursor` until the listing ends; `--limit` caps the total,
        /// not one page; a page trimmed to that cap cannot be resumed, so
        /// narrow the filters instead.
        #[arg(long, conflicts_with = "cursor")]
        all: bool,
        /// Maximum pages `--all` reads; keeps `next_cursor` and sets `truncated` when more remain.
        #[arg(
            long,
            requires = "all",
            value_name = "PAGES",
            value_parser = clap::value_parser!(u32).range(1..)
        )]
        max_pages: Option<u32>,
        /// Print the JSON page instead of the table. Output that is not a
        /// terminal is always JSON.
        #[arg(long)]
        json: bool,
    },
    /// Read the latest revision of an organization or enterprise rule.
    ///
    /// Needs an `org:read` grant.
    Get {
        /// The stored rule name.
        name: String,
        /// Enterprise ID covered by the `org:read` grant in `PROOFLINE_TOKEN`.
        #[arg(long, value_name = "ENTERPRISE_ID")]
        enterprise: Option<Uuid>,
        /// Print the JSON rule instead of its fields and text. Output that
        /// is not a terminal is always JSON.
        #[arg(long)]
        json: bool,
    },
}

/// Prints `document` as JSON with `--json` or when stdout is not a
/// terminal, and otherwise the lines `view` renders from it.
fn readable(
    document: &Value,
    json: bool,
    view: impl FnOnce() -> anyhow::Result<Vec<String>>,
) -> anyhow::Result<Verdict> {
    if tools::prints_json(json, std::io::stdout().is_terminal()) {
        return tools::json(document);
    }
    let mut out = std::io::stdout().lock();
    for line in view()? {
        writeln!(out, "{line}")?;
    }
    Ok(Verdict::Done)
}

/// One page of a `rules list` read: the owner whose rules answered, the
/// organization ID an organization-scoped read resolved to (pinned for later
/// pages), and the document.
async fn rules_page(
    origin: &Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    command: &str,
    enterprise: Option<Uuid>,
    inherited: bool,
    parameters: &[(&str, &str)],
    base_query: &[(&str, &str)],
    cursor: Option<&str>,
) -> anyhow::Result<(RuleOwner, Option<Uuid>, Value)> {
    let mut query = base_query.to_vec();
    if let Some(cursor) = cursor {
        query.push(("cursor", cursor));
    }
    let (owner, pinned, document) = if let Some(enterprise) = enterprise {
        let enterprise = enterprise.to_string();
        let mut parameters = parameters.to_vec();
        parameters.push(("enterprise", &enterprise));
        let document = enterprise_document(
            origin.clone(),
            token,
            org,
            command,
            &parameters,
            &query,
            None,
        )
        .await?;
        (RuleOwner::Enterprise, None, document)
    } else if inherited {
        let (resolved, document) = organization_id_document(
            origin.clone(),
            token,
            org,
            command,
            "inherited_enterprise",
            parameters,
            &query,
            None,
        )
        .await?;
        (RuleOwner::Inherited, Some(resolved), document)
    } else {
        let (resolved, document) = organization_id_document(
            origin.clone(),
            token,
            org,
            command,
            "organization",
            parameters,
            &query,
            None,
        )
        .await?;
        (RuleOwner::Organization, Some(resolved), document)
    };
    Ok((owner, pinned, document))
}

pub(crate) async fn read_rules(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    command: RulesCommand,
    style: Style,
) -> anyhow::Result<Verdict> {
    let mut parameters = Vec::new();
    let mut base_query = Vec::new();
    let limit_value;
    let (command, enterprise, inherited, json, all, max_pages, limit, cursor) = match &command {
        RulesCommand::List {
            enterprise,
            inherited,
            limit,
            cursor,
            json,
            all,
            max_pages,
        } => {
            if let Some(limit) = limit {
                limit_value = limit.to_string();
                base_query.push(("limit", limit_value.as_str()));
            }
            (
                "rules list",
                *enterprise,
                *inherited,
                *json,
                *all,
                *max_pages,
                limit.map(usize::from),
                cursor.clone(),
            )
        }
        RulesCommand::Get {
            enterprise,
            name,
            json,
        } => {
            anyhow::ensure!(
                !matches!(name.as_str(), "" | "." | ".."),
                "supply a rule name"
            );
            parameters.push(("name", name.as_str()));
            (
                "rules get",
                *enterprise,
                false,
                *json,
                false,
                None,
                None,
                None,
            )
        }
    };
    let (owner, document) = if all {
        let (owner, pinned, first) = rules_page(
            &origin,
            token.clone(),
            org,
            command,
            enterprise,
            inherited,
            &parameters,
            &base_query,
            None,
        )
        .await?;
        let document = tools::follow(first, "rule list", max_pages, limit, |cursor| {
            let origin = origin.clone();
            let token = token.clone();
            let parameters = parameters.as_slice();
            let base_query = base_query.as_slice();
            async move {
                let (_, _, document) = rules_page(
                    &origin,
                    token,
                    pinned,
                    command,
                    enterprise,
                    inherited,
                    parameters,
                    base_query,
                    cursor.as_deref(),
                )
                .await?;
                Ok(document)
            }
        })
        .await?;
        (owner, document)
    } else {
        let (owner, _, document) = rules_page(
            &origin,
            token.clone(),
            org,
            command,
            enterprise,
            inherited,
            &parameters,
            &base_query,
            cursor.as_deref(),
        )
        .await?;
        (owner, document)
    };
    if inherited
        && enterprise.is_none()
        && document.get("enterprise_name").is_some_and(Value::is_null)
    {
        eprintln!("This organization has no accepted enterprise link.");
    }
    tools::read_listing(&document, json, |document| {
        if command == "rules list" {
            render::rules(document, owner, style)
        } else {
            render::rule(document, owner, style)
        }
    })
}

#[derive(Debug, Subcommand)]
pub(crate) enum LearningsCommand {
    /// Print the browser link for a repository writer to confirm approval.
    ///
    /// The `request_learning_decision_handoff` operation requires org:read and
    /// access to the repository. Open the link to review the proposed sentence.
    /// Confirming approval requests a pull request that adds it to REVIEW.md.
    Approve { learning_id: Uuid },
    /// Print the browser link for a repository writer to confirm a decline.
    ///
    /// The `request_learning_decision_handoff` operation requires org:read and
    /// access to the repository. Open the link to review the proposed sentence
    /// and confirm the decline.
    Decline { learning_id: Uuid },
    /// List one page of the organization's learnings.
    ///
    /// Needs an `org:read` grant. Organization learnings come first, then repository learnings by
    /// repository ID. A terminal prints each learning's status (from its
    /// latest decision, with the reason a returned approval came back),
    /// repository (`organization` for an organization learning), ID and
    /// sentence. Below an approved learning's row it prints `REVIEW.md pull
    /// request <url>`, or says the pull request is pending or failed. Below a
    /// returned approval with a fixable cause it prints `Fix before approving
    /// again: …`. `--json`, or output that is not a terminal, adds each
    /// learning's `last_confirmed_at`, evidence references, `review_md_move`
    /// and `returned`, and the page's `reviews_read_review_md`. Select the
    /// organization with --org or the stored sign-in.
    List {
        /// List only this repository's learnings. Keep it when continuing with
        /// a cursor.
        #[arg(long, value_name = "REPOSITORY_ID")]
        repository: Option<Uuid>,
        /// Learnings to return, from 1 to 100. The service defaults to 50.
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..=100))]
        limit: Option<u16>,
        /// List only learnings with this status: `proposed` lists those
        /// waiting for a decision. Keep it when continuing with a cursor.
        #[arg(long, value_enum)]
        status: Option<LearningStatus>,
        /// The preceding page's `next_cursor`.
        #[arg(long)]
        cursor: Option<String>,
        /// Follow `next_cursor` until the listing ends and print every page
        /// together. `--limit` then caps the total learnings in the result,
        /// not one page; a page trimmed to that cap cannot be resumed, so
        /// narrow the filters instead. Cannot be combined with `--cursor`.
        #[arg(long, conflicts_with = "cursor")]
        all: bool,
        /// Most pages `--all` reads before it stops. The last document keeps
        /// `next_cursor` and sets `truncated` when more remain. Defaults to 50.
        #[arg(
            long,
            requires = "all",
            value_name = "PAGES",
            value_parser = clap::value_parser!(u32).range(1..)
        )]
        max_pages: Option<u32>,
        /// Print the JSON page instead of the table. Output that is not a
        /// terminal is always JSON.
        #[arg(long)]
        json: bool,
    },
}

/// The learning statuses the list can filter by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum LearningStatus {
    /// Learnings that wait for a decision.
    Proposed,
}

impl LearningStatus {
    const fn wire(self) -> &'static str {
        match self {
            Self::Proposed => "proposed",
        }
    }
}

pub(crate) async fn learnings(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    command: LearningsCommand,
) -> anyhow::Result<Verdict> {
    let (command, learning_id, decision) = match command {
        LearningsCommand::Approve { learning_id } => ("learnings approve", learning_id, "APPROVE"),
        LearningsCommand::Decline { learning_id } => ("learnings decline", learning_id, "DECLINE"),
        LearningsCommand::List {
            repository,
            limit,
            status,
            cursor,
            json,
            all,
            max_pages,
        } => {
            let repository = repository.map(|id| id.to_string());
            let limit_value = limit.map(|limit| limit.to_string());
            let base_query: Vec<(&str, &str)> = [
                ("repository_id", repository.as_deref()),
                ("limit", limit_value.as_deref()),
                ("status", status.map(LearningStatus::wire)),
            ]
            .into_iter()
            .filter_map(|(name, value)| Some((name, value?)))
            .collect();
            let fetch = |cursor: Option<String>, org: Option<Uuid>| {
                let origin = origin.clone();
                let token = token.clone();
                let base_query = base_query.clone();
                async move {
                    let mut query = base_query;
                    if let Some(cursor) = cursor.as_deref() {
                        query.push(("cursor", cursor));
                    }
                    organization_id_document(
                        origin,
                        token,
                        org,
                        "learnings list",
                        "organization",
                        &[],
                        &query,
                        None,
                    )
                    .await
                }
            };
            let document = if all {
                let (resolved, first) = fetch(cursor.clone(), org).await?;
                let fetch = &fetch;
                tools::follow(
                    first,
                    "learning list",
                    max_pages,
                    limit.map(usize::from),
                    |cursor| async move { Ok(fetch(cursor, Some(resolved)).await?.1) },
                )
                .await?
            } else {
                fetch(cursor.clone(), org).await?.1
            };
            return tools::read_listing(&document, json, render::learnings);
        }
    };
    let (_, answer) = organization_request(
        origin,
        token,
        org,
        command,
        "organization",
        &[("learning_id", &learning_id.to_string())],
        &[],
        Some(json!({"decision": decision})),
        None,
    )
    .await?;
    let handoff = answer.map_err(|error| refused(error, command))?;
    let url = handoff["confirmation_url"]
        .as_str()
        .context("the learning handoff is missing its confirmation URL")?;
    writeln!(std::io::stdout().lock(), "{url}")?;
    for note in handoff_notes(&handoff, decision) {
        writeln!(std::io::stderr().lock(), "{note}")?;
    }
    Ok(Verdict::Done)
}

/// What the writer should know before opening the confirmation URL. Stdout
/// stays the URL alone, so scripts keep reading it.
fn handoff_notes(handoff: &Value, decision: &str) -> Vec<String> {
    let state = handoff["learning_state"].as_str();
    let mut notes = Vec::new();
    if let Some(note) = match state {
        Some("APPROVED") => Some("This learning is already approved."),
        Some("DECLINED") => Some("This learning was declined."),
        Some("RETIRED") => Some("Proofline retired this learning; it can no longer be decided."),
        Some("EXPIRED") => Some("This learning expired; it can no longer be decided."),
        _ => None,
    } {
        notes.push(note.to_owned());
    }
    if decision == "APPROVE" && state == Some("OPEN") {
        notes.extend(returned_notes(&handoff["returned"]));
    }
    if decision == "APPROVE"
        && matches!(state, None | Some("OPEN" | "APPROVED"))
        && handoff["reviews_read_review_md"] == Value::Bool(false)
    {
        notes.push(
            "Reviews read no REVIEW.md until an administrator turns guideline reads on.".to_owned(),
        );
    }
    notes
}

/// Why an open learning's earlier approval came back, so the writer can fix
/// the cause before the next pull request fails the same way.
fn returned_notes(returned: &Value) -> Vec<String> {
    let Some(reason) = returned["reason"].as_str() else {
        return Vec::new();
    };
    let mut notes = vec![match reason {
        "pull_request_closed" => {
            "The last REVIEW.md pull request for this learning closed without merging.".to_owned()
        }
        "not_opened" => {
            "Proofline could not open the last REVIEW.md pull request for this learning.".to_owned()
        }
        other => format!(
            "This learning's last approval returned: {}",
            crate::text::one_line(other)
        ),
    }];
    if let Some(failure) = returned["failure"].as_str() {
        notes.push(format!(
            "Fix before approving again: {}",
            crate::text::one_line(failure)
        ));
    }
    notes
}

/// Execute one generated enterprise binding with the explicit grant and
/// return its JSON response.
async fn enterprise_document(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    command: &str,
    parameters: &[(&str, &str)],
    query: &[(&str, &str)],
    body: Option<Value>,
) -> anyhow::Result<Value> {
    Ok(enterprise_answer(origin, token, org, command, parameters, query, body).await??)
}

/// Execute one generated enterprise binding as [`enterprise_document`] does,
/// and return a refusal with the service's problem document.
async fn enterprise_answer(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    command: &str,
    parameters: &[(&str, &str)],
    query: &[(&str, &str)],
    body: Option<Value>,
) -> anyhow::Result<Result<Value, Refusal>> {
    let expected = if body.is_some() { "POST" } else { "GET" };
    let (token, segments) = enterprise_request(token, org, command, parameters, expected)?;
    let http = Http::new(origin)?;
    let answer = answer(
        &http,
        &token,
        &segments,
        query,
        JsonRequest::read_or_post(body, None),
    )
    .await;
    Ok(answer.map_err(|problem| Refusal {
        error: refused(*problem.error, &format!("`{command} --enterprise`")),
        document: problem.document,
    }))
}

/// Resolve one enterprise route and its explicit grant before any request.
fn enterprise_request(
    token: Option<SecretString>,
    org: Option<Uuid>,
    command: &str,
    parameters: &[(&str, &str)],
    expected: &str,
) -> anyhow::Result<(SecretString, Vec<String>)> {
    no_organization(org, command)?;
    // A stored sign-in belongs to one organization, and the server answers an
    // organization token on an enterprise route as if the enterprise did not
    // exist.
    let token = token.with_context(|| {
        format!("`{command} --enterprise` needs an enterprise grant: set it as PROOFLINE_TOKEN")
    })?;
    let binding = binding(command, "enterprise")?;
    if binding.method != expected {
        bail!(
            "`{command} --enterprise` must be a {expected}, not {}",
            binding.method
        );
    }
    Ok((token, route(&binding.path, parameters)?))
}

/// Send one explained read or plan for the selected organization, or for one
/// repository by ID or, for a read, by name. A refusal is the command's error:
/// no retry and no fallback to the MCP read.
async fn organization_config(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    ca_cert: Option<&std::path::Path>,
    repository: Option<&str>,
    plan: Option<Value>,
) -> anyhow::Result<Result<Value, Refusal>> {
    let (command, mut query) = if plan.is_some() {
        ("config plan", Vec::new())
    } else {
        ("config get", vec![("explain", "true")])
    };
    let repo_id = repository
        .and_then(|repository| Uuid::parse_str(repository).ok())
        .map(|id| id.to_string());
    let (target, parameter, named_repository) = match (repo_id.as_deref(), repository) {
        (Some(id), _) => ("repository", Some(("repo_id", id)), None),
        (None, Some(repository)) => {
            query.push(("repository", repository));
            ("repository_name", None, Some(repository))
        }
        (None, None) => ("organization", None, None),
    };
    organization_answer(
        origin,
        token,
        org,
        ca_cert,
        command,
        target,
        parameter.as_slice(),
        &query,
        plan,
        named_repository,
    )
    .await
    .map(|(_, answer)| answer)
}

/// Send one configuration discovery read (schema, operations or describe) for
/// the selected organization. Scope recovery keeps the caller's `ca_cert`.
async fn discovery_document(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    ca_cert: Option<&std::path::Path>,
    command: &str,
    parameters: &[(&str, &str)],
    query: &[(&str, &str)],
) -> anyhow::Result<Value> {
    let (_, answer) = organization_answer(
        origin,
        token,
        org,
        ca_cert,
        command,
        "organization",
        parameters,
        query,
        None,
        None,
    )
    .await?;
    Ok(answer?)
}

/// Send one generated organization binding using the selected organization's
/// credential, a GET read or a POST plan when it has a body, and return the
/// JSON document of its answer.
pub(crate) async fn organization_document(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    command: &str,
    target: &str,
    parameters: &[(&str, &str)],
    query: &[(&str, &str)],
    body: Option<Value>,
) -> anyhow::Result<Value> {
    let (_, answer) = organization_answer(
        origin, token, org, None, command, target, parameters, query, body, None,
    )
    .await?;
    Ok(answer?)
}

/// Like [`organization_document`], and also returns the organization ID the
/// credential resolved to, so a paged read can keep later pages on that
/// organization instead of loading the stored sign-in again.
async fn organization_id_document(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    command: &str,
    target: &str,
    parameters: &[(&str, &str)],
    query: &[(&str, &str)],
    body: Option<Value>,
) -> anyhow::Result<(Uuid, Value)> {
    let (organization, answer) = organization_answer(
        origin, token, org, None, command, target, parameters, query, body, None,
    )
    .await?;
    Ok((organization, answer?))
}

/// Read one generated organization binding with a credential the caller
/// already holds, on the caller's service and trust settings. Unlike
/// [`organization_document`], it never loads or selects a stored sign-in.
pub(crate) async fn organization_read_with(
    http: &Http,
    credential: &credentials::Credential,
    command: &str,
    target: &str,
) -> anyhow::Result<Value> {
    let organization = credential.organization_id.to_string();
    let segments = bound_route(command, target, "GET", &[("org_id", &organization)])?;
    Ok(send(http, &credential.token, &segments, &[], JsonRequest::Get).await?)
}

/// Send one generated organization binding as [`organization_document`]
/// does, and return a refusal with the service's problem document. A
/// configuration read's scope recovery names the running executable, `origin`,
/// the organization the caller selected and `ca_cert`.
async fn organization_answer(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    ca_cert: Option<&std::path::Path>,
    command: &str,
    target: &str,
    parameters: &[(&str, &str)],
    query: &[(&str, &str)],
    body: Option<Value>,
    named_repository: Option<&str>,
) -> anyhow::Result<(Uuid, Result<Value, Refusal>)> {
    let config_scopes: &[&str] = match command {
        "config describe" => &["org:read", "org:configure"],
        "config plan" => &["org:configure"],
        "config get" | "config operations" | "config schema" => &["org:read"],
        _ => &[],
    };
    let (scope, login) = match (command, &body) {
        ("config describe", _) => ("org:configure", DESCRIBE_LOGIN),
        (_, Some(_)) => ("org:configure", PLAN_LOGIN),
        (_, None) => ("org:read", APPROVAL_LOGIN),
    };
    // Keep the generated binding key for routing, and the typed name for display.
    let what = named_repository.map_or_else(
        || format!("`{command}` on the {target}"),
        |name| {
            format!(
                "`{command}` on the repository {}",
                crate::text::one_line(name)
            )
        },
    );
    let recovery = (!config_scopes.is_empty()).then(|| (origin.clone(), token.is_some()));
    let (organization, answer) = organization_operation(
        origin,
        token,
        org,
        command,
        target,
        parameters,
        query,
        JsonRequest::read_or_post(body, None),
    )
    .await?;
    Ok((
        organization,
        answer.map_err(|problem| {
            let error = match recovery {
                Some((origin, environment_token)) => {
                    let program = crate::init::current_program();
                    let prefix =
                        crate::setup::program_prefix(&program, Some(&origin), org, ca_cert);
                    configuration_refusal(
                        *problem.error,
                        &what,
                        config_scopes,
                        &prefix,
                        environment_token,
                        |error| {
                            if command != "config get" {
                                return organization_refusal(error, &what, target, scope, login);
                            }
                            explain_refusal(error, &what, target, &prefix, environment_token, scope)
                        },
                    )
                }
                None => organization_refusal(*problem.error, &what, target, scope, login),
            };
            Refusal {
                error,
                document: problem.document,
            }
        }),
    ))
}

/// The recovery for a read refused for a confirmed missing `scope`, whose
/// login starts with `prefix`, a [`crate::setup::program_prefix`].
pub(crate) fn scope_recovery(prefix: &str, environment_token: bool, scope: &str) -> String {
    configuration_scope_recovery(prefix, environment_token, &[scope])
}

fn scope_requirement(scopes: &[&str]) -> String {
    match scopes {
        [scope] => format!("{scope} scope"),
        _ => format!("{} scopes", scopes.join(" and ")),
    }
}

fn scope_login(prefix: &str, scopes: &[&str]) -> String {
    format!("{prefix}login --add-scope {}", scopes.join(" --add-scope "))
}

/// Login uses the selected service and requires unsetting an environment token first.
fn configuration_scope_recovery(prefix: &str, environment_token: bool, scopes: &[&str]) -> String {
    let login = scope_login(prefix, scopes);
    if environment_token {
        format!(
            "replace `PROOFLINE_TOKEN` with a token that has the {}, or unset it and run `{login}`",
            scope_requirement(scopes)
        )
    } else {
        format!("run `{login}`")
    }
}

fn configuration_refusal(
    error: ApiError,
    what: &str,
    scopes: &[&str],
    prefix: &str,
    environment_token: bool,
    fallback: impl FnOnce(ApiError) -> anyhow::Error,
) -> anyhow::Error {
    let every_repository = match classify_auth_refusal(&error, scopes) {
        Some(AuthRefusal::MissingScopeForEveryRepository) => true,
        Some(AuthRefusal::MissingScope) => false,
        _ => return fallback(error),
    };
    let requirement = scope_requirement(scopes);
    let recovery = configuration_scope_recovery(prefix, environment_token, scopes);
    let (diagnostic, hint) = if every_repository {
        (
            format!("{what} needs a sign-in with the {requirement} for every repository"),
            format!("{recovery} and allow every repository when you approve it"),
        )
    } else {
        (format!("{what} needs the {requirement}"), recovery)
    };
    crate::hinted(refused(error, what), diagnostic, hint)
}

/// Word an explained read's refusal for the credential that sent it. Login
/// refuses while `PROOFLINE_TOKEN` is set, so a 401 tells an environment token
/// to replace or unset it first. A typed `sso_required` 403 gets the single
/// sign-on recovery `doctor` gives.
fn explain_refusal(
    error: ApiError,
    what: &str,
    target: &str,
    prefix: &str,
    environment_token: bool,
    scope: &str,
) -> anyhow::Error {
    let login = scope_login(prefix, &[scope]);
    match (error.status(), error.code()) {
        (Some(401), _) => {
            let hint = if environment_token {
                format!(
                    "replace `PROOFLINE_TOKEN` with a valid token that has the {scope} scope, or unset it and run `{login}`"
                )
            } else {
                format!("run `{login}`")
            };
            crate::hinted(
                refused(error, what),
                format!("{what} needs a valid sign-in with the {scope} scope"),
                hint,
            )
        }
        (Some(403), Some("sso_required")) => crate::hinted(
            refused(error, what),
            format!("{what} needs single sign-on"),
            "complete single sign-on in the Proofline console, then retry",
        ),
        _ => organization_refusal(error, what, target, scope, &login),
    }
}

/// The cause of an HTTP 401 or 403 refusal on an organization endpoint,
/// when the API's problem detail establishes one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AuthRefusal {
    /// HTTP 401: missing, expired, or invalid credential.
    Unauthenticated,
    /// HTTP 403 whose problem detail establishes a repository restriction.
    RepositoryRestriction,
    /// HTTP 403 whose problem detail establishes a missing scope.
    MissingScope,
    /// HTTP 403 whose problem detail names the missing scope and asks for it
    /// on every repository, as the configuration delegation refusal does.
    MissingScopeForEveryRepository,
    /// HTTP 403 without enough detail to distinguish a missing scope from a
    /// repository restriction or another refusal.
    AmbiguousForbidden,
}

fn classify_auth_refusal(error: &ApiError, scopes: &[&str]) -> Option<AuthRefusal> {
    if error.is_private_beta_required() {
        return None;
    }
    let ApiError::Problem { status, detail, .. } = error else {
        return None;
    };
    match *status {
        401 => Some(AuthRefusal::Unauthenticated),
        403 => {
            let restricted = is_repository_restriction(detail);
            if scopes.iter().any(|scope| is_missing_scope(detail, scope)) {
                Some(if restricted {
                    AuthRefusal::MissingScopeForEveryRepository
                } else {
                    AuthRefusal::MissingScope
                })
            } else if restricted {
                Some(AuthRefusal::RepositoryRestriction)
            } else {
                Some(AuthRefusal::AmbiguousForbidden)
            }
        }
        _ => None,
    }
}

fn is_repository_restriction(detail: &str) -> bool {
    let lower = detail.to_ascii_lowercase();
    let requires_broader_repo_access = (lower.contains("every repository")
        || lower.contains("all repositories"))
        && [
            "need",
            "needs",
            "require",
            "requires",
            "must",
            "restricted",
            "limited",
            "without",
            "cannot",
            "can't",
            "does not have",
            "doesn't have",
            "lacks",
        ]
        .iter()
        .any(|cue| lower.contains(cue))
        && !lower.contains("has access to all repositories")
        && !lower.contains("has access to every repository");
    requires_broader_repo_access
        || lower.contains("repository-restricted")
        || lower.contains("repository restriction")
        || (lower.contains("repositor")
            && (lower.contains("restricted") || lower.contains("limited")))
}

fn is_missing_scope(detail: &str, scope: &str) -> bool {
    let lower = detail.to_ascii_lowercase();
    let scope_lower = scope.to_ascii_lowercase();
    lower.contains(&scope_lower)
        && [
            "need",
            "lacks",
            "missing",
            "requires",
            "without",
            "does not have",
            "does not include",
            "doesn't have",
            "doesn't include",
        ]
        .iter()
        .any(|cue| lower.contains(cue))
}

/// Add refusal guidance to an organization endpoint error while retaining
/// the service's problem type and detail in the error chain.
pub(crate) fn organization_refusal(
    error: ApiError,
    what: &str,
    target: &str,
    scope: &str,
    login: &str,
) -> anyhow::Error {
    let classification = classify_auth_refusal(&error, &[scope]);
    let error = refused(error, what);
    let organization_wide = !matches!(target, "repository" | "repository_name");
    match classification {
        Some(AuthRefusal::Unauthenticated) => crate::hinted(
            error,
            format!("{what} needs a valid sign-in with the {scope} scope"),
            format!("run `{login}`"),
        ),
        Some(AuthRefusal::RepositoryRestriction) if organization_wide => error.context(format!(
            "{what} requires access to every repository in the organization; use an unrestricted sign-in or token instead of a repository-restricted credential"
        )),
        Some(AuthRefusal::RepositoryRestriction) => error.context(format!(
            "{what} requires a sign-in or token with access to the selected repository instead of a credential restricted to other repositories"
        )),
        Some(AuthRefusal::MissingScope) => crate::hinted(
            error,
            format!("{what} needs the {scope} scope"),
            format!("run `{login}`"),
        ),
        Some(AuthRefusal::MissingScopeForEveryRepository) => crate::hinted(
            error,
            format!("{what} needs a sign-in with the {scope} scope for every repository"),
            format!("run `{login}` and allow every repository when you approve it"),
        ),
        Some(AuthRefusal::AmbiguousForbidden) if organization_wide => crate::hint_after(
            error,
            format!("if your credential lacks the {scope} scope, run `{login}`; if it is restricted to specific repositories, use a credential with access to every repository"),
        ),
        Some(AuthRefusal::AmbiguousForbidden) => crate::hint_after(
            error,
            format!("if your credential lacks the {scope} scope, run `{login}`"),
        ),
        None => error,
    }
}

/// Send one generated organization binding as [`organization_document`]
/// does, and return the organization it addressed with the service's answer
/// untouched, so the caller words its own refusal. An environment token
/// without an organization is refused before any request. A write whose
/// operation takes an `Idempotency-Key` sends `idempotency_key` with it.
pub(crate) async fn organization_request(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    command: &str,
    target: &str,
    parameters: &[(&str, &str)],
    query: &[(&str, &str)],
    body: Option<Value>,
    idempotency_key: Option<Uuid>,
) -> anyhow::Result<(Uuid, Result<Value, ApiError>)> {
    let (organization, answer) = organization_operation(
        origin,
        token,
        org,
        command,
        target,
        parameters,
        query,
        JsonRequest::read_or_post(body, idempotency_key),
    )
    .await?;
    Ok((organization, answer.map_err(ApiError::from)))
}

pub(crate) async fn disconnect_request(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    connection_id: Uuid,
    idempotency_key: Uuid,
    body: Value,
) -> anyhow::Result<Result<Value, ApiError>> {
    let (_, answer) = organization_operation(
        origin,
        token,
        org,
        "disconnect",
        "organization",
        &[("connection_id", &connection_id.to_string())],
        &[],
        JsonRequest::Delete {
            body,
            idempotency_key,
        },
    )
    .await?;
    Ok(answer.map_err(ApiError::from))
}

/// Send a generated organization binding's conditional write, a PATCH or a
/// PUT, with its request headers, and return the service's answer untouched.
pub(crate) async fn conditional_request(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    command: &str,
    parameters: &[(&str, &str)],
    write: ConditionalWrite<'_>,
) -> anyhow::Result<Result<Value, ApiError>> {
    let (_, answer) = organization_operation(
        origin,
        token,
        org,
        command,
        "organization",
        parameters,
        &[],
        JsonRequest::Conditional(write),
    )
    .await?;
    Ok(answer.map_err(ApiError::from))
}

/// A PATCH or PUT with the JSON body and the conditional and idempotency
/// headers its operation documents.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ConditionalWrite<'a> {
    pub method: &'a str,
    pub body: Value,
    pub headers: Vec<(&'static str, String)>,
}

enum JsonRequest<'a> {
    Get,
    Conditional(ConditionalWrite<'a>),
    Post {
        body: Value,
        idempotency_key: Option<Uuid>,
    },
    Delete {
        body: Value,
        idempotency_key: Uuid,
    },
}

impl JsonRequest<'_> {
    fn read_or_post(body: Option<Value>, idempotency_key: Option<Uuid>) -> Self {
        body.map_or(Self::Get, |body| Self::Post {
            body,
            idempotency_key,
        })
    }

    const fn method(&self) -> &str {
        match self {
            Self::Get => "GET",
            Self::Post { .. } => "POST",
            Self::Delete { .. } => "DELETE",
            Self::Conditional(write) => write.method,
        }
    }
}

async fn organization_operation(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    command: &str,
    target: &str,
    parameters: &[(&str, &str)],
    query: &[(&str, &str)],
    request: JsonRequest<'_>,
) -> anyhow::Result<(Uuid, Result<Value, Problem>)> {
    let method = request.method();
    let binding = binding(command, target)?;
    if binding.method != method {
        bail!(
            "`{command}` on the {target} must be a {method}, not {}",
            binding.method
        );
    }
    send_organization_operation(
        origin, token, org, command, target, &binding, parameters, query, request,
    )
    .await
}

async fn send_organization_operation(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    command: &str,
    target: &str,
    binding: &Binding,
    parameters: &[(&str, &str)],
    query: &[(&str, &str)],
    request: JsonRequest<'_>,
) -> anyhow::Result<(Uuid, Result<Value, Problem>)> {
    let (http, credential, segments) =
        prepare_organization_operation(origin, token, org, command, target, binding, parameters)
            .await?;
    let answer = answer(&http, &credential.token, &segments, query, request).await;
    Ok((credential.organization_id, answer))
}

async fn prepare_organization_operation(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    command: &str,
    target: &str,
    binding: &Binding,
    parameters: &[(&str, &str)],
) -> anyhow::Result<(Http, credentials::Credential, Vec<String>)> {
    // An environment token without an organization would require a discovery request.
    if token.is_some() && org.is_none() {
        bail!(
            "`{command}` with PROOFLINE_TOKEN needs the organization: pass --org ORGANIZATION_ID or set PROOFLINE_ORGANIZATION_ID"
        );
    }
    let what = format!("`{command}` on the {target}");
    let credential = credentials::load_api(&origin, token, org)
        .await
        .map_err(|error| {
            crate::sign_in_for(
                error,
                &what,
                &format!("proofline login --add-scope {}", binding.token_scope),
            )
        })?
        .credential;
    let organization = credential.organization_id.to_string();
    let mut parameters = parameters.to_vec();
    parameters.push(("org_id", &organization));
    let segments = route(&binding.path, &parameters)?;
    let http = Http::new(origin)?;
    Ok((http, credential, segments))
}

/// Send one request and return the JSON document of its answer.
async fn send(
    http: &Http,
    token: &SecretString,
    segments: &[String],
    query: &[(&str, &str)],
    request: JsonRequest<'_>,
) -> Result<Value, ApiError> {
    answer(http, token, segments, query, request)
        .await
        .map_err(ApiError::from)
}

/// A refusal from the service with the JSON problem document its answer
/// carried, so a JSON-mode command can print the document as the service
/// wrote it.
struct Problem {
    error: Box<ApiError>,
    document: Option<Value>,
}

impl From<ApiError> for Problem {
    fn from(error: ApiError) -> Self {
        Self {
            error: Box::new(error),
            document: None,
        }
    }
}

impl From<Problem> for ApiError {
    fn from(problem: Problem) -> Self {
        *problem.error
    }
}

/// A command's refusal and the service's problem document behind it.
struct Refusal {
    error: anyhow::Error,
    document: Option<Value>,
}

impl Refusal {
    /// Print the problem document on stdout in JSON mode and return the
    /// command's error, which still reports on stderr and sets the exit
    /// status. A terminal gets the error alone.
    fn print(self, json: bool) -> anyhow::Result<Verdict> {
        if let Some(document) = &self.document
            && tools::prints_json(json, std::io::stdout().is_terminal())
        {
            tools::json(document)?;
        }
        Err(self.error)
    }
}

impl From<Refusal> for anyhow::Error {
    fn from(refusal: Refusal) -> Self {
        refusal.error
    }
}

/// Send one request and return the JSON document of its answer, or the
/// refusal with its problem document.
async fn answer(
    http: &Http,
    token: &SecretString,
    segments: &[String],
    query: &[(&str, &str)],
    request: JsonRequest<'_>,
) -> Result<Value, Problem> {
    let mut url = http.origin().join(segments.iter().map(String::as_str));
    if !query.is_empty() {
        url.query_pairs_mut().extend_pairs(query.iter().copied());
    }
    let (mut request, idempotency_key) = match request {
        JsonRequest::Get => (http.get(url), None),
        JsonRequest::Post {
            body,
            idempotency_key,
        } => (http.post(url).json(&body), idempotency_key),
        JsonRequest::Delete {
            body,
            idempotency_key,
        } => (http.delete(url).json(&body), Some(idempotency_key)),
        JsonRequest::Conditional(write) => {
            let method = reqwest::Method::from_bytes(write.method.as_bytes())
                .map_err(|error| http.protocol(error.to_string()))?;
            let mut request = http.request(method, url).json(&write.body);
            for (name, value) in write.headers {
                request = request.header(name, value);
            }
            (request, None)
        }
    };
    if let Some(key) = idempotency_key {
        request = request.header("Idempotency-Key", key.to_string());
    }
    let (reply, _) = http
        .send(
            request
                .bearer_auth(token.expose_secret())
                .header(header::ACCEPT, "application/json"),
        )
        .await?;
    if !reply.status.is_success() {
        return Err(Problem {
            error: Box::new(http.problem(&reply)),
            document: serde_json::from_slice(&reply.body).ok(),
        });
    }
    serde_json::from_slice(&reply.body).map_err(|error| http.protocol(error.to_string()).into())
}

/// The command's error for a refusal, naming the server's problem type.
pub(crate) fn refused(error: ApiError, what: &str) -> anyhow::Error {
    if error.is_private_beta_required() {
        return error.into();
    }
    let refusal = error
        .problem_type()
        .map(|kind| format!("{what} was refused ({kind})"));
    match refusal {
        Some(refusal) => anyhow::Error::new(error).context(refusal),
        None => error.into(),
    }
}

/// Refuse an organization selection on an enterprise command.
fn no_organization(org: Option<Uuid>, command: &str) -> anyhow::Result<()> {
    if org.is_some() {
        bail!(
            "`{command} --enterprise` takes no organization: drop --org and unset PROOFLINE_ORGANIZATION_ID"
        );
    }
    Ok(())
}

/// The configuration input object from a JSON or YAML file.
async fn configuration_input(
    file: &std::path::Path,
    enterprise_put: bool,
) -> anyhow::Result<Value> {
    let bytes = tokio::fs::read(file)
        .await
        .with_context(|| format!("could not read {}", file.display()))?;
    let input = if let Ok(input) = serde_json::from_slice::<Value>(&bytes) {
        // `Value` keeps only the last of repeated members, so a repeated member
        // would silently drop a setting from the request.
        if let Err(error) = serde_json::from_slice::<UniqueJson>(&bytes) {
            bail!(
                "{} is ambiguous: {error}; keep one member with that name in each object",
                file.display()
            );
        }
        input
    } else {
        let text = std::str::from_utf8(&bytes)
            .with_context(|| format!("{} is neither JSON nor UTF-8 YAML", file.display()))?;
        yaml_input(text)
            .with_context(|| format!("{} is neither valid JSON nor valid YAML", file.display()))?
    };
    if !input.is_object() {
        let shape = if enterprise_put {
            "one configuration input object with top-level setting keys and an optional `locks` list"
        } else {
            "one configuration input object"
        };
        bail!("{} must contain {shape}", file.display());
    }
    Ok(input)
}

/// One YAML document as JSON. Mapping keys must be strings.
fn yaml_input(text: &str) -> anyhow::Result<Value> {
    use yaml_rust2::{Yaml, YamlLoader};
    fn convert(yaml: Yaml) -> anyhow::Result<Value> {
        Ok(match yaml {
            Yaml::Null => Value::Null,
            Yaml::Boolean(value) => Value::Bool(value),
            Yaml::Integer(value) => Value::from(value),
            Yaml::Real(text) => {
                let value: f64 = text
                    .parse()
                    .with_context(|| format!("{text} is not a number"))?;
                serde_json::Number::from_f64(value)
                    .map(Value::Number)
                    .with_context(|| format!("{text} is not a finite number"))?
            }
            Yaml::String(value) => Value::String(value),
            Yaml::Array(items) => {
                Value::Array(items.into_iter().map(convert).collect::<Result<_, _>>()?)
            }
            Yaml::Hash(entries) => Value::Object(
                entries
                    .into_iter()
                    .map(|(key, value)| match key {
                        Yaml::String(key) => Ok((key, convert(value)?)),
                        other => bail!("a mapping key must be a string, not {other:?}"),
                    })
                    .collect::<Result<_, _>>()?,
            ),
            Yaml::Alias(_) | Yaml::BadValue => bail!("unsupported YAML value"),
        })
    }
    let mut documents = YamlLoader::load_from_str(text)?;
    if documents.len() != 1 {
        bail!("expected one YAML document, found {}", documents.len());
    }
    convert(documents.remove(0))
}

/// Call a hosted configuration tool and keep its MCP result and target.
/// Recovery hints keep the running executable, selected deployment, requested
/// organization and explicit CA bundle, as [`setup_read`]'s do.
pub(crate) async fn call(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    ca_cert: Option<&std::path::Path>,
    name: &'static str,
    arguments: Value,
) -> anyhow::Result<(Value, Verdict, Uuid)> {
    let program = crate::init::current_program();
    let login = setup_login(&program, &origin, org, ca_cert);
    let credential = credentials::deployment_mcp_credential(&origin, token, org, &program, ca_cert)
        .await
        .map_err(|error| crate::sign_in_for(error, "configuration", &login))?;
    call_as(
        origin,
        &credential,
        name,
        arguments,
        "configuration",
        &login,
    )
    .await
}

/// [`call`] for `setup status` and `setup candidates`, which read with the
/// stored setup grant `init` used when it is current for `org`.
pub(crate) async fn setup_read(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    program: &str,
    ca_cert: Option<&std::path::Path>,
    name: &'static str,
    arguments: Value,
) -> anyhow::Result<(Value, Verdict, Uuid)> {
    let login = setup_login(program, &origin, org, ca_cert);
    let credential = credentials::setup_read_credential(&origin, token, org, program, ca_cert)
        .await
        .map_err(|error| crate::sign_in_for(error, "setup", &login))?;
    call_as(origin, &credential, name, arguments, "setup", &login).await
}

/// `init`, the command that signs in for setup and configuration with
/// [`SETUP_SCOPES`], as the words that reach this deployment for `org`.
/// `/mcp` admits only a token holding `reviews:read`, so the configuration
/// scopes alone are refused before any tool runs.
fn setup_login(
    program: &str,
    origin: &Origin,
    org: Option<Uuid>,
    ca_cert: Option<&std::path::Path>,
) -> String {
    format!(
        "{}init",
        crate::setup::program_prefix(program, Some(origin), org, ca_cert)
    )
}

async fn call_as(
    origin: Origin,
    credential: &credentials::Credential,
    name: &'static str,
    arguments: Value,
    what: &str,
    login: &str,
) -> anyhow::Result<(Value, Verdict, Uuid)> {
    let value = match mcp::call(&Http::new(origin)?, credential, name, arguments).await {
        // MCP admission refuses a sign-in without `reviews:read` before any
        // tool runs, so no tool refusal names the missing scope.
        Err(error @ mcp::McpError::Http(McpHttpError::Http(401 | 403))) => {
            return Err(crate::hinted(
                error,
                format!("Proofline refused the sign-in for {what}"),
                format!("run `{login}` to sign in again"),
            ));
        }
        result => result?,
    };
    let refused = value.get("isError").and_then(Value::as_bool) == Some(true);
    match value
        .pointer("/structuredContent/error/code")
        .and_then(Value::as_str)
    {
        Some("PRIVATE_BETA_REQUIRED") if refused => {
            if let Some(message) = crate::api::private_beta_tool_refusal(&value) {
                eprintln!("{message}");
            }
        }
        Some("NOT_AUTHORIZED") => eprintln!("If a required scope is missing, run `{login}`."),
        // The browser sign-in that approved the setup grants ended; a plain
        // `proofline login` would drop them (#58112).
        Some("NOT_AUTHENTICATED") => {
            if let Some(message) = value
                .pointer("/structuredContent/error/message")
                .and_then(Value::as_str)
            {
                eprintln!("{}", crate::text::one_line(message));
            }
            eprintln!("{login}");
        }
        _ => {}
    }
    let data = value
        .pointer("/structuredContent/data")
        .filter(|_| name == "apply_change");
    let unapplied = data
        .and_then(|data| data.get("applied"))
        .and_then(Value::as_bool)
        == Some(false);
    // Only a change awaiting approval carries its approval link; a rejected or
    // expired one ends unapplied without it. Exit 2 matches `config apply
    // --file` and `config approval --wait` for the same pending state.
    let awaiting = unapplied && data.and_then(|data| data.get("approval_url")).is_some();
    let verdict = if refused || (unapplied && !awaiting) {
        Verdict::Blocked
    } else if awaiting {
        Verdict::NotComplete
    } else {
        Verdict::Done
    };
    Ok((value, verdict, credential.organization_id))
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use serde_json::json;

    use super::{Command as Commands, Tool as Command};

    #[derive(Debug, Parser)]
    struct Config {
        #[command(subcommand)]
        command: Command,
    }

    const CONNECTION: &str = "0190f3a0-0000-7000-8000-000000000044";

    #[test]
    fn get_help_describes_repository_selectors() {
        let help = Config::try_parse_from(["config", "get", "--help"]).unwrap_err();
        assert_eq!(help.kind(), clap::error::ErrorKind::DisplayHelp);
        let help = help.to_string();
        let help = help.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            help.contains("--repo <REPOSITORY_PATH|REPOSITORY_ID>"),
            "{help}"
        );
        assert!(
            help.contains("full repository path, including any subgroups"),
            "{help}"
        );
        assert!(
            help.contains(
                "With `--explain`, the named API v2 read requires live repository access"
            ),
            "{help}"
        );
        assert!(
            help.contains("Proofline repository UUID only with `--explain`"),
            "{help}"
        );
    }

    #[test]
    fn plan_help_describes_output_formats() {
        assert_output_help("plan", "plan");
    }

    #[test]
    fn approval_help_describes_output_formats() {
        assert_output_help("approval", "receipt");
    }

    fn assert_output_help(command: &str, document: &str) {
        let help =
            crate::Cli::try_parse_from(["proofline", "config", command, "--help"]).unwrap_err();
        assert_eq!(help.kind(), clap::error::ErrorKind::DisplayHelp);
        let help = help.to_string();
        let help = help.split_whitespace().collect::<Vec<_>>().join(" ");
        let output = format!(
            "At a terminal, prints a summary. With `--json` or when stdout is not a terminal, prints the JSON {document}"
        );
        assert!(help.contains(&output), "{help}");
    }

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
    async fn explain_conflicts_with_setup_flags_and_plain_reads_stay_on_mcp() {
        let request = |args: &[&str]| {
            let parsed = Config::try_parse_from([&["config", "get"], args].concat());
            async move { parsed.unwrap().command.request().await.unwrap() }
        };
        // Without the flag the read is the setup one, unchanged.
        assert_eq!(
            request(&["--repo", "owner/name"]).await,
            ("get_configuration", json!({"repository": "owner/name"}))
        );
        // A repository ID takes `--explain`; the plain read refuses it before
        // building any tool call.
        let error = Config::try_parse_from(["config", "get", "--repo", CONNECTION])
            .unwrap()
            .command
            .request()
            .await
            .unwrap_err();
        let error = error.to_string();
        assert!(error.contains("Use a full repository path"), "{error}");
        assert!(
            error.contains("`config get --repo REPOSITORY_ID --explain`"),
            "{error}"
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
    fn explain_takes_keys_anywhere_and_keys_require_it() {
        let parse = |args: &[&str]| Config::try_parse_from([&["config", "get"], args].concat());
        let keys = |args: &[&str]| match parse(args).unwrap().command {
            super::Tool::Get {
                explain,
                keys,
                json,
                ..
            } => (explain, keys, json),
            other => panic!("{other:?}"),
        };
        assert_eq!(keys(&["--explain"]), (true, vec![], false));
        let named = (
            true,
            vec!["review_depth".to_owned(), "strictness".to_owned()],
            true,
        );
        assert_eq!(
            keys(&["--explain", "review_depth", "strictness", "--json"]),
            named
        );
        assert_eq!(
            keys(&["review_depth", "--json", "strictness", "--explain"]),
            named
        );
        assert!(parse(&["review_depth"]).is_err());
    }

    #[test]
    fn named_keys_keep_their_settings_and_an_unknown_key_is_named() {
        let mut document = json!({"explain": {
            "proof": {"value": "anthropic", "source": {"kind": "defaults"}},
            "strictness": {
                "value": "HIGH",
                "source": {"kind": "document", "layer": "organization", "revision": "9"},
                "file_owner": {"kind": "file", "path": ".proofline.yaml", "line": 2, "commit_sha": "4b825dc642cb6eb9a060e54bf8d69288fbee4904"}
            },
            "review_depth": {"value": "NORMAL", "source": {"kind": "defaults"}}
        }, "ignored": [
            {"key": "review_depth", "reason": "file_cannot_own", "path": ".proofline.yaml", "commit_sha": "4b825dc642cb6eb9a060e54bf8d69288fbee4904", "line": 3},
            {"key": "strictness", "reason": "locked", "path": ".proofline.yaml", "commit_sha": "4b825dc642cb6eb9a060e54bf8d69288fbee4904", "line": 2}
        ]});
        let ignored = document["ignored"].clone();
        let explain = document["explain"].as_object_mut().unwrap();
        let error = super::only_named(
            &mut explain.clone(),
            &[
                "proof".to_owned(),
                "review_dpth".to_owned(),
                "review_dpth".to_owned(),
            ],
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("no setting `review_dpth`;"), "{error}");
        super::only_named(&mut explain.clone(), &[]).unwrap();
        super::only_named(explain, &["strictness".to_owned()]).unwrap();
        // The table keeps only the named key's ignored line; the document
        // keeps the service's list whole.
        let lines = crate::render::config_explain(&document).unwrap();
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert!(lines[1].starts_with("strictness"), "{lines:?}");
        assert!(
            lines[1].ends_with("organization revision 9 (edit .proofline.yaml:2 at 4b825dc642cb)"),
            "{lines:?}"
        );
        assert!(
            lines[2].ends_with(".proofline.yaml:2 at 4b825dc642cb: locked"),
            "{lines:?}"
        );
        assert_eq!(document["ignored"], ignored);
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
        assert!(super::binding("config get", "environment").is_err());
    }

    #[test]
    fn the_explained_reads_are_the_generated_public_operations() {
        let organization = super::binding("config get", "organization").unwrap();
        assert_eq!(
            (organization.method.as_str(), organization.path.as_str()),
            ("GET", "/v2/orgs/{org_id}/config")
        );
        let repository = super::binding("config get", "repository").unwrap();
        assert_eq!(
            (repository.method.as_str(), repository.path.as_str()),
            ("GET", "/v2/orgs/{org_id}/repos/{repo_id}/config")
        );
        assert_eq!(
            super::route(
                &repository.path,
                &[("org_id", CONNECTION), ("repo_id", CONNECTION)]
            )
            .unwrap(),
            ["v2", "orgs", CONNECTION, "repos", CONNECTION, "config"]
        );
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
        assert!(matches!(
            parse(&["approval", CONNECTION, "--wait", "600"])
                .unwrap()
                .command,
            Commands::Approval {
                wait: Some(600),
                interval: 5,
                ..
            }
        ));
        for refused in [
            &["approval"][..],
            &["approval", "pending"],
            &["approval", CONNECTION, "--wait", "0"],
            &["approval", CONNECTION, "--interval", "1"],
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

    #[test]
    fn organization_refusal_distinguishes_missing_scope_repository_restriction_and_ambiguous_403() {
        use crate::api::ApiError;

        let problem = |status: u16, detail: &str| ApiError::Problem {
            origin: "https://api.example".to_owned(),
            status,
            detail: detail.to_owned(),
            code: None,
            problem_type: Some("urn:proofline:api:v2:forbidden".to_owned()),
            configuration: None,
        };

        for detail in [
            "this API token needs the org:read scope",
            "This token lacks org:read.",
            "This token has access to all repositories but lacks org:read.",
        ] {
            let error = problem(403, detail);
            assert_eq!(
                super::classify_auth_refusal(&error, &["org:read"]),
                Some(super::AuthRefusal::MissingScope),
                "{detail}"
            );
            let rendered = format!(
                "{:#}",
                super::organization_refusal(
                    error,
                    "`connections list` on the organization",
                    "organization",
                    "org:read",
                    super::APPROVAL_LOGIN,
                )
            );
            assert!(
                rendered.contains(
                    "needs the org:read scope; run `proofline login --add-scope org:read`"
                ),
                "{rendered}"
            );
            assert!(rendered.contains(detail), "{rendered}");
        }

        for detail in [
            "organization configuration needs access to every repository",
            "this token has org:read, but is restricted to one repository",
        ] {
            let error = problem(403, detail);
            assert_eq!(
                super::classify_auth_refusal(&error, &["org:read"]),
                Some(super::AuthRefusal::RepositoryRestriction),
                "{detail}"
            );
            let rendered = format!(
                "{:#}",
                super::organization_refusal(
                    error,
                    "`connections list` on the organization",
                    "organization",
                    "org:read",
                    super::APPROVAL_LOGIN,
                )
            );
            assert!(rendered.contains(detail), "{rendered}");
            assert!(rendered.contains("repository-restricted"), "{rendered}");
            assert!(!rendered.contains("needs the org:read scope"), "{rendered}");
            assert!(
                !rendered.contains("proofline login --add-scope org:read"),
                "{rendered}"
            );
        }

        let ambiguous = problem(403, "Access refused.");
        assert_eq!(
            super::classify_auth_refusal(&ambiguous, &["org:read"]),
            Some(super::AuthRefusal::AmbiguousForbidden)
        );
        let org_rendered = format!(
            "{:#}",
            super::organization_refusal(
                ambiguous,
                "`connections list` on the organization",
                "organization",
                "org:read",
                super::APPROVAL_LOGIN,
            )
        );
        assert!(org_rendered.contains("Access refused."), "{org_rendered}");
        assert!(
            org_rendered.contains("if your credential lacks the org:read scope"),
            "{org_rendered}"
        );
        assert!(
            org_rendered.contains("restricted to specific repositories"),
            "{org_rendered}"
        );
        assert!(
            !org_rendered.contains("needs the org:read scope"),
            "{org_rendered}"
        );

        let repo_rendered = format!(
            "{:#}",
            super::organization_refusal(
                problem(403, "Refused."),
                "`config get` on the repository",
                "repository",
                "org:read",
                super::APPROVAL_LOGIN,
            )
        );
        assert!(
            repo_rendered.contains("if your credential lacks the org:read scope"),
            "{repo_rendered}"
        );
        assert!(
            !repo_rendered.contains("every repository"),
            "{repo_rendered}"
        );

        let unauthorized = problem(401, "authentication required");
        assert_eq!(
            super::classify_auth_refusal(&unauthorized, &["org:configure"]),
            Some(super::AuthRefusal::Unauthenticated)
        );
        let unauth_rendered = format!(
            "{:#}",
            super::organization_refusal(
                unauthorized,
                "`config plan` on the organization",
                "organization",
                "org:configure",
                super::PLAN_LOGIN,
            )
        );
        assert!(
            unauth_rendered.contains("proofline login --add-scope org:configure"),
            "{unauth_rendered}"
        );
        assert!(
            unauth_rendered.contains("authentication required"),
            "{unauth_rendered}"
        );

        assert_eq!(
            super::classify_auth_refusal(&problem(404, "not found"), &["org:read"]),
            None
        );
    }

    #[test]
    fn private_beta_refusals_report_settings_path_without_login_advice() {
        use crate::api::{ApiError, PRIVATE_BETA_GUIDANCE};

        let beta_problem = |detail: &str, problem_type: Option<&str>| ApiError::Problem {
            origin: "https://api.example".to_owned(),
            status: 403,
            detail: detail.to_owned(),
            code: Some("private_beta_required".to_owned()),
            problem_type: problem_type.map(str::to_owned),
            configuration: None,
        };

        let org_beta = beta_problem(
            "Slack is in private beta.",
            Some("urn:proofline:api:v2:forbidden"),
        );
        assert_eq!(super::classify_auth_refusal(&org_beta, &["org:read"]), None);
        let org_rendered = format!(
            "{:#}",
            super::organization_refusal(
                org_beta,
                "`config propose` on the organization",
                "organization",
                "org:configure",
                super::PLAN_LOGIN,
            )
        );
        assert_eq!(
            org_rendered,
            format!("Slack is in private beta. {PRIVATE_BETA_GUIDANCE}")
        );
        assert!(!org_rendered.contains("proofline login"), "{org_rendered}");
        assert!(
            !org_rendered.contains("repository-restricted"),
            "{org_rendered}"
        );

        let approval_beta = beta_problem(
            "Enterprise configuration is in private beta.",
            Some("urn:proofline:api:v2:forbidden"),
        );
        let approval_rendered = format!(
            "{:#}",
            super::approval_refusal(
                approval_beta,
                "proofline --base-url https://api.example ",
                true
            )
        );
        assert_eq!(
            approval_rendered,
            format!("Enterprise configuration is in private beta. {PRIVATE_BETA_GUIDANCE}")
        );
        assert!(
            !approval_rendered.contains("proofline login"),
            "{approval_rendered}"
        );
    }
}
