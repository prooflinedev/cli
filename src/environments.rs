//! Manage Kian environments: list, propose creation or bindings, and poll Kian
//! inventory sync status through the public API.

use std::io::Write as _;
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail};
use clap::Subcommand;
use secrecy::SecretString;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::{
    Verdict,
    api::ApiError,
    config, connections,
    origin::Origin,
    style::{Sgr, Style},
    text::one_line,
    tools,
};

const DEFAULT_AWS_REGION: &str = "us-east-1";

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// List the organization's Kian environments, linked cloud connections,
    /// bound repositories, and latest Kian inventory sync status.
    ///
    /// Needs an `org:read` grant. Select the organization with `--org` or the
    /// stored sign-in.
    List {
        /// Print the service's JSON document instead of the table.
        #[arg(long)]
        json: bool,
    },
    /// Propose creating a Kian environment bound to cloud connections and
    /// repositories.
    ///
    /// Needs an `org:configure` grant (and `org:read` when resolving repository
    /// names). Proposes `environment.create` and prints the administrator
    /// browser approval link on exit 2.
    ///
    /// Exit status:
    ///   0  the environment creation was applied
    ///   2  the proposal waits for an administrator's browser approval
    ///   1  the request was refused or failed
    #[command(verbatim_doc_comment)]
    Create {
        /// Human-readable display name for the environment (e.g. `Production`).
        #[arg(long)]
        name: String,
        /// Stable machine key (`^[a-z0-9][a-z0-9-]{1,53}$`). Defaults to a slug
        /// derived from `--name`.
        #[arg(long)]
        key: Option<String>,
        /// AWS connection ID (or `UUID:REGION`) to link to the environment.
        /// Repeat to link multiple connections.
        #[arg(long = "connection", value_name = "CONNECTION_ID[:REGION]")]
        connections: Vec<String>,
        /// Default AWS region for `--connection` values without `:REGION`.
        #[arg(long, default_value = DEFAULT_AWS_REGION)]
        region: String,
        /// Repository `OWNER/REPO` (GitHub, GitHub Enterprise Server, or GitLab)
        /// or repository UUID to bind to the environment, optionally followed by
        /// `=` and the comma-separated GitHub Environments it deploys through
        /// (`acme/api=production,staging`). Without `=`, the repository is
        /// declared to deploy without a GitHub Environment. Repeat for multiple
        /// repositories.
        #[arg(long = "repo", value_name = "OWNER/REPO|UUID[=ENVIRONMENT,...]")]
        repos: Vec<String>,
        /// Repository `OWNER/REPO` or UUID to bind for review context only
        /// (`CODE_ONLY`): Proofline reads it at pinned commits and watches none
        /// of its deployments. Repeat for multiple repositories.
        #[arg(long = "code-only", value_name = "OWNER/REPO|UUID")]
        code_only: Vec<String>,
        /// Repository `OWNER/REPO` or UUID to bind as deploying without a
        /// GitHub Environment (`workflow_only`), stated rather than implied by a
        /// `--repo` without `=`. Repeat for multiple repositories.
        #[arg(long = "workflow-only", value_name = "OWNER/REPO|UUID")]
        workflow_only: Vec<String>,
        /// Reuse a previous request's UUID with the same inputs.
        #[arg(long)]
        idempotency_key: Option<Uuid>,
        /// Print the service's JSON proposal document instead of the summary.
        #[arg(long)]
        json: bool,
    },
    /// Propose binding repositories or cloud connections to an existing Kian
    /// environment.
    ///
    /// Needs an `org:configure` grant, and `org:read` when resolving repository
    /// names or keeping the stored selection of a repository named without
    /// `=`. Proposes `environment.update` and prints the administrator
    /// browser approval link on exit 2.
    ///
    /// Exit status:
    ///   0  the binding update was applied
    ///   2  the proposal waits for an administrator's browser approval
    ///   1  the request was refused or failed
    #[command(verbatim_doc_comment)]
    Bind {
        /// The existing environment's ID.
        environment_id: Uuid,
        /// Repository `OWNER/REPO` (GitHub, GitHub Enterprise Server, or GitLab)
        /// or repository UUID to bind, optionally followed by `=` and the
        /// comma-separated GitHub Environments it deploys through
        /// (`acme/api=production,staging`).
        /// Without `=`, a repository the environment already binds keeps its
        /// stored selection, and a new one is declared to deploy without a
        /// GitHub Environment. Repeat to supply all bound repositories.
        #[arg(long = "repo", value_name = "OWNER/REPO|UUID[=ENVIRONMENT,...]")]
        repos: Vec<String>,
        /// Repository `OWNER/REPO` or UUID to bind for review context only
        /// (`CODE_ONLY`). Repeat for multiple repositories; with `--repo` and
        /// `--workflow-only` it supplies the whole repository set.
        #[arg(long = "code-only", value_name = "OWNER/REPO|UUID")]
        code_only: Vec<String>,
        /// Repository `OWNER/REPO` or UUID to bind as deploying without a
        /// GitHub Environment (`workflow_only`), replacing any stored
        /// selection. Repeat for multiple repositories.
        #[arg(long = "workflow-only", value_name = "OWNER/REPO|UUID")]
        workflow_only: Vec<String>,
        /// AWS connection ID (or `UUID:REGION`) to bind. Repeat for multiple
        /// connections.
        #[arg(long = "connection", value_name = "CONNECTION_ID[:REGION]")]
        connections: Vec<String>,
        /// Default AWS region for `--connection` values without `:REGION`.
        #[arg(long, default_value = DEFAULT_AWS_REGION)]
        region: String,
        /// Reuse a previous request's UUID with the same inputs.
        #[arg(long)]
        idempotency_key: Option<Uuid>,
        /// Print the service's JSON proposal document instead of the summary.
        #[arg(long)]
        json: bool,
    },
    /// Read or poll an environment's Kian inventory sync status.
    ///
    /// Needs an `org:read` grant. With `--wait`, polls until Kian records a
    /// qualified `COMPLETE` inventory sync receipt or `FAILED`.
    ///
    /// Exit status:
    ///   0  status read succeeded (or with `--wait`, Kian sync is qualified `COMPLETE`)
    ///   2  with `--wait`, sync did not reach a qualified `COMPLETE` before the deadline;
    ///      a read still unanswered then is abandoned, and the last answered
    ///      status is printed, or none when no read answered
    ///   1  sync reported `FAILED` (with `--wait`) or the request failed
    #[command(verbatim_doc_comment)]
    Status {
        /// The environment's ID.
        environment_id: Uuid,
        /// Poll until Kian inventory sync reaches qualified `COMPLETE` or
        /// `FAILED`, for at most this many seconds (defaults to 300 when passed
        /// without a value).
        #[arg(
            long,
            value_name = "SECONDS",
            num_args = 0..=1,
            default_missing_value = "300",
            value_parser = clap::value_parser!(u64).range(1..=86_400)
        )]
        wait: Option<u64>,
        /// Seconds between polls while `--wait` is active.
        #[arg(
            long,
            value_name = "SECONDS",
            requires = "wait",
            default_value_t = 5,
            value_parser = clap::value_parser!(u64).range(1..=300)
        )]
        interval: u64,
        /// Print the service's JSON status document instead of the summary.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Deserialize)]
struct EnvironmentList {
    items: Vec<EnvironmentItem>,
}

#[derive(Debug, Deserialize)]
struct EnvironmentItem {
    environment_id: Uuid,
    external_key: String,
    display_name: String,
    #[serde(default)]
    cloud_connections: Vec<LinkedCloud>,
    #[serde(default)]
    repositories: Vec<BoundRepo>,
    sync_status: SyncStatus,
}

#[derive(Debug, Deserialize)]
struct LinkedCloud {
    id: Uuid,
    provider: String,
    account_id: String,
    display_name: Option<String>,
    status: String,
}

#[derive(Debug, Deserialize)]
struct BoundRepo {
    repository_id: Uuid,
    full_name: String,
    provider: String,
    provider_host: String,
    participation: String,
    /// The GitHub Environments the repository contributes to the environment.
    environment_names: Vec<String>,
    /// Whether an empty `environment_names` is the repository's declared
    /// answer rather than a gap. A service that predates the member omits it.
    workflow_only: Option<bool>,
}

impl BoundRepo {
    /// The `workflow_only` declaration to send back unchanged. A service that
    /// omits it gives no answer; an empty `DELIVERY` selection then keeps the
    /// declaration this CLI has always sent for one.
    fn declared_workflow_only(&self) -> bool {
        self.workflow_only.unwrap_or_else(|| {
            self.environment_names.is_empty() && self.participation == "DELIVERY"
        })
    }
}

/// What one `--repo`, `--code-only` or `--workflow-only` value asks for,
/// before its repository is resolved.
#[derive(Debug, PartialEq, Eq)]
struct RepoSpec {
    /// `OWNER/REPO` or a repository UUID, as given.
    repository: String,
    selection: Selection,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Selection {
    /// `--repo REPO`: the command line names no GitHub Environment.
    Unstated,
    /// `--repo REPO=ENVIRONMENT,...`: the GitHub Environments the repository
    /// deploys through.
    Environments(Vec<String>),
    /// `--code-only REPO`: review context only.
    CodeOnly,
    /// `--workflow-only REPO`: deploys without a GitHub Environment.
    WorkflowOnly,
}

#[derive(Debug, Deserialize)]
struct SyncStatus {
    status: String,
    qualified_for_authority: bool,
    resource_count: Option<u64>,
    synced_at: Option<String>,
    outcome: Option<String>,
}

#[derive(Debug, Deserialize)]
struct EnvironmentStatusResponse {
    environment_id: Uuid,
    external_key: String,
    display_name: String,
    #[serde(default)]
    cloud_connections: Vec<LinkedCloud>,
    #[serde(default)]
    repositories: Vec<BoundRepo>,
    sync_status: SyncStatus,
}

#[derive(Debug, Deserialize)]
struct RepoPage {
    items: Vec<RepoRow>,
    next_cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RepoRow {
    repository_id: Uuid,
    full_name: String,
}

pub(crate) async fn run(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    command: Command,
    style: Style,
) -> anyhow::Result<Verdict> {
    match command {
        Command::List { json } => list(origin, token, org, json, style).await,
        Command::Create {
            name,
            key,
            connections: cloud_connections,
            region,
            repos,
            code_only,
            workflow_only,
            idempotency_key,
            json,
        } => {
            create(
                origin,
                token,
                org,
                name,
                key,
                cloud_connections,
                region,
                &repos,
                &code_only,
                &workflow_only,
                idempotency_key,
                json,
            )
            .await
        }
        Command::Bind {
            environment_id,
            repos,
            code_only,
            workflow_only,
            connections: cloud_connections,
            region,
            idempotency_key,
            json,
        } => {
            bind(
                origin,
                token,
                org,
                environment_id,
                &repos,
                &code_only,
                &workflow_only,
                cloud_connections,
                region,
                idempotency_key,
                json,
            )
            .await
        }
        Command::Status {
            environment_id,
            wait,
            interval,
            json,
        } => {
            status(
                origin,
                token,
                org,
                environment_id,
                wait,
                interval,
                json,
                style,
            )
            .await
        }
    }
}

async fn list(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    json: bool,
    style: Style,
) -> anyhow::Result<Verdict> {
    let document = config::organization_document(
        origin,
        token,
        org,
        "env list",
        "organization",
        &[],
        &[],
        None,
    )
    .await?;
    if json {
        return tools::json(&document);
    }
    let list: EnvironmentList = serde_json::from_value(document)
        .context("the service's environment list is not the published document")?;
    let mut out = std::io::stdout().lock();
    for line in environment_table(&list.items, style) {
        writeln!(out, "{line}")?;
    }
    Ok(Verdict::Done)
}

async fn create(
    origin: Origin,
    mut token: Option<SecretString>,
    mut org: Option<Uuid>,
    name: String,
    key: Option<String>,
    cloud_connections: Vec<String>,
    region: String,
    repos: &[String],
    code_only: &[String],
    workflow_only: &[String],
    idempotency_key: Option<Uuid>,
    json: bool,
) -> anyhow::Result<Verdict> {
    let display_name = name.trim().to_owned();
    if display_name.is_empty() {
        bail!("--name cannot be empty");
    }
    let external_key = match key {
        Some(explicit) => validate_external_key(explicit.trim())?,
        None => slugify_external_key(&display_name)?,
    };
    let specs = parse_repo_specs(repos, code_only, workflow_only)?;
    let aws_connections = parse_connection_scopes(&cloud_connections, &region)?;
    let repositories = repository_scopes(&origin, &mut token, &mut org, &specs, None).await?;
    let input = json!({
        "external_key": external_key,
        "display_name": display_name,
        "repositories": repositories,
        "aws_connections": aws_connections,
    });
    let request_id = idempotency_key.unwrap_or_else(Uuid::now_v7);
    let body = json!({
        "operation": "environment.create",
        "request_id": request_id,
        "input": input,
    });
    connections::submit_proposal(
        origin,
        token,
        org,
        None,
        "env create",
        "Creating environment",
        &display_name,
        body,
        request_id,
        None,
        5,
        json,
    )
    .await
}

async fn bind(
    origin: Origin,
    mut token: Option<SecretString>,
    mut org: Option<Uuid>,
    environment_id: Uuid,
    repos: &[String],
    code_only: &[String],
    workflow_only: &[String],
    cloud_connections: Vec<String>,
    region: String,
    idempotency_key: Option<Uuid>,
    json: bool,
) -> anyhow::Result<Verdict> {
    let specs = parse_repo_specs(repos, code_only, workflow_only)?;
    if specs.is_empty() && cloud_connections.is_empty() {
        bail!(
            "pass at least one --repo, --code-only, --workflow-only or --connection to bind to the environment"
        );
    }
    let mut input = Map::new();
    if !cloud_connections.is_empty() {
        let scopes = parse_connection_scopes(&cloud_connections, &region)?;
        input.insert("aws_connections".to_owned(), Value::Array(scopes));
    }
    if !specs.is_empty() {
        // `environment.update` replaces the repository set with every scope
        // it is sent, so a repository named without `=` must carry the
        // selection it already has, or the update would erase it.
        let stored = if specs
            .iter()
            .any(|spec| spec.selection == Selection::Unstated)
        {
            pin_sign_in(&origin, &mut token, &mut org).await?;
            Some(bound_repositories(&origin, token.as_ref(), org, environment_id).await?)
        } else {
            None
        };
        let resolved =
            repository_scopes(&origin, &mut token, &mut org, &specs, stored.as_deref()).await?;
        input.insert("repositories".to_owned(), Value::Array(resolved));
        if let Some(expected) = stored.as_deref().and_then(expected_repositories) {
            input.insert("expected_repositories".to_owned(), expected);
        }
    }
    let request_id = idempotency_key.unwrap_or_else(Uuid::now_v7);
    let body = json!({
        "operation": "environment.update",
        "parameters": { "env_id": environment_id },
        "request_id": request_id,
        "input": Value::Object(input),
    });
    let label = environment_id.to_string();
    connections::submit_proposal(
        origin,
        token,
        org,
        None,
        "env bind",
        "Updating environment",
        &label,
        body,
        request_id,
        None,
        5,
        json,
    )
    .await
}

async fn status(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    environment_id: Uuid,
    wait: Option<u64>,
    interval: u64,
    json: bool,
    style: Style,
) -> anyhow::Result<Verdict> {
    let env_id = environment_id.to_string();
    let Some(wait_seconds) = wait else {
        let document =
            fetch_sync_status(&origin, token.clone(), org, &env_id, "env status").await?;
        if json {
            return tools::json(&document);
        }
        let parsed: EnvironmentStatusResponse = serde_json::from_value(document)
            .context("the service's environment sync status is not the published document")?;
        print_status(&parsed, style)?;
        return Ok(Verdict::Done);
    };

    // One deadline bounds the whole wait, in-flight reads included: a read
    // that has not answered by then is dropped and no new one starts, so a
    // late qualified COMPLETE never extends the wait or counts as success.
    let started = Instant::now();
    let deadline = started + Duration::from_secs(wait_seconds);
    // A later login must not change the organization or grant between reads.
    let (token, org) = if let Some(token) = token {
        (token, org)
    } else {
        let load = crate::credentials::load_api(&origin, None, org);
        let Ok(grant) = tokio::time::timeout_at(deadline.into(), load).await else {
            return report_timeout(wait_seconds, None, json, style);
        };
        let grant = grant
            .map_err(|error| {
                crate::sign_in_for(
                    error,
                    "`env status` on the organization",
                    "proofline login --add-scope org:read",
                )
            })?
            .credential;
        (grant.token, Some(grant.organization_id))
    };
    let step = Duration::from_secs(interval);
    let mut last: Option<(Value, EnvironmentStatusResponse)> = None;
    loop {
        if Instant::now() >= deadline {
            return report_timeout(wait_seconds, last, json, style);
        }
        let fetch = fetch_sync_status(&origin, Some(token.clone()), org, &env_id, "env status");
        let Ok(document) = tokio::time::timeout_at(deadline.into(), fetch).await else {
            return report_timeout(wait_seconds, last, json, style);
        };
        let document = document?;
        let parsed: EnvironmentStatusResponse = serde_json::from_value(document.clone())
            .context("the service's environment sync status is not the published document")?;
        let state = parsed.sync_status.status.as_str();
        // Invariant #8: report Complete only when qualified_for_authority is true.
        if state == "COMPLETE" && parsed.sync_status.qualified_for_authority {
            if json {
                return tools::json(&document);
            }
            print_status(&parsed, style)?;
            return Ok(Verdict::Done);
        }
        if state == "FAILED" {
            if json {
                tools::json(&document)?;
            } else {
                print_status(&parsed, style)?;
            }
            bail!(
                "Kian inventory sync for environment {} ({}) failed",
                one_line(&parsed.display_name),
                parsed.environment_id
            );
        }
        if last.is_none() {
            let _ = writeln!(
                std::io::stderr().lock(),
                "Waiting for Kian inventory sync on {} ({}s, status: {})...",
                one_line(&parsed.display_name),
                started.elapsed().as_secs(),
                one_line(state)
            );
        }
        last = Some((document, parsed));
        tokio::time::sleep_until((Instant::now() + step).min(deadline).into()).await;
    }
}

/// Exit 2 after the wait expired, with the last document a read returned
/// before the deadline. With none, say so rather than invent a status.
fn report_timeout(
    wait_seconds: u64,
    last: Option<(Value, EnvironmentStatusResponse)>,
    json: bool,
    style: Style,
) -> anyhow::Result<Verdict> {
    let last_status = match &last {
        Some((document, parsed)) => {
            if json {
                tools::json(document)?;
            } else {
                print_status(parsed, style)?;
            }
            format!("last status: {}", one_line(&parsed.sync_status.status))
        }
        None => "no status read finished".to_owned(),
    };
    let _ = writeln!(
        std::io::stderr().lock(),
        "Timed out after {wait_seconds}s waiting for Kian inventory sync ({last_status})."
    );
    Ok(Verdict::NotComplete)
}

async fn fetch_sync_status(
    origin: &Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    env_id: &str,
    command: &str,
) -> anyhow::Result<Value> {
    let (_, answer) = config::organization_request(
        origin.clone(),
        token,
        org,
        "env status",
        "organization",
        &[("env_id", env_id)],
        &[],
        None,
        None,
    )
    .await?;
    answer.map_err(|error| env_read_refusal(error, command))
}

fn env_read_refusal(error: ApiError, command: &str) -> anyhow::Error {
    config::organization_refusal(
        error,
        &format!("`{command}` on the organization"),
        "organization",
        "org:read",
        "proofline login --add-scope org:read",
    )
}

/// Pin the stored sign-in, so every read and the proposal use one grant.
async fn pin_sign_in(
    origin: &Origin,
    token: &mut Option<SecretString>,
    org: &mut Option<Uuid>,
) -> anyhow::Result<()> {
    if token.is_none() {
        let grant = crate::credentials::load_api(origin, None, *org)
            .await
            .map_err(|error| crate::sign_in_for(error, "the proposal", config::PLAN_LOGIN))?
            .credential;
        *token = Some(grant.token);
        *org = Some(grant.organization_id);
    }
    Ok(())
}

/// The repositories `environment_id` binds now, with their stored scopes,
/// read from that one environment's status.
async fn bound_repositories(
    origin: &Origin,
    token: Option<&SecretString>,
    org: Option<Uuid>,
    environment_id: Uuid,
) -> anyhow::Result<Vec<BoundRepo>> {
    let document = fetch_sync_status(
        origin,
        token.cloned(),
        org,
        &environment_id.to_string(),
        "env bind",
    )
    .await?;
    let status: EnvironmentStatusResponse = serde_json::from_value(document)
        .context("the service's environment sync status is not the published document")?;
    if status.environment_id != environment_id {
        bail!(
            "Proofline answered for environment {} instead of {environment_id}",
            status.environment_id
        );
    }
    Ok(status.repositories)
}

/// The stored set, quoted as `expected_repositories`, so the service refuses
/// the update with a conflict when the set changed after it was read instead
/// of replacing a selection nobody saw. Only a service that states
/// `workflow_only` for every repository can be quoted exactly.
fn expected_repositories(stored: &[BoundRepo]) -> Option<Value> {
    stored
        .iter()
        .map(|repo| {
            Some(json!({
                "repository_id": repo.repository_id,
                "github_environment_names": repo.environment_names,
                "participation": repo.participation,
                "workflow_only": repo.workflow_only?,
            }))
        })
        .collect::<Option<Vec<_>>>()
        .map(Value::Array)
}

fn parse_repo_specs(
    repos: &[String],
    code_only: &[String],
    workflow_only: &[String],
) -> anyhow::Result<Vec<RepoSpec>> {
    let mut specs = Vec::with_capacity(repos.len() + code_only.len() + workflow_only.len());
    for value in repos {
        specs.push(parse_repo(value)?);
    }
    for (values, flag, selection) in [
        (code_only, "--code-only", Selection::CodeOnly),
        (workflow_only, "--workflow-only", Selection::WorkflowOnly),
    ] {
        for value in values {
            let repository = value.trim();
            if repository.is_empty() {
                bail!("{flag} value cannot be empty");
            }
            if repository.contains('=') {
                bail!(
                    "{flag} `{}` takes no GitHub Environments; use `--repo REPO=ENVIRONMENT` to select them",
                    one_line(repository)
                );
            }
            specs.push(RepoSpec {
                repository: repository.to_owned(),
                selection: selection.clone(),
            });
        }
    }
    Ok(specs)
}

/// Parse `REPO` or `REPO=ENVIRONMENT,...`. GitHub compares Environment names
/// without regard to case, so a name repeated in another case is refused
/// rather than sent twice.
fn parse_repo(value: &str) -> anyhow::Result<RepoSpec> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        bail!("--repo value cannot be empty");
    }
    let Some((repository, names)) = trimmed.split_once('=') else {
        return Ok(RepoSpec {
            repository: trimmed.to_owned(),
            selection: Selection::Unstated,
        });
    };
    let repository = repository.trim();
    if repository.is_empty() {
        bail!(
            "--repo `{}` names no repository before `=`",
            one_line(trimmed)
        );
    }
    if names.trim().is_empty() {
        bail!(
            "--repo `{}` names no GitHub Environment after `=`",
            one_line(trimmed)
        );
    }
    let mut selected: Vec<String> = Vec::new();
    for name in names.split(',') {
        let name = name.trim();
        if name.is_empty() {
            bail!(
                "--repo `{}` has an empty GitHub Environment name; separate names with single commas",
                one_line(trimmed)
            );
        }
        let folded = name.to_lowercase();
        if selected.iter().any(|seen| seen.to_lowercase() == folded) {
            bail!(
                "--repo `{}` names the GitHub Environment `{}` more than once",
                one_line(trimmed),
                one_line(name)
            );
        }
        selected.push(name.to_owned());
    }
    Ok(RepoSpec {
        repository: repository.to_owned(),
        selection: Selection::Environments(selected),
    })
}

/// Resolve every spec to the `RepositoryScope` the proposal sends. `stored`
/// holds the environment's current repositories on `env bind`, for specs
/// that name no selection. Notes on what a spec without `=` sends go to
/// stderr once every spec has resolved.
async fn repository_scopes(
    origin: &Origin,
    token: &mut Option<SecretString>,
    org: &mut Option<Uuid>,
    specs: &[RepoSpec],
    stored: Option<&[BoundRepo]>,
) -> anyhow::Result<Vec<Value>> {
    let mut scopes = Vec::with_capacity(specs.len());
    let mut seen: Vec<(Uuid, &str)> = Vec::with_capacity(specs.len());
    let mut notes = Vec::new();
    for spec in specs {
        let repository_id = if let Ok(id) = Uuid::parse_str(&spec.repository) {
            id
        } else {
            // Pin the stored sign-in for every page, subsequent path and the proposal.
            pin_sign_in(origin, token, org).await?;
            resolve_repository_path(origin, token.as_ref(), *org, &spec.repository).await?
        };
        if let Some((_, first)) = seen.iter().find(|(id, _)| *id == repository_id) {
            bail!(
                "repository `{}` is passed more than once (also as `{}`); pass each repository once",
                one_line(first),
                one_line(&spec.repository)
            );
        }
        seen.push((repository_id, &spec.repository));
        let bound = stored.and_then(|repos| {
            repos
                .iter()
                .find(|repo| repo.repository_id == repository_id)
        });
        if spec.selection == Selection::Unstated {
            notes.push(bound.map_or_else(
                || {
                    format!(
                        "`{repo}` is declared to deploy without a GitHub Environment; pass `--repo {repo}=ENVIRONMENT[,ENVIRONMENT]` to cover its GitHub Environments, or `--workflow-only {repo}` to state the declaration.",
                        repo = one_line(&spec.repository)
                    )
                },
                |bound| {
                    format!(
                        "Keeping the stored selection of `{}` ({}).",
                        one_line(&spec.repository),
                        participation_summary(bound)
                    )
                },
            ));
        }
        scopes.push(repository_scope(repository_id, &spec.selection, bound));
    }
    let mut err = std::io::stderr().lock();
    for note in notes {
        let _ = writeln!(err, "{note}");
    }
    Ok(scopes)
}

/// The `RepositoryScope` for one repository. An empty `DELIVERY` selection
/// is a configuration gap unless `workflow_only` declares it the answer, so
/// a repository named without `=` and not bound yet keeps the declaration
/// this command has always sent, and a bound one keeps its stored scope.
fn repository_scope(
    repository_id: Uuid,
    selection: &Selection,
    stored: Option<&BoundRepo>,
) -> Value {
    let (names, participation, workflow_only) = match (selection, stored) {
        (Selection::Environments(names), _) => (names.clone(), "DELIVERY", false),
        (Selection::CodeOnly, _) => (Vec::new(), "CODE_ONLY", false),
        (Selection::WorkflowOnly, _) | (Selection::Unstated, None) => {
            (Vec::new(), "DELIVERY", true)
        }
        (Selection::Unstated, Some(bound)) => (
            bound.environment_names.clone(),
            bound.participation.as_str(),
            bound.declared_workflow_only(),
        ),
    };
    json!({
        "repository_id": repository_id,
        "github_environment_names": names,
        "participation": participation,
        "workflow_only": workflow_only,
    })
}

/// How a bound repository takes part in its environment, from the service's
/// own fields: the GitHub Environments it selected, or what an empty
/// selection means. A service that omits `workflow_only` leaves an empty
/// selection unexplained rather than guessed.
fn participation_summary(repo: &BoundRepo) -> String {
    let participation = one_line(&repo.participation);
    if let [names @ .., last] = repo.environment_names.as_slice() {
        let names: Vec<String> = names.iter().map(|name| one_line(name)).collect();
        let last = one_line(last);
        return if names.is_empty() {
            format!("{participation} via {last}")
        } else {
            format!("{participation} via {} and {last}", names.join(", "))
        };
    }
    match (repo.participation.as_str(), repo.workflow_only) {
        ("DELIVERY", Some(true)) => format!("{participation}, no GitHub Environment"),
        ("DELIVERY", Some(false)) => format!("{participation}, no GitHub Environment selected"),
        _ => participation,
    }
}

async fn resolve_repository_path(
    origin: &Origin,
    token: Option<&SecretString>,
    org: Option<Uuid>,
    path: &str,
) -> anyhow::Result<Uuid> {
    // Each search page scans up to 100 repositories, even when it returns no rows.
    const MAX_PAGES: usize = 100;
    let mut cursor: Option<String> = None;
    let mut matched = None;
    for _ in 0..MAX_PAGES {
        let mut query = vec![("search", path), ("limit", "100")];
        if let Some(value) = cursor.as_deref() {
            query.push(("cursor", value));
        }
        let document = config::organization_document(
            origin.clone(),
            token.cloned(),
            org,
            "repos list",
            "organization",
            &[],
            &query,
            None,
        )
        .await?;
        let page: RepoPage = serde_json::from_value(document)
            .context("the service's repository list is not the published document")?;
        for row in page.items {
            if !row.full_name.eq_ignore_ascii_case(path) {
                continue;
            }
            if matched.is_some() {
                bail!(
                    "multiple repositories match `{}`; pass the repository UUID instead",
                    one_line(path)
                );
            }
            matched = Some(row.repository_id);
        }
        let Some(next) = page.next_cursor else {
            return matched.with_context(|| format!(
                "no linked repository named `{}` was found in the organization; run `proofline repos list` to inspect visible repositories",
                one_line(path)
            ));
        };
        if next.trim().is_empty() || cursor.as_ref() == Some(&next) {
            break;
        }
        cursor = Some(next);
    }
    bail!(
        "repository search for `{}` is incomplete; pass the repository UUID instead",
        one_line(path)
    )
}

fn parse_connection_scopes(specs: &[String], default_region: &str) -> anyhow::Result<Vec<Value>> {
    let default_region = default_region.trim();
    if default_region.is_empty() {
        bail!("--region cannot be empty");
    }
    let mut scopes = Vec::with_capacity(specs.len());
    for spec in specs {
        let trimmed = spec.trim();
        let (id_part, region) = match trimmed.split_once(':') {
            Some((id, reg)) if !reg.trim().is_empty() => (id.trim(), reg.trim()),
            Some(_) => bail!(
                "--connection `{}` is missing a region after `:`",
                one_line(trimmed)
            ),
            None => (trimmed, default_region),
        };
        let connection_id = Uuid::parse_str(id_part).with_context(|| {
            format!(
                "--connection `{}` must be a connection UUID (or `UUID:REGION`)",
                one_line(trimmed)
            )
        })?;
        scopes.push(json!({
            "aws_connection_id": connection_id,
            "region": region,
        }));
    }
    Ok(scopes)
}

fn slugify_external_key(name: &str) -> anyhow::Result<String> {
    let mut slug = String::new();
    let mut previous_dash = false;
    for ch in name.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            slug.push(lower);
            previous_dash = false;
        } else if !slug.is_empty() && !previous_dash {
            slug.push('-');
            previous_dash = true;
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    let truncated: String = slug.chars().take(54).collect();
    let trimmed = truncated.trim_end_matches('-');
    validate_external_key(trimmed)
}

fn validate_external_key(key: &str) -> anyhow::Result<String> {
    let valid_len = (2..=54).contains(&key.len());
    let valid_start = key
        .chars()
        .next()
        .is_some_and(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit());
    let valid_chars = key
        .chars()
        .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-');
    if !valid_len || !valid_start || !valid_chars {
        bail!(
            "environment key `{}` must be 2–54 lowercase letters, digits, or hyphens starting with a letter or digit; pass `--key` explicitly",
            one_line(key)
        );
    }
    Ok(key.to_owned())
}

fn format_sync_summary(sync: &SyncStatus) -> String {
    let status = one_line(&sync.status);
    if status == "COMPLETE" && !sync.qualified_for_authority {
        return "PENDING_AUTHORITY".to_owned();
    }
    if let Some(count) = sync.resource_count {
        format!("{status} ({count} resources)")
    } else {
        status
    }
}

fn environment_table(rows: &[EnvironmentItem], style: Style) -> Vec<String> {
    if rows.is_empty() {
        return vec!["No environments are visible to this caller.".to_owned()];
    }
    let cells: Vec<[String; 6]> = rows
        .iter()
        .map(|row| {
            let clouds = if row.cloud_connections.is_empty() {
                "-".to_owned()
            } else {
                row.cloud_connections
                    .iter()
                    .map(|c| format!("{}:{}", one_line(&c.provider), one_line(&c.account_id)))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let repos = if row.repositories.is_empty() {
                "-".to_owned()
            } else {
                row.repositories
                    .iter()
                    .map(|r| format!("{}/{}", one_line(&r.provider_host), one_line(&r.full_name)))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            [
                one_line(&row.display_name),
                one_line(&row.external_key),
                clouds,
                repos,
                format_sync_summary(&row.sync_status),
                row.environment_id.to_string(),
            ]
        })
        .collect();
    let header = [
        "ENVIRONMENT",
        "KEY",
        "CLOUDS",
        "REPOSITORIES",
        "KIAN SYNC",
        "ID",
    ];
    let widths: [usize; 5] = std::array::from_fn(|column| {
        cells
            .iter()
            .map(|row| row[column].chars().count())
            .chain([header[column].len()])
            .max()
            .unwrap_or_default()
    });
    let line = |cols: [&str; 6], styles: [Option<Sgr>; 6]| {
        let padded: Vec<String> = cols
            .iter()
            .zip(widths.into_iter().chain([0]))
            .zip(styles)
            .map(|((cell, width), sgr)| format!("{:<width$}", style.paint_if(sgr, cell)))
            .collect();
        padded.join("  ")
    };
    let mut out = vec![style.paint(Sgr::Bold, &line(header, [None; 6])).to_string()];
    for (row, cols) in rows.iter().zip(&cells) {
        let sync_style = match (
            row.sync_status.status.as_str(),
            row.sync_status.qualified_for_authority,
        ) {
            ("COMPLETE", true) => Some(Sgr::Green),
            ("FAILED" | "RUNNING" | "COMPLETE", _) => Some(Sgr::Yellow),
            _ => Some(Sgr::Dim),
        };
        out.push(line(
            cols.each_ref().map(String::as_str),
            [None, None, None, None, sync_style, None],
        ));
    }
    out
}

fn print_status(status: &EnvironmentStatusResponse, style: Style) -> anyhow::Result<()> {
    let mut out = std::io::stdout().lock();
    writeln!(
        out,
        "Environment {} ({}) [{}]",
        one_line(&status.display_name),
        one_line(&status.external_key),
        status.environment_id
    )?;
    let summary = format_sync_summary(&status.sync_status);
    let sync_sgr = match (
        status.sync_status.status.as_str(),
        status.sync_status.qualified_for_authority,
    ) {
        ("COMPLETE", true) => Some(Sgr::Green),
        ("FAILED" | "RUNNING" | "COMPLETE", _) => Some(Sgr::Yellow),
        _ => Some(Sgr::Dim),
    };
    writeln!(out, "  Kian sync: {}", style.paint_if(sync_sgr, &summary))?;
    if let Some(synced_at) = &status.sync_status.synced_at {
        writeln!(out, "  Synced at: {}", one_line(synced_at))?;
    }
    if let Some(outcome) = &status.sync_status.outcome {
        writeln!(out, "  Outcome: {}", one_line(outcome))?;
    }
    if !status.cloud_connections.is_empty() {
        writeln!(out, "  Cloud connections:")?;
        for conn in &status.cloud_connections {
            let label = conn
                .display_name
                .as_deref()
                .map_or_else(|| one_line(&conn.account_id), one_line);
            writeln!(
                out,
                "    - {} {} ({}, {}) [{}]",
                one_line(&conn.provider),
                label,
                one_line(&conn.account_id),
                one_line(&conn.status),
                conn.id
            )?;
        }
    }
    if !status.repositories.is_empty() {
        writeln!(out, "  Repositories:")?;
        for repo in &status.repositories {
            writeln!(
                out,
                "    - {} ({}/{}, {}) [{}]",
                one_line(&repo.full_name),
                one_line(&repo.provider),
                one_line(&repo.provider_host),
                participation_summary(repo),
                repo.repository_id
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugifies_display_names_into_valid_external_keys() {
        assert_eq!(
            slugify_external_key("Production US").unwrap(),
            "production-us"
        );
        assert_eq!(
            slugify_external_key("  Prod_01 / EU  ").unwrap(),
            "prod-01-eu"
        );
        assert!(slugify_external_key("x").is_err());
        assert!(validate_external_key("-bad").is_err());
        assert!(validate_external_key("BadKey").is_err());
    }

    #[test]
    fn parses_connection_scopes_with_default_and_explicit_regions() {
        let id = Uuid::nil();
        let scopes =
            parse_connection_scopes(&[id.to_string(), format!("{id}:eu-west-1")], "us-west-2")
                .unwrap();
        assert_eq!(
            scopes,
            vec![
                json!({"aws_connection_id": id, "region": "us-west-2"}),
                json!({"aws_connection_id": id, "region": "eu-west-1"}),
            ]
        );
        assert!(parse_connection_scopes(&["not-a-uuid".to_owned()], "us-east-1").is_err());
        assert!(parse_connection_scopes(&[format!("{id}:")], "us-east-1").is_err());
    }

    #[test]
    fn unqualified_complete_is_never_reported_as_complete() {
        let unqualified = SyncStatus {
            status: "COMPLETE".to_owned(),
            qualified_for_authority: false,
            resource_count: Some(12),
            synced_at: None,
            outcome: Some("COMPLETE".to_owned()),
        };
        assert_eq!(format_sync_summary(&unqualified), "PENDING_AUTHORITY");

        let qualified = SyncStatus {
            qualified_for_authority: true,
            ..unqualified
        };
        assert_eq!(format_sync_summary(&qualified), "COMPLETE (12 resources)");
    }

    fn bound(participation: &str, names: &[&str], workflow_only: Option<bool>) -> BoundRepo {
        BoundRepo {
            repository_id: Uuid::nil(),
            full_name: "acme/api".to_owned(),
            provider: "github".to_owned(),
            provider_host: "github.com".to_owned(),
            participation: participation.to_owned(),
            environment_names: names.iter().map(|name| (*name).to_owned()).collect(),
            workflow_only,
        }
    }

    fn scope(names: &[&str], participation: &str, workflow_only: bool) -> Value {
        json!({
            "repository_id": Uuid::nil(),
            "github_environment_names": names,
            "participation": participation,
            "workflow_only": workflow_only,
        })
    }

    fn environments(names: &[&str]) -> Selection {
        Selection::Environments(names.iter().map(|name| (*name).to_owned()).collect())
    }

    fn owned(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn parses_repositories_with_and_without_github_environments() {
        assert_eq!(
            parse_repo(" acme/api ").unwrap(),
            RepoSpec {
                repository: "acme/api".to_owned(),
                selection: Selection::Unstated,
            }
        );
        assert_eq!(
            parse_repo("acme/api = production , staging").unwrap(),
            RepoSpec {
                repository: "acme/api".to_owned(),
                selection: environments(&["production", "staging"]),
            }
        );
        // Only commas separate names; a name keeps its inner spaces.
        assert_eq!(
            parse_repo("group/team/api=Production EU")
                .unwrap()
                .selection,
            environments(&["Production EU"])
        );
        let id = Uuid::nil().to_string();
        assert_eq!(
            parse_repo(&format!("{id}=production")).unwrap().repository,
            id
        );
        for (value, message) in [
            ("  ", "cannot be empty"),
            ("=production", "names no repository before `=`"),
            ("acme/api= ", "names no GitHub Environment after `=`"),
            ("acme/api=production,", "empty GitHub Environment name"),
            (
                "acme/api=production,,staging",
                "empty GitHub Environment name",
            ),
            // GitHub compares Environment names without regard to case.
            (
                "acme/api=production,Production",
                "`Production` more than once",
            ),
            ("acme/api=Ünit,ünit", "`ünit` more than once"),
        ] {
            let error = parse_repo(value).unwrap_err().to_string();
            assert!(error.contains(message), "{value}: {error}");
        }
    }

    #[test]
    fn code_only_and_workflow_only_repositories_select_no_github_environment() {
        let specs = parse_repo_specs(
            &owned(&["acme/api=production"]),
            &owned(&[" acme/docs "]),
            &owned(&["acme/worker"]),
        )
        .unwrap();
        assert_eq!(
            specs,
            [
                RepoSpec {
                    repository: "acme/api".to_owned(),
                    selection: environments(&["production"]),
                },
                RepoSpec {
                    repository: "acme/docs".to_owned(),
                    selection: Selection::CodeOnly,
                },
                RepoSpec {
                    repository: "acme/worker".to_owned(),
                    selection: Selection::WorkflowOnly,
                },
            ]
        );
        for (code_only, workflow_only, message) in [
            (
                &["acme/docs=production"][..],
                &[][..],
                "--code-only `acme/docs=production` takes no GitHub Environments",
            ),
            (
                &[],
                &["acme/worker=production"],
                "--workflow-only `acme/worker=production` takes no GitHub Environments",
            ),
            (&[" "], &[], "--code-only value cannot be empty"),
            (&[], &[""], "--workflow-only value cannot be empty"),
        ] {
            let error =
                parse_repo_specs(&[], &owned(code_only), &owned(workflow_only)).unwrap_err();
            assert!(error.to_string().contains(message), "{error}");
        }
    }

    #[test]
    fn each_selection_sends_the_scope_the_contract_defines() {
        let id = Uuid::nil();
        assert_eq!(
            repository_scope(id, &environments(&["production", "staging"]), None),
            scope(&["production", "staging"], "DELIVERY", false)
        );
        assert_eq!(
            repository_scope(id, &Selection::CodeOnly, None),
            scope(&[], "CODE_ONLY", false)
        );
        assert_eq!(
            repository_scope(id, &Selection::WorkflowOnly, None),
            scope(&[], "DELIVERY", true)
        );
        // A repository the environment does not bind yet gets the declaration
        // earlier releases sent for every repository.
        assert_eq!(
            repository_scope(id, &Selection::Unstated, None),
            scope(&[], "DELIVERY", true)
        );
        // A selection on the command line replaces the stored one.
        let stored = bound("DELIVERY", &["production"], Some(false));
        for (selection, expected) in [
            (
                environments(&["staging"]),
                scope(&["staging"], "DELIVERY", false),
            ),
            (Selection::WorkflowOnly, scope(&[], "DELIVERY", true)),
            (Selection::CodeOnly, scope(&[], "CODE_ONLY", false)),
        ] {
            assert_eq!(
                repository_scope(id, &selection, Some(&stored)),
                expected,
                "{selection:?}"
            );
        }
    }

    #[test]
    fn a_repository_named_without_a_selection_keeps_its_stored_scope() {
        for (stored, expected) in [
            (
                bound("DELIVERY", &["production", "staging"], Some(false)),
                scope(&["production", "staging"], "DELIVERY", false),
            ),
            // An open gap stays open for the administrator to close.
            (
                bound("DELIVERY", &[], Some(false)),
                scope(&[], "DELIVERY", false),
            ),
            (
                bound("DELIVERY", &[], Some(true)),
                scope(&[], "DELIVERY", true),
            ),
            (
                bound("CODE_ONLY", &[], Some(false)),
                scope(&[], "CODE_ONLY", false),
            ),
            // A service that omits `workflow_only`: a selection implies false,
            // and an empty DELIVERY selection keeps what earlier releases sent.
            (
                bound("DELIVERY", &["production"], None),
                scope(&["production"], "DELIVERY", false),
            ),
            (bound("DELIVERY", &[], None), scope(&[], "DELIVERY", true)),
            (
                bound("CODE_ONLY", &[], None),
                scope(&[], "CODE_ONLY", false),
            ),
        ] {
            assert_eq!(
                repository_scope(Uuid::nil(), &Selection::Unstated, Some(&stored)),
                expected,
                "{stored:?}"
            );
        }
    }

    #[test]
    fn the_stored_set_is_quoted_exactly_or_not_at_all() {
        let mut stored = vec![
            bound("DELIVERY", &["production"], Some(false)),
            bound("CODE_ONLY", &[], Some(false)),
        ];
        assert_eq!(
            expected_repositories(&stored),
            Some(json!([
                scope(&["production"], "DELIVERY", false),
                scope(&[], "CODE_ONLY", false),
            ]))
        );
        assert_eq!(expected_repositories(&[]), Some(json!([])));
        // A guessed `workflow_only` could turn the stale-read guard into a
        // spurious conflict, so a service that omits it gets no guard.
        stored.push(bound("DELIVERY", &[], None));
        assert_eq!(expected_repositories(&stored), None);
    }

    #[test]
    fn participation_names_the_selection_or_what_an_empty_one_means() {
        for (repo, expected) in [
            (
                bound("DELIVERY", &["production", "staging", "qa"], Some(false)),
                "DELIVERY via production, staging and qa",
            ),
            (
                bound("DELIVERY", &["production"], Some(false)),
                "DELIVERY via production",
            ),
            (
                bound("DELIVERY", &[], Some(true)),
                "DELIVERY, no GitHub Environment",
            ),
            (
                bound("DELIVERY", &[], Some(false)),
                "DELIVERY, no GitHub Environment selected",
            ),
            // Without `workflow_only` an empty selection is not explained.
            (bound("DELIVERY", &[], None), "DELIVERY"),
            (bound("CODE_ONLY", &[], Some(false)), "CODE_ONLY"),
            // Server text never reaches the terminal as a control sequence.
            (
                bound("DELIVERY", &["prod\u{1b}[2J"], Some(false)),
                "DELIVERY via prod\u{FFFD}[2J",
            ),
        ] {
            assert_eq!(participation_summary(&repo), expected, "{repo:?}");
        }
    }
}
