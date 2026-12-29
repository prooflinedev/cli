//! Manage Kian environments: list, propose creation or bindings, and poll Kian
//! inventory sync status through the public API.

use std::io::Write as _;
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail};
use clap::Subcommand;
use secrecy::SecretString;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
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
    /// Needs an `org:configure` grant (and `org:read` when resolving `--repo`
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
        /// or repository UUID to bind to the environment. Repeat for multiple
        /// repositories.
        #[arg(long = "repo", value_name = "OWNER/REPO|UUID")]
        repos: Vec<String>,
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
    /// Needs an `org:configure` grant (and `org:read` when resolving `--repo`
    /// names). Proposes `environment.update` and prints the administrator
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
        /// or repository UUID to bind. Repeat to supply all bound repositories.
        #[arg(long = "repo", value_name = "OWNER/REPO|UUID")]
        repos: Vec<String>,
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
    /// The latest receipt can predate a change you just applied. With
    /// `--synced-after`, the wait ignores receipts that are not after that
    /// time, whether `COMPLETE` or `FAILED`.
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
        /// Count only a sync receipt recorded after this RFC 3339 time, such
        /// as the end of a `terraform apply`. A receipt that is older, from
        /// the same second, or without a time does not end the wait. Requires
        /// `--wait`.
        #[arg(long, value_name = "TIME", requires = "wait", value_parser = rfc3339)]
        synced_after: Option<OffsetDateTime>,
        /// Print the service's JSON status document instead of the summary.
        #[arg(long)]
        json: bool,
    },
}

fn rfc3339(text: &str) -> Result<OffsetDateTime, String> {
    OffsetDateTime::parse(text, &Rfc3339)
        .map_err(|_| "expected an RFC 3339 time, such as 2026-12-29T10:00:00Z".to_owned())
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
                repos,
                idempotency_key,
                json,
            )
            .await
        }
        Command::Bind {
            environment_id,
            repos,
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
                repos,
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
            synced_after,
            json,
        } => {
            status(
                origin,
                token,
                org,
                environment_id,
                wait,
                interval,
                synced_after,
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
    repos: Vec<String>,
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
    let repositories = resolve_repositories(&origin, &mut token, &mut org, &repos).await?;
    let aws_connections = parse_connection_scopes(&cloud_connections, &region)?;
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
    repos: Vec<String>,
    cloud_connections: Vec<String>,
    region: String,
    idempotency_key: Option<Uuid>,
    json: bool,
) -> anyhow::Result<Verdict> {
    if repos.is_empty() && cloud_connections.is_empty() {
        bail!("pass at least one --repo or --connection to bind to the environment");
    }
    let mut input = Map::new();
    if !repos.is_empty() {
        let resolved = resolve_repositories(&origin, &mut token, &mut org, &repos).await?;
        input.insert("repositories".to_owned(), Value::Array(resolved));
    }
    if !cloud_connections.is_empty() {
        let scopes = parse_connection_scopes(&cloud_connections, &region)?;
        input.insert("aws_connections".to_owned(), Value::Array(scopes));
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

/// What the latest receipt establishes about the sync the caller asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Receipt {
    Qualified,
    Failed,
    /// Unfinished, unqualified, or not known to be after `--synced-after`.
    Pending,
}

fn judge(sync: &SyncStatus, after: Option<OffsetDateTime>) -> anyhow::Result<Receipt> {
    if let Some(after) = after {
        let Some(synced_at) = sync.synced_at.as_deref() else {
            return Ok(Receipt::Pending);
        };
        let Ok(recorded) = OffsetDateTime::parse(synced_at, &Rfc3339) else {
            bail!(
                "the service's sync time `{}` is not an RFC 3339 time",
                one_line(synced_at)
            );
        };
        // `date` and most tools drop the fraction of a second from TIME, so a
        // receipt from that same second may still be the older one.
        if recorded.truncate_to_second() <= after {
            return Ok(Receipt::Pending);
        }
    }
    Ok(match sync.status.as_str() {
        // Invariant #8: report Complete only when qualified_for_authority is true.
        "COMPLETE" if sync.qualified_for_authority => Receipt::Qualified,
        "FAILED" => Receipt::Failed,
        _ => Receipt::Pending,
    })
}

/// The status a read found, with the receipt's time when `--synced-after`
/// compared it.
fn found(sync: &SyncStatus, after: Option<OffsetDateTime>) -> String {
    if after.is_none() {
        return one_line(&sync.status);
    }
    let status = format_sync_summary(sync);
    sync.synced_at.as_deref().map_or_else(
        || format!("{status}, no sync time"),
        |synced_at| format!("{status}, synced at {}", one_line(synced_at)),
    )
}

/// The sync a wait is for, as its messages name it.
fn awaited(after: Option<OffsetDateTime>) -> String {
    after
        .and_then(|after| after.format(&Rfc3339).ok())
        .map_or_else(
            || "Kian inventory sync".to_owned(),
            |after| format!("a Kian inventory sync recorded after {after}"),
        )
}

async fn status(
    origin: Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    environment_id: Uuid,
    wait: Option<u64>,
    interval: u64,
    synced_after: Option<OffsetDateTime>,
    json: bool,
    style: Style,
) -> anyhow::Result<Verdict> {
    let env_id = environment_id.to_string();
    let Some(wait_seconds) = wait else {
        let document = fetch_sync_status(&origin, token.clone(), org, &env_id).await?;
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
            return report_timeout(wait_seconds, None, synced_after, json, style);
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
            return report_timeout(wait_seconds, last, synced_after, json, style);
        }
        let fetch = fetch_sync_status(&origin, Some(token.clone()), org, &env_id);
        let Ok(document) = tokio::time::timeout_at(deadline.into(), fetch).await else {
            return report_timeout(wait_seconds, last, synced_after, json, style);
        };
        let document = document?;
        let parsed: EnvironmentStatusResponse = serde_json::from_value(document.clone())
            .context("the service's environment sync status is not the published document")?;
        let receipt = judge(&parsed.sync_status, synced_after)?;
        if receipt == Receipt::Qualified {
            if json {
                return tools::json(&document);
            }
            print_status(&parsed, style)?;
            return Ok(Verdict::Done);
        }
        if receipt == Receipt::Failed {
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
                "Waiting for {} on {} ({}s, status: {})...",
                awaited(synced_after),
                one_line(&parsed.display_name),
                started.elapsed().as_secs(),
                found(&parsed.sync_status, synced_after)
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
    synced_after: Option<OffsetDateTime>,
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
            format!("last status: {}", found(&parsed.sync_status, synced_after))
        }
        None => "no status read finished".to_owned(),
    };
    let _ = writeln!(
        std::io::stderr().lock(),
        "Timed out after {wait_seconds}s waiting for {} ({last_status}).",
        awaited(synced_after)
    );
    Ok(Verdict::NotComplete)
}

async fn fetch_sync_status(
    origin: &Origin,
    token: Option<SecretString>,
    org: Option<Uuid>,
    env_id: &str,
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
    answer.map_err(|error| env_read_refusal(error, "env status"))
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

async fn resolve_repositories(
    origin: &Origin,
    token: &mut Option<SecretString>,
    org: &mut Option<Uuid>,
    specs: &[String],
) -> anyhow::Result<Vec<Value>> {
    let mut scopes = Vec::with_capacity(specs.len());
    for spec in specs {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            bail!("--repo value cannot be empty");
        }
        let repository_id = if let Ok(id) = Uuid::parse_str(trimmed) {
            id
        } else {
            // Pin the stored sign-in for every page, subsequent path and the proposal.
            if token.is_none() {
                let grant = crate::credentials::load_api(origin, None, *org)
                    .await
                    .map_err(|error| crate::sign_in_for(error, "the proposal", config::PLAN_LOGIN))?
                    .credential;
                *token = Some(grant.token);
                *org = Some(grant.organization_id);
            }
            resolve_repository_path(origin, token.as_ref(), *org, trimmed).await?
        };
        scopes.push(json!({
            "repository_id": repository_id,
            "github_environment_names": [],
            "participation": "DELIVERY",
            "workflow_only": true,
        }));
    }
    Ok(scopes)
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
                one_line(&repo.participation),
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
    fn only_a_receipt_recorded_after_the_time_ends_a_wait() {
        let after = rfc3339("2026-12-29T10:00:00Z").unwrap();
        let (old, same_second, new) = (
            Some("2026-12-29T09:59:59.999Z"),
            Some("2026-12-29T10:00:00.250Z"),
            Some("2026-12-29T10:00:01Z"),
        );
        for (status, qualified, synced_at, expected) in [
            ("COMPLETE", true, new, Receipt::Qualified),
            ("COMPLETE", true, same_second, Receipt::Pending),
            ("COMPLETE", true, old, Receipt::Pending),
            ("COMPLETE", true, None, Receipt::Pending),
            ("COMPLETE", false, new, Receipt::Pending),
            ("RUNNING", false, new, Receipt::Pending),
            ("FAILED", false, new, Receipt::Failed),
            ("FAILED", false, old, Receipt::Pending),
            // Nothing shows that an undated failure is a later one.
            ("FAILED", false, None, Receipt::Pending),
            // 10:30 and 09:30 in UTC: the schema allows any offset.
            (
                "COMPLETE",
                true,
                Some("2026-12-29T10:30:00+00:00"),
                Receipt::Qualified,
            ),
            (
                "COMPLETE",
                true,
                Some("2026-12-29T11:30:00+02:00"),
                Receipt::Pending,
            ),
        ] {
            let sync = SyncStatus {
                status: status.to_owned(),
                qualified_for_authority: qualified,
                resource_count: None,
                synced_at: synced_at.map(str::to_owned),
                outcome: None,
            };
            assert_eq!(
                judge(&sync, Some(after)).unwrap(),
                expected,
                "{status} {qualified} {synced_at:?}"
            );
        }
    }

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
}
