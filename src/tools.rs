//! Native operations on the existing token API.
use std::io::{IsTerminal as _, Write as _};
use std::time::Duration;

use anyhow::{Context as _, bail};
use clap::{Args, Subcommand, ValueEnum};
use uuid::Uuid;

use crate::{
    OutputArgs, OutputFormat, RepositoryArgs, Verdict,
    api::{Api, ApiError},
    progress, say, show,
};

const MAX_TRANSIENT_POLL_RETRIES: u32 = 5;

#[derive(Debug, Args)]
pub(crate) struct RerunArgs {
    review_id: Uuid,
    /// Return the new review acknowledgment without polling.
    #[arg(long)]
    no_wait: bool,
    #[command(flatten)]
    output: OutputArgs,
}

/// What `proofline recheck` checks again. Evidence is re-checked from the
/// console: an API token does not reach it.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum RecheckSubject {
    /// A finding of a pull request review, by finding ID.
    Finding,
    /// A fix pull request Proofline opened, by fix application ID.
    Fix,
}

impl RecheckSubject {
    const fn name(self) -> &'static str {
        match self {
            Self::Finding => "finding",
            Self::Fix => "fix",
        }
    }
}

#[derive(Debug, Args)]
pub(crate) struct RecheckArgs {
    subject: RecheckSubject,
    id: Uuid,
    /// The full commit to re-check: required for a finding, and for a fix the
    /// pull request head you expect.
    #[arg(long = "commit", conflicts_with = "list")]
    commit_sha: Option<String>,
    /// List the subject's re-checks, newest first, instead of asking for one.
    #[arg(long)]
    list: bool,
    /// Poll until the re-check settles, for at most this many seconds
    /// (defaults to 300 when passed without a value). Always completes the
    /// initial request and at least one follow-up read before timing out.
    #[arg(
        long,
        value_name = "SECONDS",
        num_args = 0..=1,
        default_missing_value = "300",
        value_parser = clap::value_parser!(u64).range(1..=86_400),
        conflicts_with = "list"
    )]
    wait: Option<u64>,
    /// Print the JSON document instead of the summary. Output that is not a
    /// terminal is always JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct HistoryArgs {
    /// Pull request number.
    #[arg(long)]
    pub pr: u64,
    #[command(flatten)]
    pub repository: RepositoryArgs,
    /// Continue from the `More: --cursor` value, or the `next_cursor`, an
    /// earlier page of the same pull request's history returned.
    #[arg(long)]
    pub cursor: Option<String>,
    /// Print the JSON document instead of the table. Output that is not a
    /// terminal is always JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Dataset {
    Reviews,
    #[value(name = "finding_outcomes")]
    FindingOutcomes,
    #[value(name = "finding_validations")]
    FindingValidations,
    Spend,
    Findings,
}

impl Dataset {
    const fn name(self) -> &'static str {
        match self {
            Self::Reviews => "reviews",
            Self::FindingOutcomes => "finding_outcomes",
            Self::FindingValidations => "finding_validations",
            Self::Spend => "spend",
            Self::Findings => "findings",
        }
    }
}

/// Version 2 of the finding datasets adds code-lane rows. Version 1 stays
/// accepted from servers that have not moved to version 2.
const fn versions(dataset: Dataset) -> &'static [&'static str] {
    match dataset {
        Dataset::Findings | Dataset::FindingValidations => &["1", "2"],
        Dataset::Reviews | Dataset::FindingOutcomes | Dataset::Spend => &["1"],
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Format {
    Csv,
    Ndjson,
}

#[derive(Debug, Args)]
pub(crate) struct ExportArgs {
    #[arg(value_enum)]
    dataset: Dataset,
    /// Inclusive RFC3339 start of a window of at most 31 days.
    #[arg(long)]
    from: String,
    /// Exclusive RFC3339 end of the window.
    #[arg(long)]
    to: String,
    /// Output format of the page.
    #[arg(long, value_enum, default_value = "ndjson")]
    format: Format,
    /// Opaque continuation from the preceding page; keep the same filters.
    #[arg(long)]
    cursor: Option<String>,
    /// Grouping for `finding_outcomes` only.
    #[arg(long)]
    group_by: Option<String>,
}

pub(crate) fn json(value: &serde_json::Value) -> anyhow::Result<Verdict> {
    writeln!(
        std::io::stdout().lock(),
        "{}",
        serde_json::to_string_pretty(value)?
    )?;
    Ok(Verdict::Done)
}

/// Whether a read prints its JSON document: when `--json` asks, or when
/// stdout is not a terminal, so pipes, scripts and coding agents keep the
/// document unchanged.
pub(crate) const fn prints_json(json: bool, terminal: bool) -> bool {
    json || !terminal
}

/// Prints a read's document as JSON, or on a terminal as the lines `table`
/// makes of it.
pub(crate) fn read(
    document: &serde_json::Value,
    json_flag: bool,
    table: impl FnOnce(&serde_json::Value) -> anyhow::Result<Vec<String>>,
) -> anyhow::Result<Verdict> {
    if prints_json(json_flag, std::io::stdout().is_terminal()) {
        return json(document);
    }
    let lines = table(document)?;
    let mut out = std::io::stdout().lock();
    for line in lines {
        writeln!(out, "{line}")?;
    }
    Ok(Verdict::Done)
}

pub(crate) async fn rerun(api: &Api, args: &RerunArgs) -> anyhow::Result<Verdict> {
    let reply = api.rerun(args.review_id).await?;
    let id: Uuid = reply
        .get("review_id")
        .and_then(serde_json::Value::as_str)
        .context("the rerun response has no review_id")?
        .parse()?;
    if args.no_wait {
        if args.output.json {
            return json(&reply);
        }
        writeln!(std::io::stdout().lock(), "{}", api.review_url(id))?;
        return Ok(Verdict::Done);
    }
    show(
        api,
        id,
        true,
        &args.output,
        OutputFormat::from_json(args.output.json),
        None,
    )
    .await
}

impl RecheckArgs {
    /// The command and method of this form's generated API v2 binding.
    const fn binding(&self) -> (&'static str, &'static str) {
        if self.list {
            ("recheck --list", "GET")
        } else {
            ("recheck", "POST")
        }
    }

    /// The token scope this form's binding declares.
    pub(crate) fn scope(&self) -> anyhow::Result<String> {
        crate::config::bound_scope(self.binding().0, "organization")
    }
}

/// Prints the re-check's one result, or the subject's re-checks: as JSON
/// with `--json` or off a terminal, otherwise as a summary or a table.
pub(crate) async fn recheck(
    api: &Api,
    args: &RecheckArgs,
    style: crate::style::Style,
) -> anyhow::Result<Verdict> {
    let subject = args.subject.name();
    let org_id = api.organization_id().to_string();
    let (command, method) = args.binding();
    let route =
        crate::config::bound_route(command, "organization", method, &[("org_id", &org_id)])?;
    if args.list {
        let document = api
            .rechecks(&route, subject, args.id)
            .await
            .map_err(|error| recheck_error(error, subject, args.id))?;
        if prints_json(args.json, std::io::stdout().is_terminal()) {
            return json(&document);
        }
        let lines = crate::render::rechecks(
            &document,
            subject,
            args.id,
            |id| api.review_url(id),
            |id| api.investigation_url(id),
            style,
        )?;
        let mut out = std::io::stdout().lock();
        for line in lines {
            writeln!(out, "{line}")?;
        }
        return Ok(Verdict::Done);
    }

    let list_route = match args.wait {
        Some(_) => Some(crate::config::bound_route(
            "recheck --list",
            "organization",
            "GET",
            &[("org_id", &org_id)],
        )?),
        None => None,
    };
    let initial = api
        .recheck(&route, subject, args.id, args.commit_sha.as_deref())
        .await
        .map_err(|error| recheck_error(error, subject, args.id))?;
    let (document, verdict) = match (args.wait, list_route.as_deref()) {
        (Some(wait_seconds), Some(list_route)) => {
            Box::pin(poll_recheck(
                api,
                list_route,
                subject,
                args.id,
                initial,
                wait_seconds,
            ))
            .await?
        }
        _ => (initial, Verdict::Done),
    };
    if prints_json(args.json, std::io::stdout().is_terminal()) {
        json(&document)?;
        return Ok(verdict);
    }
    let lines = crate::render::recheck(
        &document,
        subject,
        |id| api.review_url(id),
        |id| api.investigation_url(id),
        style,
    )?;
    let mut out = std::io::stdout().lock();
    for line in lines {
        writeln!(out, "{line}")?;
    }
    Ok(verdict)
}

#[derive(Debug, PartialEq, Eq)]
struct RecheckRecordId {
    kind: String,
    id: Uuid,
}

fn recheck_outcome(document: &serde_json::Value) -> Option<&str> {
    document.get("outcome").and_then(serde_json::Value::as_str)
}

fn recheck_record_id(document: &serde_json::Value) -> Option<RecheckRecordId> {
    let record = document.get("record")?.as_object()?;
    let kind = record.get("kind")?.as_str()?.to_owned();
    let id: Uuid = record.get("id")?.as_str()?.parse().ok()?;
    Some(RecheckRecordId { kind, id })
}

fn find_matching_recheck(
    list: &serde_json::Value,
    target: &RecheckRecordId,
) -> anyhow::Result<Option<serde_json::Value>> {
    let entries = list
        .get("rechecks")
        .and_then(serde_json::Value::as_array)
        .context("the service's re-check list has no `rechecks` array")?;
    Ok(entries
        .iter()
        .find(|entry| recheck_record_id(entry).as_ref() == Some(target))
        .cloned())
}

fn recheck_short_sha(document: &serde_json::Value) -> String {
    document
        .get("commit_sha")
        .and_then(serde_json::Value::as_str)
        .map_or_else(
            || "unknown".to_owned(),
            |sha| crate::text::one_line(sha).chars().take(12).collect(),
        )
}

fn pending_phase_line(subject: &str, document: &serde_json::Value) -> String {
    let short = recheck_short_sha(document);
    let mut line = format!("Re-check of {subject} at {short} is pending");
    if let Some(started_at) = document
        .get("started_at")
        .and_then(serde_json::Value::as_str)
    {
        let clean = crate::text::one_line(started_at);
        if !clean.is_empty() {
            line.push_str(" — requested ");
            line.push_str(&clean);
        }
    }
    if let Some(reason) = document.get("reason").and_then(serde_json::Value::as_str) {
        let clean = crate::text::one_line(reason);
        if !clean.is_empty() {
            line.push_str(": ");
            line.push_str(&clean);
        }
    }
    line
}

fn say_pending_record_link(api: &Api, record: &RecheckRecordId) {
    // A pending fix re-check's investigation has no result yet, so only a
    // review record gets a console link while waiting.
    if record.kind == "review" {
        say(&format!("Review: {}", api.review_url(record.id)));
    }
}

fn settled_verdict(outcome: Option<&str>, subject: &str, id: Uuid, short: &str) -> Verdict {
    match outcome {
        Some("found" | "not_found" | "not_established") => Verdict::Done,
        other => {
            say(&format!(
                "Re-check of {subject} {id} at {short} returned an unrecognized outcome ({})",
                crate::text::one_line(other.unwrap_or("missing"))
            ));
            Verdict::NotComplete
        }
    }
}

async fn poll_recheck(
    api: &Api,
    list_route: &[String],
    subject: &str,
    id: Uuid,
    initial: serde_json::Value,
    wait_seconds: u64,
) -> anyhow::Result<(serde_json::Value, Verdict)> {
    poll_recheck_with(
        api,
        subject,
        id,
        initial,
        Duration::from_secs(wait_seconds),
        Duration::from_secs(crate::FIRST_POLL_SECONDS),
        Duration::from_secs(crate::LONGEST_POLL_SECONDS),
        || api.rechecks(list_route, subject, id),
    )
    .await
}

async fn poll_recheck_with<F>(
    api: &Api,
    subject: &str,
    id: Uuid,
    initial: serde_json::Value,
    wait_budget: Duration,
    first_delay: Duration,
    max_delay: Duration,
    mut fetch_list: impl FnMut() -> F,
) -> anyhow::Result<(serde_json::Value, Verdict)>
where
    F: Future<Output = Result<serde_json::Value, ApiError>>,
{
    let short = recheck_short_sha(&initial);
    if recheck_outcome(&initial) != Some("pending") {
        let verdict = settled_verdict(recheck_outcome(&initial), subject, id, &short);
        return Ok((initial, verdict));
    }
    let target = recheck_record_id(&initial)
        .context("the pending re-check response has no deciding record to follow")?;
    say_pending_record_link(api, &target);

    let started = tokio::time::Instant::now();
    let deadline = started + wait_budget;
    let wait_seconds = wait_budget.as_secs();
    let mut delay = first_delay;
    let mut last = initial;
    let mut progress: Option<progress::Wait> = None;
    let mut polled = false;
    let mut polls: u32 = 0;
    let mut consecutive_transient: u32 = 0;
    let mut last_transient: Option<String> = None;

    progress::show(&mut progress, pending_phase_line(subject, &last));

    loop {
        if polled && tokio::time::Instant::now() >= deadline {
            break;
        }
        let now = tokio::time::Instant::now();
        let wake = deadline.min(now + delay);
        if let Some(wait) = &progress {
            wait.during(tokio::time::sleep_until(wake)).await;
        } else {
            tokio::time::sleep_until(wake).await;
        }
        delay = delay.saturating_mul(2).min(max_delay);
        if polled && tokio::time::Instant::now() >= deadline {
            break;
        }

        let reply = if polled {
            let reading = tokio::time::timeout_at(deadline, fetch_list());
            let reading = match &progress {
                Some(wait) => wait.during(reading).await,
                None => reading.await,
            };
            let Ok(reply) = reading else {
                break;
            };
            reply
        } else {
            // Guarantee at least one full follow-up GET round-trip under Http's
            // normal timeout even on high-latency links or `--wait 1`.
            let reading = fetch_list();
            let reply = match &progress {
                Some(wait) => wait.during(reading).await,
                None => reading.await,
            };
            polled = true;
            reply
        };
        polls = polls.saturating_add(1);

        match reply {
            Ok(list) => {
                consecutive_transient = 0;
                last_transient = None;
                if let Some(matched) = find_matching_recheck(&list, &target)? {
                    last = matched;
                    if recheck_outcome(&last) != Some("pending") {
                        break;
                    }
                }
                let reason_suffix = last
                    .get("reason")
                    .and_then(serde_json::Value::as_str)
                    .map(|reason| format!(": {}", crate::text::one_line(reason)))
                    .unwrap_or_default();
                progress::show(
                    &mut progress,
                    format!(
                        "Re-check of {subject} at {short} is pending (poll {polls}){reason_suffix}"
                    ),
                );
            }
            Err(error) if error.transient() => {
                consecutive_transient = consecutive_transient.saturating_add(1);
                let detail = crate::text::one_line(&error.to_string());
                progress::show(
                    &mut progress,
                    format!(
                        "Transient error polling re-check (retry {consecutive_transient}/{MAX_TRANSIENT_POLL_RETRIES}): {detail}"
                    ),
                );
                last_transient = Some(detail);
                if consecutive_transient >= MAX_TRANSIENT_POLL_RETRIES {
                    break;
                }
            }
            Err(error) => {
                drop(progress);
                return Err(recheck_poll_error(error, subject, id));
            }
        }
    }

    drop(progress);
    let final_short = recheck_short_sha(&last);
    let verdict = match recheck_outcome(&last) {
        Some("pending") => last_transient.map_or_else(
            || {
                say(&format!(
                    "Re-check of {subject} {id} at {final_short} is still pending after {wait_seconds}s"
                ));
                Verdict::NotComplete
            },
            |reason| {
                say(&format!(
                    "Stopped waiting for re-check of {subject} {id} at {final_short} after {consecutive_transient}/{MAX_TRANSIENT_POLL_RETRIES} consecutive transient errors: {reason}"
                ));
                Verdict::Unavailable
            },
        ),
        other => settled_verdict(other, subject, id, &final_short),
    };
    Ok((last, verdict))
}

/// The server answers 404 for a subject the caller cannot read, whether it is
/// missing or belongs elsewhere: name the subject instead of a bare `not found`.
fn recheck_error(error: ApiError, subject: &str, id: Uuid) -> anyhow::Error {
    match error {
        ApiError::Problem { status: 404, .. } => {
            anyhow::anyhow!("Proofline found no {subject} {id} to re-check")
        }
        error => error.into(),
    }
}

/// Non-transient errors while polling `GET /rechecks`: preserve private-beta
/// refusals without login advice, and add the bound read-scope hint on other
/// 403 refusals since `POST` and `GET` require different scopes.
fn recheck_poll_error(error: ApiError, subject: &str, id: Uuid) -> anyhow::Error {
    if error.is_private_beta_required() {
        return error.into();
    }
    match error {
        ApiError::Problem { status: 403, .. } => {
            let scope = crate::config::bound_scope("recheck --list", "organization")
                .unwrap_or_else(|_| "reviews:read".to_owned());
            crate::hinted(
                error,
                format!("polling the re-check requires `{scope}`"),
                format!("run `proofline login --add-scope {scope}`"),
            )
        }
        other => recheck_error(other, subject, id),
    }
}

pub(crate) async fn export(api: &Api, args: &ExportArgs) -> anyhow::Result<Verdict> {
    if args.group_by.is_some() && !matches!(args.dataset, Dataset::FindingOutcomes) {
        bail!("--group-by is available only for finding_outcomes");
    }
    let (format, accept) = match args.format {
        Format::Csv => ("csv", "text/csv"),
        Format::Ndjson => ("ndjson", "application/x-ndjson"),
    };
    let mut query = vec![
        ("from", args.from.clone()),
        ("to", args.to.clone()),
        ("format", format.to_owned()),
    ];
    if let Some(cursor) = &args.cursor {
        query.push(("cursor", cursor.clone()));
    }
    if let Some(group) = &args.group_by {
        query.push(("group_by", group.clone()));
    }
    let reply = api.export(args.dataset.name(), &query, accept).await?;
    let content_type = reply
        .headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if content_type.split(';').next().map(str::trim) != Some(accept)
        || !reply
            .headers
            .get("x-proofline-export-version")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|version| versions(args.dataset).contains(&version))
    {
        bail!("the server returned an unsupported export format or version");
    }
    let horizon = reply
        .headers
        .get("x-proofline-export-settled-until")
        .context("the export has no settled horizon")?
        .to_str()?;
    let body = std::str::from_utf8(&reply.body).context("the export is not UTF-8")?;
    let stdout = std::io::stdout();
    if stdout.is_terminal() {
        write!(stdout.lock(), "{}", crate::text::terminal_safe(body))?;
    } else {
        stdout.lock().write_all(&reply.body)?;
    }
    say(&format!(
        "settled-until: {}",
        crate::text::terminal_safe(horizon)
    ));
    if let Some(cursor) = reply.headers.get("x-proofline-export-next-cursor") {
        say(&format!(
            "next-cursor: {}",
            crate::text::terminal_safe(cursor.to_str()?)
        ));
    }
    Ok(Verdict::Done)
}

#[derive(Debug, Args)]
pub(crate) struct ListArgs {
    /// Only this repository's reviews: alone, its 20 newest and `truncated`
    /// when more exist; with `--search` or `--cursor`, a page. An unfiltered
    /// page lists the IDs under `filters.repositories`.
    #[arg(long, group = "review_repository")]
    pub repository_id: Option<Uuid>,
    /// Only this repository's 20 newest reviews, by full repository path.
    #[arg(
        long,
        value_name = "OWNER/NAME",
        group = "review_repository",
        conflicts_with_all = ["repository_id", "search", "cursor"]
    )]
    pub repo: Option<String>,
    /// Search text, as the console's Reviews search takes it. A full head
    /// commit SHA returns the latest run at that commit.
    ///
    /// List saved whole-repository reviews you have access to with
    /// `proofline reviews --repository-id UUID --search type:scan`.
    /// Starting a new whole-repository review requires admission to the
    /// Scheduled scans private beta. You can read saved reviews without it.
    #[arg(long)]
    pub search: Option<String>,
    /// If there is another page, repeat the command with `--cursor` and the
    /// value from `More: --cursor CURSOR` in the table or `next_cursor` in
    /// JSON. Keep the same repository and search filters.
    #[arg(long)]
    pub cursor: Option<String>,
    /// Only runs of this pull request in the selected repository: at most the 20
    /// newest, each with its console link, and `truncated` when more match.
    #[arg(long, requires = "review_repository", conflicts_with_all = ["search", "cursor"])]
    pub pr: Option<u64>,
    /// Only reviews of this full commit SHA in the selected repository, bounded as
    /// `--pr` is.
    #[arg(long, requires = "review_repository", conflicts_with_all = ["search", "cursor"])]
    pub head_sha: Option<String>,
    /// Print the JSON document instead of the table. Output that is not a
    /// terminal is always JSON.
    ///
    /// In the table, FINDINGS shows `in report` only when the row records
    /// an audit mode.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub(crate) enum ReviewsCommand {
    /// List up to 20 open GitHub pull requests or GitLab merge requests
    /// eligible for a first review.
    Candidates {
        /// Search by title, path, author login or number.
        #[arg(long)]
        search: Option<String>,
        /// Print the JSON document instead of the table. Output that is not
        /// a terminal is always JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
pub(crate) struct RunArgs {
    /// Pull request number.
    #[arg(long)]
    pub pr: u64,
    /// The pull request's run number, as `proofline history` lists it.
    #[arg(long)]
    pub run: u64,
    #[command(flatten)]
    pub repository: RepositoryArgs,
    /// Print the service's JSON document instead of the summary.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub(crate) enum SessionCommand {
    /// Read the protected prompt and eligible vendor connections before starting.
    Prompt { finding_id: Uuid },
    /// Start once with the digest of the prompt you reviewed. Vendor charges apply.
    Start {
        finding_id: Uuid,
        /// An eligible connection that `proofline session prompt` lists.
        #[arg(long)]
        connection_id: Uuid,
        /// The digest `proofline session prompt` returned with the prompt you
        /// reviewed.
        #[arg(long)]
        prompt_digest: String,
        /// The `credential_generation` that `proofline session prompt` lists on
        /// the chosen connection. A start on a Kian finding or on a connection
        /// with a billing account needs it.
        #[arg(long)]
        credential_generation: Option<Uuid>,
    },
    /// Read the recorded vendor session status.
    Get { session_id: Uuid },
    /// List the finding's recorded sessions, such as after a start whose answer was lost.
    List { finding_id: Uuid },
}

pub(crate) async fn session(api: &Api, command: SessionCommand) -> anyhow::Result<Verdict> {
    let value = match command {
        SessionCommand::Prompt { finding_id } => {
            api.get(api.url_get_agent_session_prompt(&finding_id.to_string()))
                .await?
        }
        SessionCommand::Get { session_id } => {
            api.get(api.url_get_agent_session(&session_id.to_string()))
                .await?
        }
        SessionCommand::List { finding_id } => api.finding_agent_sessions(finding_id).await?,
        SessionCommand::Start {
            finding_id,
            connection_id,
            prompt_digest,
            credential_generation,
        } => {
            let mut body =
                serde_json::json!({"connection_id": connection_id, "prompt_digest": prompt_digest});
            if let Some(generation) = credential_generation {
                body["credential_generation"] = serde_json::json!(generation);
            }
            api.tool_post(api.url_start_agent_session(&finding_id.to_string()), &body)
                .await?
        }
    };
    json(&value)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use clap::Parser as _;
    use secrecy::SecretString;
    use serde_json::{Value, json};
    use uuid::Uuid;

    use super::{
        RecheckArgs, pending_phase_line, poll_recheck_with, prints_json, recheck_poll_error,
    };
    use crate::api::{Api, ApiError, Http};
    use crate::origin::Origin;
    use crate::{Cli, Command, FIRST_POLL_SECONDS, LONGEST_POLL_SECONDS, Verdict, present};

    const ORG: Uuid = Uuid::from_u128(0x0190_f3a0_0000_7000_8000_0000_0000_0001);
    const FINDING: Uuid = Uuid::from_u128(0x0190_f3a0_0000_7000_8000_0000_0000_0010);
    const RECORD_A: Uuid = Uuid::from_u128(0x0190_f3a0_0000_7000_8000_0000_0000_00aa);
    const RECORD_B: Uuid = Uuid::from_u128(0x0190_f3a0_0000_7000_8000_0000_0000_00bb);
    const SHA: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

    fn recheck_doc(outcome: &str, record: Option<(&str, Uuid)>) -> Value {
        json!({
            "subject": "finding",
            "subject_id": FINDING,
            "commit_sha": SHA,
            "outcome": outcome,
            "reason": Value::Null,
            "record": record.map(|(kind, id)| json!({ "kind": kind, "id": id })),
            "started_at": "2026-12-21T18:00:00Z",
        })
    }

    fn parse_recheck(args: &[&str]) -> Result<RecheckArgs, clap::Error> {
        let mut full = vec!["proofline", "recheck"];
        full.extend_from_slice(args);
        match Cli::try_parse_from(full)?.command {
            Command::Recheck(recheck) => Ok(recheck),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    fn test_api() -> Api {
        let origin = Origin::parse("http://127.0.0.1:1").unwrap();
        let http = Http::new(origin).unwrap();
        Api::new(http, SecretString::from("pld_test_token"), ORG)
    }

    fn problem(status: u16, detail: &str) -> ApiError {
        ApiError::Problem {
            origin: "http://127.0.0.1:1".to_owned(),
            status,
            detail: detail.to_owned(),
            code: None,
            problem_type: None,
            configuration: None,
        }
    }

    async fn run_poll(
        initial: Value,
        wait_seconds: u64,
        responses: Vec<Result<Value, ApiError>>,
    ) -> anyhow::Result<(Value, Verdict, usize)> {
        let api = test_api();
        let queue = Arc::new(Mutex::new(VecDeque::from(responses)));
        let hits = Arc::new(AtomicUsize::new(0));
        let (doc, verdict) = poll_recheck_with(
            &api,
            "finding",
            FINDING,
            initial,
            Duration::from_secs(wait_seconds),
            Duration::from_secs(FIRST_POLL_SECONDS),
            Duration::from_secs(LONGEST_POLL_SECONDS),
            || {
                let queue = Arc::clone(&queue);
                let hits = Arc::clone(&hits);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let mut guard = queue.lock().unwrap();
                    if guard.len() > 1 {
                        guard.pop_front().unwrap()
                    } else if let Some(last) = guard.front() {
                        match last {
                            Ok(val) => Ok(val.clone()),
                            Err(ApiError::Problem { status, detail, .. }) => {
                                Err(problem(*status, detail))
                            }
                            Err(other) => panic!("unexpected queued error: {other}"),
                        }
                    } else {
                        Ok(json!({ "rechecks": [] }))
                    }
                }
            },
        )
        .await?;
        Ok((doc, verdict, hits.load(Ordering::SeqCst)))
    }

    #[test]
    fn json_on_request_or_when_stdout_is_not_a_terminal() {
        assert!(!prints_json(false, true));
        assert!(prints_json(true, true));
        assert!(prints_json(false, false));
        assert!(prints_json(true, false));
    }

    #[test]
    fn recheck_wait_parses_default_explicit_bounds_and_list_conflict() {
        let id = FINDING.to_string();
        let default_wait = parse_recheck(&["finding", &id, "--commit", SHA, "--wait"]).unwrap();
        assert_eq!(default_wait.wait, Some(300));

        let explicit = parse_recheck(&["finding", &id, "--commit", SHA, "--wait", "45"]).unwrap();
        assert_eq!(explicit.wait, Some(45));

        assert!(parse_recheck(&["finding", &id, "--commit", SHA, "--wait", "0"]).is_err());
        assert!(parse_recheck(&["finding", &id, "--commit", SHA, "--wait", "86401"]).is_err());
        assert!(parse_recheck(&["finding", &id, "--list", "--wait"]).is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn recheck_wait_short_circuits_settled_post_with_zero_gets() {
        let settled = recheck_doc("not_found", Some(("review", RECORD_A)));
        let (doc, verdict, hits) = run_poll(settled.clone(), 300, vec![]).await.unwrap();
        assert_eq!(verdict, Verdict::Done);
        assert_eq!(doc, settled);
        assert_eq!(hits, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn recheck_wait_polls_with_backoff_and_matches_exact_record_id() {
        let other_settled = recheck_doc("not_found", Some(("review", RECORD_B)));
        let target_pending = recheck_doc("pending", Some(("review", RECORD_A)));
        let target_settled = recheck_doc("not_found", Some(("review", RECORD_A)));

        let started = tokio::time::Instant::now();
        let (doc, verdict, hits) = run_poll(
            target_pending.clone(),
            300,
            vec![
                // Poll 1: another recheck at the same SHA is settled, ours is still pending.
                Ok(json!({ "rechecks": [other_settled.clone(), target_pending] })),
                // Poll 2: our exact record settles.
                Ok(json!({ "rechecks": [other_settled, target_settled.clone()] })),
            ],
        )
        .await
        .unwrap();
        let elapsed = started.elapsed();

        assert_eq!(verdict, Verdict::Done);
        assert_eq!(doc, target_settled);
        assert_eq!(hits, 2);
        // 5s before poll 1 + 10s before poll 2 = 15s.
        assert_eq!(elapsed, Duration::from_secs(15));
    }

    #[tokio::test(start_paused = true)]
    async fn recheck_wait_guarantees_one_get_even_when_wait_is_one_second() {
        let initial = recheck_doc("pending", Some(("review", RECORD_A)));
        let settled = recheck_doc("not_found", Some(("review", RECORD_A)));
        let (doc, verdict, hits) = run_poll(
            initial,
            1,
            vec![Ok(json!({ "rechecks": [settled.clone()] }))],
        )
        .await
        .unwrap();

        assert_eq!(verdict, Verdict::Done);
        assert_eq!(doc, settled);
        assert_eq!(hits, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn recheck_wait_recovers_from_transient_errors_then_exits_4_after_five_consecutive() {
        let initial = recheck_doc("pending", Some(("review", RECORD_A)));
        let settled = recheck_doc("found", Some(("review", RECORD_A)));

        // Recovers after 2 transient 502s.
        let (doc, verdict, hits) = run_poll(
            initial.clone(),
            300,
            vec![
                Err(problem(502, "Bad Gateway")),
                Err(problem(502, "Bad Gateway")),
                Ok(json!({ "rechecks": [settled.clone()] })),
            ],
        )
        .await
        .unwrap();
        assert_eq!(verdict, Verdict::Done);
        assert_eq!(doc, settled);
        assert_eq!(hits, 3);

        // Exits early with Verdict::Unavailable (exit 4) after 5 consecutive 502s.
        let (doc, verdict, hits) =
            run_poll(initial.clone(), 600, vec![Err(problem(502, "Bad Gateway"))])
                .await
                .unwrap();
        assert_eq!(verdict, Verdict::Unavailable);
        assert_eq!(doc, initial);
        assert_eq!(hits, 5);
    }

    #[tokio::test(start_paused = true)]
    async fn recheck_wait_fails_fast_on_403_with_reviews_read_hint() {
        let initial = recheck_doc("pending", Some(("review", RECORD_A)));
        let error = run_poll(
            initial,
            300,
            vec![Err(problem(403, "missing reviews:read"))],
        )
        .await
        .expect_err("403 must fail fast");

        let (_, hint) = present(&error);
        assert_eq!(
            hint.as_deref(),
            Some("run `proofline login --add-scope reviews:read`")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn recheck_wait_times_out_with_not_complete_and_fails_closed_without_record() {
        let initial = recheck_doc("pending", Some(("review", RECORD_A)));
        let (doc, verdict, hits) = run_poll(
            initial.clone(),
            10,
            vec![Ok(json!({ "rechecks": [initial.clone()] }))],
        )
        .await
        .unwrap();
        assert_eq!(verdict, Verdict::NotComplete);
        assert_eq!(doc, initial);
        assert_eq!(hits, 1);

        // Missing record on a pending POST fails closed (no fuzzy fallback).
        let no_record = recheck_doc("pending", None);
        let error = run_poll(no_record, 10, vec![])
            .await
            .expect_err("missing record must fail closed");
        assert!(error.to_string().contains("no deciding record"), "{error}");
    }

    #[tokio::test(start_paused = true)]
    async fn recheck_wait_matches_fix_recheck_by_exact_kind_and_id() {
        let fix_pending = json!({
            "subject": "fix",
            "subject_id": FINDING,
            "commit_sha": SHA,
            "outcome": "pending",
            "reason": Value::Null,
            "record": { "kind": "fix_recheck", "id": RECORD_A },
            "started_at": "2026-12-21T18:00:00Z",
        });
        let wrong_kind_same_id = json!({
            "subject": "fix",
            "subject_id": FINDING,
            "commit_sha": SHA,
            "outcome": "not_found",
            "reason": Value::Null,
            "record": { "kind": "review", "id": RECORD_A },
            "started_at": "2026-12-21T18:00:00Z",
        });
        let fix_settled = json!({
            "subject": "fix",
            "subject_id": FINDING,
            "commit_sha": SHA,
            "outcome": "not_established",
            "reason": "NOT_REVERIFIED_BY_REVIEW",
            "record": { "kind": "fix_recheck", "id": RECORD_A },
            "started_at": "2026-12-21T18:00:00Z",
        });
        let api = test_api();
        let queue = Arc::new(Mutex::new(VecDeque::from([
            Ok(json!({ "rechecks": [wrong_kind_same_id, fix_pending.clone()] })),
            Ok(json!({ "rechecks": [fix_settled.clone()] })),
        ])));
        let hits = Arc::new(AtomicUsize::new(0));
        let (doc, verdict) = poll_recheck_with(
            &api,
            "fix",
            FINDING,
            fix_pending,
            Duration::from_secs(300),
            Duration::from_secs(FIRST_POLL_SECONDS),
            Duration::from_secs(LONGEST_POLL_SECONDS),
            || {
                let queue = Arc::clone(&queue);
                let hits = Arc::clone(&hits);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    queue.lock().unwrap().pop_front().unwrap()
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(verdict, Verdict::Done);
        assert_eq!(doc, fix_settled);
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn recheck_wait_survives_eventual_consistency_lag_and_fails_closed_on_unknown_outcome() {
        let initial = recheck_doc("pending", Some(("review", RECORD_A)));
        let settled = recheck_doc("not_established", Some(("review", RECORD_A)));

        // Eventual-consistency lag: poll 1 has empty list, poll 2 returns settled record.
        let (doc, verdict, hits) = run_poll(
            initial.clone(),
            300,
            vec![
                Ok(json!({ "rechecks": [] })),
                Ok(json!({ "rechecks": [settled.clone()] })),
            ],
        )
        .await
        .unwrap();
        assert_eq!(verdict, Verdict::Done);
        assert_eq!(doc, settled);
        assert_eq!(hits, 2);

        // Unrecognized future outcome fails closed as Verdict::NotComplete (exit 2).
        let unknown = recheck_doc("superseded", Some(("review", RECORD_A)));
        let (doc, verdict, hits) = run_poll(
            initial,
            300,
            vec![Ok(json!({ "rechecks": [unknown.clone()] }))],
        )
        .await
        .unwrap();
        assert_eq!(verdict, Verdict::NotComplete);
        assert_eq!(doc, unknown);
        assert_eq!(hits, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn recheck_wait_cancels_slow_second_get_at_deadline_and_preserves_last() {
        let initial = recheck_doc("pending", Some(("review", RECORD_A)));
        let updated = json!({
            "subject": "finding",
            "subject_id": FINDING,
            "commit_sha": SHA,
            "outcome": "pending",
            "reason": "still running",
            "record": { "kind": "review", "id": RECORD_A },
            "started_at": "2026-12-21T18:00:00Z",
        });
        let updated_for_poll = updated.clone();
        let api = test_api();
        let hits = Arc::new(AtomicUsize::new(0));
        let (doc, verdict) = poll_recheck_with(
            &api,
            "finding",
            FINDING,
            initial,
            Duration::from_secs(16),
            Duration::from_secs(FIRST_POLL_SECONDS),
            Duration::from_secs(LONGEST_POLL_SECONDS),
            || {
                let hits = Arc::clone(&hits);
                let updated = updated_for_poll.clone();
                async move {
                    let call = hits.fetch_add(1, Ordering::SeqCst);
                    if call == 0 {
                        // Poll 1 at t=5s returns updated pending doc.
                        Ok(json!({ "rechecks": [updated] }))
                    } else {
                        // Poll 2 at t=15s hangs past the 16s deadline and is cancelled.
                        tokio::time::sleep(Duration::from_secs(30)).await;
                        Ok(json!({ "rechecks": [] }))
                    }
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(verdict, Verdict::NotComplete);
        assert_eq!(doc, updated);
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn recheck_poll_error_preserves_private_beta_refusal_and_formats_404() {
        let beta = ApiError::Problem {
            origin: "http://127.0.0.1:1".to_owned(),
            status: 403,
            detail: "Fixes are in private beta.".to_owned(),
            code: Some("private_beta_required".to_owned()),
            problem_type: None,
            configuration: None,
        };
        let err = recheck_poll_error(beta, "finding", FINDING);
        let (what, hint) = present(&err);
        assert!(what.contains("Private beta"), "{what}");
        assert_eq!(hint, None);

        let missing = problem(404, "not found");
        let err = recheck_poll_error(missing, "fix", FINDING);
        assert_eq!(
            present(&err).0,
            format!("Proofline found no fix {FINDING} to re-check")
        );
    }

    #[test]
    fn pending_phase_line_strips_ansi_bidi_and_control_characters() {
        let dirty = json!({
            "commit_sha": "4b825dc642cb\x1b[2J\n",
            "started_at": "2026-12-21\r\n\x1b[31mT18:00:00Z",
            "reason": "evil\u{202E}bidi\nnext",
        });
        let line = pending_phase_line("finding", &dirty);
        assert!(!line.contains(['\r', '\n', '\x1b', '\u{202E}']), "{line:?}");
        assert!(line.contains("requested 2026-12-21"), "{line:?}");
        assert!(line.contains("evil"), "{line:?}");
    }
}
