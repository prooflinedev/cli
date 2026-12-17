//! Native operations on the existing token API.
use std::io::{IsTerminal as _, Write as _};

use anyhow::{Context as _, bail};
use clap::{Args, Subcommand, ValueEnum};
use uuid::Uuid;

use crate::{
    OutputArgs, OutputFormat, RepositoryArgs, Verdict,
    api::{Api, ApiError},
    say, show,
};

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
    writeln!(std::io::stdout().lock(), "{}", pretty(value)?)?;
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

/// `value` as indented JSON to print or save, with the terminal controls its
/// strings hold escaped (see [`crate::text::json_safe`]).
pub(crate) fn pretty(value: &impl serde::Serialize) -> serde_json::Result<String> {
    serde_json::to_string_pretty(value).map(|json| crate::text::json_safe(&json))
}

/// As [`pretty`], on one line.
pub(crate) fn compact(value: &impl serde::Serialize) -> serde_json::Result<String> {
    serde_json::to_string(value).map(|json| crate::text::json_safe(&json))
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
    let (command, method) = args.binding();
    let route = crate::config::bound_route(
        command,
        "organization",
        method,
        &[("org_id", &api.organization_id().to_string())],
    )?;
    let reply = if args.list {
        api.rechecks(&route, subject, args.id).await
    } else {
        api.recheck(&route, subject, args.id, args.commit_sha.as_deref())
            .await
    };
    let document = reply.map_err(|error| recheck_error(error, subject, args.id))?;
    if prints_json(args.json, std::io::stdout().is_terminal()) {
        return json(&document);
    }
    let lines = if args.list {
        crate::render::rechecks(
            &document,
            subject,
            args.id,
            |id| api.review_url(id),
            |id| api.investigation_url(id),
            style,
        )?
    } else {
        crate::render::recheck(
            &document,
            subject,
            |id| api.review_url(id),
            |id| api.investigation_url(id),
            style,
        )?
    };
    let mut out = std::io::stdout().lock();
    for line in lines {
        writeln!(out, "{line}")?;
    }
    Ok(Verdict::Done)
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
    use super::prints_json;

    #[test]
    fn json_on_request_or_when_stdout_is_not_a_terminal() {
        assert!(!prints_json(false, true));
        assert!(prints_json(true, true));
        assert!(prints_json(false, false));
        assert!(prints_json(true, false));
    }
}
