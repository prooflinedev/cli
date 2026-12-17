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
    /// Follow `next_cursor` until the pull request's history ends and print
    /// every run together. Cannot be combined with `--cursor`.
    #[arg(long, conflicts_with = "cursor")]
    pub all: bool,
    /// Most pages `--all` reads before it stops. The last document keeps
    /// `next_cursor` and sets `truncated` when more remain. Defaults to 50.
    #[arg(
        long,
        requires = "all",
        value_name = "PAGES",
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    pub max_pages: Option<u32>,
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

/// Whether the error is a stdout write to a closed pipe. Only a failure whose
/// root cause is `io::ErrorKind::BrokenPipe` and whose chain carries no API
/// error counts: a network transport failure can also name a broken pipe, and
/// must still fail the command.
pub(crate) fn is_broken_pipe(error: &anyhow::Error) -> bool {
    let root = error
        .root_cause()
        .downcast_ref::<std::io::Error>()
        .is_some_and(|error| error.kind() == std::io::ErrorKind::BrokenPipe);
    root && !error
        .chain()
        .any(|cause| cause.downcast_ref::<ApiError>().is_some())
}

/// Prints a listing's document like [`read`], but ends the command with
/// success when the reader closes its pipe early (`proofline reviews --all |
/// head`). Only listings use this: another command's closed pipe, such as a
/// review whose output is piped after `--fail-on`, is still a failure.
pub(crate) fn read_listing(
    document: &serde_json::Value,
    json_flag: bool,
    table: impl FnOnce(&serde_json::Value) -> anyhow::Result<Vec<String>>,
) -> anyhow::Result<Verdict> {
    match read(document, json_flag, table) {
        Err(error) if is_broken_pipe(&error) => Ok(Verdict::Done),
        other => other,
    }
}

/// Pages `--all` reads before it stops when `--max-pages` does not say.
const DEFAULT_MAX_PAGES: u32 = 50;

/// Follow a listing's `next_cursor` from `first` to its last page, merging
/// every page's `items` into the first page's document. `fetch` sends each
/// later page with the same filters and only a new cursor. `limit` caps the
/// total records. Stopping at `max_pages` or at a page boundary under `limit`
/// keeps the lossless `next_cursor`; trimming a page that overshoots `limit`
/// drops records the cursor would skip, so it names no continuation. Either
/// early stop sets `truncated`, and a completed listing takes its last page's
/// flag instead of the first page's. A repeated cursor fails, because
/// following it would loop forever. An empty page with a cursor continues
/// the listing.
pub(crate) async fn follow<F, Fut>(
    first: serde_json::Value,
    what: &str,
    max_pages: Option<u32>,
    limit: Option<usize>,
    mut fetch: F,
) -> anyhow::Result<serde_json::Value>
where
    F: FnMut(Option<String>) -> Fut,
    Fut: Future<Output = anyhow::Result<serde_json::Value>>,
{
    let max_pages = max_pages.map_or(DEFAULT_MAX_PAGES as usize, |pages| pages as usize);
    let mut document = first;
    let mut items = page_items(&document, what, 1)?.clone();
    let mut stopped_early = false;
    let mut sliced = false;
    let mut seen = std::collections::HashSet::new();
    let mut pages = 1;
    while let Some(cursor) = document
        .get("next_cursor")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
    {
        if limit.is_some_and(|limit| items.len() >= limit) {
            stopped_early = true;
            break;
        }
        if pages >= max_pages {
            stopped_early = true;
            break;
        }
        if !seen.insert(cursor.clone()) {
            bail!(
                "the {what} returned the cursor {} again after page {pages}; following it would never end",
                crate::text::one_line(&cursor)
            );
        }
        pages += 1;
        document = fetch(Some(cursor.clone()))
            .await
            .map_err(|error| page_error(error, pages, &cursor))?;
        items.extend(page_items(&document, what, pages)?.iter().cloned());
    }
    if let Some(limit) = limit.filter(|&limit| items.len() > limit) {
        items.truncate(limit);
        stopped_early = true;
        sliced = true;
    }
    // A completed listing takes the last page's own flag; an early stop cut
    // this result short whatever that page said.
    let truncated = stopped_early || document["truncated"].as_bool().unwrap_or(false);
    // A trimmed page dropped records its cursor would skip, so it names no
    // continuation; a page-boundary stop keeps its lossless one.
    if sliced {
        document["next_cursor"] = serde_json::Value::Null;
    }
    document["items"] = serde_json::Value::Array(items);
    document["truncated"] = serde_json::Value::Bool(truncated);
    Ok(document)
}

fn page_items<'a>(
    document: &'a serde_json::Value,
    what: &str,
    page: usize,
) -> anyhow::Result<&'a Vec<serde_json::Value>> {
    document
        .get("items")
        .and_then(serde_json::Value::as_array)
        .with_context(|| format!("page {page} of the {what} has no items array"))
}

/// `error` names the page that failed and the cursor that resumes from it. A
/// 401 that carries no hint of its own offers a new sign-in.
fn page_error(error: anyhow::Error, page: usize, cursor: &str) -> anyhow::Error {
    let hinted = error
        .chain()
        .any(|cause| cause.downcast_ref::<crate::Hinted>().is_some());
    let unauthorized = error
        .chain()
        .any(|cause| cause.downcast_ref::<ApiError>().and_then(ApiError::status) == Some(401));
    let error = error.context(format!(
        "page {page} failed; resume with --cursor {}",
        crate::text::one_line(cursor)
    ));
    if unauthorized && !hinted {
        crate::hint_after(error, "run `proofline login` to sign in again")
    } else {
        error
    }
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
    /// Follow `next_cursor` until the listing ends and print every page
    /// together. Cannot be combined with `--cursor`, `--repo`, `--pr` or
    /// `--head-sha`, which read a bounded list without a next page.
    #[arg(long, conflicts_with_all = ["cursor", "repo", "pr", "head_sha"])]
    pub all: bool,
    /// Most pages `--all` reads before it stops. The last document keeps
    /// `next_cursor` and sets `truncated` when more remain. Defaults to 50.
    #[arg(
        long,
        requires = "all",
        value_name = "PAGES",
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    pub max_pages: Option<u32>,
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
    use serde_json::{Value, json};

    use super::{follow, is_broken_pipe, prints_json};
    use crate::api::ApiError;

    fn broken_pipe() -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::BrokenPipe, "closed")
    }

    #[test]
    fn broken_pipe_counts_only_when_it_is_the_root_failure() {
        assert!(is_broken_pipe(&anyhow::Error::from(broken_pipe())));
        let contextual = anyhow::Error::from(broken_pipe()).context("printing the page failed");
        assert!(is_broken_pipe(&contextual));
        let denied = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied");
        assert!(!is_broken_pipe(&anyhow::Error::from(denied)));
        let api = ApiError::Transport {
            origin: "https://proofline.example".to_owned(),
            reason: "connection failed: broken pipe".to_owned(),
        };
        assert!(!is_broken_pipe(
            &anyhow::Error::new(api).context("page 2 failed")
        ));
    }

    #[test]
    fn json_on_request_or_when_stdout_is_not_a_terminal() {
        assert!(!prints_json(false, true));
        assert!(prints_json(true, true));
        assert!(prints_json(false, false));
        assert!(prints_json(true, false));
    }

    fn page(ids: &[&str], next: Option<&str>) -> Value {
        // As the API documents it: `truncated` names more records on this
        // page than it holds, so a page with a cursor is truncated.
        json!({
            "items": ids.iter().map(|id| json!({"id": id})).collect::<Vec<_>>(),
            "next_cursor": next,
            "truncated": next.is_some(),
            "filters": {"kept": true},
        })
    }

    fn ids(document: &Value) -> Vec<String> {
        document["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["id"].as_str().unwrap().to_owned())
            .collect()
    }

    #[tokio::test]
    async fn follow_merges_every_page_and_stops_only_on_a_null_cursor() {
        let mut cursors = Vec::new();
        let document = follow(
            page(&["a", "b"], Some("one")),
            "list",
            None,
            None,
            |cursor| {
                let cursor = cursor.unwrap();
                cursors.push(cursor.clone());
                async move {
                    Ok(match cursor.as_str() {
                        "one" => page(&["b", "c"], Some("two")),
                        // An empty page with a cursor continues the listing.
                        "two" => page(&[], Some("three")),
                        _ => page(&["d"], None),
                    })
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(cursors, ["one", "two", "three"]);
        assert_eq!(ids(&document), ["a", "b", "b", "c", "d"]);
        assert_eq!(document["next_cursor"], Value::Null);
        // Pages 1..n reported truncated: true; the last page's false wins.
        assert_eq!(document["truncated"], false);
        assert_eq!(document["filters"]["kept"], true);
    }

    #[tokio::test]
    async fn follow_stops_at_max_pages_and_marks_the_result_truncated() {
        let document = follow(
            page(&["a"], Some("one")),
            "list",
            Some(2),
            None,
            |cursor| async move {
                Ok(match cursor.unwrap().as_str() {
                    "one" => page(&["b"], Some("two")),
                    _ => page(&["c"], Some("three")),
                })
            },
        )
        .await
        .unwrap();
        assert_eq!(ids(&document), ["a", "b"]);
        assert_eq!(document["next_cursor"], "two");
        assert_eq!(document["truncated"], true);
    }

    #[tokio::test]
    async fn follow_limit_caps_total_records_including_mid_page() {
        let first = follow(
            page(&["a", "b"], Some("one")),
            "list",
            None,
            Some(2),
            |_cursor| async { panic!("no page past the limit") },
        )
        .await
        .unwrap();
        assert_eq!(ids(&first), ["a", "b"]);
        assert_eq!(first["next_cursor"], "one");
        assert_eq!(first["truncated"], true);

        // A page that overshoots the record cap is cut, dropping records a
        // cursor would skip, so it names no continuation.
        let sliced = follow(
            page(&["a", "b", "c"], Some("one")),
            "list",
            None,
            Some(2),
            |_cursor| async { panic!("no page past the limit") },
        )
        .await
        .unwrap();
        assert_eq!(ids(&sliced), ["a", "b"]);
        assert_eq!(sliced["next_cursor"], Value::Null);
        assert_eq!(sliced["truncated"], true);

        let zero = follow(
            page(&["a"], Some("one")),
            "list",
            None,
            Some(0),
            |_cursor| async { panic!("no page past the limit") },
        )
        .await
        .unwrap();
        assert_eq!(ids(&zero), Vec::<String>::new());
        assert_eq!(zero["next_cursor"], Value::Null);
        assert_eq!(zero["truncated"], true);

        let whole = follow(
            page(&["a", "b"], Some("one")),
            "list",
            None,
            Some(2),
            |_cursor| async { panic!("no page past the limit") },
        )
        .await
        .unwrap();
        assert_eq!(whole["truncated"], true);

        let one = follow(page(&["a"], None), "list", None, Some(5), |_cursor| async {
            panic!("no page past the limit")
        })
        .await
        .unwrap();
        assert_eq!(ids(&one), ["a"]);
        assert_eq!(one["truncated"], false);
        assert_eq!(one["next_cursor"], Value::Null);
    }

    #[tokio::test]
    async fn follow_refuses_a_repeated_cursor() {
        let error = follow(
            page(&["a"], Some("one")),
            "list",
            None,
            None,
            |_cursor| async { Ok(page(&["b"], Some("one"))) },
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("cursor one again"), "{error}");
    }

    #[tokio::test]
    async fn follow_names_the_failed_page_and_its_resume_cursor() {
        let error = follow(
            page(&["a"], Some("one")),
            "list",
            None,
            None,
            |cursor| async move {
                if cursor.as_deref() == Some("one") {
                    anyhow::bail!("the server refused")
                }
                Ok(page(&["b"], None))
            },
        )
        .await
        .unwrap_err();
        let present = crate::present(&error).0;
        assert!(
            present.contains("page 2 failed; resume with --cursor one"),
            "{present}"
        );
    }

    #[tokio::test]
    async fn follow_keeps_a_final_page_true_and_clears_a_stale_false() {
        let page_with = |truncated: bool, next: Option<&str>| {
            json!({
                "items": [{"id": "a"}],
                "next_cursor": next,
                "truncated": truncated,
            })
        };
        let ended_true = follow(
            page_with(true, Some("one")),
            "list",
            None,
            None,
            |_cursor| async { Ok(page_with(true, None)) },
        )
        .await
        .unwrap();
        assert_eq!(ended_true["truncated"], true);
        assert_eq!(ended_true["next_cursor"], Value::Null);

        let ended_false = follow(
            page_with(false, Some("one")),
            "list",
            None,
            None,
            |_cursor| async { Ok(page_with(false, None)) },
        )
        .await
        .unwrap();
        assert_eq!(ended_false["truncated"], false);
    }

    fn unauthorized() -> anyhow::Error {
        anyhow::Error::new(ApiError::Problem {
            origin: "https://proofline.example".to_owned(),
            status: 401,
            detail: "authentication required".to_owned(),
            code: None,
            problem_type: None,
            configuration: None,
        })
    }

    #[tokio::test]
    async fn follow_finds_a_wrapped_401_and_keeps_an_existing_hint() {
        let wrapped = follow(page(&["a"], Some("one")), "list", None, None, |_cursor| {
            async {
                // A later-page failure can arrive beneath a context layer.
                Err(unauthorized().context("the organization read failed"))
            }
        })
        .await
        .unwrap_err();
        assert_eq!(
            crate::present(&wrapped).1.as_deref(),
            Some("run `proofline login` to sign in again")
        );

        let already_hinted = follow(
            page(&["a"], Some("one")),
            "list",
            None,
            None,
            |_cursor| async {
                Err(crate::hinted(
                    unauthorized(),
                    "the rules read failed",
                    "run `proofline login --add-scope org:read`",
                ))
            },
        )
        .await
        .unwrap_err();
        assert_eq!(
            crate::present(&already_hinted).1.as_deref(),
            Some("run `proofline login --add-scope org:read`")
        );
    }
}
