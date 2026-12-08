//! Native operations on the existing token API.
use std::collections::BTreeSet;
use std::io::{IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use clap::{Args, Subcommand, ValueEnum};
use uuid::Uuid;

use crate::{
    OutputArgs, OutputFormat, RepositoryArgs, Verdict,
    api::{Api, ApiError},
    say, show,
    text::{one_line, terminal_safe},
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
}

#[derive(Debug, Args)]
pub(crate) struct HistoryArgs {
    /// Pull request number.
    #[arg(long)]
    pub pr: u64,
    #[command(flatten)]
    pub repository: RepositoryArgs,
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

/// The most pages `--all` reads from one window. A page holds at most 5,000
/// rows, so the cap is far beyond what a 31-day window has held; reaching it
/// means the continuation does not end.
const MAX_EXPORT_PAGES: usize = 1_000;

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
    #[arg(long, conflicts_with = "all")]
    cursor: Option<String>,
    /// Grouping for `finding_outcomes` only.
    #[arg(long)]
    group_by: Option<String>,
    /// Follow every continuation of the window and write all of its pages
    /// to `--output` as one file, instead of printing one page.
    #[arg(long, requires = "output")]
    all: bool,
    /// The file `--all` writes. It replaces an existing file only once the
    /// last page has arrived, so a failed export leaves that file as it was.
    #[arg(long, value_name = "FILE", requires = "all")]
    output: Option<PathBuf>,
}

pub(crate) fn json(value: &serde_json::Value) -> anyhow::Result<Verdict> {
    writeln!(
        std::io::stdout().lock(),
        "{}",
        serde_json::to_string_pretty(value)?
    )?;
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

/// Prints the re-check's one result, or the subject's re-checks, as JSON.
pub(crate) async fn recheck(api: &Api, args: &RecheckArgs) -> anyhow::Result<Verdict> {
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
    json(&reply.map_err(|error| recheck_error(error, subject, args.id))?)
}

/// The server answers 404 both for a subject it cannot find and for an
/// organization outside the re-check rollout, and cannot tell the caller
/// which: name both causes instead of a bare `not found`.
fn recheck_error(error: ApiError, subject: &str, id: Uuid) -> anyhow::Error {
    match error {
        ApiError::Problem { status: 404, .. } => anyhow::anyhow!(
            "Proofline found no {subject} {id} to re-check, or this organization does not have re-checks yet"
        ),
        error => error.into(),
    }
}

/// One page of an export, after the checks every page passes: the format and
/// row version the CLI knows, a settled horizon and UTF-8 content.
struct ExportPage {
    body: String,
    settled_until: String,
    next_cursor: Option<String>,
}

async fn export_page(
    api: &Api,
    args: &ExportArgs,
    cursor: Option<&str>,
) -> anyhow::Result<ExportPage> {
    let (format, accept) = match args.format {
        Format::Csv => ("csv", "text/csv"),
        Format::Ndjson => ("ndjson", "application/x-ndjson"),
    };
    let mut query = vec![
        ("from", args.from.clone()),
        ("to", args.to.clone()),
        ("format", format.to_owned()),
    ];
    if let Some(cursor) = cursor {
        query.push(("cursor", cursor.to_owned()));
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
    let settled_until = reply
        .headers
        .get("x-proofline-export-settled-until")
        .context("the export has no settled horizon")?
        .to_str()?
        .to_owned();
    let next_cursor = match reply.headers.get("x-proofline-export-next-cursor") {
        Some(cursor) => Some(cursor.to_str()?.to_owned()),
        None => None,
    };
    let body = String::from_utf8(reply.body).context("the export is not UTF-8")?;
    Ok(ExportPage {
        body,
        settled_until,
        next_cursor,
    })
}

pub(crate) async fn export(api: &Api, args: &ExportArgs) -> anyhow::Result<Verdict> {
    if args.group_by.is_some() && !matches!(args.dataset, Dataset::FindingOutcomes) {
        bail!("--group-by is available only for finding_outcomes");
    }
    if args.all {
        return export_all(api, args).await;
    }
    let page = export_page(api, args, args.cursor.as_deref()).await?;
    let stdout = std::io::stdout();
    if stdout.is_terminal() {
        write!(stdout.lock(), "{}", terminal_safe(&page.body))?;
    } else {
        stdout.lock().write_all(page.body.as_bytes())?;
    }
    say(&format!(
        "settled-until: {}",
        terminal_safe(&page.settled_until)
    ));
    if let Some(cursor) = &page.next_cursor {
        say(&format!("next-cursor: {}", terminal_safe(cursor)));
    }
    Ok(Verdict::Done)
}

/// Follows the window's continuations from its first page to its last and
/// writes every page to `--output`. The pages go to a temporary file beside
/// it, which replaces it only after the last page: a failure in any page
/// leaves an existing output as it was and removes the partial file. The
/// export fails closed when the pages are not one export: a settled horizon
/// that changes, a continuation that repeats or is empty, a CSV header that
/// differs from the first page's, or a continuation that outlasts
/// [`MAX_EXPORT_PAGES`].
async fn export_all(api: &Api, args: &ExportArgs) -> anyhow::Result<Verdict> {
    let path = args
        .output
        .as_deref()
        .context("--all needs --output FILE")?;
    let directory = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let mut file = tempfile::NamedTempFile::new_in(directory)
        .with_context(|| format!("could not write beside {}", path.display()))?;
    let mut seen = BTreeSet::new();
    let mut cursor: Option<String> = None;
    let mut settled_until: Option<String> = None;
    let mut header: Option<String> = None;
    let mut pages = 0;
    loop {
        if pages == MAX_EXPORT_PAGES {
            bail!(
                "the export did not end within {MAX_EXPORT_PAGES} pages; narrow the window with --from and --to"
            );
        }
        let page = export_page(api, args, cursor.as_deref()).await?;
        pages += 1;
        if let Some(first) = &settled_until {
            if *first != page.settled_until {
                bail!(
                    "the settled horizon changed from {} to {} between pages, so they are not one export",
                    one_line(first),
                    one_line(&page.settled_until)
                );
            }
        } else {
            settled_until = Some(page.settled_until.clone());
        }
        let rows = match args.format {
            Format::Csv => csv_rows(&page.body, &mut header)?,
            Format::Ndjson => page.body.as_str(),
        };
        write_rows(&mut file, rows)
            .with_context(|| format!("could not write beside {}", path.display()))?;
        match page.next_cursor {
            None => break,
            Some(next) if next.is_empty() => {
                bail!("the server returned an empty continuation, so the export cannot end");
            }
            Some(next) => {
                if !seen.insert(next.clone()) {
                    bail!(
                        "the server returned a continuation it already returned, so the export cannot end"
                    );
                }
                cursor = Some(next);
            }
        }
    }
    file.as_file().sync_all()?;
    file.persist(path)
        .with_context(|| format!("could not replace {}", path.display()))?;
    if let Some(settled_until) = &settled_until {
        say(&format!("settled-until: {}", terminal_safe(settled_until)));
    }
    say(&format!("pages: {pages}"));
    Ok(Verdict::Done)
}

/// The rows of one CSV page. Every CSV page repeats the column header: the
/// first page's header becomes the file's, and each later page's is checked
/// against it and dropped.
fn csv_rows<'a>(page: &'a str, header: &mut Option<String>) -> anyhow::Result<&'a str> {
    let (line, rest) = page.split_once('\n').unwrap_or((page, ""));
    let line = line.trim_end_matches('\r');
    if line.is_empty() {
        bail!("a CSV page has no header");
    }
    match header {
        None => {
            *header = Some(line.to_owned());
            Ok(page)
        }
        Some(first) if first == line => Ok(rest),
        Some(first) => bail!(
            "a CSV page's header ({}) differs from the first page's ({})",
            one_line(line),
            one_line(first)
        ),
    }
}

/// Writes a page's rows and ends them with a newline, so a row of the next
/// page never joins the last row of this one.
fn write_rows(file: &mut impl std::io::Write, rows: &str) -> std::io::Result<()> {
    file.write_all(rows.as_bytes())?;
    if !rows.is_empty() && !rows.ends_with('\n') {
        file.write_all(b"\n")?;
    }
    Ok(())
}

#[derive(Debug, Args)]
pub(crate) struct ListArgs {
    /// Only this repository's reviews: alone, its 20 newest and `truncated`
    /// when more exist; with `--search` or `--cursor`, a page. An unfiltered
    /// page lists the IDs under `filters.repositories`.
    #[arg(long)]
    pub repository_id: Option<Uuid>,
    /// Search text, as the console's Reviews search takes it. A full head
    /// commit SHA returns the latest run at that commit.
    #[arg(long)]
    pub search: Option<String>,
    /// Continue from the `next_cursor` of the preceding page; keep the same
    /// filters.
    #[arg(long)]
    pub cursor: Option<String>,
    /// Only runs of this pull request in `--repository-id`: at most the 20
    /// newest, each with its console link, and `truncated` when more match.
    #[arg(long, requires = "repository_id", conflicts_with_all = ["search", "cursor"])]
    pub pr: Option<u64>,
    /// Only reviews of this full commit SHA in `--repository-id`, bounded as
    /// `--pr` is.
    #[arg(long, requires = "repository_id", conflicts_with_all = ["search", "cursor"])]
    pub head_sha: Option<String>,
}

#[derive(Debug, Subcommand)]
pub(crate) enum ReviewsCommand {
    /// List the open pull requests a first review can run on, at most 20,
    /// with each one's repository, number, title and head SHA.
    Candidates {
        /// Only pull requests whose title, repository or author contains
        /// this text, or whose number it is.
        #[arg(long)]
        search: Option<String>,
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
    use super::{csv_rows, write_rows};

    #[test]
    fn the_first_csv_header_is_kept_and_later_ones_are_dropped() {
        let mut header = None;
        assert_eq!(
            csv_rows("id,claim\r\n1,\"a,b\"\r\n", &mut header).unwrap(),
            "id,claim\r\n1,\"a,b\"\r\n"
        );
        assert_eq!(header.as_deref(), Some("id,claim"));
        assert_eq!(
            csv_rows("id,claim\r\n2,c\r\n", &mut header).unwrap(),
            "2,c\r\n"
        );
        // A page with only its header adds no row, whatever its line ending.
        assert_eq!(csv_rows("id,claim\n", &mut header).unwrap(), "");
        assert_eq!(csv_rows("id,claim", &mut header).unwrap(), "");
    }

    #[test]
    fn a_csv_page_with_another_header_or_none_is_refused() {
        let mut header = Some("id,claim".to_owned());
        let error = csv_rows("id,severity\r\n1,x\r\n", &mut header).unwrap_err();
        assert!(error.to_string().contains("id,severity"), "{error}");
        assert!(error.to_string().contains("id,claim"), "{error}");
        let error = csv_rows("", &mut header).unwrap_err();
        assert!(error.to_string().contains("no header"), "{error}");
        let error = csv_rows("\r\n1,x\r\n", &mut None).unwrap_err();
        assert!(error.to_string().contains("no header"), "{error}");
    }

    #[test]
    fn rows_end_with_a_newline_and_an_empty_page_adds_nothing() {
        let mut out = Vec::new();
        write_rows(&mut out, "{\"a\":1}\n{\"a\":2}").unwrap();
        write_rows(&mut out, "").unwrap();
        write_rows(&mut out, "{\"a\":3}\n").unwrap();
        assert_eq!(out, b"{\"a\":1}\n{\"a\":2}\n{\"a\":3}\n");
    }
}
