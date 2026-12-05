//! Native operations on the existing token API.
use std::io::{IsTerminal as _, Write as _};

use anyhow::{Context as _, bail};
use clap::{Args, Subcommand, ValueEnum};
use uuid::Uuid;

use crate::{OutputArgs, OutputFormat, RepositoryArgs, Verdict, api::Api, say, show};

#[derive(Debug, Args)]
pub(crate) struct RerunArgs {
    review_id: Uuid,
    /// Return the new review acknowledgment without polling.
    #[arg(long)]
    no_wait: bool,
    #[command(flatten)]
    output: OutputArgs,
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
pub(crate) enum Dataset {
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
pub(crate) enum Format {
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

pub(crate) async fn export(api: &Api, args: &ExportArgs) -> anyhow::Result<Verdict> {
    if args.group_by.is_some() && !matches!(args.dataset, Dataset::FindingOutcomes) {
        bail!("--group-by is available only for finding_outcomes");
    }
    let page = export_page(
        api,
        args.dataset,
        args.format,
        (&args.from, &args.to),
        args.cursor.as_deref(),
        args.group_by.as_deref(),
    )
    .await?;
    let body = std::str::from_utf8(&page.body).context("the export is not UTF-8")?;
    let stdout = std::io::stdout();
    if stdout.is_terminal() {
        write!(stdout.lock(), "{}", crate::text::terminal_safe(body))?;
    } else {
        stdout.lock().write_all(&page.body)?;
    }
    say(&format!(
        "settled-until: {}",
        crate::text::terminal_safe(&page.settled_until)
    ));
    if let Some(cursor) = &page.next_cursor {
        say(&format!(
            "next-cursor: {}",
            crate::text::terminal_safe(cursor)
        ));
    }
    Ok(Verdict::Done)
}

/// One export page whose media type and row version this CLI reads.
#[derive(Debug)]
pub(crate) struct ExportPage {
    pub(crate) body: Vec<u8>,
    /// The frozen horizon, the same on every page of one export.
    pub(crate) settled_until: String,
    /// The continuation, absent on the last page.
    pub(crate) next_cursor: Option<String>,
}

/// Reads one page of `dataset` for the window `(from, to)` and refuses a
/// media type or row version this CLI does not know.
pub(crate) async fn export_page(
    api: &Api,
    dataset: Dataset,
    format: Format,
    (from, to): (&str, &str),
    cursor: Option<&str>,
    group_by: Option<&str>,
) -> anyhow::Result<ExportPage> {
    let (format, accept) = match format {
        Format::Csv => ("csv", "text/csv"),
        Format::Ndjson => ("ndjson", "application/x-ndjson"),
    };
    let mut query = vec![
        ("from", from.to_owned()),
        ("to", to.to_owned()),
        ("format", format.to_owned()),
    ];
    if let Some(cursor) = cursor {
        query.push(("cursor", cursor.to_owned()));
    }
    if let Some(group) = group_by {
        query.push(("group_by", group.to_owned()));
    }
    let reply = api.export(dataset.name(), &query, accept).await?;
    let header = |name: &str| reply.headers.get(name).and_then(|v| v.to_str().ok());
    let content_type = header("content-type").unwrap_or_default();
    if content_type.split(';').next().map(str::trim) != Some(accept)
        || !header("x-proofline-export-version")
            .is_some_and(|version| versions(dataset).contains(&version))
    {
        bail!("the server returned an unsupported export format or version");
    }
    let settled_until = reply
        .headers
        .get("x-proofline-export-settled-until")
        .context("the export has no settled horizon")?
        .to_str()?
        .to_owned();
    let next_cursor = reply
        .headers
        .get("x-proofline-export-next-cursor")
        .map(|cursor| cursor.to_str().map(str::to_owned))
        .transpose()?;
    Ok(ExportPage {
        body: reply.body,
        settled_until,
        next_cursor,
    })
}

#[derive(Debug, Args)]
pub(crate) struct ListArgs {
    /// Only this repository's reviews. An unfiltered page lists the IDs under
    /// `filters.repositories`.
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
