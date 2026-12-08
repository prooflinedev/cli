//! Review outcomes and turnaround per repository, read from every page of
//! one window of the `reviews` export.
//!
//! The export is the only API that lists reviews across repositories with
//! their creation and completion times, but it answers one page of at most
//! 5,000 rows per request. This command follows the continuation to the end,
//! keeps one frozen horizon for the whole window, and reports only after the
//! last page, so a partial window is never shown as a complete one.

use std::collections::{BTreeMap, HashSet};
use std::io::Write as _;

use anyhow::{Context as _, bail};
use clap::{Args, ValueEnum};
use serde::{Deserialize, Serialize};

use crate::github_actions::unix_seconds;
use crate::tools::{Dataset, Format, export_page};
use crate::{Verdict, api::Api, say};

/// The most pages one window may take: 50 million reviews at 5,000 a page.
const MAX_PAGES: usize = 10_000;
const NO_REPOSITORY: &str = "(no repository)";
const ALL: &str = "all";

#[derive(Debug, Args)]
pub(crate) struct StatsArgs {
    /// Inclusive RFC3339 start of a window of at most 31 days.
    #[arg(long)]
    from: String,
    /// Exclusive RFC3339 end of the window.
    #[arg(long)]
    to: String,
    /// Review kind to count; repeat for several. Other kinds are left out,
    /// so a scan or deployment never skews how long pull requests wait.
    #[arg(long = "kind", value_enum, default_values_t = [Kind::PullRequest])]
    kinds: Vec<Kind>,
    /// Print JSON instead of a table.
    #[arg(long)]
    json: bool,
}

/// What a review analyzes, as the `reviews` export's `kind` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "snake_case")]
enum Kind {
    PullRequest,
    Deployment,
    Patch,
    Commit,
    Files,
    MergeGroup,
    RevisionScan,
}

impl Kind {
    const fn wire(self) -> &'static str {
        match self {
            Self::PullRequest => "PULL_REQUEST",
            Self::Deployment => "DEPLOYMENT",
            Self::Patch => "PATCH",
            Self::Commit => "COMMIT",
            Self::Files => "FILES",
            Self::MergeGroup => "MERGE_GROUP",
            Self::RevisionScan => "REVISION_SCAN",
        }
    }
}

/// The columns of a `reviews` export row that the report reads.
#[derive(Debug, Deserialize)]
struct Row {
    kind: String,
    status: String,
    created_at: String,
    completed_at: Option<String>,
    repository_full_name: Option<String>,
    repository_id: Option<String>,
}

impl Row {
    /// The stable repository ID groups reviews; the name is display data.
    /// A review without an ID groups by its name, if it has one.
    fn group_key(&self) -> (Option<&str>, Option<&str>) {
        self.repository_id
            .as_deref()
            .map_or((None, self.repository_full_name.as_deref()), |id| {
                (Some(id), None)
            })
    }

    /// The repository's current name, else its ID, else no repository.
    fn display_name(&self) -> &str {
        self.repository_full_name
            .as_deref()
            .or(self.repository_id.as_deref())
            .unwrap_or(NO_REPOSITORY)
    }

    /// Seconds from creation to completion of a `COMPLETED` review. Other
    /// statuses gave the author no usable result, so they have no turnaround.
    fn turnaround(&self) -> anyhow::Result<Option<u64>> {
        let Some(completed_at) = self
            .completed_at
            .as_deref()
            .filter(|_| self.status == "COMPLETED")
        else {
            return Ok(None);
        };
        let seconds = |time: &str| {
            unix_seconds(time).with_context(|| {
                format!(
                    "the export has a review time this CLI cannot read: {}",
                    crate::text::one_line(time)
                )
            })
        };
        let elapsed = seconds(completed_at)? - seconds(&self.created_at)?;
        // A completion recorded before its creation is clock skew, not a
        // negative wait.
        Ok(Some(u64::try_from(elapsed).unwrap_or(0)))
    }
}

/// Counts by status and the turnaround of each completed review.
#[derive(Debug, Default)]
struct Group {
    reviews: u64,
    completed: u64,
    incomplete: u64,
    failed: u64,
    unfinished: u64,
    other: u64,
    seconds: Vec<u64>,
}

impl Group {
    fn add(&mut self, status: &str, turnaround: Option<u64>) {
        self.reviews += 1;
        let count = match status {
            "COMPLETED" => &mut self.completed,
            "INCOMPLETE" => &mut self.incomplete,
            "FAILED" => &mut self.failed,
            "PENDING" | "RUNNING" => &mut self.unfinished,
            // SUPERSEDED, STOPPED, EXCLUDED and any status newer than this CLI.
            _ => &mut self.other,
        };
        *count += 1;
        self.seconds.extend(turnaround);
    }

    fn summary(mut self, repository: String, repository_id: Option<String>) -> Summary {
        self.seconds.sort_unstable();
        Summary {
            repository,
            repository_id,
            reviews: self.reviews,
            completed: self.completed,
            incomplete: self.incomplete,
            failed: self.failed,
            unfinished: self.unfinished,
            other: self.other,
            seconds_to_complete: Turnaround::of(&self.seconds),
        }
    }
}

#[derive(Debug, Serialize)]
struct Turnaround {
    p50: u64,
    p90: u64,
    p99: u64,
    max: u64,
}

impl Turnaround {
    /// Nearest-rank percentiles of sorted durations, `None` when empty.
    fn of(sorted: &[u64]) -> Option<Self> {
        let max = *sorted.last()?;
        let rank = |percent: usize| {
            let index = (percent * sorted.len()).div_ceil(100).max(1) - 1;
            sorted.get(index).copied().unwrap_or(max)
        };
        Some(Self {
            p50: rank(50),
            p90: rank(90),
            p99: rank(99),
            max,
        })
    }
}

#[derive(Debug, Serialize)]
struct Summary {
    repository: String,
    repository_id: Option<String>,
    reviews: u64,
    completed: u64,
    incomplete: u64,
    failed: u64,
    unfinished: u64,
    other: u64,
    seconds_to_complete: Option<Turnaround>,
}

#[derive(Debug, Serialize)]
struct Report<'a> {
    from: &'a str,
    to: &'a str,
    settled_until: String,
    pages: usize,
    kinds: Vec<&'static str>,
    excluded_reviews: u64,
    repositories: Vec<Summary>,
    all: Summary,
}

pub(crate) async fn run(api: &Api, args: &StatsArgs) -> anyhow::Result<Verdict> {
    let kinds: Vec<&'static str> = args.kinds.iter().map(|kind| kind.wire()).collect();
    // Keyed by (repository ID, name when there is no ID); holds the name shown.
    let mut repositories: BTreeMap<(Option<String>, Option<String>), (String, Group)> =
        BTreeMap::new();
    let mut all = Group::default();
    let mut excluded_reviews = 0;
    let mut horizon: Option<String> = None;
    let mut cursors = HashSet::new();
    let mut cursor: Option<String> = None;
    for pages in 1..=MAX_PAGES {
        let page = export_page(
            api,
            Dataset::Reviews,
            Format::Ndjson,
            (&args.from, &args.to),
            cursor.as_deref(),
            None,
        )
        .await?;
        let settled_until = horizon.get_or_insert_with(|| page.settled_until.clone());
        if *settled_until != page.settled_until {
            bail!(
                "the export's settled horizon changed from {} to {} between pages, so its pages do not describe one window",
                crate::text::one_line(settled_until),
                crate::text::one_line(&page.settled_until)
            );
        }
        for line in page.body.split(|byte| *byte == b'\n') {
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let row: Row = serde_json::from_slice(line)
                .context("the export has a reviews row this CLI cannot read")?;
            if !kinds.contains(&row.kind.as_str()) {
                excluded_reviews += 1;
                continue;
            }
            let turnaround = row.turnaround()?;
            all.add(&row.status, turnaround);
            let (id, name) = row.group_key();
            repositories
                .entry((id.map(str::to_owned), name.map(str::to_owned)))
                .or_insert_with(|| (row.display_name().to_owned(), Group::default()))
                .1
                .add(&row.status, turnaround);
        }
        let Some(next) = page.next_cursor else {
            let mut summaries: Vec<Summary> = repositories
                .into_iter()
                .map(|((id, _), (name, group))| group.summary(name, id))
                .collect();
            summaries.sort_by(|a, b| {
                (&a.repository, &a.repository_id).cmp(&(&b.repository, &b.repository_id))
            });
            let report = Report {
                from: &args.from,
                to: &args.to,
                settled_until: page.settled_until,
                pages,
                kinds,
                excluded_reviews,
                repositories: summaries,
                all: all.summary(ALL.to_owned(), None),
            };
            return print(&report, args.json);
        };
        if !cursors.insert(next.clone()) {
            bail!("the export repeated a continuation cursor, so it would never end");
        }
        cursor = Some(next);
    }
    bail!("the export did not end within {MAX_PAGES} pages")
}

fn print(report: &Report<'_>, json: bool) -> anyhow::Result<Verdict> {
    say(&format!(
        "settled-until: {} ({} pages); counted {} reviews, left out {} reviews of other kinds",
        crate::text::one_line(&report.settled_until),
        report.pages,
        report.kinds.join(", "),
        report.excluded_reviews
    ));
    let mut stdout = std::io::stdout().lock();
    if json {
        writeln!(stdout, "{}", serde_json::to_string_pretty(report)?)?;
        return Ok(Verdict::Done);
    }
    let names: Vec<String> = report
        .repositories
        .iter()
        .chain([&report.all])
        .map(|summary| crate::text::one_line(&summary.repository))
        .collect();
    let width = names
        .iter()
        .map(|name| name.chars().count())
        .chain(["repository".len()])
        .max()
        .unwrap_or_default();
    writeln!(
        stdout,
        "{:<width$}  {:>7}  {:>9}  {:>10}  {:>6}  {:>10}  {:>5}  {:>6}  {:>6}  {:>6}  {:>6}",
        "repository",
        "reviews",
        "completed",
        "incomplete",
        "failed",
        "unfinished",
        "other",
        "p50",
        "p90",
        "p99",
        "max",
    )?;
    for (name, summary) in names
        .iter()
        .zip(report.repositories.iter().chain([&report.all]))
    {
        let [p50, p90, p99, max] = summary.seconds_to_complete.as_ref().map_or_else(
            || {
                [
                    "-".to_owned(),
                    "-".to_owned(),
                    "-".to_owned(),
                    "-".to_owned(),
                ]
            },
            |turnaround| {
                [
                    turnaround.p50,
                    turnaround.p90,
                    turnaround.p99,
                    turnaround.max,
                ]
                .map(duration)
            },
        );
        writeln!(
            stdout,
            "{name:<width$}  {:>7}  {:>9}  {:>10}  {:>6}  {:>10}  {:>5}  {p50:>6}  {p90:>6}  {p99:>6}  {max:>6}",
            summary.reviews,
            summary.completed,
            summary.incomplete,
            summary.failed,
            summary.unfinished,
            summary.other,
        )?;
    }
    Ok(Verdict::Done)
}

/// `45s`, `4m05s` or `1h02m`: precise enough to compare, short enough for a column.
fn duration(seconds: u64) -> String {
    match seconds {
        0..60 => format!("{seconds}s"),
        60..3_600 => format!("{}m{:02}s", seconds / 60, seconds % 60),
        _ => format!("{}h{:02}m", seconds / 3_600, seconds % 3_600 / 60),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nearest_rank_percentiles_pick_an_observed_duration() {
        let sorted: Vec<u64> = (1..=100).collect();
        let turnaround = Turnaround::of(&sorted).unwrap();
        assert_eq!(
            [
                turnaround.p50,
                turnaround.p90,
                turnaround.p99,
                turnaround.max
            ],
            [50, 90, 99, 100]
        );

        let single = Turnaround::of(&[42]).unwrap();
        assert_eq!([single.p50, single.p90, single.p99, single.max], [42; 4]);

        assert!(Turnaround::of(&[]).is_none());
    }

    #[test]
    fn durations_stay_short_at_every_scale() {
        for (seconds, shown) in [
            (0, "0s"),
            (59, "59s"),
            (60, "1m00s"),
            (245, "4m05s"),
            (3_599, "59m59s"),
            (3_600, "1h00m"),
            (90_061, "25h01m"),
        ] {
            assert_eq!(duration(seconds), shown);
        }
    }

    fn row(status: &str, created_at: &str, completed_at: Option<&str>) -> Row {
        Row {
            kind: "PULL_REQUEST".to_owned(),
            status: status.to_owned(),
            created_at: created_at.to_owned(),
            completed_at: completed_at.map(str::to_owned),
            repository_full_name: None,
            repository_id: None,
        }
    }

    #[test]
    fn only_a_completed_review_has_a_turnaround() {
        let created = "2026-10-05T10:00:00Z";
        let finished = Some("2026-10-05T10:04:05.250Z");
        assert_eq!(
            row("COMPLETED", created, finished).turnaround().unwrap(),
            Some(245)
        );
        for status in ["FAILED", "INCOMPLETE", "STOPPED", "SUPERSEDED"] {
            assert_eq!(row(status, created, finished).turnaround().unwrap(), None);
        }
        assert_eq!(row("COMPLETED", created, None).turnaround().unwrap(), None);
        // Clock skew never yields a negative or wrapped wait.
        let early = Some("2026-10-05T09:59:00Z");
        assert_eq!(
            row("COMPLETED", created, early).turnaround().unwrap(),
            Some(0)
        );
    }

    #[test]
    fn an_unreadable_time_is_refused_rather_than_guessed() {
        let error = row("COMPLETED", "yesterday", Some("2026-10-05T10:00:00Z"))
            .turnaround()
            .unwrap_err();
        assert!(
            error.to_string().contains("cannot read: yesterday"),
            "{error}"
        );
    }

    #[test]
    fn reviews_group_by_repository_id_and_show_its_name() {
        let id = "0190f3a0-0000-7000-8000-000000000022";
        let mut row = row("COMPLETED", "2026-10-05T10:00:00Z", None);
        assert_eq!(row.group_key(), (None, None));
        assert_eq!(row.display_name(), NO_REPOSITORY);

        row.repository_full_name = Some("acme/api".to_owned());
        assert_eq!(row.group_key(), (None, Some("acme/api")));

        row.repository_id = Some(id.to_owned());
        assert_eq!(
            row.group_key(),
            (Some(id), None),
            "the name never splits an ID"
        );
        assert_eq!(row.display_name(), "acme/api");

        row.repository_full_name = None;
        assert_eq!(row.display_name(), id);
    }

    #[test]
    fn every_kind_names_its_export_value() {
        for kind in Kind::value_variants() {
            let flag = kind.to_possible_value().unwrap();
            assert_eq!(kind.wire(), flag.get_name().to_ascii_uppercase());
        }
    }

    #[test]
    fn statuses_newer_than_this_cli_count_as_other() {
        let mut group = Group::default();
        for status in ["COMPLETED", "RUNNING", "PENDING", "EXCLUDED", "ARCHIVED"] {
            group.add(status, None);
        }
        let summary = group.summary(ALL.to_owned(), None);
        assert_eq!(
            [
                summary.reviews,
                summary.completed,
                summary.unfinished,
                summary.other
            ],
            [5, 1, 2, 2]
        );
    }
}
