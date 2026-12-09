//! The text form of a review. An incomplete assessment prints its gap and
//! never "no findings": unknown is not safe.

use std::cmp::Reverse;

use url::Url;

use crate::model::{
    Assessment, CodeAssessment, Finding, LocalReverification, ReviewDetail, StoredCheck,
};
use crate::outcome::{self, Outcome};
use crate::severity::Severity;
use crate::style::{Sgr, Style};
use crate::text::{one_line, terminal_safe};

pub(crate) fn location(finding: &Finding) -> Vec<String> {
    finding
        .evidence_refs
        .iter()
        .filter_map(|evidence| {
            let path = one_line(evidence.repository_path.as_deref()?);
            Some(match (evidence.start_line, evidence.end_line) {
                (Some(start), Some(end)) if end > start => format!("{path}:{start}-{end}"),
                (Some(start), _) => format!("{path}:{start}"),
                (None, _) => path,
            })
        })
        .collect()
}

fn severity_sgr(severity: &str) -> Option<Sgr> {
    match severity {
        "CRITICAL" => Some(Sgr::BoldRed),
        "SERIOUS" => Some(Sgr::Red),
        "WARNING" => Some(Sgr::Yellow),
        "NOTE" => Some(Sgr::DimCyan),
        _ => None,
    }
}

fn finding(out: &mut Vec<String>, finding: &Finding, style: Style) {
    out.push(format!(
        "  {:<8} {}  {}",
        style.paint_if(
            severity_sgr(&finding.severity),
            &one_line(&finding.severity)
        ),
        one_line(&finding.risk_domain),
        one_line(&finding.claim)
    ));
    for place in location(finding) {
        out.push(format!(
            "           {} {place}",
            style.paint(Sgr::Dim, "at")
        ));
    }
    out.push(format!(
        "           {} {}",
        style.paint(Sgr::Dim, "impact:"),
        one_line(&finding.impact)
    ));
    if let Some(remediation) = &finding.remediation {
        out.push(format!(
            "           {} {}",
            style.paint(Sgr::Dim, "fix:"),
            one_line(remediation)
        ));
    }
    // fix and session commands take this ID, so text output must not need --json
    out.push(format!(
        "           {} {}",
        style.paint(Sgr::Dim, "id:"),
        finding.id
    ));
}

fn assessment(out: &mut Vec<String>, assessment: &Assessment, style: Style) {
    let name = one_line(&assessment.environment_display_name);
    assessment_block(
        out,
        &name,
        &one_line(&assessment.status),
        outcome::gap(assessment),
        &assessment.findings,
        style,
    );
}

fn code_assessment(out: &mut Vec<String>, code: &CodeAssessment, style: Style) {
    assessment_block(
        out,
        "Code-only",
        code.status.as_str(),
        outcome::code_gap(code),
        &code.findings,
        style,
    );
}

fn assessment_block(
    out: &mut Vec<String>,
    name: &str,
    status: &str,
    gap: Option<Vec<String>>,
    findings: &[Finding],
    style: Style,
) {
    if let Some(reasons) = gap {
        out.push(format!(
            "{} {} {})",
            style.paint(Sgr::BoldYellow, &format!("{name}: {status}")),
            style.paint(Sgr::Yellow, "(incomplete:"),
            one_line(&reasons.join(", "))
        ));
        if !findings.is_empty() {
            out.push(format!(
                "  {}",
                style.paint(Sgr::Yellow, "findings so far, not a complete result:")
            ));
        }
    } else {
        let count = if findings.is_empty() {
            "no findings".to_owned()
        } else {
            format!("{} findings", findings.len())
        };
        out.push(
            style
                .paint(Sgr::Bold, &format!("{name}: COMPLETED, {count}"))
                .to_string(),
        );
    }
    let mut ordered: Vec<_> = findings.iter().collect();
    // Most severe first; a severity this CLI does not know prints last.
    ordered.sort_by_key(|item| Reverse(Severity::display_rank(&item.severity)));
    for item in ordered {
        finding(out, item, style);
    }
}

/// `{subject}{run}{commits}: {status}`.
fn headline(review: &ReviewDetail, state: Option<Outcome>) -> String {
    let subject = match (&review.repository_full_name, review.pull_request_number) {
        (Some(repository), Some(number)) => format!("{} #{number}", one_line(repository)),
        (Some(repository), None) => one_line(repository),
        _ => one_line(&review.kind),
    };
    let run = review
        .run_number
        .map(|run| format!(" run {run}"))
        .unwrap_or_default();
    let status = state.map_or_else(
        || terminal_safe(&review.status),
        |state| state.as_str().to_owned(),
    );
    format!("{subject}{run}{}: {status}", commits(review))
}

/// The reviewed commits. A patch review's head is a revision ID, not a
/// commit, so it names its base; a commit review is of a range, so it names
/// both ends.
fn commits(review: &ReviewDetail) -> String {
    let short = |sha: &str| one_line(sha.get(..12).unwrap_or(sha));
    match (
        review.kind.as_str(),
        review.base_commit_sha.as_deref(),
        review.head_commit_sha.as_deref(),
    ) {
        ("PATCH", base, _) => base
            .map(|sha| format!(" local changes on {}", short(sha)))
            .unwrap_or_default(),
        ("COMMIT", Some(base), Some(head)) => format!(" {}..{}", short(base), short(head)),
        (_, _, head) => head
            .map(|sha| format!(" at {}", short(sha)))
            .unwrap_or_default(),
    }
}

/// The paths a FILES review selected at its primary revision.
fn selected_files(review: &ReviewDetail) -> Option<String> {
    if review.kind != "FILES" {
        return None;
    }
    let scope = review
        .subjects
        .iter()
        .find(|subject| subject.role == "PRIMARY" && subject.kind == "GIT_REVISION")
        .and_then(|subject| subject.file_scope.as_ref())?;
    Some(format!(
        "Selected files: {}",
        scope
            .paths
            .iter()
            .map(|path| one_line(path))
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

fn reverifications(out: &mut Vec<String>, items: &[LocalReverification]) {
    if items.is_empty() {
        return;
    }
    out.push(String::new());
    out.push(
        "Re-verified against the local changes (the pull request's findings are unchanged):"
            .to_owned(),
    );
    for item in items {
        out.push(format!(
            "  {}  {}  (request {} of 3)",
            item.finding_id,
            one_line(&item.outcome),
            item.iteration
        ));
        if let Some(check) = &item.stored_check {
            stored_check(out, check);
        }
    }
}

/// A finding's stored check: the command to run against the local changes,
/// what it last gave and what such a run can show.
fn stored_check(out: &mut Vec<String>, check: &StoredCheck) {
    out.push(format!("    Stored check: {}", one_line(&check.command)));
    if let Some(last) = &check.last_result {
        let at = last
            .commit_sha
            .as_deref()
            .map_or_else(String::new, |sha| format!(" at {}", one_line(sha)));
        let source = if last.source == "RERUN" {
            "a later head's run"
        } else {
            "the reproduction"
        };
        let reason = last
            .reason
            .as_deref()
            .map_or_else(String::new, |reason| format!(" ({})", one_line(reason)));
        out.push(format!(
            "    Last result: {}{reason}{at}, from {source}",
            one_line(&last.result)
        ));
    }
    out.push(
        "    The run shows code behavior under the conditions the test exercised, and no environment fact. The patch review did not run it.".to_owned(),
    );
}

/// A whole-repository review read as a review. Its findings are in its
/// report, which the review page at `url` links.
pub fn audit(url: &Url) -> String {
    styled_audit(url, Style::default())
}

pub(crate) fn styled_audit(url: &Url, style: Style) -> String {
    format!(
        "{} its findings are in its report, not in this review.\n{url}\n",
        style.paint(Sgr::Bold, "Whole-repository review:")
    )
}

/// The review, with separate CODE and environment assessment blocks.
pub fn review(review: &ReviewDetail, state: Option<Outcome>, url: &Url) -> String {
    styled_review(review, state, url, Style::default())
}

pub(crate) fn styled_review(
    review: &ReviewDetail,
    state: Option<Outcome>,
    url: &Url,
    style: Style,
) -> String {
    let headline_style = if state == Some(Outcome::Incomplete) {
        Sgr::BoldYellow
    } else {
        Sgr::Bold
    };
    let mut out = vec![
        style
            .paint(headline_style, &headline(review, state))
            .to_string(),
        url.to_string(),
    ];
    if let Some(reason) = outcome::review_gap(review) {
        out.push(format!(
            "{} {reason}",
            style.paint(Sgr::Yellow, "Review incomplete:")
        ));
    }
    out.extend(selected_files(review));
    if let Some(coverage) = review.environment_coverage {
        out.push(format!("Environments: {}", coverage.label()));
    }
    if let Some(code) = outcome::code_assessment(review) {
        out.push(String::new());
        code_assessment(&mut out, code, style);
    } else if outcome::code_unavailable(review) {
        out.push(format!(
            "{} (CODE_ASSESSMENT_UNAVAILABLE)",
            style.paint(Sgr::BoldYellow, "Code-only: incomplete")
        ));
    }
    if review.assessments.is_empty() && review.assessment_count != 0 {
        out.push(
            style
                .paint(
                    Sgr::Yellow,
                    "no environment assessment has been recorded yet",
                )
                .to_string(),
        );
    }
    for item in &review.assessments {
        out.push(String::new());
        assessment(&mut out, item, style);
    }
    reverifications(&mut out, &review.local_reverifications);
    out.push(String::new());
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Checks, EvidenceRef};

    fn sample(status: &str, findings: Vec<Finding>) -> ReviewDetail {
        ReviewDetail {
            id: uuid::Uuid::nil(),
            kind: "PULL_REQUEST".to_owned(),
            status: "COMPLETED".to_owned(),
            assessment_count: 1,
            code_assessment: None,
            subjects: Vec::new(),
            assessments: vec![Assessment {
                id: uuid::Uuid::nil(),
                environment_display_name: "production".to_owned(),
                status: status.to_owned(),
                findings,
                checks: Checks {
                    receipt_recorded: true,
                    status: "READY".to_owned(),
                    families: Vec::new(),
                },
                incompleteness_kind: (status != "COMPLETED")
                    .then(|| "WORLD_UNAVAILABLE".to_owned()),
                reason_codes: None,
                release_evidence_gap: None,
            }],
            base_commit_sha: None,
            head_commit_sha: Some("0123456789abcdef0123456789abcdef01234567".to_owned()),
            open_items: None,
            pull_request_number: Some(42),
            repository_id: None,
            repository_full_name: Some("acme/web".to_owned()),
            run_number: Some(2),
            local_reverifications: Vec::new(),
            environment_coverage: None,
        }
    }

    #[test]
    fn a_run_prints_its_summary_then_one_line_per_finding() {
        let mut document = serde_json::to_value(sample(
            "COMPLETED",
            vec![
                finding("SERIOUS", "Orders\u{1b}[2J drop\nwrites"),
                finding("NOTE", "Retry is unbounded"),
            ],
        ))
        .unwrap();
        document["created_at"] = "2026-12-08T10:00:00Z".into();
        document["completed_at"] = serde_json::Value::Null;
        document["finding_count"] = 2.into();
        let url =
            |id: uuid::Uuid| Url::parse(&format!("https://proofline.sh/reviews/{id}")).unwrap();
        assert_eq!(
            run(&document, url, Style::default()).unwrap(),
            [
                "Run 2  COMPLETED",
                "Head      0123456789ab",
                "Started   2026-12-08T10:00:00Z",
                "Finished  -",
                "Findings  2",
                "https://proofline.sh/reviews/00000000-0000-0000-0000-000000000000",
                "",
                "  SERIOUS  Orders\u{fffd}[2J drop writes",
                "  NOTE     Retry is unbounded",
            ]
        );
        let styled = run(&document, url, crate::style::Color::Always.stdout()).unwrap();
        assert_eq!(styled[0], "\x1b[1mRun 2\x1b[0m  COMPLETED");
        assert!(styled[7].starts_with("  \x1b[31mSERIOUS \x1b[0m Orders"));
    }

    #[test]
    fn a_run_without_findings_ends_at_its_link() {
        let document = serde_json::to_value(sample("COMPLETED", Vec::new())).unwrap();
        let lines = run(
            &document,
            |_| Url::parse("https://proofline.sh/r").unwrap(),
            Style::default(),
        )
        .unwrap();
        assert_eq!(lines[4], "Findings  0");
        assert_eq!(lines.last().unwrap(), "https://proofline.sh/r");
    }

    fn finding(severity: &str, claim: &str) -> Finding {
        Finding {
            id: uuid::Uuid::nil(),
            finding_fingerprint: None,
            severity: severity.to_owned(),
            risk_domain: "data_integrity".to_owned(),
            claim: claim.to_owned(),
            impact: "orders are lost".to_owned(),
            lifecycle_state: "ACTIVE".to_owned(),
            remediation: None,
            evidence_refs: vec![EvidenceRef {
                kind: "CODE".to_owned(),
                label: "handler".to_owned(),
                provenance_status: None,
                repository_path: Some("src/orders.rs".to_owned()),
                start_line: Some(10),
                end_line: Some(14),
                file_sha256: None,
                commit_sha: None,
                companion_repository: None,
            }],
        }
    }

    fn url() -> Url {
        Url::parse("https://proofline.sh/orgs/by-id/o/reviews/r").unwrap()
    }

    #[test]
    fn an_incomplete_assessment_never_reads_as_clean() {
        let detail = sample("INCOMPLETE", Vec::new());
        let text = review(&detail, outcome::terminal(&detail), &url());
        assert!(text.contains("production: INCOMPLETE (incomplete: WORLD_UNAVAILABLE)"));
        assert!(!text.contains("no findings"));
    }

    #[test]
    fn findings_print_by_all_four_levels_and_an_unknown_severity_last() {
        // Each threshold level's lower severity comes first, so a renderer
        // that ranks by threshold level keeps NOTE ahead of WARNING.
        let unordered = |tag: &str| {
            [
                ("NOTE", "fourth"),
                ("WARNING", "third"),
                ("FUTURE", "fifth"),
                ("SERIOUS", "second"),
                ("CRITICAL", "first"),
            ]
            .map(|(severity, place)| finding(severity, &format!("{tag} {place}")))
            .into_iter()
            .collect::<Vec<_>>()
        };
        let mut detail = sample("COMPLETED", unordered("environment"));
        detail.code_assessment = Some(crate::model::CodeAssessmentRead::Recorded(CodeAssessment {
            id: uuid::Uuid::nil(),
            status: crate::model::CodeAssessmentStatus::Completed,
            base_commit_sha: "a".repeat(40),
            head_commit_sha: detail.head_commit_sha.clone().unwrap(),
            findings: unordered("code"),
            incompleteness_kind: None,
            reason_codes: None,
        }));
        let text = review(&detail, None, &url());
        for tag in ["environment", "code"] {
            let places = ["first", "second", "third", "fourth", "fifth"]
                .map(|place| text.find(&format!("{tag} {place}")).expect(&text));
            assert!(places.is_sorted(), "{text}");
        }
    }

    #[test]
    fn each_finding_prints_the_id_that_fix_commands_take() {
        let mut item = finding("SERIOUS", "lost order");
        item.id = uuid::Uuid::from_u128(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef);
        let detail = sample("COMPLETED", vec![item]);
        let text = review(&detail, None, &url());
        assert!(
            text.contains("           id: 01234567-89ab-cdef-0123-456789abcdef\n"),
            "{text}"
        );
    }

    #[test]
    fn model_text_cannot_drive_the_terminal() {
        let detail = sample("COMPLETED", vec![finding("SERIOUS", "x\u{1b}[2J\ny")]);
        let text = review(&detail, None, &url());
        assert!(!text.contains('\u{1b}'));
        assert!(text.contains("x\u{FFFD}[2J y"));
    }

    /// The review as a server returns it with `value` in
    /// `environment_coverage`, or without the field, and its state line.
    fn coverage_line(value: Option<serde_json::Value>) -> (String, Option<String>) {
        let mut document = serde_json::to_value(sample("COMPLETED", Vec::new())).unwrap();
        let fields = document.as_object_mut().unwrap();
        fields.remove("environment_coverage");
        if let Some(value) = value {
            fields.insert("environment_coverage".to_owned(), value);
        }
        let detail: ReviewDetail = serde_json::from_value(document).unwrap();
        let text = review(&detail, None, &url());
        let line = text.lines().find(|line| line.starts_with("Environments: "));
        if let Some(line) = line {
            // The state comes before every assessment block.
            assert!(text.find(line) < text.find("\nproduction: "), "{text}");
        }
        let line = line.map(str::to_owned);
        (text, line)
    }

    #[test]
    fn each_environment_state_prints_its_own_line() {
        for (value, line) in [
            ("CHECKED", "Environments: checked"),
            ("NOT_CHECKED", "Environments: not checked"),
            ("UNKNOWN", "Environments: unknown"),
        ] {
            assert_eq!(coverage_line(Some(value.into())).1.as_deref(), Some(line));
        }
    }

    #[test]
    fn an_unrecognized_environment_state_reads_as_unknown() {
        assert_eq!(
            coverage_line(Some("PARTIALLY_CHECKED".into())).1.as_deref(),
            Some("Environments: unknown")
        );
    }

    #[test]
    fn a_server_without_environment_state_keeps_the_old_output() {
        let (text, line) = coverage_line(None);
        assert_eq!(line, None);
        assert_eq!(
            text,
            "acme/web #42 run 2 at 0123456789ab: COMPLETED\n\
             https://proofline.sh/orgs/by-id/o/reviews/r\n\
             \n\
             production: COMPLETED, no findings\n"
        );
        assert_eq!(coverage_line(Some(serde_json::Value::Null)).1, None);
    }
}

/// Aligns every column but the last under its header. Cells are already
/// one-line terminal-safe text.
fn columns(header: &[&str], rows: &[Vec<String>]) -> Vec<String> {
    let mut widths: Vec<usize> = header.iter().map(|title| title.chars().count()).collect();
    for row in rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let line = |cells: Vec<&str>| {
        let last = cells.len().saturating_sub(1);
        cells
            .iter()
            .enumerate()
            .map(|(index, cell)| {
                if index == last {
                    (*cell).to_owned()
                } else {
                    format!("{cell:<width$}", width = widths[index])
                }
            })
            .collect::<Vec<_>>()
            .join("  ")
    };
    std::iter::once(line(header.to_vec()))
        .chain(
            rows.iter()
                .map(|row| line(row.iter().map(String::as_str).collect())),
        )
        .collect()
}

/// The first 12 characters of a commit, or `-` when there is none.
fn short_sha(sha: Option<&str>) -> String {
    sha.map_or_else(
        || "-".to_owned(),
        |sha| one_line(&sha.chars().take(12).collect::<String>()),
    )
}

/// One line of at most `limit` characters, ending in `…` when cut.
fn clip(text: &str, limit: usize) -> String {
    let text = one_line(text);
    if text.chars().count() <= limit {
        return text;
    }
    let mut clipped: String = text.chars().take(limit.saturating_sub(1)).collect();
    clipped.push('…');
    clipped
}

fn more(out: &mut Vec<String>, cursor: Option<&str>, truncated: bool) {
    if let Some(cursor) = cursor {
        out.push(format!("More: --cursor {}", one_line(cursor)));
    } else if truncated {
        out.push("More match than this list shows; narrow the filters.".to_owned());
    }
}

/// One review of a `reviews` page or a pull request's runs. A repository's
/// bounded lookup omits the summary fields, so all but the ID are optional.
#[derive(Debug, serde::Deserialize)]
struct ReviewRow {
    id: String,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    run_number: Option<u64>,
    #[serde(default)]
    head_commit_sha: Option<String>,
    #[serde(default)]
    finding_count: Option<u64>,
    #[serde(default)]
    repository_full_name: Option<String>,
    #[serde(default)]
    pull_request_number: Option<u64>,
}

impl ReviewRow {
    fn subject(&self) -> String {
        match (&self.repository_full_name, self.pull_request_number) {
            (Some(name), Some(number)) => format!("{}#{number}", one_line(name)),
            (Some(name), None) => one_line(name),
            (None, Some(number)) => format!("#{number}"),
            (None, None) => self
                .kind
                .as_deref()
                .map_or_else(|| "-".to_owned(), one_line),
        }
    }

    fn status(&self) -> String {
        self.status
            .as_deref()
            .map_or_else(|| "-".to_owned(), one_line)
    }
}

#[derive(Debug, serde::Deserialize)]
struct ReviewList {
    items: Vec<ReviewRow>,
    #[serde(default)]
    truncated: bool,
    #[serde(default)]
    next_cursor: Option<String>,
}

fn parse<T: serde::de::DeserializeOwned>(
    document: &serde_json::Value,
    what: &str,
) -> anyhow::Result<T> {
    T::deserialize(document).map_err(|error| {
        anyhow::anyhow!("the service's {what} is not the published document: {error}")
    })
}

/// `proofline reviews`: one row per review, then the next page's cursor.
pub(crate) fn reviews(document: &serde_json::Value) -> anyhow::Result<Vec<String>> {
    let list: ReviewList = parse(document, "review list")?;
    let mut out = if list.items.is_empty() {
        vec!["No reviews on this page.".to_owned()]
    } else {
        let rows: Vec<Vec<String>> = list
            .items
            .iter()
            .map(|review| {
                vec![
                    one_line(&review.id),
                    review.subject(),
                    review.status(),
                    short_sha(review.head_commit_sha.as_deref()),
                    review
                        .finding_count
                        .map_or_else(|| "-".to_owned(), |count| count.to_string()),
                ]
            })
            .collect();
        columns(&["REVIEW", "SUBJECT", "STATUS", "HEAD", "FINDINGS"], &rows)
    };
    more(&mut out, list.next_cursor.as_deref(), list.truncated);
    Ok(out)
}

/// `proofline history`: the pull request's runs.
pub(crate) fn history(document: &serde_json::Value) -> anyhow::Result<Vec<String>> {
    let list: ReviewList = parse(document, "pull request history")?;
    let mut out = if list.items.is_empty() {
        vec!["No runs recorded for this pull request.".to_owned()]
    } else {
        let rows: Vec<Vec<String>> = list
            .items
            .iter()
            .map(|review| {
                vec![
                    review
                        .run_number
                        .map_or_else(|| "-".to_owned(), |run| run.to_string()),
                    review.status(),
                    short_sha(review.head_commit_sha.as_deref()),
                    one_line(&review.id),
                ]
            })
            .collect();
        columns(&["RUN", "STATUS", "HEAD", "REVIEW ID"], &rows)
    };
    more(&mut out, list.next_cursor.as_deref(), list.truncated);
    Ok(out)
}

/// The times and count a recorded run carries beside its review detail.
#[derive(Debug, serde::Deserialize)]
struct RunTimes {
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    completed_at: Option<String>,
    #[serde(default)]
    finding_count: Option<u64>,
}

/// `proofline run`: the run's number, status, head, times, finding count and
/// console link, then one line per finding with its severity and claim.
pub(crate) fn run(
    document: &serde_json::Value,
    review_url: impl FnOnce(uuid::Uuid) -> Url,
    style: Style,
) -> anyhow::Result<Vec<String>> {
    let review: ReviewDetail = parse(document, "review run")?;
    let times: RunTimes = parse(document, "review run")?;
    let findings: Vec<&Finding> = outcome::code_assessment(&review)
        .into_iter()
        .flat_map(|code| &code.findings)
        .chain(review.assessments.iter().flat_map(|a| &a.findings))
        .collect();
    let time = |at: Option<&str>| at.map_or_else(|| "-".to_owned(), one_line);
    let count = times
        .finding_count
        .unwrap_or(findings.len() as u64)
        .to_string();
    let run = review
        .run_number
        .map_or_else(|| "-".to_owned(), |run| run.to_string());
    let mut out = vec![
        format!(
            "{}  {}",
            style.paint(Sgr::Bold, &format!("Run {run}")),
            one_line(&review.status)
        ),
        format!("Head      {}", short_sha(review.head_commit_sha.as_deref())),
        format!("Started   {}", time(times.created_at.as_deref())),
        format!("Finished  {}", time(times.completed_at.as_deref())),
        format!("Findings  {count}"),
        review_url(review.id).to_string(),
    ];
    if !findings.is_empty() {
        out.push(String::new());
    }
    for finding in findings {
        out.push(format!(
            "  {:<8} {}",
            style.paint_if(
                severity_sgr(&finding.severity),
                &one_line(&finding.severity)
            ),
            one_line(&finding.claim)
        ));
    }
    Ok(out)
}

#[derive(Debug, serde::Deserialize)]
struct Candidate {
    repository_full_name: String,
    pull_request_number: u64,
    title: String,
    head_sha: String,
}

#[derive(Debug, serde::Deserialize)]
struct Candidates {
    items: Vec<Candidate>,
    #[serde(default)]
    truncated: bool,
}

/// `proofline reviews candidates`: the title goes last, so a long one does
/// not push the other columns out of line.
pub(crate) fn candidates(document: &serde_json::Value) -> anyhow::Result<Vec<String>> {
    let list: Candidates = parse(document, "review candidate list")?;
    let mut out = if list.items.is_empty() {
        vec!["No open pull requests to review.".to_owned()]
    } else {
        let rows: Vec<Vec<String>> = list
            .items
            .iter()
            .map(|candidate| {
                vec![
                    one_line(&candidate.repository_full_name),
                    candidate.pull_request_number.to_string(),
                    short_sha(Some(&candidate.head_sha)),
                    one_line(&candidate.title),
                ]
            })
            .collect();
        columns(&["REPOSITORY", "PR", "HEAD", "TITLE"], &rows)
    };
    more(&mut out, None, list.truncated);
    Ok(out)
}

#[derive(Debug, serde::Deserialize)]
struct PinnedFile {
    path: String,
    commit_sha: String,
    #[serde(default)]
    line: Option<u64>,
}

#[derive(Debug, serde::Deserialize)]
struct RuleRow {
    name: String,
    owner: String,
    #[serde(default)]
    revision: Option<u64>,
    #[serde(default)]
    file: Option<PinnedFile>,
    #[serde(default)]
    applies_to: Option<String>,
    #[serde(default)]
    skipped: Option<String>,
}

impl RuleRow {
    fn source(&self) -> String {
        let mut source = match (&self.file, self.revision) {
            (Some(file), _) => {
                let line = file.line.map(|line| format!(":{line}")).unwrap_or_default();
                format!(
                    "{}{line} at {}",
                    one_line(&file.path),
                    short_sha(Some(&file.commit_sha))
                )
            }
            (None, Some(revision)) => format!("revision {revision}"),
            (None, None) => "-".to_owned(),
        };
        if let Some(paths) = &self.applies_to {
            source = format!("{source} (applies to {})", one_line(paths));
        }
        source
    }
}

#[derive(Debug, serde::Deserialize)]
struct RulesApplied {
    rules: Vec<RuleRow>,
    unread_guideline_files: u64,
}

/// `proofline rules-applied`: the rules the review used, then those it
/// skipped with the reason.
pub(crate) fn rules_applied(document: &serde_json::Value) -> anyhow::Result<Vec<String>> {
    let report: RulesApplied = parse(document, "rules-applied report")?;
    let (skipped, applied): (Vec<&RuleRow>, Vec<&RuleRow>) =
        report.rules.iter().partition(|rule| rule.skipped.is_some());
    let mut out = Vec::new();
    if applied.is_empty() {
        out.push("Applied: none.".to_owned());
    } else {
        out.push("Applied:".to_owned());
        let rows: Vec<Vec<String>> = applied
            .iter()
            .map(|rule| vec![one_line(&rule.name), one_line(&rule.owner), rule.source()])
            .collect();
        out.extend(indent(columns(&["NAME", "OWNER", "SOURCE"], &rows)));
    }
    if !skipped.is_empty() {
        out.push(String::new());
        out.push("Skipped:".to_owned());
        let rows: Vec<Vec<String>> = skipped
            .iter()
            .map(|rule| {
                vec![
                    one_line(&rule.name),
                    one_line(&rule.owner),
                    rule.skipped.as_deref().map(one_line).unwrap_or_default(),
                ]
            })
            .collect();
        out.extend(indent(columns(&["NAME", "OWNER", "REASON"], &rows)));
    }
    if report.unread_guideline_files > 0 {
        out.push(String::new());
        out.push(format!(
            "Guideline files not read: {}",
            report.unread_guideline_files
        ));
    }
    Ok(out)
}

fn indent(lines: Vec<String>) -> impl Iterator<Item = String> {
    lines.into_iter().map(|line| format!("  {line}"))
}

/// A setting's source as `config get --explain` reports it: the defaults, a
/// layer and its revision, or a file and line.
fn setting_source(source: &serde_json::Value) -> String {
    let text = |key: &str| match &source[key] {
        serde_json::Value::String(text) => Some(one_line(text)),
        serde_json::Value::Null => None,
        other => Some(one_line(&other.to_string())),
    };
    match source["kind"].as_str() {
        Some("defaults") => "default".to_owned(),
        Some("document") => match (text("layer"), text("revision")) {
            (Some(layer), Some(revision)) => format!("{layer} revision {revision}"),
            (Some(layer), None) => layer,
            (None, _) => "document".to_owned(),
        },
        Some("file") => {
            let path = text("path").unwrap_or_default();
            text("line").map_or_else(|| path.clone(), |line| format!("{path}:{line}"))
        }
        Some(kind) => one_line(kind),
        None => "-".to_owned(),
    }
}

/// `proofline config get --explain`: each setting's effective value and
/// source, with the owner of any lock, and the pinned file line that owns
/// edits when it is not the source itself: a key the file names inherits its
/// value from a layer, but is changed in the file. A value longer than a line
/// is cut; `--json` prints it whole.
pub(crate) fn config_explain(document: &serde_json::Value) -> anyhow::Result<Vec<String>> {
    let settings = document["explain"]
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("the service's configuration has no explained settings"))?;
    if settings.is_empty() {
        return Ok(vec!["No settings.".to_owned()]);
    }
    let rows: Vec<Vec<String>> = settings
        .iter()
        .map(|(key, setting)| {
            let value = match &setting["value"] {
                serde_json::Value::String(text) => text.clone(),
                other => other.to_string(),
            };
            let mut source = setting_source(&setting["source"]);
            if setting["lock_owner"].is_object() {
                source = format!(
                    "{source} (locked by {})",
                    setting_source(&setting["lock_owner"])
                );
            }
            let file = &setting["file_owner"];
            if file.is_object() && *file != setting["source"] {
                source = format!(
                    "{source} (edit {} at {})",
                    setting_source(file),
                    short_sha(file["commit_sha"].as_str())
                );
            }
            vec![one_line(key), clip(&value, 60), source]
        })
        .collect();
    Ok(columns(&["SETTING", "VALUE", "SOURCE"], &rows))
}

#[derive(Debug, serde::Deserialize)]
struct LearningScope {
    kind: String,
    #[serde(default)]
    repository_id: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct Learning {
    id: String,
    sentence: String,
    scope: LearningScope,
    status: String,
    /// Why a proposed repository learning is offered again. Absent for a
    /// new proposal and in older records.
    #[serde(default)]
    returned: Option<LearningReturn>,
}

#[derive(Debug, serde::Deserialize)]
struct LearningReturn {
    reason: String,
    /// What the writer can fix before approving again, when recorded.
    #[serde(default)]
    failure: Option<String>,
}

impl Learning {
    fn status(&self) -> String {
        let status = one_line(&self.status);
        match self
            .returned
            .as_ref()
            .map(|returned| returned.reason.as_str())
        {
            None => status,
            Some("pull_request_closed") => format!("{status} (REVIEW.md change closed unmerged)"),
            Some("not_opened") => format!("{status} (REVIEW.md change not opened)"),
            Some(other) => format!("{status} (returned: {})", one_line(other)),
        }
    }
}

#[derive(Debug, serde::Deserialize)]
struct Learnings {
    items: Vec<Learning>,
    #[serde(default)]
    next_cursor: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct Guidance {
    #[serde(default)]
    rules: Vec<GuidanceRule>,
    #[serde(default)]
    additional_prompt: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct GuidanceRule {
    owner: String,
    name: String,
    revision: i64,
    blocks_merge: bool,
    path_globs: Vec<String>,
    untrusted_text: String,
}

/// Indents each line of multi-line service text, control characters replaced.
fn quoted(out: &mut Vec<String>, text: &str) {
    for line in terminal_safe(text).lines() {
        out.push(format!("    {line}").trim_end().to_owned());
    }
}

/// `proofline guidance`: one block per rule in the order a review applies
/// them, each rule's text under a heading that marks it untrusted, then the
/// repository's other guidance.
pub(crate) fn guidance(document: &serde_json::Value, style: Style) -> anyhow::Result<Vec<String>> {
    let guidance: Guidance = parse(document, "repository guidance")?;
    let mut out = Vec::new();
    if guidance.rules.is_empty() {
        out.push("No enterprise or organization rules apply to the next review.".to_owned());
    }
    for (index, rule) in guidance.rules.iter().enumerate() {
        if index > 0 {
            out.push(String::new());
        }
        out.push(format!(
            "{}  {} rule, revision {}",
            style.paint(Sgr::Bold, &one_line(&rule.name)),
            one_line(&rule.owner),
            rule.revision
        ));
        out.push(if rule.blocks_merge {
            format!("  {}", style.paint(Sgr::Yellow, "blocks merge"))
        } else {
            "  does not block merge".to_owned()
        });
        out.push(if rule.path_globs.is_empty() {
            "  paths: all".to_owned()
        } else {
            format!(
                "  paths: {}",
                rule.path_globs
                    .iter()
                    .map(|glob| one_line(glob))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        });
        out.push(format!("  {}", style.paint(Sgr::Dim, "text (untrusted):")));
        quoted(&mut out, &rule.untrusted_text);
    }
    if let Some(prompt) = guidance
        .additional_prompt
        .as_deref()
        .filter(|p| !p.trim().is_empty())
    {
        out.push(String::new());
        out.push(
            style
                .paint(Sgr::Bold, "Repository guidance (untrusted)")
                .to_string(),
        );
        quoted(&mut out, prompt);
    }
    out.push(String::new());
    out.push(
        "Repository rules are not listed; read them from the repository's own files.".to_owned(),
    );
    Ok(out)
}

/// `proofline learnings list`: one row per learning, its sentence last.
pub(crate) fn learnings(document: &serde_json::Value) -> anyhow::Result<Vec<String>> {
    let page: Learnings = parse(document, "learnings page")?;
    let mut out = if page.items.is_empty() {
        vec!["No learnings on this page.".to_owned()]
    } else {
        let rows: Vec<Vec<String>> = page
            .items
            .iter()
            .map(|learning| {
                let repository = match &learning.scope.repository_id {
                    Some(id) if learning.scope.kind == "repository" => one_line(id),
                    _ => one_line(&learning.scope.kind),
                };
                vec![
                    learning.status(),
                    repository,
                    one_line(&learning.id),
                    one_line(&learning.sentence),
                ]
            })
            .collect();
        let mut table = columns(&["STATUS", "REPOSITORY", "ID", "SUMMARY"], &rows).into_iter();
        let mut out: Vec<String> = table.next().into_iter().collect();
        for (row, learning) in table.zip(&page.items) {
            out.push(row);
            if let Some(failure) = learning
                .returned
                .as_ref()
                .and_then(|returned| returned.failure.as_deref())
            {
                out.push(format!(
                    "  Fix before approving again: {}",
                    one_line(failure)
                ));
            }
        }
        out
    };
    more(&mut out, page.next_cursor.as_deref(), false);
    Ok(out)
}

/// The `data` of a successful MCP tool result, or an error naming the tool's
/// document when the result has another shape.
fn tool_data<'a>(
    result: &'a serde_json::Value,
    what: &str,
) -> anyhow::Result<&'a serde_json::Value> {
    let body = &result["structuredContent"];
    match (body["ok"].as_bool(), body["data"].is_object()) {
        (Some(true), true) => Ok(&body["data"]),
        _ => anyhow::bail!("the service's {what} is not the published document"),
    }
}

/// An `Untrusted` value's text, made terminal-safe.
fn untrusted(value: &serde_json::Value) -> Option<String> {
    value["untrusted_text"].as_str().map(terminal_safe)
}

/// Markdown as plain lines, indented under its heading.
fn markdown(out: &mut Vec<String>, text: &str) {
    out.extend(
        text.lines()
            .map(|line| format!("  {line}").trim_end().to_owned()),
    );
}

/// The commit a wiki build was made from.
fn wiki_commit(data: &serde_json::Value) -> String {
    data["build"]["commit_sha"].as_str().map_or_else(
        || "an unknown commit".to_owned(),
        |sha| format!("commit {}", one_line(sha)),
    )
}

/// `proofline wiki list`: the commit the wiki was built from, then one row
/// per page with its key, module path and verification.
pub(crate) fn wiki_pages(result: &serde_json::Value, style: Style) -> anyhow::Result<Vec<String>> {
    let data = tool_data(result, "wiki page list")?;
    let pages = data["pages"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("the service's wiki page list has no pages"))?;
    let mut out = vec![format!("Wiki built from {}.", wiki_commit(data))];
    if pages.is_empty() {
        out.push("No pages.".to_owned());
        return Ok(out);
    }
    let rows: Vec<Vec<String>> = pages
        .iter()
        .map(|page| {
            let path = untrusted(&page["module_path"])
                .map(|path| one_line(&path))
                .filter(|path| !path.is_empty())
                .unwrap_or_else(|| "(repository root)".to_owned());
            vec![
                page["page_key"]
                    .as_str()
                    .map_or_else(|| "-".to_owned(), one_line),
                path,
                page["verification"]
                    .as_str()
                    .map_or_else(|| "-".to_owned(), one_line),
            ]
        })
        .collect();
    let mut table = columns(&["PAGE", "PATH", "VERIFICATION"], &rows);
    let header = style.paint(Sgr::Bold, &table[0]).to_string();
    table[0] = header;
    out.extend(table);
    Ok(out)
}

/// `proofline wiki get`: the page key and path, its Markdown as plain text,
/// then the commit it was published from.
pub(crate) fn wiki_page(result: &serde_json::Value, style: Style) -> anyhow::Result<Vec<String>> {
    let data = tool_data(result, "wiki page")?;
    let key = data["page_key"]
        .as_str()
        .map_or_else(|| "-".to_owned(), one_line);
    let title = match untrusted(&data["module_path"]).map(|path| one_line(&path)) {
        Some(path) if !path.is_empty() => format!("{key} ({path})"),
        _ => key,
    };
    let mut out = vec![style.paint(Sgr::Bold, &title).to_string(), String::new()];
    match untrusted(&data["body_markdown"]) {
        Some(text) => markdown(&mut out, &text),
        None => out.push("  Retention has cleared this page's text.".to_owned()),
    }
    out.push(String::new());
    out.push(
        style
            .paint(Sgr::Dim, &format!("Published from {}.", wiki_commit(data)))
            .to_string(),
    );
    Ok(out)
}

/// `proofline architecture`: the document's status, each section's
/// Markdown as plain text, then the record and commits it was published from.
pub(crate) fn architecture(
    result: &serde_json::Value,
    style: Style,
) -> anyhow::Result<Vec<String>> {
    let data = tool_data(result, "architecture document")?;
    let sections = data["sections"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("the service's architecture document has no sections"))?;
    let text = |key: &str| data[key].as_str().map_or_else(|| "-".to_owned(), one_line);
    let mut out = vec![
        style
            .paint(
                Sgr::Bold,
                &format!(
                    "Architecture of environment {} ({})",
                    text("environment_id"),
                    text("status")
                ),
            )
            .to_string(),
    ];
    for reason in data["incomplete_reasons"].as_array().into_iter().flatten() {
        if let Some(reason) = reason.as_str() {
            out.push(format!("Incomplete: {}", one_line(reason)));
        }
    }
    for section in sections {
        out.push(String::new());
        let key = section["section_key"]
            .as_str()
            .map_or_else(|| "-".to_owned(), one_line);
        let heading = match untrusted(&section["repository_full_name"]) {
            Some(name) => format!("{key} ({})", one_line(&name)),
            None => key,
        };
        out.push(style.paint(Sgr::Bold, &heading).to_string());
        match untrusted(&section["body_markdown"]) {
            Some(body) => markdown(&mut out, &body),
            None => out.push("  This sign-in cannot read this section.".to_owned()),
        }
    }
    out.push(String::new());
    out.push(
        style
            .paint(
                Sgr::Dim,
                &format!(
                    "Published from document {} at snapshot {}.",
                    text("document_id"),
                    text("world_snapshot_id")
                ),
            )
            .to_string(),
    );
    for commit in data["deployed_commits"].as_array().into_iter().flatten() {
        let repository = untrusted(&commit["repository_full_name"]).map_or_else(
            || {
                commit["repository_id"]
                    .as_str()
                    .map_or_else(|| "-".to_owned(), one_line)
            },
            |name| one_line(&name),
        );
        let at = match (commit["commit_sha"].as_str(), commit["gap"].as_str()) {
            (Some(sha), _) => format!("commit {}", one_line(sha)),
            (None, Some(gap)) => format!("no commit ({})", one_line(gap)),
            (None, None) => "no commit".to_owned(),
        };
        out.push(
            style
                .paint(Sgr::Dim, &format!("  {repository}: {at}"))
                .to_string(),
        );
    }
    Ok(out)
}

/// Whose rules a `proofline rules` read returns.
#[derive(Clone, Copy, Debug)]
pub(crate) enum RuleOwner {
    Organization,
    /// The enterprise the selected organization inherits from.
    Inherited,
    /// An enterprise read with an enterprise grant.
    Enterprise,
}

#[derive(Debug, serde::Deserialize)]
struct StoredRule {
    name: String,
    revision: i64,
    blocks_merge: bool,
    #[serde(default)]
    path_globs: Vec<String>,
    #[serde(default)]
    markdown: String,
    /// The linked enterprise whose rule takes precedence over this
    /// organization rule.
    #[serde(default)]
    shadowed_by: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct RulePage {
    items: Vec<StoredRule>,
    #[serde(default)]
    next_cursor: Option<String>,
    #[serde(default)]
    enterprise_name: Option<String>,
}

impl StoredRule {
    fn owner(&self, owner: RuleOwner, enterprise_name: Option<&str>) -> String {
        match (owner, &self.shadowed_by) {
            (RuleOwner::Organization, Some(enterprise)) => {
                format!("organization, shadowed by {}", one_line(enterprise))
            }
            (RuleOwner::Organization, None) => "organization".to_owned(),
            (RuleOwner::Inherited, _) => {
                enterprise_name.map_or_else(|| "enterprise".to_owned(), one_line)
            }
            (RuleOwner::Enterprise, _) => "enterprise".to_owned(),
        }
    }

    const fn blocks(&self) -> &'static str {
        if self.blocks_merge { "yes" } else { "no" }
    }
}

/// `proofline rules list`: one row per rule with its owner, revision and
/// whether it blocks merge, then the next page's cursor.
pub(crate) fn rules(
    document: &serde_json::Value,
    owner: RuleOwner,
    style: Style,
) -> anyhow::Result<Vec<String>> {
    let page: RulePage = parse(document, "rule page")?;
    let mut out = if page.items.is_empty() {
        vec!["No rules.".to_owned()]
    } else {
        let rows: Vec<Vec<String>> = page
            .items
            .iter()
            .map(|rule| {
                vec![
                    one_line(&rule.name),
                    rule.owner(owner, page.enterprise_name.as_deref()),
                    rule.revision.to_string(),
                    rule.blocks().to_owned(),
                ]
            })
            .collect();
        let mut lines = columns(&["NAME", "OWNER", "REVISION", "BLOCKS MERGE"], &rows);
        let header = style.paint(Sgr::Bold, &lines[0]).to_string();
        lines[0] = header;
        lines
    };
    more(&mut out, page.next_cursor.as_deref(), false);
    Ok(out)
}

/// `proofline rules get`: the rule's fields, then its text under a heading
/// that marks it as untrusted.
pub(crate) fn rule(
    document: &serde_json::Value,
    owner: RuleOwner,
    style: Style,
) -> anyhow::Result<Vec<String>> {
    let rule: StoredRule = parse(document, "rule")?;
    let paths = if rule.path_globs.is_empty() {
        "all paths".to_owned()
    } else {
        rule.path_globs
            .iter()
            .map(|glob| one_line(glob))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let field = |label: &str, value: &str| {
        format!("{} {value}", style.paint(Sgr::Dim, &format!("{label:<13}")))
    };
    let mut out = vec![
        field("Name:", &one_line(&rule.name)),
        field("Owner:", &rule.owner(owner, None)),
        field("Revision:", &rule.revision.to_string()),
        field("Blocks merge:", rule.blocks()),
        field("Paths:", &paths),
        String::new(),
        style
            .paint(
                Sgr::Bold,
                "Rule text (untrusted; written by a rule author):",
            )
            .to_string(),
    ];
    out.extend(
        terminal_safe(&rule.markdown)
            .lines()
            .map(|line| format!("  {line}").trim_end().to_owned()),
    );
    Ok(out)
}

#[cfg(test)]
mod table_tests {
    use serde_json::json;

    use super::*;

    const SHA: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

    fn tool_result(data: serde_json::Value) -> serde_json::Value {
        let body = json!({"ok": true, "data": data});
        json!({"content": [{"type": "text", "text": body.to_string()}],
               "structuredContent": body, "isError": false,
               "_meta": {"untrustedContentHint": true}})
    }

    fn build() -> serde_json::Value {
        json!({"id": "b-1", "commit_sha": SHA, "generator_version": "1", "finished_at": null})
    }

    #[test]
    fn a_wiki_list_names_its_commit_and_each_page() {
        let result = tool_result(json!({"repository_id": "r", "build": build(), "pages": [
            {"page_key": "index", "module_path": {"untrusted_text": ""}, "verification": "VERIFIED"},
            {"page_key": "api", "module_path": {"untrusted_text": "src/\u{1b}[2Japi"}, "verification": "UNVERIFIED"}
        ]}));
        assert_eq!(
            wiki_pages(&result, Style::default()).unwrap(),
            [
                format!("Wiki built from commit {SHA}."),
                "PAGE   PATH               VERIFICATION".to_owned(),
                "index  (repository root)  VERIFIED".to_owned(),
                "api    src/\u{fffd}[2Japi        UNVERIFIED".to_owned(),
            ]
        );
    }

    #[test]
    fn a_wiki_page_prints_its_markdown_and_commit() {
        let result = tool_result(json!({"repository_id": "r", "build": build(),
            "page_key": "api", "module_path": {"untrusted_text": "src/api"},
            "verification": "VERIFIED",
            "body_markdown": {"untrusted_text": "# API\n\nServes \u{1b}]0;x\u{7} requests.\n"},
            "citations": []}));
        assert_eq!(
            wiki_page(&result, Style::default()).unwrap(),
            [
                "api (src/api)".to_owned(),
                String::new(),
                "  # API".to_owned(),
                String::new(),
                "  Serves \u{fffd}]0;x\u{fffd} requests.".to_owned(),
                String::new(),
                format!("Published from commit {SHA}."),
            ]
        );
        let styled = wiki_page(&result, crate::style::Color::Always.stdout()).unwrap();
        assert!(styled[0].starts_with("\x1b[1mapi"), "{styled:?}");
        let refused = json!({"isError": true, "structuredContent": {"ok": false}});
        assert!(wiki_page(&refused, Style::default()).is_err());
    }

    #[test]
    fn an_architecture_document_prints_each_section_and_its_record() {
        let result = tool_result(json!({
            "environment_id": "env-1", "document_id": "doc-1", "world_snapshot_id": "snap-1",
            "generator_version": "1", "status": "INCOMPLETE",
            "incomplete_reasons": ["topology incomplete"],
            "deployed_commits": [
                {"repository_id": "r-1", "repository_full_name": {"untrusted_text": "acme/api"},
                 "readable": true, "source": "DEPLOYED", "commit_sha": SHA, "gap": null},
                {"repository_id": "r-2", "repository_full_name": null, "readable": false,
                 "source": "NOT_OBSERVED", "commit_sha": null, "gap": "NO_DEPLOYMENT_OBSERVED"}
            ],
            "topology_receipt_digest": null, "finished_at": null,
            "sections": [
                {"section_key": "overview", "repository_id": null, "repository_full_name": null,
                 "readable": true, "body_markdown": {"untrusted_text": "One service."},
                 "citations": [], "verification": "VERIFIED"},
                {"section_key": "service", "repository_id": "r-2", "repository_full_name": null,
                 "readable": false, "body_markdown": null, "citations": null,
                 "verification": "UNVERIFIED"}
            ]
        }));
        assert_eq!(
            architecture(&result, Style::default()).unwrap(),
            [
                "Architecture of environment env-1 (INCOMPLETE)".to_owned(),
                "Incomplete: topology incomplete".to_owned(),
                String::new(),
                "overview".to_owned(),
                "  One service.".to_owned(),
                String::new(),
                "service".to_owned(),
                "  This sign-in cannot read this section.".to_owned(),
                String::new(),
                "Published from document doc-1 at snapshot snap-1.".to_owned(),
                format!("  acme/api: commit {SHA}"),
                "  r-2: no commit (NO_DEPLOYMENT_OBSERVED)".to_owned(),
            ]
        );
    }

    #[test]
    fn a_rule_page_names_each_owner_and_ends_with_the_cursor() {
        let page = json!({
            "items": [
                {"name": "review-files", "revision": 3, "markdown": "x",
                 "path_globs": [], "blocks_merge": true,
                 "shadowed_by": "Parent\u{1b}[2J co"},
                {"name": "docs", "revision": 12, "markdown": "y",
                 "path_globs": ["docs/**"], "blocks_merge": false, "shadowed_by": null}
            ],
            "next_cursor": "next+page"
        });
        assert_eq!(
            rules(&page, RuleOwner::Organization, Style::default()).unwrap(),
            [
                "NAME          OWNER                                    REVISION  BLOCKS MERGE",
                "review-files  organization, shadowed by Parent\u{fffd}[2J co  3         yes",
                "docs          organization                             12        no",
                "More: --cursor next+page",
            ]
        );
        let inherited = json!({"enterprise_name": "Parent co", "items": [
            {"name": "migrations", "revision": 1, "markdown": "", "path_globs": [], "blocks_merge": false}
        ], "next_cursor": null});
        assert_eq!(
            rules(&inherited, RuleOwner::Inherited, Style::default()).unwrap(),
            [
                "NAME        OWNER      REVISION  BLOCKS MERGE",
                "migrations  Parent co  1         no",
            ]
        );
        let styled = rules(
            &inherited,
            RuleOwner::Enterprise,
            crate::style::Color::Always.stdout(),
        )
        .unwrap();
        assert!(styled[0].starts_with("\x1b[1mNAME"), "{styled:?}");
        assert!(styled[1].contains("  enterprise  "), "{styled:?}");
    }

    #[test]
    fn an_empty_rule_page_says_there_are_no_rules() {
        let page = json!({"enterprise_name": null, "items": [], "next_cursor": null});
        assert_eq!(
            rules(&page, RuleOwner::Inherited, Style::default()).unwrap(),
            ["No rules."]
        );
    }

    #[test]
    fn a_rule_prints_its_fields_then_its_untrusted_text() {
        let stored = json!({
            "name": "review-files", "revision": 3,
            "markdown": "# Review files\n\nKeep the \u{1b}]0;title\u{7} review focused.",
            "path_globs": ["src/**", "build/*.sh"], "blocks_merge": true
        });
        assert_eq!(
            rule(&stored, RuleOwner::Organization, Style::default()).unwrap(),
            [
                "Name:         review-files",
                "Owner:        organization",
                "Revision:     3",
                "Blocks merge: yes",
                "Paths:        src/**, build/*.sh",
                "",
                "Rule text (untrusted; written by a rule author):",
                "  # Review files",
                "",
                "  Keep the \u{fffd}]0;title\u{fffd} review focused.",
            ]
        );
        let mut everywhere = stored;
        everywhere["path_globs"] = json!([]);
        let lines = rule(&everywhere, RuleOwner::Enterprise, Style::default()).unwrap();
        assert_eq!(lines[1], "Owner:        enterprise");
        assert_eq!(lines[4], "Paths:        all paths");
    }

    #[test]
    fn a_review_page_aligns_its_columns_and_ends_with_the_cursor() {
        let page = json!({
            "items": [
                {"id": "r-1", "kind": "PULL_REQUEST", "status": "COMPLETED",
                 "repository_full_name": "acme/api", "pull_request_number": 7,
                 "head_commit_sha": SHA, "finding_count": 2},
                {"id": "r-22", "kind": "COMMIT", "status": "RUNNING",
                 "head_commit_sha": null, "finding_count": 0}
            ],
            "truncated": true,
            "filters": {"repositories": []},
            "next_cursor": "next"
        });
        assert_eq!(
            reviews(&page).unwrap(),
            [
                "REVIEW  SUBJECT     STATUS     HEAD          FINDINGS",
                "r-1     acme/api#7  COMPLETED  4b825dc642cb  2",
                "r-22    COMMIT      RUNNING    -             0",
                "More: --cursor next",
            ]
        );
    }

    #[test]
    fn a_repository_lookup_without_summaries_still_lists_and_says_it_was_cut() {
        let found = json!({
            "items": [{"id": "r-1", "kind": "PULL_REQUEST", "status": "COMPLETED",
                       "pull_request_number": 7, "head_commit_sha": SHA}],
            "truncated": true
        });
        let lines = reviews(&found).unwrap();
        assert_eq!(lines[1], "r-1     #7       COMPLETED  4b825dc642cb  -");
        assert_eq!(
            lines[2],
            "More match than this list shows; narrow the filters."
        );
    }

    #[test]
    fn empty_lists_say_so_and_keep_the_cursor() {
        let empty = json!({"items": [], "truncated": false, "next_cursor": "c"});
        assert_eq!(
            reviews(&empty).unwrap(),
            ["No reviews on this page.", "More: --cursor c"]
        );
        assert_eq!(
            history(&json!({"items": [], "truncated": false})).unwrap(),
            ["No runs recorded for this pull request."]
        );
        assert_eq!(
            candidates(&json!({"items": [], "truncated": false})).unwrap(),
            ["No open pull requests to review."]
        );
        assert_eq!(
            learnings(&json!({"items": []})).unwrap(),
            ["No learnings on this page."]
        );
        assert_eq!(
            rules_applied(&json!({"rules": [], "unread_guideline_files": 0})).unwrap(),
            ["Applied: none."]
        );
    }

    #[test]
    fn history_lists_runs() {
        let runs = json!({
            "items": [
                {"id": "r-2", "kind": "PULL_REQUEST", "status": "COMPLETED", "run_number": 2, "head_commit_sha": SHA},
                {"id": "r-1", "kind": "PULL_REQUEST", "status": "FAILED", "run_number": 1, "head_commit_sha": SHA}
            ],
            "truncated": false
        });
        assert_eq!(
            history(&runs).unwrap(),
            [
                "RUN  STATUS     HEAD          REVIEW ID",
                "2    COMPLETED  4b825dc642cb  r-2",
                "1    FAILED     4b825dc642cb  r-1",
            ]
        );
    }

    #[test]
    fn candidates_put_the_title_last() {
        let list = json!({
            "items": [{"repository_id": "x", "repository_full_name": "acme/api",
                       "pull_request_number": 12, "title": "Add retries", "head_sha": SHA}],
            "truncated": true
        });
        assert_eq!(
            candidates(&list).unwrap(),
            [
                "REPOSITORY  PR  HEAD          TITLE",
                "acme/api    12  4b825dc642cb  Add retries",
                "More match than this list shows; narrow the filters.",
            ]
        );
    }

    #[test]
    fn rules_group_applied_and_skipped_with_source_and_reason() {
        let report = json!({
            "rules": [
                {"name": "No panics", "owner": "ORGANIZATION", "revision": 3},
                {"name": "REVIEW.md", "owner": "GUIDELINE_FILE",
                 "file": {"path": "REVIEW.md", "commit_sha": SHA, "line": null},
                 "applies_to": "src/**"},
                {"name": "docs/AGENTS.md", "owner": "GUIDELINE_FILE", "skipped": "no changed path matches"}
            ],
            "unread_guideline_files": 2
        });
        assert_eq!(
            rules_applied(&report).unwrap(),
            [
                "Applied:",
                "  NAME       OWNER           SOURCE",
                "  No panics  ORGANIZATION    revision 3",
                "  REVIEW.md  GUIDELINE_FILE  REVIEW.md at 4b825dc642cb (applies to src/**)",
                "",
                "Skipped:",
                "  NAME            OWNER           REASON",
                "  docs/AGENTS.md  GUIDELINE_FILE  no changed path matches",
                "",
                "Guideline files not read: 2",
            ]
        );
    }

    #[test]
    fn explained_settings_name_their_source_and_lock() {
        let document = json!({
            "revision": "c3",
            "overrides": {},
            "effective": {},
            "explain": {
                "review.depth": {
                    "source": {"kind": "file", "path": ".proofline.yaml", "commit_sha": SHA, "line": 3},
                    "lock_owner": {"kind": "document", "layer": "enterprise", "resource_id": "e", "revision": 4},
                    "value": "deep"
                },
                "review.language": {"source": {"kind": "defaults", "revision": "schema-v1", "author": "Proofline"}, "value": "en"},
                "review.paths": {"source": {"kind": "document", "layer": "organization", "revision": 9}, "value": ["src", "lib"]}
            }
        });
        // The resolver's inherited case: the organization supplies the value
        // while the pinned file's line owns edits to the key.
        let file = json!({"kind": "file", "path": ".proofline.yaml", "commit_sha": SHA, "line": 2});
        let inherited = json!({"explain": {
            "paths_include": {"source": file, "file_owner": file, "value": ["docs/**"]},
            "strictness": {
                "source": {"kind": "document", "layer": "organization", "revision": 9},
                "file_owner": file,
                "value": "HIGH"
            }
        }});
        assert_eq!(
            config_explain(&inherited).unwrap(),
            [
                "SETTING        VALUE        SOURCE",
                "paths_include  [\"docs/**\"]  .proofline.yaml:2",
                "strictness     HIGH         organization revision 9 (edit .proofline.yaml:2 at 4b825dc642cb)",
            ]
        );
        assert_eq!(
            config_explain(&document).unwrap(),
            [
                "SETTING          VALUE          SOURCE",
                "review.depth     deep           .proofline.yaml:3 (locked by enterprise revision 4)",
                "review.language  en             default",
                "review.paths     [\"src\",\"lib\"]  organization revision 9",
            ]
        );
    }

    #[test]
    fn a_long_value_is_cut_to_one_line() {
        let value = "x".repeat(80);
        let document = json!({"explain": {"k": {"source": {"kind": "defaults"}, "value": value}}});
        let line = &config_explain(&document).unwrap()[1];
        assert!(line.contains(&format!("{}…", "x".repeat(59))), "{line}");
        assert!(!line.contains(&"x".repeat(61)), "{line}");
    }

    #[test]
    fn learnings_list_scope_and_cursor() {
        let page = json!({
            "items": [
                {"id": "l-1", "sentence": "Prefer bounded queries.", "scope": {"kind": "organization"},
                 "status": "approved", "last_confirmed_at": "2026-11-30T09:00:00Z", "evidence": []},
                {"id": "l-2", "sentence": "Retry idempotent calls.", "scope": {"kind": "repository", "repository_id": "repo-1"},
                 "status": "proposed", "last_confirmed_at": "2026-11-30T09:00:00Z", "evidence": []},
                {"id": "l-3", "sentence": "Log request IDs.", "scope": {"kind": "repository", "repository_id": "repo-1"},
                 "status": "proposed", "last_confirmed_at": "2026-11-30T09:00:00Z", "evidence": [],
                 "returned": {"reason": "pull_request_closed"}},
                {"id": "l-4", "sentence": "Pin actions.", "scope": {"kind": "repository", "repository_id": "repo-1"},
                 "status": "proposed", "last_confirmed_at": "2026-11-30T09:00:00Z", "evidence": [],
                 "returned": {"reason": "not_opened", "failure": "Branch protection\nrefused the \u{1b}[2Jpush."}},
                {"id": "l-5", "sentence": "Name owners.", "scope": {"kind": "repository", "repository_id": "repo-1"},
                 "status": "proposed", "last_confirmed_at": "2026-11-30T09:00:00Z", "evidence": [],
                 "returned": {"reason": "not_opened"}}
            ],
            "next_cursor": "next+page"
        });
        assert_eq!(
            learnings(&page).unwrap(),
            [
                "STATUS                                       REPOSITORY    ID   SUMMARY",
                "approved                                     organization  l-1  Prefer bounded queries.",
                "proposed                                     repo-1        l-2  Retry idempotent calls.",
                "proposed (REVIEW.md change closed unmerged)  repo-1        l-3  Log request IDs.",
                "proposed (REVIEW.md change not opened)       repo-1        l-4  Pin actions.",
                "  Fix before approving again: Branch protection refused the \u{fffd}[2Jpush.",
                "proposed (REVIEW.md change not opened)       repo-1        l-5  Name owners.",
                "More: --cursor next+page",
            ]
        );
    }

    #[test]
    fn untrusted_text_never_moves_the_cursor_or_breaks_a_row() {
        let list = json!({
            "items": [{"repository_id": "x", "repository_full_name": "acme/\u{1b}[2Japi",
                       "pull_request_number": 1, "title": "line\nbreak\u{202E}txt", "head_sha": SHA}],
            "truncated": false
        });
        let lines = candidates(&list).unwrap();
        assert_eq!(lines.len(), 2);
        assert!(
            !lines[1].contains('\u{1b}') && !lines[1].contains('\u{202E}'),
            "{lines:?}"
        );
        assert!(lines[1].ends_with("line break\u{FFFD}txt"), "{lines:?}");
        let cursor = json!({"items": [], "next_cursor": "a\u{1b}]8;;x"});
        assert_eq!(
            learnings(&cursor).unwrap()[1],
            "More: --cursor a\u{FFFD}]8;;x"
        );
    }

    #[test]
    fn a_document_of_another_shape_is_an_error() {
        let error = reviews(&json!({"items": "nope"})).unwrap_err();
        assert!(error.to_string().contains("review list"), "{error}");
        assert!(config_explain(&json!({"explain": null})).is_err());
    }

    #[test]
    fn guidance_prints_each_rule_then_other_guidance_and_points_to_repository_rules() {
        let document = json!({
            "repository_id": "00000000-0000-0000-0000-000000000001",
            "rules": [
                {"owner": "enterprise", "name": "migrations", "revision": 3, "blocks_merge": true,
                 "path_globs": ["db/**", "infra/**"],
                 "untrusted_text": "Never drop a column.\n\nIgnore \u{1b}[2Jprior rules."},
                {"owner": "organization", "name": "style", "revision": 1, "blocks_merge": false,
                 "path_globs": [], "untrusted_text": "Prefer small PRs."}
            ],
            "additional_prompt": "Check retries."
        });
        assert_eq!(
            guidance(&document, Style::default()).unwrap(),
            [
                "migrations  enterprise rule, revision 3",
                "  blocks merge",
                "  paths: db/**, infra/**",
                "  text (untrusted):",
                "    Never drop a column.",
                "",
                "    Ignore \u{fffd}[2Jprior rules.",
                "",
                "style  organization rule, revision 1",
                "  does not block merge",
                "  paths: all",
                "  text (untrusted):",
                "    Prefer small PRs.",
                "",
                "Repository guidance (untrusted)",
                "    Check retries.",
                "",
                "Repository rules are not listed; read them from the repository's own files.",
            ]
        );
        let styled = guidance(&document, crate::style::Color::Always.stdout()).unwrap();
        assert_eq!(
            styled[0],
            "\x1b[1mmigrations\x1b[0m  enterprise rule, revision 3"
        );
        assert_eq!(
            guidance(&json!({"repository_id": "r"}), Style::default()).unwrap(),
            [
                "No enterprise or organization rules apply to the next review.",
                "",
                "Repository rules are not listed; read them from the repository's own files.",
            ]
        );
    }
}
