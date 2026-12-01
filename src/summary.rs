//! GitHub Actions job summary (Markdown) for a pull-request review. Findings
//! quote model output and repository content, which are untrusted, so control
//! characters, Unicode bidirectional controls, raw HTML, Markdown links/images,
//! and table delimiters are escaped before writing. An incomplete review or
//! assessment always names its gaps and never renders as clean.

use std::cmp::Reverse;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use tokio::io::AsyncWriteExt as _;
use url::Url;

use crate::Verdict;
use crate::model::{Assessment, CodeAssessment, Finding, ReviewDetail};
use crate::outcome::{self, Outcome};
use crate::severity::Severity;
use crate::{sarif, text};

/// GitHub Actions drops job summaries larger than 1 MiB.
pub(crate) const MAX_SUMMARY_BYTES: usize = 1024 * 1024;

/// Environment variable GitHub Actions sets to the current step's summary file.
pub(crate) const GITHUB_STEP_SUMMARY_ENV: &str = "GITHUB_STEP_SUMMARY";

/// Where a rendered job summary should be written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SummaryTarget {
    /// Append to a shared summary file such as `GITHUB_STEP_SUMMARY`.
    Append(PathBuf),
    /// Write (creating or replacing) an explicit caller-provided file path.
    Write(PathBuf),
}

/// Resolves `--summary [FILE]` before any network wait so a missing
/// `GITHUB_STEP_SUMMARY` fails immediately instead of after polling.
pub(crate) fn resolve_target(
    flag: Option<Option<&Path>>,
    step_summary_env: Option<OsString>,
) -> anyhow::Result<Option<SummaryTarget>> {
    let Some(explicit) = flag else {
        return Ok(None);
    };
    if let Some(path) = explicit.filter(|path| !path.as_os_str().is_empty()) {
        return Ok(Some(SummaryTarget::Write(path.to_path_buf())));
    }
    let env_path = step_summary_env.filter(|value| !value.to_string_lossy().trim().is_empty());
    let Some(env_path) = env_path else {
        bail!(
            "--summary without a file path requires {GITHUB_STEP_SUMMARY_ENV} to be set, or pass --summary <FILE>"
        );
    };
    Ok(Some(SummaryTarget::Append(PathBuf::from(env_path))))
}

/// Writes or appends `markdown` according to `target`.
pub(crate) async fn write_target(target: &SummaryTarget, markdown: &str) -> anyhow::Result<()> {
    match target {
        SummaryTarget::Write(path) => tokio::fs::write(path, markdown)
            .await
            .with_context(|| format!("could not write job summary to {}", path.display())),
        SummaryTarget::Append(path) => {
            let mut file = tokio::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .await
                .with_context(|| format!("could not open job summary at {}", path.display()))?;
            let existing_len = file
                .metadata()
                .await
                .with_context(|| format!("could not inspect job summary at {}", path.display()))?
                .len();
            if existing_len > 0 {
                file.write_all(b"\n").await.with_context(|| {
                    format!("could not append job summary to {}", path.display())
                })?;
            }
            file.write_all(markdown.as_bytes())
                .await
                .with_context(|| format!("could not append job summary to {}", path.display()))?;
            file.flush()
                .await
                .with_context(|| format!("could not flush job summary at {}", path.display()))
        }
    }
}

/// Renders a pull-request review as a GitHub-Flavored Markdown job summary
/// within `max_bytes`.
pub(crate) fn render(
    review: &ReviewDetail,
    state: Option<Outcome>,
    verdict: Verdict,
    fail_on: Option<Severity>,
    url: &Url,
    max_bytes: usize,
) -> String {
    let mut out = String::new();
    let heading = format!(
        "## Proofline review: {}{}\n\n",
        subject_heading(review),
        commit_suffix(review)
    );
    out.push_str(&heading);

    out.push_str(&status_line(review, state, verdict, fail_on));
    out.push('\n');
    if let Some(reason) = outcome::review_gap(review) {
        let _ = writeln!(out, "- **Review gap:** `{reason}`");
    }
    let _ = writeln!(out, "- **Review page:** [View in Proofline]({url})");

    push_assessments(&mut out, review);
    push_findings(&mut out, review, state, max_bytes);

    if out.len() > max_bytes {
        truncate_utf8(&mut out, max_bytes);
    }
    out
}

fn subject_heading(review: &ReviewDetail) -> String {
    let base = match (&review.repository_full_name, review.pull_request_number) {
        (Some(repo), Some(pr)) => format!("{} #{pr}", escape_inline(repo)),
        (Some(repo), None) => escape_inline(repo),
        _ => escape_inline(&review.kind),
    };
    if let Some(run) = review.run_number {
        format!("{base} (run {run})")
    } else {
        base
    }
}

fn commit_suffix(review: &ReviewDetail) -> String {
    let Some(head) = review.head_commit_sha.as_deref() else {
        return String::new();
    };
    let short = head.get(..12).unwrap_or(head);
    format!(" at `{}`", escape_code_span(short))
}

fn status_line(
    review: &ReviewDetail,
    state: Option<Outcome>,
    verdict: Verdict,
    fail_on: Option<Severity>,
) -> String {
    match state {
        Some(Outcome::Completed) => {
            let counts = match &review.open_items {
                Some(open) if open.open_findings == 0 => "no open findings".to_owned(),
                Some(open) => {
                    let other = open.open_findings.saturating_sub(open.serious_findings);
                    format!(
                        "{} serious, {other} warning open ({} total)",
                        open.serious_findings, open.open_findings
                    )
                }
                None => {
                    let unresolved = collect_unresolved(review).len();
                    if unresolved == 0 {
                        "no unresolved findings recorded".to_owned()
                    } else {
                        format!("{unresolved} unresolved findings recorded")
                    }
                }
            };
            let gate = match (verdict, fail_on) {
                (Verdict::ThresholdReached, Some(threshold)) => {
                    format!(
                        " — failed `--fail-on {}`",
                        threshold.as_str().to_lowercase()
                    )
                }
                (Verdict::Unavailable, Some(threshold)) => format!(
                    " — `--fail-on {}` could not be measured (`open_items` absent)",
                    threshold.as_str().to_lowercase()
                ),
                _ => String::new(),
            };
            format!("- **Status:** **COMPLETED** — {counts}{gate}")
        }
        Some(other) => {
            format!(
                "- **Status:** **{}** — result is not complete",
                other.as_str()
            )
        }
        None => format!(
            "- **Status:** **{}** — review did not finish before timeout",
            escape_inline(&review.status)
        ),
    }
}

fn push_assessments(out: &mut String, review: &ReviewDetail) {
    let code = outcome::code_assessment(review);
    let code_unavail = outcome::code_unavailable(review);
    if code.is_none() && !code_unavail && review.assessments.is_empty() {
        if review.assessment_count != 0 {
            out.push_str("\nNo environment assessment has been recorded yet.\n");
        }
        return;
    }

    out.push_str("\n### Assessments\n\n");
    out.push_str("| Lane | Status | Unresolved | Gaps |\n");
    out.push_str("| --- | --- | ---: | --- |\n");

    if let Some(code) = code {
        push_code_row(out, code);
    } else if code_unavail {
        out.push_str("| Code-only | INCOMPLETE | — | `CODE_ASSESSMENT_UNAVAILABLE` |\n");
    }

    for assessment in &review.assessments {
        push_env_row(out, assessment);
    }

    if review.assessments.is_empty() && review.assessment_count != 0 {
        out.push_str("\n_No environment assessment has been recorded yet._\n");
    }
}

fn push_code_row(out: &mut String, code: &CodeAssessment) {
    let open_count = code
        .findings
        .iter()
        .filter(|item| !outcome::resolved(item))
        .count();
    let gaps = format_gaps(outcome::code_gap(code).as_deref());
    let _ = writeln!(
        out,
        "| Code-only | {} | {open_count} | {gaps} |",
        code.status.as_str()
    );
}

fn push_env_row(out: &mut String, assessment: &Assessment) {
    let open_count = assessment
        .findings
        .iter()
        .filter(|item| !outcome::resolved(item))
        .count();
    let gaps = format_gaps(outcome::gap(assessment).as_deref());
    let _ = writeln!(
        out,
        "| {} | {} | {open_count} | {gaps} |",
        escape_cell(&assessment.environment_display_name),
        escape_cell(&assessment.status),
    );
}

fn format_gaps(reasons: Option<&[String]>) -> String {
    match reasons {
        Some(list) if !list.is_empty() => list
            .iter()
            .map(|code| format!("`{}`", escape_code_span(code)))
            .collect::<Vec<_>>()
            .join(", "),
        _ => "—".to_owned(),
    }
}

struct OpenFinding<'a> {
    lane: &'a str,
    finding: &'a Finding,
}

fn collect_unresolved(review: &ReviewDetail) -> Vec<OpenFinding<'_>> {
    let mut items = Vec::new();
    if let Some(code) = outcome::code_assessment(review) {
        for finding in &code.findings {
            if !outcome::resolved(finding) {
                items.push(OpenFinding {
                    lane: "code",
                    finding,
                });
            }
        }
    }
    for assessment in &review.assessments {
        for finding in &assessment.findings {
            if !outcome::resolved(finding) {
                items.push(OpenFinding {
                    lane: &assessment.environment_display_name,
                    finding,
                });
            }
        }
    }
    // Most severe first; an unknown severity sorts last, matching `render.rs`.
    items.sort_by_key(|item| Reverse(Severity::parse(&item.finding.severity)));
    items
}

fn push_findings(
    out: &mut String,
    review: &ReviewDetail,
    state: Option<Outcome>,
    max_bytes: usize,
) {
    let findings = collect_unresolved(review);
    if findings.is_empty() {
        return;
    }

    let heading = if state == Some(Outcome::Completed) {
        "\n### Unresolved findings\n\n"
    } else {
        "\n### Findings so far (review is incomplete)\n\n"
    };
    let table_header = "| Severity | Lane | Domain | Location | Finding | ID |\n| --- | --- | --- | --- | --- | --- |\n";

    let head = review.head_commit_sha.as_deref().unwrap_or_default();
    let worst_footer = truncation_notice(findings.len());
    if out.len() + heading.len() + table_header.len() + worst_footer.len() > max_bytes {
        let notice = truncation_notice(findings.len());
        if out.len() + notice.len() <= max_bytes {
            out.push_str(&notice);
        }
        return;
    }

    out.push_str(heading);
    out.push_str(table_header);

    let total = findings.len();
    for (index, item) in findings.iter().enumerate() {
        let row = format_finding_row(item.lane, item.finding, head);
        let remaining_after = total - index;
        let reserve = if index + 1 == total {
            0
        } else {
            truncation_notice(remaining_after).len()
        };
        if out.len() + row.len() + reserve > max_bytes {
            out.push_str(&truncation_notice(remaining_after));
            break;
        }
        out.push_str(&row);
    }
}

fn format_finding_row(lane: &str, finding: &Finding, head: &str) -> String {
    let location = finding
        .evidence_refs
        .iter()
        .find_map(|reference| sarif::location(reference, head))
        .map_or_else(
            || "—".to_owned(),
            |(path, start, end)| {
                let coords = if end > start {
                    format!("{path}:{start}-{end}")
                } else {
                    format!("{path}:{start}")
                };
                format!("`{}`", escape_code_span(&coords))
            },
        );
    let mut description = format!(
        "{} — {}",
        escape_cell(&finding.claim),
        escape_cell(&finding.impact)
    );
    if let Some(fix) = &finding.remediation {
        description.push_str(" Fix: ");
        description.push_str(&escape_cell(fix));
    }
    format!(
        "| {} | {} | {} | {location} | {description} | `{}` |\n",
        escape_cell(&finding.severity),
        escape_cell(lane),
        escape_cell(&finding.risk_domain),
        finding.id
    )
}

fn truncation_notice(omitted: usize) -> String {
    let noun = if omitted == 1 { "finding" } else { "findings" };
    format!(
        "\n_…and {omitted} more unresolved {noun} omitted to fit the job summary size limit. See the full review page above._\n"
    )
}

/// Escapes untrusted text for inline Markdown outside code spans: strips
/// terminal/bidi controls, neutralizes raw HTML and Markdown link/image/code
/// syntax, and collapses everything onto a single line.
fn escape_inline(raw: &str) -> String {
    let clean = text::one_line(raw);
    let mut escaped = String::with_capacity(clean.len());
    for ch in clean.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '\\' | '`' | '[' | ']' => {
                escaped.push('\\');
                escaped.push(ch);
            }
            _ => escaped.push(ch),
        }
    }
    escaped
}

/// Escapes untrusted text for a GitHub-Flavored Markdown table cell.
fn escape_cell(raw: &str) -> String {
    escape_inline(raw).replace('|', "\\|")
}

/// Escapes untrusted text placed inside a single-backtick inline code span
/// inside a GFM table cell.
fn escape_code_span(raw: &str) -> String {
    text::one_line(raw).replace('`', "'").replace('|', "\\|")
}

fn truncate_utf8(text: &mut String, max_bytes: usize) {
    let mut end = max_bytes.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Checks, CodeAssessmentRead, CodeAssessmentStatus, EvidenceRef, OpenItems};
    use uuid::Uuid;

    const HEAD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn url() -> Url {
        Url::parse(
            "https://app.proofline.sh/orgs/test/reviews/00000000-0000-0000-0000-000000000000",
        )
        .unwrap()
    }

    fn finding(id: Uuid, severity: &str, lifecycle_state: &str, claim: &str) -> Finding {
        Finding {
            id,
            finding_fingerprint: None,
            severity: severity.to_owned(),
            risk_domain: "data_integrity".to_owned(),
            claim: claim.to_owned(),
            impact: "orders are lost".to_owned(),
            lifecycle_state: lifecycle_state.to_owned(),
            remediation: Some("use an idempotency key".to_owned()),
            evidence_refs: vec![EvidenceRef {
                kind: "repository_file".to_owned(),
                label: "src/app.rs".to_owned(),
                provenance_status: Some("VERIFIED_REPOSITORY_READ".to_owned()),
                repository_path: Some("src/app.rs".to_owned()),
                commit_sha: Some(HEAD.to_owned()),
                start_line: Some(10),
                end_line: Some(14),
                file_sha256: None,
                companion_repository: None,
            }],
        }
    }

    fn assessment(name: &str, status: &str, findings: Vec<Finding>) -> Assessment {
        Assessment {
            id: Uuid::nil(),
            environment_display_name: name.to_owned(),
            status: status.to_owned(),
            findings,
            checks: Checks {
                receipt_recorded: true,
                status: "READY".to_owned(),
                families: Vec::new(),
            },
            incompleteness_kind: None,
            reason_codes: None,
            release_evidence_gap: None,
        }
    }

    fn review(assessments: Vec<Assessment>) -> ReviewDetail {
        ReviewDetail {
            id: Uuid::nil(),
            kind: "PULL_REQUEST".to_owned(),
            status: "COMPLETED".to_owned(),
            assessment_count: i64::try_from(assessments.len()).unwrap(),
            assessments,
            code_assessment: None,
            subjects: Vec::new(),
            base_commit_sha: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned()),
            head_commit_sha: Some(HEAD.to_owned()),
            open_items: Some(OpenItems {
                open_findings: 0,
                serious_findings: 0,
            }),
            pull_request_number: Some(42),
            repository_id: None,
            repository_full_name: Some("acme/web".to_owned()),
            run_number: Some(2),
            local_reverifications: Vec::new(),
        }
    }

    #[test]
    fn resolve_target_handles_explicit_path_env_and_missing_env() {
        assert_eq!(resolve_target(None, None).unwrap(), None);
        assert_eq!(
            resolve_target(Some(Some(Path::new("report.md"))), None).unwrap(),
            Some(SummaryTarget::Write(PathBuf::from("report.md")))
        );
        assert_eq!(
            resolve_target(Some(None), Some(OsString::from("/tmp/step.md"))).unwrap(),
            Some(SummaryTarget::Append(PathBuf::from("/tmp/step.md")))
        );
        assert!(resolve_target(Some(None), None).is_err());
        assert!(resolve_target(Some(None), Some(OsString::from("   "))).is_err());
    }

    #[test]
    fn clean_completed_review_renders_compact_summary_without_findings_table() {
        let detail = review(vec![assessment("production", "COMPLETED", Vec::new())]);
        let md = render(
            &detail,
            Some(Outcome::Completed),
            Verdict::Done,
            Some(Severity::Serious),
            &url(),
            MAX_SUMMARY_BYTES,
        );
        assert!(md.contains("## Proofline review: acme/web #42 (run 2) at `aaaaaaaaaaaa`"));
        assert!(md.contains("**Status:** **COMPLETED** — no open findings"));
        assert!(md.contains("| production | COMPLETED | 0 | — |"));
        assert!(!md.contains("### Unresolved findings"));
    }

    #[test]
    fn incomplete_review_never_claims_clean_and_lists_gaps() {
        let mut prod = assessment("production", "INCOMPLETE", Vec::new());
        prod.incompleteness_kind = Some("WORLD_UNAVAILABLE".to_owned());
        let mut detail = review(vec![prod]);
        detail.code_assessment = Some(CodeAssessmentRead::Recorded(CodeAssessment {
            id: Uuid::nil(),
            status: CodeAssessmentStatus::Incomplete,
            head_commit_sha: HEAD.to_owned(),
            base_commit_sha: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
            findings: vec![finding(
                Uuid::from_u128(1),
                "SERIOUS",
                "NEW",
                "missing timeout",
            )],
            incompleteness_kind: Some("TIMEOUT".to_owned()),
            reason_codes: None,
        }));
        let md = render(
            &detail,
            Some(Outcome::Incomplete),
            Verdict::NotComplete,
            None,
            &url(),
            MAX_SUMMARY_BYTES,
        );
        assert!(md.contains("**Status:** **INCOMPLETE** — result is not complete"));
        assert!(!md.contains("no open findings"));
        assert!(md.contains("`WORLD_UNAVAILABLE`"));
        assert!(md.contains("`TIMEOUT`"));
        assert!(md.contains("### Findings so far (review is incomplete)"));
    }

    #[test]
    fn escapes_html_markdown_links_pipes_and_bidi_controls_in_findings() {
        let hostile = finding(
            Uuid::from_u128(2),
            "SERIOUS",
            "NEW",
            "bad <script>alert(1)</script> | ![img](https://evil.test) \u{202E}rtl `code` \\",
        );
        let resolved = finding(Uuid::from_u128(3), "SERIOUS", "RESOLVED", "already fixed");
        let mut detail = review(vec![assessment(
            "prod | eu",
            "COMPLETED",
            vec![hostile, resolved],
        )]);
        detail.open_items = Some(OpenItems {
            open_findings: 1,
            serious_findings: 1,
        });

        let md = render(
            &detail,
            Some(Outcome::Completed),
            Verdict::ThresholdReached,
            Some(Severity::Serious),
            &url(),
            MAX_SUMMARY_BYTES,
        );
        assert!(md.contains("failed `--fail-on serious`"));
        assert!(!md.contains("<script>"));
        assert!(md.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(md.contains("\\|"));
        assert!(md.contains("!\\[img\\](https://evil.test)"));
        assert!(!md.contains('\u{202E}'));
        assert!(md.contains("`src/app.rs:10-14`"));
        assert!(!md.contains("already fixed"));
    }

    #[test]
    fn enforces_size_budget_and_reports_omitted_count() {
        let many: Vec<Finding> = (1..=30)
            .map(|i| {
                finding(
                    Uuid::from_u128(i),
                    "WARNING",
                    "NEW",
                    &format!("finding number {i} with enough text to exceed a small test budget"),
                )
            })
            .collect();
        let detail = review(vec![assessment("production", "COMPLETED", many)]);
        let budget = 900;
        let md = render(
            &detail,
            Some(Outcome::Completed),
            Verdict::Done,
            None,
            &url(),
            budget,
        );
        assert!(md.len() <= budget, "summary len {} > {budget}", md.len());
        assert!(
            md.contains("omitted to fit the job summary size limit"),
            "{md}"
        );
    }
}
