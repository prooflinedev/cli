//! GitHub Actions job summary (Markdown) for a pull-request review. Findings
//! quote model output and repository content, which are untrusted, so control
//! characters, Unicode bidirectional controls, raw HTML, GFM extended
//! autolinks, Markdown formatting/links/images, and table delimiters are
//! neutralized before writing. An incomplete review or assessment always names
//! its gaps and never renders as clean.

use std::cmp::Reverse;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use tokio::io::AsyncWriteExt as _;
use url::Url;

use crate::model::{Assessment, CodeAssessment, Finding, ReviewDetail};
use crate::outcome::{self, Outcome};
use crate::sarif;
use crate::severity::Severity;
use crate::text;

/// GitHub Actions drops job summaries larger than 1 MiB for the whole step.
pub(crate) const MAX_SUMMARY_BYTES: usize = 1024 * 1024;

/// Environment variable GitHub Actions sets to the current step's summary file.
pub(crate) const GITHUB_STEP_SUMMARY_ENV: &str = "GITHUB_STEP_SUMMARY";

/// Outcome of `--fail-on` for a completed review, owned by this module so
/// summary rendering stays decoupled from CLI exit handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GateVerdict {
    None,
    Passed,
    ThresholdReached(Severity),
    Unmeasured(Severity),
}

/// Where a rendered job summary should be written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SummaryTarget {
    /// Append to a shared summary file such as `GITHUB_STEP_SUMMARY`.
    Append(PathBuf),
    /// Write (creating or replacing) an explicit caller-provided file path.
    Write(PathBuf),
}

/// Resolves `--summary [FILE]` before any network or credential I/O so a
/// missing `GITHUB_STEP_SUMMARY` or blank path fails immediately.
pub(crate) fn resolve_target(
    flag: Option<Option<&Path>>,
    step_summary_env: Option<OsString>,
) -> anyhow::Result<Option<SummaryTarget>> {
    let Some(explicit) = flag else {
        return Ok(None);
    };
    if let Some(path) = explicit {
        if path.as_os_str().is_empty() || path.to_string_lossy().trim().is_empty() {
            bail!("--summary file path must not be empty");
        }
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

/// Renders and writes or appends a pull-request review summary respecting the
/// total `MAX_SUMMARY_BYTES` cap (including existing bytes when appending).
pub(crate) async fn write_summary(
    target: &SummaryTarget,
    review: &ReviewDetail,
    state: Option<Outcome>,
    gate: GateVerdict,
    url: &Url,
) -> anyhow::Result<()> {
    write_summary_with_limit(target, review, state, gate, url, MAX_SUMMARY_BYTES).await
}

async fn write_summary_with_limit(
    target: &SummaryTarget,
    review: &ReviewDetail,
    state: Option<Outcome>,
    gate: GateVerdict,
    url: &Url,
    max_bytes: usize,
) -> anyhow::Result<()> {
    match target {
        SummaryTarget::Write(path) => {
            let markdown = render(review, state, gate, url, max_bytes);
            tokio::fs::write(path, markdown)
                .await
                .with_context(|| format!("could not write job summary to {}", path.display()))
        }
        SummaryTarget::Append(path) => {
            let mut file = tokio::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .await
                .with_context(|| format!("could not open job summary at {}", path.display()))?;
            let existing_len = usize::try_from(
                file.metadata()
                    .await
                    .with_context(|| {
                        format!("could not inspect job summary at {}", path.display())
                    })?
                    .len(),
            )
            .unwrap_or(usize::MAX);
            let separator = if existing_len > 0 { "\n\n" } else { "" };
            let remaining = max_bytes.saturating_sub(existing_len.saturating_add(separator.len()));
            let header = render_header(review, state, gate, url);
            if remaining < header.len() {
                bail!(
                    "could not append job summary to {}: file already reached the {max_bytes}-byte step summary limit",
                    path.display()
                );
            }
            let markdown = render_with_header(header, review, state, remaining);
            let mut payload = Vec::with_capacity(separator.len() + markdown.len());
            payload.extend_from_slice(separator.as_bytes());
            payload.extend_from_slice(markdown.as_bytes());
            file.write_all(&payload)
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
    gate: GateVerdict,
    url: &Url,
    max_bytes: usize,
) -> String {
    let header = render_header(review, state, gate, url);
    render_with_header(header, review, state, max_bytes)
}

fn render_header(
    review: &ReviewDetail,
    state: Option<Outcome>,
    gate: GateVerdict,
    url: &Url,
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "## Proofline review: {}{}\n",
        subject_heading(review),
        commit_suffix(review)
    );

    out.push_str(&status_line(review, state, gate));
    out.push('\n');
    if let Some(reason) = outcome::review_gap(review) {
        let _ = writeln!(out, "- **Review gap:** `{}`", escape_heading_code(reason));
    }
    let _ = writeln!(out, "- **Review page:** [View in Proofline]({url})");
    out
}

fn render_with_header(
    mut out: String,
    review: &ReviewDetail,
    state: Option<Outcome>,
    max_bytes: usize,
) -> String {
    push_assessments(&mut out, review, max_bytes);
    push_findings(&mut out, review, state, max_bytes);

    if out.len() > max_bytes {
        truncate_to_budget(&mut out, max_bytes);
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
    let short: String = text::one_line(head).trim().chars().take(12).collect();
    if short.is_empty() {
        return String::new();
    }
    format!(" at `{}`", escape_heading_code(&short))
}

fn status_line(review: &ReviewDetail, state: Option<Outcome>, gate: GateVerdict) -> String {
    match state {
        Some(Outcome::Completed) => {
            let counts = match &review.open_items {
                Some(open) if open.open_findings == 0 && open.serious_findings == 0 => {
                    "no open findings".to_owned()
                }
                Some(open) => {
                    format!(
                        "{} open ({} serious)",
                        open.open_findings, open.serious_findings
                    )
                }
                None => {
                    let unresolved = collect_unresolved(review).len();
                    match unresolved {
                        0 => "no unresolved findings recorded".to_owned(),
                        1 => "1 unresolved finding recorded".to_owned(),
                        n => format!("{n} unresolved findings recorded"),
                    }
                }
            };
            let gate_note = match gate {
                GateVerdict::ThresholdReached(threshold) => {
                    format!(
                        " — failed `--fail-on {}`",
                        threshold.as_str().to_lowercase()
                    )
                }
                GateVerdict::Unmeasured(threshold) => format!(
                    " — `--fail-on {}` could not be measured (`open_items` absent)",
                    threshold.as_str().to_lowercase()
                ),
                GateVerdict::None | GateVerdict::Passed => String::new(),
            };
            format!("- **Status:** **COMPLETED** — {counts}{gate_note}")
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

fn push_assessments(out: &mut String, review: &ReviewDetail, max_bytes: usize) {
    let code = outcome::code_assessment(review);
    let code_unavail = outcome::code_unavailable(review);
    if code.is_none() && !code_unavail && review.assessments.is_empty() {
        if review.assessment_count != 0 {
            let notice = "\nNo environment assessment has been recorded yet.\n";
            if out.len() + notice.len() <= max_bytes {
                out.push_str(notice);
            }
        }
        return;
    }

    let mut rows = Vec::with_capacity(review.assessments.len() + 1);
    if let Some(code) = code {
        rows.push(format_code_row(code));
    } else if code_unavail {
        rows.push(format!(
            "| Code-only | INCOMPLETE | — | {} |\n",
            code_cell("CODE_ASSESSMENT_UNAVAILABLE")
        ));
    }
    for assessment in &review.assessments {
        rows.push(format_env_row(assessment));
    }

    append_table_rows(
        out,
        "\n### Assessments\n\n",
        "| Lane | Status | Unresolved | Gaps |\n| --- | --- | ---: | --- |\n",
        rows.len(),
        |index| rows[index].clone(),
        max_bytes,
        omitted_more_assessments_notice,
        omitted_all_assessments_notice,
    );

    if review.assessments.is_empty() && review.assessment_count != 0 {
        let notice = "\n_No environment assessment has been recorded yet._\n";
        if out.len() + notice.len() <= max_bytes {
            out.push_str(notice);
        }
    }
}

fn format_code_row(code: &CodeAssessment) -> String {
    let open_count = code
        .findings
        .iter()
        .filter(|item| !outcome::resolved(item))
        .count();
    let gaps = format_gaps(outcome::code_gap(code).as_deref());
    format!(
        "| Code-only | {} | {open_count} | {gaps} |\n",
        code.status.as_str()
    )
}

fn format_env_row(assessment: &Assessment) -> String {
    let open_count = assessment
        .findings
        .iter()
        .filter(|item| !outcome::resolved(item))
        .count();
    let gaps = format_gaps(outcome::gap(assessment).as_deref());
    format!(
        "| {} | {} | {open_count} | {gaps} |\n",
        escape_cell(&assessment.environment_display_name),
        escape_cell(&assessment.status),
    )
}

fn format_gaps(reasons: Option<&[String]>) -> String {
    let Some(reasons) = reasons else {
        return "—".to_owned();
    };
    let formatted: Vec<String> = reasons
        .iter()
        .map(|code| text::one_line(code))
        .filter(|code| !code.trim().is_empty())
        .map(|code| code_cell(&code))
        .collect();
    if formatted.is_empty() {
        code_cell("ASSESSMENT_RESULT_UNAVAILABLE")
    } else {
        formatted.join(", ")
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

    append_table_rows(
        out,
        heading,
        table_header,
        findings.len(),
        |index| format_finding_row(findings[index].lane, findings[index].finding, head),
        max_bytes,
        omitted_more_findings_notice,
        omitted_all_findings_notice,
    );
}

fn append_table_rows(
    out: &mut String,
    heading: &str,
    table_header: &str,
    total: usize,
    row_at: impl Fn(usize) -> String,
    max_bytes: usize,
    omitted_more: impl Fn(usize) -> String,
    omitted_all: impl Fn(usize) -> String,
) {
    if total == 0 {
        return;
    }
    let first_row = row_at(0);
    let first_reserve = if total == 1 {
        0
    } else {
        omitted_more(total - 1).len()
    };

    // Never emit a dangling empty table header if row 0 does not fit.
    if out.len() + heading.len() + table_header.len() + first_row.len() + first_reserve > max_bytes
    {
        let notice = omitted_all(total);
        if out.len() + notice.len() <= max_bytes {
            out.push_str(&notice);
        }
        return;
    }

    out.push_str(heading);
    out.push_str(table_header);
    out.push_str(&first_row);

    for index in 1..total {
        let row = row_at(index);
        let remaining_including_this = total - index;
        let remaining_after = total - index - 1;
        let reserve = if remaining_after == 0 {
            0
        } else {
            omitted_more(remaining_after).len()
        };
        if out.len() + row.len() + reserve > max_bytes {
            out.push_str(&omitted_more(remaining_including_this));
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
                code_cell(&coords)
            },
        );
    let mut description = format!(
        "{} — {}",
        escape_cell(&finding.claim),
        escape_cell(&finding.impact)
    );
    if let Some(fix) = &finding.remediation
        && !fix.trim().is_empty()
    {
        description.push_str(" Fix: ");
        description.push_str(&escape_cell(fix));
    }
    format!(
        "| {} | {} | {} | {location} | {description} | {} |\n",
        escape_cell(&finding.severity),
        escape_cell(lane),
        escape_cell(&finding.risk_domain),
        code_cell(&finding.id.to_string()),
    )
}

fn omitted_more_assessments_notice(omitted: usize) -> String {
    let noun = if omitted == 1 {
        "assessment"
    } else {
        "assessments"
    };
    format!(
        "\n_…and {omitted} more {noun} omitted to fit the job summary size limit. See the full review page above._\n"
    )
}

fn omitted_all_assessments_notice(total: usize) -> String {
    let noun = if total == 1 {
        "assessment"
    } else {
        "assessments"
    };
    format!(
        "\n_All {total} {noun} omitted to fit the job summary size limit. See the full review page above._\n"
    )
}

fn omitted_more_findings_notice(omitted: usize) -> String {
    let noun = if omitted == 1 { "finding" } else { "findings" };
    format!(
        "\n_…and {omitted} more unresolved {noun} omitted to fit the job summary size limit. See the full review page above._\n"
    )
}

fn omitted_all_findings_notice(total: usize) -> String {
    let noun = if total == 1 { "finding" } else { "findings" };
    format!(
        "\n_All {total} unresolved {noun} omitted to fit the job summary size limit. See the full review page above._\n"
    )
}

/// Escapes untrusted text for inline Markdown: strips terminal/bidi controls,
/// neutralizes raw HTML, Markdown emphasis/links/images/code, GitHub `@`
/// mentions / `mailto:` autolinks and `$` math blocks (`<span>@</span>` /
/// `<span>$</span>` survive `cmark-gfm` entity decoding), and GFM extended
/// autolinks (`https://`, `www.`), while keeping rendered text readable.
fn escape_inline(raw: &str) -> String {
    let clean = text::one_line(raw);
    let mut escaped = String::with_capacity(clean.len());
    let chars: Vec<char> = clean.chars().collect();
    for (index, &ch) in chars.iter().enumerate() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            ':' => escaped.push_str("&#58;"),
            '@' => escaped.push_str("<span>@</span>"),
            '$' => escaped.push_str("<span>$</span>"),
            '.' if preceded_by_www(&chars, index) => escaped.push_str("&#46;"),
            '\\' | '`' | '[' | ']' | '*' | '_' | '~' => {
                escaped.push('\\');
                escaped.push(ch);
            }
            _ => escaped.push(ch),
        }
    }
    escaped
}

fn preceded_by_www(chars: &[char], dot_index: usize) -> bool {
    dot_index >= 3
        && chars[dot_index - 3].eq_ignore_ascii_case(&'w')
        && chars[dot_index - 2].eq_ignore_ascii_case(&'w')
        && chars[dot_index - 1].eq_ignore_ascii_case(&'w')
}

/// Escapes untrusted text for a GitHub-Flavored Markdown table cell.
fn escape_cell(raw: &str) -> String {
    escape_inline(raw).replace('|', "&#124;")
}

/// Renders untrusted inline code inside a GFM table cell using HTML `<code>`
/// around fully escaped cell text. CommonMark/GFM still parses Markdown inside
/// inline `<code>...</code>` tags, so full cell escaping prevents link/image/
/// autolink injection, paired backtick tag-swallowing, and `\|` corruption.
fn code_cell(raw: &str) -> String {
    format!("<code>{}</code>", escape_cell(raw))
}

/// Escapes untrusted text inside a backtick code span outside a GFM table.
fn escape_heading_code(raw: &str) -> String {
    text::one_line(raw).replace('`', "'")
}

/// Enforces `max_bytes` cleanly on a UTF-8 boundary, preferring a newline
/// boundary and never slicing inside an HTML tag, character reference,
/// inline `<span>`/`<code>` pair, or backtick span.
fn truncate_to_budget(text: &mut String, max_bytes: usize) {
    if text.len() <= max_bytes {
        return;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let Some(prefix) = text.get(..end) else {
        text.clear();
        return;
    };
    if let Some(newline) = prefix.rfind('\n') {
        text.truncate(newline + 1);
        return;
    }
    loop {
        let Some(slice) = text.get(..end) else {
            text.clear();
            return;
        };
        if let Some(lt) = slice.rfind('<')
            && !slice.get(lt..).is_some_and(|tail| tail.contains('>'))
        {
            end = lt;
            continue;
        }
        if let Some(amp) = slice.rfind('&')
            && !slice.get(amp..).is_some_and(|tail| tail.contains(';'))
        {
            end = amp;
            continue;
        }
        if let Some(open) = unclosed_inline_tag(slice, "<span", "</span>")
            .or_else(|| unclosed_inline_tag(slice, "<code", "</code>"))
        {
            end = open;
            continue;
        }
        if slice.bytes().filter(|&b| b == b'`').count() % 2 == 1
            && let Some(tick) = slice.rfind('`')
        {
            end = tick;
            continue;
        }
        break;
    }
    text.truncate(end);
}

fn unclosed_inline_tag(slice: &str, open_tag: &str, close_tag: &str) -> Option<usize> {
    if slice.matches(open_tag).count() > slice.matches(close_tag).count() {
        slice.rfind(open_tag)
    } else {
        None
    }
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

    fn verified_ref(commit: &str) -> EvidenceRef {
        EvidenceRef {
            kind: "repository_file".to_owned(),
            label: "src/app.rs".to_owned(),
            provenance_status: Some("VERIFIED_REPOSITORY_READ".to_owned()),
            repository_path: Some("src/app.rs".to_owned()),
            commit_sha: Some(commit.to_owned()),
            start_line: Some(10),
            end_line: Some(14),
            file_sha256: None,
            companion_repository: None,
        }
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
            evidence_refs: vec![verified_ref(HEAD)],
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
    fn resolve_target_handles_explicit_path_env_missing_env_and_empty_explicit_path() {
        assert_eq!(resolve_target(None, None).unwrap(), None);
        assert_eq!(
            resolve_target(Some(Some(Path::new("report.md"))), None).unwrap(),
            Some(SummaryTarget::Write(PathBuf::from("report.md")))
        );
        assert_eq!(
            resolve_target(Some(None), Some(OsString::from("/tmp/step.md"))).unwrap(),
            Some(SummaryTarget::Append(PathBuf::from("/tmp/step.md")))
        );
        // An explicit empty or whitespace path must refuse rather than silently append to GITHUB_STEP_SUMMARY.
        assert!(
            resolve_target(
                Some(Some(Path::new(""))),
                Some(OsString::from("/tmp/step.md"))
            )
            .is_err()
        );
        assert!(resolve_target(Some(Some(Path::new("   "))), None).is_err());
        assert!(resolve_target(Some(None), None).is_err());
        assert!(resolve_target(Some(None), Some(OsString::from("   "))).is_err());
    }

    #[test]
    fn clean_completed_review_renders_compact_summary_without_findings_table() {
        let detail = review(vec![assessment("production", "COMPLETED", Vec::new())]);
        let md = render(
            &detail,
            Some(Outcome::Completed),
            GateVerdict::Passed,
            &url(),
            MAX_SUMMARY_BYTES,
        );
        assert!(md.contains("## Proofline review: acme/web #42 (run 2) at `aaaaaaaaaaaa`"));
        assert!(md.contains("**Status:** **COMPLETED** — no open findings"));
        assert!(md.contains("| production | COMPLETED | 0 | — |"));
        assert!(!md.contains("### Unresolved findings"));
    }

    #[test]
    fn inconsistent_open_items_and_unknown_severities_never_lie() {
        let mut unknown = finding(Uuid::from_u128(10), "NOTE", "NEW", "unknown severity");
        unknown.remediation = Some("   ".to_owned());
        let serious = finding(Uuid::from_u128(11), "SERIOUS", "NEW", "serious finding");
        let mut detail = review(vec![assessment(
            "production",
            "COMPLETED",
            vec![unknown, serious],
        )]);
        detail.open_items = Some(OpenItems {
            open_findings: 0,
            serious_findings: 1,
        });
        let md = render(
            &detail,
            Some(Outcome::Completed),
            GateVerdict::ThresholdReached(Severity::Serious),
            &url(),
            MAX_SUMMARY_BYTES,
        );
        assert!(!md.contains("no open findings"), "{md}");
        assert!(md.contains("0 open (1 serious) — failed `--fail-on serious`"));
        // Unknown severity renders honestly and sorts after known severities.
        let serious_pos = md.find("| SERIOUS |").unwrap();
        let unknown_pos = md.find("| NOTE |").unwrap();
        assert!(serious_pos < unknown_pos, "{md}");
        // Blank remediation does not emit a trailing " Fix: ".
        assert!(!md.contains("Fix:  |"), "{md}");

        // Absent `open_items` with a single unresolved finding uses singular phrasing
        // and reports `--fail-on` as unmeasured.
        let mut single = review(vec![assessment(
            "production",
            "COMPLETED",
            vec![finding(Uuid::from_u128(12), "WARNING", "NEW", "one open")],
        )]);
        single.open_items = None;
        let unmeasured = render(
            &single,
            Some(Outcome::Completed),
            GateVerdict::Unmeasured(Severity::Serious),
            &url(),
            MAX_SUMMARY_BYTES,
        );
        assert!(unmeasured.contains("1 unresolved finding recorded"));
        assert!(unmeasured.contains("`--fail-on serious` could not be measured"));
    }

    #[test]
    fn incomplete_failed_stopped_timeout_and_gaps_never_claim_clean() {
        let mut prod = assessment("production", "INCOMPLETE", Vec::new());
        prod.incompleteness_kind = Some("WORLD_UNAVAILABLE".to_owned());
        prod.reason_codes = Some(vec![
            String::new(),
            "A\\|B".to_owned(),
            "a`b".to_owned(),
            "c`d".to_owned(),
            "[click](https://evil.test)".to_owned(),
        ]);
        // A "COMPLETED" assessment whose reason_codes are only blank strings is
        // still incomplete per `outcome::gap` and must never render `"—"`.
        let mut blank_gap = assessment("staging", "COMPLETED", Vec::new());
        blank_gap.reason_codes = Some(vec![String::new(), "   ".to_owned()]);

        let mut detail = review(vec![prod, blank_gap]);
        detail.assessment_count = 3;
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
            GateVerdict::None,
            &url(),
            MAX_SUMMARY_BYTES,
        );
        assert!(md.contains("**Status:** **INCOMPLETE** — result is not complete"));
        assert!(md.contains("- **Review gap:** `ASSESSMENT_HISTORY_UNAVAILABLE`"));
        assert!(!md.contains("no open findings"));
        assert!(md.contains("<code>A\\\\&#124;B</code>"), "{md}");
        assert!(
            md.contains("<code>a\\`b</code>, <code>c\\`d</code>"),
            "{md}"
        );
        assert!(
            md.contains("<code>\\[click\\](https&#58;//evil.test)</code>"),
            "{md}"
        );
        assert!(md.contains("<code>WORLD\\_UNAVAILABLE</code>"), "{md}");
        assert!(
            md.contains(
                "| staging | COMPLETED | 0 | <code>ASSESSMENT\\_RESULT\\_UNAVAILABLE</code> |"
            ),
            "{md}"
        );
        assert!(md.contains("<code>TIMEOUT</code>"));
        assert!(!md.contains("<code></code>"));
        assert!(md.contains("### Findings so far (review is incomplete)"));

        let mut timeout_detail = review(Vec::new());
        timeout_detail.status = "RUNNING**inject**".to_owned();
        timeout_detail.assessment_count = 0;
        let timeout_md = render(
            &timeout_detail,
            None,
            GateVerdict::None,
            &url(),
            MAX_SUMMARY_BYTES,
        );
        assert!(timeout_md.contains("RUNNING\\*\\*inject\\*\\*"));
        assert!(timeout_md.contains("CODE\\_ASSESSMENT\\_UNAVAILABLE"));

        let failed_md = render(
            &detail,
            Some(Outcome::Failed),
            GateVerdict::None,
            &url(),
            MAX_SUMMARY_BYTES,
        );
        assert!(failed_md.contains("**FAILED** — result is not complete"));

        let stopped_md = render(
            &detail,
            Some(Outcome::Stopped),
            GateVerdict::None,
            &url(),
            MAX_SUMMARY_BYTES,
        );
        assert!(stopped_md.contains("**STOPPED** — result is not complete"));
    }

    #[test]
    fn escapes_html_gfm_autolinks_formatting_pipes_and_bidi_controls() {
        let mut hostile = finding(
            Uuid::from_u128(2),
            "SERIOUS",
            "NEW",
            "bad <script>alert(1)</script> | ![img](https://evil.test) www.evil.test a@b.test @octocat **bold** ~~strike~~ $x$ \u{202E}rtl `code` \\",
        );
        hostile.evidence_refs = vec![EvidenceRef {
            repository_path: Some("![x](www.evil.test)/src/app.rs".to_owned()),
            ..verified_ref(HEAD)
        }];
        // Unverified / wrong-commit refs must not produce a file citation.
        let mut unlocated = finding(Uuid::from_u128(4), "WARNING", "NEW", "unverified ref");
        unlocated.evidence_refs = vec![
            verified_ref("cccccccccccccccccccccccccccccccccccccccc"),
            EvidenceRef {
                provenance_status: Some("UNVERIFIED".to_owned()),
                ..verified_ref(HEAD)
            },
        ];
        let resolved = finding(Uuid::from_u128(3), "SERIOUS", "RESOLVED", "already fixed");
        hostile.remediation = None;
        let mut detail = review(vec![assessment(
            "prod | eu",
            "COMPLETED",
            vec![hostile, unlocated, resolved],
        )]);
        detail.open_items = Some(OpenItems {
            open_findings: 2,
            serious_findings: 1,
        });

        let md = render(
            &detail,
            Some(Outcome::Completed),
            GateVerdict::ThresholdReached(Severity::Serious),
            &url(),
            MAX_SUMMARY_BYTES,
        );
        assert!(md.contains("2 open (1 serious) — failed `--fail-on serious`"));
        assert!(!md.contains("<script>"));
        assert!(md.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(md.contains("prod &#124; eu"));
        assert!(
            !md.contains("https://evil.test"),
            "GFM autolink leaked: {md}"
        );
        assert!(md.contains("https&#58;//evil.test"));
        assert!(!md.contains("www.evil.test"), "www autolink leaked: {md}");
        assert!(md.contains("www&#46;evil.test"));
        assert!(!md.contains("a@b.test"), "email autolink leaked: {md}");
        assert!(md.contains("a<span>@</span>b.test"));
        assert!(md.contains("<span>@</span>octocat"));
        assert!(md.contains("\\*\\*bold\\*\\*"));
        assert!(md.contains("\\~\\~strike\\~\\~"));
        assert!(md.contains("<span>$</span>x<span>$</span>"));
        assert!(!md.contains('\u{202E}'));
        assert!(
            md.contains("<code>!\\[x\\](www&#46;evil.test)/src/app.rs&#58;10-14</code>"),
            "{md}"
        );
        assert!(
            md.contains("| WARNING | prod &#124; eu | data\\_integrity | — |"),
            "{md}"
        );
        assert!(!md.contains("already fixed"));
    }

    #[test]
    fn enforces_size_budget_without_dangling_table_header_and_handles_multibyte_utf8() {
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

        // Partial fit: table renders rows that fit and reports remaining omitted count.
        let partial_budget = 950;
        let partial = render(
            &detail,
            Some(Outcome::Completed),
            GateVerdict::None,
            &url(),
            partial_budget,
        );
        assert!(
            partial.len() <= partial_budget,
            "summary len {} > {partial_budget}",
            partial.len()
        );
        assert!(partial.contains("### Unresolved findings"));
        assert!(partial.contains("more unresolved findings omitted"));

        // Tight budget where findings row 0 cannot fit: no dangling findings header.
        let tight_budget = 480;
        let tight = render(
            &detail,
            Some(Outcome::Completed),
            GateVerdict::None,
            &url(),
            tight_budget,
        );
        assert!(tight.len() <= tight_budget);
        assert!(!tight.contains("### Unresolved findings"), "{tight}");
        assert!(
            tight.contains("All 30 unresolved findings omitted"),
            "{tight}"
        );

        // Even tighter budget where Assessments table header would fit but row 0 would not:
        // must never emit a dangling empty `### Assessments` table header.
        let clean = review(vec![assessment("production", "COMPLETED", Vec::new())]);
        let tiny_assessments = render(
            &clean,
            Some(Outcome::Completed),
            GateVerdict::Passed,
            &url(),
            330,
        );
        assert!(tiny_assessments.len() <= 330);
        assert!(
            !tiny_assessments.contains("### Assessments"),
            "{tiny_assessments}"
        );
        assert!(
            tiny_assessments.contains("All 1 assessment omitted"),
            "{tiny_assessments}"
        );

        // Multibyte UTF-8, HTML entity, HTML tag, inline pair, and backtick safety.
        let mut s = "café — &lt;tag&gt;".to_owned();
        truncate_to_budget(&mut s, 11);
        assert!(s.len() <= 11);
        assert!(!s.ends_with('&') && !s.ends_with("&l"));

        let mut span = "user<span>@</span>host".to_owned();
        truncate_to_budget(&mut span, 12);
        assert_eq!(span, "user");

        let mut tick = "at `abcdef`".to_owned();
        truncate_to_budget(&mut tick, 7);
        assert_eq!(tick, "at ");
    }

    #[tokio::test]
    async fn append_mode_subtracts_existing_bytes_from_limit_and_refuses_when_full() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("step-summary.md");
        // Prior step wrote without a trailing newline.
        std::fs::write(&path, "Prior step without newline").unwrap();

        let many: Vec<Finding> = (1..=20)
            .map(|i| finding(Uuid::from_u128(i), "WARNING", "NEW", &format!("item {i}")))
            .collect();
        let detail = review(vec![assessment("production", "COMPLETED", many)]);
        let limit = 1000;
        write_summary_with_limit(
            &SummaryTarget::Append(path.clone()),
            &detail,
            Some(Outcome::Completed),
            GateVerdict::None,
            &url(),
            limit,
        )
        .await
        .unwrap();

        let written = std::fs::read_to_string(&path).unwrap();
        assert!(
            written.len() <= limit,
            "total file {} > {limit}",
            written.len()
        );
        assert!(written.starts_with("Prior step without newline\n\n## Proofline review:"));

        // Already at/over limit or too tight to fit even the summary header refuses cleanly
        // and leaves the existing file untouched.
        for existing_size in [limit, limit - 30] {
            let full_path = dir.path().join(format!("full-summary-{existing_size}.md"));
            let before = "x".repeat(existing_size);
            std::fs::write(&full_path, &before).unwrap();
            assert!(
                write_summary_with_limit(
                    &SummaryTarget::Append(full_path.clone()),
                    &detail,
                    Some(Outcome::Completed),
                    GateVerdict::None,
                    &url(),
                    limit,
                )
                .await
                .is_err()
            );
            assert_eq!(std::fs::read_to_string(&full_path).unwrap(), before);
        }
    }
}
