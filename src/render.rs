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

fn finding(out: &mut Vec<String>, finding: &Finding, style: Style) {
    let severity = match finding.severity.as_str() {
        "CRITICAL" => Some(Sgr::BoldRed),
        "SERIOUS" => Some(Sgr::Red),
        "WARNING" => Some(Sgr::Yellow),
        "NOTE" => Some(Sgr::DimCyan),
        _ => None,
    };
    out.push(format!(
        "  {:<8} {}  {}",
        style.paint_if(severity, &one_line(&finding.severity)),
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
