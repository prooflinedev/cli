//! The text form of a review. An incomplete assessment prints its gap and
//! never "no findings": unknown is not safe.

use std::cmp::Reverse;

use url::Url;

use crate::model::{
    Assessment, CodeAssessment, Finding, LocalReverification, ReviewDetail, StoredCheck,
};
use crate::outcome::{self, Outcome};
use crate::severity::Severity;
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

fn finding(out: &mut Vec<String>, finding: &Finding) {
    out.push(format!(
        "  {:<8} {}  {}",
        one_line(&finding.severity),
        one_line(&finding.risk_domain),
        one_line(&finding.claim)
    ));
    for place in location(finding) {
        out.push(format!("           at {place}"));
    }
    out.push(format!("           impact: {}", one_line(&finding.impact)));
    if let Some(remediation) = &finding.remediation {
        out.push(format!("           fix: {}", one_line(remediation)));
    }
    // fix and session commands take this ID, so text output must not need --json
    out.push(format!("           id: {}", finding.id));
}

fn assessment(out: &mut Vec<String>, assessment: &Assessment) {
    let name = one_line(&assessment.environment_display_name);
    let mut findings: Vec<&Finding> = assessment.findings.iter().collect();
    // Most severe first; a severity this CLI does not know prints last.
    findings.sort_by_key(|item| Reverse(Severity::display_rank(&item.severity)));
    match outcome::gap(assessment) {
        Some(reasons) => {
            out.push(format!(
                "{name}: {} (incomplete: {})",
                one_line(&assessment.status),
                one_line(&reasons.join(", "))
            ));
            if !findings.is_empty() {
                out.push("  findings so far, not a complete result:".to_owned());
            }
        }
        None if findings.is_empty() => {
            out.push(format!("{name}: COMPLETED, no findings"));
        }
        None => {
            out.push(format!("{name}: COMPLETED, {} findings", findings.len()));
        }
    }
    for item in findings {
        finding(out, item);
    }
}

fn code_assessment(out: &mut Vec<String>, code: &CodeAssessment) {
    let mut findings: Vec<&Finding> = code.findings.iter().collect();
    findings.sort_by_key(|item| Reverse(Severity::display_rank(&item.severity)));
    match outcome::code_gap(code) {
        Some(reasons) => {
            out.push(format!(
                "Code-only: {} (incomplete: {})",
                code.status.as_str(),
                one_line(&reasons.join(", "))
            ));
            if !findings.is_empty() {
                out.push("  findings so far, not a complete result:".to_owned());
            }
        }
        None if findings.is_empty() => out.push("Code-only: COMPLETED, no findings".to_owned()),
        None => out.push(format!("Code-only: COMPLETED, {} findings", findings.len())),
    }
    for item in findings {
        finding(out, item);
    }
}

/// `{subject}{run}{commits}: {status}`.
fn headline(review: &ReviewDetail, state: Option<Outcome>) -> String {
    let subject = match (&review.repository_full_name, review.pull_request_number) {
        (Some(repository), _) if review.kind == "MERGE_GROUP" => {
            format!("{} {}", one_line(repository), merge_group(review))
        }
        (Some(repository), Some(number)) => format!("{} #{number}", one_line(repository)),
        (Some(repository), None) => one_line(repository),
        _ if review.kind == "MERGE_GROUP" => merge_group(review),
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

/// A merge-group review is of the commit GitHub's merge queue built, so it
/// names the queued pull requests once Proofline has read them.
fn merge_group(review: &ReviewDetail) -> String {
    match review.merge_group_pull_request_numbers.as_deref() {
        Some(numbers) if !numbers.is_empty() => format!(
            "merge group of {}",
            numbers
                .iter()
                .map(|number| format!("#{number}"))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        _ => "merge group".to_owned(),
    }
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

/// The review, with separate CODE and environment assessment blocks.
/// A repository audit read as a review. Its findings are in its report, which
/// the review page at `url` links.
pub fn audit(url: &Url) -> String {
    format!("Repository audit: its findings are in its report, not in this review.\n{url}\n")
}

pub fn review(review: &ReviewDetail, state: Option<Outcome>, url: &Url) -> String {
    let mut out = vec![headline(review, state), url.to_string()];
    if let Some(reason) = outcome::review_gap(review) {
        out.push(format!("Review incomplete: {reason}"));
    }
    out.extend(selected_files(review));
    if let Some(code) = outcome::code_assessment(review) {
        out.push(String::new());
        code_assessment(&mut out, code);
    } else if outcome::code_unavailable(review) {
        out.push("Code-only: incomplete (CODE_ASSESSMENT_UNAVAILABLE)".to_owned());
    }
    if review.assessments.is_empty() && review.assessment_count != 0 {
        out.push("no environment assessment has been recorded yet".to_owned());
    }
    for item in &review.assessments {
        out.push(String::new());
        assessment(&mut out, item);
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
            merge_group_pull_request_numbers: None,
            repository_id: None,
            repository_full_name: Some("acme/web".to_owned()),
            run_number: Some(2),
            local_reverifications: Vec::new(),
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
    fn a_merge_group_review_names_the_queued_pull_requests() {
        let mut detail = sample("COMPLETED", Vec::new());
        detail.kind = "MERGE_GROUP".to_owned();
        for (pull_request, numbers, repository, expected) in [
            (
                Some(42),
                Some(vec![12, 13]),
                Some("acme/web"),
                "acme/web merge group of #12, #13 run 2 at 0123456789ab: COMPLETED",
            ),
            (
                None,
                Some(Vec::new()),
                Some("acme/web"),
                "acme/web merge group run 2 at 0123456789ab: COMPLETED",
            ),
            (
                Some(42),
                None,
                Some("acme/web"),
                "acme/web merge group run 2 at 0123456789ab: COMPLETED",
            ),
            (
                Some(42),
                Some(vec![7]),
                None,
                "merge group of #7 run 2 at 0123456789ab: COMPLETED",
            ),
        ] {
            detail.pull_request_number = pull_request;
            detail.merge_group_pull_request_numbers = numbers;
            detail.repository_full_name = repository.map(str::to_owned);
            let text = review(&detail, outcome::terminal(&detail), &url());
            assert_eq!(text.lines().next(), Some(expected));
        }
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
}
