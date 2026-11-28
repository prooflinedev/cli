//! The text form of a review. An incomplete assessment prints its gap and
//! never "no findings": unknown is not safe.

use std::cmp::Reverse;

use url::Url;

use crate::model::{
    Assessment, AssessmentDetail, CodeAssessment, Finding, LocalReverification, ReviewDetail,
    ReviewSubject, StoredCheck,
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
    findings.sort_by_key(|item| Reverse(Severity::parse(&item.severity)));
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
    // `proofline assessment` takes this ID, so text output must not need --json.
    out.push(format!("  id: {}", assessment.id));
    for item in findings {
        finding(out, item);
    }
}

fn code_assessment(out: &mut Vec<String>, code: &CodeAssessment) {
    let mut findings: Vec<&Finding> = code.findings.iter().collect();
    findings.sort_by_key(|item| Reverse(Severity::parse(&item.severity)));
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

/// Renders one environment assessment in detail: status, completeness gaps,
/// authorized subjects, evaluated risk domains, deterministic checks, and
/// findings (most severe first).
pub fn assessment_detail(detail: &AssessmentDetail, state: Option<Outcome>, url: &Url) -> String {
    let name = one_line(&detail.environment_display_name);
    let status = state.map_or_else(
        || terminal_safe(&detail.status),
        |outcome| outcome.as_str().to_owned(),
    );
    let mut out = vec![
        format!("{name} (review {}): {status}", detail.review_id),
        format!("id: {}", detail.id),
        url.to_string(),
    ];
    if let Some(started_at) = &detail.started_at {
        out.push(format!("started: {}", one_line(started_at)));
    }
    if let Some(completed_at) = &detail.completed_at {
        out.push(format!("completed: {}", one_line(completed_at)));
    }

    let mut findings: Vec<&Finding> = detail.findings.iter().collect();
    findings.sort_by_key(|item| Reverse(Severity::parse(&item.severity)));
    match outcome::assessment_detail_gap(detail) {
        Some(reasons) => {
            out.push(format!(
                "Assessment incomplete: {} ({})",
                one_line(&detail.status),
                one_line(&reasons.join(", "))
            ));
        }
        None if findings.is_empty() => {
            out.push("Result: COMPLETED, no findings".to_owned());
        }
        None => {
            out.push(format!("Result: COMPLETED, {} findings", findings.len()));
        }
    }

    if !detail.subjects.is_empty() {
        out.push(String::new());
        out.push(format!("Subjects ({}):", detail.subjects.len()));
        for subject in &detail.subjects {
            out.push(format!("  {}", subject_summary(subject)));
        }
    }

    out.push(String::new());
    if detail.domains.is_empty() {
        out.push("Domains: none recorded".to_owned());
    } else {
        let considered = detail
            .domains
            .iter()
            .filter(|entry| entry.status == "CONSIDERED")
            .count();
        let skipped = detail.domains.len().saturating_sub(considered);
        out.push(format!(
            "Domains ({} evaluated: {considered} considered, {skipped} skipped):",
            detail.domains.len()
        ));
        for entry in &detail.domains {
            out.push(format!(
                "  {:<10} {}  {}",
                one_line(&entry.status),
                one_line(&entry.domain),
                one_line(&entry.reason),
            ));
        }
    }

    if detail.checks.receipt_recorded
        || !detail.checks.families.is_empty()
        || detail.checks.status != "NOT_APPLICABLE"
    {
        out.push(String::new());
        let receipt = if detail.checks.receipt_recorded {
            "recorded"
        } else {
            "not recorded"
        };
        out.push(format!(
            "Checks: {} (receipt {receipt})",
            one_line(&detail.checks.status)
        ));
        for check in &detail.checks.families {
            let reason = check
                .unresolved_reason
                .as_deref()
                .map_or_else(String::new, |value| format!(" ({})", one_line(value)));
            let check_detail = check
                .detail
                .as_deref()
                .map_or_else(String::new, |value| format!(": {}", one_line(value)));
            out.push(format!(
                "  {:<14} {:<11} {}{reason}{check_detail}",
                one_line(&check.outcome),
                one_line(&check.lifecycle),
                one_line(&check.name),
            ));
        }
    }

    if !findings.is_empty() {
        out.push(String::new());
        if outcome::assessment_detail_gap(detail).is_some() {
            out.push("Findings so far (not a complete result):".to_owned());
        } else {
            out.push(format!("Findings ({}):", findings.len()));
        }
        for item in findings {
            finding(&mut out, item);
        }
    }

    out.push(String::new());
    out.join("\n")
}

fn subject_summary(subject: &ReviewSubject) -> String {
    let mut parts = vec![format!(
        "{:<9} {}",
        one_line(&subject.role),
        one_line(&subject.kind)
    )];
    if let Some(repo) = &subject.repository_full_name {
        parts.push(one_line(repo));
    }
    if let Some(sha) = &subject.commit_sha {
        let short = sha.get(..12).unwrap_or(sha);
        parts.push(format!("at {}", one_line(short)));
    }
    if let Some(digest) = &subject.artifact_digest {
        parts.push(one_line(digest));
    }
    if let Some(digest) = &subject.patch_digest {
        let short = digest.get(..12).unwrap_or(digest);
        parts.push(format!("patch {}", one_line(short)));
    }
    if let Some(run_id) = subject.workflow_run_id {
        let attempt = subject
            .workflow_attempt
            .map_or_else(String::new, |attempt| format!(" attempt {attempt}"));
        parts.push(format!("run {run_id}{attempt}"));
    }
    if let Some(scope) = &subject.file_scope {
        parts.push(format!("{} files", scope.paths.len()));
    }
    if let Some(url) = &subject.url {
        parts.push(one_line(url));
    }
    parts.join("  ")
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
    fn findings_print_most_severe_first_and_an_unknown_severity_last() {
        let detail = sample(
            "COMPLETED",
            vec![
                finding("WARNING", "second"),
                finding("NOTE", "third"),
                finding("SERIOUS", "first"),
            ],
        );
        let text = review(&detail, None, &url());
        let places = ["first", "second", "third"].map(|claim| text.find(claim).unwrap());
        assert!(places.is_sorted(), "{text}");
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

    #[test]
    fn review_text_prints_each_assessment_id_for_follow_up_inspection() {
        let mut detail = sample("COMPLETED", Vec::new());
        detail.assessments[0].id = uuid::Uuid::from_u128(0x0190_f3a0_0000_7000_8000_0000_0000_00bb);
        let text = review(&detail, outcome::terminal(&detail), &url());
        assert!(
            text.contains("  id: 0190f3a0-0000-7000-8000-0000000000bb\n"),
            "{text}"
        );
    }

    #[test]
    fn assessment_detail_renders_domains_subjects_sanitized_text_and_never_false_clean() {
        use crate::model::{AssessmentDomain, Check, ReviewSubject};

        let review_id = uuid::Uuid::from_u128(0x0190_f3a0_0000_7000_8000_0000_0000_00aa);
        let assessment_id = uuid::Uuid::from_u128(0x0190_f3a0_0000_7000_8000_0000_0000_00bb);
        let detail = AssessmentDetail {
            review_id,
            id: assessment_id,
            environment_display_name: "prod\u{1b}[31m".to_owned(),
            status: "INCOMPLETE".to_owned(),
            started_at: Some("2026-11-28T10:00:00Z".to_owned()),
            completed_at: None,
            domains: vec![
                AssessmentDomain {
                    domain: "iam_permissions".to_owned(),
                    status: "CONSIDERED".to_owned(),
                    reason: "IAM policy changed".to_owned(),
                },
                AssessmentDomain {
                    domain: "datastore_compatibility".to_owned(),
                    status: "SKIPPED".to_owned(),
                    reason: "no schema\u{202E}changes".to_owned(),
                },
            ],
            findings: vec![finding("WARNING", "unused role")],
            checks: Checks {
                receipt_recorded: true,
                status: "BLOCKED".to_owned(),
                families: vec![Check {
                    name: "IAM diff".to_owned(),
                    outcome: "BLOCKED".to_owned(),
                    lifecycle: "GATING".to_owned(),
                    detail: Some("wildcard action".to_owned()),
                    unresolved_reason: None,
                }],
            },
            subjects: vec![ReviewSubject {
                id: None,
                kind: "GIT_REVISION".to_owned(),
                role: "PRIMARY".to_owned(),
                repository_full_name: Some("acme/web".to_owned()),
                commit_sha: Some("0123456789abcdef0123456789abcdef01234567".to_owned()),
                artifact_digest: None,
                workflow_run_id: None,
                workflow_attempt: None,
                deployment_external_id: None,
                patch_digest: None,
                url: None,
                file_scope: None,
            }],
            incompleteness_kind: Some("EVIDENCE_UNAVAILABLE".to_owned()),
            reason_codes: Some(vec!["WORLD_UNAVAILABLE".to_owned()]),
            release_evidence_gap: None,
        };
        let text = assessment_detail(&detail, outcome::assessment_terminal(&detail), &url());
        assert!(!text.contains('\u{1b}'));
        assert!(!text.contains('\u{202E}'));
        assert!(!text.contains("no findings"));
        assert!(
            text.contains(
                "Assessment incomplete: INCOMPLETE (WORLD_UNAVAILABLE, EVIDENCE_UNAVAILABLE)"
            ),
            "{text}"
        );
        assert!(
            text.contains("Domains (2 evaluated: 1 considered, 1 skipped):"),
            "{text}"
        );
        assert!(
            text.contains("CONSIDERED iam_permissions  IAM policy changed"),
            "{text}"
        );
        assert!(
            text.contains("SKIPPED    datastore_compatibility  no schema\u{FFFD}changes"),
            "{text}"
        );
        assert!(text.contains("Subjects (1):"), "{text}");
        assert!(
            text.contains("PRIMARY   GIT_REVISION  acme/web  at 0123456789ab"),
            "{text}"
        );
        assert!(
            text.contains("Checks: BLOCKED (receipt recorded)"),
            "{text}"
        );
        assert!(
            text.contains("Findings so far (not a complete result):"),
            "{text}"
        );
    }
}
