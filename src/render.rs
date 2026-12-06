//! The text form of a review. An incomplete assessment prints its gap and
//! never "no findings": unknown is not safe.

use std::cmp::Reverse;

use url::Url;

use crate::model::{
    Assessment, CodeAssessment, EvidenceRef, Finding, LocalReverification, ReviewDetail,
    StoredCheck,
};
use crate::outcome::{self, Outcome};
use crate::sarif::{self, LocationStatus};
use crate::severity::Severity;
use crate::text::{one_line, terminal_safe};

/// The base and head a finding was reviewed at: a code assessment's own, or
/// else the review's, which a patch review leaves without a head.
#[derive(Clone, Copy)]
pub(crate) struct CommitPair<'a> {
    base: Option<&'a str>,
    head: Option<&'a str>,
}

impl<'a> CommitPair<'a> {
    pub(crate) fn review(review: &'a ReviewDetail) -> Self {
        Self {
            base: review.base_commit_sha.as_deref(),
            head: review.head_commit_sha.as_deref(),
        }
    }

    pub(crate) fn code(code: &'a CodeAssessment) -> Self {
        Self {
            base: Some(&code.base_commit_sha),
            head: Some(&code.head_commit_sha),
        }
    }
}

/// Each cited file as `path:lines`. A citation SARIF would not place at the
/// reviewed head also says where it was read, so it never reads as head code.
pub(crate) fn location(finding: &Finding, commits: CommitPair<'_>) -> Vec<String> {
    finding
        .evidence_refs
        .iter()
        .filter_map(|evidence| {
            let path = one_line(evidence.repository_path.as_deref()?);
            let place = match (evidence.start_line, evidence.end_line) {
                (Some(start), Some(end)) if end > start => format!("{path}:{start}-{end}"),
                (Some(start), _) => format!("{path}:{start}"),
                (None, _) => path,
            };
            Some(match read_elsewhere(evidence, commits) {
                Some(source) => format!("{place} ({source})"),
                None => place,
            })
        })
        .collect()
}

/// Where `evidence` was read, when SARIF's rules say it was not a verified
/// read of the reviewed head. A blank companion name counts as none.
fn read_elsewhere(evidence: &EvidenceRef, commits: CommitPair<'_>) -> Option<String> {
    let head = commits.head.unwrap_or_default();
    match sarif::code_location(evidence, head).err()? {
        LocationStatus::CompanionRepository => Some(
            evidence
                .companion_repository
                .as_deref()
                .filter(|name| !name.trim().is_empty())
                .map_or_else(
                    || "in a companion repository".to_owned(),
                    |name| format!("in {}", one_line(name)),
                ),
        ),
        LocationStatus::DifferentCommit => {
            let commit = evidence.commit_sha.as_deref()?;
            let side = match commits.base {
                Some(base) if base.eq_ignore_ascii_case(commit) => "base",
                _ => "commit",
            };
            Some(format!(
                "{side} {}",
                one_line(commit.get(..12).unwrap_or(commit))
            ))
        }
        LocationStatus::UnverifiedProvenance => Some("unverified".to_owned()),
        _ => None,
    }
}

fn finding(out: &mut Vec<String>, finding: &Finding, commits: CommitPair<'_>) {
    out.push(format!(
        "  {:<8} {}  {}",
        one_line(&finding.severity),
        one_line(&finding.risk_domain),
        one_line(&finding.claim)
    ));
    for place in location(finding, commits) {
        out.push(format!("           at {place}"));
    }
    out.push(format!("           impact: {}", one_line(&finding.impact)));
    if let Some(remediation) = &finding.remediation {
        out.push(format!("           fix: {}", one_line(remediation)));
    }
    // fix and session commands take this ID, so text output must not need --json
    out.push(format!("           id: {}", finding.id));
}

fn assessment(out: &mut Vec<String>, assessment: &Assessment, review: &ReviewDetail) {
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
        finding(out, item, CommitPair::review(review));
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
        finding(out, item, CommitPair::code(code));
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
    if let Some(coverage) = review.environment_coverage {
        out.push(format!("Environments: {}", coverage.label()));
    }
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
        assessment(&mut out, item, review);
    }
    reverifications(&mut out, &review.local_reverifications);
    out.push(String::new());
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Checks;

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
    fn a_citation_off_the_reviewed_head_says_where_it_was_read() {
        let head = "0123456789abcdef0123456789abcdef01234567";
        let base = "a".repeat(40);
        let cited = |commit: Option<&str>, companion: Option<&str>, provenance: &str| {
            let mut reference = finding("SERIOUS", "x").evidence_refs.remove(0);
            reference.kind = "repository_file".to_owned();
            reference.provenance_status = Some(provenance.to_owned());
            reference.commit_sha = commit.map(str::to_owned);
            reference.companion_repository = companion.map(str::to_owned);
            reference
        };
        let verified = "VERIFIED_REPOSITORY_READ";
        let mut unnamed = cited(Some(head), None, verified);
        unnamed.kind = "companion_repository_file".to_owned();
        let mut item = finding("SERIOUS", "lost order");
        item.evidence_refs = vec![
            cited(Some(head), None, verified),
            cited(Some(&head.to_ascii_uppercase()), None, verified),
            cited(None, None, verified),
            cited(Some(&base), None, verified),
            cited(Some(&"f".repeat(40)), None, verified),
            cited(Some(head), Some("acme/\u{1b}[2Jcontracts"), verified),
            unnamed,
            cited(Some(head), Some(""), verified),
            cited(Some(head), Some(" \t"), verified),
            cited(Some(head), None, "LEGACY_UNSTRUCTURED"),
        ];
        let mut detail = sample("COMPLETED", vec![item]);
        detail.base_commit_sha = Some(base);
        let text = review(&detail, None, &url());
        let places: Vec<&str> = text
            .lines()
            .filter_map(|line| line.trim_start().strip_prefix("at "))
            .collect();
        assert_eq!(
            places,
            [
                "src/orders.rs:10-14",
                "src/orders.rs:10-14",
                "src/orders.rs:10-14",
                "src/orders.rs:10-14 (base aaaaaaaaaaaa)",
                "src/orders.rs:10-14 (commit ffffffffffff)",
                "src/orders.rs:10-14 (in acme/\u{FFFD}[2Jcontracts)",
                "src/orders.rs:10-14 (in a companion repository)",
                "src/orders.rs:10-14 (in a companion repository)",
                "src/orders.rs:10-14 (in a companion repository)",
                "src/orders.rs:10-14 (unverified)",
            ],
            "{text}"
        );
    }

    #[test]
    fn a_code_finding_is_read_against_its_assessments_commits() {
        let head = "0123456789abcdef0123456789abcdef01234567";
        let base = "a".repeat(40);
        let cited = |commit: &str| {
            let mut item = finding("SERIOUS", "lost order");
            let reference = &mut item.evidence_refs[0];
            reference.kind = "repository_file".to_owned();
            reference.provenance_status = Some("VERIFIED_REPOSITORY_READ".to_owned());
            reference.commit_sha = Some(commit.to_owned());
            item
        };
        // A patch review records no head of its own; its code assessment does.
        let mut detail = sample("COMPLETED", Vec::new());
        detail.head_commit_sha = None;
        detail.code_assessment = Some(crate::model::CodeAssessmentRead::Recorded(CodeAssessment {
            id: uuid::Uuid::nil(),
            status: crate::model::CodeAssessmentStatus::Completed,
            base_commit_sha: base.clone(),
            head_commit_sha: head.to_owned(),
            findings: vec![cited(head), cited(&base)],
            incompleteness_kind: None,
            reason_codes: None,
        }));
        let text = review(&detail, None, &url());
        let places: Vec<&str> = text
            .lines()
            .filter_map(|line| line.trim_start().strip_prefix("at "))
            .collect();
        assert_eq!(
            places,
            [
                "src/orders.rs:10-14",
                "src/orders.rs:10-14 (base aaaaaaaaaaaa)"
            ],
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
