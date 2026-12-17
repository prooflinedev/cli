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
use crate::style::{Sgr, Style};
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

fn severity_sgr(severity: &str) -> Option<Sgr> {
    match severity {
        "CRITICAL" => Some(Sgr::BoldRed),
        "SERIOUS" => Some(Sgr::Red),
        "WARNING" => Some(Sgr::Yellow),
        "NOTE" => Some(Sgr::DimCyan),
        _ => None,
    }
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

fn finding(out: &mut Vec<String>, finding: &Finding, commits: CommitPair<'_>, style: Style) {
    out.push(format!(
        "  {:<8} {}  {}",
        style.paint_if(
            severity_sgr(&finding.severity),
            &one_line(&finding.severity)
        ),
        one_line(&finding.risk_domain),
        one_line(&finding.claim)
    ));
    for place in location(finding, commits) {
        out.push(format!(
            "           {} {place}",
            style.paint(Sgr::Dim, "at")
        ));
    }
    for rule in &finding.rule_refs {
        let blocks = if rule.revisions.iter().any(|revision| revision.blocks_merge) {
            format!(" ({})", style.paint(Sgr::Dim, "blocks merge"))
        } else {
            String::new()
        };
        out.push(format!(
            "           {} {}{blocks}",
            style.paint(Sgr::Dim, "rule:"),
            one_line(&rule.key)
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

fn assessment(out: &mut Vec<String>, assessment: &Assessment, review: &ReviewDetail, style: Style) {
    let name = format!(
        "Environment check {}",
        one_line(&assessment.environment_display_name)
    );
    assessment_block(
        out,
        &name,
        &one_line(&assessment.status),
        outcome::gap(assessment),
        &assessment.findings,
        CommitPair::review(review),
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
        CommitPair::code(code),
        style,
    );
}

fn assessment_block(
    out: &mut Vec<String>,
    name: &str,
    status: &str,
    gap: Option<Vec<String>>,
    findings: &[Finding],
    commits: CommitPair<'_>,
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
        finding(out, item, commits, style);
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

/// The review, with separate CODE and environment check blocks.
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
        out.push(format!("Environment checks: {}", coverage.label()));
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
                .paint(Sgr::Yellow, "no environment check has been recorded yet")
                .to_string(),
        );
    }
    for item in &review.assessments {
        out.push(String::new());
        assessment(&mut out, item, review, style);
    }
    if let Some(repair) = outcome::review_credit_repair(review) {
        out.push(String::new());
        out.push(repair.to_owned());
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

    #[test]
    fn a_completed_run_with_an_incomplete_assessment_says_so() {
        let url = |_| Url::parse("https://proofline.sh/r").unwrap();
        // A partial environment check keeps its supported finding.
        let mut partial = sample("COMPLETED", vec![finding("SERIOUS", "Orders drop writes")]);
        partial.assessments[0].checks.receipt_recorded = false;
        partial.assessments[0].incompleteness_kind = Some("WORLD_UNAVAILABLE".to_owned());
        let document = serde_json::to_value(&partial).unwrap();
        let lines = run(&document, url, Style::default()).unwrap();
        assert_eq!(lines[0], "Run 2  INCOMPLETE");
        assert_eq!(
            lines[1],
            "Gaps      WORLD_UNAVAILABLE, CHECK_RECEIPT_ABSENT"
        );
        assert_eq!(
            lines[5],
            "Findings  1 recorded; the assessment is incomplete"
        );
        assert_eq!(lines.last().unwrap(), "  SERIOUS  Orders drop writes");
        let styled = run(&document, url, crate::style::Color::Always.stdout()).unwrap();
        assert_eq!(
            styled[0],
            "\x1b[1mRun 2\x1b[0m  \x1b[1;33mINCOMPLETE\x1b[0m"
        );

        // A missing expected assessment: the run counts one, none is recorded.
        let mut missing = sample("COMPLETED", Vec::new());
        missing.assessments.clear();
        let document = serde_json::to_value(&missing).unwrap();
        let lines = run(&document, url, Style::default()).unwrap();
        assert_eq!(lines[0], "Run 2  INCOMPLETE");
        assert!(
            lines[1].starts_with("Gaps      ASSESSMENT_HISTORY_UNAVAILABLE"),
            "{lines:?}"
        );
        assert_eq!(
            lines[5],
            "Findings  0 recorded; the assessment is incomplete"
        );

        // Running and stopped runs keep their recorded status.
        for status in ["RUNNING", "STOPPED"] {
            let mut review = sample(status, Vec::new());
            review.status = status.to_owned();
            let document = serde_json::to_value(&review).unwrap();
            let lines = run(&document, url, Style::default()).unwrap();
            assert_eq!(lines[0], format!("Run 2  {status}"));
            assert_eq!(lines[4], "Findings  0");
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
            rule_refs: Vec::new(),
        }
    }

    fn url() -> Url {
        Url::parse("https://proofline.sh/orgs/by-id/o/reviews/r").unwrap()
    }

    #[test]
    fn an_incomplete_assessment_never_reads_as_clean() {
        let detail = sample("INCOMPLETE", Vec::new());
        let text = review(&detail, outcome::terminal(&detail), &url());
        assert!(
            text.contains(
                "Environment check production: INCOMPLETE (incomplete: WORLD_UNAVAILABLE)"
            )
        );
        assert!(!text.contains("no findings"));
    }

    fn cited(claim: &str, rules: &[(&str, &[bool])]) -> Finding {
        let mut finding = finding("SERIOUS", claim);
        finding.rule_refs = rules
            .iter()
            .map(|(key, layers)| crate::model::FindingRuleRef {
                key: (*key).to_owned(),
                revisions: layers
                    .iter()
                    .map(|&blocks_merge| crate::model::FindingRuleRevision { blocks_merge })
                    .collect(),
            })
            .collect();
        finding
    }

    #[test]
    fn a_finding_prints_one_line_per_cited_rule_and_marks_a_blocking_one() {
        let detail = sample(
            "COMPLETED",
            vec![
                cited(
                    "blocking",
                    &[
                        ("no-public-buckets", &[false, true]),
                        ("tag-owners", &[false]),
                    ],
                ),
                cited("uncited", &[]),
            ],
        );
        let text = review(&detail, None, &url());
        let lines = text.lines().map(str::trim).collect::<Vec<_>>();
        assert!(
            lines.contains(&"rule: no-public-buckets (blocks merge)"),
            "{text}"
        );
        assert!(lines.contains(&"rule: tag-owners"), "{text}");
        assert_eq!(text.matches("rule:").count(), 2, "{text}");
        let (_, uncited) = text.split_once("uncited").expect(&text);
        assert!(!uncited.contains("rule:"), "{text}");
    }

    #[test]
    fn a_finding_from_a_server_without_rule_refs_still_parses() {
        let mut document = serde_json::to_value(finding("SERIOUS", "older")).unwrap();
        document.as_object_mut().unwrap().remove("rule_refs");
        let parsed: Finding = serde_json::from_value(document).unwrap();
        assert!(parsed.rule_refs.is_empty());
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
    fn a_mixed_review_labels_the_environment_check_and_keeps_the_code_gap_apart() {
        let mut detail = sample("COMPLETED", vec![finding("SERIOUS", "Port open")]);
        detail.environment_coverage = Some(crate::model::EnvironmentCoverage::Checked);
        detail.code_assessment = Some(crate::model::CodeAssessmentRead::Recorded(CodeAssessment {
            id: uuid::Uuid::nil(),
            status: crate::model::CodeAssessmentStatus::Incomplete,
            base_commit_sha: "a".repeat(40),
            head_commit_sha: detail.head_commit_sha.clone().unwrap(),
            findings: Vec::new(),
            incompleteness_kind: Some("MODEL_BUDGET_EXHAUSTED".to_owned()),
            reason_codes: None,
        }));
        let text = review(&detail, None, &url());
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[2], "Environment checks: checked", "{text}");
        assert_eq!(
            lines[4], "Code-only: INCOMPLETE (incomplete: MODEL_BUDGET_EXHAUSTED)",
            "{text}"
        );
        assert_eq!(
            lines[6], "Environment check production: COMPLETED, 1 findings",
            "{text}"
        );
        assert!(lines[7].contains("Port open"), "{text}");
    }

    /// An incomplete review whose code lane, environment check, both or
    /// neither ran out of credits.
    fn out_of_credits(code: bool, environment: bool) -> ReviewDetail {
        let mut detail = sample("COMPLETED", Vec::new());
        let codes = |out: bool, other: &str| {
            Some(vec![if out { "OUT_OF_CREDITS" } else { other }.to_owned()])
        };
        detail.code_assessment = Some(crate::model::CodeAssessmentRead::Recorded(CodeAssessment {
            id: uuid::Uuid::nil(),
            status: crate::model::CodeAssessmentStatus::Incomplete,
            base_commit_sha: "a".repeat(40),
            head_commit_sha: detail.head_commit_sha.clone().unwrap(),
            findings: Vec::new(),
            incompleteness_kind: None,
            reason_codes: codes(code, "MODEL_BUDGET_EXHAUSTED"),
        }));
        detail.assessments[0].status = "INCOMPLETE".to_owned();
        detail.assessments[0].incompleteness_kind = None;
        detail.assessments[0].reason_codes = codes(environment, "WORLD_UNAVAILABLE");
        detail
    }

    #[test]
    fn an_out_of_credits_review_names_its_repair_after_the_gaps() {
        const CODE: &str = "The code review ran out of credits. A model manager can use the Free tier when the repository's model uses the organization's active API key, unless the organization requires zero retention. Otherwise, fund hosted credits through Billing or sales. Then run the review again.";
        const ENVIRONMENT: &str = "Environment checks ran out of credits. They need hosted credits, which an organization API key does not provide. Fund them through Billing or sales, then run the review again.";
        const BOTH: &str = "The code review and environment checks ran out of credits. The organization's active API key on the repository's model can cover the code review under the Free tier, unless the organization requires zero retention. Environment checks still need hosted credits through Billing or sales before you run the review again.";
        let url = |_| Url::parse("https://proofline.sh/r").unwrap();
        for (code, environment, repair) in [
            (true, false, Some(CODE)),
            (false, true, Some(ENVIRONMENT)),
            (true, true, Some(BOTH)),
            (false, false, None),
        ] {
            let detail = out_of_credits(code, environment);
            let lines = run(
                &serde_json::to_value(&detail).unwrap(),
                url,
                Style::default(),
            )
            .unwrap();
            assert!(lines[1].starts_with("Gaps      "), "{lines:?}");
            let shown = lines
                .iter()
                .position(|line| [CODE, ENVIRONMENT, BOTH].contains(&line.as_str()));
            assert_eq!(
                shown.map(|at| (at, lines[at].as_str())),
                repair.map(|repair| (2, repair)),
                "{lines:?}"
            );

            let text = review(&detail, None, &url(detail.id));
            let shown = [CODE, ENVIRONMENT, BOTH].map(|line| text.lines().any(|item| item == line));
            assert_eq!(
                shown,
                [CODE, ENVIRONMENT, BOTH].map(|line| repair == Some(line)),
                "{text}"
            );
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
        let line = text
            .lines()
            .find(|line| line.starts_with("Environment checks: "));
        if let Some(line) = line {
            // The state comes before every assessment block.
            assert!(
                text.find(line) < text.find("\nEnvironment check production: "),
                "{text}"
            );
        }
        let line = line.map(str::to_owned);
        (text, line)
    }

    #[test]
    fn each_environment_state_prints_its_own_line() {
        for (value, line) in [
            ("CHECKED", "Environment checks: checked"),
            ("NOT_CHECKED", "Environment checks: not checked"),
            ("UNKNOWN", "Environment checks: unknown"),
        ] {
            assert_eq!(coverage_line(Some(value.into())).1.as_deref(), Some(line));
        }
    }

    #[test]
    fn an_unrecognized_environment_state_reads_as_unknown() {
        assert_eq!(
            coverage_line(Some("PARTIALLY_CHECKED".into())).1.as_deref(),
            Some("Environment checks: unknown")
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
             Environment check production: COMPLETED, no findings\n"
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
    /// Set when this review is a whole-repository audit, whose findings are
    /// in its report and not in `finding_count`.
    #[serde(default)]
    audit_mode: Option<String>,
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

    /// The reviewed revision. A `PATCH` review's revision names a base and a
    /// patch digest, not a Git commit, so it carries a `patch:` prefix that
    /// tells it apart from a head that `git show` can find.
    fn head(&self) -> String {
        let head = short_sha(self.head_commit_sha.as_deref());
        if self.kind.as_deref() == Some("PATCH") && self.head_commit_sha.is_some() {
            format!("patch:{head}")
        } else {
            head
        }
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
                    review.head(),
                    if review.audit_mode.is_some() {
                        "in report".to_owned()
                    } else {
                        review
                            .finding_count
                            .map_or_else(|| "-".to_owned(), |count| count.to_string())
                    },
                ]
            })
            .collect();
        columns(&["REVIEW", "SUBJECT", "STATUS", "HEAD", "FINDINGS"], &rows)
    };
    more(&mut out, list.next_cursor.as_deref(), list.truncated);
    Ok(out)
}

/// `proofline history`: the runs of one change request, which the source
/// provider calls `change`.
pub(crate) fn history(document: &serde_json::Value, change: &str) -> anyhow::Result<Vec<String>> {
    let list: ReviewList = parse(document, "pull request history")?;
    let mut out = if list.items.is_empty() {
        vec![format!("No runs recorded for this {change}.")]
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
/// console link, then one line per finding with its severity and claim. A
/// completed run whose assessment is incomplete, by the outcome the review
/// detail uses, shows `INCOMPLETE` with its gap codes, and its count is of the
/// findings recorded so far rather than of a finished check.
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
    let incomplete =
        review.status == "COMPLETED" && outcome::terminal(&review) == Some(Outcome::Incomplete);
    let status = if incomplete {
        style
            .paint(Sgr::BoldYellow, Outcome::Incomplete.as_str())
            .to_string()
    } else {
        one_line(&review.status)
    };
    let mut out = vec![format!(
        "{}  {status}",
        style.paint(Sgr::Bold, &format!("Run {run}"))
    )];
    if incomplete {
        out.push(format!(
            "Gaps      {}",
            one_line(&outcome::gaps(&review).join(", "))
        ));
        out.extend(outcome::review_credit_repair(&review).map(str::to_owned));
    }
    out.extend([
        format!("Head      {}", short_sha(review.head_commit_sha.as_deref())),
        format!("Started   {}", time(times.created_at.as_deref())),
        format!("Finished  {}", time(times.completed_at.as_deref())),
        if incomplete {
            format!("Findings  {count} recorded; the assessment is incomplete")
        } else {
            format!("Findings  {count}")
        },
        review_url(review.id).to_string(),
    ]);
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
/// not push the other columns out of line. An empty answer to a `search`
/// says only that nothing matched it, since other candidates can exist.
pub(crate) fn candidates(
    document: &serde_json::Value,
    search: Option<&str>,
) -> anyhow::Result<Vec<String>> {
    let list: Candidates = parse(document, "review candidate list")?;
    let search = search.map(str::trim).filter(|search| !search.is_empty());
    let mut out = if list.items.is_empty() {
        vec![search.map_or_else(
            || "No open changes eligible for review.".to_owned(),
            |search| {
                format!(
                    "No review candidates match \"{}\". Try another search or omit --search.",
                    one_line(search)
                )
            },
        )]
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
        columns(&["REPOSITORY", "NUMBER", "HEAD", "TITLE"], &rows)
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
    /// The requirement lines a used guideline file had checked, at the
    /// file's commit. Absent for other entries and older records.
    #[serde(default)]
    source_lines: Vec<CheckedLine>,
}

#[derive(Debug, serde::Deserialize)]
struct CheckedLine {
    path: String,
    line: u64,
}

/// How many checked lines a file lists before counting the rest, as the
/// review's Check does.
const CHECKED_LINES_SHOWN: usize = 4;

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
/// skipped, each with its recorded source, and the skip reason.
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
    let checked: Vec<&&RuleRow> = applied
        .iter()
        .filter(|rule| !rule.source_lines.is_empty())
        .collect();
    if !checked.is_empty() {
        out.push(String::new());
        out.push("Checked lines:".to_owned());
        for rule in checked {
            let at = rule.file.as_ref().map_or_else(String::new, |file| {
                format!(" at {}", short_sha(Some(&file.commit_sha)))
            });
            out.push(format!("  {}{at}", one_line(&rule.name)));
            for line in rule.source_lines.iter().take(CHECKED_LINES_SHOWN) {
                out.push(format!("    {}:{}", one_line(&line.path), line.line));
            }
            let rest = rule.source_lines.len().saturating_sub(CHECKED_LINES_SHOWN);
            if rest > 0 {
                let lines = if rest == 1 { "line" } else { "lines" };
                out.push(format!("    {rest} more checked {lines}; --json lists all"));
            }
        }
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
                    rule.source(),
                    rule.skipped.as_deref().map(one_line).unwrap_or_default(),
                ]
            })
            .collect();
        out.extend(indent(columns(
            &["NAME", "OWNER", "SOURCE", "REASON"],
            &rows,
        )));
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

/// The registry revision and author a `defaults` source records, as
/// `revision R by A`, or `None` for an older reply that records neither.
fn default_provenance(source: &serde_json::Value) -> Option<String> {
    let text = |key: &str| {
        source[key]
            .as_str()
            .map(one_line)
            .filter(|text| !text.is_empty())
    };
    match (text("revision"), text("author")) {
        (Some(revision), Some(author)) => Some(format!("revision {revision} by {author}")),
        (Some(revision), None) => Some(format!("revision {revision}")),
        (None, Some(author)) => Some(format!("by {author}")),
        (None, None) => None,
    }
}

/// A setting's source as `config get --explain` reports it: the defaults, a
/// layer and its revision with who saved it and when, or a file, line and the
/// commit it was read at. A document source names its author's recorded
/// display name, else the author, and its save time when the read returns
/// them. Cluster member rows name the cluster whose revision they show. A
/// defaults source reads `default`, numbered `default [N]` after its place in
/// DEFAULTS when the read cites more than one defaults provenance.
fn format_setting_source(
    source: &serde_json::Value,
    defaults: &[String],
    member_of: Option<&str>,
) -> String {
    let text = |key: &str| match &source[key] {
        serde_json::Value::String(text) => Some(one_line(text)),
        serde_json::Value::Null => None,
        other => Some(one_line(&other.to_string())),
    };
    match source["kind"].as_str() {
        Some("defaults") => match default_provenance(source)
            .and_then(|provenance| defaults.iter().position(|seen| *seen == provenance))
        {
            Some(index) if defaults.len() > 1 => format!("default [{}]", index + 1),
            _ => "default".to_owned(),
        },
        Some("document") => {
            let mut layer = text("layer");
            if member_of == Some("repository_clusters")
                && let Some(id) = text("resource_id").filter(|id| !id.is_empty())
            {
                layer = Some(format!("cluster {id}"));
            }
            let mut out = match (layer, text("revision")) {
                (Some(layer), Some(revision)) => format!("{layer} revision {revision}"),
                (Some(layer), None) => layer,
                (None, _) => "document".to_owned(),
            };
            let author = text("author_display_name")
                .filter(|name| !name.is_empty())
                .or_else(|| text("author").filter(|author| !author.is_empty()));
            if let Some(author) = author {
                out = format!("{out} by {author}");
            }
            if let Some(written) = text("written_at") {
                out = format!("{out} at {written}");
            }
            out
        }
        Some("file") => {
            let path = text("path").unwrap_or_default();
            let at = text("line").map_or_else(|| path.clone(), |line| format!("{path}:{line}"));
            match source["commit_sha"].as_str() {
                Some(sha) => format!("{at} at {}", short_sha(Some(sha))),
                None => at,
            }
        }
        Some(kind) => one_line(kind),
        None => "-".to_owned(),
    }
}

/// One `ignored` record of `config get --explain`: the pinned file location
/// in the source format, then the reason in words. An unknown reason code
/// prints as sent.
fn ignored_setting(
    entry: &serde_json::Value,
    setting_source: &impl Fn(&serde_json::Value) -> String,
) -> String {
    let mut file = serde_json::json!({"kind": "file"});
    for field in ["path", "line", "commit_sha"] {
        file[field] = entry[field].clone();
    }
    let reason = match entry["reason"].as_str() {
        Some("locked") if entry["locked_by"].is_object() => {
            format!("locked by {}", setting_source(&entry["locked_by"]))
        }
        Some("locked") => "locked".to_owned(),
        Some("file_cannot_own") => "the file cannot set this key".to_owned(),
        Some("missing_file_line") => "line not recorded".to_owned(),
        Some(code) => one_line(code),
        None => "-".to_owned(),
    };
    format!("{}: {reason}", setting_source(&file))
}

pub(crate) fn config_overrides(groups: &[crate::config::OverrideGroup]) -> Vec<String> {
    if groups.is_empty() {
        return vec!["No repository overrides found.".to_owned()];
    }
    let mut lines = Vec::new();
    for group in groups {
        lines.push(format!(
            "{} ({})",
            one_line(&group.key),
            group.repositories.len()
        ));
        for repository in &group.repositories {
            let source = repository.file_source.as_ref().map_or_else(
                || one_line(&repository.source),
                |file| {
                    format!(
                        "{}:{} at {}",
                        one_line(&file.path),
                        file.line,
                        short_sha(Some(&file.commit_sha))
                    )
                },
            );
            lines.push(format!("  {}  {source}", one_line(&repository.full_name)));
        }
    }
    lines
}

/// `proofline config get --explain`: each setting's effective value and
/// source, with the owner of any lock, and the pinned file line that owns
/// edits when it is not the source itself: a key the file names inherits its
/// value from a layer, but is changed in the file. A setting that follows
/// another key names it, and an object whose members come from other layers
/// adds one indented row per member pointer with that member's source. A
/// value longer than a line is cut; `--json` prints it whole. A protected
/// value the service withheld reads `Redacted`, as in the console. When the
/// read reports that the effective proof provider has no organization key, a
/// last line says `API key: Not configured`, and `API key: Unknown` when the
/// status cannot be read. When the provider refused the last review with a
/// configured key, the line says so with the time the service returned. Any
/// other configured or deployment-managed key adds nothing.
/// A key the pinned repository file sets but the resolver ignored adds an
/// indented `ignored` row under its setting with the file line, its commit and
/// why: the lock and its owner, a key the file cannot set, or a line the
/// capture did not record. The row follows its setting, so a filtered read
/// shows only the named keys' records; `--json` keeps the `ignored` list whole.
/// Rows that cite the Proofline defaults read `default`, and a `Defaults:`
/// line after the table names the registry revision and author they record,
/// once however many rows cite it. Several provenances are numbered.
pub(crate) fn config_explain(document: &serde_json::Value) -> anyhow::Result<Vec<String>> {
    let settings = document["explain"]
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("the service's configuration has no explained settings"))?;
    if settings.is_empty() {
        return Ok(vec!["No settings.".to_owned()]);
    }
    let mut defaults: Vec<String> = Vec::new();
    for setting in settings.values() {
        let members = setting["member_sources"].as_object().into_iter().flatten();
        let cited = ["source", "lock_owner", "file_owner"]
            .map(|key| &setting[key])
            .into_iter()
            .chain(members.map(|(_, member)| member));
        for source in cited.filter(|source| source["kind"] == "defaults") {
            if let Some(provenance) = default_provenance(source)
                && !defaults.contains(&provenance)
            {
                defaults.push(provenance);
            }
        }
    }
    let setting_source =
        |source: &serde_json::Value| format_setting_source(source, &defaults, None);
    let ignored = document["ignored"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    let rows: Vec<Vec<String>> = settings
        .iter()
        .flat_map(|(key, setting)| {
            let value = match &setting["value"] {
                _ if setting["redacted"].as_bool() == Some(true) => "Redacted".to_owned(),
                serde_json::Value::String(text) => text.clone(),
                other => other.to_string(),
            };
            let mut source = setting_source(&setting["source"]);
            if let Some(followed) = setting["inherited_from"].as_str() {
                source = format!("{source} (follows {})", one_line(followed));
            }
            if setting["lock_owner"].is_object() {
                source = format!(
                    "{source} (locked by {})",
                    setting_source(&setting["lock_owner"])
                );
            }
            let file = &setting["file_owner"];
            if file.is_object() && *file != setting["source"] {
                source = format!("{source} (edit {})", setting_source(file));
            }
            let members = setting["member_sources"].as_object().into_iter().flatten();
            let ignored_here = ignored
                .iter()
                .filter(|entry| entry["key"].as_str() == Some(key.as_str()));
            std::iter::once(vec![one_line(key), clip(&value, 60), source])
                .chain(members.map(|(pointer, member)| {
                    vec![
                        format!("  {}", one_line(pointer)),
                        String::new(),
                        format_setting_source(member, &defaults, Some(key)),
                    ]
                }))
                .chain(ignored_here.map(|entry| {
                    vec![
                        "  ignored".to_owned(),
                        String::new(),
                        ignored_setting(entry, &setting_source),
                    ]
                }))
        })
        .collect();
    let mut lines = columns(&["SETTING", "VALUE", "SOURCE"], &rows);
    if !defaults.is_empty() {
        lines.push(String::new());
    }
    for (index, provenance) in defaults.iter().enumerate() {
        lines.push(if defaults.len() > 1 {
            format!("Defaults [{}]: {provenance}", index + 1)
        } else {
            format!("Defaults: {provenance}")
        });
    }
    let key = &document["model_key_status"];
    if key.is_object() && key["source"] != "deployment" {
        match key["configured"].as_bool() {
            Some(true) => {
                if let Some(at) = key["provider_rejected_at"].as_str() {
                    lines.extend([
                        String::new(),
                        format!(
                            "API key: Configured; the provider refused the last review with this key at {}",
                            one_line(at)
                        ),
                    ]);
                }
            }
            Some(false) => lines.extend(["".to_owned(), "API key: Not configured".to_owned()]),
            None => lines.extend(["".to_owned(), "API key: Unknown".to_owned()]),
        }
    }
    Ok(lines)
}

#[derive(Debug, serde::Deserialize)]
struct EnterpriseConfiguration {
    revision: String,
    overrides: serde_json::Map<String, serde_json::Value>,
}

/// `proofline config get --enterprise` at a terminal: the revision, then one
/// row per setting the enterprise saves or locks, read from the document
/// with `explain`, which alone names the locks.
pub(crate) fn config_enterprise(
    document: &serde_json::Value,
    style: Style,
) -> anyhow::Result<Vec<String>> {
    let config: EnterpriseConfiguration = parse(document, "enterprise configuration")?;
    let explain = document["explain"].as_object().ok_or_else(|| {
        anyhow::anyhow!("the service's enterprise configuration read has no `explain` object")
    })?;
    let locked = |key: &str| {
        explain
            .get(key)
            .is_some_and(|setting| setting["lock_owner"].is_object())
    };
    let mut keys: Vec<&String> = config.overrides.keys().collect();
    keys.extend(
        explain
            .keys()
            .filter(|key| !config.overrides.contains_key(*key) && locked(key)),
    );
    keys.sort_unstable();
    let mut out = vec![format!("Revision {}", one_line(&config.revision))];
    if keys.is_empty() {
        out.push("This enterprise sets no settings.".to_owned());
    } else {
        let rows: Vec<Vec<String>> = keys
            .iter()
            .map(|key| {
                let value = config
                    .overrides
                    .get(*key)
                    .or_else(|| explain.get(*key).map(|setting| &setting["value"]));
                let value = match value {
                    Some(serde_json::Value::String(text)) => text.clone(),
                    Some(other) => other.to_string(),
                    None => String::new(),
                };
                let lock = if locked(key) { "yes" } else { "no" };
                vec![one_line(key), clip(&value, 60), lock.to_owned()]
            })
            .collect();
        let mut table = columns(&["SETTING", "VALUE", "LOCKED"], &rows);
        let header = style.paint(Sgr::Bold, &table[0]).to_string();
        table[0] = header;
        out.extend(table);
    }
    out.push(
        style
            .paint(
                Sgr::Dim,
                "Run with --explain for each setting's source, or --json for the document.",
            )
            .to_string(),
    );
    Ok(out)
}

#[derive(Debug, serde::Deserialize)]
struct OperationList {
    operations: Vec<OperationSummary>,
}

#[derive(Debug, serde::Deserialize)]
struct OperationSummary {
    name: String,
    area: String,
    subject: String,
    sensitivity: String,
    agent_access: String,
}

/// Show the registry's declarations, independent of repository state and caller permissions.
pub(crate) fn config_schema(
    document: &serde_json::Value,
    style: Style,
) -> anyhow::Result<Vec<String>> {
    #[derive(serde::Deserialize)]
    struct Setting {
        key: String,
        scopes: Vec<String>,
        writable_scopes: Option<Vec<String>>,
        file_ownable: Option<bool>,
        schema: serde_json::Value,
    }

    let settings: Vec<Setting> = parse(&document["settings"], "configuration schema settings")?;
    let rows: Vec<_> = settings
        .iter()
        .map(|setting| {
            let mut bounds = schema_bounds(&setting.schema);
            if let Some(items) = setting.schema.get("items") {
                bounds.extend(
                    schema_bounds(items)
                        .into_iter()
                        .map(|bound| format!("each {bound}")),
                );
            }
            vec![
                one_line(&setting.key),
                one_line(&setting.scopes.join(", ")),
                match setting.writable_scopes.as_deref() {
                    Some([]) => "none".to_owned(),
                    Some(scopes) => one_line(&scopes.join(", ")),
                    None => "unknown".to_owned(),
                },
                match setting.file_ownable {
                    Some(true) => "yes",
                    Some(false) => "no",
                    None => "unknown",
                }
                .to_owned(),
                schema_type(&setting.schema),
                if bounds.is_empty() {
                    "-".to_owned()
                } else {
                    bounds.join(", ")
                },
            ]
        })
        .collect();
    let mut lines = columns(
        &[
            "KEY",
            "STORED IN",
            "API WRITES",
            "FILE ELIGIBLE",
            "TYPE",
            "BOUNDS",
        ],
        &rows,
    );
    let header = style.paint(Sgr::Bold, &lines[0]).to_string();
    lines[0] = header;
    if settings
        .iter()
        .any(|setting| setting.key == "scheduled_reviews")
    {
        lines.push(String::new());
        lines.push(
            "For scheduled_reviews, repository under API WRITES means the API supports repository-level changes. \
             The registry doesn’t show your access."
                .to_owned(),
        );
        lines.push(
            "Planning a change or saving the list requires admission to the Scheduled scans private beta \
             and one of the organization’s own administrators working in a browser."
                .to_owned(),
        );
        lines.push(format!(
            "If your organization needs access, {}",
            crate::api::private_beta_request_for("Scheduled scans")
        ));
    }
    Ok(lines)
}

fn schema_bounds(schema: &serde_json::Value) -> Vec<String> {
    let mut bounds = Vec::new();
    for (low, high, unit) in [
        ("minimum", "maximum", ""),
        ("minLength", "maxLength", " characters"),
        ("minItems", "maxItems", " items"),
    ] {
        let number = |name: &str| schema[name].as_number();
        let unit_for = |n: &serde_json::Number| {
            if n.as_u64() == Some(1) {
                unit.trim_end_matches('s')
            } else {
                unit
            }
        };
        match (number(low), number(high)) {
            (Some(min), Some(max)) => bounds.push(format!("{min}–{max}{unit}")),
            (Some(min), None) => bounds.push(format!("≥{min}{}", unit_for(min))),
            (None, Some(max)) => bounds.push(format!("≤{max}{}", unit_for(max))),
            (None, None) => {}
        }
    }
    for (name, unit) in [
        ("x-proofline-max-bytes", "UTF-8 bytes"),
        (
            "x-proofline-max-trimmed-bytes",
            "UTF-8 bytes after trimming",
        ),
        ("x-proofline-max-trimmed-chars", "characters after trimming"),
        (
            "x-proofline-max-trimmed-utf16",
            "UTF-16 code units after trimming",
        ),
    ] {
        if let Some(max) = schema[name].as_number() {
            bounds.push(format!("≤{max} {unit}"));
        }
    }
    if let Some(choices) = schema["enum"].as_array() {
        bounds.extend(
            choices
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(one_line),
        );
    }
    bounds
}

/// `proofline config operations`: one row per operation as the catalog
/// reports it. `filters` are the query pairs the command sent, which an
/// empty result names.
pub(crate) fn config_operations(
    document: &serde_json::Value,
    filters: &[(&str, &str)],
    style: Style,
) -> anyhow::Result<Vec<String>> {
    let list: OperationList = parse(document, "configuration operation list")?;
    if list.operations.is_empty() {
        if filters.is_empty() {
            return Ok(vec![
                "The configuration catalog lists no operations.".to_owned(),
            ]);
        }
        let named: Vec<String> = filters
            .iter()
            .map(|(name, value)| format!("--{} {}", name.replace('_', "-"), one_line(value)))
            .collect();
        return Ok(vec![format!(
            "No configuration operations match {}.",
            named.join(" ")
        )]);
    }
    let rows: Vec<Vec<String>> = list
        .operations
        .iter()
        .map(|operation| {
            vec![
                one_line(&operation.name),
                one_line(&operation.area),
                one_line(&operation.subject),
                one_line(&operation.sensitivity),
                one_line(&operation.agent_access),
            ]
        })
        .collect();
    let mut lines = columns(
        &[
            "OPERATION",
            "AREA",
            "SUBJECT",
            "SENSITIVITY",
            "AGENT ACCESS",
        ],
        &rows,
    );
    let header = style.paint(Sgr::Bold, &lines[0]).to_string();
    lines[0] = header;
    Ok(lines)
}

#[derive(Debug, serde::Deserialize)]
struct OperationDescription {
    operation: String,
    summary: String,
    #[serde(default)]
    input_schema: serde_json::Value,
    #[serde(default)]
    current: serde_json::Value,
    #[serde(default)]
    revision: Option<String>,
    #[serde(default)]
    unreadable: Option<String>,
}

/// `proofline config describe`: the operation, its current value and
/// revision when the response carries them, and the top-level fields of
/// its input schema.
pub(crate) fn config_operation(
    document: &serde_json::Value,
    style: Style,
) -> anyhow::Result<Vec<String>> {
    let described: OperationDescription = parse(document, "configuration operation")?;
    let field = |label: &str, value: &str| {
        format!("{} {value}", style.paint(Sgr::Dim, &format!("{label:<10}")))
    };
    let mut out = vec![
        field("Operation:", &one_line(&described.operation)),
        field("Summary:", &one_line(&described.summary)),
    ];
    if let Some(revision) = &described.revision {
        out.push(field("Revision:", &one_line(revision)));
    }
    out.push(String::new());
    if described.current.is_null() {
        out.push(described.unreadable.as_deref().map_or_else(
            || "No current value.".to_owned(),
            |reason| format!("No current value: {}", one_line(reason)),
        ));
    } else {
        out.push(style.paint(Sgr::Bold, "Current value:").to_string());
        let pretty = serde_json::to_string_pretty(&described.current)?;
        out.extend(
            terminal_safe(&pretty)
                .lines()
                .map(|line| format!("  {line}").trim_end().to_owned()),
        );
    }
    out.push(String::new());
    let properties = described.input_schema["properties"].as_object();
    match properties {
        None if described.input_schema.is_null() => out.push("Takes no input.".to_owned()),
        Some(properties) if !properties.is_empty() => {
            let required: Vec<&str> = described.input_schema["required"]
                .as_array()
                .map(|names| names.iter().filter_map(serde_json::Value::as_str).collect())
                .unwrap_or_default();
            let rows: Vec<Vec<String>> = properties
                .iter()
                .map(|(name, schema)| {
                    vec![
                        one_line(name),
                        schema_type(schema),
                        if required.contains(&name.as_str()) {
                            "yes"
                        } else {
                            "no"
                        }
                        .to_owned(),
                    ]
                })
                .collect();
            let mut lines = columns(&["FIELD", "TYPE", "REQUIRED"], &rows);
            let header = style.paint(Sgr::Bold, &lines[0]).to_string();
            lines[0] = header;
            out.extend(lines);
        }
        _ => out.push("The input schema names no fields.".to_owned()),
    }
    Ok(out)
}

/// A JSON Schema's type as one word: its `type`, the types it allows, the
/// definition it refers to, or `-` when it states none of these.
fn schema_type(schema: &serde_json::Value) -> String {
    match &schema["type"] {
        serde_json::Value::String(kind) => one_line(kind),
        serde_json::Value::Array(kinds) => kinds
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(one_line)
            .collect::<Vec<_>>()
            .join(" or "),
        _ => schema["$ref"]
            .as_str()
            .and_then(|reference| reference.rsplit('/').next())
            .map_or_else(|| "-".to_owned(), one_line),
    }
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
    #[serde(default)]
    review_md_move: Option<LearningMove>,
}

#[derive(Debug, serde::Deserialize)]
struct LearningReturn {
    reason: String,
    /// What the writer can fix before approving again, when recorded.
    #[serde(default)]
    failure: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct LearningMove {
    status: String,
    pull_request_url: Option<String>,
}

impl LearningMove {
    fn line(&self) -> String {
        match self.status.as_str() {
            "PENDING" => "  REVIEW.md pull request pending.".to_owned(),
            "FAILED" => "  REVIEW.md pull request failed.".to_owned(),
            "OPENED" => self.pull_request_url.as_deref().map_or_else(
                || "  REVIEW.md pull request opened.".to_owned(),
                |url| format!("  REVIEW.md pull request {}", one_line(url)),
            ),
            status => format!("  REVIEW.md pull request status {}", one_line(status)),
        }
    }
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
    /// `None` when the service omitted the list: an older server can answer
    /// without it, and its absence says nothing about which rules apply.
    #[serde(default)]
    rules: Option<Vec<GuidanceRule>>,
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
    /// `None` when the service omitted the list: an older server answers
    /// without it, and its absence says nothing about the rule's languages.
    #[serde(default)]
    languages: Option<Vec<String>>,
    untrusted_text: String,
}

/// Indents each line of multi-line service text, control characters replaced.
fn quoted(out: &mut Vec<String>, text: &str) {
    for line in terminal_safe(text).lines() {
        out.push(format!("    {line}").trim_end().to_owned());
    }
}

#[derive(Debug, serde::Deserialize)]
struct ProposedChange {
    id: String,
    operation: String,
}

#[derive(Debug, serde::Deserialize)]
struct Proposal {
    change: ProposedChange,
    #[serde(default)]
    approval_url: Option<String>,
}

/// `proofline config propose`: the change, whether it applies directly or
/// waits for an administrator, and the command that goes on. That command
/// starts with `prefix`, from [`crate::setup::program_prefix`], so it reaches
/// the service and organization the proposal went to and trusts the root
/// bundle given with `--ca-cert`.
pub(crate) fn config_proposal(
    document: &serde_json::Value,
    prefix: &str,
) -> anyhow::Result<Vec<String>> {
    let proposal: Proposal = parse(document, "configuration proposal")?;
    let id = one_line(&proposal.change.id);
    let mut out = vec![format!(
        "Proposed change {id}: {}",
        one_line(&proposal.change.operation)
    )];
    out.extend(proposal.approval_url.map_or_else(
        || {
            vec![
                "It applies directly; nothing changed yet.".to_owned(),
                format!("Next: {prefix}config apply {id}"),
            ]
        },
        |url| {
            vec![
                "An administrator must approve it in the browser:".to_owned(),
                format!("  {}", one_line(&url)),
                format!(
                    "Next: give them the link; `{prefix}config apply {id}` reports the decision."
                ),
            ]
        },
    ));
    Ok(out)
}

/// `proofline config apply`: one line for the applied operation and its new
/// revision, the approval link a sensitive change waits on, or the service's
/// reason for any other state.
pub(crate) fn config_application(document: &serde_json::Value) -> anyhow::Result<Vec<String>> {
    let data = document
        .pointer("/structuredContent/data")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| anyhow::anyhow!("the service's apply result has no data"))?;
    let text = |key: &str| data.get(key).and_then(serde_json::Value::as_str);
    let line = if let Some(url) = text("approval_url") {
        format!("Waiting for an administrator's approval: {}", one_line(url))
    } else if let Some(operation) = text("operation") {
        let operation = one_line(operation);
        text("revision").map_or_else(
            || format!("Applied {operation}; the service could not read its new revision."),
            |revision| format!("Applied {operation}; new revision {}.", one_line(revision)),
        )
    } else if let Some(reason) = text("reason") {
        one_line(reason)
    } else {
        anyhow::bail!("the service's apply result names no operation, approval link or reason");
    };
    Ok(vec![line])
}

/// `proofline guidance`: one block per rule in the order a review applies
/// them, each rule's text under a heading that marks it untrusted, then the
/// repository's other guidance.
pub(crate) fn guidance(document: &serde_json::Value, style: Style) -> anyhow::Result<Vec<String>> {
    let guidance: Guidance = parse(document, "repository guidance")?;
    let mut out = Vec::new();
    let rules = match &guidance.rules {
        None => {
            out.push(
                "The service did not report which enterprise or organization rules apply to the next review."
                    .to_owned(),
            );
            &[][..]
        }
        Some(rules) if rules.is_empty() => {
            out.push("No enterprise or organization rules apply to the next review.".to_owned());
            &[][..]
        }
        Some(rules) => rules.as_slice(),
    };
    for (index, rule) in rules.iter().enumerate() {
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
        match rule.languages.as_deref() {
            None => {}
            Some([]) => out.push("  languages: all".to_owned()),
            Some(languages) => out.push(format!(
                "  languages: {}",
                languages
                    .iter()
                    .map(|language| one_line(language))
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        }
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
            if let Some(review_md_move) = &learning.review_md_move {
                out.push(review_md_move.line());
            }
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

#[derive(Debug, serde::Deserialize)]
#[serde(tag = "status", rename_all = "SCREAMING_SNAKE_CASE")]
enum Routing {
    NotRecorded,
    Unsupported {
        version: String,
    },
    Supported {
        version: String,
        plan: RoutingPlan,
        findings: Vec<RoutedFinding>,
    },
}

#[derive(Debug, serde::Deserialize)]
struct RoutingPlan {
    base_sha: String,
    head_sha: String,
    files: Vec<RoutedFile>,
    assessments: Vec<RoutedAssessment>,
    fallback_causes: Vec<String>,
}

#[derive(Debug, serde::Deserialize)]
struct RoutedFile {
    path: String,
    depth: String,
    passes: Vec<String>,
}

#[derive(Debug, serde::Deserialize)]
struct RoutedAssessment {
    environment_id: String,
    reach: String,
    passes: Vec<RoutedPass>,
}

#[derive(Debug, serde::Deserialize)]
struct RoutedPass {
    name: String,
    model_binding: String,
}

#[derive(Debug, serde::Deserialize)]
struct RoutedFinding {
    finding_id: String,
    placement: String,
    rule: String,
    reason_codes: Vec<String>,
    inline_limit_exceeded: bool,
    #[serde(default)]
    inline_reason: Option<String>,
    #[serde(default)]
    floor_reason: Option<String>,
    #[serde(default)]
    fallback_cause: Option<String>,
    #[serde(default)]
    promotion: Option<RoutedPromotion>,
}

#[derive(Debug, serde::Deserialize)]
struct RoutedPromotion {
    status: String,
    promoted_by_login: String,
    created_at: String,
    #[serde(default)]
    detail: Option<String>,
}

/// One-line text of each item, joined, or `none`.
fn listed<'a>(items: impl IntoIterator<Item = &'a String>) -> String {
    let items: Vec<String> = items.into_iter().map(|item| one_line(item)).collect();
    if items.is_empty() {
        "none".to_owned()
    } else {
        items.join(", ")
    }
}

/// `proofline routing`: the recorded plan, then one block per finding's
/// placement, in the order the record lists them.
pub(crate) fn routing(document: &serde_json::Value, style: Style) -> anyhow::Result<Vec<String>> {
    let (version, plan, findings) = match parse(document, "review routing")? {
        Routing::NotRecorded => return Ok(vec!["This review recorded no routing.".to_owned()]),
        Routing::Unsupported { version } => {
            return Ok(vec![format!(
                "This review's routing uses record version {}, which Proofline cannot show; --json prints the record.",
                one_line(&version)
            )]);
        }
        Routing::Supported {
            version,
            plan,
            findings,
        } => (version, plan, findings),
    };
    let heading = |text: &str| style.paint(Sgr::Bold, text).to_string();
    let mut out = vec![
        heading(&format!("Routing plan (version {})", one_line(&version))),
        format!(
            "  head {}  base {}",
            short_sha(Some(&plan.head_sha)),
            short_sha(Some(&plan.base_sha))
        ),
        format!("  fallback causes: {}", listed(&plan.fallback_causes)),
    ];
    for file in &plan.files {
        out.push(format!(
            "  file {}  depth {}  passes: {}",
            one_line(&file.path),
            one_line(&file.depth),
            listed(&file.passes)
        ));
    }
    for assessment in &plan.assessments {
        let passes: Vec<String> = assessment
            .passes
            .iter()
            .map(|pass| {
                format!(
                    "{} ({})",
                    one_line(&pass.name),
                    one_line(&pass.model_binding)
                )
            })
            .collect();
        out.push(format!(
            "  environment {}  reach {}  passes: {}",
            one_line(&assessment.environment_id),
            one_line(&assessment.reach),
            listed(&passes)
        ));
    }
    if findings.is_empty() {
        out.push(String::new());
        out.push("No finding placements were recorded.".to_owned());
    }
    for finding in &findings {
        out.push(String::new());
        out.push(heading(&format!(
            "Finding {}: {}",
            one_line(&finding.finding_id),
            one_line(&finding.placement)
        )));
        out.push(format!("  rule: {}", one_line(&finding.rule)));
        out.push(format!("  reasons: {}", listed(&finding.reason_codes)));
        for (label, reason) in [
            ("inline", &finding.inline_reason),
            ("floor", &finding.floor_reason),
            ("fallback", &finding.fallback_cause),
        ] {
            if let Some(reason) = reason {
                out.push(format!("  {label}: {}", one_line(reason)));
            }
        }
        if finding.inline_limit_exceeded {
            out.push(format!(
                "  {}",
                style.paint(Sgr::Yellow, "inline comment limit exceeded")
            ));
        }
        if let Some(promotion) = &finding.promotion {
            out.push(format!(
                "  promotion: {} by {} at {}",
                one_line(&promotion.status),
                one_line(&promotion.promoted_by_login),
                one_line(&promotion.created_at)
            ));
            if let Some(detail) = &promotion.detail {
                out.push(format!("    {}", one_line(detail)));
            }
        }
    }
    Ok(out)
}

/// One side of a planned change as one line, or `unset` when that side is
/// absent.
fn plan_value(side: Option<&serde_json::Value>) -> String {
    match side {
        None => "unset".to_owned(),
        Some(serde_json::Value::String(text)) => clip(text, 40),
        Some(other) => clip(&other.to_string(), 40),
    }
}

/// One `diff` entry of a configuration plan.
fn plan_change(change: &serde_json::Value) -> String {
    let key = change["key"]
        .as_str()
        .map_or_else(|| "-".to_owned(), one_line);
    let mut line = match (change["change"].as_str(), change["lock"].as_str()) {
        (Some("lock"), Some("add")) => format!("{key}: locked"),
        (Some("lock"), _) => format!("{key}: unlocked"),
        _ if change["redacted"].as_bool() == Some(true) => {
            format!("{key}: changed (value withheld)")
        }
        _ => {
            let stored = &change["override"];
            let effective = &change["effective"];
            let arrow = |sides: &serde_json::Value| {
                format!(
                    "{} -> {}",
                    plan_value(sides.get("before")),
                    plan_value(sides.get("after"))
                )
            };
            if !stored.is_object() {
                // A derived change moves only the effective value.
                format!("{key}: {}", arrow(effective))
            } else if !effective.is_object() || stored == effective {
                format!("{key}: {}", arrow(stored))
            } else if effective.get("before") == effective.get("after") {
                format!(
                    "{key}: override {}, effective stays {}",
                    arrow(stored),
                    plan_value(effective.get("after"))
                )
            } else {
                format!(
                    "{key}: override {}, effective {}",
                    arrow(stored),
                    arrow(effective)
                )
            }
        }
    };
    if change["change"].as_str() != Some("lock") {
        match change["lock"].as_str() {
            Some("add") => line.push_str(", locked"),
            Some("remove") => line.push_str(", unlocked"),
            _ => {}
        }
    }
    if let Some(inherits) = change["inherits"].as_str() {
        line = format!("{line} (inherits from {})", one_line(inherits));
    }
    match change["approver"].as_str() {
        Some("organization_administrator") => {
            line.push_str(" (an organization administrator approves)");
        }
        Some("repository_settings_administrator") => line.push_str(
            " (a freshly signed-in organization administrator with Repository settings permission approves)",
        ),
        Some(approver) => line = format!("{line} (approver: {})", one_line(approver)),
        None => {}
    }
    line
}

/// One `validation` refusal of a configuration plan.
fn plan_refusal(refusal: &serde_json::Value) -> String {
    let key = refusal["key"]
        .as_str()
        .map_or_else(|| "-".to_owned(), one_line);
    let owner = &refusal["owner"];
    let why = match refusal["code"].as_str() {
        Some("key_locked") => match (owner["layer"].as_str(), owner["resource_id"].as_str()) {
            (Some(layer), Some(resource)) => {
                format!("locked by {} {}", one_line(layer), one_line(resource))
            }
            (Some(layer), None) => format!("locked by the {} layer", one_line(layer)),
            (None, _) => "locked".to_owned(),
        },
        Some("key_owned_by_file") => {
            let place = match (owner["path"].as_str(), owner["line"].as_u64()) {
                (Some(path), Some(line)) => format!("set in {}:{line}", one_line(path)),
                (Some(path), None) => format!("set in {}", one_line(path)),
                (None, _) => "set in the repository file".to_owned(),
            };
            match owner["commit_sha"].as_str() {
                Some(sha) => format!("{place} at {}", short_sha(Some(sha))),
                None => place,
            }
        }
        Some("invalid_configuration") => refusal["reason"].as_str().map_or_else(
            || "invalid".to_owned(),
            |reason| format!("invalid: {}", one_line(reason)),
        ),
        Some(code) => one_line(code),
        None => "refused".to_owned(),
    };
    format!("{key}: {why}")
}

/// The `diff` and `validation` lists of a configuration plan. A plan
/// without either list is not the published document, so neither its
/// changes nor its validity can be read from it.
pub(crate) fn plan_lists(
    document: &serde_json::Value,
) -> anyhow::Result<(&[serde_json::Value], &[serde_json::Value])> {
    let list = |key: &str| {
        document[key].as_array().map(Vec::as_slice).ok_or_else(|| {
            anyhow::anyhow!(
                "the service's configuration plan is not the published document: no {key} list"
            )
        })
    };
    Ok((list("diff")?, list("validation")?))
}

pub(crate) fn file_warnings(document: &serde_json::Value) -> Vec<String> {
    document["warnings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|warning| {
            let path = one_line(warning["path"].as_str()?);
            let message = one_line(warning["message"].as_str()?);
            Some(format!("Warning on {path}: {message}"))
        })
        .collect()
}

/// `proofline config plan`: whether the plan is valid, each change with its
/// old and new value, each refusal, and the approval categories it needs.
pub(crate) fn config_plan(
    document: &serde_json::Value,
    style: Style,
) -> anyhow::Result<Vec<String>> {
    let (diff, validation) = plan_lists(document)?;
    let revision = document["revision"].as_str().map(one_line);
    let against = revision.map_or_else(String::new, |revision| {
        format!(" against revision {revision}")
    });
    let mut out = Vec::new();
    if validation.is_empty() {
        out.push(format!(
            "{}{against}.",
            style.paint(Sgr::Green, "Plan is valid")
        ));
        if diff.is_empty() {
            out.push("No settings would change.".to_owned());
        } else {
            out.push(style.paint(Sgr::Bold, "Changes:").to_string());
            out.extend(
                diff.iter()
                    .map(|change| format!("  {}", plan_change(change))),
            );
        }
    } else {
        out.push(format!(
            "{}{against}; nothing would change.",
            style.paint(Sgr::Red, "Plan is refused")
        ));
        out.push(style.paint(Sgr::Bold, "Refused:").to_string());
        out.extend(
            validation
                .iter()
                .map(|refusal| format!("  {}", plan_refusal(refusal))),
        );
    }
    let categories: Vec<String> = document["approval_categories"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_str)
        .map(one_line)
        .collect();
    if !categories.is_empty() {
        out.push(format!(
            "{} {}; applying it asks an administrator to approve in the console.",
            style.paint(Sgr::Yellow, "Needs approval:"),
            categories.join(", ")
        ));
    }
    out.extend(file_warnings(document));
    Ok(out)
}

/// `proofline config approval`: the approval's state, when it was decided or
/// expires, what it changes and its console link, in at most five lines.
pub(crate) fn config_approval(
    document: &serde_json::Value,
    console: Option<&str>,
    style: Style,
) -> anyhow::Result<Vec<String>> {
    let status = document["status"].as_str().ok_or_else(|| {
        anyhow::anyhow!(
            "the service's configuration approval is not the published document: no status"
        )
    })?;
    let sgr = match status {
        "pending" => Sgr::Yellow,
        "applied" => Sgr::Green,
        _ => Sgr::Red,
    };
    let id = document["id"]
        .as_str()
        .map_or_else(|| "-".to_owned(), one_line);
    let mut out = vec![format!(
        "Approval {id}: {}",
        style.paint(sgr, &one_line(status))
    )];
    match (
        document["decided_at"].as_str(),
        document["expires_at"].as_str(),
    ) {
        (Some(decided), _) => out.push(format!("Decided at {}", one_line(decided))),
        (None, Some(expires)) if status == "expired" => {
            out.push(format!("Expired at {}", one_line(expires)));
        }
        (None, Some(expires)) => out.push(format!("Expires at {}", one_line(expires))),
        (None, None) => {}
    }
    let keys: Vec<String> = document["changes"]
        .as_object()
        .into_iter()
        .flat_map(|changes| changes.keys())
        .map(|key| one_line(key))
        .collect();
    if !keys.is_empty() {
        out.push(format!("Changes: {}", clip(&keys.join(", "), 100)));
    }
    let categories: Vec<String> = document["approval_categories"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_str)
        .map(one_line)
        .collect();
    if !categories.is_empty() {
        out.push(format!("Categories: {}", categories.join(", ")));
    }
    if let Some(console) = console {
        out.push(format!("Console: {}", one_line(console)));
    }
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

/// Open findings eligible for re-verification at the live head.
pub(crate) fn open_fixable_findings(
    result: &serde_json::Value,
    pr: u64,
    style: Style,
) -> anyhow::Result<Vec<String>> {
    let Ok(data) = tool_data(result, "open findings list") else {
        return Ok(vec![serde_json::to_string_pretty(result)?]);
    };
    let sha = data["head_commit_sha"].as_str();
    let source = &result["_meta"][crate::knowledge::FIX_LIST_SOURCE];
    let head = fix_list_head(sha, source, style);
    let mut out = match data["items"].as_array() {
        Some(items) if items.is_empty() => {
            let change = match source["provider"].as_str() {
                Some("github") => crate::SourceProvider::Github.change_request(),
                Some("gitlab") => crate::SourceProvider::Gitlab.change_request(),
                _ => "change",
            };
            vec![format!(
                "No open fixable findings for {change} #{pr} at {head}."
            )]
        }
        items => {
            let mut out = vec![format!("Live head {head}")];
            out.extend(items.into_iter().flatten().map(|item| {
                let severity = one_line(item["severity"].as_str().unwrap_or("Unknown severity"));
                let finding = &item["finding"];
                let kind = match item["lane"].as_str() {
                    Some("ENVIRONMENT") => "ENV",
                    Some("CODE")
                        if finding["risk_domain"]["untrusted_text"]
                            == "migration_compatibility" =>
                    {
                        "Migration compatibility"
                    }
                    Some("CODE") => "Code with a kept check",
                    _ => "Unknown kind",
                };
                let title = one_line(
                    finding["claim"]["untrusted_text"]
                        .as_str()
                        .unwrap_or("Title unavailable"),
                );
                let id = one_line(item["finding_id"].as_str().unwrap_or("ID unavailable"));
                format!(
                    "  {:<8}  {kind}  {title}  {id}",
                    style.paint_if(severity_sgr(&severity), &severity)
                )
            }));
            out
        }
    };
    match (data["status"].as_str(), data["reason"].as_str()) {
        (Some("PENDING"), _) => out.push("The review of this head is pending.".to_owned()),
        (Some("UNAVAILABLE"), Some("NO_ENV_REVIEW_AT_HEAD")) => {
            out.push("No review with an assessment is available at this head.".to_owned());
        }
        (Some("UNAVAILABLE"), _) => {
            out.push("Open fixable findings are unavailable at this head.".to_owned());
        }
        _ => {}
    }
    let review = &data["review"];
    let assessments = review["assessments"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    for assessment in assessments {
        let environment = one_line(assessment["environment"].as_str().unwrap_or("Environment"));
        fix_assessment_gaps(&mut out, &environment, assessment);
    }
    fix_assessment_gaps(&mut out, "Code assessment", &review["code_assessment"]);
    out.extend(
        outcome::credit_repair(
            out_of_credits(&review["code_assessment"]),
            assessments.iter().any(out_of_credits),
        )
        .map(str::to_owned),
    );
    if data["truncated"] == true {
        out.push("More open fixable findings were omitted.".to_owned());
    }
    Ok(out)
}

fn fix_list_head(sha: Option<&str>, source: &serde_json::Value, style: Style) -> String {
    let short = short_sha(sha);
    if let Some(sha) = sha
        && let Some(target) = source["commit_url"].as_str()
        && let Ok(url) = Url::parse(target)
        && matches!(url.scheme(), "http" | "https")
        && url.username().is_empty()
        && url.password().is_none()
        && url.path_segments().and_then(Iterator::last) == Some(sha)
    {
        let target = terminal_safe(url.as_str());
        if style == Style::default() {
            return format!("{short} ({target})");
        }
        return format!("\x1b]8;;{target}\x1b\\{short}\x1b]8;;\x1b\\");
    }
    style.paint(Sgr::Bold, &short).to_string()
}

/// Whether an assessment in a JSON document records `OUT_OF_CREDITS`.
fn out_of_credits(assessment: &serde_json::Value) -> bool {
    assessment["incompleteness_kind"] == outcome::OUT_OF_CREDITS
        || assessment["reason_codes"]
            .as_array()
            .is_some_and(|codes| codes.iter().any(|code| code == outcome::OUT_OF_CREDITS))
}

fn fix_assessment_gaps(out: &mut Vec<String>, name: &str, assessment: &serde_json::Value) {
    let reason_codes = assessment["reason_codes"].as_array().into_iter().flatten();
    let reasons = assessment["incompleteness_kind"]
        .as_str()
        .into_iter()
        .chain(reason_codes.filter_map(serde_json::Value::as_str))
        .map(|code| match code {
            "WORLD_UNAVAILABLE" => "infrastructure evidence unavailable".to_owned(),
            code => one_line(code).replace('_', " ").to_lowercase(),
        });
    for reason in reasons {
        out.push(format!("{name} · {reason}"));
    }
    if assessment["incompleteness_kind"].is_null()
        && assessment["reason_codes"]
            .as_array()
            .is_none_or(Vec::is_empty)
        && let Some(status) = assessment["status"]
            .as_str()
            .filter(|status| *status != "COMPLETED")
    {
        out.push(format!("{name} · {}", one_line(status).to_lowercase()));
    }
    if let Some(checks) = assessment["checks"]["families"].as_array() {
        for check in checks {
            if let Some(reason) = check["unresolved_reason"].as_str() {
                let check_name = one_line(check["name"].as_str().unwrap_or("Check"));
                out.push(format!("{name} · {check_name} · {}", one_line(reason)));
            }
        }
    }
}

#[cfg(test)]
mod fix_list_tests {
    use serde_json::json;

    use super::*;

    const HEAD: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

    #[test]
    fn open_findings_show_each_kind_then_the_gaps_and_truncation() {
        let response = json!({"structuredContent": {"ok": true, "data": {
            "status": "AVAILABLE", "head_commit_sha": HEAD, "truncated": true,
            "items": [
                {"finding_id": "00000000-0000-4000-8000-000000000001", "severity": "SERIOUS",
                    "lane": "ENVIRONMENT", "finding": {"claim": {"untrusted_text": "Old\nlistener"}}},
                {"finding_id": "00000000-0000-4000-8000-000000000002", "severity": "WARNING",
                    "lane": "CODE", "finding": {"claim": {"untrusted_text": "Renamed column"},
                    "risk_domain": {"untrusted_text": "migration_compatibility"}}},
                {"finding_id": "00000000-0000-4000-8000-000000000003", "severity": "NOTE",
                    "lane": "CODE", "finding": {"claim": {"untrusted_text": "Stale lookup\u{1b}[2J"}}},
            ],
            "review": {
                "code_assessment": {"status": "INCOMPLETE", "incompleteness_kind": "MODEL_BUDGET_EXHAUSTED"},
                "assessments": [{"environment": "Production\tEU", "status": "INCOMPLETE",
                    "incompleteness_kind": "EVIDENCE_UNAVAILABLE", "reason_codes": ["WORLD_UNAVAILABLE"],
                    "checks": {"families": [{"name": "Traffic", "outcome": "UNRESOLVED",
                        "unresolved_reason": "Missing\nreceipt\u{202e}"}]}}],
            },
        }}});
        assert_eq!(
            open_fixable_findings(&response, 7, Style::default()).unwrap(),
            [
                "Live head 4b825dc642cb",
                "  SERIOUS   ENV  Old listener  00000000-0000-4000-8000-000000000001",
                "  WARNING   Migration compatibility  Renamed column  00000000-0000-4000-8000-000000000002",
                "  NOTE      Code with a kept check  Stale lookup�[2J  00000000-0000-4000-8000-000000000003",
                "Production EU · evidence unavailable",
                "Production EU · infrastructure evidence unavailable",
                "Production EU · Traffic · Missing receipt�",
                "Code assessment · model budget exhausted",
                "More open fixable findings were omitted.",
            ]
        );
    }

    #[test]
    fn open_findings_name_the_out_of_credits_repair_after_the_gaps() {
        let list = |code: &str, environment: &str| {
            let response = json!({"structuredContent": {"ok": true, "data": {
                "status": "AVAILABLE", "head_commit_sha": HEAD, "items": [], "truncated": false,
                "review": {
                    "code_assessment": {"status": "INCOMPLETE", "reason_codes": [code]},
                    "assessments": [{"environment": "Production", "status": "INCOMPLETE",
                        "reason_codes": [environment]}],
                },
            }}});
            open_fixable_findings(&response, 7, Style::default()).unwrap()
        };
        let code = "The code review ran out of credits. A model manager can use the Free tier when the repository's model uses the organization's active API key, unless the organization requires zero retention. Otherwise, fund hosted credits through Billing or sales. Then run the review again.";
        let environment = "Environment checks ran out of credits. They need hosted credits, which an organization API key does not provide. Fund them through Billing or sales, then run the review again.";
        let both = "The code review and environment checks ran out of credits. The organization's active API key on the repository's model can cover the code review under the Free tier, unless the organization requires zero retention. Environment checks still need hosted credits through Billing or sales before you run the review again.";
        let lines = list("OUT_OF_CREDITS", "WORLD_UNAVAILABLE");
        assert_eq!(
            lines[lines.len() - 2..],
            ["Code assessment · out of credits", code]
        );
        let lines = list("OUT_OF_CREDITS", "OUT_OF_CREDITS");
        assert_eq!(lines.last().unwrap(), both);
        let lines = list("MODEL_BUDGET_EXHAUSTED", "OUT_OF_CREDITS");
        assert_eq!(
            lines[lines.len() - 2..],
            ["Code assessment · model budget exhausted", environment]
        );
        let lines = list("MODEL_BUDGET_EXHAUSTED", "WORLD_UNAVAILABLE");
        assert_eq!(
            lines.last().unwrap(),
            "Code assessment · model budget exhausted"
        );
    }

    #[test]
    fn an_empty_list_and_unavailable_findings_have_distinct_messages() {
        let mut response = json!({"structuredContent": {"ok": true, "data": {
            "status": "AVAILABLE", "head_commit_sha": HEAD, "items": [], "truncated": false,
        }}});
        assert_eq!(
            open_fixable_findings(&response, 7, Style::default()).unwrap(),
            ["No open fixable findings for change #7 at 4b825dc642cb.",]
        );
        response["structuredContent"]["data"] = json!({"status": "UNAVAILABLE",
            "reason": "NO_ENV_REVIEW_AT_HEAD", "head_commit_sha": HEAD, "items": null});
        assert_eq!(
            open_fixable_findings(&response, 7, Style::default()).unwrap(),
            [
                "Live head 4b825dc642cb",
                "No review with an assessment is available at this head.",
            ]
        );
    }

    #[test]
    fn the_recorded_provider_supplies_the_change_noun_and_exact_head_link() {
        for (provider, noun, base) in [
            (
                "github",
                "pull request",
                "https://github.enterprise.example:8443/owner/name/commit",
            ),
            (
                "gitlab",
                "merge request",
                "https://gitlab.example/group/team/name/-/commit",
            ),
        ] {
            let target = format!("{base}/{HEAD}");
            let response = json!({
                "_meta": {(crate::knowledge::FIX_LIST_SOURCE): {"provider": provider, "commit_url": target}},
                "structuredContent": {"ok": true, "data": {
                    "status": "AVAILABLE", "head_commit_sha": HEAD, "items": [], "truncated": false,
                }},
            });
            assert_eq!(
                open_fixable_findings(&response, 7, Style::default()).unwrap(),
                [format!(
                    "No open fixable findings for {noun} #7 at 4b825dc642cb ({target})."
                ),]
            );
            assert_eq!(
                open_fixable_findings(&response, 7, crate::style::Color::Always.stdout()).unwrap(),
                [format!(
                    "No open fixable findings for {noun} #7 at \x1b]8;;{target}\x1b\\4b825dc642cb\x1b]8;;\x1b\\."
                ),]
            );
        }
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

/// A repository or environment a setup answer may name.
#[derive(Debug, serde::Deserialize)]
struct SetupCandidate {
    id: String,
    name: String,
}

#[derive(Debug, serde::Deserialize)]
struct SetupCandidates {
    repositories: Vec<SetupCandidate>,
    #[serde(default)]
    repositories_truncated: bool,
    deployments: Vec<SetupCandidate>,
    #[serde(default)]
    deployments_truncated: bool,
}

/// `proofline setup candidates`: the repositories, then the environments,
/// each under its heading with the name and the ID an answer takes. An empty
/// answer to a `--query` names it, since other candidates can exist.
pub(crate) fn setup_candidates(
    result: &serde_json::Value,
    query: Option<&str>,
    style: Style,
) -> anyhow::Result<Vec<String>> {
    let what = "setup candidate list";
    let list: SetupCandidates = parse(tool_data(result, what)?, what)?;
    if list.repositories.is_empty() && list.deployments.is_empty() {
        return Ok(vec![query.map_or_else(
            || "No repositories or environments to name yet.".to_owned(),
            |query| {
                format!(
                    "No repositories or environments match \"{}\".",
                    one_line(query)
                )
            },
        )]);
    }
    let mut out = Vec::new();
    for (heading, candidates) in [
        ("Repositories", &list.repositories),
        ("Environments", &list.deployments),
    ] {
        if !out.is_empty() {
            out.push(String::new());
        }
        out.push(style.paint(Sgr::Bold, heading).to_string());
        if candidates.is_empty() {
            out.push(
                if query.is_some() {
                    "None match."
                } else {
                    "None."
                }
                .to_owned(),
            );
            continue;
        }
        let rows: Vec<Vec<String>> = candidates
            .iter()
            .map(|candidate| vec![one_line(&candidate.name), one_line(&candidate.id)])
            .collect();
        let mut table = columns(&["NAME", "ID"], &rows);
        let header = style.paint(Sgr::Dim, &table[0]).to_string();
        table[0] = header;
        out.extend(table);
    }
    if list.repositories_truncated || list.deployments_truncated {
        out.push(String::new());
        out.push(
            "More candidates match than this list shows; narrow it with --query NAME.".to_owned(),
        );
    }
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

/// `proofline ask` for a code question: the answer's Markdown as plain
/// text, then each cited source and the commit the answer was read at. An
/// unanswered question prints its status and why, when the service says.
pub(crate) fn code_answer(result: &serde_json::Value, style: Style) -> anyhow::Result<Vec<String>> {
    let data = tool_data(result, "code answer")?;
    if data["environment_question"] == true {
        let detail = data["detail"].as_str().map_or_else(
            || {
                "This question is about an environment, which code questions do not cover."
                    .to_owned()
            },
            terminal_safe,
        );
        return Ok(detail.lines().map(str::to_owned).collect());
    }
    let status = data["status"]
        .as_str()
        .map_or_else(|| "-".to_owned(), one_line);
    let commit = data["commit_sha"].as_str().map_or_else(
        || "an unknown commit".to_owned(),
        |sha| format!("commit {}", one_line(sha)),
    );
    let mut out = vec![style.paint(Sgr::Bold, "Answer").to_string()];
    let Some(answer) = data["answer"].as_object() else {
        out.push(match status.as_str() {
            "PENDING" | "RUNNING" => {
                format!("  Not answered yet ({status}). Ask the same question again to read it.")
            }
            _ => format!("  No answer ({status})."),
        });
        if let Some(reason) = data["incomplete_reason"].as_str() {
            out.push(format!("  Reason: {}", one_line(reason)));
        }
        out.push(String::new());
        out.push(
            style
                .paint(Sgr::Dim, &format!("Asked at {commit}."))
                .to_string(),
        );
        return Ok(out);
    };
    match untrusted(&answer["body_markdown"]) {
        Some(text) => markdown(&mut out, &text),
        None => out.push("  Retention has cleared this answer's text.".to_owned()),
    }
    if let Some(removed) = answer["removed_claims"].as_i64().filter(|n| *n > 0) {
        let claims = if removed == 1 { "claim" } else { "claims" };
        out.push(format!(
            "  {removed} unsupported {claims} removed from this answer."
        ));
    }
    let citations = answer["citations"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    let concepts = answer["concept_citations"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    out.push(String::new());
    out.push(style.paint(Sgr::Bold, "Sources").to_string());
    if citations.is_empty() && concepts.is_empty() {
        out.push("  None cited.".to_owned());
    }
    for citation in citations {
        let path =
            untrusted(&citation["path"]).map_or_else(|| "-".to_owned(), |path| one_line(&path));
        let lines = match (
            citation["start_line"].as_u64(),
            citation["end_line"].as_u64(),
        ) {
            (Some(start), Some(end)) if start == end => format!(":{start}"),
            (Some(start), Some(end)) => format!(":{start}-{end}"),
            _ => String::new(),
        };
        out.push(format!("  {path}{lines}"));
    }
    for concept in concepts {
        let id = concept["concept_id"]
            .as_str()
            .map_or_else(|| "-".to_owned(), one_line);
        let snapshot = concept["snapshot_id"]
            .as_str()
            .map_or_else(|| "-".to_owned(), one_line);
        out.push(format!("  concept {id} at snapshot {snapshot}"));
    }
    out.push(String::new());
    let verification = match answer["verification"].as_str() {
        Some("VERIFIED") => "; its claims were checked against the code they cite".to_owned(),
        Some("UNVERIFIED") => "; its claims were not checked against the code they cite".to_owned(),
        Some(other) => format!(" ({})", one_line(other)),
        None => String::new(),
    };
    out.push(
        style
            .paint(Sgr::Dim, &format!("Read at {commit}{verification}."))
            .to_string(),
    );
    Ok(out)
}

/// Why an environment question did not start, as the question route
/// returns it.
#[derive(Debug, serde::Deserialize)]
#[serde(tag = "outcome", rename_all = "SCREAMING_SNAKE_CASE")]
enum QuestionRefusal {
    ChooseEnvironment {
        environments: Vec<QuestionEnvironment>,
        #[serde(default)]
        named: Vec<QuestionEnvironment>,
    },
    NoEnvironment,
    UnusableStart {
        detail: String,
    },
}

#[derive(Debug, serde::Deserialize)]
struct QuestionEnvironment {
    key: String,
    name: String,
}

/// The terminal lines for an environment question that did not start, or
/// `None` for an outcome this CLI does not know, which the caller prints as
/// JSON.
pub(crate) fn environment_refusal(
    outcome: &serde_json::Value,
    repository: &str,
    style: Style,
) -> Option<Vec<String>> {
    let refusal = <QuestionRefusal as serde::Deserialize>::deserialize(outcome).ok()?;
    let repository = one_line(repository);
    let mut out = Vec::new();
    match refusal {
        QuestionRefusal::ChooseEnvironment {
            environments,
            named,
        } => {
            out.push(
                style
                    .paint(Sgr::Bold, "Name one environment in the question")
                    .to_string(),
            );
            let (lead, listed) = if named.is_empty() {
                (
                    format!("  Several environments linked to {repository} can answer it."),
                    environments,
                )
            } else {
                (
                    format!("  The question names several environments linked to {repository}."),
                    named,
                )
            };
            out.push(lead);
            out.push("  Ask again naming one of these:".to_owned());
            for environment in listed {
                out.push(format!(
                    "    {} ({})",
                    one_line(&environment.name),
                    one_line(&environment.key)
                ));
            }
        }
        QuestionRefusal::NoEnvironment => {
            out.push(
                style
                    .paint(Sgr::Bold, "No environment to investigate")
                    .to_string(),
            );
            out.push(format!(
                "  No current environment is linked to {repository}. To ask about its code, leave environments out of the question."
            ));
        }
        QuestionRefusal::UnusableStart { detail } => {
            out.push(
                style
                    .paint(Sgr::Bold, "The question's start time cannot be used")
                    .to_string(),
            );
            out.push(format!("  {}", one_line(&detail)));
        }
    }
    out.push(style.paint(Sgr::Dim, "Nothing started.").to_string());
    Some(out)
}

#[derive(Debug, serde::Deserialize)]
struct PrivateQuestionReceipt {
    id: String,
    environment_id: String,
    status: String,
    result: Option<PrivateQuestionResult>,
}

#[derive(Debug, serde::Deserialize)]
struct PrivateQuestionResult {
    leads: Vec<QuestionLead>,
    review_evidence: Vec<QuestionReview>,
    signals: Vec<QuestionSignalRead>,
    gaps: Vec<String>,
}

#[derive(Debug, serde::Deserialize)]
struct QuestionLead {
    rank: u32,
    commit_sha: String,
    likely_cause: bool,
}

#[derive(Debug, serde::Deserialize)]
struct QuestionReview {
    repository_id: String,
    commit_sha: String,
    review_id: String,
    assessment_id: String,
    bundle_id: String,
    bundle_sha256: String,
    recorded_at: String,
}

#[derive(Debug, serde::Deserialize)]
struct QuestionSignalRead {
    from: String,
    through: String,
    collection: Option<String>,
    complete: bool,
    signal: QuestionSignal,
}

#[derive(Debug, serde::Deserialize)]
struct QuestionSignal {
    signal_id: String,
    display_name: Option<String>,
    window: String,
    value: Option<serde_json::Number>,
    unit: Option<String>,
    rate: Option<String>,
    origin: Option<String>,
    comparison: Option<String>,
    share: Option<QuestionSignalShare>,
}

#[derive(Debug, serde::Deserialize)]
struct QuestionSignalShare {
    traffic_signal_id: Option<String>,
    requests: Option<serde_json::Number>,
    share: Option<serde_json::Number>,
}

impl QuestionSignalRead {
    fn render(&self, out: &mut Vec<String>) {
        let signal = &self.signal;
        let id = one_line(&signal.signal_id);
        let name = match &signal.display_name {
            Some(name) => format!("{} ({id})", one_line(name)),
            None => id,
        };
        let coverage = if self.complete { "complete" } else { "partial" };
        out.push(format!(
            "  {name} ({}, {coverage}): {} through {}",
            one_line(&signal.window),
            one_line(&self.from),
            one_line(&self.through)
        ));
        if let Some(collection) = &self.collection {
            out.push(format!("    Collection {}", one_line(collection)));
        }
        if let Some(value) = &signal.value {
            let mut fields = vec![format!("Value {value}")];
            for field in [&signal.unit, &signal.rate, &signal.origin]
                .into_iter()
                .flatten()
            {
                fields.push(one_line(field));
            }
            out.push(format!("    {}", fields.join(" · ")));
        } else {
            out.push("    No value recorded.".to_owned());
        }
        if let Some(comparison) = &signal.comparison {
            out.push(format!("    Comparison {}", one_line(comparison)));
        }
        if let Some(share) = &signal.share {
            if let Some(traffic) = &share.traffic_signal_id {
                out.push(format!("    Traffic signal {}", one_line(traffic)));
            }
            if let Some(requests) = &share.requests {
                out.push(format!("    Requests per second {requests}"));
            }
            if let Some(value) = &share.share {
                out.push(format!("    Share of requests {value}"));
            }
        }
    }
}

/// The private receipt's recorded answer and sources, without a shared link.
pub(crate) fn environment_answer(
    document: &serde_json::Value,
    style: Style,
) -> anyhow::Result<Vec<String>> {
    let receipt: PrivateQuestionReceipt = parse(document, "private environment answer")?;
    let status = one_line(&receipt.status);
    let mut out = vec![
        style
            .paint(Sgr::Bold, &format!("Environment answer ({status})"))
            .to_string(),
    ];
    if let Some(result) = receipt.result {
        if result.leads.is_empty() {
            out.push("  No candidate change cited.".to_owned());
        }
        for lead in result.leads {
            let likely = if lead.likely_cause {
                " (likely cause)"
            } else {
                ""
            };
            out.push(format!(
                "  {}. Commit {}{likely}",
                lead.rank,
                one_line(&lead.commit_sha)
            ));
        }
        if !result.review_evidence.is_empty() {
            out.push(String::new());
            out.push(style.paint(Sgr::Bold, "Review evidence").to_string());
            for review in result.review_evidence {
                out.push(format!(
                    "  Review {} · assessment {}",
                    one_line(&review.review_id),
                    one_line(&review.assessment_id)
                ));
                out.push(format!(
                    "    Repository {} · commit {}",
                    one_line(&review.repository_id),
                    one_line(&review.commit_sha)
                ));
                out.push(format!(
                    "    Bundle {} · SHA-256 {} · recorded {}",
                    one_line(&review.bundle_id),
                    one_line(&review.bundle_sha256),
                    one_line(&review.recorded_at)
                ));
            }
        }
        if !result.signals.is_empty() {
            out.push(String::new());
            out.push(style.paint(Sgr::Bold, "Telemetry").to_string());
            for read in result.signals {
                read.render(&mut out);
            }
        }
        if !result.gaps.is_empty() {
            out.push(String::new());
            out.push(style.paint(Sgr::Bold, "Evidence gaps").to_string());
            out.extend(result.gaps.iter().map(|gap| format!("  {}", one_line(gap))));
        }
    } else if status == "RUNNING" {
        out.push("  Ask the same question about this repository in this organization again on the same UTC day to read its progress or answer.".to_owned());
    } else {
        out.push("  No answer recorded.".to_owned());
    }
    out.push(String::new());
    out.push(
        style
            .paint(
                Sgr::Dim,
                &format!(
                    "Private investigation {} · environment {}",
                    one_line(&receipt.id),
                    one_line(&receipt.environment_id)
                ),
            )
            .to_string(),
    );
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
    /// `None` for an enterprise rule, which has no languages, and for an
    /// older server, whose answer says nothing about them.
    #[serde(default)]
    languages: Option<Vec<String>>,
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
    ];
    match rule.languages.as_deref() {
        None => {}
        Some([]) => out.push(field("Languages:", "all languages")),
        Some(languages) => out.push(field(
            "Languages:",
            &languages
                .iter()
                .map(|language| one_line(language))
                .collect::<Vec<_>>()
                .join(", "),
        )),
    }
    out.extend([
        String::new(),
        style
            .paint(
                Sgr::Bold,
                "Rule text (untrusted; written by a rule author):",
            )
            .to_string(),
    ]);
    out.extend(
        terminal_safe(&rule.markdown)
            .lines()
            .map(|line| format!("  {line}").trim_end().to_owned()),
    );
    Ok(out)
}

/// One re-check of a finding, fix or evidence record, as `proofline recheck`
/// receives it.
#[derive(Debug, serde::Deserialize)]
struct Recheck {
    commit_sha: String,
    outcome: String,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    record: Option<RecheckRecord>,
    started_at: String,
}

/// The engine record that decides a re-check.
#[derive(Debug, serde::Deserialize)]
struct RecheckRecord {
    kind: String,
    id: uuid::Uuid,
}

/// The re-checks of one subject, newest first.
#[derive(Debug, serde::Deserialize)]
struct RecheckList {
    rechecks: Vec<Recheck>,
}

impl Recheck {
    /// The outcome as a word a person reads, and its color.
    fn state(&self) -> (String, Option<Sgr>) {
        match self.outcome.as_str() {
            "pending" => ("Pending".to_owned(), Some(Sgr::Yellow)),
            "found" => ("Found".to_owned(), Some(Sgr::Red)),
            "not_found" => ("Not found".to_owned(), Some(Sgr::Green)),
            "not_established" => ("Not established".to_owned(), Some(Sgr::Yellow)),
            other => (one_line(other), None),
        }
    }

    fn record_link(
        &self,
        review_url: &impl Fn(uuid::Uuid) -> Url,
        investigation_url: &impl Fn(uuid::Uuid) -> Url,
    ) -> Option<(&'static str, Url)> {
        let record = self.record.as_ref()?;
        match record.kind.as_str() {
            "review" => Some(("Review", review_url(record.id))),
            "fix_recheck" if self.outcome != "pending" => {
                Some(("Investigation", investigation_url(record.id)))
            }
            _ => None,
        }
    }
}

/// `proofline recheck`: the re-check's state, commit, result, start time and
/// the console link of the record that decided it, in at most five lines. A
/// pending fix re-check's investigation has no result yet, so it gets no link.
pub(crate) fn recheck(
    document: &serde_json::Value,
    subject: &str,
    review_url: impl Fn(uuid::Uuid) -> Url,
    investigation_url: impl Fn(uuid::Uuid) -> Url,
    style: Style,
) -> anyhow::Result<Vec<String>> {
    let recheck: Recheck = parse(document, "re-check")?;
    let (state, sgr) = recheck.state();
    let state = sgr.map_or_else(|| state.clone(), |sgr| style.paint(sgr, &state).to_string());
    let mut out = vec![
        format!(
            "{} {state}",
            style.paint(Sgr::Bold, &format!("Re-check of this {subject}:"))
        ),
        format!("Commit: {}", short_sha(Some(&recheck.commit_sha))),
    ];
    if let Some(reason) = &recheck.reason {
        out.push(format!("Result: {}", one_line(reason)));
    }
    out.push(format!("Requested: {}", one_line(&recheck.started_at)));
    if let Some((label, url)) = recheck.record_link(&review_url, &investigation_url) {
        out.push(format!("{label}: {url}"));
    }
    Ok(out)
}

/// `proofline recheck --list`: one row per re-check, newest first, with a
/// deciding record link when available. An empty list names the subject.
pub(crate) fn rechecks(
    document: &serde_json::Value,
    subject: &str,
    id: uuid::Uuid,
    review_url: impl Fn(uuid::Uuid) -> Url,
    investigation_url: impl Fn(uuid::Uuid) -> Url,
    style: Style,
) -> anyhow::Result<Vec<String>> {
    let list: RecheckList = parse(document, "re-check list")?;
    if list.rechecks.is_empty() {
        return Ok(vec![format!("No re-checks of {subject} {id}.")]);
    }
    let rows: Vec<Vec<String>> = list
        .rechecks
        .iter()
        .map(|recheck| {
            vec![
                recheck.state().0,
                short_sha(Some(&recheck.commit_sha)),
                recheck
                    .reason
                    .as_deref()
                    .map_or_else(|| "-".to_owned(), one_line),
                one_line(&recheck.started_at),
                recheck
                    .record_link(&review_url, &investigation_url)
                    .map_or_else(|| "-".to_owned(), |(_, url)| url.into()),
            ]
        })
        .collect();
    let mut table = columns(&["STATE", "COMMIT", "RESULT", "REQUESTED", "RECORD"], &rows);
    let header = style.paint(Sgr::Bold, &table[0]).to_string();
    table[0] = header;
    Ok(table)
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

    fn setup_candidates_result(truncated: bool) -> serde_json::Value {
        tool_result(json!({
            "repositories": [
                {"id": "0190f3a0-0000-7000-8000-000000000022", "name": "acme/web",
                 "commit_sha": SHA, "selected": true},
                {"id": "0190f3a0-0000-7000-8000-000000000023", "name": "acme/api\u{1b}[2J",
                 "commit_sha": null, "selected": false}
            ],
            "repositories_truncated": truncated,
            "deployments": [
                {"id": "prod-eu", "name": "Production EU", "repository_ids": [], "configured": true}
            ],
            "deployments_truncated": false
        }))
    }

    #[test]
    fn setup_candidates_list_repositories_then_environments_with_their_ids() {
        let lines =
            setup_candidates(&setup_candidates_result(false), None, Style::default()).unwrap();
        assert_eq!(
            lines,
            [
                "Repositories",
                "NAME          ID",
                "acme/web      0190f3a0-0000-7000-8000-000000000022",
                "acme/api\u{fffd}[2J  0190f3a0-0000-7000-8000-000000000023",
                "",
                "Environments",
                "NAME           ID",
                "Production EU  prod-eu",
            ]
        );
        let styled = setup_candidates(
            &setup_candidates_result(false),
            None,
            crate::style::Color::Always.stdout(),
        )
        .unwrap();
        assert_eq!(styled[0], "\x1b[1mRepositories\x1b[0m");
        assert!(styled[1].starts_with("\x1b[2mNAME"), "{styled:?}");
    }

    #[test]
    fn truncated_setup_candidates_end_with_how_to_narrow_them() {
        let lines = setup_candidates(
            &setup_candidates_result(true),
            Some("acme"),
            Style::default(),
        )
        .unwrap();
        assert_eq!(
            lines.last().unwrap(),
            "More candidates match than this list shows; narrow it with --query NAME."
        );
    }

    #[test]
    fn empty_setup_candidates_print_one_line_naming_the_query() {
        let empty = tool_result(json!({
            "repositories": [], "repositories_truncated": false,
            "deployments": [], "deployments_truncated": false
        }));
        assert_eq!(
            setup_candidates(&empty, Some("pay\u{1b}[2J"), Style::default()).unwrap(),
            ["No repositories or environments match \"pay\u{fffd}[2J\"."]
        );
        assert_eq!(
            setup_candidates(&empty, None, Style::default()).unwrap(),
            ["No repositories or environments to name yet."]
        );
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
    fn a_code_answer_prints_its_text_and_cited_sources() {
        let asked = |status: &str, answer: serde_json::Value| {
            tool_result(json!({
                "question_id": "q", "repository_id": "r", "commit_sha": SHA,
                "environment_id": null, "world_snapshot_id": null, "route": "CODE",
                "status": status, "incomplete_reason": null, "answer": answer,
                "created_at": "2026-12-09T00:00:00Z"
            }))
        };
        let result = asked(
            "ANSWERED",
            json!({
                "body_markdown": {"untrusted_text": "Auth lives in `src/auth.rs`.\n\nSee \u{1b}[2J here.\n"},
                "citations": [
                    {"path": {"untrusted_text": "src/auth.rs"}, "start_line": 10, "end_line": 42, "blob_sha": "b"},
                    {"path": {"untrusted_text": "src/lib.rs"}, "start_line": 3, "end_line": 3, "blob_sha": "c"}
                ],
                "concept_citations": [],
                "verification": "VERIFIED",
                "removed_claims": 1
            }),
        );
        assert_eq!(
            code_answer(&result, Style::default()).unwrap(),
            [
                "Answer".to_owned(),
                "  Auth lives in `src/auth.rs`.".to_owned(),
                String::new(),
                "  See \u{fffd}[2J here.".to_owned(),
                "  1 unsupported claim removed from this answer.".to_owned(),
                String::new(),
                "Sources".to_owned(),
                "  src/auth.rs:10-42".to_owned(),
                "  src/lib.rs:3".to_owned(),
                String::new(),
                format!(
                    "Read at commit {SHA}; its claims were checked against the code they cite."
                ),
            ]
        );
        let styled = code_answer(&result, crate::style::Color::Always.stdout()).unwrap();
        assert!(styled[0].starts_with("\x1b[1mAnswer"), "{styled:?}");

        let running = code_answer(&asked("RUNNING", json!(null)), Style::default()).unwrap();
        assert_eq!(
            running[1],
            "  Not answered yet (RUNNING). Ask the same question again to read it."
        );
        let refused = json!({"isError": true, "structuredContent": {"ok": false}});
        assert!(code_answer(&refused, Style::default()).is_err());
    }

    #[test]
    fn an_environment_question_that_did_not_start_explains_its_next_step() {
        let choose = json!({
            "outcome": "CHOOSE_ENVIRONMENT",
            "environments": [
                {"key": "prod", "name": "Production"},
                {"key": "stage", "name": "Staging"},
                {"key": "dev", "name": "Development"}
            ],
            "named": []
        });
        assert_eq!(
            environment_refusal(&choose, "acme/api", Style::default()).unwrap(),
            [
                "Name one environment in the question",
                "  Several environments linked to acme/api can answer it.",
                "  Ask again naming one of these:",
                "    Production (prod)",
                "    Staging (stage)",
                "    Development (dev)",
                "Nothing started.",
            ]
        );
        let named = json!({
            "outcome": "CHOOSE_ENVIRONMENT",
            "environments": [
                {"key": "prod", "name": "Production"},
                {"key": "stage", "name": "Staging"},
                {"key": "dev", "name": "Development"}
            ],
            "named": [{"key": "prod", "name": "Production"}, {"key": "stage", "name": "Staging"}]
        });
        assert_eq!(
            environment_refusal(&named, "acme/api", Style::default()).unwrap()[1..4],
            [
                "  The question names several environments linked to acme/api.",
                "  Ask again naming one of these:",
                "    Production (prod)",
            ]
        );
        assert_eq!(
            environment_refusal(
                &json!({"outcome": "NO_ENVIRONMENT"}),
                "acme/api",
                Style::default()
            )
            .unwrap(),
            [
                "No environment to investigate",
                "  No current environment is linked to acme/api. To ask about its code, leave environments out of the question.",
                "Nothing started.",
            ]
        );
        let unusable = json!({
            "outcome": "UNUSABLE_START",
            "detail": "The start 2026-12-13T00:00:00Z is after the question was asked."
        });
        assert_eq!(
            environment_refusal(&unusable, "acme/api", Style::default()).unwrap(),
            [
                "The question's start time cannot be used",
                "  The start 2026-12-13T00:00:00Z is after the question was asked.",
                "Nothing started.",
            ]
        );
        assert!(
            environment_refusal(&json!({"outcome": "LATER"}), "acme/api", Style::default())
                .is_none()
        );
    }

    #[test]
    fn a_private_environment_answer_shows_how_to_read_a_running_question() {
        let receipt = json!({
            "id": "question-id", "environment_id": "environment-id",
            "status": "RUNNING", "result": null
        });
        assert_eq!(
            environment_answer(&receipt, Style::default()).unwrap(),
            [
                "Environment answer (RUNNING)",
                "  Ask the same question about this repository in this organization again on the same UTC day to read its progress or answer.",
                "",
                "Private investigation question-id · environment environment-id",
            ]
        );
    }

    #[test]
    fn a_private_environment_answer_keeps_partial_evidence_and_uncertainty() {
        let bundle_sha256 = "a".repeat(64);
        let receipt = json!({
            "id": "question-id", "environment_id": "environment-id",
            "status": "LIKELY_CAUSE",
            "result": {
                "leads": [
                    {"rank": 1, "commit_sha": SHA, "likely_cause": true},
                    {"rank": 2, "commit_sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "likely_cause": false}
                ],
                "review_evidence": [{
                    "repository_id": "repository-id", "commit_sha": SHA,
                    "review_id": "review-id", "assessment_id": "assessment-id", "bundle_id": "bundle-id",
                    "bundle_sha256": bundle_sha256, "recorded_at": "2026-12-11T12:15:00Z"
                }],
                "signals": [
                    {
                        "from": "2026-12-11T11:00:00Z", "through": "2026-12-11T12:00:00Z",
                        "collection": "before-collection", "complete": true,
                        "signal": {
                            "signal_id": "signal-id", "display_name": "Checkout\nerrors\u{1b}[2J", "window": "BEFORE",
                            "value": 0.0, "origin": "MISSING_DATA_ZERO", "rate": "UNIT_PER_SECOND", "unit": "errors",
                            "comparison": null, "share": null
                        }
                    },
                    {
                        "from": "2026-12-11T12:00:00Z", "through": "2026-12-11T13:00:00Z",
                        "collection": "symptom-collection", "complete": false,
                        "signal": {
                            "signal_id": "signal-id", "display_name": null, "window": "SYMPTOM",
                            "value": null, "comparison": "NOT_COMPARED",
                            "share": {"traffic_signal_id": "traffic-id", "requests": 12.5, "share": null}
                        }
                    }
                ],
                "gaps": ["METRIC_WINDOW_NOT_COVERED"]
            }
        });
        assert_eq!(
            environment_answer(&receipt, Style::default()).unwrap(),
            [
                "Environment answer (LIKELY_CAUSE)",
                &format!("  1. Commit {SHA} (likely cause)"),
                "  2. Commit bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "",
                "Review evidence",
                "  Review review-id · assessment assessment-id",
                &format!("    Repository repository-id · commit {SHA}"),
                &format!(
                    "    Bundle bundle-id · SHA-256 {bundle_sha256} · recorded 2026-12-11T12:15:00Z"
                ),
                "",
                "Telemetry",
                "  Checkout errors\u{fffd}[2J (signal-id) (BEFORE, complete): 2026-12-11T11:00:00Z through 2026-12-11T12:00:00Z",
                "    Collection before-collection",
                "    Value 0.0 · errors · UNIT_PER_SECOND · MISSING_DATA_ZERO",
                "  signal-id (SYMPTOM, partial): 2026-12-11T12:00:00Z through 2026-12-11T13:00:00Z",
                "    Collection symptom-collection",
                "    No value recorded.",
                "    Comparison NOT_COMPARED",
                "    Traffic signal traffic-id",
                "    Requests per second 12.5",
                "",
                "Evidence gaps",
                "  METRIC_WINDOW_NOT_COVERED",
                "",
                "Private investigation question-id · environment environment-id",
            ]
        );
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
    fn a_valid_plan_lists_each_change_and_the_approval_it_needs() {
        let plan = json!({
            "revision": "rev-4",
            "diff": [
                {"key": "strictness", "change": "change", "redacted": false,
                 "override": {"before": "DEFAULT", "after": "HIGH"},
                 "effective": {"before": "DEFAULT", "after": "HIGH"}},
                {"key": "review_drafts", "change": "remove", "redacted": false,
                 "override": {"before": true}, "effective": {"before": true, "after": false},
                 "inherits": "defaults"},
                {"key": "ignore_paths", "change": "add", "redacted": false,
                 "override": {"after": []}, "effective": {"before": [], "after": []}},
                {"key": "inline_ceiling", "change": "derived", "redacted": false,
                 "effective": {"before": 5, "after": 10}},
                {"key": "max_findings", "change": "remove", "redacted": false,
                 "override": {"before": 0}, "effective": {"before": 0, "after": null},
                 "inherits": "enterprise"},
                {"key": "label", "change": "change", "redacted": false,
                 "override": {"before": null, "after": "x"},
                 "effective": {"before": null, "after": "x"}},
                {"key": "review_threshold", "change": "add", "redacted": false, "lock": "add",
                 "override": {"after": false}, "effective": {"before": false, "after": false}},
                {"key": "api_key", "change": "change", "redacted": true},
                {"key": "model", "change": "lock", "redacted": false, "lock": "add"},
                {"key": "scheduled_reviews", "change": "add", "redacted": false,
                 "override": {"after": {"cron": "0 6 * * 1"}},
                 "effective": {"after": {"cron": "0 6 * * 1"}},
                 "approver": "organization_administrator"},
                {"key": "agent_review_policy", "change": "change", "redacted": false,
                 "override": {"before": "OFF", "after": "ON"},
                 "effective": {"before": "OFF", "after": "ON"},
                 "approver": "repository_settings_administrator"},
                {"key": "future", "change": "change", "redacted": false,
                 "override": {"before": 1, "after": 2}, "effective": {"before": 1, "after": 2},
                 "approver": "security_\u{1b}[2Jowner"}
            ],
            "validation": [],
            "warnings": [{"path":"checks[0].rule","line":2,"message":"LINKED_ISSUE is retired. Use GitHub Actions."}],
            "approval_categories": ["data_retention"]
        });
        assert_eq!(
            config_plan(&plan, Style::default()).unwrap(),
            [
                "Plan is valid against revision rev-4.",
                "Changes:",
                "  strictness: DEFAULT -> HIGH",
                "  review_drafts: override true -> unset, effective true -> false (inherits from defaults)",
                "  ignore_paths: override unset -> [], effective stays []",
                "  inline_ceiling: 5 -> 10",
                "  max_findings: override 0 -> unset, effective 0 -> null (inherits from enterprise)",
                "  label: null -> x",
                "  review_threshold: override unset -> false, effective stays false, locked",
                "  api_key: changed (value withheld)",
                "  model: locked",
                "  scheduled_reviews: unset -> {\"cron\":\"0 6 * * 1\"} (an organization administrator approves)",
                "  agent_review_policy: OFF -> ON (a freshly signed-in organization administrator with Repository settings permission approves)",
                "  future: 1 -> 2 (approver: security_\u{fffd}[2Jowner)",
                "Needs approval: data_retention; applying it asks an administrator to approve in the console.",
                "Warning on checks[0].rule: LINKED_ISSUE is retired. Use GitHub Actions."
            ]
        );
        let styled = config_plan(&plan, crate::style::Color::Always.stdout()).unwrap();
        assert!(styled[0].starts_with("\x1b[32mPlan is valid"), "{styled:?}");
    }

    #[test]
    fn a_refused_plan_lists_each_refusal_safely() {
        let plan = json!({
            "revision": "4",
            "diff": [],
            "validation": [
                {"key": "model", "code": "key_locked",
                 "owner": {"layer": "enterprise", "resource_id": "e\u{1b}[2J1", "revision": "2", "author": "a"}},
                {"key": "strictness", "code": "key_owned_by_file",
                 "owner": {"layer": "file", "path": ".proofline\u{1b}[2J.yaml",
                           "commit_sha": "4b825dc642cb6eb9a060e54bf8d69288fbee4904", "line": 3}},
                {"key": "proof", "code": "key_locked", "owner": {"layer": "organization"}},
                {"key": "inline_ceiling", "code": "key_owned_by_file",
                 "owner": {"path": ".proofline.yaml", "line": 7}},
                {"key": "review_model", "code": "key_owned_by_file"},
                {"key": "task_model", "code": "key_locked"},
                {"key": "limit", "code": "invalid_configuration", "reason": "too \u{1b}[2J large"}
            ],
            "approval_categories": []
        });
        assert_eq!(
            config_plan(&plan, Style::default()).unwrap(),
            [
                "Plan is refused against revision 4; nothing would change.",
                "Refused:",
                "  model: locked by enterprise e\u{fffd}[2J1",
                "  strictness: set in .proofline\u{fffd}[2J.yaml:3 at 4b825dc642cb",
                "  proof: locked by the organization layer",
                "  inline_ceiling: set in .proofline.yaml:7",
                "  review_model: set in the repository file",
                "  task_model: locked",
                "  limit: invalid: too \u{fffd}[2J large",
            ]
        );
        let empty =
            json!({"revision": "4", "diff": [], "validation": [], "approval_categories": []});
        assert_eq!(
            config_plan(&empty, Style::default()).unwrap(),
            [
                "Plan is valid against revision 4.",
                "No settings would change."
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
    fn an_approval_prints_its_state_in_at_most_five_lines() {
        let pending = json!({
            "id": "a-1", "status": "pending", "base_revision": "rev-7",
            "approval_categories": ["billing"],
            "changes": {"code_review_ceiling_microdollars": {"before": 1, "after": "[masked]"}},
            "expires_at": "2026-12-06T10:00:00Z"
        });
        assert_eq!(
            config_approval(
                &pending,
                Some("https://proofline.example/orgs/by-id/o/configuration-proposals/a-1"),
                Style::default()
            )
            .unwrap(),
            [
                "Approval a-1: pending",
                "Expires at 2026-12-06T10:00:00Z",
                "Changes: code_review_ceiling_microdollars",
                "Categories: billing",
                "Console: https://proofline.example/orgs/by-id/o/configuration-proposals/a-1",
            ]
        );
        let decided = json!({
            "id": "a-2", "status": "rejected", "approval_categories": [], "changes": {},
            "expires_at": "2026-12-06T10:00:00Z", "decided_at": "2026-12-06T09:00:00Z"
        });
        assert_eq!(
            config_approval(&decided, None, Style::default()).unwrap(),
            ["Approval a-2: rejected", "Decided at 2026-12-06T09:00:00Z"]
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
        assert_eq!(lines[5], "");
        everywhere["languages"] = json!(["rust", "go\u{1b}[2J"]);
        let lines = rule(&everywhere, RuleOwner::Organization, Style::default()).unwrap();
        assert_eq!(lines[5], "Languages:    rust, go\u{fffd}[2J");
        assert_eq!(lines[6], "");
        everywhere["languages"] = json!([]);
        let lines = rule(&everywhere, RuleOwner::Organization, Style::default()).unwrap();
        assert_eq!(lines[5], "Languages:    all languages");
    }

    #[test]
    fn a_review_page_aligns_its_columns_and_ends_with_the_cursor() {
        let page = json!({
            "items": [
                {"id": "r-1", "kind": "PULL_REQUEST", "status": "COMPLETED",
                 "repository_full_name": "acme/api", "pull_request_number": 7,
                 "head_commit_sha": SHA, "finding_count": 2},
                {"id": "r-22", "kind": "COMMIT", "status": "RUNNING",
                 "head_commit_sha": null, "finding_count": 0},
                {"id": "r-3", "kind": "REVISION_SCAN", "status": "COMPLETED",
                 "audit_mode": "CODE_ONLY", "repository_full_name": "acme/api",
                 "head_commit_sha": SHA, "finding_count": 0},
                {"id": "r-4", "kind": "REVISION_SCAN", "status": "COMPLETED",
                 "audit_mode": null, "repository_full_name": "acme/api",
                 "head_commit_sha": SHA, "finding_count": 0}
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
                "r-3     acme/api    COMPLETED  4b825dc642cb  in report",
                "r-4     acme/api    COMPLETED  4b825dc642cb  0",
                "More: --cursor next",
            ]
        );
    }

    #[test]
    fn a_local_patch_revision_is_not_shown_as_a_git_head() {
        let page = json!({
            "items": [
                {"id": "r-3", "kind": "PATCH", "status": "COMPLETED",
                 "repository_full_name": "acme/api",
                 "head_commit_sha": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b", "finding_count": 1},
                {"id": "r-2", "kind": "COMMIT", "status": "COMPLETED",
                 "repository_full_name": "acme/api",
                 "head_commit_sha": SHA, "finding_count": 0}
            ],
            "truncated": false
        });
        assert_eq!(
            reviews(&page).unwrap(),
            [
                "REVIEW  SUBJECT   STATUS     HEAD                FINDINGS",
                "r-3     acme/api  COMPLETED  patch:9f86d081884c  1",
                "r-2     acme/api  COMPLETED  4b825dc642cb        0",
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
            history(&json!({"items": [], "truncated": false}), "pull request").unwrap(),
            ["No runs recorded for this pull request."]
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
    fn routing_prints_the_plan_then_one_block_per_finding_in_order() {
        let document = json!({
            "status": "SUPPORTED",
            "version": "v3",
            "plan": {
                "repository_id": "00000000-0000-0000-0000-000000000001",
                "base_sha": SHA, "head_sha": SHA, "change_digest_sha256": "d",
                "files": [{"path": "src/db\u{1b}[2J.rs", "depth": "DEEP", "passes": ["code", "infra"]}],
                "assessments": [{"assessment_id": "a", "environment_id": "env-1", "reach": "DIRECT",
                                 "pass_output_recorded": true,
                                 "passes": [{"name": "infra", "model_binding": "large"}]}],
                "fallback_causes": []
            },
            "findings": [
                {"finding_id": "f-2", "placement": "INLINE", "rule": "severity_floor",
                 "reason_codes": ["SERIOUS"], "inline_limit_exceeded": false,
                 "inline_reason": "on a changed line", "promotion": null},
                {"finding_id": "f-1", "placement": "SUMMARY", "rule": "inline_cap",
                 "reason_codes": [], "inline_limit_exceeded": true,
                 "promotion": {"status": "PROMOTED", "promoted_by_login": "ana",
                               "created_at": "2026-12-08T10:00:00Z", "detail": null}}
            ]
        });
        assert_eq!(
            routing(&document, Style::default()).unwrap(),
            [
                "Routing plan (version v3)",
                "  head 4b825dc642cb  base 4b825dc642cb",
                "  fallback causes: none",
                "  file src/db\u{fffd}[2J.rs  depth DEEP  passes: code, infra",
                "  environment env-1  reach DIRECT  passes: infra (large)",
                "",
                "Finding f-2: INLINE",
                "  rule: severity_floor",
                "  reasons: SERIOUS",
                "  inline: on a changed line",
                "",
                "Finding f-1: SUMMARY",
                "  rule: inline_cap",
                "  reasons: none",
                "  inline comment limit exceeded",
                "  promotion: PROMOTED by ana at 2026-12-08T10:00:00Z",
            ]
        );
        let styled = routing(&document, crate::style::Color::Always.stdout()).unwrap();
        assert_eq!(styled[0], "\x1b[1mRouting plan (version v3)\x1b[0m");
    }

    #[test]
    fn routing_says_when_nothing_was_recorded() {
        assert_eq!(
            routing(&json!({"status": "NOT_RECORDED"}), Style::default()).unwrap(),
            ["This review recorded no routing."]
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
            history(&runs, "pull request").unwrap(),
            [
                "RUN  STATUS     HEAD          REVIEW ID",
                "2    COMPLETED  4b825dc642cb  r-2",
                "1    FAILED     4b825dc642cb  r-1",
            ]
        );
    }

    #[test]
    fn empty_candidates_distinguish_a_search_from_an_unfiltered_page() {
        let empty = json!({"items": [], "truncated": false});
        for search in [None, Some("  ")] {
            assert_eq!(
                candidates(&empty, search).unwrap(),
                ["No open changes eligible for review."]
            );
        }
        assert_eq!(
            candidates(&empty, Some("  fix\u{1b}[2J  ")).unwrap(),
            ["No review candidates match \"fix\u{FFFD}[2J\". Try another search or omit --search."]
        );
    }

    #[test]
    fn candidates_show_the_local_number_and_plain_title_without_guessing_the_provider() {
        // GitLab with and without a subgroup, then GitHub Enterprise Server.
        // None of the three rows carries a host or a provider.
        let long = "Retry ".repeat(50);
        let item = |path: &str, number, title: &str| {
            json!({"repository_full_name": path, "pull_request_number": number,
                   "title": title, "head_sha": SHA})
        };
        let list = json!({
            "items": [
                item("acme/ops/api", 12, &format!("{long}\u{1b}[2J\n*now*")),
                item("acme/web", 12, "Add retries"),
                item("team/api", 7, "Fix logging"),
            ],
            "truncated": true
        });
        assert_eq!(
            candidates(&list, None).unwrap(),
            [
                "REPOSITORY    NUMBER  HEAD          TITLE",
                &format!("acme/ops/api  12      4b825dc642cb  {long}\u{FFFD}[2J *now*"),
                "acme/web      12      4b825dc642cb  Add retries",
                "team/api      7       4b825dc642cb  Fix logging",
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
                {"name": "AGENTS.md", "owner": "GUIDELINE_FILE",
                 "file": {"path": "AGENTS.md", "commit_sha": SHA, "line": null},
                 "source_lines": [
                     {"path": "CLAUDE.md", "line": 3}, {"path": "CLAUDE.md", "line": 9},
                     {"path": "CLAUDE.md", "line": 14}, {"path": "AGENTS.md", "line": 2},
                     {"path": "AGENTS.md", "line": 7}, {"path": "AGENTS.md", "line": 8}
                 ]},
                {"name": "docs/AGENTS.md", "owner": "GUIDELINE_FILE",
                 "file": {"path": "docs/AGENTS.md", "commit_sha": SHA, "line": null},
                 "applies_to": "docs/**", "skipped": "no changed path matches"},
                {"name": "No unwrap", "owner": "REPOSITORY", "revision": 5, "skipped": "disabled"},
                {"name": "OLD.md", "owner": "GUIDELINE_FILE", "skipped": "unreadable"}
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
                "  AGENTS.md  GUIDELINE_FILE  AGENTS.md at 4b825dc642cb",
                "",
                "Checked lines:",
                "  AGENTS.md at 4b825dc642cb",
                "    CLAUDE.md:3",
                "    CLAUDE.md:9",
                "    CLAUDE.md:14",
                "    AGENTS.md:2",
                "    2 more checked lines; --json lists all",
                "",
                "Skipped:",
                "  NAME            OWNER           SOURCE                                               REASON",
                "  docs/AGENTS.md  GUIDELINE_FILE  docs/AGENTS.md at 4b825dc642cb (applies to docs/**)  no changed path matches",
                "  No unwrap       REPOSITORY      revision 5                                           disabled",
                "  OLD.md          GUIDELINE_FILE  -                                                    unreadable",
                "",
                "Guideline files not read: 2",
            ]
        );
    }

    #[test]
    fn config_overrides_names_the_key_repositories_and_pinned_file() {
        let groups = serde_json::from_value::<Vec<_>>(json!([{
            "key": "strictness", "count": 2, "repositories": [
                {"repository_id": "0190f3a0-0000-7000-8000-000000000001",
                 "full_name": "team/api", "source": "api"},
                {"repository_id": "0190f3a0-0000-7000-8000-000000000002",
                 "full_name": "team/site", "source": "file",
                 "file_source": {"path": ".proofline.yaml", "line": 3, "commit_sha": SHA}}
            ]
        }]))
        .unwrap();
        assert_eq!(
            config_overrides(&groups),
            [
                "strictness (2)",
                "  team/api  api",
                "  team/site  .proofline.yaml:3 at 4b825dc642cb",
            ]
        );
        assert_eq!(config_overrides(&[]), ["No repository overrides found."]);
    }

    #[test]
    fn explained_settings_name_their_source_and_lock() {
        let document = json!({
            "revision": "c3",
            "overrides": {},
            "effective": {},
            "explain": {
                "strictness": {
                    "source": {"kind": "file", "path": ".proofline.yaml", "commit_sha": SHA, "line": 3},
                    "lock_owner": {"kind": "document", "layer": "enterprise", "resource_id": "e", "revision": 4},
                    "value": "HIGH"
                },
                "review_depth": {"source": {"kind": "defaults", "revision": "schema-v1", "author": "Proofline"}, "value": "NORMAL"},
                "paths_include": {"source": {"kind": "document", "layer": "organization", "revision": 9}, "value": ["src", "lib"]}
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
                "paths_include  [\"docs/**\"]  .proofline.yaml:2 at 4b825dc642cb",
                "strictness     HIGH         organization revision 9 (edit .proofline.yaml:2 at 4b825dc642cb)",
            ]
        );
        assert_eq!(
            config_explain(&document).unwrap(),
            [
                "SETTING        VALUE          SOURCE",
                "strictness     HIGH           .proofline.yaml:3 at 4b825dc642cb (locked by enterprise revision 4)",
                "review_depth   NORMAL         default",
                "paths_include  [\"src\",\"lib\"]  organization revision 9",
                "",
                "Defaults: revision schema-v1 by Proofline",
            ]
        );
    }

    #[test]
    fn explained_settings_name_the_defaults_revision_once() {
        let registry = "registry-v1-0f3a";
        let defaults = json!({"kind": "defaults", "revision": registry, "author": "Proofline"});
        let document = json!({"explain": {
            "models.proof": {
                "source": {"kind": "document", "layer": "organization", "revision": 9},
                "member_sources": {
                    "/model": {"kind": "document", "layer": "organization", "revision": 9},
                    "/reasoning_effort": defaults
                },
                "value": {"model": "m", "reasoning_effort": "high"}
            },
            "review.language": {"source": defaults, "value": "en"},
            "strictness": {"source": defaults, "value": "HIGH"}
        }});
        assert_eq!(
            config_explain(&document).unwrap(),
            [
                "SETTING              VALUE                                    SOURCE",
                "models.proof         {\"model\":\"m\",\"reasoning_effort\":\"high\"}  organization revision 9",
                "  /model                                                      organization revision 9",
                "  /reasoning_effort                                           default",
                "review.language      en                                       default",
                "strictness           HIGH                                     default",
                "",
                "Defaults: revision registry-v1-0f3a by Proofline",
            ]
        );

        // Two registries are numbered so each row names its own.
        let older =
            json!({"kind": "defaults", "revision": "registry-v1-9b2c", "author": "Proofline"});
        let document = json!({"explain": {
            "review.language": {"source": defaults, "value": "en"},
            "strictness": {"source": older, "value": "HIGH"}
        }});
        assert_eq!(
            config_explain(&document).unwrap(),
            [
                "SETTING          VALUE  SOURCE",
                "review.language  en     default [1]",
                "strictness       HIGH   default [2]",
                "",
                "Defaults [1]: revision registry-v1-0f3a by Proofline",
                "Defaults [2]: revision registry-v1-9b2c by Proofline",
            ]
        );

        // An older reply records no provenance and shows `default` alone.
        let document = json!({"explain": {
            "review.language": {"source": {"kind": "defaults"}, "value": "en"},
            "review.paths": {"source": {"kind": "document", "layer": "organization", "revision": 7}, "value": "src"}
        }});
        assert_eq!(
            config_explain(&document).unwrap(),
            [
                "SETTING          VALUE  SOURCE",
                "review.language  en     default",
                "review.paths     src    organization revision 7",
            ]
        );
    }

    #[test]
    fn explained_settings_name_the_key_they_follow_and_their_members_sources() {
        let document = json!({"explain": {
            "models.task": {
                "source": {"kind": "document", "layer": "organization", "revision": 9},
                "inherited_from": "models.proof",
                "value": "m"
            },
            "review.paths": {
                "source": {"kind": "document", "layer": "organization", "revision": 9},
                "member_sources": {
                    "/exclude": {"kind": "file", "path": ".proofline.yaml", "commit_sha": SHA, "line": 4},
                    "/include": {"kind": "document", "layer": "enterprise", "revision": 2}
                },
                "value": {"exclude": ["x"], "include": ["src"]}
            }
        }});
        assert_eq!(
            config_explain(&document).unwrap(),
            [
                "SETTING       VALUE                                SOURCE",
                "models.task   m                                    organization revision 9 (follows models.proof)",
                "review.paths  {\"exclude\":[\"x\"],\"include\":[\"src\"]}  organization revision 9",
                "  /exclude                                         .proofline.yaml:4 at 4b825dc642cb",
                "  /include                                         enterprise revision 2",
            ]
        );
    }

    #[test]
    fn explained_settings_identify_clusters_even_when_their_pointers_change() {
        let source = |id: &str| {
            json!({"kind": "document", "layer": "organization", "resource_id": id, "revision": 1,
                   "author_display_name": "Ada Lovelace", "written_at": "2026-12-08T10:00:00Z"})
        };
        let mut document = json!({"explain": {
            "repository_clusters": {
                "source": {"kind": "document", "layer": "organization", "resource_id": "org", "revision": 9},
                "value": [{"id": "first", "name": "Application services", "members": []},
                          {"id": "second", "name": "Infrastructure", "members": []}],
                "member_sources": {"/0": source("first"), "/1": source("second")}
            },
            "review.paths": {
                "source": {"kind": "defaults"}, "value": {"include": ["src"]},
                "member_sources": {"/include": source("org")}
            }
        }});
        let members = |lines: &[String]| {
            lines
                .iter()
                .filter(|line| line.starts_with("  /"))
                .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
                .collect::<Vec<_>>()
        };
        let lines = config_explain(&document).unwrap();
        assert!(
            lines[1].ends_with("…  organization revision 9"),
            "{lines:?}"
        );
        assert_eq!(
            members(&lines),
            [
                "/0 cluster first revision 1 by Ada Lovelace at 2026-12-08T10:00:00Z",
                "/1 cluster second revision 1 by Ada Lovelace at 2026-12-08T10:00:00Z",
                "/include organization revision 1 by Ada Lovelace at 2026-12-08T10:00:00Z",
            ]
        );

        // A selected-key read after the first cluster leaves the list.
        document["explain"]
            .as_object_mut()
            .unwrap()
            .remove("review.paths");
        let clusters = &mut document["explain"]["repository_clusters"];
        clusters["value"].as_array_mut().unwrap().remove(0);
        clusters["member_sources"] = json!({"/0": source("second")});
        assert_eq!(
            members(&config_explain(&document).unwrap()),
            ["/0 cluster second revision 1 by Ada Lovelace at 2026-12-08T10:00:00Z"]
        );
    }

    #[test]
    fn explained_settings_keep_cluster_sources_without_ids_and_on_one_line() {
        let document = json!({"explain": {"repository_clusters": {
            "source": {"kind": "document", "layer": "organization", "revision": 9},
            "redacted": true, "value": [{"id": "hidden"}],
            "member_sources": {
                "/0": {"kind": "document", "layer": "organization", "revision": 3, "author": "sam"},
                "/1": {"kind": "document", "layer": "organization", "resource_id": "two\nlines", "revision": 4}
            }
        }}});
        assert_eq!(
            config_explain(&document).unwrap(),
            [
                "SETTING              VALUE     SOURCE",
                "repository_clusters  Redacted  organization revision 9",
                "  /0                           organization revision 3 by sam",
                "  /1                           cluster two lines revision 4",
            ]
        );
    }

    #[test]
    fn explained_settings_name_who_saved_a_document_and_when() {
        let document = json!({"explain": {
            // Enriched: the display name wins over the login.
            "review_depth": {
                "source": {"kind": "document", "layer": "organization", "resource_id": "o", "revision": 9,
                           "author": "ada", "author_display_name": "Ada\nLovelace", "written_at": "2026-12-08T10:00:00Z"},
                "lock_owner": {"kind": "document", "layer": "enterprise", "resource_id": "e", "revision": 4,
                               "author": "grace", "written_at": "2026-12-01T09:30:00Z"},
                "value": "DEEP"
            },
            // An older entry records the author alone.
            "review.language": {
                "source": {"kind": "document", "layer": "repository", "resource_id": "r", "revision": 2, "author": "linus"},
                "member_sources": {
                    "/x": {"kind": "document", "layer": "enterprise", "revision": 3, "author": "",
                           "author_display_name": "", "written_at": "2026-11-30T08:00:00Z"}
                },
                "value": {"x": 1}
            },
            // The oldest entries carry neither.
            "review.paths": {"source": {"kind": "document", "layer": "organization", "revision": 7}, "value": "src"}
        }});
        assert_eq!(
            config_explain(&document).unwrap(),
            [
                "SETTING          VALUE    SOURCE",
                "review_depth     DEEP     organization revision 9 by Ada Lovelace at 2026-12-08T10:00:00Z (locked by enterprise revision 4 by grace at 2026-12-01T09:30:00Z)",
                "review.language  {\"x\":1}  repository revision 2 by linus",
                "  /x                      enterprise revision 3 at 2026-11-30T08:00:00Z",
                "review.paths     src      organization revision 7",
            ]
        );
    }

    #[test]
    fn explained_settings_name_the_ignored_file_lines() {
        let lock =
            json!({"kind": "document", "layer": "enterprise", "resource_id": "e", "revision": 4});
        let organization = json!({"kind": "document", "layer": "organization", "revision": 9});
        let ignored = |path: &str| {
            json!([
                {"key": "exclude_generated", "reason": "locked", "path": path, "commit_sha": SHA, "line": 4, "locked_by": lock},
                {"key": "labels_include", "reason": "missing_file_line", "path": path, "commit_sha": SHA, "line": null},
                {"key": "review_drafts", "reason": "file_cannot_own", "path": path, "commit_sha": SHA, "line": 5}
            ])
        };
        let document = |ignored: Option<serde_json::Value>| {
            let mut document = json!({"explain": {
                "exclude_generated": {"source": lock, "lock_owner": lock, "value": true},
                "labels_include": {"source": organization, "value": ["bug"]},
                "review_drafts": {"source": organization, "value": false},
                "slack_webhook": {"source": organization, "value": "[redacted]", "redacted": true}
            }});
            if let Some(ignored) = ignored {
                document["ignored"] = ignored;
            }
            document
        };
        // An older reply without `ignored` and an empty list add nothing.
        let quiet = config_explain(&document(None)).unwrap();
        assert_eq!(quiet.len(), 5, "{quiet:?}");
        assert_eq!(config_explain(&document(Some(json!([])))).unwrap(), quiet);
        assert_eq!(
            config_explain(&document(Some(ignored(".proofline.yaml")))).unwrap(),
            [
                "SETTING            VALUE     SOURCE",
                "exclude_generated  true      enterprise revision 4 (locked by enterprise revision 4)",
                "  ignored                    .proofline.yaml:4 at 4b825dc642cb: locked by enterprise revision 4",
                "labels_include     [\"bug\"]   organization revision 9",
                "  ignored                    .proofline.yaml at 4b825dc642cb: line not recorded",
                "review_drafts      false     organization revision 9",
                "  ignored                    .proofline.yaml:5 at 4b825dc642cb: the file cannot set this key",
                "slack_webhook      Redacted  organization revision 9",
            ]
        );
        // File text is untrusted: a path cannot start a line or carry escapes.
        let hostile =
            config_explain(&document(Some(ignored(".proofline.yaml\n\u{1b}[31mok")))).unwrap();
        assert_eq!(hostile.len(), 8, "{hostile:?}");
        assert!(
            hostile.iter().all(|line| !line.contains('\u{1b}')),
            "{hostile:?}"
        );
    }

    #[test]
    fn explained_settings_mark_a_withheld_value_and_a_missing_model_key() {
        let source = json!({"kind": "document", "layer": "organization", "revision": 9});
        let document = |status: serde_json::Value| {
            json!({
                "explain": {
                    "custom_api_base": {"source": source, "value": "[redacted]", "redacted": true},
                    "strictness": {"source": source, "value": "HIGH"}
                },
                "model_key_status": status
            })
        };
        let table = [
            "SETTING          VALUE     SOURCE",
            "custom_api_base  Redacted  organization revision 9",
            "strictness       HIGH      organization revision 9",
        ];
        let with = |note: &str| {
            let mut lines = table.map(str::to_owned).to_vec();
            lines.extend([String::new(), note.to_owned()]);
            lines
        };
        let missing = json!({"configured": false, "source": "organization_credentials"});
        assert_eq!(
            config_explain(&document(missing)).unwrap(),
            with("API key: Not configured")
        );
        let invalid = json!({"source": "organization_credentials"});
        assert_eq!(
            config_explain(&document(invalid)).unwrap(),
            with("API key: Unknown")
        );
        let refused = json!({
            "configured": true,
            "source": "organization_credentials",
            "provider_rejected_at": "2026-12-10T09:30:00Z"
        });
        assert_eq!(
            config_explain(&document(refused)).unwrap(),
            with(
                "API key: Configured; the provider refused the last review with this key at 2026-12-10T09:30:00Z"
            )
        );
        // A configured key the service no longer reports refused, a
        // deployment-managed key or an unreported status adds no line.
        for status in [
            json!({"configured": true, "source": "organization_credentials"}),
            json!({"configured": false, "source": "deployment"}),
            serde_json::Value::Null,
        ] {
            assert_eq!(config_explain(&document(status)).unwrap(), table);
        }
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
    fn learnings_list_reports_review_md_pull_requests() {
        let page = json!({
            "items": [
                {"id": "l-1", "sentence": "Pin actions.", "scope": {"kind": "repository", "repository_id": "repo-1"},
                 "status": "approved", "review_md_move": {"id": "m-1", "status": "OPENED", "pull_request_url": "https://git.example.test/team/repo/pull/42"}},
                {"id": "l-2", "sentence": "Bound retries.", "scope": {"kind": "repository", "repository_id": "repo-1"},
                 "status": "approved", "review_md_move": {"id": "m-2", "status": "PENDING"}},
                {"id": "l-3", "sentence": "Log request IDs.", "scope": {"kind": "repository", "repository_id": "repo-1"},
                 "status": "approved", "review_md_move": {"id": "m-3", "status": "FAILED"}}
            ]
        });
        let lines = learnings(&page).unwrap();
        assert_eq!(lines.len(), 7);
        assert_eq!(
            lines[2],
            "  REVIEW.md pull request https://git.example.test/team/repo/pull/42"
        );
        assert_eq!(lines[4], "  REVIEW.md pull request pending.");
        assert_eq!(lines[6], "  REVIEW.md pull request failed.");
    }

    #[test]
    fn untrusted_text_never_moves_the_cursor_or_breaks_a_row() {
        let list = json!({
            "items": [{"repository_id": "x", "repository_full_name": "acme/\u{1b}[2Japi",
                       "pull_request_number": 1, "title": "line\nbreak\u{202E}txt", "head_sha": SHA}],
            "truncated": false
        });
        let lines = candidates(&list, None).unwrap();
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

    /// An `EnterpriseConfiguration` read with `explain`, checked against the
    /// bundled public contract so a schema change fails here first.
    fn enterprise_configuration(document: serde_json::Value) -> serde_json::Value {
        let contract: serde_json::Value = serde_json::from_str(include_str!(concat!(
            env!("OUT_DIR"),
            "/openapi.public.json"
        )))
        .unwrap();
        let schema = &contract["components"]["schemas"]["EnterpriseConfiguration"];
        let validator = jsonschema::validator_for(schema).unwrap();
        assert!(validator.is_valid(&document), "{document}");
        document
    }

    #[test]
    fn the_enterprise_view_lists_saved_and_locked_settings_with_the_revision() {
        let owner =
            json!({"kind": "document", "layer": "enterprise", "resource_id": "e1", "revision": 7});
        let defaults = json!({"kind": "defaults", "revision": "schema-v1", "author": "Proofline"});
        let document = enterprise_configuration(json!({
            "revision": "rev\u{1b}[31m7",
            "overrides": {"strictness": "HIGH", "proof": {"files": 3}},
            "effective": {"strictness": "HIGH", "proof": {"files": 3}, "review_drafts": false, "language": "en"},
            "explain": {
                "strictness": {"value": "HIGH", "source": owner},
                "proof": {"value": {"files": 3}, "source": owner, "lock_owner": owner},
                "review_drafts": {"value": false, "source": defaults, "lock_owner": owner},
                "language": {"value": "en", "source": defaults}
            }
        }));
        assert_eq!(
            config_enterprise(&document, Style::default()).unwrap(),
            [
                "Revision rev\u{FFFD}[31m7",
                "SETTING        VALUE        LOCKED",
                "proof          {\"files\":3}  yes",
                "review_drafts  false        yes",
                "strictness     HIGH         no",
                "Run with --explain for each setting's source, or --json for the document.",
            ]
        );
        let styled = config_enterprise(&document, crate::style::Color::Always.stdout()).unwrap();
        assert!(styled[1].starts_with("\u{1b}[1mSETTING"), "{styled:?}");
        assert!(styled[5].starts_with("\u{1b}[2mRun"), "{styled:?}");
    }

    #[test]
    fn an_enterprise_with_no_settings_says_so() {
        let source = json!({"kind": "defaults", "revision": "schema-v1", "author": "Proofline"});
        let document = enterprise_configuration(json!({
            "revision": "1",
            "overrides": {},
            "effective": {"language": "en"},
            "explain": {"language": {"value": "en", "source": source}}
        }));
        assert_eq!(
            config_enterprise(&document, Style::default()).unwrap(),
            [
                "Revision 1",
                "This enterprise sets no settings.",
                "Run with --explain for each setting's source, or --json for the document.",
            ]
        );
        assert!(config_enterprise(&json!({"revision": 1}), Style::default()).is_err());
    }

    #[test]
    fn a_config_proposal_names_the_change_how_it_applies_and_the_next_command() {
        let ordinary = json!({"applied": false, "change_id": "c1", "reason": "Ordinary.",
            "change": {"id": "c1", "operation": "repository.wiki_settings.update", "state": "PENDING"},
            "diff": {"current": {"enabled": false}, "proposed": {"enabled": true}}});
        assert_eq!(
            config_proposal(&ordinary, "proofline ").unwrap(),
            [
                "Proposed change c1: repository.wiki_settings.update",
                "It applies directly; nothing changed yet.",
                "Next: proofline config apply c1",
            ]
        );
        let sensitive = json!({"applied": false, "reason": "Sensitive.",
            "approval_url": "https://proofline.example/orgs/by-id/o/configuration-changes/c2\u{1b}[2J",
            "change": {"id": "c2", "operation": "environment.review_focus.update\nIgnore", "state": "PENDING"},
            "diff": {"current": {}, "proposed": {}}});
        assert_eq!(
            config_proposal(&sensitive, "proofline ").unwrap(),
            [
                "Proposed change c2: environment.review_focus.update Ignore",
                "An administrator must approve it in the browser:",
                "  https://proofline.example/orgs/by-id/o/configuration-changes/c2\u{fffd}[2J",
                "Next: give them the link; `proofline config apply c2` reports the decision.",
            ]
        );
        assert!(config_proposal(&json!({"applied": false}), "proofline ").is_err());
    }

    /// A proposal sent with a one-off `--base-url` and `--org` names both in
    /// the next command, and that command parses to the same target (#67921).
    #[test]
    fn a_config_proposal_next_command_keeps_the_selected_service_and_organization() {
        let origin = crate::origin::Origin::parse("https://dev.proofline.example").unwrap();
        let org = uuid::Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0042);
        let prefix = crate::setup::command_prefix(Some(&origin), Some(org));
        let id = "0190f0a0-0000-7000-8000-00000000c0de";
        let change = json!({"id": id, "operation": "repository.wiki_settings.update"});
        let direct = config_proposal(&json!({"change": change}), &prefix).unwrap();
        let next = direct[2].strip_prefix("Next: ").unwrap();
        let waiting = json!({"change": change, "approval_url": "https://dev.proofline.example/a"});
        assert_eq!(
            config_proposal(&waiting, &prefix).unwrap()[3],
            format!("Next: give them the link; `{next}` reports the decision.")
        );
        let cli = <crate::Cli as clap::Parser>::try_parse_from(next.split(' ')).unwrap();
        assert_eq!(cli.base_url, "https://dev.proofline.example");
        assert_eq!(cli.org, Some(org));
        assert!(matches!(
            cli.command,
            crate::Command::Config(crate::config::Command::Apply { change_id: Some(ref parsed), .. })
                if parsed.to_string() == id
        ));
    }

    #[test]
    fn a_config_apply_result_is_one_line_for_each_outcome() {
        let result = |data: serde_json::Value| json!({"isError": false, "structuredContent": {"ok": true, "data": data}});
        for (data, line) in [
            (
                json!({"operation": "repository.wiki_settings.update", "status": 200,
                    "previous_revision": "a", "revision": "b", "change_id": "c1", "replayed": false}),
                "Applied repository.wiki_settings.update; new revision b.",
            ),
            (
                json!({"operation": "repository.wiki_settings.update", "status": 200,
                    "previous_revision": "a", "revision": null, "change_id": "c1", "replayed": false}),
                "Applied repository.wiki_settings.update; the service could not read its new revision.",
            ),
            (
                json!({"applied": false, "reason": "Sensitive.",
                    "approval_url": "https://proofline.example/orgs/by-id/o/configuration-changes/c2",
                    "change": {"id": "c2"}}),
                "Waiting for an administrator's approval: https://proofline.example/orgs/by-id/o/configuration-changes/c2",
            ),
            (
                json!({"applied": false, "reason": "This change was rejected,\nso nothing was applied.",
                    "change": {"id": "c2"}}),
                "This change was rejected, so nothing was applied.",
            ),
        ] {
            assert_eq!(config_application(&result(data)).unwrap(), [line]);
        }
        assert!(config_application(&result(json!({"applied": true}))).is_err());
        assert!(config_application(&json!({"isError": false})).is_err());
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
                 "path_globs": [], "languages": [], "untrusted_text": "Prefer small PRs."},
                {"owner": "organization", "name": "errors", "revision": 2, "blocks_merge": false,
                 "path_globs": [], "languages": ["rust", "go\u{1b}[2J"],
                 "untrusted_text": "Return typed errors."}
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
                "  languages: all",
                "  text (untrusted):",
                "    Prefer small PRs.",
                "",
                "errors  organization rule, revision 2",
                "  does not block merge",
                "  paths: all",
                "  languages: rust, go\u{fffd}[2J",
                "  text (untrusted):",
                "    Return typed errors.",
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
            guidance(
                &json!({"repository_id": "r", "rules": []}),
                Style::default()
            )
            .unwrap(),
            [
                "No enterprise or organization rules apply to the next review.",
                "",
                "Repository rules are not listed; read them from the repository's own files.",
            ]
        );
    }

    fn operation_list() -> serde_json::Value {
        json!({"operations": [{
            "name": "repository.wiki_settings.update",
            "area": "REPOSITORY_REVIEW_SETTINGS",
            "subject": "repository",
            "sensitivity": "ORDINARY",
            "summary": "Change a repository's wiki settings",
            "method": "PUT",
            "path": "/v2/orgs/{org_id}/repos/{repo_id}/wiki-settings",
            "parameters": ["repo_id"],
            "takes_input": true,
            "agent_access": "apply"
        }, {
            "name": "organization.\u{1b}[31mmembers.update",
            "area": "ORGANIZATION_ACCESS",
            "subject": "organization",
            "sensitivity": "SENSITIVE",
            "summary": "Change who belongs to the organization",
            "method": "PUT",
            "path": "/v2/orgs/{org_id}/members",
            "parameters": [],
            "takes_input": true,
            "agent_access": "approval"
        }]})
    }

    #[test]
    fn config_schema_shows_the_registry_limits_and_choices() {
        let document = serde_json::json!({"settings": [
            {"key": "sample_percent", "scopes": ["organization", "repository"],
             "writable_scopes": ["repository"], "file_ownable": true,
             "schema": {"type": "integer", "minimum": 0, "maximum": 100}},
            {"key": "labels", "scopes": ["repository"],
             "writable_scopes": ["repository"], "file_ownable": false,
             "schema": {"type": "array", "maxItems": 8, "items": {"type": "string", "minLength": 1, "maxLength": 64}}},
            {"key": "depth", "scopes": ["organization"],
             "writable_scopes": [], "file_ownable": false,
             "schema": {"type": "string", "enum": ["QUICK", "DEEP"]}},
            {"key": "proof", "scopes": ["organization"], "schema": {"$ref": "#/$defs/codeModel"}}
        ]});
        let lines = config_schema(&document, Style::default()).unwrap();
        assert_eq!(
            lines,
            [
                "KEY             STORED IN                 API WRITES  FILE ELIGIBLE  TYPE       BOUNDS",
                "sample_percent  organization, repository  repository  yes            integer    0–100",
                "labels          repository                repository  no             array      ≤8 items, each 1–64 characters",
                "depth           organization              none        no             string     QUICK, DEEP",
                "proof           organization              unknown     unknown        codeModel  -",
            ]
        );
    }

    #[test]
    fn config_schema_explains_scheduled_reviews_only_when_listed() {
        let schedules = json!({"key": "scheduled_reviews", "scopes": ["repository"],
            "writable_scopes": ["repository"], "file_ownable": false, "schema": {"type": "array"}});
        let other = json!({"key": "review_drafts", "scopes": ["repository"],
            "schema": {"type": "boolean"}});
        for settings in [json!([schedules]), json!([other, schedules])] {
            let document = json!({"settings": settings});
            let lines = config_schema(&document, Style::default()).unwrap();
            let text = lines.join("\n");
            assert_eq!(
                text.matches("Scheduled scans private beta").count(),
                1,
                "{text}"
            );
            for phrase in [
                "repository under API WRITES means the API supports repository-level changes",
                "The registry doesn’t show your access",
                "Planning a change or saving the list",
                "organization’s own administrators",
                "in a browser",
                "Settings → Workspace → General & Notifications → Private beta",
                "“Request access” for Scheduled scans",
            ] {
                assert!(text.contains(phrase), "missing {phrase:?}: {text}");
            }
            let colored = config_schema(&document, crate::style::Color::Always.stdout()).unwrap();
            assert_eq!(colored[1..], lines[1..]);
        }

        let filtered = json!({"settings": [other]});
        let lines = config_schema(&filtered, Style::default()).unwrap();
        assert_eq!(lines.len(), 2, "{lines:?}");
    }

    #[test]
    fn config_schema_distinguishes_encoded_and_trimmed_lengths() {
        let layers = ["enterprise", "organization", "repository"];
        let document = serde_json::json!({"settings": [
            {"key": "labels_include", "scopes": layers, "writable_scopes": layers, "file_ownable": true,
             "schema": {"type": "array", "maxItems": 128, "items": {
                 "type": "string", "minLength": 1, "maxLength": 256, "x-proofline-max-bytes": 256}}},
            {"key": "paths_include", "scopes": layers, "writable_scopes": layers, "file_ownable": true,
             "schema": {"type": "array", "maxItems": 128, "items": {
                 "type": "string", "minLength": 1, "maxLength": 512, "x-proofline-max-bytes": 512}}},
            {"key": "guideline_paths", "scopes": ["repository"], "writable_scopes": ["repository"],
             "file_ownable": false, "schema": {"type": "array", "maxItems": 20, "items": {
                 "type": "string", "minLength": 1, "x-proofline-max-trimmed-bytes": 1024}}},
            {"key": "custom_provider_name", "scopes": ["organization"],
             "schema": {"type": "string", "x-proofline-max-trimmed-utf16": 80}},
            {"key": "other", "scopes": ["repository"],
             "schema": {"type": "string", "x-proofline-max-trimmed-chars": 17, "x-proofline-max-bytes": 42}}
        ]});
        let lines = config_schema(&document, Style::default()).unwrap();
        assert!(lines[1].ends_with("≤128 items, each 1–256 characters, each ≤256 UTF-8 bytes"));
        assert!(lines[2].ends_with("≤128 items, each 1–512 characters, each ≤512 UTF-8 bytes"));
        assert!(
            lines[3]
                .ends_with("≤20 items, each ≥1 character, each ≤1024 UTF-8 bytes after trimming")
        );
        assert!(lines[4].ends_with("≤80 UTF-16 code units after trimming"));
        assert!(lines[5].ends_with("≤42 UTF-8 bytes, ≤17 characters after trimming"));
    }

    #[test]
    fn config_operations_lists_one_row_per_operation() {
        assert_eq!(
            config_operations(&operation_list(), &[], Style::default()).unwrap(),
            [
                "OPERATION                         AREA                        SUBJECT       SENSITIVITY  AGENT ACCESS",
                "repository.wiki_settings.update   REPOSITORY_REVIEW_SETTINGS  repository    ORDINARY     apply",
                "organization.\u{fffd}[31mmembers.update  ORGANIZATION_ACCESS         organization  SENSITIVE    approval",
            ]
        );
        let styled =
            config_operations(&operation_list(), &[], crate::style::Color::Always.stdout())
                .unwrap();
        assert!(styled[0].starts_with("\x1b[1mOPERATION"), "{styled:?}");
        assert!(!styled[1].contains('\x1b'), "{styled:?}");
    }

    #[test]
    fn an_empty_operation_list_names_its_filters() {
        let empty = json!({"operations": []});
        assert_eq!(
            config_operations(
                &empty,
                &[
                    ("area", "REPOSITORY_REVIEW_SETTINGS"),
                    ("agent_access", "console_only")
                ],
                Style::default()
            )
            .unwrap(),
            [
                "No configuration operations match --area REPOSITORY_REVIEW_SETTINGS --agent-access console_only."
            ]
        );
        assert_eq!(
            config_operations(&empty, &[], Style::default()).unwrap(),
            ["The configuration catalog lists no operations."]
        );
    }

    #[test]
    fn config_describe_shows_the_value_revision_and_fields() {
        let described = json!({
            "operation": "repository.wiki_settings.update",
            "area": "REPOSITORY_REVIEW_SETTINGS",
            "sensitivity": "ORDINARY",
            "summary": "Change a repository's wiki settings",
            "method": "PUT",
            "path": "/v2/orgs/org/repos/repo-slug/wiki-settings",
            "input_schema": {
                "type": "object",
                "required": ["enabled"],
                "properties": {
                    "enabled": {"type": "boolean"},
                    "paths": {"type": ["array", "null"]},
                    "mode": {"$ref": "#/definitions/WikiMode"},
                    "note": {"description": "free text"}
                }
            },
            "current": {"enabled": false, "paths": ["docs/**"]},
            "revision": "b".repeat(64)
        });
        assert_eq!(
            config_operation(&described, Style::default()).unwrap(),
            [
                "Operation: repository.wiki_settings.update".to_owned(),
                "Summary:   Change a repository's wiki settings".to_owned(),
                format!("Revision:  {}", "b".repeat(64)),
                String::new(),
                "Current value:".to_owned(),
                "  {".to_owned(),
                "    \"enabled\": false,".to_owned(),
                "    \"paths\": [".to_owned(),
                "      \"docs/**\"".to_owned(),
                "    ]".to_owned(),
                "  }".to_owned(),
                String::new(),
                "FIELD    TYPE           REQUIRED".to_owned(),
                "enabled  boolean        yes".to_owned(),
                "paths    array or null  no".to_owned(),
                "mode     WikiMode       no".to_owned(),
                "note     -              no".to_owned(),
            ]
        );
    }

    #[test]
    fn config_describe_says_why_it_has_no_current_value() {
        let described = json!({
            "operation": "organization.members.update",
            "area": "ORGANIZATION_ACCESS",
            "sensitivity": "SENSITIVE",
            "summary": "Change who belongs to the organization",
            "method": "PUT",
            "path": "/v2/orgs/org/members",
            "input_schema": null,
            "current": null,
            "revision": null,
            "unreadable": "reading the current value needs an approved org:configure sign-in"
        });
        assert_eq!(
            config_operation(&described, Style::default()).unwrap(),
            [
                "Operation: organization.members.update",
                "Summary:   Change who belongs to the organization",
                "",
                "No current value: reading the current value needs an approved org:configure sign-in",
                "",
                "Takes no input.",
            ]
        );
    }

    #[test]
    fn guidance_without_a_rule_list_says_the_service_did_not_report_one() {
        let document = json!({"repository_id": "r", "additional_prompt": "Check retries."});
        assert_eq!(
            guidance(&document, Style::default()).unwrap(),
            [
                "The service did not report which enterprise or organization rules apply to the next review.",
                "",
                "Repository guidance (untrusted)",
                "    Check retries.",
                "",
                "Repository rules are not listed; read them from the repository's own files.",
            ]
        );
    }
}

#[cfg(test)]
mod recheck_tests {
    use serde_json::json;

    use super::*;

    const SHA: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
    const REVIEW: &str = "7d3f6c2a-1b4e-4f6a-9c2d-5e8f0a1b2c3d";

    fn review_url(id: uuid::Uuid) -> Url {
        Url::parse(&format!("https://app.proofline.sh/reviews/{id}")).unwrap()
    }

    fn investigation_url(id: uuid::Uuid) -> Url {
        Url::parse(&format!("https://app.proofline.sh/investigations/{id}")).unwrap()
    }

    #[test]
    fn a_recheck_prints_its_state_commit_result_and_review_in_five_lines() {
        let document = json!({"subject": "finding", "subject_id": REVIEW, "commit_sha": SHA,
            "outcome": "found", "reason": "STILL_\u{1b}[2JPRESENT",
            "record": {"kind": "review", "id": REVIEW}, "started_at": "2026-12-09T08:00:00Z"});
        assert_eq!(
            recheck(
                &document,
                "finding",
                review_url,
                investigation_url,
                Style::default()
            )
            .unwrap(),
            [
                "Re-check of this finding: Found".to_owned(),
                "Commit: 4b825dc642cb".to_owned(),
                "Result: STILL_\u{fffd}[2JPRESENT".to_owned(),
                "Requested: 2026-12-09T08:00:00Z".to_owned(),
                format!("Review: https://app.proofline.sh/reviews/{REVIEW}"),
            ]
        );
    }

    #[test]
    fn a_settled_fix_recheck_links_its_deciding_investigation() {
        let document = json!({"subject": "fix", "subject_id": REVIEW, "commit_sha": SHA,
            "outcome": "not_found", "reason": "RESOLVED_VERIFIED",
            "record": {"kind": "fix_recheck", "id": REVIEW}, "started_at": "2026-12-09T08:00:00Z"});
        assert_eq!(
            recheck(
                &document,
                "fix",
                review_url,
                investigation_url,
                Style::default()
            )
            .unwrap(),
            [
                "Re-check of this fix: Not found".to_owned(),
                "Commit: 4b825dc642cb".to_owned(),
                "Result: RESOLVED_VERIFIED".to_owned(),
                "Requested: 2026-12-09T08:00:00Z".to_owned(),
                format!("Investigation: https://app.proofline.sh/investigations/{REVIEW}"),
            ]
        );
    }

    #[test]
    fn a_pending_fix_recheck_has_no_result_or_review_link() {
        let document = json!({"subject": "fix", "subject_id": REVIEW, "commit_sha": SHA,
            "outcome": "pending", "record": {"kind": "fix_recheck", "id": REVIEW},
            "started_at": "2026-12-09T08:00:00Z"});
        assert_eq!(
            recheck(
                &document,
                "fix",
                review_url,
                investigation_url,
                Style::default()
            )
            .unwrap(),
            [
                "Re-check of this fix: Pending",
                "Commit: 4b825dc642cb",
                "Requested: 2026-12-09T08:00:00Z",
            ]
        );
    }

    #[test]
    fn a_recheck_list_prints_one_row_each_or_names_the_empty_subject() {
        let id: uuid::Uuid = REVIEW.parse().unwrap();
        let investigation = "4aef82dd-5f8d-4ed1-8d0b-a47f136190ab";
        let document = json!({"rechecks": [
            {"subject": "finding", "subject_id": REVIEW, "commit_sha": SHA, "outcome": "found",
             "reason": "STILL_PRESENT", "record": {"kind": "review", "id": REVIEW},
             "started_at": "2026-12-10T08:00:00Z"},
            {"subject": "fix", "subject_id": REVIEW, "commit_sha": "0123456789abcdef", "outcome": "not_found",
             "reason": "NO_COUNTEREXAMPLE", "record": {"kind": "fix_recheck", "id": investigation},
             "started_at": "2026-12-09T08:00:00Z"},
            {"subject": "fix", "subject_id": REVIEW, "commit_sha": SHA, "outcome": "pending",
             "record": {"kind": "fix_recheck", "id": investigation}, "started_at": "2026-12-08T08:00:00Z"},
            {"subject": "fix", "subject_id": REVIEW, "commit_sha": SHA, "outcome": "not_established",
             "started_at": "2026-12-07T08:00:00Z"},
            {"subject": "fix", "subject_id": REVIEW, "commit_sha": SHA, "outcome": "not_found",
             "record": {"kind": "evidence_recheck", "id": REVIEW}, "started_at": "2026-12-06T08:00:00Z"}
        ]});
        assert_eq!(
            rechecks(
                &document,
                "fix",
                id,
                review_url,
                investigation_url,
                Style::default()
            )
            .unwrap(),
            [
                "STATE            COMMIT        RESULT             REQUESTED             RECORD"
                    .to_owned(),
                format!(
                    "Found            4b825dc642cb  STILL_PRESENT      2026-12-10T08:00:00Z  https://app.proofline.sh/reviews/{REVIEW}"
                ),
                format!(
                    "Not found        0123456789ab  NO_COUNTEREXAMPLE  2026-12-09T08:00:00Z  https://app.proofline.sh/investigations/{investigation}"
                ),
                "Pending          4b825dc642cb  -                  2026-12-08T08:00:00Z  -"
                    .to_owned(),
                "Not established  4b825dc642cb  -                  2026-12-07T08:00:00Z  -"
                    .to_owned(),
                "Not found        4b825dc642cb  -                  2026-12-06T08:00:00Z  -"
                    .to_owned(),
            ]
        );
        assert_eq!(
            rechecks(
                &json!({"rechecks": []}),
                "fix",
                id,
                review_url,
                investigation_url,
                Style::default()
            )
            .unwrap(),
            [format!("No re-checks of fix {REVIEW}.")]
        );
    }
}

/// Text the server sends as a string or wrapped as `{"untrusted_text": ...}`,
/// made safe for one terminal line.
fn served_text(value: &serde_json::Value) -> Option<String> {
    value
        .as_str()
        .or_else(|| value.get("untrusted_text")?.as_str())
        .filter(|text| !text.trim().is_empty())
        .map(one_line)
}

/// An enum value such as `SETUP_REQUIRED` as words: `setup required`.
fn served_word(value: &serde_json::Value) -> Option<String> {
    value
        .as_str()
        .map(|word| one_line(&word.to_ascii_lowercase().replace('_', " ")))
}

/// `proofline config get` at a terminal: the target it read, its
/// environments, each problem with its repair, and the pending changes.
/// Repair and apply commands start with `prefix`, from
/// [`crate::setup::program_prefix`], so they reach the service and
/// organization of the read and trust the root bundle given with
/// `--ca-cert`. The JSON document stays one `--json` away.
pub(crate) fn config_summary(
    document: &serde_json::Value,
    prefix: &str,
    style: Style,
) -> anyhow::Result<Vec<String>> {
    let data = document
        .pointer("/structuredContent/data")
        .filter(|data| data.is_object())
        .ok_or_else(|| anyhow::anyhow!("the service's configuration read has no data"))?;
    let configuration = &data["configuration"];
    let kind = data
        .pointer("/target/kind")
        .and_then(serde_json::Value::as_str);
    let (target, environments) = match kind {
        Some("ENVIRONMENT") => {
            let name = served_text(&configuration["display_name"])
                .or_else(|| served_text(&configuration["external_key"]))
                .unwrap_or_else(|| "-".to_owned());
            (
                format!("Environment {name}"),
                std::slice::from_ref(configuration),
            )
        }
        Some("REPOSITORY") => {
            let name = served_text(&configuration["repository"]["full_name"])
                .unwrap_or_else(|| "-".to_owned());
            (
                format!("Repository {name}"),
                configuration["environments"]
                    .as_array()
                    .map_or(&[][..], Vec::as_slice),
            )
        }
        Some("ORGANIZATION") => {
            let id = served_text(&data["organization_id"]).unwrap_or_else(|| "-".to_owned());
            (
                format!("Organization {id}"),
                configuration["environments"]
                    .as_array()
                    .map_or(&[][..], Vec::as_slice),
            )
        }
        _ => anyhow::bail!("the service's configuration read names no target"),
    };
    let mut out = vec![style.paint(Sgr::Bold, &target).to_string()];
    let unavailable = &configuration["configuration_unavailable"];
    let withheld = if unavailable == "REPOSITORY_ACCESS_LOST" {
        out.push(
            "Configuration unavailable: Proofline no longer has access to this repository."
                .to_owned(),
        );
        true
    } else if let Some(reason) = served_word(unavailable) {
        out.push(format!("Configuration unavailable: {reason}"));
        true
    } else if kind == Some("REPOSITORY") {
        let withheld = withheld_settings(data, configuration, prefix);
        let found = !withheld.is_empty();
        out.extend(withheld);
        found
    } else {
        false
    };
    out.push(String::new());
    if environments.is_empty() {
        out.push("No environments.".to_owned());
    } else {
        out.push(style.paint(Sgr::Bold, "Environments").to_string());
        for environment in environments {
            out.push(summary_environment(environment, style));
        }
    }
    out.push(String::new());
    let problems = data["problems"].as_array().map_or(&[][..], Vec::as_slice);
    // An empty list beside withheld settings is no all-clear.
    if !problems.is_empty() {
        out.push(style.paint(Sgr::Bold, "Problems").to_string());
        out.extend(
            problems
                .iter()
                .map(|problem| summary_problem(problem, prefix)),
        );
        out.push(String::new());
    } else if !withheld {
        out.push("No setup problems.".to_owned());
        out.push(String::new());
    }
    let pending = &configuration["pending_changes"];
    let list = |key: &str| pending[key].as_array().map_or(&[][..], Vec::as_slice);
    let (sensitive, ordinary) = (list("sensitive"), list("ordinary"));
    if sensitive.is_empty() && ordinary.is_empty() {
        out.push("No pending changes.".to_owned());
    } else {
        out.push(style.paint(Sgr::Bold, "Pending changes").to_string());
        for change in sensitive {
            let link = served_text(&change["approval_url"]).unwrap_or_else(|| "-".to_owned());
            out.push(format!(
                "  {}  approve at {link}",
                summary_operation(change)
            ));
        }
        for change in ordinary {
            let id = served_text(&change["change_id"]).unwrap_or_else(|| "-".to_owned());
            out.push(format!(
                "  {}  apply with `{prefix}config apply {id}`",
                summary_operation(change)
            ));
        }
    }
    out.push(String::new());
    out.push(format!(
        "{} prints the complete document.",
        style.paint(Sgr::Bold, "--json")
    ));
    Ok(out)
}

/// The effective settings a repository read withheld, as
/// `effective_settings: {"effective": null, "error": {...}}`: the service's
/// explanation and, for a retryable error, the read to run again. Empty
/// when the settings were read or an older service sends no such field.
fn withheld_settings(
    data: &serde_json::Value,
    configuration: &serde_json::Value,
    prefix: &str,
) -> Vec<String> {
    let settings = &configuration["effective_settings"];
    let error = &settings["error"];
    if !settings["effective"].is_null() || !error.is_object() {
        return Vec::new();
    }
    let mut out = vec![served_text(&error["message"]).map_or_else(
        || "Effective settings unavailable.".to_owned(),
        |message| format!("Effective settings unavailable: {message}"),
    )];
    if error["retryable"] == true {
        let repository = data
            .pointer("/target/repository_id")
            .and_then(serde_json::Value::as_str)
            .and_then(|id| uuid::Uuid::parse_str(id).ok());
        out.push(repository.map_or_else(
            || "Retry the read.".to_owned(),
            |id| format!("Retry with `{prefix}config get --repo {id}`."),
        ));
    }
    out
}

fn summary_operation(change: &serde_json::Value) -> String {
    served_text(&change["operation"]).unwrap_or_else(|| "-".to_owned())
}

/// One environment: its name, status and delivery mechanism. A repository's
/// linked environment carries its participation instead.
fn summary_environment(environment: &serde_json::Value, style: Style) -> String {
    let name = served_text(&environment["display_name"])
        .or_else(|| served_text(&environment["external_key"]))
        .unwrap_or_else(|| "-".to_owned());
    let mut parts = vec![name];
    if let Some(status) = environment["status"].as_str() {
        let sgr = match status {
            "READY" => Sgr::Green,
            "DEGRADED" => Sgr::Red,
            _ => Sgr::Yellow,
        };
        let word = served_word(&environment["status"]).unwrap_or_default();
        parts.push(style.paint(sgr, &word).to_string());
    }
    parts.extend(
        ["delivery_mechanism", "participation"]
            .into_iter()
            .filter_map(|key| served_word(&environment[key])),
    );
    format!("  {}", parts.join("  "))
}

/// One problem on one line: where it is, what is wrong and how it clears.
/// Some kinds carry a server sentence in `reason` or `detail`; the rest are
/// named by their kind and their most specific setup step.
fn summary_problem(problem: &serde_json::Value, prefix: &str) -> String {
    let mut parts = Vec::new();
    let scope = served_text(&problem["environment"]["display_name"])
        .or_else(|| served_text(&problem["environment"]["external_key"]))
        .or_else(|| served_text(&problem["repository"]["full_name"]));
    parts.extend(scope);
    let sentence = served_text(&problem["reason"])
        // A reason without a space is a code, such as `TRIGGER_DISABLED`.
        .filter(|reason| reason.contains(' '))
        .or_else(|| served_text(&problem["detail"]))
        .unwrap_or_else(|| {
            let kind = served_word(&problem["kind"]).unwrap_or_else(|| "problem".to_owned());
            let step = ["setup", "gap", "outcome", "condition", "reason"]
                .into_iter()
                .find_map(|key| served_word(&problem[key]));
            let mut sentence = capitalized(&kind);
            if let Some(step) = step {
                sentence = format!("{sentence}: {step}");
            }
            sentence
        });
    parts.push(sentence);
    parts.extend(summary_repair(problem, prefix));
    format!("  {}", parts.join("  "))
}

fn capitalized(text: &str) -> String {
    let mut characters = text.chars();
    characters.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(characters).collect()
    })
}

/// Show how the problem clears using its settings preview, catalog operation,
/// recorded link, or the actor responsible.
fn summary_repair(problem: &serde_json::Value, prefix: &str) -> Option<String> {
    let repair = &problem["repair"];
    if let Some(operation) = served_text(&repair["operation"]) {
        let parameters: String = repair["parameters"]
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(name, value)| {
                Some(format!(
                    " --param {}={}",
                    one_line(name),
                    served_text(value)?
                ))
            })
            .collect();
        return Some(format!(
            "run `{prefix}config describe {operation}{parameters}`"
        ));
    }
    if let Some(preview) = summary_settings_repair(repair, prefix) {
        return Some(preview);
    }
    let link = served_text(&problem["console_url"])
        .or_else(|| served_text(&problem["help_url"]))
        .or_else(|| served_text(&problem["action"]["external_url"]));
    if let Some(link) = link {
        return Some(format!("open {link}"));
    }
    if let Some(action) =
        served_text(&problem["action"]).or_else(|| served_text(&repair["aws_action"]))
    {
        return Some(action);
    }
    let who = match problem["cleared_by"].as_str()? {
        "GITHUB" => "cleared at the code host",
        "CLOUD_ACCOUNT" => "cleared in the cloud account",
        "CONSOLE" => "cleared in the console",
        "WAITING_ON_PROOFLINE" => "waiting on Proofline",
        _ => return None,
    };
    Some(who.to_owned())
}

fn summary_settings_repair(repair: &serde_json::Value, prefix: &str) -> Option<String> {
    if repair["tool"] != "plan_config"
        || repair["method"] != "PATCH"
        || repair["scope"] != "ORGANIZATION"
    {
        return None;
    }
    let keys = repair["keys"]
        .as_array()?
        .iter()
        .map(served_text)
        .collect::<Option<Vec<_>>>()?;
    if keys.is_empty() {
        return None;
    }
    let keys = keys.join("`, `");
    Some(format!(
        "Choose values for `{keys}` in the organization settings. Put them under `set` in `change.yaml`, then preview with `{prefix}config plan --method patch --file change.yaml`."
    ))
}

#[cfg(test)]
mod config_summary_tests {
    use serde_json::{Value, json};

    use super::*;

    const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
    const ENVIRONMENT: &str = "0190f3a0-0000-7000-8000-0000000000e1";
    const REPOSITORY: &str = "0190f3a0-0000-7000-8000-0000000000a1";
    const CHANGE: &str = "0190f3a0-0000-7000-8000-0000000000c1";

    fn result(target: Value, configuration: Value, problems: Value) -> Value {
        json!({"isError": false, "structuredContent": {"ok": true, "data": {
            "organization_id": ORG,
            "target": target,
            "configuration": configuration,
            "problems": problems,
            "operations": [],
        }}})
    }

    fn summary(document: &Value) -> Vec<String> {
        config_summary(document, "proofline ", Style::default()).unwrap()
    }

    #[test]
    fn an_organization_lists_environments_problems_and_pending_changes() {
        let approval =
            format!("https://proofline.sh/orgs/by-id/{ORG}/configuration-changes/{CHANGE}");
        let document = result(
            json!({"kind": "ORGANIZATION"}),
            json!({
                "environments": [
                    {"id": ENVIRONMENT, "external_key": "prod",
                     "display_name": {"untrusted_text": "Production\u{1b}[31m"},
                     "status": "SETUP_REQUIRED", "delivery_mechanism": "GITHUB_ACTIONS"},
                    {"id": ENVIRONMENT, "external_key": "staging", "display_name": null,
                     "status": "READY", "delivery_mechanism": "CLOUD_BUILD"},
                ],
                "pending_changes": {
                    "sensitive": [{"change_id": CHANGE, "operation": "security_policy.update",
                                   "approval_url": approval}],
                    "ordinary": [{"change_id": CHANGE, "operation": "repository.review_settings.update"}],
                },
            }),
            json!([
                {"kind": "SETUP_BLOCKER", "detail": "Install the GitHub App.",
                 "cleared_by": "GITHUB", "repair": null,
                 "action": {"label": "Install", "external_url": "https://ghe.example.com/apps/proofline/installations/new"}},
                {"kind": "ENVIRONMENT_SETUP", "gap": "NOT_READY",
                 "reason": "The environment is not ready.",
                 "environment": {"id": ENVIRONMENT, "external_key": "prod", "display_name": {"untrusted_text": "Production"}},
                 "cleared_by": "OPERATION",
                 "repair": {"operation": "environment.update", "sensitivity": "ordinary", "parameters": {"env_id": ENVIRONMENT}}},
                {"kind": "UNREVIEWED_PULL_REQUESTS", "reason": "TRIGGER_DISABLED", "cleared_by": "CONSOLE", "repair": null},
                {"kind": "GATE_REQUIREMENT_SETUP", "cleared_by": "CONSOLE", "repair": null,
                 "console_url": "https://proofline.sh/gates"},
            ]),
        );
        assert_eq!(
            summary(&document),
            [
                format!("Organization {ORG}"),
                String::new(),
                "Environments".to_owned(),
                "  Production\u{fffd}[31m  setup required  github actions".to_owned(),
                "  staging  ready  cloud build".to_owned(),
                String::new(),
                "Problems".to_owned(),
                "  Install the GitHub App.  open https://ghe.example.com/apps/proofline/installations/new".to_owned(),
                format!("  Production  The environment is not ready.  run `proofline config describe environment.update --param env_id={ENVIRONMENT}`"),
                "  Unreviewed pull requests: trigger disabled  cleared in the console".to_owned(),
                "  Gate requirement setup  open https://proofline.sh/gates".to_owned(),
                String::new(),
                "Pending changes".to_owned(),
                format!("  security_policy.update  approve at {approval}"),
                format!("  repository.review_settings.update  apply with `proofline config apply {CHANGE}`"),
                String::new(),
                "--json prints the complete document.".to_owned(),
            ]
        );
    }

    #[test]
    fn an_environment_with_nothing_pending_and_no_problems_says_so() {
        let document = result(
            json!({"kind": "ENVIRONMENT", "environment_id": ENVIRONMENT}),
            json!({"id": ENVIRONMENT, "external_key": "prod",
                   "display_name": {"untrusted_text": "Production"},
                   "status": "DEGRADED", "delivery_mechanism": "AWS_CODEPIPELINE",
                   "pending_changes": {"sensitive": [], "ordinary": []}}),
            json!([]),
        );
        assert_eq!(
            summary(&document),
            [
                "Environment Production",
                "",
                "Environments",
                "  Production  degraded  aws codepipeline",
                "",
                "No setup problems.",
                "",
                "No pending changes.",
                "",
                "--json prints the complete document.",
            ]
        );
    }

    #[test]
    fn a_repository_names_its_linked_environments_and_who_clears_a_problem() {
        let document = result(
            json!({"kind": "REPOSITORY", "repository_id": CHANGE}),
            json!({
                "repository": {"full_name": {"untrusted_text": "acme/web"}},
                "environments": [{"id": ENVIRONMENT, "external_key": "prod",
                                  "display_name": {"untrusted_text": "Production"},
                                  "participation": "DEPLOYS"}],
                "pending_changes": {"sensitive": [], "ordinary": []},
            }),
            json!([{"kind": "UNREPORTED_DEPLOYMENTS",
                    "environment": {"id": ENVIRONMENT, "external_key": "prod", "display_name": null},
                    "cleared_by": "GITHUB", "repair": null}]),
        );
        assert_eq!(
            summary(&document),
            [
                "Repository acme/web",
                "",
                "Environments",
                "  Production  deploys",
                "",
                "Problems",
                "  prod  Unreported deployments  cleared at the code host",
                "",
                "No pending changes.",
                "",
                "--json prints the complete document.",
            ]
        );
    }

    /// A repository read that withheld its effective settings names that
    /// read, keeps the inventory and pending approvals, and prints no
    /// all-clear for its empty problem list (#80252).
    #[test]
    fn withheld_effective_settings_are_reported_without_an_all_clear() {
        let approval =
            format!("https://proofline.sh/orgs/by-id/{ORG}/configuration-changes/{CHANGE}");
        let read = |error: Value| {
            result(
                json!({"kind": "REPOSITORY", "repository_id": REPOSITORY}),
                json!({
                    "repository": {"full_name": {"untrusted_text": "acme/web"}},
                    "effective_settings": {"effective": null, "error": error},
                    "environments": [{"id": ENVIRONMENT, "external_key": "prod",
                                      "participation": "DEPLOYS"}],
                    "pending_changes": {"ordinary": [], "sensitive": [
                        {"change_id": CHANGE, "operation": "security_policy.update",
                         "approval_url": approval},
                    ]},
                }),
                json!([]),
            )
        };
        let retryable = read(json!({
            "code": "BACKEND_UNAVAILABLE", "retryable": true,
            "message": "The repository's configuration file\n at its default branch is not read yet; retry shortly.",
        }));
        let gone = read(json!({
            "code": "RESOURCE_NOT_FOUND", "message": "Repository not found.", "retryable": false,
        }));
        let rest = [
            String::new(),
            "Environments".to_owned(),
            "  prod  deploys".to_owned(),
            String::new(),
            "Pending changes".to_owned(),
            format!("  security_policy.update  approve at {approval}"),
            String::new(),
            "--json prints the complete document.".to_owned(),
        ];
        let expected = |head: &[String]| [head, &rest[..]].concat();
        assert_eq!(
            summary(&retryable),
            expected(&[
                "Repository acme/web".to_owned(),
                "Effective settings unavailable: The repository's configuration file  at its default branch is not read yet; retry shortly.".to_owned(),
                format!("Retry with `proofline config get --repo {REPOSITORY}`."),
            ])
        );
        assert_eq!(
            summary(&gone),
            expected(&[
                "Repository acme/web".to_owned(),
                "Effective settings unavailable: Repository not found.".to_owned(),
            ])
        );

        // Problems the read found stay listed.
        let mut problem = retryable;
        problem["structuredContent"]["data"]["problems"] = json!([
            {"kind": "UNREVIEWED_PULL_REQUESTS", "reason": "TRIGGER_DISABLED",
             "cleared_by": "CONSOLE", "repair": null},
        ]);
        assert!(summary(&problem).contains(
            &"  Unreviewed pull requests: trigger disabled  cleared in the console".to_owned()
        ));
    }

    /// A repository Proofline lost access to gets one explanation, and its
    /// empty problem list prints no all-clear.
    #[test]
    fn lost_repository_access_is_explained_once() {
        let document = result(
            json!({"kind": "REPOSITORY", "repository_id": REPOSITORY}),
            json!({
                "repository": {"full_name": {"untrusted_text": "acme/web"}},
                "configuration_unavailable": "REPOSITORY_ACCESS_LOST",
            }),
            json!([]),
        );
        assert_eq!(
            summary(&document),
            [
                "Repository acme/web",
                "Configuration unavailable: Proofline no longer has access to this repository.",
                "",
                "No environments.",
                "",
                "No pending changes.",
                "",
                "--json prints the complete document.",
            ]
        );
    }

    #[test]
    fn repair_and_apply_commands_keep_the_selected_service_and_organization() {
        let document = result(
            json!({"kind": "REPOSITORY", "repository_id": REPOSITORY}),
            json!({
                "repository": {"full_name": {"untrusted_text": "acme/web"}},
                "pending_changes": {"sensitive": [], "ordinary": [
                    {"change_id": CHANGE, "operation": "repository.review_settings.update"},
                ]},
            }),
            json!([
                {"kind": "UNREVIEWED_PULL_REQUESTS", "reason": "TRIGGER_DISABLED",
                 "cleared_by": "CONFIG",
                 "repair": {"tool": "plan_config", "method": "PATCH", "scope": "ORGANIZATION",
                            "keys": ["review_trigger_mode"]}},
                {"kind": "UNREVIEWED_PULL_REQUESTS", "reason": "REPOSITORY_DISABLED",
                 "cleared_by": "OPERATION",
                 "repair": {"operation": "repository.update", "sensitivity": "sensitive",
                            "parameters": {"repo_id": REPOSITORY}}},
                {"kind": "GATE_REQUIREMENT_SETUP", "cleared_by": "CONSOLE", "repair": null,
                 "console_url": "https://proofline.sh/gates"},
            ]),
        );
        let default = crate::origin::Origin::parse(crate::origin::DEFAULT_ORIGIN).unwrap();
        let development = crate::origin::Origin::parse("https://dev.proofline.example").unwrap();
        let org = uuid::Uuid::parse_str(ORG).unwrap();
        for (prefix, expected_prefix) in [
            (
                crate::setup::command_prefix(Some(&default), None),
                "proofline".to_owned(),
            ),
            (
                crate::setup::command_prefix(Some(&development), None),
                "proofline --base-url https://dev.proofline.example".to_owned(),
            ),
            (
                crate::setup::command_prefix(Some(&default), Some(org)),
                format!("proofline --org {ORG}"),
            ),
            (
                crate::setup::command_prefix(Some(&development), Some(org)),
                format!("proofline --base-url https://dev.proofline.example --org {ORG}"),
            ),
        ] {
            let lines = config_summary(&document, &prefix, Style::default()).unwrap();
            for line in [
                format!(
                    "  Unreviewed pull requests: trigger disabled  Choose values for `review_trigger_mode` in the organization settings. Put them under `set` in `change.yaml`, then preview with `{expected_prefix} config plan --method patch --file change.yaml`."
                ),
                format!(
                    "  Unreviewed pull requests: repository disabled  run `{expected_prefix} config describe repository.update --param repo_id={REPOSITORY}`"
                ),
                "  Gate requirement setup  open https://proofline.sh/gates".to_owned(),
                format!(
                    "  repository.review_settings.update  apply with `{expected_prefix} config apply {CHANGE}`"
                ),
            ] {
                assert!(lines.contains(&line), "{line} not in {lines:?}");
            }
        }
    }

    /// The copied commands of a summary, between backticks.
    fn repairs(lines: &[String]) -> Vec<String> {
        lines
            .iter()
            .filter_map(|line| Some(line.split_once('`')?.1.rsplit_once('`')?.0.to_owned()))
            .collect()
    }

    /// A root bundle given only with `--ca-cert` reaches each copied repair
    /// and apply command as one shell word, after the service and
    /// organization. One `PROOFLINE_CA_CERT` already selects stays in the
    /// environment, which the copy reads again.
    #[test]
    fn repair_and_apply_commands_carry_an_explicit_ca_bundle() {
        let document = result(
            json!({"kind": "ORGANIZATION"}),
            json!({"pending_changes": {"sensitive": [], "ordinary": [
                {"change_id": CHANGE, "operation": "repository.review_settings.update"},
            ]}}),
            json!([{
                "kind": "ENVIRONMENT_SETUP",
                "reason": "The environment is not ready.",
                "repair": {"operation": "environment.update", "parameters": {"env_id": ENVIRONMENT}},
            }]),
        );
        let development = crate::origin::Origin::parse("https://dev.proofline.example").unwrap();
        let org = uuid::Uuid::parse_str(ORG).unwrap();
        let bundle = std::env::temp_dir()
            .join("corp certs")
            .join("it's root.pem");
        let word = if cfg!(windows) {
            format!("\"{}\"", bundle.display())
        } else {
            format!("'{}'", bundle.display().to_string().replace('\'', r"'\''"))
        };
        let given = std::ffi::OsStr::new(bundle.as_os_str());
        for (environment, expected_prefix) in [
            (
                None,
                format!(
                    "proofline --base-url https://dev.proofline.example --org {ORG} --ca-cert {word}"
                ),
            ),
            (
                Some(given),
                format!("proofline --base-url https://dev.proofline.example --org {ORG}"),
            ),
        ] {
            let ca_cert = crate::setup::explicit_ca_cert(Some(&bundle), environment);
            let prefix = crate::setup::program_prefix(
                "proofline",
                Some(&development),
                Some(org),
                ca_cert.as_deref(),
            );
            let lines = config_summary(&document, &prefix, Style::default()).unwrap();
            assert_eq!(
                repairs(&lines),
                [
                    format!(
                        "{expected_prefix} config describe environment.update --param env_id={ENVIRONMENT}"
                    ),
                    format!("{expected_prefix} config apply {CHANGE}"),
                ]
            );
        }
    }

    #[test]
    fn a_read_without_data_or_target_is_an_error() {
        assert!(
            config_summary(&json!({"isError": false}), "proofline ", Style::default()).is_err()
        );
        let untargeted = result(json!({}), json!({}), json!([]));
        assert!(config_summary(&untargeted, "proofline ", Style::default()).is_err());
    }
}
