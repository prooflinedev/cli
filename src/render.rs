//! The text form of a review. An incomplete assessment prints its gap and
//! never "no findings": unknown is not safe.

use std::cmp::Reverse;

use url::Url;

use crate::model::{
    Assessment, CodeAssessment, DeepReviewEscalation, Finding, LocalReverification,
    PullRequestMergeGate, ReviewDetail, ReviewDiffStats, StoredCheck, Walkthrough, WalkthroughFile,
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
    if let Some(stats) = &review.diff_stats {
        out.push(diff_stats_line(stats));
    }
    if let Some(gate) = &review.merge_gate {
        out.push(merge_gate_line(gate));
    }
    if let Some(escalation) = &review.deep_review_escalation
        && escalation.status != "NOT_SELECTED"
    {
        out.push(escalation_line(escalation));
    }
    if let Some(causes) = &review.incomplete_causes
        && !causes.is_empty()
    {
        let joined = causes
            .iter()
            .map(|cause| one_line(cause))
            .collect::<Vec<_>>()
            .join(", ");
        out.push(format!("Incomplete causes: {joined}"));
    }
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

fn diff_stats_line(stats: &ReviewDiffStats) -> String {
    format!("Diff: +{} -{}", stats.additions, stats.deletions)
}

fn merge_gate_line(gate: &PullRequestMergeGate) -> String {
    let reason = gate
        .reason_code
        .as_deref()
        .map_or_else(String::new, |code| format!(", reason {}", one_line(code)));
    let bypass = match (&gate.bypassed_at, &gate.merged_by_login) {
        (Some(_), Some(login)) => format!(", bypassed by {}", one_line(login)),
        (Some(_), None) => ", bypassed".to_owned(),
        _ => String::new(),
    };
    format!(
        "Merge gate: {} (policy {}, blocks on {}{reason}{bypass})",
        one_line(&gate.status),
        one_line(&gate.policy_version),
        one_line(&gate.blocking_severity),
    )
}

fn escalation_line(escalation: &DeepReviewEscalation) -> String {
    format!(
        "Deep review: {} ({})",
        one_line(&escalation.status),
        one_line(&escalation.reason)
    )
}

/// Renders a review's reading-order file walkthrough as terminal-safe text.
pub fn walkthrough(review: &ReviewDetail, walkthrough: &Walkthrough, url: &Url) -> String {
    let subject = match (&review.repository_full_name, review.pull_request_number) {
        (Some(repository), Some(number)) => format!("{} #{number}", one_line(repository)),
        (Some(repository), None) => one_line(repository),
        _ => one_line(&review.kind),
    };
    let head_short = one_line(
        walkthrough
            .head_sha
            .get(..12)
            .unwrap_or(&walkthrough.head_sha),
    );
    let mut out = vec![format!("{subject} at {head_short}"), url.to_string()];
    if let Some(stats) = &review.diff_stats {
        out.push(diff_stats_line(stats));
    }
    let total_files: usize = walkthrough
        .groups
        .iter()
        .map(|group| group.files.len())
        .sum();
    let skipped_files: usize = walkthrough
        .groups
        .iter()
        .flat_map(|group| &group.files)
        .filter(|file| file.skip_class.is_some())
        .count();
    let evaluated_files = total_files.saturating_sub(skipped_files);
    out.push(format!(
        "Walkthrough ({} groups, {total_files} files: {evaluated_files} evaluated, {skipped_files} skipped):",
        walkthrough.groups.len()
    ));

    for group in &walkthrough.groups {
        out.push(String::new());
        out.push(format!(
            "[{}] {}",
            one_line(&group.kind),
            one_line(&group.title)
        ));
        if let Some(description) = &group.description {
            out.push(format!("  {}", one_line(description)));
        }
        for file in &group.files {
            walkthrough_file(&mut out, file);
        }
    }
    out.push(String::new());
    out.join("\n")
}

fn walkthrough_file(out: &mut Vec<String>, file: &WalkthroughFile) {
    let path = file.previous_path.as_deref().map_or_else(
        || one_line(&file.path),
        |previous| format!("{} -> {}", one_line(previous), one_line(&file.path)),
    );
    let qualifier = match (&file.skip_class, &file.depth) {
        (Some(skip), _) => format!("  [skipped: {}]", one_line(skip)),
        (None, Some(depth)) => format!("  [{}]", one_line(depth)),
        (None, None) => String::new(),
    };
    out.push(format!(
        "  {:<8} {path} (+{}/-{}){qualifier}",
        one_line(&file.change),
        file.additions,
        file.deletions,
    ));
    out.push(format!("           {}", one_line(&file.line)));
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
            run_progress: None,
            provider_wait: None,
            diff_stats: None,
            merge_gate: None,
            deep_review_escalation: None,
            incomplete_causes: None,
            walkthrough: None,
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
    fn review_surfaces_diff_stats_merge_gate_escalation_and_incomplete_causes() {
        let mut detail = sample("INCOMPLETE", Vec::new());
        detail.diff_stats = Some(ReviewDiffStats {
            additions: 42,
            deletions: 7,
        });
        detail.merge_gate = Some(PullRequestMergeGate {
            id: uuid::Uuid::nil(),
            pull_request_number: 42,
            head_sha: "0123456789abcdef0123456789abcdef01234567".to_owned(),
            status: "BYPASSED".to_owned(),
            decision: Some("BLOCK".to_owned()),
            reason_code: Some("SERIOUS_FINDING".to_owned()),
            policy_version: "v2".to_owned(),
            blocking_severity: "SERIOUS".to_owned(),
            finding_count: Some(1),
            assessment_count: Some(1),
            bypassed_at: Some("2026-11-28T10:00:00Z".to_owned()),
            merged_by_login: Some("alice".to_owned()),
        });
        detail.deep_review_escalation = Some(DeepReviewEscalation {
            status: "ADMITTED".to_owned(),
            reason: "Auth boundary modified".to_owned(),
        });
        detail.incomplete_causes = Some(vec!["OUT_OF_CREDITS".to_owned()]);
        let text = review(&detail, outcome::terminal(&detail), &url());
        assert!(text.contains("Diff: +42 -7"), "{text}");
        assert!(
            text.contains(
                "Merge gate: BYPASSED (policy v2, blocks on SERIOUS, reason SERIOUS_FINDING, bypassed by alice)"
            ),
            "{text}"
        );
        assert!(
            text.contains("Deep review: ADMITTED (Auth boundary modified)"),
            "{text}"
        );
        assert!(text.contains("Incomplete causes: OUT_OF_CREDITS"), "{text}");
    }

    #[test]
    fn walkthrough_renders_groups_renames_skips_and_sanitizes_untrusted_text() {
        use crate::model::WalkthroughGroup;

        let mut detail = sample("COMPLETED", Vec::new());
        detail.diff_stats = Some(ReviewDiffStats {
            additions: 15,
            deletions: 3,
        });
        let guide = Walkthrough {
            head_sha: "0123456789abcdef0123456789abcdef01234567".to_owned(),
            groups: vec![
                WalkthroughGroup {
                    title: "Auth\u{1b}[31m flow".to_owned(),
                    kind: "FEATURE".to_owned(),
                    description: Some("Tighten token checks".to_owned()),
                    files: vec![WalkthroughFile {
                        path: "src/auth.rs".to_owned(),
                        previous_path: Some("src/old_auth.rs".to_owned()),
                        change: "RENAMED".to_owned(),
                        additions: 12,
                        deletions: 3,
                        depth: Some("DEEP".to_owned()),
                        skip_class: None,
                        line: "Enforces\u{202E}scope checks.".to_owned(),
                        generated: true,
                    }],
                },
                WalkthroughGroup {
                    title: "Lockfile".to_owned(),
                    kind: "DEPENDENCIES".to_owned(),
                    description: None,
                    files: vec![WalkthroughFile {
                        path: "Cargo.lock".to_owned(),
                        previous_path: None,
                        change: "MODIFIED".to_owned(),
                        additions: 3,
                        deletions: 0,
                        depth: None,
                        skip_class: Some("LOCKFILE".to_owned()),
                        line: "Dependency lockfile update.".to_owned(),
                        generated: false,
                    }],
                },
            ],
        };
        let text = walkthrough(&detail, &guide, &url());
        assert!(!text.contains('\u{1b}'));
        assert!(!text.contains('\u{202E}'));
        assert!(text.contains("acme/web #42 at 0123456789ab"), "{text}");
        assert!(text.contains("Diff: +15 -3"), "{text}");
        assert!(
            text.contains("Walkthrough (2 groups, 2 files: 1 evaluated, 1 skipped):"),
            "{text}"
        );
        assert!(text.contains("[FEATURE] Auth\u{FFFD}[31m flow"), "{text}");
        assert!(
            text.contains("RENAMED  src/old_auth.rs -> src/auth.rs (+12/-3)  [DEEP]"),
            "{text}"
        );
        assert!(text.contains("Enforces\u{FFFD}scope checks."), "{text}");
        assert!(
            text.contains("MODIFIED Cargo.lock (+3/-0)  [skipped: LOCKFILE]"),
            "{text}"
        );
    }
}
