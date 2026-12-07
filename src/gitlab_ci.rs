use std::cmp::Reverse;
use std::collections::BTreeSet;

use anyhow::bail;
use serde::Serialize;
use sha2::{Digest as _, Sha256};

use crate::model::{Finding, ReviewDetail};
use crate::severity::Severity;
use crate::{outcome, sarif, text};

const MERGE_REQUEST_EVENT_TYPE: &str = "CI_MERGE_REQUEST_EVENT_TYPE";
const MERGE_REQUEST_SOURCE_BRANCH_SHA: &str = "CI_MERGE_REQUEST_SOURCE_BRANCH_SHA";
const COMMIT_SHA: &str = "CI_COMMIT_SHA";

pub(crate) fn commit_under_test() -> anyhow::Result<Option<String>> {
    let event_type = non_empty_env(MERGE_REQUEST_EVENT_TYPE);
    let source_branch_sha = non_empty_env(MERGE_REQUEST_SOURCE_BRANCH_SHA);
    let commit_sha = non_empty_env(COMMIT_SHA);
    commit_from_vars(
        event_type.as_deref(),
        source_branch_sha.as_deref(),
        commit_sha.as_deref(),
    )
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn commit_from_vars(
    event_type: Option<&str>,
    source_branch_sha: Option<&str>,
    commit_sha: Option<&str>,
) -> anyhow::Result<Option<String>> {
    if let Some(sha) = source_branch_sha {
        return Ok(Some(sha.to_owned()));
    }
    if let Some(event) = event_type
        && matches!(event, "merged_result" | "merge_train")
    {
        bail!(
            "the GitLab {event} pipeline did not set {MERGE_REQUEST_SOURCE_BRANCH_SHA}; name the commit under test with --commit"
        );
    }
    Ok(commit_sha.map(str::to_owned))
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub(super) struct Issue {
    pub(super) description: String,
    pub(super) check_name: String,
    pub(super) fingerprint: String,
    pub(super) severity: SeverityLevel,
    pub(super) location: Location,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum SeverityLevel {
    Critical,
    Major,
    Minor,
    Info,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub(super) struct Location {
    pub(super) path: String,
    pub(super) lines: Lines,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub(super) struct Lines {
    pub(super) begin: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Report {
    pub(super) issues: Vec<Issue>,
    pub(super) omitted_unlocated: usize,
}

#[derive(Clone, Copy)]
enum Lane<'a> {
    Code,
    Environment(&'a str),
}

pub(super) fn code_quality(detail: &ReviewDetail) -> Report {
    let head = detail.head_commit_sha.as_deref().unwrap_or_default();
    let mut ranked = Vec::new();
    let mut seen_fingerprints = BTreeSet::new();
    let mut omitted_unlocated = 0;

    if let Some(code) = outcome::code_assessment(detail) {
        collect_lane(
            &code.findings,
            Lane::Code,
            head,
            &mut ranked,
            &mut seen_fingerprints,
            &mut omitted_unlocated,
        );
    }
    for assessment in &detail.assessments {
        collect_lane(
            &assessment.findings,
            Lane::Environment(&assessment.environment_display_name),
            head,
            &mut ranked,
            &mut seen_fingerprints,
            &mut omitted_unlocated,
        );
    }

    ranked.sort_by(|(left_rank, left), (right_rank, right)| {
        (
            Reverse(*left_rank),
            &left.location.path,
            left.location.lines.begin,
            &left.check_name,
            &left.fingerprint,
        )
            .cmp(&(
                Reverse(*right_rank),
                &right.location.path,
                right.location.lines.begin,
                &right.check_name,
                &right.fingerprint,
            ))
    });

    Report {
        issues: ranked.into_iter().map(|(_, issue)| issue).collect(),
        omitted_unlocated,
    }
}

fn collect_lane(
    findings: &[Finding],
    lane: Lane<'_>,
    head: &str,
    out: &mut Vec<(Option<u8>, Issue)>,
    seen_fingerprints: &mut BTreeSet<String>,
    omitted_unlocated: &mut usize,
) {
    for finding in findings {
        if outcome::resolved(finding) {
            continue;
        }
        let Some((path, begin, _)) = finding
            .evidence_refs
            .iter()
            .find_map(|reference| sarif::location(reference, head))
        else {
            *omitted_unlocated += 1;
            continue;
        };
        let issue = Issue {
            description: format_description(lane, finding),
            check_name: format_check_name(lane, finding),
            fingerprint: unique_fingerprint(lane, finding, path, begin, seen_fingerprints),
            severity: map_severity(&finding.severity),
            location: Location {
                path: path.to_owned(),
                lines: Lines { begin },
            },
        };
        out.push((Severity::display_rank(&finding.severity), issue));
    }
}

fn map_severity(severity: &str) -> SeverityLevel {
    match severity {
        "CRITICAL" => SeverityLevel::Critical,
        "WARNING" => SeverityLevel::Minor,
        "NOTE" => SeverityLevel::Info,
        _ => SeverityLevel::Major,
    }
}

fn format_check_name(lane: Lane<'_>, finding: &Finding) -> String {
    let domain = text::one_line(&finding.risk_domain);
    match lane {
        Lane::Code => format!("proofline/code/{domain}"),
        Lane::Environment(environment) => {
            format!("proofline/env/{}/{domain}", text::one_line(environment))
        }
    }
}

fn format_description(lane: Lane<'_>, finding: &Finding) -> String {
    let label = match lane {
        Lane::Code => "code".to_owned(),
        Lane::Environment(environment) => text::one_line(environment),
    };
    let claim = text::one_line(&finding.claim);
    let impact = text::one_line(&finding.impact);
    if impact.trim().is_empty() {
        format!("[{label}] {claim}")
    } else {
        format!("[{label}] {claim} — {impact}")
    }
}

fn unique_fingerprint(
    lane: Lane<'_>,
    finding: &Finding,
    path: &str,
    begin: u32,
    seen: &mut BTreeSet<String>,
) -> String {
    let base = hash_fingerprint(lane, finding, path, begin, None);
    if seen.insert(base.clone()) {
        return base;
    }
    let mut attempt: u64 = 1;
    loop {
        let candidate = hash_fingerprint(lane, finding, path, begin, Some(attempt));
        if seen.insert(candidate.clone()) {
            return candidate;
        }
        attempt += 1;
    }
}

fn hash_fingerprint(
    lane: Lane<'_>,
    finding: &Finding,
    path: &str,
    begin: u32,
    occurrence: Option<u64>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"v1\0");
    match lane {
        Lane::Code => hasher.update(b"code\0"),
        Lane::Environment(environment) => {
            hasher.update(b"env\0");
            hasher.update(environment.as_bytes());
            hasher.update(b"\0");
        }
    }
    if let Some(retained) = finding
        .finding_fingerprint
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        hasher.update(b"fp\0");
        hasher.update(retained.as_bytes());
    } else {
        hasher.update(b"loc\0");
        hasher.update(finding.risk_domain.as_bytes());
        hasher.update(b"\0");
        hasher.update(path.as_bytes());
        hasher.update(b"\0");
        hasher.update(begin.to_string().as_bytes());
        hasher.update(b"\0");
        hasher.update(finding.claim.as_bytes());
    }
    if let Some(index) = occurrence {
        hasher.update(b"\0dup\0");
        hasher.update(index.to_string().as_bytes());
    }
    hex_lower(&hasher.finalize())
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;
    use crate::model::{
        Assessment, Checks, CodeAssessment, CodeAssessmentRead, CodeAssessmentStatus, EvidenceRef,
    };

    const HEAD: &str = "89abcdef0123456789abcdef0123456789abcdef";
    const OTHER: &str = "fedcba9876543210fedcba9876543210fedcba98";

    fn verified_ref(path: &str, line: u32, commit: &str) -> EvidenceRef {
        EvidenceRef {
            kind: "repository_file".to_owned(),
            label: path.to_owned(),
            provenance_status: Some("VERIFIED_REPOSITORY_READ".to_owned()),
            repository_path: Some(path.to_owned()),
            start_line: Some(line),
            end_line: Some(line + 2),
            file_sha256: None,
            commit_sha: Some(commit.to_owned()),
            companion_repository: None,
        }
    }

    fn finding(
        severity: &str,
        domain: &str,
        claim: &str,
        lifecycle_state: &str,
        fingerprint: Option<&str>,
        evidence_refs: Vec<EvidenceRef>,
    ) -> Finding {
        Finding {
            id: Uuid::nil(),
            finding_fingerprint: fingerprint.map(str::to_owned),
            severity: severity.to_owned(),
            risk_domain: domain.to_owned(),
            claim: claim.to_owned(),
            impact: "requests fail".to_owned(),
            lifecycle_state: lifecycle_state.to_owned(),
            remediation: None,
            evidence_refs,
        }
    }

    fn review(assessments: Vec<Assessment>, code: Option<CodeAssessment>) -> ReviewDetail {
        ReviewDetail {
            id: Uuid::nil(),
            kind: "PULL_REQUEST".to_owned(),
            status: "COMPLETED".to_owned(),
            assessment_count: i64::try_from(assessments.len()).unwrap(),
            assessments,
            code_assessment: code.map(CodeAssessmentRead::Recorded),
            base_commit_sha: Some("0".repeat(40)),
            head_commit_sha: Some(HEAD.to_owned()),
            open_items: None,
            pull_request_number: Some(9),
            repository_id: None,
            repository_full_name: Some("acme/service".to_owned()),
            run_number: Some(1),
            subjects: Vec::new(),
            local_reverifications: Vec::new(),
            environment_coverage: None,
        }
    }

    fn assessment(name: &str, findings: Vec<Finding>) -> Assessment {
        Assessment {
            id: Uuid::nil(),
            environment_display_name: name.to_owned(),
            status: "COMPLETED".to_owned(),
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

    #[test]
    fn commit_prefers_merge_request_source_branch_sha_and_refuses_synthetic_merge_fallback() {
        assert_eq!(
            commit_from_vars(Some("merged_result"), Some(HEAD), Some(OTHER)).unwrap(),
            Some(HEAD.to_owned())
        );
        assert_eq!(
            commit_from_vars(Some("detached"), None, Some(HEAD)).unwrap(),
            Some(HEAD.to_owned())
        );
        assert_eq!(
            commit_from_vars(None, None, Some(HEAD)).unwrap(),
            Some(HEAD.to_owned())
        );
        assert_eq!(commit_from_vars(None, None, None).unwrap(), None);

        for event in ["merged_result", "merge_train"] {
            let error = commit_from_vars(Some(event), None, Some(OTHER)).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("CI_MERGE_REQUEST_SOURCE_BRANCH_SHA"),
                "{error}"
            );
        }
    }

    #[test]
    fn code_quality_maps_severities_sorts_deterministically_and_omits_resolved_or_unlocated() {
        let code = CodeAssessment {
            id: Uuid::nil(),
            status: CodeAssessmentStatus::Completed,
            base_commit_sha: "0".repeat(40),
            head_commit_sha: HEAD.to_owned(),
            findings: vec![
                finding(
                    "NOTE",
                    "doc_drift",
                    "Doc comment is stale.",
                    "NEW",
                    Some("fp-code-1"),
                    vec![verified_ref("src/lib.rs", 12, HEAD)],
                ),
                finding(
                    "CRITICAL",
                    "injection",
                    "Untrusted input\u{202E}reaches SQL.",
                    "NEW",
                    Some("fp-code-2"),
                    vec![verified_ref("src/db.rs", 44, HEAD)],
                ),
            ],
            incompleteness_kind: None,
            reason_codes: None,
        };
        let env = assessment(
            "production",
            vec![
                finding(
                    "SERIOUS",
                    "iam_permissions",
                    "Role lacks s3:GetObject.",
                    "NEW",
                    Some("fp-env-1"),
                    vec![verified_ref("infra/iam.tf", 20, HEAD)],
                ),
                finding(
                    "WARNING",
                    "network_reachability",
                    "Stale commit citation.",
                    "NEW",
                    Some("fp-env-2"),
                    vec![verified_ref("infra/net.tf", 8, OTHER)],
                ),
                finding(
                    "SERIOUS",
                    "data_integrity",
                    "Already fixed.",
                    "RESOLVED",
                    Some("fp-env-3"),
                    vec![verified_ref("src/orders.rs", 5, HEAD)],
                ),
                finding(
                    "FUTURE_LEVEL",
                    "observability",
                    "Unknown severity stays fail-safe.",
                    "NEW",
                    None,
                    vec![verified_ref("src/metrics.rs", 3, HEAD)],
                ),
            ],
        );

        let report = code_quality(&review(vec![env], Some(code)));
        assert_eq!(report.omitted_unlocated, 1);
        assert_eq!(report.issues.len(), 4);

        assert_eq!(report.issues[0].severity, SeverityLevel::Critical);
        assert_eq!(report.issues[0].check_name, "proofline/code/injection");
        assert_eq!(report.issues[0].location.path, "src/db.rs");
        assert_eq!(report.issues[0].location.lines.begin, 44);
        assert!(!report.issues[0].description.contains('\u{202E}'));
        assert!(
            report.issues[0]
                .description
                .contains("Untrusted input\u{FFFD}reaches SQL.")
        );

        assert_eq!(report.issues[1].severity, SeverityLevel::Major);
        assert_eq!(
            report.issues[1].check_name,
            "proofline/env/production/iam_permissions"
        );
        assert_eq!(report.issues[1].location.path, "infra/iam.tf");
        assert_eq!(report.issues[1].location.lines.begin, 20);

        assert_eq!(report.issues[2].severity, SeverityLevel::Info);
        assert_eq!(report.issues[2].check_name, "proofline/code/doc_drift");

        assert_eq!(report.issues[3].severity, SeverityLevel::Major);
        assert_eq!(
            report.issues[3].check_name,
            "proofline/env/production/observability"
        );
    }

    #[test]
    fn fingerprints_stay_distinct_across_environments_and_duplicate_fallback_findings() {
        let shared = |env: &str| {
            assessment(
                env,
                vec![finding(
                    "SERIOUS",
                    "iam_permissions",
                    "Missing permission.",
                    "NEW",
                    Some("shared-fp"),
                    vec![verified_ref("infra/iam.tf", 10, HEAD)],
                )],
            )
        };
        let dup_without_fp = assessment(
            "canary",
            vec![
                finding(
                    "WARNING",
                    "runtime_configuration",
                    "Same claim.",
                    "NEW",
                    None,
                    vec![verified_ref("app.yaml", 4, HEAD)],
                ),
                finding(
                    "WARNING",
                    "runtime_configuration",
                    "Same claim.",
                    "NEW",
                    None,
                    vec![verified_ref("app.yaml", 4, HEAD)],
                ),
            ],
        );
        let detail = review(
            vec![shared("staging"), shared("production"), dup_without_fp],
            None,
        );
        let first = code_quality(&detail);
        let second = code_quality(&detail);
        assert_eq!(first, second);
        let unique: BTreeSet<&str> = first
            .issues
            .iter()
            .map(|issue| issue.fingerprint.as_str())
            .collect();
        assert_eq!(unique.len(), 4);
        assert!(
            first
                .issues
                .iter()
                .all(|issue| issue.fingerprint.len() == 64
                    && issue.fingerprint.bytes().all(|b| b.is_ascii_hexdigit()))
        );
    }

    #[test]
    fn environment_named_code_does_not_collide_with_code_lane_check_name_or_fingerprint() {
        let code = CodeAssessment {
            id: Uuid::nil(),
            status: CodeAssessmentStatus::Completed,
            base_commit_sha: "0".repeat(40),
            head_commit_sha: HEAD.to_owned(),
            findings: vec![finding(
                "SERIOUS",
                "logic",
                "Same finding.",
                "NEW",
                Some("same-fp"),
                vec![verified_ref("src/app.rs", 7, HEAD)],
            )],
            incompleteness_kind: None,
            reason_codes: None,
        };
        let env = assessment(
            "code",
            vec![finding(
                "SERIOUS",
                "logic",
                "Same finding.",
                "NEW",
                Some("same-fp"),
                vec![verified_ref("src/app.rs", 7, HEAD)],
            )],
        );
        let report = code_quality(&review(vec![env], Some(code)));
        assert_eq!(report.issues.len(), 2);
        assert_ne!(report.issues[0].check_name, report.issues[1].check_name);
        assert_ne!(report.issues[0].fingerprint, report.issues[1].fingerprint);
    }
}
