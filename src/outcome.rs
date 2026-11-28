//! Whether a review has finished, and whether its result is complete. These
//! rules match `waitForReview` in the TypeScript SDK: unknown is never
//! complete, and an assessment with a gap is never reported as clean.

use uuid::Uuid;

use crate::model::{
    Assessment, AssessmentDetail, Checks, CodeAssessment, CodeAssessmentRead, CodeAssessmentStatus,
    Finding, ReviewDetail,
};
use crate::severity::Severity;

/// A review-reading endpoint is keyed by review id, so its response should
/// always echo the id requested. A cache or routing bug that serves another
/// review's body under that id would otherwise read as a clean result for
/// the wrong subject.
#[derive(Debug, thiserror::Error)]
#[error("requested review {requested}, but the server returned review {returned}")]
pub(crate) struct WrongReview {
    pub(crate) requested: Uuid,
    pub(crate) returned: Uuid,
}

/// Confirms `detail` is the review `requested`, not merely a review that
/// happened to come back from that endpoint.
pub(crate) fn same_review(detail: &ReviewDetail, requested: Uuid) -> Result<(), WrongReview> {
    if detail.id == requested {
        Ok(())
    } else {
        Err(WrongReview {
            requested,
            returned: detail.id,
        })
    }
}

/// An assessment-reading endpoint is keyed by review id and assessment id, so
/// its response must echo both requested identifiers.
#[derive(Debug, thiserror::Error)]
#[error(
    "requested assessment {requested_assessment} of review {requested_review}, but the server returned assessment {returned_assessment} of review {returned_review}"
)]
pub(crate) struct WrongAssessment {
    pub(crate) requested_review: Uuid,
    pub(crate) requested_assessment: Uuid,
    pub(crate) returned_review: Uuid,
    pub(crate) returned_assessment: Uuid,
}

/// Confirms `detail` is the assessment `assessment_id` of `review_id`.
pub(crate) fn same_assessment(
    detail: &AssessmentDetail,
    review_id: Uuid,
    assessment_id: Uuid,
) -> Result<(), WrongAssessment> {
    if detail.review_id == review_id && detail.id == assessment_id {
        Ok(())
    } else {
        Err(WrongAssessment {
            requested_review: review_id,
            requested_assessment: assessment_id,
            returned_review: detail.review_id,
            returned_assessment: detail.id,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Completed,
    Incomplete,
    Failed,
    Stopped,
}

impl Outcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "COMPLETED",
            Self::Incomplete => "INCOMPLETE",
            Self::Failed => "FAILED",
            Self::Stopped => "STOPPED",
        }
    }
}

const COMPLETE_CHECKS: [&str; 3] = ["READY", "BLOCKED", "NOT_APPLICABLE"];
const COMPLETE_LIFECYCLES: [&str; 4] = ["GATING", "SHADOW", "QUARANTINED", "RETIRED"];
const KNOWN_ASSESSMENTS: [&str; 8] = [
    "PENDING",
    "RUNNING",
    "COMPLETED",
    "INCOMPLETE",
    "FAILED",
    "STOPPED",
    "SUPERSEDED",
    "EXCLUDED",
];
// The server's classification policy owns this marker. The API publishes it in
// place of every CODE finding's risk domain, claim and impact once the review's
// protected evidence is missing or has expired.
const WITHHELD_MARKER: &str = "[withheld: environment value]";

/// `None` while the review is still running.
pub fn terminal(review: &ReviewDetail) -> Option<Outcome> {
    match review.status.as_str() {
        "PENDING" | "RUNNING" => None,
        "FAILED" => Some(Outcome::Failed),
        "STOPPED" | "SUPERSEDED" => Some(Outcome::Stopped),
        "COMPLETED"
            if usize::try_from(review.assessment_count).ok() == Some(review.assessments.len()) =>
        {
            // CODE cannot replace a missing ENV assessment or its receipts.
            let complete = if review.assessments.is_empty() {
                code_assessment(review).is_some_and(|code| code_gap(code).is_none())
            } else {
                review
                    .assessments
                    .iter()
                    .all(|assessment| gap(assessment).is_none())
            };
            Some(if complete {
                Outcome::Completed
            } else {
                Outcome::Incomplete
            })
        }
        _ => Some(Outcome::Incomplete),
    }
}

/// A review-level gap, apart from the CODE and environment assessment gaps.
pub(crate) fn review_gap(review: &ReviewDetail) -> Option<&'static str> {
    if usize::try_from(review.assessment_count).ok() != Some(review.assessments.len()) {
        return Some("ASSESSMENT_HISTORY_UNAVAILABLE");
    }
    if ![
        "PENDING",
        "RUNNING",
        "COMPLETED",
        "FAILED",
        "STOPPED",
        "SUPERSEDED",
    ]
    .contains(&review.status.as_str())
        && review.assessments.iter().all(|item| gap(item).is_none())
        && (!review.assessments.is_empty()
            || code_assessment(review).is_some_and(|code| code_gap(code).is_none()))
    {
        return Some("REVIEW_STATE_UNAVAILABLE");
    }
    None
}

/// The CODE record, only when it is of this review's subject and its findings
/// are published. The code lane pins its assessment to the review's own head
/// and base, so a record of other commits is unavailable: it neither completes
/// the review nor supplies findings. A review's base is null until pinned, so
/// only a recorded base is compared. A withheld finding names no domain, claim
/// or location, so a record that holds one is unavailable too.
pub(crate) fn code_assessment(review: &ReviewDetail) -> Option<&CodeAssessment> {
    let same = |recorded: Option<&str>, code: &str| {
        recorded.is_none_or(|sha| sha.eq_ignore_ascii_case(code))
    };
    review
        .code_assessment
        .as_ref()
        .and_then(CodeAssessmentRead::recorded)
        .filter(|code| {
            same(review.head_commit_sha.as_deref(), &code.head_commit_sha)
                && same(review.base_commit_sha.as_deref(), &code.base_commit_sha)
                && !code
                    .findings
                    .iter()
                    .any(|finding| finding.risk_domain == WITHHELD_MARKER)
        })
}

/// Whether the review reports its CODE result as unavailable: the API sent a
/// CODE record this CLI cannot use, or nothing else stands in the result.
pub(crate) fn code_unavailable(review: &ReviewDetail) -> bool {
    code_assessment(review).is_none()
        && (review.code_assessment.is_some()
            || (review.assessment_count == 0 && review.assessments.is_empty()))
}

/// Whether an open finding of a complete CODE assessment reaches `threshold`,
/// for a review that has no finding decisions: a patch, range, commit or file
/// review, or a Git hook. Its recorded lifecycle and severity decide. A
/// pull-request review is measured by the server's `open_items` counts
/// instead, which hold both lanes and their decisions. Complete environments
/// complete a review even beside a partial CODE assessment, and a partial
/// assessment's findings are not its whole result.
pub(crate) fn code_reaches(code: &CodeAssessment, threshold: Severity) -> bool {
    code_gap(code).is_none()
        && code
            .findings
            .iter()
            .any(|finding| !resolved(finding) && threshold.reached_by(&finding.severity))
}

/// Whether the finding's recorded lifecycle says it is fixed.
pub(crate) fn resolved(finding: &Finding) -> bool {
    finding.lifecycle_state == "RESOLVED"
}

/// Whether an unresolved finding of a review without finding decisions
/// reaches `threshold`.
pub(crate) fn findings_reach(review: &ReviewDetail, threshold: Severity) -> bool {
    let environment = review
        .assessments
        .iter()
        .any(|assessment| unresolved_reaches(&assessment.findings, threshold));
    environment || code_assessment(review).is_some_and(|code| code_reaches(code, threshold))
}

/// Whether an unresolved finding of `detail` reaches `threshold`.
pub(crate) fn assessment_findings_reach(detail: &AssessmentDetail, threshold: Severity) -> bool {
    unresolved_reaches(&detail.findings, threshold)
}

fn unresolved_reaches(findings: &[Finding], threshold: Severity) -> bool {
    findings
        .iter()
        .any(|finding| !resolved(finding) && threshold.reached_by(&finding.severity))
}

/// `None` while the assessment is still running.
pub fn assessment_terminal(detail: &AssessmentDetail) -> Option<Outcome> {
    match detail.status.as_str() {
        "PENDING" | "RUNNING" => None,
        "FAILED" => Some(Outcome::Failed),
        "STOPPED" | "SUPERSEDED" => Some(Outcome::Stopped),
        "COMPLETED" if assessment_detail_gap(detail).is_none() => Some(Outcome::Completed),
        _ => Some(Outcome::Incomplete),
    }
}

/// Why `detail`'s result is incomplete, or `None` when it is complete.
pub fn assessment_detail_gap(detail: &AssessmentDetail) -> Option<Vec<String>> {
    evaluate_gap(
        &detail.status,
        &detail.checks,
        detail.reason_codes.as_deref(),
        detail.incompleteness_kind.as_deref(),
        detail.release_evidence_gap.as_deref(),
    )
}

/// CODE has no World receipts or environment checks. Its recorded status,
/// public reason codes and incompleteness are the only completion evidence for
/// the code lane. Reason codes come first, as for an environment assessment.
pub(crate) fn code_gap(code: &CodeAssessment) -> Option<Vec<String>> {
    let mut reasons = code.reason_codes.clone().unwrap_or_default();
    reasons.extend(
        code.incompleteness_kind
            .clone()
            .filter(|kind| !kind.is_empty()),
    );
    if reasons.is_empty() && code.status != CodeAssessmentStatus::Completed {
        reasons.push("CODE_ASSESSMENT_STATE_UNAVAILABLE".to_owned());
    }
    (!reasons.is_empty()).then_some(reasons)
}

/// Why an assessment's result is incomplete, or `None` when it is complete.
pub fn gap(assessment: &Assessment) -> Option<Vec<String>> {
    evaluate_gap(
        &assessment.status,
        &assessment.checks,
        assessment.reason_codes.as_deref(),
        assessment.incompleteness_kind.as_deref(),
        assessment.release_evidence_gap.as_deref(),
    )
}

fn evaluate_gap(
    status: &str,
    checks: &Checks,
    reason_codes: Option<&[String]>,
    incompleteness_kind: Option<&str>,
    release_evidence_gap: Option<&str>,
) -> Option<Vec<String>> {
    let check_gap = !checks.receipt_recorded
        || !COMPLETE_CHECKS.contains(&checks.status.as_str())
        || checks.families.iter().any(|check| {
            !COMPLETE_CHECKS.contains(&check.outcome.as_str())
                || !COMPLETE_LIFECYCLES.contains(&check.lifecycle.as_str())
        });
    let reasons = reason_codes.unwrap_or_default().to_vec();
    let complete = status == "COMPLETED"
        && !check_gap
        && reasons.is_empty()
        && release_evidence_gap.is_none()
        && incompleteness_kind.is_none();
    if complete {
        return None;
    }
    let mut why = reasons;
    if let Some(kind) = incompleteness_kind {
        why.push(kind.to_owned());
    }
    if let Some(release) = release_evidence_gap {
        why.push(release.to_owned());
    }
    if check_gap {
        why.push(if checks.receipt_recorded {
            "CHECKS_UNRESOLVED".to_owned()
        } else {
            "CHECK_RECEIPT_ABSENT".to_owned()
        });
    }
    if why.is_empty() {
        why.push(if KNOWN_ASSESSMENTS.contains(&status) {
            "ASSESSMENT_RESULT_UNAVAILABLE".to_owned()
        } else {
            "UNKNOWN_ASSESSMENT_STATUS".to_owned()
        });
    }
    Some(why)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_outcome_contract() {
        use serde_json::{Value, json};

        let fixture: Value =
            serde_json::from_str(include_str!("../tests/fixtures/review-outcomes.json")).unwrap();
        let mut schema: Value = serde_json::from_str(include_str!(concat!(
            env!("OUT_DIR"),
            "/openapi.public.json"
        )))
        .unwrap();
        schema["$ref"] = json!("#/components/schemas/CustomerReviewDetail");
        // Fixtures use only declared properties: removing an optional field
        // from the public contract must fail here too.
        for definition in schema["components"]["schemas"]
            .as_object_mut()
            .unwrap()
            .values_mut()
        {
            if definition["type"] == "object" && definition.get("additionalProperties").is_none() {
                definition["additionalProperties"] = json!(false);
            }
        }
        let validator = jsonschema::validator_for(&schema).unwrap();
        for case in fixture["cases"].as_array().unwrap() {
            let document = &case["review"];
            assert!(
                validator.is_valid(document),
                "{}: {:?}",
                case["name"],
                validator.validate(document)
            );
            let review: ReviewDetail = serde_json::from_value(document.clone()).unwrap();
            assert_eq!(
                json!(terminal(&review).map(Outcome::as_str)),
                case["outcome"],
                "{}",
                case["name"]
            );
            let mut gaps = Vec::new();
            for assessment in &review.assessments {
                if let Some(reasons) = gap(assessment) {
                    gaps.push(json!({"assessment_id": assessment.id, "reason_codes": reasons}));
                }
            }
            if review.assessment_count == 0 && review.assessments.is_empty() {
                if let Some(code) = code_assessment(&review) {
                    if let Some(reasons) = code_gap(code) {
                        gaps.push(json!({"assessment_id": code.id, "reason_codes": reasons}));
                    }
                } else {
                    gaps.push(json!({"assessment_id": null, "reason_codes": ["CODE_ASSESSMENT_UNAVAILABLE"]}));
                }
            }
            if let Some(reason) = review_gap(&review) {
                gaps.push(json!({"assessment_id": null, "reason_codes": [reason]}));
            }
            assert_eq!(json!(gaps), case["gaps"], "{}", case["name"]);
        }
    }

    fn assessment(status: &str) -> Assessment {
        Assessment {
            id: Uuid::nil(),
            environment_display_name: "production".to_owned(),
            status: status.to_owned(),
            findings: Vec::new(),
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

    fn review(status: &str, assessments: Vec<Assessment>, count: i64) -> ReviewDetail {
        ReviewDetail {
            id: Uuid::nil(),
            kind: "PULL_REQUEST".to_owned(),
            status: status.to_owned(),
            assessment_count: count,
            assessments,
            code_assessment: None,
            subjects: Vec::new(),
            base_commit_sha: None,
            head_commit_sha: None,
            open_items: None,
            pull_request_number: Some(7),
            repository_id: None,
            repository_full_name: Some("acme/web".to_owned()),
            run_number: Some(1),
            local_reverifications: Vec::new(),
        }
    }

    fn finding(severity: &str, lifecycle_state: &str) -> Finding {
        Finding {
            id: Uuid::nil(),
            finding_fingerprint: None,
            severity: severity.to_owned(),
            risk_domain: "resource_capacity".to_owned(),
            claim: "the pool outgrows the database's connection limit".to_owned(),
            impact: "new connections are refused during the rollout".to_owned(),
            lifecycle_state: lifecycle_state.to_owned(),
            remediation: None,
            evidence_refs: Vec::new(),
        }
    }

    #[test]
    fn findings_reach_counts_unresolved_findings_at_or_above_the_threshold() {
        let with = |severity: &str, lifecycle_state: &str| {
            let mut production = assessment("COMPLETED");
            production.findings = vec![finding(severity, lifecycle_state)];
            let mut detail = review("COMPLETED", vec![production], 1);
            detail.kind = "COMMIT".to_owned();
            detail
        };
        for (severity, lifecycle_state, threshold, reaches) in [
            ("SERIOUS", "NEW", Severity::Serious, true),
            ("SERIOUS", "NEW", Severity::Warning, true),
            ("WARNING", "NEW", Severity::Warning, true),
            ("WARNING", "UNCHANGED", Severity::Serious, false),
            ("SERIOUS", "REINTRODUCED", Severity::Serious, true),
            ("SERIOUS", "RESOLVED", Severity::Warning, false),
            ("CRITICAL", "NEW", Severity::Serious, true),
        ] {
            assert_eq!(
                findings_reach(&with(severity, lifecycle_state), threshold),
                reaches,
                "{severity} {lifecycle_state} {threshold:?}"
            );
        }
        let clean = review("COMPLETED", vec![assessment("COMPLETED")], 1);
        assert!(!findings_reach(&clean, Severity::Warning));
    }

    #[test]
    fn running_reviews_are_not_terminal() {
        assert_eq!(terminal(&review("RUNNING", Vec::new(), 1)), None);
        assert_eq!(terminal(&review("PENDING", Vec::new(), 1)), None);
    }

    #[test]
    fn a_complete_review_needs_every_assessment_complete() {
        assert_eq!(
            terminal(&review("COMPLETED", vec![assessment("COMPLETED")], 1)),
            Some(Outcome::Completed)
        );
        assert_eq!(
            terminal(&review("COMPLETED", vec![assessment("COMPLETED")], 2)),
            Some(Outcome::Incomplete)
        );
        assert_eq!(
            terminal(&review("COMPLETED", Vec::new(), 0)),
            Some(Outcome::Incomplete)
        );
        assert_eq!(
            terminal(&review("SURPRISE", Vec::new(), 0)),
            Some(Outcome::Incomplete)
        );
    }

    #[test]
    fn gaps_name_their_cause() {
        let mut missing_receipt = assessment("COMPLETED");
        missing_receipt.checks.receipt_recorded = false;
        assert_eq!(
            gap(&missing_receipt),
            Some(vec!["CHECK_RECEIPT_ABSENT".to_owned()])
        );

        let mut world_down = assessment("INCOMPLETE");
        world_down.incompleteness_kind = Some("WORLD_UNAVAILABLE".to_owned());
        assert_eq!(gap(&world_down), Some(vec!["WORLD_UNAVAILABLE".to_owned()]));

        assert_eq!(
            gap(&assessment("MYSTERY")),
            Some(vec!["UNKNOWN_ASSESSMENT_STATUS".to_owned()])
        );
        assert_eq!(gap(&assessment("COMPLETED")), None);
    }

    fn assessment_detail(status: &str) -> AssessmentDetail {
        AssessmentDetail {
            review_id: Uuid::from_u128(1),
            id: Uuid::from_u128(2),
            environment_display_name: "production".to_owned(),
            status: status.to_owned(),
            started_at: None,
            completed_at: None,
            domains: Vec::new(),
            findings: Vec::new(),
            checks: Checks {
                receipt_recorded: true,
                status: "READY".to_owned(),
                families: Vec::new(),
            },
            subjects: Vec::new(),
            incompleteness_kind: None,
            reason_codes: None,
            release_evidence_gap: None,
        }
    }

    #[test]
    fn assessment_detail_terminal_and_identity_hold_to_fail_closed_rules() {
        let complete = assessment_detail("COMPLETED");
        assert_eq!(assessment_terminal(&complete), Some(Outcome::Completed));
        assert!(same_assessment(&complete, complete.review_id, complete.id).is_ok());
        assert!(same_assessment(&complete, Uuid::nil(), complete.id).is_err());
        assert!(same_assessment(&complete, complete.review_id, Uuid::nil()).is_err());

        assert_eq!(assessment_terminal(&assessment_detail("RUNNING")), None);
        assert_eq!(assessment_terminal(&assessment_detail("PENDING")), None);
        assert_eq!(
            assessment_terminal(&assessment_detail("FAILED")),
            Some(Outcome::Failed)
        );
        assert_eq!(
            assessment_terminal(&assessment_detail("STOPPED")),
            Some(Outcome::Stopped)
        );
        assert_eq!(
            assessment_terminal(&assessment_detail("SURPRISE")),
            Some(Outcome::Incomplete)
        );

        let mut gapped = assessment_detail("COMPLETED");
        gapped.checks.receipt_recorded = false;
        assert_eq!(assessment_terminal(&gapped), Some(Outcome::Incomplete));
    }

    #[test]
    fn assessment_detail_fail_on_ignores_resolved_findings() {
        let mut detail = assessment_detail("COMPLETED");
        detail.findings = vec![finding("WARNING", "OPEN"), finding("SERIOUS", "RESOLVED")];
        assert!(assessment_findings_reach(&detail, Severity::Warning));
        assert!(!assessment_findings_reach(&detail, Severity::Serious));
    }
}
