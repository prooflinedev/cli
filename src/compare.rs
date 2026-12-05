//! Conservative comparison of two retained review-detail documents.

mod render;
mod schema;

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail};
use clap::Args;
use serde::Serialize;
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::Verdict;
use crate::api::Api;
use crate::model::{Assessment, CodeAssessment, Finding, ReviewDetail};
use crate::outcome;
use crate::result::SchemaError;

pub(crate) const FORMAT: &str = "proofline.review-comparison.v1";

pub(crate) fn schema() -> Result<Value, SchemaError> {
    schema::schema()
}

#[derive(Debug, Args)]
pub(crate) struct CompareArgs {
    /// UUID of the retained baseline review.
    #[arg(
        long,
        value_name = "ID",
        required_unless_present = "schema",
        requires = "review",
        conflicts_with = "schema"
    )]
    pub(crate) base_review: Option<Uuid>,
    /// UUID of the retained target review.
    #[arg(
        long,
        value_name = "ID",
        required_unless_present = "schema",
        requires = "base_review",
        conflicts_with = "schema"
    )]
    pub(crate) review: Option<Uuid>,
    /// Print the comparison as JSON.
    #[arg(long, conflicts_with = "schema")]
    pub(crate) json: bool,
    /// Print the comparison JSON Schema without connecting.
    #[arg(long, conflicts_with_all = ["base_review", "review", "json"])]
    pub(crate) schema: bool,
}

impl CompareArgs {
    pub(crate) fn validate(&self) -> Result<()> {
        if self.schema {
            return Ok(());
        }
        let (Some(base), Some(target)) = (self.base_review, self.review) else {
            bail!("--base-review and --review are required")
        };
        if base == target {
            bail!(
                "baseline and target review IDs must differ; use proofline findings --review ID to inspect one review"
            );
        }
        Ok(())
    }
}

pub(crate) async fn run(api: &Api, args: &CompareArgs) -> Result<Verdict> {
    args.validate()?;
    let (Some(base_id), Some(target_id)) = (args.base_review, args.review) else {
        bail!("--base-review and --review are required")
    };

    let (base_raw, base) = api.review(base_id).await?;
    outcome::same_review(&base, base_id)?;
    validate_supported_review(&base)?;

    let (target_raw, target) = api.review(target_id).await?;
    outcome::same_review(&target, target_id)?;
    validate_supported_review(&target)?;
    validate_pair(&base, &target)?;

    let report = build_report(api, base_id, target_id, base_raw, base, target_raw, target)?;
    let complete = report.outcome == Outcome::Complete;
    render::write(&report, args.json)?;
    Ok(if complete {
        Verdict::Done
    } else {
        Verdict::NotComplete
    })
}

fn validate_supported_review(review: &ReviewDetail) -> Result<()> {
    if review.kind != "PULL_REQUEST"
        || review.repository_id.is_none()
        || review.pull_request_number.is_none()
        || review.pull_request_number.is_some_and(|number| number <= 0)
    {
        bail!(
            "compare currently supports two retained PULL_REQUEST reviews of the same repository and pull request"
        );
    }
    Ok(())
}

fn validate_pair(base: &ReviewDetail, target: &ReviewDetail) -> Result<()> {
    if base.repository_id != target.repository_id
        || base.pull_request_number != target.pull_request_number
    {
        bail!(
            "compare currently supports two retained PULL_REQUEST reviews of the same repository and pull request"
        );
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(super) enum Outcome {
    Complete,
    Partial,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(super) enum Lane {
    Code,
    Environment,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(super) enum ComparisonKind {
    Matched,
    OnlyInBaseline,
    OnlyInTarget,
    Ambiguous,
    Unmatchable,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(super) enum LifecycleDelta {
    Persisting,
    ResolutionRecorded,
    Reopened,
    UnchangedResolved,
    Unknown,
    NotApplicable,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(super) enum Completeness {
    Complete,
    Gapped,
    Unavailable,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(super) enum FingerprintCoverage {
    Complete,
    Partial,
    None,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(super) enum EvidenceStatus {
    Unchanged,
    Changed,
    NotCompared,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub(super) struct Report {
    pub(super) schema: &'static str,
    pub(super) outcome: Outcome,
    pub(super) baseline: Snapshot,
    pub(super) target: Snapshot,
    pub(super) lane_reports: Vec<LaneReport>,
    pub(super) entries: Vec<Entry>,
    pub(super) summary: Summary,
    pub(super) warnings: Vec<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub(super) struct Snapshot {
    pub(super) review_url: String,
    pub(super) review: Value,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub(super) struct LaneReport {
    pub(super) lane: Lane,
    pub(super) comparison_scope: &'static str,
    pub(super) baseline: LaneSide,
    pub(super) target: LaneSide,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(super) struct LaneSide {
    pub(super) assessment_ids: Vec<String>,
    pub(super) completeness: Completeness,
    pub(super) fingerprint_coverage: FingerprintCoverage,
    pub(super) visible_occurrences: Option<usize>,
    pub(super) reason_codes: Vec<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq, Clone)]
pub(super) struct OccurrenceRef {
    pub(super) assessment_id: String,
    pub(super) finding_id: String,
    pub(super) environment_display_name: Option<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub(super) struct Entry {
    pub(super) lane: Lane,
    pub(super) comparison_kind: ComparisonKind,
    pub(super) fingerprint: Option<String>,
    pub(super) match_basis: &'static str,
    pub(super) baseline: Vec<OccurrenceRef>,
    pub(super) target: Vec<OccurrenceRef>,
    pub(super) lifecycle_delta: LifecycleDelta,
    pub(super) field_changes: Vec<FieldChange>,
    pub(super) evidence_delta: EvidenceDelta,
    pub(super) reason_codes: Vec<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub(super) struct FieldChange {
    pub(super) field: &'static str,
    pub(super) before: Option<String>,
    pub(super) after: Option<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub(super) struct EvidenceDelta {
    pub(super) status: EvidenceStatus,
    pub(super) added: Vec<Value>,
    pub(super) removed: Vec<Value>,
}

#[derive(Debug, Default, Serialize, PartialEq, Eq)]
pub(super) struct Summary {
    pub(super) matched: usize,
    pub(super) only_in_baseline: usize,
    pub(super) only_in_target: usize,
    pub(super) ambiguous: usize,
    pub(super) unmatchable: usize,
    pub(super) persisting: usize,
    pub(super) resolution_recorded: usize,
    pub(super) reopened: usize,
    pub(super) unchanged_resolved: usize,
    pub(super) baseline_occurrences_represented: usize,
    pub(super) target_occurrences_represented: usize,
}

#[derive(Debug)]
struct Occurrence<'a> {
    assessment_id: Uuid,
    finding: &'a Finding,
    environment_display_name: Option<&'a str>,
}

impl Occurrence<'_> {
    fn reference(&self) -> OccurrenceRef {
        OccurrenceRef {
            assessment_id: self.assessment_id.to_string(),
            finding_id: self.finding.id.to_string(),
            environment_display_name: self.environment_display_name.map(str::to_owned),
        }
    }
}

#[derive(Debug)]
struct LaneState<'a> {
    lane: Lane,
    side: LaneSide,
    occurrences: Vec<Occurrence<'a>>,
}

#[derive(Debug)]
struct RawEvidence {
    by_finding: BTreeMap<(Lane, Uuid), Vec<Value>>,
}

fn build_report(
    api: &Api,
    base_id: Uuid,
    target_id: Uuid,
    base_raw: Value,
    base: ReviewDetail,
    target_raw: Value,
    target: ReviewDetail,
) -> Result<Report> {
    let base_code = code_state(&base);
    let target_code = code_state(&target);
    let base_environment = environment_state(&base);
    let target_environment = environment_state(&target);
    reject_duplicate_assessments(&base)?;
    reject_duplicate_assessments(&target)?;
    reject_duplicate_occurrences(&base_code.occurrences, Lane::Code)?;
    reject_duplicate_occurrences(&target_code.occurrences, Lane::Code)?;
    reject_duplicate_occurrences(&base_environment.occurrences, Lane::Environment)?;
    reject_duplicate_occurrences(&target_environment.occurrences, Lane::Environment)?;
    let base_evidence = raw_evidence(&base_raw, &base)?;
    let target_evidence = raw_evidence(&target_raw, &target)?;

    let mut lane_reports = Vec::new();
    let mut entries = Vec::new();
    let mut warnings = vec![
        "comparison covers the documents fetched for these review IDs; it does not reconstruct a historical decision timeline"
            .to_owned(),
    ];

    let mut comparable_lanes = 0usize;
    for (base_state, target_state) in [
        (base_code, target_code),
        (base_environment, target_environment),
    ] {
        let include = match base_state.lane {
            Lane::Code => {
                base_state.side.visible_occurrences.is_some()
                    || target_state.side.visible_occurrences.is_some()
                    || base.code_assessment.is_some()
                    || target.code_assessment.is_some()
            }
            Lane::Environment => {
                !base.assessments.is_empty()
                    || !target.assessments.is_empty()
                    || base.assessment_count != 0
                    || target.assessment_count != 0
            }
        };
        if !include {
            continue;
        }
        comparable_lanes += 1;
        if base_state.lane == Lane::Environment {
            warnings.push(
                "ENVIRONMENT comparison is review-wide; same-environment equivalence is not established"
                    .to_owned(),
            );
        }
        let lane = base_state.lane;
        lane_reports.push(LaneReport {
            lane,
            comparison_scope: match lane {
                Lane::Code => "CODE_ONLY",
                Lane::Environment => "REVIEW_WIDE",
            },
            baseline: base_state.side.clone(),
            target: target_state.side.clone(),
        });
        entries.extend(compare_lane(
            base_state,
            target_state,
            &base_evidence,
            &target_evidence,
        ));
    }

    if !valid_sha(base.base_commit_sha.as_deref())
        || !valid_sha(base.head_commit_sha.as_deref())
        || !valid_sha(target.base_commit_sha.as_deref())
        || !valid_sha(target.head_commit_sha.as_deref())
    {
        warnings.push("one or both reviews have missing or invalid pinned PR commit coordinates; comparison is partial".to_owned());
    }
    if let (Some(base_sha), Some(target_sha)) = (
        base.base_commit_sha.as_deref(),
        target.base_commit_sha.as_deref(),
    ) && valid_sha(Some(base_sha))
        && valid_sha(Some(target_sha))
        && !base_sha.eq_ignore_ascii_case(target_sha)
    {
        warnings.push(
            "review bases differ; fingerprint presence is compared literally and is not attributed solely to changed code"
                .to_owned(),
        );
    }
    if comparable_lanes == 0 {
        warnings.push(
            "no comparable retained assessment lane is available; comparison is partial".to_owned(),
        );
    }
    warnings.sort();
    warnings.dedup();
    entries.sort_by(entry_order);
    let summary = summarize(&entries);
    let complete = comparable_lanes > 0
        && lane_reports.iter().all(|lane| {
            lane.baseline.completeness == Completeness::Complete
                && lane.target.completeness == Completeness::Complete
                && lane.baseline.fingerprint_coverage == FingerprintCoverage::Complete
                && lane.target.fingerprint_coverage == FingerprintCoverage::Complete
        })
        && entries.iter().all(|entry| {
            !matches!(
                entry.comparison_kind,
                ComparisonKind::Ambiguous | ComparisonKind::Unmatchable
            ) && entry.lifecycle_delta != LifecycleDelta::Unknown
        });

    Ok(Report {
        schema: FORMAT,
        outcome: if complete {
            Outcome::Complete
        } else {
            Outcome::Partial
        },
        baseline: Snapshot {
            review_url: api.review_url(base_id).to_string(),
            review: base_raw,
        },
        target: Snapshot {
            review_url: api.review_url(target_id).to_string(),
            review: target_raw,
        },
        lane_reports,
        entries,
        summary,
        warnings,
    })
}

fn code_state(review: &ReviewDetail) -> LaneState<'_> {
    let lane = Lane::Code;
    let mut reasons = review_reasons(review);
    let Some(code) = outcome::code_assessment(review) else {
        reasons.push("CODE_ASSESSMENT_UNAVAILABLE".to_owned());
        return LaneState {
            lane,
            side: LaneSide {
                assessment_ids: Vec::new(),
                completeness: Completeness::Unavailable,
                fingerprint_coverage: FingerprintCoverage::None,
                visible_occurrences: None,
                reason_codes: sorted_reasons(reasons),
            },
            occurrences: Vec::new(),
        };
    };
    if let Some(gaps) = outcome::code_gap(code) {
        reasons.extend(gaps);
    }
    let complete = reasons.is_empty();
    let occurrences = code_occurrences(code);
    let coverage = fingerprint_coverage(&occurrences);
    LaneState {
        lane,
        side: LaneSide {
            assessment_ids: vec![code.id.to_string()],
            completeness: if complete {
                Completeness::Complete
            } else {
                Completeness::Gapped
            },
            fingerprint_coverage: coverage,
            visible_occurrences: Some(occurrences.len()),
            reason_codes: sorted_reasons(reasons),
        },
        occurrences,
    }
}

fn environment_state(review: &ReviewDetail) -> LaneState<'_> {
    let lane = Lane::Environment;
    let mut reasons = review_reasons(review);
    if review.assessments.is_empty() && review.assessment_count == 0 {
        reasons.push("ENVIRONMENT_ASSESSMENT_UNAVAILABLE".to_owned());
        return LaneState {
            lane,
            side: LaneSide {
                assessment_ids: Vec::new(),
                completeness: Completeness::Unavailable,
                fingerprint_coverage: FingerprintCoverage::None,
                visible_occurrences: None,
                reason_codes: sorted_reasons(reasons),
            },
            occurrences: Vec::new(),
        };
    }
    let assessment_ids = review
        .assessments
        .iter()
        .map(|assessment| assessment.id.to_string())
        .collect::<Vec<_>>();
    let occurrences = environment_occurrences(&review.assessments);
    for assessment in &review.assessments {
        if let Some(gaps) = environment_gap(assessment) {
            reasons.extend(gaps);
        }
    }
    let complete = reasons.is_empty();
    let coverage = fingerprint_coverage(&occurrences);
    LaneState {
        lane,
        side: LaneSide {
            assessment_ids,
            completeness: if complete {
                Completeness::Complete
            } else {
                Completeness::Gapped
            },
            fingerprint_coverage: coverage,
            visible_occurrences: Some(occurrences.len()),
            reason_codes: sorted_reasons(reasons),
        },
        occurrences,
    }
}

/// Current ENV assessments no longer record deterministic check receipts.
/// Their own completion and gap metadata govern comparison when no legacy
/// check result is present; recorded receipts retain the shared evaluator.
fn environment_gap(assessment: &Assessment) -> Option<Vec<String>> {
    let checks = &assessment.checks;
    let completed_without_legacy_checks = assessment.status == "COMPLETED"
        && !checks.receipt_recorded
        && checks.families.is_empty()
        && matches!(
            checks.status.as_str(),
            "PENDING" | "SUPERSEDED" | "STOPPED" | "NOT_ATTEMPTED" | "UNAVAILABLE"
        )
        && assessment.reason_codes.as_ref().is_none_or(Vec::is_empty)
        && assessment.incompleteness_kind.is_none()
        && assessment.release_evidence_gap.is_none();
    if completed_without_legacy_checks {
        None
    } else {
        outcome::gap(assessment)
    }
}

fn reject_duplicate_occurrences(occurrences: &[Occurrence<'_>], lane: Lane) -> Result<()> {
    let mut seen = BTreeSet::new();
    for occurrence in occurrences {
        if !seen.insert(occurrence.finding.id) {
            bail!(
                "duplicate {} finding occurrence ID {} in one retained review",
                render::lane_name(lane),
                occurrence.finding.id
            );
        }
    }
    Ok(())
}

fn reject_duplicate_assessments(review: &ReviewDetail) -> Result<()> {
    let mut seen = BTreeSet::new();
    for assessment in &review.assessments {
        if !seen.insert(assessment.id) {
            bail!(
                "duplicate ENVIRONMENT assessment ID {} in one retained review",
                assessment.id
            );
        }
    }
    Ok(())
}

fn review_reasons(review: &ReviewDetail) -> Vec<String> {
    let mut reasons = Vec::new();
    if review.status != "COMPLETED" {
        reasons.push("REVIEW_NOT_COMPLETED".to_owned());
    }
    if usize::try_from(review.assessment_count).ok() != Some(review.assessments.len()) {
        reasons.push("ASSESSMENT_HISTORY_UNAVAILABLE".to_owned());
    }
    if !valid_sha(review.base_commit_sha.as_deref()) {
        reasons.push("BASE_COMMIT_UNAVAILABLE".to_owned());
    }
    if !valid_sha(review.head_commit_sha.as_deref()) {
        reasons.push("HEAD_COMMIT_UNAVAILABLE".to_owned());
    }
    reasons
}

fn code_occurrences<'a>(code: &'a CodeAssessment) -> Vec<Occurrence<'a>> {
    code.findings
        .iter()
        .map(|finding| Occurrence {
            assessment_id: code.id,
            finding,
            environment_display_name: None,
        })
        .collect()
}

fn environment_occurrences<'a>(assessments: &'a [Assessment]) -> Vec<Occurrence<'a>> {
    assessments
        .iter()
        .flat_map(|assessment| {
            assessment.findings.iter().map(|finding| Occurrence {
                assessment_id: assessment.id,
                finding,
                environment_display_name: Some(assessment.environment_display_name.as_str()),
            })
        })
        .collect()
}

fn fingerprint_coverage(occurrences: &[Occurrence<'_>]) -> FingerprintCoverage {
    let usable = occurrences
        .iter()
        .filter(|occurrence| usable_fingerprint(occurrence.finding).is_some())
        .count();
    if usable == occurrences.len() {
        FingerprintCoverage::Complete
    } else if usable == 0 {
        FingerprintCoverage::None
    } else {
        FingerprintCoverage::Partial
    }
}

fn usable_fingerprint(finding: &Finding) -> Option<&str> {
    finding
        .finding_fingerprint
        .as_deref()
        .filter(|fingerprint| !fingerprint.trim().is_empty())
}

fn compare_lane(
    baseline: LaneState<'_>,
    target: LaneState<'_>,
    base_evidence: &RawEvidence,
    target_evidence: &RawEvidence,
) -> Vec<Entry> {
    let mut base_groups: BTreeMap<String, Vec<Occurrence<'_>>> = BTreeMap::new();
    let mut target_groups: BTreeMap<String, Vec<Occurrence<'_>>> = BTreeMap::new();
    let mut entries = Vec::new();

    for occurrence in baseline.occurrences {
        if let Some(fingerprint) = usable_fingerprint(occurrence.finding) {
            base_groups
                .entry(fingerprint.to_owned())
                .or_default()
                .push(occurrence);
        } else {
            entries.push(unmatchable_entry(
                baseline.lane,
                Some(occurrence),
                true,
                "FINGERPRINT_UNAVAILABLE",
            ));
        }
    }
    for occurrence in target.occurrences {
        if let Some(fingerprint) = usable_fingerprint(occurrence.finding) {
            target_groups
                .entry(fingerprint.to_owned())
                .or_default()
                .push(occurrence);
        } else {
            entries.push(unmatchable_entry(
                target.lane,
                Some(occurrence),
                false,
                "FINGERPRINT_UNAVAILABLE",
            ));
        }
    }

    let fingerprints = base_groups
        .keys()
        .chain(target_groups.keys())
        .cloned()
        .collect::<BTreeSet<_>>();
    for fingerprint in fingerprints {
        let base_group = base_groups.remove(&fingerprint).unwrap_or_default();
        let target_group = target_groups.remove(&fingerprint).unwrap_or_default();
        if baseline.side.completeness != Completeness::Complete
            || target.side.completeness != Completeness::Complete
        {
            entries.push(group_entry(
                baseline.lane,
                Some(fingerprint),
                base_group,
                target_group,
                ComparisonKind::Unmatchable,
                "NONE",
                merge_reasons(&baseline.side.reason_codes, &target.side.reason_codes),
                base_evidence,
                target_evidence,
            ));
        } else if base_group.len() > 1 || target_group.len() > 1 {
            entries.push(group_entry(
                baseline.lane,
                Some(fingerprint),
                base_group,
                target_group,
                ComparisonKind::Ambiguous,
                "NONE",
                vec!["DUPLICATE_FINGERPRINT".to_owned()],
                base_evidence,
                target_evidence,
            ));
        } else if base_group.len() == 1 && target_group.len() == 1 {
            entries.push(group_entry(
                baseline.lane,
                Some(fingerprint),
                base_group,
                target_group,
                ComparisonKind::Matched,
                "FINGERPRINT",
                Vec::new(),
                base_evidence,
                target_evidence,
            ));
        } else if base_group.len() == 1 {
            let kind = if target.side.fingerprint_coverage == FingerprintCoverage::Complete {
                ComparisonKind::OnlyInBaseline
            } else {
                ComparisonKind::Unmatchable
            };
            let reason = if kind == ComparisonKind::Unmatchable {
                "TARGET_IDENTITY_INCOMPLETE"
            } else {
                ""
            };
            entries.push(group_entry(
                baseline.lane,
                Some(fingerprint),
                base_group,
                target_group,
                kind,
                "NONE",
                nonempty_reason(reason),
                base_evidence,
                target_evidence,
            ));
        } else {
            let kind = if baseline.side.fingerprint_coverage == FingerprintCoverage::Complete {
                ComparisonKind::OnlyInTarget
            } else {
                ComparisonKind::Unmatchable
            };
            let reason = if kind == ComparisonKind::Unmatchable {
                "BASELINE_IDENTITY_INCOMPLETE"
            } else {
                ""
            };
            entries.push(group_entry(
                baseline.lane,
                Some(fingerprint),
                base_group,
                target_group,
                kind,
                "NONE",
                nonempty_reason(reason),
                base_evidence,
                target_evidence,
            ));
        }
    }
    entries
}

fn unmatchable_entry(
    lane: Lane,
    occurrence: Option<Occurrence<'_>>,
    baseline: bool,
    reason: &str,
) -> Entry {
    let mut baseline_refs = Vec::new();
    let mut target_refs = Vec::new();
    if let Some(occurrence) = occurrence {
        if baseline {
            baseline_refs.push(occurrence.reference());
        } else {
            target_refs.push(occurrence.reference());
        }
    }
    Entry {
        lane,
        comparison_kind: ComparisonKind::Unmatchable,
        fingerprint: None,
        match_basis: "NONE",
        baseline: baseline_refs,
        target: target_refs,
        lifecycle_delta: LifecycleDelta::NotApplicable,
        field_changes: Vec::new(),
        evidence_delta: not_compared(),
        reason_codes: vec![reason.to_owned()],
    }
}

fn group_entry(
    lane: Lane,
    fingerprint: Option<String>,
    mut baseline: Vec<Occurrence<'_>>,
    mut target: Vec<Occurrence<'_>>,
    kind: ComparisonKind,
    basis: &'static str,
    reasons: Vec<String>,
    base_evidence: &RawEvidence,
    target_evidence: &RawEvidence,
) -> Entry {
    baseline.sort_by(occurrence_order);
    target.sort_by(occurrence_order);
    let matched = kind == ComparisonKind::Matched;
    let (lifecycle_delta, field_changes, evidence_delta, lifecycle_reason) = if matched {
        let before = baseline[0].finding;
        let after = target[0].finding;
        let (delta, unknown) = lifecycle(
            before.lifecycle_state.as_str(),
            after.lifecycle_state.as_str(),
        );
        (
            delta,
            field_changes(before, after),
            evidence_delta(
                base_evidence.by_finding.get(&(lane, before.id)),
                target_evidence.by_finding.get(&(lane, after.id)),
            ),
            unknown,
        )
    } else {
        (
            LifecycleDelta::NotApplicable,
            Vec::new(),
            not_compared(),
            None,
        )
    };
    let mut reason_codes = reasons;
    if let Some(reason) = lifecycle_reason {
        reason_codes.push(reason.to_owned());
    }
    reason_codes = sorted_reasons(reason_codes);
    Entry {
        lane,
        comparison_kind: kind,
        fingerprint,
        match_basis: basis,
        baseline: baseline.iter().map(Occurrence::reference).collect(),
        target: target.iter().map(Occurrence::reference).collect(),
        lifecycle_delta,
        field_changes,
        evidence_delta,
        reason_codes,
    }
}

fn lifecycle(before: &str, after: &str) -> (LifecycleDelta, Option<&'static str>) {
    let before_active = matches!(before, "NEW" | "UNCHANGED" | "REINTRODUCED");
    let after_active = matches!(after, "NEW" | "UNCHANGED" | "REINTRODUCED");
    let before_known = before_active || before == "RESOLVED";
    let after_known = after_active || after == "RESOLVED";
    if !before_known || !after_known {
        return (LifecycleDelta::Unknown, Some("LIFECYCLE_UNRECOGNIZED"));
    }
    match (before_active, after_active) {
        (true, true) => (LifecycleDelta::Persisting, None),
        (true, false) => (LifecycleDelta::ResolutionRecorded, None),
        (false, true) => (LifecycleDelta::Reopened, None),
        (false, false) => (LifecycleDelta::UnchangedResolved, None),
    }
}

fn field_changes(before: &Finding, after: &Finding) -> Vec<FieldChange> {
    [
        (
            "severity",
            Some(before.severity.clone()),
            Some(after.severity.clone()),
        ),
        (
            "risk_domain",
            Some(before.risk_domain.clone()),
            Some(after.risk_domain.clone()),
        ),
        (
            "claim",
            Some(before.claim.clone()),
            Some(after.claim.clone()),
        ),
        (
            "impact",
            Some(before.impact.clone()),
            Some(after.impact.clone()),
        ),
        (
            "remediation",
            before.remediation.clone(),
            after.remediation.clone(),
        ),
        (
            "lifecycle_state",
            Some(before.lifecycle_state.clone()),
            Some(after.lifecycle_state.clone()),
        ),
    ]
    .into_iter()
    .filter_map(|(field, before, after)| {
        (before != after).then_some(FieldChange {
            field,
            before,
            after,
        })
    })
    .collect()
}

fn not_compared() -> EvidenceDelta {
    EvidenceDelta {
        status: EvidenceStatus::NotCompared,
        added: Vec::new(),
        removed: Vec::new(),
    }
}

fn evidence_delta(base: Option<&Vec<Value>>, target: Option<&Vec<Value>>) -> EvidenceDelta {
    let mut base_map: BTreeMap<Vec<u8>, (usize, Value)> = BTreeMap::new();
    let mut target_map: BTreeMap<Vec<u8>, (usize, Value)> = BTreeMap::new();
    for value in base.into_iter().flatten() {
        let canonical = canonical_reference(value);
        let key = serde_json::to_vec(&canonical).expect("JSON values are serializable");
        let item = base_map.entry(key).or_insert((0, canonical));
        item.0 += 1;
    }
    for value in target.into_iter().flatten() {
        let canonical = canonical_reference(value);
        let key = serde_json::to_vec(&canonical).expect("JSON values are serializable");
        let item = target_map.entry(key).or_insert((0, canonical));
        item.0 += 1;
    }
    let keys = base_map
        .keys()
        .chain(target_map.keys())
        .cloned()
        .collect::<BTreeSet<_>>();
    let mut removed = Vec::new();
    let mut added = Vec::new();
    for key in keys {
        let base_item = base_map.get(&key);
        let target_item = target_map.get(&key);
        let base_count = base_item.map_or(0, |item| item.0);
        let target_count = target_item.map_or(0, |item| item.0);
        if base_count > target_count {
            if let Some((_, value)) = base_item {
                removed.extend(std::iter::repeat_n(
                    value.clone(),
                    base_count - target_count,
                ));
            }
        } else if target_count > base_count
            && let Some((_, value)) = target_item
        {
            added.extend(std::iter::repeat_n(
                value.clone(),
                target_count - base_count,
            ));
        }
    }
    EvidenceDelta {
        status: if added.is_empty() && removed.is_empty() {
            EvidenceStatus::Unchanged
        } else {
            EvidenceStatus::Changed
        },
        added,
        removed,
    }
}

fn raw_evidence(raw: &Value, review: &ReviewDetail) -> Result<RawEvidence> {
    let mut by_finding = BTreeMap::new();
    if outcome::code_assessment(review).is_some()
        && let Some(code) = raw.get("code_assessment")
    {
        extract_raw_findings(code, Lane::Code, &mut by_finding)?;
    }
    if let Some(assessments) = raw.get("assessments").and_then(Value::as_array) {
        for assessment in assessments {
            extract_raw_findings(assessment, Lane::Environment, &mut by_finding)?;
        }
    }
    Ok(RawEvidence { by_finding })
}

fn extract_raw_findings(
    parent: &Value,
    lane: Lane,
    by_finding: &mut BTreeMap<(Lane, Uuid), Vec<Value>>,
) -> Result<()> {
    let Some(findings) = parent.get("findings").and_then(Value::as_array) else {
        return Ok(());
    };
    for finding in findings {
        let Some(id) = finding.get("id").and_then(Value::as_str) else {
            continue;
        };
        let id = id.parse::<Uuid>()?;
        let evidence = finding
            .get("evidence_refs")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        by_finding.insert((lane, id), evidence);
    }
    Ok(())
}

fn canonical_reference(value: &Value) -> Value {
    let Value::Object(object) = value else {
        return canonical_value(value);
    };
    let optional = [
        "repository_path",
        "start_line",
        "end_line",
        "file_sha256",
        "commit_sha",
        "companion_repository",
        "url",
        "workflow_run_id",
        "workflow_attempt",
        "legacy_text",
    ];
    let mut names = object.keys().cloned().collect::<Vec<_>>();
    names.extend(
        optional
            .iter()
            .filter(|name| !object.contains_key(**name))
            .map(|name| (*name).to_owned()),
    );
    names.sort();
    names.dedup();
    let mut result = Map::new();
    for name in names {
        let normalized = match object.get(&name) {
            Some(value) if name == "commit_sha" => match value {
                Value::String(text) if valid_commit_digest(text) => {
                    Value::String(text.to_ascii_lowercase())
                }
                _ => canonical_value(value),
            },
            Some(value) if name == "file_sha256" => match value {
                Value::String(text) if valid_file_digest(text) => {
                    Value::String(text.to_ascii_lowercase())
                }
                _ => canonical_value(value),
            },
            Some(value) => canonical_value(value),
            None => Value::Null,
        };
        result.insert(name, normalized);
    }
    Value::Object(result)
}

fn canonical_value(value: &Value) -> Value {
    match value {
        Value::Object(object) => {
            let mut names = object.keys().cloned().collect::<Vec<_>>();
            names.sort();
            let mut result = Map::new();
            for name in names {
                let value = object.get(&name).unwrap_or(&Value::Null);
                result.insert(name, canonical_value(value));
            }
            Value::Object(result)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonical_value).collect()),
        _ => value.clone(),
    }
}

fn valid_commit_digest(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn valid_file_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn valid_sha(value: Option<&str>) -> bool {
    value.is_some_and(valid_commit_digest)
}

fn occurrence_order(left: &Occurrence<'_>, right: &Occurrence<'_>) -> std::cmp::Ordering {
    left.assessment_id
        .cmp(&right.assessment_id)
        .then_with(|| left.finding.id.cmp(&right.finding.id))
}

fn entry_order(left: &Entry, right: &Entry) -> std::cmp::Ordering {
    left.lane
        .cmp(&right.lane)
        .then_with(|| match (&left.fingerprint, &right.fingerprint) {
            (Some(left), Some(right)) => left.cmp(right),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => left
                .baseline
                .first()
                .or_else(|| left.target.first())
                .map(|reference| {
                    (
                        reference.assessment_id.as_str(),
                        reference.finding_id.as_str(),
                    )
                })
                .cmp(
                    &right
                        .baseline
                        .first()
                        .or_else(|| right.target.first())
                        .map(|reference| {
                            (
                                reference.assessment_id.as_str(),
                                reference.finding_id.as_str(),
                            )
                        }),
                ),
        })
}

fn sorted_reasons(mut reasons: Vec<String>) -> Vec<String> {
    reasons.retain(|reason| !reason.is_empty());
    reasons.sort();
    reasons.dedup();
    reasons
}

fn nonempty_reason(reason: &str) -> Vec<String> {
    if reason.is_empty() {
        Vec::new()
    } else {
        vec![reason.to_owned()]
    }
}

fn merge_reasons(left: &[String], right: &[String]) -> Vec<String> {
    sorted_reasons(left.iter().chain(right).cloned().collect())
}

fn summarize(entries: &[Entry]) -> Summary {
    let mut summary = Summary::default();
    for entry in entries {
        match entry.comparison_kind {
            ComparisonKind::Matched => summary.matched += 1,
            ComparisonKind::OnlyInBaseline => summary.only_in_baseline += 1,
            ComparisonKind::OnlyInTarget => summary.only_in_target += 1,
            ComparisonKind::Ambiguous => summary.ambiguous += 1,
            ComparisonKind::Unmatchable => summary.unmatchable += 1,
        }
        summary.baseline_occurrences_represented += entry.baseline.len();
        summary.target_occurrences_represented += entry.target.len();
        match entry.lifecycle_delta {
            LifecycleDelta::Persisting => summary.persisting += 1,
            LifecycleDelta::ResolutionRecorded => summary.resolution_recorded += 1,
            LifecycleDelta::Reopened => summary.reopened += 1,
            LifecycleDelta::UnchangedResolved => summary.unchanged_resolved += 1,
            LifecycleDelta::Unknown | LifecycleDelta::NotApplicable => {}
        }
    }
    summary
}

#[cfg(test)]
mod tests;
