use std::collections::BTreeMap;

use serde_json::json;
use uuid::Uuid;

use super::{
    ComparisonKind, Completeness, Entry, EvidenceStatus, FingerprintCoverage, Lane, LifecycleDelta,
    RawEvidence, canonical_reference, code_state, compare_lane, environment_state, evidence_delta,
    fingerprint_coverage, lifecycle, raw_evidence, reject_duplicate_assessments,
    reject_duplicate_occurrences, summarize, valid_commit_digest, valid_file_digest,
};
use crate::model::{
    Assessment, Check, Checks, CodeAssessment, CodeAssessmentRead, CodeAssessmentStatus, Finding,
    ReviewDetail,
};

const BASE_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HEAD_SHA: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn id(number: u128) -> Uuid {
    Uuid::from_u128(number)
}

fn finding(number: u128, fingerprint: Option<&str>, lifecycle: &str) -> Finding {
    Finding {
        id: id(number),
        finding_fingerprint: fingerprint.map(str::to_owned),
        severity: "WARNING".to_owned(),
        risk_domain: "logic".to_owned(),
        claim: "the operation can fail".to_owned(),
        impact: "an invalid result can be returned".to_owned(),
        lifecycle_state: lifecycle.to_owned(),
        remediation: Some("validate the result".to_owned()),
        evidence_refs: Vec::new(),
    }
}

fn code_review(findings: Vec<Finding>) -> ReviewDetail {
    review_with_code(
        findings,
        BASE_SHA,
        HEAD_SHA,
        CodeAssessmentStatus::Completed,
        None,
    )
}

fn review_with_code(
    findings: Vec<Finding>,
    code_base: &str,
    code_head: &str,
    status: CodeAssessmentStatus,
    reason_codes: Option<Vec<String>>,
) -> ReviewDetail {
    ReviewDetail {
        id: id(1),
        kind: "PULL_REQUEST".to_owned(),
        status: "COMPLETED".to_owned(),
        assessment_count: 0,
        assessments: Vec::new(),
        code_assessment: Some(CodeAssessmentRead::Recorded(CodeAssessment {
            id: id(2),
            status,
            base_commit_sha: code_base.to_owned(),
            head_commit_sha: code_head.to_owned(),
            findings,
            incompleteness_kind: None,
            reason_codes,
        })),
        base_commit_sha: Some(BASE_SHA.to_owned()),
        head_commit_sha: Some(HEAD_SHA.to_owned()),
        open_items: None,
        pull_request_number: Some(42),
        repository_id: Some(id(3)),
        repository_full_name: Some("acme/web".to_owned()),
        run_number: Some(1),
        subjects: Vec::new(),
        local_reverifications: Vec::new(),
    }
}

fn complete_assessment(number: u128, findings: Vec<Finding>) -> Assessment {
    Assessment {
        id: id(number),
        environment_display_name: "production".to_owned(),
        status: "COMPLETED".to_owned(),
        findings,
        checks: Checks {
            receipt_recorded: true,
            status: "READY".to_owned(),
            families: vec![Check {
                name: "deployment".to_owned(),
                outcome: "READY".to_owned(),
                lifecycle: "GATING".to_owned(),
                detail: None,
                unresolved_reason: None,
            }],
        },
        incompleteness_kind: None,
        reason_codes: None,
        release_evidence_gap: None,
    }
}

fn environment_review(assessments: Vec<Assessment>, count: i64) -> ReviewDetail {
    ReviewDetail {
        id: id(1),
        kind: "PULL_REQUEST".to_owned(),
        status: "COMPLETED".to_owned(),
        assessment_count: count,
        assessments,
        code_assessment: None,
        base_commit_sha: Some(BASE_SHA.to_owned()),
        head_commit_sha: Some(HEAD_SHA.to_owned()),
        open_items: None,
        pull_request_number: Some(42),
        repository_id: Some(id(3)),
        repository_full_name: Some("acme/web".to_owned()),
        run_number: Some(1),
        subjects: Vec::new(),
        local_reverifications: Vec::new(),
    }
}

fn no_evidence() -> RawEvidence {
    RawEvidence {
        by_finding: BTreeMap::new(),
    }
}

fn entries(baseline: &ReviewDetail, target: &ReviewDetail) -> Vec<Entry> {
    compare_lane(
        code_state(baseline),
        code_state(target),
        &no_evidence(),
        &no_evidence(),
    )
}

fn environment_entries(baseline: &ReviewDetail, target: &ReviewDetail) -> Vec<Entry> {
    compare_lane(
        environment_state(baseline),
        environment_state(target),
        &no_evidence(),
        &no_evidence(),
    )
}

#[test]
fn opaque_fingerprints_are_exact_and_whitespace_only_is_unmatchable() {
    let baseline = code_review(vec![
        finding(10, Some("Case"), "NEW"),
        finding(11, Some(" fp"), "NEW"),
        finding(12, Some("   "), "NEW"),
    ]);
    let target = code_review(vec![
        finding(20, Some("case"), "NEW"),
        finding(21, Some("fp "), "NEW"),
    ]);

    let report_entries = entries(&baseline, &target);
    assert!(
        !report_entries
            .iter()
            .any(|entry| entry.comparison_kind == ComparisonKind::Matched)
    );
    assert!(report_entries.iter().any(|entry| {
        entry.fingerprint.as_deref() == Some("Case")
            && entry.comparison_kind == ComparisonKind::OnlyInBaseline
    }));
    assert!(report_entries.iter().any(|entry| {
        entry.fingerprint.as_deref() == Some("case")
            && entry.comparison_kind == ComparisonKind::Unmatchable
            && entry.reason_codes == ["BASELINE_IDENTITY_INCOMPLETE"]
    }));
    assert!(report_entries.iter().any(|entry| {
        entry.fingerprint.is_none()
            && entry.comparison_kind == ComparisonKind::Unmatchable
            && entry.reason_codes == ["FINGERPRINT_UNAVAILABLE"]
    }));
}

#[test]
fn lifecycle_transitions_cover_both_directions_and_unknown_values() {
    for (before, after, expected) in [
        ("NEW", "UNCHANGED", LifecycleDelta::Persisting),
        ("UNCHANGED", "RESOLVED", LifecycleDelta::ResolutionRecorded),
        ("RESOLVED", "REINTRODUCED", LifecycleDelta::Reopened),
        ("RESOLVED", "RESOLVED", LifecycleDelta::UnchangedResolved),
        ("MYSTERY", "NEW", LifecycleDelta::Unknown),
        ("NEW", "MYSTERY", LifecycleDelta::Unknown),
    ] {
        let (delta, reason) = lifecycle(before, after);
        assert_eq!(delta, expected, "{before} -> {after}");
        assert_eq!(reason.is_some(), expected == LifecycleDelta::Unknown);
    }
}

#[test]
fn identity_coverage_distinguishes_empty_complete_and_unavailable() {
    assert_eq!(fingerprint_coverage(&[]), FingerprintCoverage::Complete);

    let unavailable = ReviewDetail {
        code_assessment: None,
        ..code_review(Vec::new())
    };
    let state = code_state(&unavailable);
    assert_eq!(state.side.completeness, Completeness::Unavailable);
    assert_eq!(state.side.fingerprint_coverage, FingerprintCoverage::None);
    assert_eq!(state.side.visible_occurrences, None);
    assert_eq!(state.side.reason_codes, ["CODE_ASSESSMENT_UNAVAILABLE"]);
}

#[test]
fn environment_state_distinguishes_unavailable_from_complete_empty_assessment() {
    let unavailable = environment_review(Vec::new(), 0);
    let unavailable_state = environment_state(&unavailable);
    assert!(unavailable_state.side.assessment_ids.is_empty());
    assert_eq!(
        unavailable_state.side.completeness,
        Completeness::Unavailable
    );
    assert_eq!(
        unavailable_state.side.fingerprint_coverage,
        FingerprintCoverage::None
    );
    assert_eq!(unavailable_state.side.visible_occurrences, None);
    assert_eq!(
        unavailable_state.side.reason_codes,
        ["ENVIRONMENT_ASSESSMENT_UNAVAILABLE"]
    );

    let complete_empty = environment_review(vec![complete_assessment(4, Vec::new())], 1);
    let complete_state = environment_state(&complete_empty);
    assert_eq!(complete_state.side.completeness, Completeness::Complete);
    assert_eq!(
        complete_state.side.fingerprint_coverage,
        FingerprintCoverage::Complete
    );
    assert_eq!(complete_state.side.visible_occurrences, Some(0));
    assert!(complete_state.side.reason_codes.is_empty());
}

#[test]
fn unavailable_environment_side_blocks_pairing_in_both_directions() {
    let available = environment_review(
        vec![complete_assessment(
            5,
            vec![finding(50, Some("environment-only"), "NEW")],
        )],
        1,
    );
    let unavailable = environment_review(Vec::new(), 0);

    for (baseline, target) in [(&available, &unavailable), (&unavailable, &available)] {
        let report_entries = environment_entries(baseline, target);
        assert_eq!(report_entries.len(), 1);
        let entry = &report_entries[0];
        assert_eq!(entry.comparison_kind, ComparisonKind::Unmatchable);
        assert_eq!(entry.reason_codes, ["ENVIRONMENT_ASSESSMENT_UNAVAILABLE"]);
        assert!(entry.field_changes.is_empty());
        assert_eq!(entry.lifecycle_delta, LifecycleDelta::NotApplicable);
        assert_eq!(entry.evidence_delta.status, EvidenceStatus::NotCompared);
        assert!(entry.evidence_delta.added.is_empty());
        assert!(entry.evidence_delta.removed.is_empty());
    }
}

#[test]
fn duplicate_fingerprints_keep_complete_coverage_and_unrelated_one_sided_findings() {
    let code_baseline = code_review(vec![
        finding(80, Some("duplicate"), "NEW"),
        finding(81, Some("duplicate"), "NEW"),
        finding(82, Some("baseline-only"), "NEW"),
    ]);
    let code_target = code_review(vec![finding(83, Some("duplicate"), "UNCHANGED")]);
    assert_eq!(
        code_state(&code_baseline).side.fingerprint_coverage,
        FingerprintCoverage::Complete
    );
    assert_eq!(
        code_state(&code_target).side.fingerprint_coverage,
        FingerprintCoverage::Complete
    );
    let code_entries = entries(&code_baseline, &code_target);
    assert!(code_entries.iter().any(|entry| {
        entry.fingerprint.as_deref() == Some("duplicate")
            && entry.comparison_kind == ComparisonKind::Ambiguous
            && entry.reason_codes == ["DUPLICATE_FINGERPRINT"]
    }));
    assert!(code_entries.iter().any(|entry| {
        entry.fingerprint.as_deref() == Some("baseline-only")
            && entry.comparison_kind == ComparisonKind::OnlyInBaseline
            && entry.reason_codes.is_empty()
    }));

    let code_reverse_baseline = code_review(vec![finding(84, Some("duplicate"), "NEW")]);
    let code_reverse_target = code_review(vec![
        finding(85, Some("duplicate"), "UNCHANGED"),
        finding(86, Some("duplicate"), "UNCHANGED"),
        finding(87, Some("target-only"), "NEW"),
    ]);
    assert_eq!(
        code_state(&code_reverse_baseline).side.fingerprint_coverage,
        FingerprintCoverage::Complete
    );
    assert_eq!(
        code_state(&code_reverse_target).side.fingerprint_coverage,
        FingerprintCoverage::Complete
    );
    let code_reverse_entries = entries(&code_reverse_baseline, &code_reverse_target);
    assert!(code_reverse_entries.iter().any(|entry| {
        entry.fingerprint.as_deref() == Some("duplicate")
            && entry.comparison_kind == ComparisonKind::Ambiguous
    }));
    assert!(code_reverse_entries.iter().any(|entry| {
        entry.fingerprint.as_deref() == Some("target-only")
            && entry.comparison_kind == ComparisonKind::OnlyInTarget
            && entry.reason_codes.is_empty()
    }));

    let environment_baseline = environment_review(
        vec![complete_assessment(
            88,
            vec![
                finding(880, Some("duplicate"), "NEW"),
                finding(881, Some("duplicate"), "NEW"),
                finding(882, Some("baseline-only"), "NEW"),
            ],
        )],
        1,
    );
    let environment_target = environment_review(
        vec![complete_assessment(
            89,
            vec![finding(883, Some("duplicate"), "UNCHANGED")],
        )],
        1,
    );
    assert_eq!(
        environment_state(&environment_baseline)
            .side
            .fingerprint_coverage,
        FingerprintCoverage::Complete
    );
    assert_eq!(
        environment_state(&environment_target)
            .side
            .fingerprint_coverage,
        FingerprintCoverage::Complete
    );
    let environment_report_entries =
        environment_entries(&environment_baseline, &environment_target);
    assert!(environment_report_entries.iter().any(|entry| {
        entry.fingerprint.as_deref() == Some("duplicate")
            && entry.comparison_kind == ComparisonKind::Ambiguous
    }));
    assert!(environment_report_entries.iter().any(|entry| {
        entry.fingerprint.as_deref() == Some("baseline-only")
            && entry.comparison_kind == ComparisonKind::OnlyInBaseline
            && entry.reason_codes.is_empty()
    }));

    let environment_reverse_baseline = environment_review(
        vec![complete_assessment(
            90,
            vec![finding(884, Some("duplicate"), "NEW")],
        )],
        1,
    );
    let environment_reverse_target = environment_review(
        vec![complete_assessment(
            91,
            vec![
                finding(885, Some("duplicate"), "UNCHANGED"),
                finding(886, Some("duplicate"), "UNCHANGED"),
                finding(887, Some("target-only"), "NEW"),
            ],
        )],
        1,
    );
    assert_eq!(
        environment_state(&environment_reverse_baseline)
            .side
            .fingerprint_coverage,
        FingerprintCoverage::Complete
    );
    assert_eq!(
        environment_state(&environment_reverse_target)
            .side
            .fingerprint_coverage,
        FingerprintCoverage::Complete
    );
    let environment_reverse_entries =
        environment_entries(&environment_reverse_baseline, &environment_reverse_target);
    assert!(environment_reverse_entries.iter().any(|entry| {
        entry.fingerprint.as_deref() == Some("duplicate")
            && entry.comparison_kind == ComparisonKind::Ambiguous
    }));
    assert!(environment_reverse_entries.iter().any(|entry| {
        entry.fingerprint.as_deref() == Some("target-only")
            && entry.comparison_kind == ComparisonKind::OnlyInTarget
            && entry.reason_codes.is_empty()
    }));

    let mixed_duplicate_and_missing_target = code_review(vec![
        finding(92, Some("duplicate"), "UNCHANGED"),
        finding(93, Some("duplicate"), "UNCHANGED"),
        finding(94, None, "NEW"),
    ]);
    let mixed_entries = entries(
        &code_review(vec![finding(95, Some("baseline-only"), "NEW")]),
        &mixed_duplicate_and_missing_target,
    );
    assert!(mixed_entries.iter().any(|entry| {
        entry.fingerprint.as_deref() == Some("baseline-only")
            && entry.comparison_kind == ComparisonKind::Unmatchable
            && entry.reason_codes == ["TARGET_IDENTITY_INCOMPLETE"]
    }));
    assert!(mixed_entries.iter().any(|entry| {
        entry.fingerprint.is_none()
            && entry.comparison_kind == ComparisonKind::Unmatchable
            && entry.reason_codes == ["FINGERPRINT_UNAVAILABLE"]
    }));
}

#[test]
fn incomplete_lane_withholds_pairing_and_all_deltas() {
    let baseline = review_with_code(
        vec![finding(30, Some("same"), "NEW")],
        BASE_SHA,
        HEAD_SHA,
        CodeAssessmentStatus::Completed,
        Some(vec!["OUT_OF_CREDITS".to_owned()]),
    );
    let target = code_review(vec![finding(31, Some("same"), "RESOLVED")]);

    let report_entries = entries(&baseline, &target);
    let entry = report_entries
        .iter()
        .find(|entry| entry.fingerprint.as_deref() == Some("same"))
        .unwrap();
    assert_eq!(entry.comparison_kind, ComparisonKind::Unmatchable);
    assert_eq!(entry.match_basis, "NONE");
    assert_eq!(entry.lifecycle_delta, LifecycleDelta::NotApplicable);
    assert!(entry.field_changes.is_empty());
    assert_eq!(entry.evidence_delta.status, EvidenceStatus::NotCompared);
    assert!(entry.reason_codes.contains(&"OUT_OF_CREDITS".to_owned()));
}

#[test]
fn unique_matches_survive_unrelated_missing_identity_but_one_sided_presence_is_blocked() {
    let baseline = code_review(vec![
        finding(40, Some("match"), "NEW"),
        finding(41, Some("only-baseline"), "NEW"),
    ]);
    let target = code_review(vec![
        finding(42, Some("match"), "UNCHANGED"),
        finding(43, None, "NEW"),
    ]);

    let report_entries = entries(&baseline, &target);
    let matched = report_entries
        .iter()
        .find(|entry| entry.fingerprint.as_deref() == Some("match"))
        .unwrap();
    assert_eq!(matched.comparison_kind, ComparisonKind::Matched);
    assert!(report_entries.iter().any(|entry| {
        entry.fingerprint.as_deref() == Some("only-baseline")
            && entry.comparison_kind == ComparisonKind::Unmatchable
            && entry.reason_codes == ["TARGET_IDENTITY_INCOMPLETE"]
    }));
    assert_eq!(
        report_entries
            .iter()
            .filter(|entry| entry.fingerprint.is_none())
            .count(),
        1
    );
}

#[test]
fn code_visibility_and_environment_inventory_gates_are_separate() {
    let withheld = finding(50, Some("hidden"), "NEW");
    let mut withheld_review = code_review(vec![withheld]);
    if let Some(CodeAssessmentRead::Recorded(code)) = withheld_review.code_assessment.as_mut() {
        code.findings[0].risk_domain = "[withheld: environment value]".to_owned();
    }
    let withheld_state = code_state(&withheld_review);
    assert_eq!(withheld_state.side.completeness, Completeness::Unavailable);
    assert_eq!(withheld_state.side.visible_occurrences, None);

    let mismatched = review_with_code(
        vec![finding(51, Some("mismatch"), "NEW")],
        "cccccccccccccccccccccccccccccccccccccccc",
        HEAD_SHA,
        CodeAssessmentStatus::Completed,
        None,
    );
    assert_eq!(
        code_state(&mismatched).side.completeness,
        Completeness::Unavailable
    );

    let incomplete_inventory = environment_review(Vec::new(), 1);
    let inventory_state = environment_state(&incomplete_inventory);
    assert_eq!(inventory_state.side.completeness, Completeness::Gapped);
    assert_eq!(
        inventory_state.side.fingerprint_coverage,
        FingerprintCoverage::Complete
    );
    assert_eq!(inventory_state.side.visible_occurrences, Some(0));
    assert_eq!(
        inventory_state.side.reason_codes,
        ["ASSESSMENT_HISTORY_UNAVAILABLE"]
    );
}

#[test]
fn duplicate_occurrence_and_assessment_ids_are_hard_errors() {
    let duplicate_findings = vec![
        finding(60, Some("one"), "NEW"),
        finding(60, Some("two"), "NEW"),
    ];
    let duplicate_review = code_review(duplicate_findings);
    let code = code_state(&duplicate_review);
    let error = reject_duplicate_occurrences(&code.occurrences, Lane::Code).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("duplicate CODE finding occurrence ID")
    );

    let duplicate_assessment = environment_review(
        vec![
            complete_assessment(61, Vec::new()),
            complete_assessment(61, Vec::new()),
        ],
        2,
    );
    let error = reject_duplicate_assessments(&duplicate_assessment).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("duplicate ENVIRONMENT assessment ID")
    );
}

#[test]
fn canonical_evidence_fills_optional_nulls_and_sorts_nested_object_keys() {
    let absent =
        json!({"kind": "repository_file", "label": "citation", "nested": {"z": 1, "a": 2}});
    let explicit = json!({
        "nested": {"a": 2, "z": 1},
        "label": "citation",
        "kind": "repository_file",
        "repository_path": null,
        "start_line": null,
        "end_line": null,
        "file_sha256": null,
        "commit_sha": null,
        "companion_repository": null,
        "url": null,
        "workflow_run_id": null,
        "workflow_attempt": null,
        "legacy_text": null
    });
    assert_eq!(canonical_reference(&absent), canonical_reference(&explicit));
    let nested = canonical_reference(&absent);
    assert_eq!(
        nested["nested"]
            .as_object()
            .unwrap()
            .keys()
            .collect::<Vec<_>>(),
        vec!["a", "z"]
    );
}

#[test]
fn evidence_references_are_order_insensitive_but_multiplicity_sensitive() {
    let first = json!({"kind": "file", "label": "a"});
    let second = json!({"kind": "file", "label": "b"});
    let baseline = vec![first.clone(), second.clone(), first.clone()];
    let reordered = vec![second.clone(), first.clone()];
    let delta = evidence_delta(Some(&baseline), Some(&reordered));
    assert_eq!(delta.status, EvidenceStatus::Changed);
    assert!(delta.added.is_empty());
    assert_eq!(delta.removed, vec![canonical_reference(&first)]);

    let same_items = vec![second, first];
    assert_eq!(
        evidence_delta(Some(&baseline[0..2].to_vec()), Some(&same_items)).status,
        EvidenceStatus::Unchanged
    );
}

#[test]
fn digest_normalization_is_length_strict_and_does_not_touch_nested_extensions() {
    let commit40 = "A".repeat(40);
    let commit64 = "B".repeat(64);
    let file64 = "C".repeat(64);
    let invalid_commit = "G".repeat(40);
    let invalid_file = "D".repeat(63);
    let value = json!({
        "commit_sha": commit40,
        "file_sha256": file64,
        "nested_extension": {"commit_sha": commit64},
        "invalid_commit": invalid_commit,
        "invalid_file": invalid_file
    });
    let canonical = canonical_reference(&value);
    assert_eq!(canonical["commit_sha"], commit40.to_ascii_lowercase());
    assert_eq!(canonical["file_sha256"], file64.to_ascii_lowercase());
    assert_eq!(canonical["nested_extension"]["commit_sha"], commit64);
    assert_eq!(canonical["invalid_commit"], "G".repeat(40));
    assert_eq!(canonical["invalid_file"], "D".repeat(63));
    assert!(valid_commit_digest(&commit40));
    assert!(valid_commit_digest(&commit64));
    assert!(valid_file_digest(&file64));
    assert!(!valid_commit_digest(&"A".repeat(39)));
    assert!(!valid_file_digest(&"A".repeat(40)));
}

#[test]
fn equivalent_reference_reordering_emits_deterministic_canonical_arrays() {
    let a = json!({"label": "a", "kind": "file", "future": {"b": 2, "a": 1}});
    let b = json!({"kind": "file", "label": "b"});
    let first = evidence_delta(
        Some(&vec![a.clone(), b.clone()]),
        Some(&vec![b.clone(), a.clone()]),
    );
    let second = evidence_delta(Some(&vec![b, a]), Some(&vec![]));
    assert_eq!(first.status, EvidenceStatus::Unchanged);
    assert!(first.added.is_empty());
    assert!(first.removed.is_empty());
    assert_eq!(
        second.removed,
        vec![
            canonical_reference(&json!({"kind": "file", "label": "a", "future": {"a": 1, "b": 2}})),
            canonical_reference(&json!({"kind": "file", "label": "b"}))
        ]
    );
}

#[test]
fn withheld_code_raw_evidence_is_not_promoted_to_visible_occurrences() {
    let unavailable = ReviewDetail {
        code_assessment: Some(CodeAssessmentRead::Unavailable(json!({
            "id": id(70),
            "findings": [{
                "id": id(71),
                "finding_fingerprint": "hidden",
                "evidence_refs": [{"kind": "file", "label": "redacted"}]
            }]
        }))),
        ..code_review(Vec::new())
    };
    let raw = json!({
        "code_assessment": {
            "findings": [{
                "id": id(71),
                "evidence_refs": [{"kind": "file", "label": "redacted"}]
            }]
        }
    });
    let evidence = raw_evidence(&raw, &unavailable).unwrap();
    assert!(evidence.by_finding.is_empty());
    assert_eq!(code_state(&unavailable).occurrences.len(), 0);
}

#[test]
fn large_inventory_represents_every_occurrence_once_and_is_deterministic() {
    const COUNT: usize = 2048;
    let baseline_findings = (0..COUNT)
        .map(|index| {
            finding(
                1_000 + index as u128,
                Some(&format!("fp-{index:04}")),
                "NEW",
            )
        })
        .collect::<Vec<_>>();
    let target_findings = (0..COUNT)
        .map(|index| {
            finding(
                10_000 + index as u128,
                Some(&format!("fp-{index:04}")),
                "UNCHANGED",
            )
        })
        .collect::<Vec<_>>();
    let mut reversed_target = target_findings;
    reversed_target.reverse();

    let baseline = code_review(baseline_findings);
    let target_a = code_review(reversed_target);
    let target_b = code_review(
        (0..COUNT)
            .map(|index| {
                finding(
                    10_000 + index as u128,
                    Some(&format!("fp-{index:04}")),
                    "UNCHANGED",
                )
            })
            .collect(),
    );
    let first = entries(&baseline, &target_a);
    let second = entries(&baseline, &target_b);
    assert_eq!(first, second);
    assert_eq!(first.len(), COUNT);
    assert!(
        first
            .iter()
            .all(|entry| entry.comparison_kind == ComparisonKind::Matched)
    );
    let summary = summarize(&first);
    assert_eq!(summary.matched, COUNT);
    assert_eq!(summary.baseline_occurrences_represented, COUNT);
    assert_eq!(summary.target_occurrences_represented, COUNT);
}
