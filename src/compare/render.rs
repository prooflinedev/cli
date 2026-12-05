//! Presentation of recorded findings, never a merge or fix-verification verdict.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write as _;

use serde_json::Value;
use uuid::Uuid;

use super::{
    ComparisonKind, Completeness, Entry, EvidenceStatus, FingerprintCoverage, Lane, LifecycleDelta,
    OccurrenceRef, Outcome, Report, Snapshot,
};
use crate::text::one_line;

pub(super) fn write(report: &Report, json: bool) -> anyhow::Result<()> {
    let output = if json {
        safe_json(report)?
    } else {
        text(report)
    };
    writeln!(std::io::stdout().lock(), "{output}")?;
    Ok(())
}

/// Escaping serialized characters keeps every decoded value intact, including
/// extension properties, while making JSON safe to display on a terminal.
fn safe_json(report: &Report) -> serde_json::Result<String> {
    Ok(escape_json(&serde_json::to_string(report)?))
}

fn escape_json(serialized: &str) -> String {
    let mut output = String::with_capacity(serialized.len());
    for character in serialized.chars() {
        if character.is_control()
            || matches!(character as u32, 0x061C | 0x200E..=0x200F | 0x202A..=0x202E | 0x2066..=0x2069)
        {
            write!(output, "\\u{:04x}", character as u32).expect("writing to a String cannot fail");
        } else {
            output.push(character);
        }
    }
    output
}

fn text(report: &Report) -> String {
    let review = &report.target.review;
    let name = review["repository_full_name"]
        .as_str()
        .unwrap_or("repository");
    let mut lines = vec![format!(
        "{} PR #{} — retained review comparison",
        one_line(name),
        review["pull_request_number"]
    )];
    snapshot(&mut lines, "Baseline", &report.baseline);
    snapshot(&mut lines, "Target", &report.target);
    let outcome = match report.outcome {
        Outcome::Complete => "COMPLETE",
        Outcome::Partial => "PARTIAL",
    };
    lines.push(format!(
        "Comparison: {outcome} (recorded findings; not a merge or fix-verification verdict)"
    ));
    for warning in &report.warnings {
        lines.push(format!("Note: {}", one_line(warning)));
    }
    for lane in &report.lane_reports {
        let name = lane_name(lane.lane);
        if lane.lane == Lane::Environment {
            lines.push("ENVIRONMENT: Review-wide series comparison; same-environment attribution is not established".to_owned());
        }
        for (label, side) in [("baseline", &lane.baseline), ("target", &lane.target)] {
            if side.completeness != Completeness::Complete {
                lines.push(format!(
                    "{name} {label}: {} ({})",
                    completeness_name(side.completeness),
                    one_line(&side.reason_codes.join(", "))
                ));
            } else if side.fingerprint_coverage != FingerprintCoverage::Complete {
                lines.push(format!(
                    "{name} {label}: fingerprint coverage {}; identity comparison is partial",
                    coverage_name(side.fingerprint_coverage)
                ));
            } else if side.visible_occurrences == Some(0) {
                lines.push(format!(
                    "{name} {label}: No retained occurrences in this compared lane"
                ));
            }
        }
    }
    let baseline = findings(&report.baseline.review);
    let target = findings(&report.target.review);
    for (section, title) in [
        (0, "Newly reported relative to baseline"),
        (1, "Reported in both"),
        (2, "Recorded resolved series"),
        (3, "Not re-observed in target (not proof of resolution)"),
        (4, "Ambiguous or unmatchable series"),
    ] {
        let entries: Vec<_> = report
            .entries
            .iter()
            .filter(|entry| section_rank(entry) == section)
            .collect();
        if entries.is_empty() {
            continue;
        }
        lines.push(String::new());
        lines.push(format!("{title}: {}", entries.len()));
        for entry in entries {
            lines.push(format!(
                "  {} fingerprint: {}",
                lane_name(entry.lane),
                one_line(entry.fingerprint.as_deref().unwrap_or("not retained"))
            ));
            for (side, occurrences, index) in [
                ("baseline", &entry.baseline, &baseline),
                ("target", &entry.target, &target),
            ] {
                for occurrence in occurrences {
                    occurrence_line(&mut lines, entry.lane, side, occurrence, index);
                }
            }
            if entry.comparison_kind == ComparisonKind::Matched {
                lines.push(format!(
                    "    recorded lifecycle: {}",
                    lifecycle_name(entry.lifecycle_delta)
                ));
                if matches!(
                    entry.lifecycle_delta,
                    LifecycleDelta::ResolutionRecorded | LifecycleDelta::UnchangedResolved
                ) {
                    lines.push(
                        "    This command did not re-verify the fix at the target commit."
                            .to_owned(),
                    );
                }
                if !entry.field_changes.is_empty() {
                    let fields: Vec<_> = entry
                        .field_changes
                        .iter()
                        .map(|change| change.field)
                        .collect();
                    lines.push(format!("    fields changed: {}", fields.join(", ")));
                    if let Some(changes) = enum_field_changes(&entry.field_changes) {
                        lines.push(format!("    enum fields changed: {changes}"));
                    }
                }
                if entry.evidence_delta.status == EvidenceStatus::Changed {
                    lines.push(format!("    published evidence references: {} added, {} removed (contents not fetched)", entry.evidence_delta.added.len(), entry.evidence_delta.removed.len()));
                }
            }
            if !entry.reason_codes.is_empty() {
                lines.push(format!(
                    "    reasons: {}",
                    one_line(&entry.reason_codes.join(", "))
                ));
            }
        }
    }
    lines.push(String::new());
    lines.push(format!(
        "Represented visible occurrences: baseline {}, target {}",
        report.summary.baseline_occurrences_represented,
        report.summary.target_occurrences_represented
    ));
    lines.push(format!(
        "Baseline: {}",
        one_line(&report.baseline.review_url)
    ));
    lines.push(format!("Target:   {}", one_line(&report.target.review_url)));
    lines.join("\n")
}

fn snapshot(lines: &mut Vec<String>, label: &str, snapshot: &Snapshot) {
    let review = &snapshot.review;
    let id = review["id"].as_str().unwrap_or("unknown");
    let run = review["run_number"]
        .as_i64()
        .map_or_else(|| "not retained".to_owned(), |run| run.to_string());
    let head = review["head_commit_sha"].as_str().map_or_else(
        || "not retained".to_owned(),
        |head| head.chars().take(12).collect(),
    );
    lines.push(format!(
        "{label}: review {}, run {run}, head {}",
        one_line(id),
        one_line(&head)
    ));
}

type FindingIndex<'a> = BTreeMap<(Lane, Uuid, Uuid), &'a Value>;

fn findings(review: &Value) -> FindingIndex<'_> {
    let mut result = BTreeMap::new();
    let assessments = review["assessments"].as_array().into_iter().flatten();
    for (lane, assessment) in assessments
        .map(|assessment| (Lane::Environment, assessment))
        .chain(std::iter::once((Lane::Code, &review["code_assessment"])))
    {
        if let Some(id) = assessment["id"]
            .as_str()
            .and_then(|id| Uuid::parse_str(id).ok())
        {
            for finding in assessment["findings"].as_array().into_iter().flatten() {
                if let Some(finding_id) = finding["id"]
                    .as_str()
                    .and_then(|id| Uuid::parse_str(id).ok())
                {
                    result.insert((lane, id, finding_id), finding);
                }
            }
        }
    }
    result
}

fn occurrence_line(
    lines: &mut Vec<String>,
    lane: Lane,
    side: &str,
    occurrence: &OccurrenceRef,
    index: &FindingIndex<'_>,
) {
    let environment = occurrence
        .environment_display_name
        .as_deref()
        .map_or_else(String::new, |name| format!(" [{}]", one_line(name)));
    lines.push(format!(
        "    {side} finding: {} (assessment {}){environment}",
        one_line(&occurrence.finding_id),
        one_line(&occurrence.assessment_id)
    ));
    let finding = Uuid::parse_str(&occurrence.assessment_id)
        .ok()
        .zip(Uuid::parse_str(&occurrence.finding_id).ok())
        .and_then(|(assessment, finding)| index.get(&(lane, assessment, finding)));
    if let Some(finding) = finding {
        let severity = finding["severity"].as_str().unwrap_or("unknown");
        let claim = finding["claim"].as_str().unwrap_or("not retained");
        let lifecycle = finding["lifecycle_state"].as_str().unwrap_or("unknown");
        lines.push(format!(
            "      {}: {} (recorded {})",
            one_line(severity),
            one_line(claim),
            one_line(lifecycle)
        ));
    }
}

pub(super) const fn lane_name(lane: Lane) -> &'static str {
    match lane {
        Lane::Code => "CODE",
        Lane::Environment => "ENVIRONMENT",
    }
}

const fn completeness_name(completeness: Completeness) -> &'static str {
    match completeness {
        Completeness::Complete => "COMPLETE",
        Completeness::Gapped => "GAPPED",
        Completeness::Unavailable => "UNAVAILABLE",
    }
}

const fn coverage_name(coverage: FingerprintCoverage) -> &'static str {
    match coverage {
        FingerprintCoverage::Complete => "COMPLETE",
        FingerprintCoverage::Partial => "PARTIAL",
        FingerprintCoverage::None => "NONE",
    }
}

fn enum_field_changes(changes: &[super::FieldChange]) -> Option<String> {
    let values = changes
        .iter()
        .filter(|change| matches!(change.field, "severity" | "lifecycle_state"))
        .map(|change| {
            format!(
                "{}: {} -> {}",
                change.field,
                one_line(change.before.as_deref().unwrap_or("not retained")),
                one_line(change.after.as_deref().unwrap_or("not retained"))
            )
        })
        .collect::<Vec<_>>();
    (!values.is_empty()).then_some(values.join(", "))
}

const fn lifecycle_name(lifecycle: LifecycleDelta) -> &'static str {
    match lifecycle {
        LifecycleDelta::Persisting => "PERSISTING",
        LifecycleDelta::ResolutionRecorded => "RESOLUTION_RECORDED",
        LifecycleDelta::Reopened => "REOPENED",
        LifecycleDelta::UnchangedResolved => "UNCHANGED_RESOLVED",
        LifecycleDelta::Unknown => "UNKNOWN",
        LifecycleDelta::NotApplicable => "NOT_APPLICABLE",
    }
}

const fn section_rank(entry: &Entry) -> u8 {
    match entry.comparison_kind {
        ComparisonKind::OnlyInTarget => 0,
        ComparisonKind::Matched => match entry.lifecycle_delta {
            LifecycleDelta::ResolutionRecorded | LifecycleDelta::UnchangedResolved => 2,
            _ => 1,
        },
        ComparisonKind::OnlyInBaseline => 3,
        ComparisonKind::Ambiguous | ComparisonKind::Unmatchable => 4,
    }
}

#[cfg(test)]
mod tests {
    use super::{escape_json, findings, occurrence_line, text};
    use crate::compare::{
        ComparisonKind, Completeness, EvidenceDelta, EvidenceStatus, FieldChange,
        FingerprintCoverage, Lane, LaneReport, LaneSide, LifecycleDelta, OccurrenceRef, Outcome,
        Report, Snapshot, Summary,
    };

    #[test]
    fn json_escapes_controls_without_changing_decoded_values() {
        let original =
            serde_json::json!({"extension": "\u{1b}\u{7f}\u{85}\u{61c}\u{202e}\u{2066}Café\n\t"});
        let serialized = serde_json::to_string(&original).unwrap();
        let output = escape_json(&serialized);
        assert!(!output.chars().any(char::is_control));
        assert!(output.contains("\\u007f"));
        assert!(output.contains("\\u202e"));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&output).unwrap(),
            original
        );
    }

    #[test]
    fn display_lookup_normalizes_uuids_without_crossing_lanes() {
        let assessment = "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA";
        let finding = "BBBBBBBB-BBBB-4BBB-8BBB-BBBBBBBBBBBB";
        let review = serde_json::json!({
            "assessments": [{"id": assessment, "findings": [{"id": finding, "claim": "environment claim"}]}],
            "code_assessment": {"id": assessment, "findings": [{"id": finding, "claim": "code claim"}]}
        });
        let index = findings(&review);
        let reference = OccurrenceRef {
            assessment_id: assessment.to_ascii_lowercase(),
            finding_id: finding.to_ascii_lowercase(),
            environment_display_name: None,
        };
        for (lane, expected, excluded) in [
            (Lane::Code, "code claim", "environment claim"),
            (Lane::Environment, "environment claim", "code claim"),
        ] {
            let mut lines = Vec::new();
            occurrence_line(&mut lines, lane, "target", &reference, &index);
            let text = lines.join("\n");
            assert!(text.contains(expected));
            assert!(!text.contains(excluded));
        }
    }

    fn lane_side(
        completeness: Completeness,
        fingerprint_coverage: FingerprintCoverage,
        reason_codes: &[&str],
    ) -> LaneSide {
        LaneSide {
            assessment_ids: Vec::new(),
            completeness,
            fingerprint_coverage,
            visible_occurrences: Some(1),
            reason_codes: reason_codes
                .iter()
                .map(|reason| (*reason).to_owned())
                .collect(),
        }
    }

    fn report(lane_reports: Vec<LaneReport>, entries: Vec<super::super::Entry>) -> Report {
        Report {
            schema: "test",
            outcome: Outcome::Partial,
            baseline: Snapshot {
                review_url: "baseline".to_owned(),
                review: serde_json::json!({
                    "repository_full_name": "repo",
                    "pull_request_number": 1
                }),
            },
            target: Snapshot {
                review_url: "target".to_owned(),
                review: serde_json::json!({
                    "repository_full_name": "repo",
                    "pull_request_number": 1
                }),
            },
            lane_reports,
            entries,
            summary: Summary::default(),
            warnings: Vec::new(),
        }
    }

    #[test]
    fn text_uses_json_names_for_lane_completeness_and_coverage() {
        let output = text(&report(
            vec![
                LaneReport {
                    lane: Lane::Code,
                    comparison_scope: "CODE_ONLY",
                    baseline: lane_side(
                        Completeness::Gapped,
                        FingerprintCoverage::Complete,
                        &["GAP"],
                    ),
                    target: lane_side(
                        Completeness::Unavailable,
                        FingerprintCoverage::None,
                        &["MISSING"],
                    ),
                },
                LaneReport {
                    lane: Lane::Environment,
                    comparison_scope: "REVIEW_WIDE",
                    baseline: lane_side(Completeness::Complete, FingerprintCoverage::Partial, &[]),
                    target: lane_side(Completeness::Complete, FingerprintCoverage::None, &[]),
                },
            ],
            Vec::new(),
        ));

        assert!(output.contains("CODE baseline: GAPPED (GAP)"));
        assert!(output.contains("CODE target: UNAVAILABLE (MISSING)"));
        assert!(output.contains(
            "ENVIRONMENT baseline: fingerprint coverage PARTIAL; identity comparison is partial"
        ));
        assert!(output.contains(
            "ENVIRONMENT target: fingerprint coverage NONE; identity comparison is partial"
        ));
        assert!(!output.contains("Gapped"));
        assert!(!output.contains("Unavailable"));
        assert!(!output.contains("Partial"));
    }

    #[test]
    fn text_displays_safe_enum_changes_without_other_changed_values() {
        let entry = super::super::Entry {
            lane: Lane::Code,
            comparison_kind: ComparisonKind::Matched,
            fingerprint: Some("fingerprint".to_owned()),
            match_basis: "FINGERPRINT",
            baseline: Vec::new(),
            target: Vec::new(),
            lifecycle_delta: LifecycleDelta::Persisting,
            field_changes: vec![
                FieldChange {
                    field: "severity",
                    before: Some("HIGH\u{1b}[31m".to_owned()),
                    after: Some("LOW\nvalue".to_owned()),
                },
                FieldChange {
                    field: "claim",
                    before: Some("claim before".to_owned()),
                    after: Some("claim after".to_owned()),
                },
                FieldChange {
                    field: "impact",
                    before: Some("impact before".to_owned()),
                    after: Some("impact after".to_owned()),
                },
                FieldChange {
                    field: "remediation",
                    before: Some("remediation before".to_owned()),
                    after: Some("remediation after".to_owned()),
                },
                FieldChange {
                    field: "lifecycle_state",
                    before: Some("NEW\u{202e}".to_owned()),
                    after: Some("RESOLVED".to_owned()),
                },
            ],
            evidence_delta: EvidenceDelta {
                status: EvidenceStatus::Unchanged,
                added: Vec::new(),
                removed: Vec::new(),
            },
            reason_codes: Vec::new(),
        };
        let output = text(&report(
            vec![LaneReport {
                lane: Lane::Code,
                comparison_scope: "CODE_ONLY",
                baseline: lane_side(Completeness::Complete, FingerprintCoverage::Complete, &[]),
                target: lane_side(Completeness::Complete, FingerprintCoverage::Complete, &[]),
            }],
            vec![entry],
        ));

        assert!(
            output
                .contains("fields changed: severity, claim, impact, remediation, lifecycle_state")
        );
        assert!(output.contains(
            "enum fields changed: severity: HIGH�[31m -> LOW value, lifecycle_state: NEW� -> RESOLVED"
        ));
        assert!(!output.contains('\u{1b}'));
        for value in [
            "claim before",
            "claim after",
            "impact before",
            "impact after",
            "remediation before",
            "remediation after",
        ] {
            assert!(!output.contains(value));
        }
    }
}
