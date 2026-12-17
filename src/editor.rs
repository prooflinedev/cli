//! The editor result: one review read under the CLI's completeness and
//! location rules, in the shape both editor extensions show.
//! `findings --editor` prints it so neither editor keeps its own copy of
//! these rules. The raw `--json` and SARIF outputs are unchanged.

use serde::Serialize;
use serde_json::Value;

use crate::model::{EvidenceRef, Finding, ReviewDetail};
use crate::outcome;

pub(crate) const FORMAT: &str = "proofline.editor-result.v1";

#[derive(Debug, Serialize)]
pub(crate) struct EditorResult<'a> {
    schema: &'static str,
    /// The CLI's reading of completeness, as in `review-result.v1`; null
    /// while the review runs.
    outcome: Option<&'a str>,
    review_url: &'a str,
    /// The reviewed head, lowercase. Every place is a line of this commit.
    head: Option<String>,
    /// The provider's current head, when the server records one.
    current_head: Option<String>,
    /// The repository's recorded source provider (`github`, `gitlab` or
    /// `git`), which names the change the heads belong to. Null when the
    /// server reports none.
    source_provider: Option<&'a str>,
    /// The review's subjects, as the API returned them.
    subjects: &'a Value,
    /// `checked`, `not checked` or `unknown`; null when the server records no
    /// coverage.
    environment_coverage: Option<&'static str>,
    /// One line per environment, and one for the code assessment, without a
    /// complete result. Empty only when the review is complete.
    incomplete: Vec<String>,
    items: Vec<Item<'a>>,
}

#[derive(Debug, Serialize)]
struct Item<'a> {
    /// The assessment's environment, or null for a finding of the code
    /// assessment.
    environment: Option<&'a str>,
    level: Level,
    severity: &'a str,
    risk_domain: &'a str,
    claim: &'a str,
    impact: &'a str,
    remediation: Option<&'a str>,
    /// Claim, impact, remediation and environment or code assessment, as
    /// plain text.
    message: String,
    evidence: &'a [EvidenceRef],
    places: Vec<Place<'a>>,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
enum Level {
    Error,
    Warning,
}

/// Each public severity's level, in the API's severity order.
const LEVELS: [(&str, Level); 4] = [
    ("NOTE", Level::Warning),
    ("WARNING", Level::Warning),
    ("SERIOUS", Level::Error),
    ("CRITICAL", Level::Error),
];

/// A reviewed location. Lines are 1-based and inclusive.
#[derive(Debug, Serialize)]
struct Place<'a> {
    path: &'a str,
    start_line: u32,
    end_line: u32,
    /// The digest of the complete reviewed file, when the evidence carries one.
    #[serde(skip_serializing_if = "Option::is_none")]
    file_sha256: Option<&'a str>,
}

/// Reads `detail` for an editor. `outcome` is the CLI's reading of
/// completeness; `raw` is the API document `detail` was read from.
pub(crate) fn result<'a>(
    detail: &'a ReviewDetail,
    raw: &'a Value,
    outcome: Option<&'a str>,
    review_url: &'a str,
) -> EditorResult<'a> {
    const NO_SUBJECTS: &Value = &Value::Array(Vec::new());
    let head = detail
        .head_commit_sha
        .as_deref()
        .map(str::to_ascii_lowercase);
    let mut incomplete = Vec::new();
    let mut items = Vec::new();
    for assessment in &detail.assessments {
        let environment = assessment.environment_display_name.as_str();
        if let Some(why) = outcome::gap(assessment) {
            incomplete.push(format!(
                "Environment check incomplete for {environment}: {}",
                why.join(", ")
            ));
        }
        items.extend(
            assessment
                .findings
                .iter()
                .map(|finding| item(finding, Some(environment), head.as_deref())),
        );
    }
    if outcome != Some("COMPLETED") && incomplete.is_empty() {
        incomplete.push(outcome.map_or_else(
            || "Review still running: no result yet.".to_owned(),
            |outcome| {
                format!(
                    "Review {}: no complete result.",
                    outcome.to_ascii_lowercase()
                )
            },
        ));
    }
    // CODE stands apart from the environments: it neither completes nor
    // hides one, and a record the CLI cannot use supplies no finding.
    if let Some(code) = outcome::code_assessment(detail) {
        if let Some(why) = outcome::code_gap(code) {
            incomplete.push(format!("Code assessment incomplete: {}", why.join(", ")));
        }
        items.extend(
            code.findings
                .iter()
                .map(|finding| item(finding, None, head.as_deref())),
        );
    } else if outcome::code_unavailable(detail) {
        incomplete.push("Code assessment incomplete: CODE_ASSESSMENT_UNAVAILABLE".to_owned());
    }
    EditorResult {
        schema: FORMAT,
        outcome,
        review_url,
        current_head: raw
            .get("current_head_commit_sha")
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase),
        head,
        source_provider: raw.get("source_provider").and_then(Value::as_str),
        subjects: raw
            .get("subjects")
            .filter(|subjects| subjects.is_array())
            .unwrap_or(NO_SUBJECTS),
        environment_coverage: detail
            .environment_coverage
            .map(crate::model::EnvironmentCoverage::label),
        incomplete,
        items,
    }
}

fn item<'a>(finding: &'a Finding, environment: Option<&'a str>, head: Option<&str>) -> Item<'a> {
    let remediation = finding.remediation.as_deref();
    let mut message = format!("{}\n\nImpact: {}", finding.claim, finding.impact);
    if let Some(fix) = remediation.filter(|fix| !fix.is_empty()) {
        message.push_str("\nFix: ");
        message.push_str(fix);
    }
    match environment {
        Some(name) => {
            message.push_str("\nEnvironment: ");
            message.push_str(name);
        }
        None => message.push_str("\nCode assessment"),
    }
    let mut places: Vec<Place<'a>> = Vec::new();
    for reference in &finding.evidence_refs {
        let Some((path, start_line, end_line)) =
            head.and_then(|head| crate::sarif::location(reference, head))
        else {
            continue;
        };
        if !places.iter().any(|seen| {
            seen.path == path && seen.start_line == start_line && seen.end_line == end_line
        }) {
            places.push(Place {
                path,
                start_line,
                end_line,
                file_sha256: reference.file_sha256.as_deref(),
            });
        }
    }
    Item {
        environment,
        // A severity the CLI does not know is never shown below an error.
        level: LEVELS
            .iter()
            .find(|(severity, _)| *severity == finding.severity)
            .map_or(Level::Error, |&(_, level)| level),
        severity: &finding.severity,
        risk_domain: &finding.risk_domain,
        claim: &finding.claim,
        impact: &finding.impact,
        remediation,
        message,
        evidence: &finding.evidence_refs,
        places,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// The editors read the `result` of these cases, so the CLI's projection
    /// and both editors' readers are checked against the same documents.
    #[test]
    fn shared_editor_contract() {
        let fixture: Value =
            serde_json::from_str(include_str!("../tests/fixtures/editor-results.json")).unwrap();
        for case in fixture["cases"].as_array().unwrap() {
            let name = &case["name"];
            let detail: ReviewDetail = serde_json::from_value(case["review"].clone())
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            let outcome = case["result"]["outcome"].as_str();
            if outcome != Some(crate::result::REPOSITORY_AUDIT) {
                assert_eq!(
                    outcome::terminal(&detail).map(outcome::Outcome::as_str),
                    outcome,
                    "{name}"
                );
            }
            let review_url = case["result"]["review_url"].as_str().unwrap();
            let projected =
                serde_json::to_value(result(&detail, &case["review"], outcome, review_url))
                    .unwrap();
            assert_eq!(projected, case["result"], "{name}");
        }
    }

    /// The editors recognize a CLI that predates `--editor` by the parse
    /// error it prints for an unknown flag, which this CLI's parser still
    /// prints.
    #[test]
    fn an_unknown_flag_reads_as_the_older_cli_fixture() {
        use clap::Parser;

        let fixture: Value =
            serde_json::from_str(include_str!("../tests/fixtures/editor-results.json")).unwrap();
        let older = &fixture["older_cli"];
        assert_eq!(older["code"], 2);
        assert!(
            older["stderr"]
                .as_str()
                .unwrap()
                .contains("unexpected argument '--editor'")
        );
        let refusal =
            crate::Cli::try_parse_from(["proofline", "findings", "--editorial"]).unwrap_err();
        assert_eq!(refusal.exit_code(), 2);
        assert!(
            refusal
                .render()
                .to_string()
                .contains("unexpected argument '--editorial'"),
            "{refusal}"
        );
    }

    #[test]
    fn unknown_severity_is_an_error_and_empty_remediation_is_not_shown() {
        let detail: ReviewDetail = serde_json::from_value(json!({
            "id": "0190f3a0-0000-7000-8000-0000000000aa",
            "kind": "PULL_REQUEST",
            "status": "COMPLETED",
            "assessment_count": 0,
            "assessments": [],
            "code_assessment": null,
            "head_commit_sha": null,
            "base_commit_sha": null,
        }))
        .unwrap();
        let finding: Finding = serde_json::from_value(json!({
            "id": "0190f3a0-0000-7000-8000-0000000000ab",
            "severity": "FUTURE",
            "risk_domain": "auth",
            "claim": "Claim",
            "impact": "Impact",
            "lifecycle_state": "OPEN",
            "remediation": "",
            "evidence_refs": [],
        }))
        .unwrap();
        let shown = serde_json::to_value(item(&finding, None, None)).unwrap();
        assert_eq!(shown["level"], "error");
        assert_eq!(shown["message"], "Claim\n\nImpact: Impact\nCode assessment");
        let projected = serde_json::to_value(result(&detail, &json!({}), None, "u")).unwrap();
        assert_eq!(projected["subjects"], json!([]));
        assert_eq!(
            projected["incomplete"],
            json!([
                "Review still running: no result yet.",
                "Code assessment incomplete: CODE_ASSESSMENT_UNAVAILABLE"
            ])
        );
    }
}
