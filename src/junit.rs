//! Read-only `JUnit` XML for one retained pull-request review. This closed
//! projection never serializes the raw API document or World evidence values.
//!
//! Each assessment lane (`CODE` and each Kian environment) is exported as one
//! `<testsuite>` so Jenkins, GitLab CI, `CircleCI`, Buildkite, Azure Pipelines
//! and `TeamCity` can display findings, gaps and completeness natively without
//! GitHub-specific integrations. An incomplete, failed, stopped or running
//! review always records at least one `<error>` testcase so CI never mistakes
//! missing coverage for a clean pass.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use uuid::Uuid;

use crate::model::{Assessment, CodeAssessment, EnvironmentCoverage, Finding, ReviewDetail};
use crate::outcome::{self, Outcome};
use crate::{sarif, text};

#[derive(Debug, thiserror::Error)]
pub(super) enum JunitError {
    #[error(
        "requested review {requested}, but the server returned review {returned}; JUnit XML export refused"
    )]
    WrongReview { requested: Uuid, returned: Uuid },
    #[error(
        "review {review} has kind {kind}; JUnit XML export requires a retained pull-request review"
    )]
    UnsupportedSubject { review: Uuid, kind: String },
    #[error(
        "review {0} does not record a full commit SHA; JUnit XML export requires an immutable pull-request head"
    )]
    MissingHead(Uuid),
    #[error("finding {finding} has unsupported severity {severity}; JUnit XML export refused")]
    UnsupportedSeverity { finding: Uuid, severity: String },
}

/// Confirms `detail` is a retained pull-request review with an immutable head
/// commit SHA matching `requested`.
pub(super) fn validate_subject(detail: &ReviewDetail, requested: Uuid) -> Result<(), JunitError> {
    if let Err(outcome::WrongReview {
        requested,
        returned,
    }) = outcome::same_review(detail, requested)
    {
        return Err(JunitError::WrongReview {
            requested,
            returned,
        });
    }
    if detail.kind != "PULL_REQUEST" {
        return Err(JunitError::UnsupportedSubject {
            review: detail.id,
            kind: text::one_line(&detail.kind),
        });
    }
    if !detail.head_commit_sha.as_deref().is_some_and(|head| {
        matches!(head.len(), 40 | 64) && head.bytes().all(|byte| byte.is_ascii_hexdigit())
    }) {
        return Err(JunitError::MissingHead(detail.id));
    }
    Ok(())
}

#[derive(Debug)]
struct TestSuite {
    name: String,
    properties: Vec<(&'static str, String)>,
    cases: Vec<TestCase>,
}

impl TestSuite {
    const fn tests(&self) -> usize {
        self.cases.len()
    }

    fn failures(&self) -> usize {
        self.cases
            .iter()
            .filter(|case| matches!(case.outcome, CaseOutcome::Failure { .. }))
            .count()
    }

    fn errors(&self) -> usize {
        self.cases
            .iter()
            .filter(|case| matches!(case.outcome, CaseOutcome::Error { .. }))
            .count()
    }

    fn skipped(&self) -> usize {
        self.cases
            .iter()
            .filter(|case| matches!(case.outcome, CaseOutcome::Skipped { .. }))
            .count()
    }
}

#[derive(Debug)]
struct TestCase {
    classname: String,
    name: String,
    file: Option<String>,
    line: Option<u32>,
    outcome: CaseOutcome,
}

#[derive(Debug)]
enum CaseOutcome {
    Passed,
    Failure {
        kind: String,
        message: String,
        body: String,
    },
    Error {
        kind: String,
        message: String,
        body: String,
    },
    Skipped {
        kind: String,
        message: String,
    },
}

#[derive(Clone, Copy)]
enum Lane<'a> {
    Code(&'a CodeAssessment),
    Environment(&'a Assessment),
}

struct ReviewContext<'a> {
    detail: &'a ReviewDetail,
    organization: Uuid,
    review_url: &'a str,
    head: &'a str,
    state: Option<Outcome>,
}

/// Renders one retained pull-request review as UTF-8 `JUnit` XML.
pub(super) fn render(
    detail: &ReviewDetail,
    requested: Uuid,
    organization: Uuid,
    review_url: &str,
) -> Result<String, JunitError> {
    validate_subject(detail, requested)?;
    let head = detail
        .head_commit_sha
        .as_deref()
        .ok_or(JunitError::MissingHead(detail.id))?
        .to_ascii_lowercase();
    let state = outcome::terminal(detail);
    let context = ReviewContext {
        detail,
        organization,
        review_url,
        head: &head,
        state,
    };

    let mut suites = Vec::new();
    if let Some(code) = outcome::code_assessment(detail) {
        suites.push(code_suite(&context, code)?);
    }
    for assessment in &detail.assessments {
        suites.push(environment_suite(&context, assessment)?);
    }
    if let Some(review_suite) = review_error_suite(&context) {
        suites.push(review_suite);
    }

    Ok(format_document(&suites))
}

fn common_properties(context: &ReviewContext<'_>) -> Vec<(&'static str, String)> {
    let mut properties = vec![
        ("review_id", context.detail.id.to_string()),
        ("organization_id", context.organization.to_string()),
        ("review_url", context.review_url.to_owned()),
        ("head_commit_sha", context.head.to_owned()),
        ("review_status", context.detail.status.clone()),
        (
            "environment_coverage",
            context
                .detail
                .environment_coverage
                .unwrap_or(EnvironmentCoverage::Unknown)
                .label()
                .to_owned(),
        ),
    ];
    if let Some(repository) = &context.detail.repository_full_name {
        properties.push(("repository", repository.clone()));
    }
    if let Some(number) = context.detail.pull_request_number {
        properties.push(("pull_request_number", number.to_string()));
    }
    if let Some(run) = context.detail.run_number {
        properties.push(("run_number", run.to_string()));
    }
    if let Some(outcome) = context.state {
        properties.push(("outcome", outcome.as_str().to_owned()));
    }
    properties
}

fn code_suite(context: &ReviewContext<'_>, code: &CodeAssessment) -> Result<TestSuite, JunitError> {
    let suite_name = "proofline.code".to_owned();
    let mut properties = common_properties(context);
    properties.push(("lane", "CODE".to_owned()));
    properties.push(("assessment_id", code.id.to_string()));
    properties.push(("assessment_status", code.status.as_str().to_owned()));
    properties.push(("base_commit_sha", code.base_commit_sha.clone()));

    let mut cases = Vec::new();
    for finding in &code.findings {
        cases.push(finding_case(
            finding,
            Lane::Code(code),
            &suite_name,
            context.head,
            context.review_url,
        )?);
    }
    for reason in outcome::code_gap(code).unwrap_or_default() {
        let mut body = String::new();
        let _ = writeln!(body, "Code assessment {} is incomplete.", code.id);
        let _ = writeln!(body, "Reason: {reason}");
        let _ = write!(body, "Review: {}", context.review_url);
        cases.push(TestCase {
            classname: format!("{suite_name}.gap"),
            name: reason.clone(),
            file: None,
            line: None,
            outcome: CaseOutcome::Error {
                kind: reason.clone(),
                message: format!("Code-only: {reason}"),
                body,
            },
        });
    }
    if cases.is_empty() {
        cases.push(TestCase {
            classname: suite_name.clone(),
            name: "completed with no findings".to_owned(),
            file: None,
            line: None,
            outcome: CaseOutcome::Passed,
        });
    }
    Ok(TestSuite {
        name: suite_name,
        properties,
        cases,
    })
}

fn environment_suite(
    context: &ReviewContext<'_>,
    assessment: &Assessment,
) -> Result<TestSuite, JunitError> {
    let env_name = text::one_line(&assessment.environment_display_name);
    let suite_name = format!("proofline.env.{env_name}");
    let mut properties = common_properties(context);
    properties.push(("lane", "ENV".to_owned()));
    properties.push(("environment", assessment.environment_display_name.clone()));
    properties.push(("assessment_id", assessment.id.to_string()));
    properties.push(("assessment_status", assessment.status.clone()));

    let mut cases = Vec::new();
    for finding in &assessment.findings {
        cases.push(finding_case(
            finding,
            Lane::Environment(assessment),
            &suite_name,
            context.head,
            context.review_url,
        )?);
    }
    let reasons: BTreeSet<String> = outcome::gap(assessment)
        .unwrap_or_default()
        .into_iter()
        .collect();
    for reason in reasons {
        let mut body = String::new();
        let _ = writeln!(
            body,
            "Environment assessment {} ({env_name}) is incomplete.",
            assessment.id
        );
        let _ = writeln!(body, "Reason: {reason}");
        let _ = write!(body, "Review: {}", context.review_url);
        cases.push(TestCase {
            classname: format!("{suite_name}.gap"),
            name: reason.clone(),
            file: None,
            line: None,
            outcome: CaseOutcome::Error {
                kind: reason.clone(),
                message: format!("{}: {reason}", assessment.environment_display_name),
                body,
            },
        });
    }
    if cases.is_empty() {
        cases.push(TestCase {
            classname: suite_name.clone(),
            name: "completed with no findings".to_owned(),
            file: None,
            line: None,
            outcome: CaseOutcome::Passed,
        });
    }
    Ok(TestSuite {
        name: suite_name,
        properties,
        cases,
    })
}

fn review_error_suite(context: &ReviewContext<'_>) -> Option<TestSuite> {
    let mut errors: Vec<(String, String)> = Vec::new();
    if let Some(gap) = outcome::review_gap(context.detail) {
        errors.push((
            gap.to_owned(),
            format!("Review {}: {gap}", context.detail.id),
        ));
    }
    if outcome::code_unavailable(context.detail) {
        errors.push((
            "CODE_ASSESSMENT_UNAVAILABLE".to_owned(),
            "Code-only: CODE_ASSESSMENT_UNAVAILABLE".to_owned(),
        ));
    }
    if context.state != Some(Outcome::Completed) {
        let reason = match context.state {
            None => "REVIEW_IN_PROGRESS",
            Some(Outcome::Failed) => "REVIEW_FAILED",
            Some(Outcome::Stopped) => "REVIEW_STOPPED",
            Some(Outcome::Incomplete | Outcome::Completed) => "REVIEW_RESULT_INCOMPLETE",
        };
        errors.push((
            reason.to_owned(),
            format!("Review {}: {reason}", context.detail.id),
        ));
    }
    if errors.is_empty() {
        return None;
    }

    let properties = common_properties(context);
    let cases = errors
        .into_iter()
        .map(|(reason, message)| {
            let mut body = String::new();
            let _ = writeln!(body, "{message}");
            let _ = writeln!(body, "Status: {}", context.detail.status);
            let _ = write!(body, "Review: {}", context.review_url);
            TestCase {
                classname: "proofline.review".to_owned(),
                name: reason.clone(),
                file: None,
                line: None,
                outcome: CaseOutcome::Error {
                    kind: reason,
                    message,
                    body,
                },
            }
        })
        .collect();

    Some(TestSuite {
        name: "proofline.review".to_owned(),
        properties,
        cases,
    })
}

fn finding_case(
    finding: &Finding,
    lane: Lane<'_>,
    suite_name: &str,
    head: &str,
    review_url: &str,
) -> Result<TestCase, JunitError> {
    let severity = match finding.severity.as_str() {
        "CRITICAL" | "SERIOUS" | "WARNING" | "NOTE" => finding.severity.as_str(),
        _ => {
            return Err(JunitError::UnsupportedSeverity {
                finding: finding.id,
                severity: text::one_line(&finding.severity),
            });
        }
    };

    let mut locations = Vec::new();
    let mut seen = BTreeSet::new();
    for reference in &finding.evidence_refs {
        if let Some((path, start, end)) = sarif::location(reference, head)
            && seen.insert((path, start, end))
        {
            locations.push((path, start, end));
        }
    }
    let primary = locations.first().copied();
    let domain = text::one_line(&finding.risk_domain);
    let classname = format!("{suite_name}.{domain}");
    let name = match primary {
        Some((path, start, _)) => format!("{domain} @ {path}:{start} [{}]", finding.id),
        None => format!("{domain} [{}]", finding.id),
    };
    let (file, line) = match primary {
        Some((path, start, _)) => (Some(path.to_owned()), Some(start)),
        None => (None, None),
    };

    let outcome = if outcome::resolved(finding) {
        CaseOutcome::Skipped {
            kind: finding.lifecycle_state.clone(),
            message: format!("Resolved ({}): {}", finding.lifecycle_state, finding.claim),
        }
    } else if severity == "NOTE" {
        CaseOutcome::Skipped {
            kind: "NOTE".to_owned(),
            message: finding.claim.clone(),
        }
    } else {
        CaseOutcome::Failure {
            kind: severity.to_owned(),
            message: finding.claim.clone(),
            body: finding_body(finding, lane, &locations, review_url),
        }
    };

    Ok(TestCase {
        classname,
        name,
        file,
        line,
        outcome,
    })
}

fn finding_body(
    finding: &Finding,
    lane: Lane<'_>,
    locations: &[(&str, u32, u32)],
    review_url: &str,
) -> String {
    let mut body = String::new();
    let _ = writeln!(body, "Severity: {}", finding.severity);
    let _ = writeln!(body, "Domain: {}", finding.risk_domain);
    match lane {
        Lane::Code(code) => {
            let _ = writeln!(body, "Lane: CODE");
            let _ = writeln!(body, "Assessment ID: {}", code.id);
        }
        Lane::Environment(assessment) => {
            let _ = writeln!(body, "Lane: ENV");
            let _ = writeln!(body, "Environment: {}", assessment.environment_display_name);
            let _ = writeln!(body, "Assessment ID: {}", assessment.id);
        }
    }
    let _ = writeln!(body, "Finding ID: {}", finding.id);
    if let Some(fingerprint) = &finding.finding_fingerprint {
        let _ = writeln!(body, "Fingerprint: {fingerprint}");
    }
    if locations.is_empty() {
        let _ = writeln!(body, "Location: none (no verified reviewed head citation)");
    } else {
        let formatted: Vec<String> = locations
            .iter()
            .map(|(path, start, end)| {
                if start == end {
                    format!("{path}:{start}")
                } else {
                    format!("{path}:{start}-{end}")
                }
            })
            .collect();
        let _ = writeln!(body, "Location: {}", formatted.join(", "));
    }
    let _ = writeln!(body);
    let _ = writeln!(body, "Claim: {}", finding.claim);
    let _ = writeln!(body, "Impact: {}", finding.impact);
    if let Some(remediation) = &finding.remediation {
        let _ = writeln!(body, "Remediation: {remediation}");
    }
    let _ = write!(body, "Review: {review_url}");
    body
}

fn format_document(suites: &[TestSuite]) -> String {
    let total_tests: usize = suites.iter().map(TestSuite::tests).sum();
    let total_failures: usize = suites.iter().map(TestSuite::failures).sum();
    let total_errors: usize = suites.iter().map(TestSuite::errors).sum();
    let total_skipped: usize = suites.iter().map(TestSuite::skipped).sum();

    let mut xml = String::new();
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let _ = writeln!(
        xml,
        "<testsuites name=\"Proofline\" tests=\"{total_tests}\" failures=\"{total_failures}\" errors=\"{total_errors}\" skipped=\"{total_skipped}\">"
    );
    for suite in suites {
        let _ = writeln!(
            xml,
            "  <testsuite name=\"{}\" tests=\"{}\" failures=\"{}\" errors=\"{}\" skipped=\"{}\">",
            escape_attr(&suite.name),
            suite.tests(),
            suite.failures(),
            suite.errors(),
            suite.skipped()
        );
        if !suite.properties.is_empty() {
            xml.push_str("    <properties>\n");
            for (key, value) in &suite.properties {
                let _ = writeln!(
                    xml,
                    "      <property name=\"{}\" value=\"{}\"/>",
                    escape_attr(key),
                    escape_attr(value)
                );
            }
            xml.push_str("    </properties>\n");
        }
        for case in &suite.cases {
            let _ = write!(
                xml,
                "    <testcase classname=\"{}\" name=\"{}\"",
                escape_attr(&case.classname),
                escape_attr(&case.name)
            );
            if let Some(file) = &case.file {
                let _ = write!(xml, " file=\"{}\"", escape_attr(file));
            }
            if let Some(line) = case.line {
                let _ = write!(xml, " line=\"{line}\"");
            }
            match &case.outcome {
                CaseOutcome::Passed => xml.push_str("/>\n"),
                CaseOutcome::Failure {
                    kind,
                    message,
                    body,
                } => {
                    xml.push_str(">\n");
                    let _ = writeln!(
                        xml,
                        "      <failure type=\"{}\" message=\"{}\">{}</failure>",
                        escape_attr(kind),
                        escape_attr(message),
                        escape_text(body)
                    );
                    xml.push_str("    </testcase>\n");
                }
                CaseOutcome::Error {
                    kind,
                    message,
                    body,
                } => {
                    xml.push_str(">\n");
                    let _ = writeln!(
                        xml,
                        "      <error type=\"{}\" message=\"{}\">{}</error>",
                        escape_attr(kind),
                        escape_attr(message),
                        escape_text(body)
                    );
                    xml.push_str("    </testcase>\n");
                }
                CaseOutcome::Skipped { kind, message } => {
                    xml.push_str(">\n");
                    let _ = writeln!(
                        xml,
                        "      <skipped type=\"{}\" message=\"{}\"/>",
                        escape_attr(kind),
                        escape_attr(message)
                    );
                    xml.push_str("    </testcase>\n");
                }
            }
        }
        xml.push_str("  </testsuite>\n");
    }
    xml.push_str("</testsuites>\n");
    xml
}

/// Sanitizes untrusted text for XML 1.0 element character data: replaces C0/C1
/// controls (except `\n` and `\t`), Unicode bidi formatting controls, and the
/// XML 1.0 non-characters `U+FFFE`/`U+FFFF`, then escapes XML markup characters.
fn escape_text(raw: &str) -> String {
    let safe = text::terminal_safe(raw);
    let mut out = String::with_capacity(safe.len());
    for character in safe.chars() {
        match character {
            '\u{FFFE}' | '\u{FFFF}' => out.push('\u{FFFD}'),
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(character),
        }
    }
    out
}

/// Sanitizes untrusted text for a double-quoted XML 1.0 attribute value on one
/// line, stripping controls and bidi overrides before escaping XML entities.
fn escape_attr(raw: &str) -> String {
    let safe = text::one_line(raw);
    let mut out = String::with_capacity(safe.len());
    for character in safe.chars() {
        match character {
            '\u{FFFE}' | '\u{FFFF}' => out.push('\u{FFFD}'),
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(character),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::{JunitError, escape_attr, escape_text, render, validate_subject};
    use crate::model::{
        Assessment, Check, Checks, CodeAssessment, CodeAssessmentRead, CodeAssessmentStatus,
        EnvironmentCoverage, EvidenceRef, Finding, ReviewDetail,
    };

    const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
    const REVIEW: &str = "0190f3a0-0000-7000-8000-000000000033";
    const ASSESSMENT: &str = "0190f3a0-0000-7000-8000-000000000044";
    const CODE_ASSESSMENT: &str = "0190f3a0-0000-7000-8000-000000000055";
    const FINDING_A: &str = "0190f3a0-0000-7000-8000-000000000066";
    const FINDING_B: &str = "0190f3a0-0000-7000-8000-000000000077";
    const HEAD: &str = "0123456789abcdef0123456789abcdef01234567";
    const BASE: &str = "89abcdef0123456789abcdef0123456789abcdef";

    fn sample_finding(id: &str, severity: &str, lifecycle_state: &str) -> Finding {
        Finding {
            id: id.parse().unwrap(),
            finding_fingerprint: Some("fp-123".to_owned()),
            severity: severity.to_owned(),
            risk_domain: "logic".to_owned(),
            claim: "Null dereference on <retry> & \"abort\"".to_owned(),
            impact: "Worker panics on empty reply".to_owned(),
            lifecycle_state: lifecycle_state.to_owned(),
            remediation: Some("Return early when body is empty".to_owned()),
            evidence_refs: vec![EvidenceRef {
                kind: "repository_file".to_owned(),
                label: "src/worker.rs:42".to_owned(),
                provenance_status: Some("VERIFIED_REPOSITORY_READ".to_owned()),
                repository_path: Some("src/worker.rs".to_owned()),
                start_line: Some(42),
                end_line: Some(45),
                file_sha256: None,
                commit_sha: Some(HEAD.to_owned()),
                companion_repository: None,
            }],
            rule_refs: Vec::new(),
        }
    }

    fn clean_review() -> ReviewDetail {
        ReviewDetail {
            id: REVIEW.parse().unwrap(),
            kind: "PULL_REQUEST".to_owned(),
            status: "COMPLETED".to_owned(),
            assessment_count: 1,
            assessments: vec![Assessment {
                id: ASSESSMENT.parse().unwrap(),
                environment_display_name: "prod".to_owned(),
                status: "COMPLETED".to_owned(),
                findings: Vec::new(),
                checks: Checks {
                    receipt_recorded: true,
                    status: "READY".to_owned(),
                    families: vec![Check {
                        name: "iam".to_owned(),
                        outcome: "READY".to_owned(),
                        lifecycle: "GATING".to_owned(),
                        detail: None,
                        unresolved_reason: None,
                    }],
                },
                incompleteness_kind: None,
                reason_codes: None,
                release_evidence_gap: None,
            }],
            code_assessment: Some(CodeAssessmentRead::Recorded(CodeAssessment {
                id: CODE_ASSESSMENT.parse().unwrap(),
                status: CodeAssessmentStatus::Completed,
                base_commit_sha: BASE.to_owned(),
                head_commit_sha: HEAD.to_owned(),
                findings: Vec::new(),
                incompleteness_kind: None,
                reason_codes: None,
            })),
            base_commit_sha: Some(BASE.to_owned()),
            head_commit_sha: Some(HEAD.to_owned()),
            open_items: None,
            pull_request_number: Some(42),
            repository_id: None,
            repository_full_name: Some("acme/service".to_owned()),
            run_number: Some(2),
            subjects: Vec::new(),
            local_reverifications: Vec::new(),
            environment_coverage: Some(EnvironmentCoverage::Checked),
        }
    }

    #[test]
    fn xml_escaping_strips_controls_bidi_and_escapes_entities() {
        assert_eq!(
            escape_text("a < b & c > d\u{0000}\u{202E}\u{FFFF}\n\tok"),
            "a &lt; b &amp; c &gt; d\u{FFFD}\u{FFFD}\u{FFFD}\n\tok"
        );
        assert_eq!(
            escape_attr("x=\"1\" & '2'\n\u{2066}y"),
            "x=&quot;1&quot; &amp; &apos;2&apos; \u{FFFD}y"
        );
    }

    #[test]
    fn clean_completed_review_emits_passing_suites_with_zero_failures_and_errors() {
        let detail = clean_review();
        let review_id: Uuid = REVIEW.parse().unwrap();
        let org_id: Uuid = ORG.parse().unwrap();
        let xml = render(
            &detail,
            review_id,
            org_id,
            "https://proofline.sh/orgs/by-id/org/reviews/rev",
        )
        .unwrap();
        assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"));
        assert!(xml.contains(
            "<testsuites name=\"Proofline\" tests=\"2\" failures=\"0\" errors=\"0\" skipped=\"0\">"
        ));
        assert!(xml.contains("<testsuite name=\"proofline.code\" tests=\"1\" failures=\"0\" errors=\"0\" skipped=\"0\">"));
        assert!(xml.contains("<testsuite name=\"proofline.env.prod\" tests=\"1\" failures=\"0\" errors=\"0\" skipped=\"0\">"));
        assert!(!xml.contains("proofline.review"));
    }

    #[test]
    fn open_findings_fail_while_resolved_and_notes_are_skipped() {
        let mut detail = clean_review();
        let serious = sample_finding(FINDING_A, "SERIOUS", "OPEN");
        let mut resolved = sample_finding(FINDING_B, "WARNING", "RESOLVED");
        resolved.evidence_refs[0].commit_sha = Some(BASE.to_owned());
        if let Some(CodeAssessmentRead::Recorded(ref mut code)) = detail.code_assessment {
            code.findings.push(serious);
            code.findings.push(resolved);
        }
        let xml = render(
            &detail,
            detail.id,
            ORG.parse().unwrap(),
            "https://proofline.sh/r",
        )
        .unwrap();
        assert!(xml.contains(
            "<testsuites name=\"Proofline\" tests=\"3\" failures=\"1\" errors=\"0\" skipped=\"1\">"
        ));
        assert!(xml.contains("file=\"src/worker.rs\" line=\"42\""));
        assert!(xml.contains("<failure type=\"SERIOUS\" message=\"Null dereference on &lt;retry&gt; &amp; &quot;abort&quot;\">"));
        // Resolved finding with a non-head citation must not carry a head file/line attribute.
        assert!(xml.contains(&format!(
            "<testcase classname=\"proofline.code.logic\" name=\"logic [{FINDING_B}]\">"
        )));
        assert!(xml.contains("<skipped type=\"RESOLVED\""));
    }

    #[test]
    fn incomplete_review_and_gaps_record_errors_and_never_pass() {
        let mut detail = clean_review();
        detail.assessments[0].status = "INCOMPLETE".to_owned();
        detail.assessments[0].reason_codes = Some(vec!["OUT_OF_CREDITS".to_owned()]);
        let xml = render(
            &detail,
            detail.id,
            ORG.parse().unwrap(),
            "https://proofline.sh/r",
        )
        .unwrap();
        assert!(xml.contains("errors=\"2\""));
        assert!(xml.contains("<error type=\"OUT_OF_CREDITS\""));
        assert!(xml.contains("<error type=\"REVIEW_RESULT_INCOMPLETE\""));
    }

    #[test]
    fn rejects_non_pr_subject_wrong_review_missing_head_and_unknown_severity() {
        let detail = clean_review();
        assert!(matches!(
            validate_subject(&detail, ORG.parse().unwrap()),
            Err(JunitError::WrongReview { .. })
        ));

        let mut local = clean_review();
        local.kind = "LOCAL_PATCH".to_owned();
        assert!(matches!(
            validate_subject(&local, local.id),
            Err(JunitError::UnsupportedSubject { .. })
        ));

        let mut no_head = clean_review();
        no_head.head_commit_sha = Some("not-a-sha".to_owned());
        assert!(matches!(
            validate_subject(&no_head, no_head.id),
            Err(JunitError::MissingHead(_))
        ));

        let mut bad_sev = clean_review();
        bad_sev.assessments[0]
            .findings
            .push(sample_finding(FINDING_A, "BLOCKER", "OPEN"));
        assert!(matches!(
            render(
                &bad_sev,
                bad_sev.id,
                ORG.parse().unwrap(),
                "https://proofline.sh/r"
            ),
            Err(JunitError::UnsupportedSeverity { .. })
        ));
    }
}
