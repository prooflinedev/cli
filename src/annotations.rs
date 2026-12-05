//! Findings as GitHub Actions workflow commands. The runner reads each
//! `::error file=...,line=...::message` line from a step's output and shows it
//! on the pull request's diff, on every GitHub plan. Findings quote reviewer
//! output and repository content, so every value is escaped: a newline in a
//! claim must never start a second command.

use std::cmp::Reverse;
use std::io::Write;

use crate::model::{Finding, ReviewDetail};
use crate::severity::Severity;
use crate::{outcome, sarif, text};

/// The most annotations of one level the runner shows for a step. It keeps
/// the first ten and drops the rest without saying so on the pull request:
/// `_maxCountPerIssueType` and `AddIssue` in actions/runner's
/// `src/Runner.Worker/ExecutionContext.cs`. The actions toolkit's
/// `docs/problem-matchers.md` lists this limit with the job's limit of fifty.
/// A step's other annotations, such as the runner's own error for a nonzero
/// exit code, share the step's limit, and the job's limit depends on its
/// other steps; the CLI sees neither, so neither is taken into account here.
const PER_LEVEL: usize = 10;

#[derive(Debug, Clone, Copy)]
enum Level {
    Error,
    Warning,
    Notice,
}

impl Level {
    const ALL: [Self; 3] = [Self::Error, Self::Warning, Self::Notice];

    /// The workflow command's name.
    const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Notice => "notice",
        }
    }

    const fn index(self) -> usize {
        self as usize
    }
}

struct Annotation<'a> {
    finding: &'a Finding,
    lane: &'a str,
    level: Level,
    location: Option<(&'a str, u32, u32)>,
}

/// Writes an annotation for each finding that is not resolved, up to the
/// number of each level the runner shows. A finding with a verified location
/// at the review's head is placed on that file and line; any other finding is
/// annotated on the job without a location. Annotations keep review order.
///
/// A level with more findings than the runner shows keeps its most severe:
/// `CRITICAL` before `SERIOUS`, `WARNING` before `NOTE`, and within one
/// severity a located finding, which shows on the diff, before one without a
/// location, then review order. The rest are not printed; the result on
/// standard output still lists them. A notice then counts the annotations
/// left out and names the review; it takes one of the notice slots, and it
/// and the kept annotations print most severe first.
pub(super) fn write(
    detail: &ReviewDetail,
    review_url: &str,
    out: &mut impl Write,
) -> std::io::Result<()> {
    let head = detail.head_commit_sha.as_deref().unwrap_or_default();
    let mut findings = Vec::new();
    if let Some(code) = outcome::code_assessment(detail) {
        findings.extend(code.findings.iter().map(|finding| (finding, "code")));
    }
    for assessment in &detail.assessments {
        let lane = assessment.environment_display_name.as_str();
        findings.extend(assessment.findings.iter().map(|finding| (finding, lane)));
    }
    let annotations: Vec<Annotation<'_>> = findings
        .into_iter()
        .filter(|(finding, _)| !outcome::resolved(finding))
        .map(|(finding, lane)| Annotation {
            finding,
            lane,
            // A severity this CLI does not know yet is still shown, as a notice.
            level: match Severity::parse(&finding.severity) {
                Some(Severity::Serious) => Level::Error,
                Some(Severity::Warning) => Level::Warning,
                None => Level::Notice,
            },
            location: finding
                .evidence_refs
                .iter()
                .find_map(|reference| sarif::location(reference, head)),
        })
        .collect();

    let mut counts = [0; Level::ALL.len()];
    for annotation in &annotations {
        counts[annotation.level.index()] += 1;
    }
    let mut room = [PER_LEVEL; Level::ALL.len()];
    if counts.iter().any(|&count| count > PER_LEVEL) {
        // The closing notice needs a notice slot of its own.
        room[Level::Notice.index()] -= 1;
    }
    // Each level's most severe findings, in a stable order, take its room.
    let mut ranked: Vec<usize> = (0..annotations.len()).collect();
    ranked.sort_by_key(|&index| {
        let annotation = &annotations[index];
        (
            Reverse(Severity::display_rank(&annotation.finding.severity)),
            annotation.location.is_none(),
        )
    });
    let mut kept = Vec::new();
    let mut taken = [0; Level::ALL.len()];
    for index in ranked {
        let level = annotations[index].level.index();
        if taken[level] < room[level] {
            taken[level] += 1;
            kept.push(index);
        }
    }
    let left_out = Level::ALL.map(|level| (level, counts[level.index()] - taken[level.index()]));
    if let Some(message) = closing(&left_out, review_url) {
        // Anything else the step annotates also counts toward its limit, and
        // the runner keeps the first annotations it reads. So when findings
        // were left out, the notice that says so comes first and the rest
        // follow most severe first.
        command(
            out,
            Level::Notice,
            None,
            "Proofline: more findings than annotations",
            &message,
        )?;
    } else {
        kept.sort_unstable();
    }
    for annotation in kept.into_iter().map(|index| &annotations[index]) {
        let finding = annotation.finding;
        command(
            out,
            annotation.level,
            annotation.location,
            &format!("Proofline {}: {}", annotation.lane, finding.risk_domain),
            &format!("{}\n\n{}", finding.claim, finding.impact),
        )?;
    }
    Ok(())
}

/// The closing notice's message, or `None` when nothing was left out.
fn closing(left_out: &[(Level, usize)], review_url: &str) -> Option<String> {
    let total: usize = left_out.iter().map(|&(_, count)| count).sum();
    let counted: Vec<String> = left_out
        .iter()
        .filter(|&&(_, count)| count > 0)
        .map(|&(level, count)| {
            let plural = if count == 1 { "" } else { "s" };
            format!("{count} {} annotation{plural}", level.as_str())
        })
        .collect();
    let (last, rest) = counted.split_last()?;
    let listed = if rest.is_empty() {
        last.clone()
    } else {
        format!("{} and {last}", rest.join(", "))
    };
    let verb = if total == 1 { "was" } else { "were" };
    Some(format!(
        "GitHub shows at most {PER_LEVEL} annotations of each level per step, so {listed} {verb} left out. The review lists every finding: {review_url}"
    ))
}

/// Writes one workflow command, placed on `location` when there is one.
fn command(
    out: &mut impl Write,
    level: Level,
    location: Option<(&str, u32, u32)>,
    title: &str,
    message: &str,
) -> std::io::Result<()> {
    let mut properties = Vec::new();
    if let Some((path, start, end)) = location {
        properties.push(format!("file={}", escape_property(path)));
        properties.push(format!("line={start}"));
        properties.push(format!("endLine={end}"));
    }
    properties.push(format!("title={}", escape_property(title)));
    writeln!(
        out,
        "::{} {}::{}",
        level.as_str(),
        properties.join(","),
        escape_data(message)
    )
}

/// The message of a workflow command, escaped as `@actions/core` does.
/// Control characters other than a newline or a tab, `\r` among them, are
/// replaced first, so nothing reaches the log that the runner or a terminal
/// would interpret.
fn escape_data(value: &str) -> String {
    text::terminal_safe(value)
        .replace('%', "%25")
        .replace('\n', "%0A")
}

/// A property value of a workflow command, where `:` and `,` also delimit.
fn escape_property(value: &str) -> String {
    escape_data(value).replace(':', "%3A").replace(',', "%2C")
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &str = "0123456789abcdef0123456789abcdef01234567";
    const URL: &str = "https://console.example/orgs/by-id/o/reviews/r";

    fn finding(number: usize, severity: &str, located: bool) -> serde_json::Value {
        let refs = if located {
            serde_json::json!([{
                "kind": "repository_file",
                "label": "src/app.rs",
                "provenance_status": "VERIFIED_REPOSITORY_READ",
                "repository_path": "src/app.rs",
                "start_line": number,
                "end_line": number,
                "commit_sha": HEAD,
                "companion_repository": null,
            }])
        } else {
            serde_json::json!([])
        };
        serde_json::json!({
            "id": uuid::Uuid::from_u128(number as u128),
            "severity": severity,
            "risk_domain": "logic",
            "claim": format!("finding {number}"),
            "impact": "impact",
            "lifecycle_state": "NEW",
            "evidence_refs": refs,
        })
    }

    /// The annotations of a review whose head is `HEAD`, with a code lane
    /// holding `code` and an environment for each of `environments`.
    fn review_annotations(
        code: Vec<serde_json::Value>,
        environments: Vec<(&str, Vec<serde_json::Value>)>,
    ) -> Vec<String> {
        let assessments: Vec<_> = environments
            .into_iter()
            .enumerate()
            .map(|(index, (name, findings))| {
                serde_json::json!({
                    "id": uuid::Uuid::from_u128(100 + index as u128),
                    "environment_display_name": name,
                    "status": "COMPLETED",
                    "findings": findings,
                    "checks": { "receipt_recorded": true, "status": "READY", "families": [] },
                })
            })
            .collect();
        let detail: ReviewDetail = serde_json::from_value(serde_json::json!({
            "id": uuid::Uuid::from_u128(1),
            "kind": "PULL_REQUEST",
            "status": "COMPLETED",
            "head_commit_sha": HEAD,
            "assessment_count": assessments.len(),
            "assessments": assessments,
            "code_assessment": {
                "id": uuid::Uuid::from_u128(2),
                "status": "COMPLETED",
                "head_commit_sha": HEAD,
                "base_commit_sha": "89abcdef0123456789abcdef0123456789abcdef",
                "findings": code,
            },
        }))
        .unwrap();
        let mut out = Vec::new();
        write(&detail, URL, &mut out).unwrap();
        String::from_utf8(out)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// The annotations of a review with one environment holding `findings`.
    fn annotations(findings: Vec<serde_json::Value>) -> Vec<String> {
        review_annotations(Vec::new(), vec![("production", findings)])
    }

    /// The claim of a finding's annotation. The closing notice has none: its
    /// message is one line.
    fn claim(line: &str) -> Option<&str> {
        let (_, message) = line.rsplit_once("::")?;
        message.split_once("%0A").map(|(claim, _)| claim)
    }

    fn claims(lines: &[String], level: &str) -> Vec<String> {
        lines
            .iter()
            .filter(|line| line.starts_with(&format!("::{level} ")))
            .filter_map(|line| claim(line).map(str::to_owned))
            .collect()
    }

    fn numbers(claims: &[String]) -> Vec<usize> {
        claims
            .iter()
            .map(|claim| claim.strip_prefix("finding ").unwrap().parse().unwrap())
            .collect()
    }

    /// What the closing notice, the first line when there is one, says was
    /// left out.
    fn left_out(lines: &[String]) -> Option<&str> {
        lines
            .first()
            .filter(|line| line.contains("more findings than annotations"))
            .and_then(|line| line.split_once("so "))
            .map(|(_, rest)| rest.split_once(" left out").unwrap().0)
    }

    /// The finding numbers of every annotation, in printed order.
    fn printed(lines: &[String]) -> Vec<usize> {
        let claims: Vec<String> = lines
            .iter()
            .filter_map(|line| claim(line).map(str::to_owned))
            .collect();
        numbers(&claims)
    }

    #[test]
    fn findings_within_the_limits_keep_review_order() {
        let lines = annotations(vec![
            finding(1, "NOTE", true),
            finding(2, "SERIOUS", false),
            finding(3, "FUTURE", true),
            finding(4, "SERIOUS", true),
            finding(5, "CRITICAL", false),
        ]);
        assert_eq!(printed(&lines), [1, 2, 3, 4, 5]);
        assert!(lines[0].starts_with("::warning file="));
        assert!(lines[2].starts_with("::notice file="));
        assert_eq!(left_out(&lines), None);
    }

    #[test]
    fn a_full_level_keeps_its_most_severe_findings() {
        let mut findings: Vec<_> = (1..=12)
            .map(|n| finding(n, "SERIOUS", n % 2 == 0))
            .collect();
        findings.push(finding(13, "CRITICAL", false));
        findings.extend((14..=16).map(|n| finding(n, "WARNING", true)));
        let lines = annotations(findings);
        // The notice first, then most severe first: the critical finding,
        // although it came last with no location; the six located serious
        // findings; the first three unlocated ones; the warnings.
        assert_eq!(
            printed(&lines),
            [13, 2, 4, 6, 8, 10, 12, 1, 3, 5, 14, 15, 16]
        );
        assert_eq!(
            lines.first().unwrap(),
            &format!(
                "::notice title=Proofline%3A more findings than annotations::GitHub shows at most 10 annotations of each level per step, so 3 error annotations were left out. The review lists every finding: {URL}"
            )
        );
    }

    #[test]
    fn one_left_out_annotation_is_counted_in_the_singular() {
        let lines = annotations((1..=11).map(|n| finding(n, "SERIOUS", true)).collect());
        assert_eq!(left_out(&lines), Some("1 error annotation was"));
    }

    #[test]
    fn ten_notices_all_show_until_another_level_overflows() {
        let notices: Vec<_> = (1..=10).map(|n| finding(n, "FUTURE", true)).collect();
        let lines = annotations(notices.clone());
        assert_eq!(claims(&lines, "notice").len(), 10);
        assert_eq!(left_out(&lines), None);

        let mut findings = notices;
        findings.extend((11..=21).map(|n| finding(n, "SERIOUS", true)));
        let lines = annotations(findings);
        assert_eq!(claims(&lines, "error").len(), 10);
        let notices = lines
            .iter()
            .filter(|line| line.starts_with("::notice "))
            .count();
        assert_eq!(notices, 10, "nine findings and the closing notice");
        let order: Vec<usize> = (11..=20).chain(1..=9).collect();
        assert_eq!(printed(&lines), order, "errors before notices");
        assert_eq!(
            left_out(&lines),
            Some("1 error annotation and 1 notice annotation were")
        );
    }

    #[test]
    fn every_level_can_overflow_at_once() {
        let mut findings: Vec<_> = (1..=12).map(|n| finding(n, "SERIOUS", true)).collect();
        findings.extend((13..=24).map(|n| finding(n, "NOTE", true)));
        findings.extend((25..=36).map(|n| finding(n, "FUTURE", true)));
        let lines = annotations(findings);
        assert_eq!(
            left_out(&lines),
            Some("2 error annotations, 2 warning annotations and 3 notice annotations were")
        );
    }

    #[test]
    fn overflowing_notices_leave_a_slot_for_the_closing_notice() {
        let lines = annotations((1..=11).map(|n| finding(n, "FUTURE", true)).collect());
        assert_eq!(claims(&lines, "notice").len(), 9);
        assert_eq!(lines.len(), 10);
        assert_eq!(left_out(&lines), Some("2 notice annotations were"));
    }

    #[test]
    fn warnings_are_kept_before_notes() {
        let mut findings: Vec<_> = (1..=6).map(|n| finding(n, "NOTE", true)).collect();
        findings.extend((7..=12).map(|n| finding(n, "WARNING", false)));
        let lines = annotations(findings);
        // All six warnings, although none is located, then the first four notes.
        assert_eq!(printed(&lines), [7, 8, 9, 10, 11, 12, 1, 2, 3, 4]);
        assert_eq!(left_out(&lines), Some("2 warning annotations were"));
    }

    #[test]
    fn resolved_findings_do_not_count_toward_the_limit() {
        let mut findings: Vec<_> = (1..=10).map(|n| finding(n, "SERIOUS", true)).collect();
        findings.extend((11..=13).map(|n| {
            let mut resolved = finding(n, "CRITICAL", true);
            resolved["lifecycle_state"] = "RESOLVED".into();
            resolved
        }));
        let lines = annotations(findings);
        assert_eq!(claims(&lines, "error").len(), 10);
        assert_eq!(left_out(&lines), None);
    }

    #[test]
    fn the_limit_spans_the_code_lane_and_every_environment() {
        let code: Vec<_> = (1..=6).map(|n| finding(n, "SERIOUS", true)).collect();
        let production: Vec<_> = (7..=10).map(|n| finding(n, "SERIOUS", true)).collect();
        let staging = vec![
            finding(11, "SERIOUS", true),
            finding(12, "SERIOUS", true),
            finding(13, "CRITICAL", false),
        ];
        let lines =
            review_annotations(code, vec![("production", production), ("staging", staging)]);
        // The critical staging finding displaces the last three serious ones.
        assert_eq!(printed(&lines), [13, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
        assert!(lines[1].contains("title=Proofline staging%3A logic::finding 13%0A"));
        assert!(lines[2].contains("title=Proofline code%3A logic::finding 1%0A"));
        assert!(lines[8].contains("title=Proofline production%3A logic::finding 7%0A"));
        assert_eq!(left_out(&lines), Some("3 error annotations were"));
    }

    #[test]
    fn values_cannot_end_the_command_or_start_another() {
        assert_eq!(escape_data("50% a\r\nb::c"), "50%25 a\u{FFFD}%0Ab::c");
        assert_eq!(
            escape_data("x\n::add-mask::secret"),
            "x%0A::add-mask::secret"
        );
        assert_eq!(escape_property("a:b,c%\nd"), "a%3Ab%2Cc%25%0Ad");
        assert_eq!(escape_data("ok\u{1b}[2J"), "ok\u{FFFD}[2J");
    }
}
