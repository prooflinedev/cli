//! Findings and deploy checks as GitHub Actions workflow commands. The runner
//! reads each `::error ...::message` or `::warning ...::message` line from a
//! step's output and shows it on the pull request's diff or run summary, on
//! every GitHub plan. Values quote untrusted reviewer, server, and repository
//! content, so every value is escaped: a newline must never start a second
//! command.

use std::io::Write;

use crate::model::{Finding, ReviewDetail};
use crate::severity::Severity;
use crate::{outcome, sarif, text};

/// Severity of a GitHub Actions workflow annotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Level {
    Error,
    Warning,
    Notice,
}

impl Level {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Notice => "notice",
        }
    }
}

/// Writes one annotation per finding that is not resolved. A finding with a
/// verified location at the review's head is placed on that file and line;
/// any other finding is annotated on the job without a location.
pub(super) fn write(detail: &ReviewDetail, out: &mut impl Write) -> std::io::Result<()> {
    let head = detail.head_commit_sha.as_deref().unwrap_or_default();
    if let Some(code) = outcome::code_assessment(detail) {
        for finding in &code.findings {
            annotate(out, finding, "code", head)?;
        }
    }
    for assessment in &detail.assessments {
        for finding in &assessment.findings {
            annotate(out, finding, &assessment.environment_display_name, head)?;
        }
    }
    Ok(())
}

/// Writes a job-level workflow annotation (`::error`, `::warning`, or
/// `::notice` with `title=...`) with both the title property and message
/// escaped.
pub(crate) fn write_job(
    out: &mut impl Write,
    level: Level,
    title: &str,
    message: &str,
) -> std::io::Result<()> {
    write_command(out, level, None, title, message)
}

fn annotate(
    out: &mut impl Write,
    finding: &Finding,
    lane: &str,
    head: &str,
) -> std::io::Result<()> {
    if outcome::resolved(finding) {
        return Ok(());
    }
    // A severity this CLI does not know yet is still shown, as a notice.
    let level = match Severity::parse(&finding.severity) {
        Some(Severity::Serious) => Level::Error,
        Some(Severity::Warning) => Level::Warning,
        None => Level::Notice,
    };
    let location = finding
        .evidence_refs
        .iter()
        .find_map(|reference| sarif::location(reference, head));
    let title = format!("Proofline {lane}: {}", finding.risk_domain);
    let message = format!("{}\n\n{}", finding.claim, finding.impact);
    write_command(out, level, location, &title, &message)
}

fn write_command(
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
pub(crate) fn escape_data(value: &str) -> String {
    text::terminal_safe(value)
        .replace('%', "%25")
        .replace('\n', "%0A")
}

/// A property value of a workflow command, where `:` and `,` also delimit.
pub(crate) fn escape_property(value: &str) -> String {
    escape_data(value).replace(':', "%3A").replace(',', "%2C")
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn write_job_escapes_title_and_message_onto_one_line() {
        let mut out = Vec::new();
        write_job(
            &mut out,
            Level::Error,
            "Proofline deploy: prod:web,100%\r\n\u{1b}[31m",
            "50% drop\n::add-mask::secret\u{202E}",
        )
        .unwrap();
        write_job(
            &mut out,
            Level::Warning,
            "Proofline deploy: LANDING",
            "Not established.",
        )
        .unwrap();
        let written = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = written.lines().collect();
        assert_eq!(
            lines,
            [
                "::error title=Proofline deploy%3A prod%3Aweb%2C100%25\u{FFFD}%0A\u{FFFD}[31m::50%25 drop%0A::add-mask::secret\u{FFFD}",
                "::warning title=Proofline deploy%3A LANDING::Not established.",
            ]
        );
    }
}
