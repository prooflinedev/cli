//! Grades a review against an answer key: the defects planted in a trial
//! change and the control lines a correct review leaves alone. The key is a
//! local file, read and never sent. Grading is mechanical: a finding counts
//! for an entry when it is reported on the entry's lines, at its primary
//! SARIF location. Whether that finding states what the key asks for stays a
//! person's call, so its text prints beside the key's own words.

use std::path::Path;

use anyhow::{Context as _, ensure};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::model::{Finding, ReviewDetail};
use crate::outcome::{self, Outcome};
use crate::text::one_line;
use crate::{Verdict, git, sarif};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AnswerKey {
    /// Full SHA of the trial change's head. Only a review of it is graded.
    commit: String,
    #[serde(default)]
    defects: Vec<Defect>,
    #[serde(default)]
    controls: Vec<Control>,
}

/// A planted defect and, decided before the review, what a finding must
/// state to have found it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Defect {
    id: String,
    kind: String,
    location: Lines,
    trigger: String,
    consequence: String,
    found_if: String,
}

/// Lines a correct review leaves alone: a finding there is a false alarm.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Control {
    id: String,
    location: Lines,
}

/// Lines of one file at the key's commit.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Lines {
    path: String,
    start_line: u32,
    end_line: Option<u32>,
}

impl Lines {
    fn end(&self) -> u32 {
        self.end_line.unwrap_or(self.start_line)
    }

    fn overlaps(&self, path: &str, start: u32, end: u32) -> bool {
        path == self.path && start <= self.end() && self.start_line <= end
    }

    /// Whether `finding` is reported on these lines.
    fn holds(&self, finding: &Finding, commit: &str) -> bool {
        place(finding, commit).is_some_and(|(path, start, end)| self.overlaps(path, start, end))
    }
}

/// Where `finding` is reported: its first verified read of the key's commit,
/// the primary location of the SARIF export. Its later citations support it
/// and place it nowhere: a finding about one function cites the lines that
/// call it, and would locate whatever was planted there.
fn place<'a>(finding: &'a Finding, commit: &str) -> Option<(&'a str, u32, u32)> {
    let mut references = finding.evidence_refs.iter();
    references.find_map(|reference| sarif::location(reference, commit))
}

/// Reads and checks the key. The caller does so before any request: an entry
/// no finding could cite would later read as a defect the reviewer missed.
pub(super) fn read(file: &Path) -> anyhow::Result<AnswerKey> {
    let unusable = || format!("{} is not a usable answer key", file.display());
    let bytes = std::fs::read(file).with_context(unusable)?;
    let mut key: AnswerKey = serde_json::from_slice(&bytes).with_context(unusable)?;
    key.commit = git::commit_sha(&key.commit).with_context(unusable)?;
    let defects = key.defects.iter().map(|entry| (&entry.id, &entry.location));
    let controls = key
        .controls
        .iter()
        .map(|entry| (&entry.id, &entry.location));
    let mut entries = defects.chain(controls).peekable();
    ensure!(
        entries.peek().is_some(),
        "{}: it names no planted defect and no control",
        unusable()
    );
    let mut ids = std::collections::HashSet::new();
    for (id, lines) in entries {
        ensure!(
            !id.trim().is_empty() && ids.insert(id),
            "{}: each entry needs its own `id`, and {id:?} is empty or repeated",
            unusable()
        );
        ensure!(
            sarif::valid_path(&lines.path)
                && lines.start_line > 0
                && lines.end() >= lines.start_line,
            "{}: {id:?} needs a repository-relative `path`, a `start_line` counted from 1 and no earlier `end_line`",
            unusable()
        );
    }
    for defect in &key.defects {
        let texts = [
            &defect.kind,
            &defect.trigger,
            &defect.consequence,
            &defect.found_if,
        ];
        ensure!(
            texts.iter().all(|text| !text.trim().is_empty()),
            "{}: {:?} needs a `kind`, a `trigger`, a `consequence` and a `found_if`",
            unusable(),
            defect.id
        );
    }
    let pairs = key
        .defects
        .iter()
        .flat_map(|defect| key.controls.iter().map(move |control| (defect, control)));
    for (defect, control) in pairs {
        let lines = &control.location;
        ensure!(
            !defect
                .location
                .overlaps(&lines.path, lines.start_line, lines.end()),
            "{}: control {:?} overlaps planted defect {:?}, so one finding would be both a false alarm and a location",
            unusable(),
            control.id,
            defect.id
        );
    }
    Ok(key)
}

/// One review's grade, as `--json` prints it.
#[derive(Serialize)]
pub(super) struct Report<'a> {
    schema: &'static str,
    /// `MET` when every planted defect is located and every control is quiet.
    outcome: &'static str,
    review_id: Uuid,
    commit: &'a str,
    not_gradable: Option<String>,
    /// Absent when the review is not gradable, so a gap never reads as a
    /// review that missed every defect and stayed quiet on every control.
    #[serde(flatten)]
    graded: Option<Graded<'a>>,
    #[serde(skip)]
    pub(super) verdict: Verdict,
}

#[derive(Serialize)]
struct Graded<'a> {
    defects: Vec<Entry<'a>>,
    controls: Vec<Entry<'a>>,
    /// Findings reported on no entry. They may be real: the key does not
    /// judge them.
    outside_key: Vec<&'a Finding>,
}

#[derive(Serialize)]
struct Entry<'a> {
    id: &'a str,
    status: &'static str,
    location: &'a Lines,
    /// The findings reported on `location`, as the review holds them.
    findings: Vec<&'a Finding>,
}

/// Grades `detail` against `key`. Only a complete result of the key's commit
/// is graded: a planted defect is never reported as not located, nor a control
/// as quiet, by a review that did not read that commit to the end.
pub(super) fn grade<'a>(
    key: &'a AnswerKey,
    detail: &'a ReviewDetail,
    state: Option<Outcome>,
) -> Report<'a> {
    let head = detail.head_commit_sha.as_deref().unwrap_or_default();
    let gaps = outcome::gaps(detail);
    // The subject SARIF exports: a pull-request review with a recorded head.
    let not_gradable = if sarif::validate_subject(detail, detail.id).is_err() {
        Some("the review is not a pull-request review with a recorded commit".to_owned())
    } else if !head.eq_ignore_ascii_case(&key.commit) {
        Some(format!("the review is of commit {}", one_line(head)))
    } else if state != Some(Outcome::Completed) || !gaps.is_empty() {
        Some(format!(
            "the review's result is not complete: status {}, gaps {gaps:?}",
            one_line(&detail.status)
        ))
    } else if outcome::code_assessment(detail).is_none() {
        // Complete for the review, with nothing recorded from reading the code.
        Some("the review has no CODE assessment".to_owned())
    } else {
        None
    };
    let graded = not_gradable.is_none().then(|| graded(key, detail));
    let unmet = |entry: &Entry<'_>| matches!(entry.status, "NOT_LOCATED" | "FALSE_ALARM");
    let (outcome, verdict) = match &graded {
        None => ("NOT_GRADABLE", Verdict::NotComplete),
        Some(graded) if graded.defects.iter().chain(&graded.controls).any(unmet) => {
            ("NOT_MET", Verdict::KeyNotMet)
        }
        Some(_) => ("MET", Verdict::Done),
    };
    Report {
        schema: "proofline.answer-key-result.v1",
        outcome,
        review_id: detail.id,
        commit: &key.commit,
        not_gradable,
        graded,
        verdict,
    }
}

fn graded<'a>(key: &'a AnswerKey, detail: &'a ReviewDetail) -> Graded<'a> {
    let code = outcome::code_assessment(detail)
        .into_iter()
        .flat_map(|code| &code.findings);
    let environment = detail.assessments.iter().flat_map(|item| &item.findings);
    // A resolved finding says its defect is fixed at this commit: it neither
    // locates a planted defect nor raises an alarm, as for `--fail-on`.
    let open = |finding: &&Finding| !outcome::resolved(finding);
    let findings: Vec<&Finding> = code.chain(environment).filter(open).collect();
    let entry = |id: &'a str, location: &'a Lines, cited, clear| {
        let mut findings = findings.clone();
        findings.retain(|finding| location.holds(finding, &key.commit));
        let status = if findings.is_empty() { clear } else { cited };
        Entry {
            id,
            status,
            location,
            findings,
        }
    };
    let defects: Vec<_> = key
        .defects
        .iter()
        .map(|defect| entry(&defect.id, &defect.location, "LOCATED", "NOT_LOCATED"))
        .collect();
    let controls: Vec<_> = key
        .controls
        .iter()
        .map(|control| entry(&control.id, &control.location, "FALSE_ALARM", "QUIET"))
        .collect();
    let mut outside_key = findings.clone();
    outside_key.retain(|finding| {
        let mut entries = defects.iter().chain(&controls);
        !entries.any(|entry| entry.location.holds(finding, &key.commit))
    });
    Graded {
        defects,
        controls,
        outside_key,
    }
}

impl Report<'_> {
    /// The grade for a person: each entry of `key` with the findings
    /// reported on it, in the reviewer's words.
    pub(super) fn text(&self, key: &AnswerKey) -> String {
        let mut out = vec![format!(
            "Answer key for commit {}, review {}",
            self.commit, self.review_id
        )];
        let Some(graded) = &self.graded else {
            let why = self.not_gradable.as_deref().unwrap_or_default();
            out.push(format!("NOT_GRADABLE: {why}.\n"));
            return out.join("\n");
        };
        let line = |finding: &&Finding| {
            let at = place(finding, self.commit).map_or_else(
                || "no verified location at this commit".to_owned(),
                |(path, start, end)| format!("{}:{start}-{end}", one_line(path)),
            );
            format!(
                "  finding {} {at}: {} {}",
                one_line(&finding.severity),
                one_line(&finding.claim),
                one_line(&finding.impact)
            )
        };
        let heading = |entry: &Entry<'_>| {
            let lines = entry.location;
            let place = format!(
                "{}:{}-{}",
                one_line(&lines.path),
                lines.start_line,
                lines.end()
            );
            format!("{} {} {place}", entry.status, one_line(entry.id))
        };
        for (defect, entry) in key.defects.iter().zip(&graded.defects) {
            out.push(format!("{} ({})", heading(entry), one_line(&defect.kind)));
            out.push(format!("  trigger: {}", one_line(&defect.trigger)));
            out.push(format!("  consequence: {}", one_line(&defect.consequence)));
            out.push(format!("  found if: {}", one_line(&defect.found_if)));
            out.extend(entry.findings.iter().map(line));
        }
        for entry in &graded.controls {
            out.push(heading(entry));
            out.extend(entry.findings.iter().map(line));
        }
        if !graded.outside_key.is_empty() {
            out.push("OUTSIDE_KEY".to_owned());
            out.extend(graded.outside_key.iter().map(line));
        }
        out.push(
            "Located is not found: compare each finding with its entry's `found if`.\n".to_owned(),
        );
        out.join("\n")
    }
}
