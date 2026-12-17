//! Git-native review receipts stored under `refs/notes/proofline`.
//!
//! Each note is a closed, versioned JSON projection (`proofline.note.v1`) of a
//! commit-pinned Proofline review. Like the SARIF exporter, it never writes raw
//! API documents, finding prose (`claim`, `impact`, `remediation`), or
//! protected environment values into Git history. Because notes live on a
//! separate ref, attaching a receipt never rewrites commit SHAs.
//!
//! Trust boundary: `digest_sha256` is an unkeyed integrity checksum over the
//! canonical receipt payload, paired with exact `head_commit_sha` binding. It
//! catches accidental corruption and stale notes copied across rebases or
//! cherry-picks; authorship and authenticity come from Git commit/ref signing
//! and ref protection on `refs/notes/proofline`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write as _};
use std::path::Path;

use anyhow::Context as _;
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::model::{EnvironmentCoverage, Finding, OpenItems, ReviewDetail};
use crate::outcome::{self, Outcome};
use crate::severity::Severity;
use crate::style::{Color, Sgr, Style};
use crate::unique_json::UniqueJson;
use crate::{RepositoryArgs, Selector, Verdict, git, hint_after, sarif, text};

const DEFAULT_NOTES_REF: &str = "refs/notes/proofline";
const NOTE_SCHEMA: &str = "proofline.note.v1";
const VERIFY_SCHEMA: &str = "proofline.notes-verify.v1";
const ATTACH_SCHEMA: &str = "proofline.notes-attach.v1";
const SHOW_SCHEMA: &str = "proofline.notes-show.v1";
// Matches `src/outcome.rs`: server marker replacing withheld finding fields.
const WITHHELD_MARKER: &str = "[withheld: environment value]";
const DEFAULT_WAIT_TIMEOUT_MINUTES: u64 = 20;

#[derive(Debug, Args)]
pub(crate) struct NotesArgs {
    #[command(subcommand)]
    pub(crate) command: NotesCommand,
}

#[derive(Debug, Subcommand)]
pub(crate) enum NotesCommand {
    /// Attach a commit-pinned review receipt to `refs/notes/proofline`.
    ///
    /// Never rewrites commit SHAs and never stores raw finding prose or
    /// environment values in Git. Refuses unfinished reviews, unpinned reviews,
    /// whole-repository audits, and commit SHA mismatches.
    Attach(AttachArgs),
    /// Read and check the Proofline note on a local commit (offline).
    Show(ShowArgs),
    /// Check Proofline notes on a commit or commit range offline.
    ///
    /// Checks JSON schema integrity, checksum consistency, and exact commit
    /// binding (catching accidental edits and notes copied onto rebased
    /// commits). Authenticity relies on Git signing and ref protection.
    ///
    /// Exits 0 when every commit in scope carries a consistent, commit-matched
    /// `COMPLETED` receipt with no recorded gaps and passes `--fail-on`.
    /// Exits 2 when any commit has a missing, corrupted, mismatched, or
    /// incomplete receipt. Exits 3 when all receipts are valid and complete
    /// but at least one reaches `--fail-on`. Exits 4 when `--fail-on` cannot
    /// be measured because a pull-request receipt omits `open_items`.
    Verify(VerifyArgs),
}

#[derive(Debug, Args)]
pub(crate) struct FormatArgs {
    #[arg(from_global)]
    pub(crate) color: Option<Color>,
    /// Print JSON instead of text.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct AttachArgs {
    #[command(flatten)]
    pub(crate) selector: Selector,
    /// Git notes reference to write to (must begin with `refs/notes/`).
    #[arg(long = "ref", default_value = DEFAULT_NOTES_REF, value_name = "NOTES_REF")]
    pub(crate) notes_ref: String,
    /// Wait for a running review to finish before attaching its receipt.
    #[arg(long)]
    pub(crate) wait: bool,
    /// Minutes to wait for a running review (requires `--wait`).
    #[arg(
        long,
        default_value_t = DEFAULT_WAIT_TIMEOUT_MINUTES,
        requires = "wait",
        value_name = "MINUTES"
    )]
    pub(crate) timeout: u64,
    /// Allow attaching a settled `INCOMPLETE`, `FAILED`, or `STOPPED` review.
    /// Recorded gaps are preserved so `notes verify` still exits 2.
    #[arg(long)]
    pub(crate) allow_incomplete: bool,
    /// Replace an existing note on that commit for a different review.
    #[arg(long)]
    pub(crate) force: bool,
    #[command(flatten)]
    pub(crate) repository: RepositoryArgs,
    #[command(flatten)]
    pub(crate) format: FormatArgs,
}

#[derive(Debug, Args)]
pub(crate) struct ShowArgs {
    /// Commit to inspect. Defaults to `HEAD`.
    #[arg(default_value = "HEAD", value_name = "REVISION")]
    pub(crate) revision: String,
    /// Git notes reference to read (must begin with `refs/notes/`).
    #[arg(long = "ref", default_value = DEFAULT_NOTES_REF, value_name = "NOTES_REF")]
    pub(crate) notes_ref: String,
    #[command(flatten)]
    pub(crate) format: FormatArgs,
}

#[derive(Debug, Args)]
pub(crate) struct VerifyArgs {
    /// Commit or commit range (`BASE..HEAD` or `BASE...HEAD`) to check.
    /// `BASE...HEAD` resolves `merge-base(BASE, HEAD)` and checks commits on
    /// the `HEAD` side only. Defaults to `HEAD`.
    #[arg(default_value = "HEAD", value_name = "REVISION_OR_RANGE")]
    pub(crate) target: String,
    /// Git notes reference to check (must begin with `refs/notes/`).
    #[arg(long = "ref", default_value = DEFAULT_NOTES_REF, value_name = "NOTES_REF")]
    pub(crate) notes_ref: String,
    /// Exit 3 when a valid `COMPLETED` receipt has an open finding at or above
    /// this severity. Unknown severities fail closed. Exits 4 when a
    /// pull-request receipt omits `open_items` and no commit failed earlier.
    #[arg(long, value_enum, value_name = "SEVERITY")]
    pub(crate) fail_on: Option<Severity>,
    #[command(flatten)]
    pub(crate) format: FormatArgs,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum NotesError {
    #[error("review {0} is a whole-repository audit and cannot be attached as a commit note")]
    RepositoryAudit(Uuid),
    #[error(
        "review {0} does not record a full commit SHA; only commit-pinned reviews can be attached"
    )]
    MissingHeadSha(Uuid),
    #[error("review {review} is still {status}")]
    UnfinishedReview { review: Uuid, status: String },
    #[error("review {review} settled as {outcome}{gaps}")]
    IncompleteReview {
        review: Uuid,
        outcome: &'static str,
        gaps: String,
    },
    #[error(
        "review {review} is pinned to {recorded}, which does not match requested commit {expected}"
    )]
    CommitMismatch {
        review: Uuid,
        recorded: String,
        expected: String,
    },
    #[error("commit {commit} for review {review} is not present in this checkout")]
    CommitMissingLocally { review: Uuid, commit: String },
    #[error("commit {commit} already has a note in {notes_ref} ({existing})")]
    ExistingNote {
        commit: String,
        notes_ref: String,
        existing: String,
    },
}

/// Top-level JSON document stored in `refs/notes/proofline`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NoteDocument {
    pub(crate) schema: String,
    pub(crate) digest_sha256: String,
    pub(crate) receipt: NoteReceipt,
}

/// Canonical, privacy-bounded review receipt for one commit-pinned review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NoteReceipt {
    pub(crate) review_id: Uuid,
    pub(crate) kind: String,
    pub(crate) status: String,
    pub(crate) outcome: String,
    pub(crate) head_commit_sha: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) base_commit_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) repository: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) repository_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pull_request_number: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) run_number: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) environment_coverage: Option<NoteEnvironmentCoverage>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) gaps: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) open_items: Option<NoteOpenItems>,
    pub(crate) severity_counts: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) findings: Vec<NoteFinding>,
    pub(crate) review_url: String,
}

/// Strict environment coverage enum for stored notes (rejects arbitrary
/// unknown strings so representation edits cannot silently preserve digests).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum NoteEnvironmentCoverage {
    Checked,
    NotChecked,
    Unknown,
}

impl NoteEnvironmentCoverage {
    const fn label(self) -> &'static str {
        match self {
            Self::Checked => "checked",
            Self::NotChecked => "not checked",
            Self::Unknown => "unknown",
        }
    }
}

impl From<EnvironmentCoverage> for NoteEnvironmentCoverage {
    fn from(value: EnvironmentCoverage) -> Self {
        match value {
            EnvironmentCoverage::Checked => Self::Checked,
            EnvironmentCoverage::NotChecked => Self::NotChecked,
            EnvironmentCoverage::Unknown => Self::Unknown,
        }
    }
}

/// Server decision-aware open finding counts for pull-request reviews.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NoteOpenItems {
    pub(crate) open_findings: u64,
    pub(crate) serious_findings: u64,
}

impl From<&OpenItems> for NoteOpenItems {
    fn from(items: &OpenItems) -> Self {
        Self {
            open_findings: items.open_findings,
            serious_findings: items.serious_findings,
        }
    }
}

/// Verified head-commit file location cited by a finding (same rules as SARIF).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NoteLocation {
    pub(crate) path: String,
    pub(crate) start_line: u32,
    pub(crate) end_line: u32,
}

/// Non-sensitive structural summary of one finding. Omits `claim`, `impact`,
/// `remediation`, and raw `EvidenceRef::label` values so protected environment
/// values are never persisted into Git history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NoteFinding {
    pub(crate) id: Uuid,
    pub(crate) assessment_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) environment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) finding_fingerprint: Option<String>,
    pub(crate) lane: NoteLane,
    pub(crate) severity: String,
    pub(crate) risk_domain: String,
    pub(crate) lifecycle_state: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) locations: Vec<NoteLocation>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum NoteLane {
    Code,
    Environment,
}

/// Result of checking one Git note blob against a target commit SHA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NoteValidation {
    Valid(Box<NoteDocument>),
    Invalid { reason: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum AttachStatus {
    Attached,
    Replaced,
    Unchanged,
}

#[derive(Debug, Serialize)]
struct AttachReport {
    schema: &'static str,
    status: AttachStatus,
    notes_ref: String,
    commit: String,
    note: NoteDocument,
}

#[derive(Debug, Serialize)]
struct ShowReport {
    schema: &'static str,
    notes_ref: String,
    commit: String,
    valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<NoteDocument>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum CommitCheckState {
    Verified,
    ThresholdReached,
    Unavailable,
    Incomplete,
    Missing,
    Invalid,
}

#[derive(Debug, Serialize)]
struct CommitVerification {
    commit: String,
    state: CommitCheckState,
    #[serde(skip_serializing_if = "Option::is_none")]
    review_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    outcome: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    digest_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    review_url: Option<String>,
}

#[derive(Debug, Serialize)]
struct VerifyReport {
    schema: &'static str,
    notes_ref: String,
    target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    fail_on: Option<&'static str>,
    verified: usize,
    threshold_reached: usize,
    unavailable: usize,
    incomplete: usize,
    missing: usize,
    invalid: usize,
    commits: Vec<CommitVerification>,
}

/// Validates `--ref` and ensures we are inside a Git repository before any
/// network call or credential lookup happens.
pub(crate) async fn preflight_attach(
    dir: &Path,
    notes_ref: &str,
    expected_head: Option<&str>,
) -> anyhow::Result<Option<String>> {
    git::validate_notes_ref(dir, notes_ref).await?;
    git::ensure_repo(dir).await?;
    match expected_head {
        Some(raw) => Ok(Some(git::commit_sha(raw)?)),
        None => Ok(None),
    }
}

/// Builds a canonical, checksum-sealed [`NoteDocument`] from a settled review.
pub(crate) fn build_note(
    detail: &ReviewDetail,
    raw: &serde_json::Value,
    state: Option<Outcome>,
    review_url: &str,
    allow_incomplete: bool,
) -> anyhow::Result<NoteDocument> {
    if raw.get("audit_mode").is_some_and(|mode| !mode.is_null()) {
        return Err(NotesError::RepositoryAudit(detail.id).into());
    }
    let head_commit_sha = detail
        .head_commit_sha
        .as_deref()
        .and_then(|sha| git::commit_sha(sha).ok())
        .ok_or(NotesError::MissingHeadSha(detail.id))?;
    let base_commit_sha = detail
        .base_commit_sha
        .as_deref()
        .and_then(|sha| git::commit_sha(sha).ok());

    let Some(raw_outcome) = state else {
        return Err(hint_after(
            NotesError::UnfinishedReview {
                review: detail.id,
                status: text::one_line(&detail.status),
            },
            "rerun with `--wait` to wait for settlement",
        ));
    };

    let mut gaps: Vec<String> = outcome::gaps(detail)
        .into_iter()
        .map(|gap| text::one_line(&gap))
        .collect();

    let mut findings = Vec::new();
    let mut environment_withheld = false;
    for assessment in &detail.assessments {
        let env_name = Some(text::one_line(&assessment.environment_display_name));
        for finding in &assessment.findings {
            if finding.risk_domain == WITHHELD_MARKER {
                environment_withheld = true;
                continue;
            }
            findings.push(project_finding(
                finding,
                assessment.id,
                env_name.clone(),
                NoteLane::Environment,
                &head_commit_sha,
            ));
        }
    }
    if environment_withheld && !gaps.iter().any(|gap| gap == "ENVIRONMENT_FINDING_WITHHELD") {
        gaps.push("ENVIRONMENT_FINDING_WITHHELD".to_owned());
    }
    if let Some(code) = outcome::code_assessment(detail) {
        for finding in &code.findings {
            findings.push(project_finding(
                finding,
                code.id,
                None,
                NoteLane::Code,
                &head_commit_sha,
            ));
        }
    }

    // Never record `COMPLETED` when any gap is present (for example when a
    // code assessment is withheld or unavailable beside complete environments).
    let effective_outcome = if raw_outcome == Outcome::Completed && !gaps.is_empty() {
        Outcome::Incomplete
    } else {
        raw_outcome
    };

    if effective_outcome != Outcome::Completed && !allow_incomplete {
        let gap_suffix = if gaps.is_empty() {
            String::new()
        } else {
            format!(" ({})", gaps.join(", "))
        };
        return Err(hint_after(
            NotesError::IncompleteReview {
                review: detail.id,
                outcome: effective_outcome.as_str(),
                gaps: gap_suffix,
            },
            "pass `--allow-incomplete` to archive an incomplete receipt",
        ));
    }

    findings.sort_by(|left, right| {
        let left_rank = Severity::display_rank(&left.severity);
        let right_rank = Severity::display_rank(&right.severity);
        right_rank
            .cmp(&left_rank)
            .then_with(|| left.lane.cmp(&right.lane))
            .then_with(|| left.assessment_id.cmp(&right.assessment_id))
            .then_with(|| left.id.cmp(&right.id))
    });

    let mut severity_counts: BTreeMap<String, usize> = BTreeMap::new();
    for finding in &findings {
        if finding.lifecycle_state != "RESOLVED" {
            *severity_counts.entry(finding.severity.clone()).or_insert(0) += 1;
        }
    }

    let open_items = if detail.kind == "PULL_REQUEST" {
        detail.open_items.as_ref().map(NoteOpenItems::from)
    } else {
        None
    };

    let receipt = NoteReceipt {
        review_id: detail.id,
        kind: text::one_line(&detail.kind),
        status: text::one_line(&detail.status),
        outcome: effective_outcome.as_str().to_owned(),
        head_commit_sha,
        base_commit_sha,
        repository: detail.repository_full_name.as_deref().map(text::one_line),
        repository_id: detail.repository_id,
        pull_request_number: detail.pull_request_number,
        run_number: detail.run_number,
        environment_coverage: detail
            .environment_coverage
            .map(NoteEnvironmentCoverage::from),
        gaps,
        open_items,
        severity_counts,
        findings,
        review_url: text::one_line(review_url),
    };
    let digest_sha256 = compute_receipt_digest(&receipt);
    Ok(NoteDocument {
        schema: NOTE_SCHEMA.to_owned(),
        digest_sha256,
        receipt,
    })
}

/// Writes `document` to `notes_ref` on the verified local commit.
pub(crate) async fn attach_note(
    dir: &Path,
    notes_ref: &str,
    remote: &str,
    expected_commit: Option<&str>,
    document: NoteDocument,
    force: bool,
    json: bool,
    style: Style,
) -> anyhow::Result<Verdict> {
    let target_sha = document.receipt.head_commit_sha.clone();
    if let Some(expected) = expected_commit
        && !expected.eq_ignore_ascii_case(&target_sha)
    {
        return Err(NotesError::CommitMismatch {
            review: document.receipt.review_id,
            recorded: target_sha,
            expected: expected.to_owned(),
        }
        .into());
    }

    // Confirm the commit actually exists in this checkout before attaching.
    // Preserve Git errors unrelated to a missing commit (such as corrupt repo).
    if let Err(error) = git::resolve_commit(dir, &target_sha).await {
        return match error {
            git::GitError::UnknownRevision(_) => Err(hint_after(
                NotesError::CommitMissingLocally {
                    review: document.receipt.review_id,
                    commit: target_sha,
                },
                format!(
                    "run `git fetch {}` before attaching this review",
                    text::one_line(remote)
                ),
            )),
            other => Err(other.into()),
        };
    }

    let status = if let Some(existing_bytes) = git::read_note(dir, notes_ref, &target_sha).await? {
        match parse_and_verify_note(&existing_bytes, &target_sha) {
            NoteValidation::Valid(existing)
                if existing.receipt.review_id == document.receipt.review_id
                    && existing
                        .digest_sha256
                        .eq_ignore_ascii_case(&document.digest_sha256) =>
            {
                AttachStatus::Unchanged
            }
            _ if force => {
                write_note_document(dir, notes_ref, &target_sha, &document, true).await?;
                AttachStatus::Replaced
            }
            NoteValidation::Valid(existing) => {
                return Err(hint_after(
                    NotesError::ExistingNote {
                        commit: short_sha(&target_sha).to_owned(),
                        notes_ref: notes_ref.to_owned(),
                        existing: format!("review {}", existing.receipt.review_id),
                    },
                    "pass `--force` to replace it",
                ));
            }
            NoteValidation::Invalid { reason } => {
                return Err(hint_after(
                    NotesError::ExistingNote {
                        commit: short_sha(&target_sha).to_owned(),
                        notes_ref: notes_ref.to_owned(),
                        existing: format!("unrecognized note: {reason}"),
                    },
                    "pass `--force` to replace it",
                ));
            }
        }
    } else {
        match write_note_document(dir, notes_ref, &target_sha, &document, false).await {
            Ok(()) => AttachStatus::Attached,
            // Surface concurrent creation cleanly instead of silently clobbering.
            Err(error) if !force => {
                if git::read_note(dir, notes_ref, &target_sha)
                    .await
                    .ok()
                    .flatten()
                    .is_some()
                {
                    return Err(hint_after(
                        NotesError::ExistingNote {
                            commit: short_sha(&target_sha).to_owned(),
                            notes_ref: notes_ref.to_owned(),
                            existing: "added concurrently".to_owned(),
                        },
                        "pass `--force` to replace it",
                    ));
                }
                return Err(error);
            }
            Err(error) => return Err(error),
        }
    };

    let complete =
        document.receipt.outcome == Outcome::Completed.as_str() && document.receipt.gaps.is_empty();
    let mut stdout = io::stdout().lock();
    if json {
        let report = AttachReport {
            schema: ATTACH_SCHEMA,
            status,
            notes_ref: notes_ref.to_owned(),
            commit: target_sha,
            note: document,
        };
        writeln!(stdout, "{}", serde_json::to_string_pretty(&report)?)?;
    } else {
        let verb = match status {
            AttachStatus::Attached => "Attached",
            AttachStatus::Replaced => "Replaced",
            AttachStatus::Unchanged => "Already attached",
        };
        let label = match status {
            AttachStatus::Attached | AttachStatus::Replaced => style.paint(Sgr::Bold, verb),
            AttachStatus::Unchanged => style.paint(Sgr::Dim, verb),
        };
        let safe_remote = text::one_line(remote);
        let safe_ref = text::one_line(notes_ref);
        writeln!(
            stdout,
            "{label} review {} ({}) on {} in {safe_ref}",
            document.receipt.review_id,
            text::one_line(&document.receipt.outcome),
            short_sha(&target_sha),
        )?;
        writeln!(
            stdout,
            "  checksum: sha256:{}",
            short_sha(&document.digest_sha256)
        )?;
        writeln!(
            stdout,
            "  sync:     git fetch {safe_remote} {safe_ref}:{safe_ref} && git push {safe_remote} {safe_ref}"
        )?;
    }

    if complete {
        Ok(Verdict::Done)
    } else {
        Ok(Verdict::NotComplete)
    }
}

/// Offline `proofline notes show`.
pub(crate) async fn show(dir: &Path, args: &ShowArgs, style: Style) -> anyhow::Result<Verdict> {
    git::validate_notes_ref(dir, &args.notes_ref).await?;
    git::ensure_repo(dir).await?;
    let commit = git::resolve_commit(dir, &args.revision).await?;

    let Some(bytes) = git::read_note(dir, &args.notes_ref, &commit).await? else {
        if args.format.json {
            let report = ShowReport {
                schema: SHOW_SCHEMA,
                notes_ref: args.notes_ref.clone(),
                commit,
                valid: false,
                reason: Some("no Proofline note found for commit".to_owned()),
                note: None,
            };
            writeln!(
                io::stdout().lock(),
                "{}",
                serde_json::to_string_pretty(&report)?
            )?;
        } else {
            writeln!(
                io::stdout().lock(),
                "No Proofline note found on {} in {}.",
                short_sha(&commit),
                text::one_line(&args.notes_ref),
            )?;
        }
        return Ok(Verdict::NotComplete);
    };

    match parse_and_verify_note(&bytes, &commit) {
        NoteValidation::Valid(document) => {
            let complete = document.receipt.outcome == Outcome::Completed.as_str()
                && document.receipt.gaps.is_empty();
            let mut stdout = io::stdout().lock();
            if args.format.json {
                let report = ShowReport {
                    schema: SHOW_SCHEMA,
                    notes_ref: args.notes_ref.clone(),
                    commit,
                    valid: true,
                    reason: None,
                    note: Some(*document),
                };
                writeln!(stdout, "{}", serde_json::to_string_pretty(&report)?)?;
            } else {
                write_note_text(&mut stdout, &commit, &args.notes_ref, &document, style)?;
            }
            if complete {
                Ok(Verdict::Done)
            } else {
                Ok(Verdict::NotComplete)
            }
        }
        NoteValidation::Invalid { reason } => {
            let mut stdout = io::stdout().lock();
            if args.format.json {
                let report = ShowReport {
                    schema: SHOW_SCHEMA,
                    notes_ref: args.notes_ref.clone(),
                    commit,
                    valid: false,
                    reason: Some(reason),
                    note: None,
                };
                writeln!(stdout, "{}", serde_json::to_string_pretty(&report)?)?;
            } else {
                writeln!(
                    stdout,
                    "{} note on {} in {}: {}",
                    style.paint(Sgr::BoldRed, "Invalid"),
                    short_sha(&commit),
                    text::one_line(&args.notes_ref),
                    text::one_line(&reason),
                )?;
            }
            Ok(Verdict::NotComplete)
        }
    }
}

/// Offline `proofline notes verify`.
pub(crate) async fn verify(dir: &Path, args: &VerifyArgs, style: Style) -> anyhow::Result<Verdict> {
    git::validate_notes_ref(dir, &args.notes_ref).await?;
    git::ensure_repo(dir).await?;
    let commits = git::rev_list_target(dir, &args.target).await?;
    // Read the notes index once for the entire target range.
    let note_index = git::list_notes(dir, &args.notes_ref).await?;

    let mut results = Vec::with_capacity(commits.len());
    let mut verified = 0usize;
    let mut threshold_reached = 0usize;
    let mut unavailable = 0usize;
    let mut incomplete = 0usize;
    let mut missing = 0usize;
    let mut invalid = 0usize;

    for commit in commits {
        let check = if let Some(blob_oid) = note_index.get(&commit) {
            let bytes = git::read_blob(dir, blob_oid).await?;
            match parse_and_verify_note(&bytes, &commit) {
                NoteValidation::Invalid { reason } => {
                    invalid += 1;
                    CommitVerification {
                        commit,
                        state: CommitCheckState::Invalid,
                        review_id: None,
                        outcome: None,
                        reason: Some(reason),
                        digest_sha256: None,
                        review_url: None,
                    }
                }
                NoteValidation::Valid(doc) => {
                    let receipt = &doc.receipt;
                    let (state, reason) = evaluate_receipt(receipt, args.fail_on);
                    match state {
                        CommitCheckState::Verified => verified += 1,
                        CommitCheckState::ThresholdReached => threshold_reached += 1,
                        CommitCheckState::Unavailable => unavailable += 1,
                        CommitCheckState::Incomplete => incomplete += 1,
                        CommitCheckState::Missing => missing += 1,
                        CommitCheckState::Invalid => invalid += 1,
                    }
                    CommitVerification {
                        commit,
                        state,
                        review_id: Some(receipt.review_id),
                        outcome: Some(receipt.outcome.clone()),
                        reason,
                        digest_sha256: Some(doc.digest_sha256),
                        review_url: Some(receipt.review_url.clone()),
                    }
                }
            }
        } else {
            missing += 1;
            CommitVerification {
                commit,
                state: CommitCheckState::Missing,
                review_id: None,
                outcome: None,
                reason: Some("no Proofline note found".to_owned()),
                digest_sha256: None,
                review_url: None,
            }
        };
        results.push(check);
    }

    let mut stdout = io::stdout().lock();
    if args.format.json {
        let report = VerifyReport {
            schema: VERIFY_SCHEMA,
            notes_ref: args.notes_ref.clone(),
            target: args.target.clone(),
            fail_on: args.fail_on.map(Severity::as_str),
            verified,
            threshold_reached,
            unavailable,
            incomplete,
            missing,
            invalid,
            commits: results,
        };
        writeln!(stdout, "{}", serde_json::to_string_pretty(&report)?)?;
    } else {
        for item in &results {
            let badge = match item.state {
                CommitCheckState::Verified => style.paint(Sgr::Bold, "ok"),
                CommitCheckState::ThresholdReached => style.paint(Sgr::BoldRed, "threshold"),
                CommitCheckState::Unavailable => style.paint(Sgr::BoldRed, "unavailable"),
                CommitCheckState::Incomplete => style.paint(Sgr::BoldRed, "incomplete"),
                CommitCheckState::Missing => style.paint(Sgr::BoldRed, "missing"),
                CommitCheckState::Invalid => style.paint(Sgr::BoldRed, "invalid"),
            };
            let detail = match (&item.review_id, &item.reason) {
                (Some(id), Some(reason)) => format!("review {id} ({})", text::one_line(reason)),
                (Some(id), None) => format!("review {id}"),
                (None, Some(reason)) => text::one_line(reason),
                (None, None) => String::new(),
            };
            writeln!(stdout, "{badge} {}  {detail}", short_sha(&item.commit))?;
        }
        writeln!(
            stdout,
            "Checked {} commit(s) in {}: {verified} ok, {threshold_reached} threshold, {unavailable} unavailable, {incomplete} incomplete, {missing} missing, {invalid} invalid.",
            results.len(),
            text::one_line(&args.notes_ref),
        )?;
    }

    if missing > 0 || invalid > 0 || incomplete > 0 {
        Ok(Verdict::NotComplete)
    } else if unavailable > 0 {
        Ok(Verdict::Unavailable)
    } else if threshold_reached > 0 {
        Ok(Verdict::ThresholdReached)
    } else {
        Ok(Verdict::Done)
    }
}

/// Evaluates a structurally valid, checksum-consistent, commit-matched receipt.
fn evaluate_receipt(
    receipt: &NoteReceipt,
    fail_on: Option<Severity>,
) -> (CommitCheckState, Option<String>) {
    if receipt.outcome != Outcome::Completed.as_str() || !receipt.gaps.is_empty() {
        let reason = if receipt.gaps.is_empty() {
            format!("review outcome is {}", receipt.outcome)
        } else {
            format!(
                "review outcome is {} ({})",
                receipt.outcome,
                receipt.gaps.join(", ")
            )
        };
        return (CommitCheckState::Incomplete, Some(reason));
    }
    let Some(threshold) = fail_on else {
        return (CommitCheckState::Verified, None);
    };
    if receipt.kind == "PULL_REQUEST" {
        let Some(open) = &receipt.open_items else {
            return (
                CommitCheckState::Unavailable,
                Some(
                    "pull-request receipt has no open_items; --fail-on cannot be measured"
                        .to_owned(),
                ),
            );
        };
        let count = match threshold {
            Severity::Warning => open.open_findings,
            Severity::Serious => open.serious_findings,
        };
        if count > 0 {
            return (
                CommitCheckState::ThresholdReached,
                Some(format!(
                    "{count} open finding(s) at or above {}",
                    threshold.as_str()
                )),
            );
        }
        return (CommitCheckState::Verified, None);
    }

    let reached = receipt.findings.iter().any(|finding| {
        finding.lifecycle_state != "RESOLVED" && threshold.reached_by(&finding.severity)
    });
    if reached {
        (
            CommitCheckState::ThresholdReached,
            Some(format!(
                "open finding reaches --fail-on {}",
                threshold.as_str()
            )),
        )
    } else {
        (CommitCheckState::Verified, None)
    }
}

/// Validates raw note bytes against `UniqueJson`, schema version, canonical
/// SHA-256 checksum, known terminal outcome, and exact target commit SHA.
pub(crate) fn parse_and_verify_note(bytes: &[u8], expected_commit: &str) -> NoteValidation {
    if let Err(error) = serde_json::from_slice::<UniqueJson>(bytes) {
        return NoteValidation::Invalid {
            reason: format!("invalid JSON: {error}"),
        };
    }
    let document: NoteDocument = match serde_json::from_slice(bytes) {
        Ok(doc) => doc,
        Err(error) => {
            return NoteValidation::Invalid {
                reason: format!("invalid note schema: {error}"),
            };
        }
    };
    if document.schema != NOTE_SCHEMA {
        return NoteValidation::Invalid {
            reason: format!(
                "unsupported schema {:?} (expected {NOTE_SCHEMA:?})",
                document.schema
            ),
        };
    }
    let expected_digest = compute_receipt_digest(&document.receipt);
    if !document
        .digest_sha256
        .eq_ignore_ascii_case(&expected_digest)
    {
        return NoteValidation::Invalid {
            reason: "checksum mismatch: note payload does not match recorded digest_sha256"
                .to_owned(),
        };
    }
    let Ok(recorded_sha) = git::commit_sha(&document.receipt.head_commit_sha) else {
        return NoteValidation::Invalid {
            reason: format!(
                "receipt head_commit_sha {:?} is not a full commit SHA",
                document.receipt.head_commit_sha
            ),
        };
    };
    if !recorded_sha.eq_ignore_ascii_case(expected_commit) {
        return NoteValidation::Invalid {
            reason: format!(
                "commit mismatch: note is pinned to {}, not {}",
                short_sha(&recorded_sha),
                short_sha(expected_commit),
            ),
        };
    }
    if !matches!(
        document.receipt.outcome.as_str(),
        "COMPLETED" | "INCOMPLETE" | "FAILED" | "STOPPED"
    ) {
        return NoteValidation::Invalid {
            reason: format!(
                "unrecognized terminal outcome {:?}",
                document.receipt.outcome
            ),
        };
    }
    NoteValidation::Valid(Box::new(document))
}

fn project_finding(
    finding: &Finding,
    assessment_id: Uuid,
    environment: Option<String>,
    lane: NoteLane,
    head_commit_sha: &str,
) -> NoteFinding {
    let locations: BTreeSet<NoteLocation> = finding
        .evidence_refs
        .iter()
        .filter_map(|evidence| sarif::location(evidence, head_commit_sha))
        .map(|(path, start_line, end_line)| NoteLocation {
            path: text::one_line(path),
            start_line,
            end_line,
        })
        .collect();
    NoteFinding {
        id: finding.id,
        assessment_id,
        environment,
        finding_fingerprint: finding.finding_fingerprint.as_deref().map(text::one_line),
        lane,
        severity: text::one_line(&finding.severity),
        risk_domain: text::one_line(&finding.risk_domain),
        lifecycle_state: text::one_line(&finding.lifecycle_state),
        locations: locations.into_iter().collect(),
    }
}

/// Computes lowercase hex SHA-256 over the canonical compact JSON serialization
/// of `receipt`. Deterministic because struct fields, `BTreeMap`, and sorted
/// `Vec`s serialize in fixed order.
fn compute_receipt_digest(receipt: &NoteReceipt) -> String {
    // NoteReceipt contains only infallible JSON-serializable types.
    let canonical = serde_json::to_vec(receipt).expect("NoteReceipt serialization is infallible");
    let digest = Sha256::digest(&canonical);
    hex::encode(digest)
}

async fn write_note_document(
    dir: &Path,
    notes_ref: &str,
    commit: &str,
    document: &NoteDocument,
    overwrite: bool,
) -> anyhow::Result<()> {
    let mut payload = serde_json::to_string_pretty(document)
        .context("could not serialize Proofline note receipt")?;
    payload.push('\n');
    git::write_note(dir, notes_ref, commit, payload.as_bytes(), overwrite).await?;
    Ok(())
}

fn write_note_text(
    out: &mut impl io::Write,
    commit: &str,
    notes_ref: &str,
    doc: &NoteDocument,
    style: Style,
) -> io::Result<()> {
    let receipt = &doc.receipt;
    writeln!(
        out,
        "{} {}  ({})",
        style.paint(Sgr::Bold, "Commit:"),
        short_sha(commit),
        text::one_line(notes_ref),
    )?;
    writeln!(
        out,
        "Review:   {} ({}, {})",
        receipt.review_id,
        text::one_line(&receipt.kind),
        text::one_line(&receipt.outcome),
    )?;
    if let Some(repo) = &receipt.repository {
        match receipt.pull_request_number {
            Some(pr) => writeln!(out, "Subject:  {} #{pr}", text::one_line(repo))?,
            None => writeln!(out, "Subject:  {}", text::one_line(repo))?,
        }
    }
    if let Some(coverage) = receipt.environment_coverage {
        writeln!(out, "Env:      {}", coverage.label())?;
    }
    if !receipt.gaps.is_empty() {
        let sanitized: Vec<String> = receipt.gaps.iter().map(|gap| text::one_line(gap)).collect();
        writeln!(out, "Gaps:     {}", sanitized.join(", "))?;
    }
    if let Some(open) = &receipt.open_items {
        writeln!(
            out,
            "Open:     {} finding(s) ({} serious, snapshot at attach time)",
            open.open_findings, open.serious_findings
        )?;
    } else if receipt.severity_counts.is_empty() {
        writeln!(out, "Recorded: 0 unresolved findings")?;
    } else {
        let mut counts: Vec<(&String, usize)> = receipt
            .severity_counts
            .iter()
            .map(|(sev, count)| (sev, *count))
            .collect();
        counts.sort_by(|left, right| {
            Severity::display_rank(right.0)
                .cmp(&Severity::display_rank(left.0))
                .then_with(|| left.0.cmp(right.0))
        });
        let formatted: Vec<String> = counts
            .into_iter()
            .map(|(sev, count)| format!("{}={count}", text::one_line(sev)))
            .collect();
        writeln!(out, "Recorded: {}", formatted.join(", "))?;
    }
    if !receipt.findings.is_empty() {
        writeln!(out, "Findings:")?;
        for finding in &receipt.findings {
            let lane = match (&finding.lane, &finding.environment) {
                (NoteLane::Code, _) => "code".to_owned(),
                (NoteLane::Environment, Some(env)) => format!("env:{}", text::one_line(env)),
                (NoteLane::Environment, None) => "env".to_owned(),
            };
            let loc_info = if finding.locations.is_empty() {
                String::new()
            } else {
                let formatted: Vec<String> = finding
                    .locations
                    .iter()
                    .map(|loc| {
                        let path = text::one_line(&loc.path);
                        if loc.start_line == loc.end_line {
                            format!("{path}:{}", loc.start_line)
                        } else {
                            format!("{path}:{}-{}", loc.start_line, loc.end_line)
                        }
                    })
                    .collect();
                format!(" [{}]", formatted.join(", "))
            };
            writeln!(
                out,
                "  - [{}] {} ({lane}, {}) {}{loc_info}",
                text::one_line(&finding.severity),
                text::one_line(&finding.risk_domain),
                text::one_line(&finding.lifecycle_state),
                finding.id,
            )?;
        }
    }
    writeln!(
        out,
        "Checksum: sha256:{} (checksum ok)",
        short_sha(&doc.digest_sha256)
    )?;
    writeln!(out, "URL:      {}", text::one_line(&receipt.review_url))?;
    Ok(())
}

fn short_sha(sha: &str) -> &str {
    sha.get(..12).unwrap_or(sha)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        Assessment, Check, Checks, CodeAssessment, CodeAssessmentRead, CodeAssessmentStatus,
        EvidenceRef,
    };
    use serde_json::json;

    const HEAD: &str = "0123456789abcdef0123456789abcdef01234567";
    const BASE: &str = "89abcdef0123456789abcdef0123456789abcdef";
    const OTHER: &str = "fedcba9876543210fedcba9876543210fedcba98";
    const SECRET_ENV_VALUE: &str = "prod-db-endpoint-must-never-enter-git";

    fn verified_evidence(path: &str, commit: &str) -> EvidenceRef {
        EvidenceRef {
            kind: "repository_file".to_owned(),
            label: SECRET_ENV_VALUE.to_owned(),
            provenance_status: Some("VERIFIED_REPOSITORY_READ".to_owned()),
            repository_path: Some(path.to_owned()),
            start_line: Some(12),
            end_line: Some(18),
            file_sha256: None,
            commit_sha: Some(commit.to_owned()),
            companion_repository: None,
        }
    }

    fn sample_review(outcome_complete: bool) -> ReviewDetail {
        let finding_id = Uuid::parse_str("0190f3a0-0000-7000-8000-000000000099").unwrap();
        let code_finding_id = Uuid::parse_str("0190f3a0-0000-7000-8000-00000000009a").unwrap();
        let review_id = Uuid::parse_str("0190f3a0-0000-7000-8000-000000000033").unwrap();
        let code_id = Uuid::parse_str("0190f3a0-0000-7000-8000-000000000055").unwrap();
        ReviewDetail {
            id: review_id,
            kind: "PULL_REQUEST".to_owned(),
            status: "COMPLETED".to_owned(),
            assessment_count: 1,
            assessments: vec![Assessment {
                id: Uuid::parse_str("0190f3a0-0000-7000-8000-000000000044").unwrap(),
                environment_display_name: "production".to_owned(),
                status: if outcome_complete {
                    "COMPLETED".to_owned()
                } else {
                    "INCOMPLETE".to_owned()
                },
                findings: vec![Finding {
                    id: finding_id,
                    finding_fingerprint: Some("fp-1".to_owned()),
                    severity: "SERIOUS".to_owned(),
                    risk_domain: "iam_permissions".to_owned(),
                    claim: format!("Sensitive claim mentioning {SECRET_ENV_VALUE}"),
                    impact: format!("Sensitive impact mentioning {SECRET_ENV_VALUE}"),
                    lifecycle_state: "OPEN".to_owned(),
                    remediation: Some(format!("Fix {SECRET_ENV_VALUE}")),
                    evidence_refs: vec![
                        verified_evidence("infra/iam.tf", HEAD),
                        // Non-code / companion / wrong-commit refs must be excluded
                        EvidenceRef {
                            kind: "WORLD".to_owned(),
                            label: SECRET_ENV_VALUE.to_owned(),
                            provenance_status: Some("VERIFIED_REPOSITORY_READ".to_owned()),
                            repository_path: Some("should/not/appear.tf".to_owned()),
                            start_line: Some(1),
                            end_line: Some(1),
                            file_sha256: None,
                            commit_sha: Some(HEAD.to_owned()),
                            companion_repository: None,
                        },
                        verified_evidence("stale/other-commit.tf", OTHER),
                    ],
                    rule_refs: Vec::new(),
                }],
                checks: Checks {
                    receipt_recorded: outcome_complete,
                    status: "READY".to_owned(),
                    families: vec![Check {
                        name: "iam".to_owned(),
                        outcome: "READY".to_owned(),
                        lifecycle: "GATING".to_owned(),
                        detail: None,
                        unresolved_reason: None,
                    }],
                },
                incompleteness_kind: if outcome_complete {
                    None
                } else {
                    Some("MISSING_CHECK_RECEIPT".to_owned())
                },
                reason_codes: None,
                release_evidence_gap: None,
            }],
            code_assessment: Some(CodeAssessmentRead::Recorded(CodeAssessment {
                id: code_id,
                status: CodeAssessmentStatus::Completed,
                base_commit_sha: BASE.to_owned(),
                head_commit_sha: HEAD.to_owned(),
                findings: vec![Finding {
                    id: code_finding_id,
                    finding_fingerprint: Some("fp-code-1".to_owned()),
                    severity: "WARNING".to_owned(),
                    risk_domain: "error_handling".to_owned(),
                    claim: format!("Code claim mentioning {SECRET_ENV_VALUE}"),
                    impact: format!("Code impact mentioning {SECRET_ENV_VALUE}"),
                    lifecycle_state: "OPEN".to_owned(),
                    remediation: None,
                    evidence_refs: vec![verified_evidence("src/auth.rs", HEAD)],
                    rule_refs: Vec::new(),
                }],
                incompleteness_kind: None,
                reason_codes: None,
            })),
            base_commit_sha: Some(BASE.to_owned()),
            head_commit_sha: Some(HEAD.to_owned()),
            open_items: Some(OpenItems {
                open_findings: 2,
                serious_findings: 1,
            }),
            pull_request_number: Some(42),
            repository_id: Some(Uuid::parse_str("0190f3a0-0000-7000-8000-000000000077").unwrap()),
            repository_full_name: Some("acme/infra".to_owned()),
            run_number: Some(2),
            subjects: Vec::new(),
            local_reverifications: Vec::new(),
            environment_coverage: Some(EnvironmentCoverage::Checked),
        }
    }

    #[test]
    fn note_keeps_verified_locations_both_lanes_and_never_leaks_prose() {
        let detail = sample_review(true);
        let doc = build_note(
            &detail,
            &json!({}),
            Some(Outcome::Completed),
            "https://proofline.sh/reviews/0190f3a0-0000-7000-8000-000000000033",
            false,
        )
        .unwrap();
        let serialized = serde_json::to_string_pretty(&doc).unwrap();
        assert!(
            !serialized.contains(SECRET_ENV_VALUE),
            "git note leaked private prose or environment label: {serialized}"
        );
        assert!(!serialized.contains("should/not/appear.tf"));
        assert!(!serialized.contains("stale/other-commit.tf"));
        assert_eq!(doc.receipt.findings.len(), 2);
        assert_eq!(doc.receipt.findings[0].lane, NoteLane::Environment);
        assert_eq!(
            doc.receipt.findings[0].environment.as_deref(),
            Some("production")
        );
        assert_eq!(
            doc.receipt.findings[0].locations,
            vec![NoteLocation {
                path: "infra/iam.tf".to_owned(),
                start_line: 12,
                end_line: 18,
            }]
        );
        assert_eq!(doc.receipt.findings[1].lane, NoteLane::Code);
        assert_eq!(doc.receipt.findings[1].environment, None);
        assert_eq!(
            parse_and_verify_note(serialized.as_bytes(), HEAD),
            NoteValidation::Valid(Box::new(doc))
        );
    }

    #[test]
    fn canonical_digest_is_stable_across_calls() {
        let detail = sample_review(true);
        let first = build_note(
            &detail,
            &json!({}),
            Some(Outcome::Completed),
            "https://proofline.sh/reviews/0190f3a0-0000-7000-8000-000000000033",
            false,
        )
        .unwrap();
        let second = build_note(
            &detail,
            &json!({}),
            Some(Outcome::Completed),
            "https://proofline.sh/reviews/0190f3a0-0000-7000-8000-000000000033",
            false,
        )
        .unwrap();
        assert_eq!(first.digest_sha256, second.digest_sha256);
        assert_eq!(first.digest_sha256.len(), 64);
    }

    #[test]
    fn completed_outcome_with_code_gap_beside_environment_is_treated_as_incomplete() {
        // Mirrors `code-withheld-beside-environment`: environment assessment is
        // COMPLETED so `outcome::terminal` returns `Completed`, while
        // `outcome::gaps` returns `CODE_ASSESSMENT_UNAVAILABLE`.
        let mut detail = sample_review(true);
        if let Some(CodeAssessmentRead::Recorded(code)) = &mut detail.code_assessment {
            code.findings[0].risk_domain = WITHHELD_MARKER.to_owned();
        }
        assert_eq!(outcome::terminal(&detail), Some(Outcome::Completed));
        assert!(
            outcome::gaps(&detail)
                .iter()
                .any(|gap| gap == "CODE_ASSESSMENT_UNAVAILABLE")
        );

        let err = build_note(
            &detail,
            &json!({}),
            outcome::terminal(&detail),
            "https://proofline.sh/r",
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("--allow-incomplete"));

        let archived = build_note(
            &detail,
            &json!({}),
            outcome::terminal(&detail),
            "https://proofline.sh/r",
            true,
        )
        .unwrap();
        assert_eq!(archived.receipt.outcome, "INCOMPLETE");
        assert!(
            archived
                .receipt
                .gaps
                .iter()
                .any(|gap| gap == "CODE_ASSESSMENT_UNAVAILABLE")
        );
        assert_eq!(
            evaluate_receipt(&archived.receipt, None).0,
            CommitCheckState::Incomplete
        );

        // Even if a stored receipt somehow claimed COMPLETED with non-empty gaps,
        // `evaluate_receipt` must still fail closed as Incomplete.
        let mut forged_completed = archived.receipt;
        forged_completed.outcome = "COMPLETED".to_owned();
        assert_eq!(
            evaluate_receipt(&forged_completed, None).0,
            CommitCheckState::Incomplete
        );
    }

    #[test]
    fn modified_payload_and_commit_mismatch_are_rejected() {
        let detail = sample_review(true);
        let doc = build_note(
            &detail,
            &json!({}),
            Some(Outcome::Completed),
            "https://proofline.sh/reviews/0190f3a0-0000-7000-8000-000000000033",
            false,
        )
        .unwrap();
        let serialized = serde_json::to_string(&doc).unwrap();

        let mismatch = parse_and_verify_note(serialized.as_bytes(), OTHER);
        assert!(
            matches!(mismatch, NoteValidation::Invalid { reason } if reason.contains("commit mismatch"))
        );

        let modified = serialized.replace("\"serious_findings\":1", "\"serious_findings\":0");
        let invalid = parse_and_verify_note(modified.as_bytes(), HEAD);
        assert!(
            matches!(invalid, NoteValidation::Invalid { reason } if reason.contains("checksum mismatch"))
        );
    }

    #[test]
    fn duplicate_json_keys_and_unknown_fields_are_rejected() {
        let dup = format!(
            r#"{{"schema":"{NOTE_SCHEMA}","schema":"{NOTE_SCHEMA}","digest_sha256":"abc","receipt":{{}}}}"#
        );
        assert!(matches!(
            parse_and_verify_note(dup.as_bytes(), HEAD),
            NoteValidation::Invalid { reason } if reason.contains("duplicate JSON member")
        ));

        let detail = sample_review(true);
        let doc = build_note(
            &detail,
            &json!({}),
            Some(Outcome::Completed),
            "https://proofline.sh/reviews/0190f3a0-0000-7000-8000-000000000033",
            false,
        )
        .unwrap();
        let mut value = serde_json::to_value(&doc).unwrap();
        value["extra"] = json!(true);
        let bytes = serde_json::to_vec(&value).unwrap();
        assert!(matches!(
            parse_and_verify_note(&bytes, HEAD),
            NoteValidation::Invalid { reason } if reason.contains("invalid note schema")
        ));
    }

    #[test]
    fn pr_without_open_items_is_unavailable_and_unknown_severity_fails_closed() {
        let mut pr_no_open = sample_review(true);
        pr_no_open.open_items = None;
        let doc = build_note(
            &pr_no_open,
            &json!({}),
            Some(Outcome::Completed),
            "https://proofline.sh/r",
            false,
        )
        .unwrap();
        assert_eq!(
            evaluate_receipt(&doc.receipt, Some(Severity::Serious)).0,
            CommitCheckState::Unavailable
        );

        let mut commit_review = sample_review(true);
        commit_review.kind = "COMMIT".to_owned();
        commit_review.assessments[0].findings[0].severity = "CATASTROPHIC".to_owned();
        let commit_doc = build_note(
            &commit_review,
            &json!({}),
            Some(Outcome::Completed),
            "https://proofline.sh/r",
            false,
        )
        .unwrap();
        assert!(commit_doc.receipt.open_items.is_none());
        assert_eq!(
            evaluate_receipt(&commit_doc.receipt, Some(Severity::Serious)).0,
            CommitCheckState::ThresholdReached
        );
    }

    #[test]
    fn stored_note_sanitizes_bidi_and_control_characters() {
        let mut detail = sample_review(true);
        detail.repository_full_name = Some("acme/\u{202E}evil\u{1b}[31m".to_owned());
        detail.assessments[0].environment_display_name = "prod\u{2066}hidden".to_owned();
        let doc = build_note(
            &detail,
            &json!({}),
            Some(Outcome::Completed),
            "https://proofline.sh/r",
            false,
        )
        .unwrap();
        let raw = serde_json::to_string_pretty(&doc).unwrap();
        assert!(!raw.contains('\u{202E}'));
        assert!(!raw.contains('\u{2066}'));
        assert!(!raw.contains('\u{1b}'));
    }
}
