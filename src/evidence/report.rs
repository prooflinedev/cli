//! Typed domain and JSON report models for source evidence inspection.

use std::collections::BTreeSet;

use serde::{Serialize, Serializer};
use uuid::Uuid;

use crate::source_evidence::PrimarySourceExclusion;

pub(super) const SCHEMA: &str = "proofline.evidence-inspection.v1";

#[derive(Debug, Serialize)]
pub(super) struct InspectionReport {
    pub(super) schema: &'static str,
    pub(super) review_id: Uuid,
    pub(super) repository_id: Uuid,
    pub(super) repository_full_name: String,
    pub(super) reviewed_head_sha: String,
    pub(super) local_head_sha: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) warnings: Vec<InspectionWarning>,
    pub(super) summary: InspectionSummary,
    pub(super) references: Vec<InspectedReference>,
}

#[derive(Debug, Serialize)]
pub(super) struct InspectionWarning {
    pub(super) code: &'static str,
    pub(super) message: String,
}

#[derive(Debug, Default, Serialize)]
pub(super) struct InspectionSummary {
    pub(super) total_references: usize,
    pub(super) eligible_references: usize,
    pub(super) outside_scope_references: usize,
    pub(super) unique_files: usize,
    pub(super) integrity: IntegrityCounts,
    pub(super) local_head: LocalHeadCounts,
    pub(super) unique_files_changed_at_local_head: usize,
    pub(super) unique_files_absent_at_local_head: usize,
}

#[derive(Debug, Default, Serialize)]
pub(super) struct IntegrityCounts {
    pub(super) matched: usize,
    pub(super) mismatch: usize,
    pub(super) not_recorded: usize,
    pub(super) unavailable: usize,
    pub(super) outside_scope: usize,
}

#[derive(Debug, Default, Serialize)]
pub(super) struct LocalHeadCounts {
    pub(super) unchanged: usize,
    pub(super) changed: usize,
    pub(super) absent: usize,
    pub(super) unavailable: usize,
    pub(super) outside_scope: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Lane {
    Code,
    Env(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum IntegrityObservation {
    Matched,
    Mismatch,
    NotRecorded,
    Unavailable(Reason),
    OutsideScope(Reason),
}

impl IntegrityObservation {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Matched => "matched",
            Self::Mismatch => "mismatch",
            Self::NotRecorded => "not_recorded",
            Self::Unavailable(_) => "unavailable",
            Self::OutsideScope(_) => "outside_scope",
        }
    }

    pub(super) const fn reason(self) -> Option<Reason> {
        match self {
            Self::Unavailable(reason) | Self::OutsideScope(reason) => Some(reason),
            Self::Matched | Self::Mismatch | Self::NotRecorded => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LocalHeadObservation {
    Unchanged,
    Changed,
    Absent,
    Unavailable(Reason),
    OutsideScope(Reason),
}

impl LocalHeadObservation {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Unchanged => "unchanged",
            Self::Changed => "changed",
            Self::Absent => "absent",
            Self::Unavailable(_) => "unavailable",
            Self::OutsideScope(_) => "outside_scope",
        }
    }

    pub(super) const fn reason(self) -> Option<Reason> {
        match self {
            Self::Unavailable(reason) | Self::OutsideScope(reason) => Some(reason),
            Self::Unchanged | Self::Changed | Self::Absent => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Reason {
    CompanionRepository,
    NonRepositoryFile,
    UnverifiedProvenance,
    CommitUnavailable,
    InvalidCommit,
    DifferentCommit,
    InvalidPath,
    MalformedRecordedDigest,
    ReviewedCommitMissing,
    ReviewedPathAbsent,
    UnsupportedObjectType,
    BlobTooLarge,
    GitTimeout,
    GitOutputLimitExceeded,
    GitError,
}

impl Reason {
    pub(super) const fn description(self) -> &'static str {
        match self {
            Self::CompanionRepository => "companion-repository reference is outside scope",
            Self::NonRepositoryFile => "non-repository-file reference is outside scope",
            Self::UnverifiedProvenance => "evidence provenance is not VERIFIED_REPOSITORY_READ",
            Self::CommitUnavailable => "reference records no commit SHA",
            Self::InvalidCommit => "reference commit SHA is invalid",
            Self::DifferentCommit => "reference commit SHA does not match reviewed head",
            Self::InvalidPath => "reference path is not a valid repository-relative path",
            Self::MalformedRecordedDigest => "recorded file_sha256 is not a valid SHA-256 digest",
            Self::ReviewedCommitMissing => {
                "reviewed commit is not present in the local Git repository"
            }
            Self::ReviewedPathAbsent => "cited path is absent at the reviewed commit",
            Self::UnsupportedObjectType => "Git entry is not a regular file blob",
            Self::BlobTooLarge => "Git blob exceeds the inspection size limit",
            Self::GitTimeout => "local Git inspection command timed out",
            Self::GitOutputLimitExceeded => "local Git command exceeded the output limit",
            Self::GitError => "local Git object inspection failed",
        }
    }
}

impl From<PrimarySourceExclusion> for Reason {
    fn from(value: PrimarySourceExclusion) -> Self {
        match value {
            PrimarySourceExclusion::CompanionRepository => Self::CompanionRepository,
            PrimarySourceExclusion::NonCodeReference => Self::NonRepositoryFile,
            PrimarySourceExclusion::UnverifiedProvenance => Self::UnverifiedProvenance,
            PrimarySourceExclusion::CommitUnavailable => Self::CommitUnavailable,
            PrimarySourceExclusion::InvalidCommit => Self::InvalidCommit,
            PrimarySourceExclusion::DifferentCommit => Self::DifferentCommit,
            PrimarySourceExclusion::InvalidPath => Self::InvalidPath,
        }
    }
}

#[derive(Debug)]
pub(super) struct InspectedReference {
    pub(super) finding_id: Uuid,
    pub(super) assessment_id: Uuid,
    pub(super) lane: Lane,
    pub(super) kind: String,
    pub(super) label: String,
    pub(super) repository_path: Option<String>,
    pub(super) start_line: Option<u32>,
    pub(super) end_line: Option<u32>,
    pub(super) integrity: IntegrityObservation,
    pub(super) local_head: LocalHeadObservation,
}

impl Serialize for InspectedReference {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Wire<'a> {
            finding_id: Uuid,
            assessment_id: Uuid,
            lane: &'static str,
            #[serde(skip_serializing_if = "Option::is_none")]
            environment: Option<&'a str>,
            kind: &'a str,
            label: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            repository_path: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            start_line: Option<u32>,
            #[serde(skip_serializing_if = "Option::is_none")]
            end_line: Option<u32>,
            integrity: &'static str,
            #[serde(skip_serializing_if = "Option::is_none")]
            integrity_reason: Option<Reason>,
            local_head: &'static str,
            #[serde(skip_serializing_if = "Option::is_none")]
            local_head_reason: Option<Reason>,
        }

        let (lane, environment) = match &self.lane {
            Lane::Code => ("CODE", None),
            Lane::Env(env) => ("ENV", Some(env.as_str())),
        };
        Wire {
            finding_id: self.finding_id,
            assessment_id: self.assessment_id,
            lane,
            environment,
            kind: &self.kind,
            label: &self.label,
            repository_path: self.repository_path.as_deref(),
            start_line: self.start_line,
            end_line: self.end_line,
            integrity: self.integrity.as_str(),
            integrity_reason: self.integrity.reason(),
            local_head: self.local_head.as_str(),
            local_head_reason: self.local_head.reason(),
        }
        .serialize(serializer)
    }
}

pub(super) fn summarize(references: &[InspectedReference]) -> InspectionSummary {
    let mut summary = InspectionSummary::default();
    let (mut files, mut changed, mut absent) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for item in references {
        summary.total_references += 1;
        match item.integrity {
            IntegrityObservation::Matched => summary.integrity.matched += 1,
            IntegrityObservation::Mismatch => summary.integrity.mismatch += 1,
            IntegrityObservation::NotRecorded => summary.integrity.not_recorded += 1,
            IntegrityObservation::Unavailable(_) => summary.integrity.unavailable += 1,
            IntegrityObservation::OutsideScope(_) => summary.integrity.outside_scope += 1,
        }
        match item.local_head {
            LocalHeadObservation::Unchanged => summary.local_head.unchanged += 1,
            LocalHeadObservation::Changed => summary.local_head.changed += 1,
            LocalHeadObservation::Absent => summary.local_head.absent += 1,
            LocalHeadObservation::Unavailable(_) => summary.local_head.unavailable += 1,
            LocalHeadObservation::OutsideScope(_) => summary.local_head.outside_scope += 1,
        }
        if matches!(item.integrity, IntegrityObservation::OutsideScope(_)) {
            summary.outside_scope_references += 1;
        } else {
            summary.eligible_references += 1;
            if let Some(path) = item.repository_path.as_deref() {
                files.insert(path);
                match item.local_head {
                    LocalHeadObservation::Changed => {
                        changed.insert(path);
                    }
                    LocalHeadObservation::Absent => {
                        absent.insert(path);
                    }
                    _ => {}
                }
            }
        }
    }
    summary.unique_files = files.len();
    summary.unique_files_changed_at_local_head = changed.len();
    summary.unique_files_absent_at_local_head = absent.len();
    summary
}
