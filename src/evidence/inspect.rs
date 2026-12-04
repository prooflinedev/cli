//! Local Git evidence inspection engine and per-run immutable object cache.

use std::collections::BTreeMap;
use std::path::Path;

use uuid::Uuid;

use crate::git::GitError;
use crate::git::inspection::{self, InspectionLimits, TreeObject};
use crate::model::{EvidenceRef, Finding, ReviewDetail};
use crate::outcome;
use crate::source_evidence;

use super::report::{
    InspectedReference, InspectionReport, InspectionWarning, IntegrityObservation, Lane,
    LocalHeadObservation, Reason, SCHEMA, summarize,
};

#[derive(Clone, Copy)]
enum LaneRef<'a> {
    Code,
    Env(&'a str),
}

impl LaneRef<'_> {
    fn to_owned(self) -> Lane {
        match self {
            Self::Code => Lane::Code,
            Self::Env(env) => Lane::Env(env.to_owned()),
        }
    }
}

struct AssessmentLane<'a> {
    assessment_id: Uuid,
    lane: LaneRef<'a>,
    findings: &'a [Finding],
}

const fn git_error_reason(error: &GitError) -> Reason {
    match error {
        GitError::BlobTooLarge { .. } => Reason::BlobTooLarge,
        GitError::TimedOut { .. } => Reason::GitTimeout,
        GitError::OutputTooLarge { .. } => Reason::GitOutputLimitExceeded,
        _ => Reason::GitError,
    }
}

fn reviewed_blob_oid(object: &Result<TreeObject, Reason>) -> Result<&str, Reason> {
    match object {
        Ok(TreeObject::RegularBlob { oid }) => Ok(oid.as_str()),
        Ok(TreeObject::Absent) => Err(Reason::ReviewedPathAbsent),
        Ok(TreeObject::Unsupported { .. }) => Err(Reason::UnsupportedObjectType),
        Err(reason) => Err(*reason),
    }
}

struct Inspector<'a> {
    dir: &'a Path,
    limits: InspectionLimits,
    reviewed_head_sha: &'a str,
    local_head_sha: &'a str,
    reviewed_present: Result<bool, Reason>,
    trees: BTreeMap<(String, String), Result<TreeObject, Reason>>,
    digests: BTreeMap<String, Result<String, Reason>>,
}

impl Inspector<'_> {
    async fn tree_object(&mut self, commit: &str, path: &str) -> Result<TreeObject, Reason> {
        let key = (commit.to_owned(), path.to_owned());
        if let Some(cached) = self.trees.get(&key) {
            return cached.clone();
        }
        let res = inspection::tree_object(self.dir, commit, path, self.limits)
            .await
            .map_err(|error| git_error_reason(&error));
        self.trees.insert(key, res.clone());
        res
    }

    async fn blob_sha256(&mut self, oid: &str) -> Result<String, Reason> {
        if let Some(cached) = self.digests.get(oid) {
            return cached.clone();
        }
        let res = inspection::blob_sha256(self.dir, oid, self.limits)
            .await
            .map_err(|error| git_error_reason(&error));
        self.digests.insert(oid.to_owned(), res.clone());
        res
    }

    async fn classify_integrity(
        &mut self,
        recorded: Option<&str>,
        reviewed_obj: &Result<TreeObject, Reason>,
    ) -> IntegrityObservation {
        let Some(raw) = recorded else {
            return IntegrityObservation::NotRecorded;
        };
        if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
            return IntegrityObservation::Unavailable(Reason::MalformedRecordedDigest);
        }
        let expected = raw.to_ascii_lowercase();
        match reviewed_blob_oid(reviewed_obj) {
            Ok(oid) => match self.blob_sha256(oid).await {
                Ok(actual) if actual == expected => IntegrityObservation::Matched,
                Ok(_) => IntegrityObservation::Mismatch,
                Err(reason) => IntegrityObservation::Unavailable(reason),
            },
            Err(reason) => IntegrityObservation::Unavailable(reason),
        }
    }

    /// Compares Git blob object identity at `local_head_sha` against a known
    /// regular-file blob at `reviewed_head_sha`. Requires an available original
    /// regular-file entry before reporting `unchanged`, `changed`, or `absent`;
    /// establishes blob identity equality/inequality without reading both blobs' bytes.
    async fn classify_local_head(
        &mut self,
        path: &str,
        reviewed_obj: &Result<TreeObject, Reason>,
    ) -> LocalHeadObservation {
        let reviewed_oid = match reviewed_blob_oid(reviewed_obj) {
            Ok(oid) => oid,
            Err(reason) => return LocalHeadObservation::Unavailable(reason),
        };
        match self.tree_object(self.local_head_sha, path).await {
            Ok(TreeObject::RegularBlob { oid }) if oid == reviewed_oid => {
                LocalHeadObservation::Unchanged
            }
            Ok(TreeObject::RegularBlob { .. }) => LocalHeadObservation::Changed,
            Ok(TreeObject::Absent) => LocalHeadObservation::Absent,
            Ok(TreeObject::Unsupported { .. }) => {
                LocalHeadObservation::Unavailable(Reason::UnsupportedObjectType)
            }
            Err(reason) => LocalHeadObservation::Unavailable(reason),
        }
    }

    async fn inspect_reference(
        &mut self,
        finding_id: Uuid,
        assessment_id: Uuid,
        lane: LaneRef<'_>,
        reference: &EvidenceRef,
    ) -> InspectedReference {
        let (path, integrity, local_head) =
            match source_evidence::primary_source_path(reference, self.reviewed_head_sha) {
                Err(excl) => {
                    let reason = Reason::from(excl);
                    (
                        reference.repository_path.clone(),
                        IntegrityObservation::OutsideScope(reason),
                        LocalHeadObservation::OutsideScope(reason),
                    )
                }
                Ok(path) => {
                    let rev_obj = match self.reviewed_present {
                        Ok(true) => self.tree_object(self.reviewed_head_sha, path).await,
                        Ok(false) => Err(Reason::ReviewedCommitMissing),
                        Err(reason) => Err(reason),
                    };
                    let integrity = self
                        .classify_integrity(reference.file_sha256.as_deref(), &rev_obj)
                        .await;
                    let local_head = self.classify_local_head(path, &rev_obj).await;
                    (Some(path.to_owned()), integrity, local_head)
                }
            };
        InspectedReference {
            finding_id,
            assessment_id,
            lane: lane.to_owned(),
            kind: reference.kind.clone(),
            label: reference.label.clone(),
            repository_path: path,
            start_line: reference.start_line,
            end_line: reference.end_line,
            integrity,
            local_head,
        }
    }
}

pub(super) async fn inspect_review(
    dir: &Path,
    detail: &ReviewDetail,
    repository_id: Uuid,
    repository_full_name: String,
    reviewed_head_sha: String,
    local_head_sha: String,
    limits: InspectionLimits,
) -> InspectionReport {
    let (mut warnings, mut lanes) = (Vec::new(), Vec::new());
    if let Some(code) = outcome::code_assessment(detail) {
        lanes.push(AssessmentLane {
            assessment_id: code.id,
            lane: LaneRef::Code,
            findings: code.findings.as_slice(),
        });
    } else if outcome::code_unavailable(detail) {
        warnings.push(InspectionWarning {
            code: "CODE_ASSESSMENT_UNAVAILABLE",
            message: "CODE assessment is unavailable or does not match the review's pinned commits; its findings were not inspected.".to_owned(),
        });
    }
    for assessment in &detail.assessments {
        lanes.push(AssessmentLane {
            assessment_id: assessment.id,
            lane: LaneRef::Env(assessment.environment_display_name.as_str()),
            findings: assessment.findings.as_slice(),
        });
    }
    if let Some(reason) = outcome::review_gap(detail) {
        warnings.push(InspectionWarning {
            code: reason,
            message: format!("Review assessment record is incomplete ({reason})."),
        });
    }

    let has_refs = lanes
        .iter()
        .any(|lane| lane.findings.iter().any(|f| !f.evidence_refs.is_empty()));
    let reviewed_present = if has_refs {
        inspection::commit_exists(dir, &reviewed_head_sha, limits)
            .await
            .map_err(|error| git_error_reason(&error))
    } else {
        Ok(true)
    };

    let mut inspector = Inspector {
        dir,
        limits,
        reviewed_head_sha: &reviewed_head_sha,
        local_head_sha: &local_head_sha,
        reviewed_present,
        trees: BTreeMap::new(),
        digests: BTreeMap::new(),
    };
    let mut references = Vec::new();
    for lane in lanes {
        for finding in lane.findings {
            for reference in &finding.evidence_refs {
                references.push(
                    inspector
                        .inspect_reference(finding.id, lane.assessment_id, lane.lane, reference)
                        .await,
                );
            }
        }
    }

    InspectionReport {
        schema: SCHEMA,
        review_id: detail.id,
        repository_id,
        repository_full_name,
        reviewed_head_sha,
        local_head_sha,
        warnings,
        summary: summarize(&references),
        references,
    }
}
