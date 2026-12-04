//! Shared eligibility rules for commit-pinned primary-repository source
//! evidence references. Used by both SARIF export and local evidence
//! inspection so neither presentation or inspection feature depends on the
//! other.

use crate::model::EvidenceRef;

/// Why an evidence reference does not identify a verified primary-repository
/// source file at the review's head commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PrimarySourceExclusion {
    CompanionRepository,
    NonCodeReference,
    UnverifiedProvenance,
    CommitUnavailable,
    InvalidCommit,
    DifferentCommit,
    InvalidPath,
}

/// Validates that `reference` is a verified primary-repository file read at
/// `head` with a safe repository-relative path, returning that path.
pub(crate) fn primary_source_path<'a>(
    reference: &'a EvidenceRef,
    head: &str,
) -> Result<&'a str, PrimarySourceExclusion> {
    if reference.kind == "companion_repository_file" || reference.companion_repository.is_some() {
        return Err(PrimarySourceExclusion::CompanionRepository);
    }
    if reference.kind != "repository_file" {
        return Err(PrimarySourceExclusion::NonCodeReference);
    }
    if reference.provenance_status.as_deref() != Some("VERIFIED_REPOSITORY_READ") {
        return Err(PrimarySourceExclusion::UnverifiedProvenance);
    }
    let commit = reference
        .commit_sha
        .as_deref()
        .ok_or(PrimarySourceExclusion::CommitUnavailable)?;
    if !matches!(commit.len(), 40 | 64) || !commit.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(PrimarySourceExclusion::InvalidCommit);
    }
    if !commit.eq_ignore_ascii_case(head) {
        return Err(PrimarySourceExclusion::DifferentCommit);
    }
    reference
        .repository_path
        .as_deref()
        .filter(|path| valid_path(path))
        .ok_or(PrimarySourceExclusion::InvalidPath)
}

fn valid_path(path: &str) -> bool {
    !path.split('/').any(|part| matches!(part, "" | "." | ".."))
        && !path.chars().any(|ch| {
            ch.is_control()
                || matches!(ch, '\\' | ':' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
}
