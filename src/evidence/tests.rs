use std::path::Path;

use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::git::inspection::InspectionLimits;
use crate::model::{
    CodeAssessment, CodeAssessmentRead, CodeAssessmentStatus, EvidenceRef, Finding, ReviewDetail,
};

use super::inspect::inspect_review;
use super::render::render;
use super::report::{InspectionReport, IntegrityObservation, LocalHeadObservation, Reason};

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap()
}

fn init_repo(dir: &Path) {
    run_git(dir, &["init", "-q", "-b", "main"]);
    for (k, v) in [
        ("user.email", "dev@example.com"),
        ("user.name", "dev"),
        ("core.autocrlf", "false"),
    ] {
        run_git(dir, &["config", k, v]);
    }
}

fn commit_file(dir: &Path, path: &str, bytes: &[u8], msg: &str) -> String {
    std::fs::write(dir.join(path), bytes).unwrap();
    run_git(dir, &["add", "--", path]);
    run_git(dir, &["commit", "-qm", msg]);
    run_git(dir, &["rev-parse", "HEAD"]).trim().to_owned()
}

fn ref_file(path: &str, commit: &str, digest: Option<String>, start: u32) -> EvidenceRef {
    EvidenceRef {
        kind: "repository_file".to_owned(),
        label: format!("{path}:{start}"),
        provenance_status: Some("VERIFIED_REPOSITORY_READ".to_owned()),
        repository_path: Some(path.to_owned()),
        start_line: Some(start),
        end_line: Some(start + 2),
        file_sha256: digest,
        commit_sha: Some(commit.to_owned()),
        companion_repository: None,
    }
}

fn code_review(head: &str, refs: Vec<EvidenceRef>) -> ReviewDetail {
    ReviewDetail {
        id: Uuid::from_u128(1),
        kind: "PULL_REQUEST".to_owned(),
        status: "COMPLETED".to_owned(),
        assessment_count: 0,
        assessments: Vec::new(),
        code_assessment: Some(CodeAssessmentRead::Recorded(CodeAssessment {
            id: Uuid::from_u128(2),
            status: CodeAssessmentStatus::Completed,
            base_commit_sha: "0".repeat(40),
            head_commit_sha: head.to_owned(),
            findings: vec![Finding {
                id: Uuid::from_u128(10),
                finding_fingerprint: None,
                severity: "WARNING".to_owned(),
                risk_domain: "authorization".to_owned(),
                claim: "missing tenant filter".to_owned(),
                impact: "cross-tenant read".to_owned(),
                lifecycle_state: "NEW".to_owned(),
                remediation: None,
                evidence_refs: refs,
            }],
            incompleteness_kind: None,
            reason_codes: None,
        })),
        base_commit_sha: Some("0".repeat(40)),
        head_commit_sha: Some(head.to_owned()),
        open_items: None,
        pull_request_number: Some(1),
        repository_id: Some(Uuid::from_u128(3)),
        repository_full_name: Some("acme/service".to_owned()),
        run_number: Some(1),
        subjects: Vec::new(),
        local_reverifications: Vec::new(),
    }
}

async fn run_inspect(
    dir: &Path,
    detail: &ReviewDetail,
    reviewed: &str,
    head: &str,
    limits: InspectionLimits,
) -> InspectionReport {
    inspect_review(
        dir,
        detail,
        detail.repository_id.unwrap(),
        "acme/service".to_owned(),
        reviewed.to_owned(),
        head.to_owned(),
        limits,
    )
    .await
}

#[tokio::test]
async fn deduplication_preserves_contradictory_digests_and_requires_original_entry() {
    let repo = tempfile::tempdir().unwrap();
    let dir = repo.path();
    init_repo(dir);
    let original = b"def query():\n    return 1\n";
    let reviewed = commit_file(dir, "service.py", original, "reviewed");
    let head = commit_file(dir, "service.py", b"def query():\n    return 2\n", "upd");

    let sha = format!("{:x}", Sha256::digest(original));
    let detail = code_review(
        &reviewed,
        vec![
            ref_file("service.py", &reviewed, Some(sha), 1),
            ref_file("service.py", &reviewed, Some("f".repeat(64)), 2),
            ref_file("service.py", &reviewed, None, 3),
            ref_file("service.py", &reviewed, Some("bad".to_owned()), 4),
            ref_file("never_existed.py", &reviewed, None, 1),
        ],
    );
    let r = run_inspect(dir, &detail, &reviewed, &head, InspectionLimits::default()).await;
    let s = &r.summary;
    assert_eq!((s.eligible_references, s.unique_files), (5, 2));
    assert_eq!(s.unique_files_changed_at_local_head, 1);
    assert_eq!(s.unique_files_absent_at_local_head, 0);
    assert_eq!(r.references[0].integrity, IntegrityObservation::Matched);
    assert_eq!(r.references[1].integrity, IntegrityObservation::Mismatch);
    assert_eq!(r.references[2].integrity, IntegrityObservation::NotRecorded);
    assert_eq!(
        r.references[3].integrity,
        IntegrityObservation::Unavailable(Reason::MalformedRecordedDigest)
    );
    for item in &r.references[..4] {
        assert_eq!(item.local_head, LocalHeadObservation::Changed);
    }
    assert_eq!(r.references[4].integrity, IntegrityObservation::NotRecorded);
    assert_eq!(
        r.references[4].local_head,
        LocalHeadObservation::Unavailable(Reason::ReviewedPathAbsent)
    );
}

#[tokio::test]
async fn independent_reasons_preserved_for_oversized_blob_and_head_symlink() {
    let repo = tempfile::tempdir().unwrap();
    let dir = repo.path();
    init_repo(dir);
    let big = vec![b'a'; 128];
    let reviewed = commit_file(dir, "big.txt", &big, "reviewed");
    #[cfg(unix)]
    {
        std::fs::remove_file(dir.join("big.txt")).unwrap();
        std::os::unix::fs::symlink("other.txt", dir.join("big.txt")).unwrap();
        run_git(dir, &["add", "big.txt"]);
        run_git(dir, &["commit", "-qm", "symlink"]);
    }
    let head = run_git(dir, &["rev-parse", "HEAD"]).trim().to_owned();
    let sha = format!("{:x}", Sha256::digest(&big));
    let detail = code_review(
        &reviewed,
        vec![ref_file("big.txt", &reviewed, Some(sha), 1)],
    );
    let limits = InspectionLimits {
        max_blob_bytes: 32,
        ..InspectionLimits::default()
    };
    let r = run_inspect(dir, &detail, &reviewed, &head, limits).await;
    let item = &r.references[0];
    assert_eq!(
        item.integrity,
        IntegrityObservation::Unavailable(Reason::BlobTooLarge)
    );
    #[cfg(unix)]
    assert_eq!(
        item.local_head,
        LocalHeadObservation::Unavailable(Reason::UnsupportedObjectType)
    );
    #[cfg(not(unix))]
    assert_eq!(item.local_head, LocalHeadObservation::Unchanged);
}

#[tokio::test]
async fn immutable_head_snapshot_and_older_local_head_stay_neutral_and_consistent() {
    let repo = tempfile::tempdir().unwrap();
    let dir = repo.path();
    init_repo(dir);
    let older = commit_file(dir, "app.py", b"v1\n", "older");
    let reviewed_bytes = b"v2\n";
    let reviewed = commit_file(dir, "app.py", reviewed_bytes, "reviewed");
    commit_file(dir, "app.py", b"v3\n", "concurrent");

    let sha = format!("{:x}", Sha256::digest(reviewed_bytes));
    let detail = code_review(&reviewed, vec![ref_file("app.py", &reviewed, Some(sha), 1)]);
    let r = run_inspect(dir, &detail, &reviewed, &older, InspectionLimits::default()).await;
    assert_eq!(r.local_head_sha, older);
    assert_eq!(r.reviewed_head_sha, reviewed);
    assert_eq!(r.references[0].integrity, IntegrityObservation::Matched);
    assert_eq!(r.references[0].local_head, LocalHeadObservation::Changed);
    let text = render(&r);
    assert!(text.contains("differs at local HEAD"), "{text}");
    for forbidden in ["after the review", "since the review", "resolved"] {
        assert!(!text.contains(forbidden), "{text}");
    }
}
