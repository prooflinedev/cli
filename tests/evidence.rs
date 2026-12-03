//! End-to-end CLI integration tests for `proofline evidence inspect` against
//! mock HTTP review responses and real temporary Git repositories.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::{Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::{Json, Router};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::process::Command;
use uuid::Uuid;

const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
const REPO_ID: &str = "0190f3a0-0000-7000-8000-000000000011";
const OTHER_REPO_ID: &str = "0190f3a0-0000-7000-8000-000000000022";
const REVIEW_ID: &str = "0190f3a0-0000-7000-8000-000000000033";
const OTHER_REVIEW_ID: &str = "0190f3a0-0000-7000-8000-000000000034";
const TOKEN: &str = "pld_evidencesynthetictoken";

#[derive(Clone)]
struct MockServer {
    doc: Value,
    requests: Arc<Mutex<Vec<(Method, String)>>>,
}

impl MockServer {
    fn new(doc: Value) -> Self {
        Self {
            doc,
            requests: Arc::default(),
        }
    }

    fn take_requests(&self) -> Vec<(Method, String)> {
        std::mem::take(&mut *self.requests.lock().unwrap())
    }
}

fn authorized(headers: &HeaderMap) -> bool {
    let expected = format!("Bearer {TOKEN}");
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        == Some(expected.as_str())
}

async fn resolve_source(
    State(srv): State<MockServer>,
    AxumPath(org): AxumPath<String>,
    Query(q): Query<BTreeMap<String, String>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    srv.requests
        .lock()
        .unwrap()
        .push((method, uri.path().to_owned()));
    if !authorized(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if org == ORG && q.get("full_name").map(String::as_str) == Some("acme/service") {
        return Json(json!({ "repository_id": REPO_ID })).into_response();
    }
    StatusCode::NOT_FOUND.into_response()
}

async fn get_review(
    State(srv): State<MockServer>,
    AxumPath((org, id)): AxumPath<(String, Uuid)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    srv.requests
        .lock()
        .unwrap()
        .push((method, uri.path().to_owned()));
    if !authorized(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if org == ORG && id.to_string() == REVIEW_ID {
        return Json(srv.doc).into_response();
    }
    StatusCode::NOT_FOUND.into_response()
}

async fn serve(srv: MockServer) -> String {
    let app = Router::new()
        .route(
            "/api/v1/organizations/{org}/review-repository-source",
            any(resolve_source),
        )
        .route("/api/v1/organizations/{org}/reviews/{id}", any(get_review))
        .with_state(srv);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

async fn run_cli(origin: &str, dir: &Path, args: &[&str]) -> Output {
    tokio::time::timeout(
        Duration::from_secs(15),
        Command::new(env!("CARGO_BIN_EXE_proofline"))
            .args(["--base-url", origin, "--org", ORG])
            .args(args)
            .env("PROOFLINE_TOKEN", TOKEN)
            .env("PROOFLINE_NO_UPDATE_CHECK", "1")
            .current_dir(dir)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap()
    .unwrap()
}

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

fn init_repo(dir: &Path, remote: &str, url: &str) {
    run_git(dir, &["init", "-q", "-b", "main"]);
    for (k, v) in [
        ("user.email", "dev@example.com"),
        ("user.name", "dev"),
        ("core.autocrlf", "false"),
    ] {
        run_git(dir, &["config", k, v]);
    }
    run_git(dir, &["remote", "add", remote, url]);
}

fn hash_object(dir: &Path, bytes: &[u8]) -> String {
    let mut child = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["hash-object", "-w", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(child.stdin.as_mut().unwrap(), bytes).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn clone_repo(origin: &Path, dest: &Path, flag: &str) {
    let url = url::Url::from_file_path(origin).unwrap().to_string();
    let status = std::process::Command::new("git")
        .args(["clone", "--quiet", flag, &url])
        .arg(dest)
        .status()
        .unwrap();
    assert!(status.success());
    run_git(
        dest,
        &[
            "remote",
            "set-url",
            "origin",
            "https://github.com/acme/service.git",
        ],
    );
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn expected_inspect_requests() -> Vec<(Method, String)> {
    vec![
        (
            Method::GET,
            format!("/api/v1/organizations/{ORG}/review-repository-source"),
        ),
        (
            Method::GET,
            format!("/api/v1/organizations/{ORG}/reviews/{REVIEW_ID}"),
        ),
    ]
}

fn by_label<'a>(doc: &'a Value, label: &str) -> &'a Value {
    doc["references"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["label"] == label)
        .unwrap_or_else(|| panic!("missing ref {label:?}"))
}

fn assert_ref(
    doc: &Value,
    label: &str,
    integrity: &str,
    integrity_reason: Option<&str>,
    local_head: &str,
    local_head_reason: Option<&str>,
) {
    let r = by_label(doc, label);
    assert_eq!(r["integrity"], integrity, "{label}");
    assert_eq!(r["integrity_reason"].as_str(), integrity_reason, "{label}");
    assert_eq!(r["local_head"], local_head, "{label}");
    assert_eq!(
        r["local_head_reason"].as_str(),
        local_head_reason,
        "{label}"
    );
}

fn file_ref(label: &str, path: &str, commit: &str, digest: Option<&str>) -> Value {
    json!({
        "kind": "repository_file",
        "label": label,
        "provenance_status": "VERIFIED_REPOSITORY_READ",
        "repository_path": path,
        "start_line": 1,
        "end_line": 2,
        "file_sha256": digest,
        "commit_sha": commit,
        "companion_repository": null,
    })
}

fn base_review(head: &str, code_refs: Vec<Value>, env_refs: Vec<Value>) -> Value {
    let assessments = if env_refs.is_empty() {
        json!([])
    } else {
        json!([{
            "id": "0190f3a0-0000-7000-8000-000000000055",
            "environment_display_name": "prod\u{1b}[31m\u{202e}",
            "status": "COMPLETED",
            "findings": [{
                "id": "0190f3a0-0000-7000-8000-000000000062",
                "finding_fingerprint": null,
                "severity": "SERIOUS",
                "risk_domain": "application_security",
                "claim": "synthetic env finding",
                "impact": "synthetic impact",
                "lifecycle_state": "NEW",
                "remediation": null,
                "evidence_refs": env_refs,
            }],
            "checks": { "receipt_recorded": true, "status": "READY", "families": [] },
            "incompleteness_kind": null,
            "reason_codes": null,
            "release_evidence_gap": null,
        }])
    };
    json!({
        "id": REVIEW_ID,
        "kind": "PULL_REQUEST",
        "status": "COMPLETED",
        "repository_id": REPO_ID,
        "repository_full_name": "acme/service",
        "pull_request_number": 7,
        "run_number": 1,
        "base_commit_sha": "0".repeat(40),
        "head_commit_sha": head,
        "assessment_count": assessments.as_array().unwrap().len(),
        "assessments": assessments,
        "code_assessment": {
            "id": "0190f3a0-0000-7000-8000-000000000044",
            "status": "COMPLETED",
            "base_commit_sha": "0".repeat(40),
            "head_commit_sha": head,
            "findings": [{
                "id": "0190f3a0-0000-7000-8000-000000000061",
                "finding_fingerprint": null,
                "severity": "WARNING",
                "risk_domain": "authorization",
                "claim": "missing tenant filter",
                "impact": "cross-tenant data access",
                "lifecycle_state": "NEW",
                "remediation": null,
                "evidence_refs": code_refs,
            }],
            "incompleteness_kind": null,
            "reason_codes": null,
        },
        "subjects": [],
    })
}

#[tokio::test]
async fn inspect_reports_integrity_and_local_head_states_for_code_lane() {
    let repo = tempfile::tempdir().unwrap();
    let dir = repo.path();
    init_repo(dir, "origin", "https://github.com/acme/service.git");

    let (v1, stable, removed, linked, sub_init) = (
        b"def f():\r\n    pass\r\n",
        b"stable = True\n",
        b"tmp = 1\n",
        b"reg = 1\n",
        b"sub = 1\n",
    );
    std::fs::create_dir_all(dir.join("ledger")).unwrap();
    for (p, b) in [
        ("ledger/service.py", v1.as_slice()),
        ("ledger/stable [1].py", stable.as_slice()),
        ("ledger/removed.py", removed.as_slice()),
        ("ledger/now_link.py", linked.as_slice()),
        ("ledger/now_sub", sub_init.as_slice()),
    ] {
        std::fs::write(dir.join(p), b).unwrap();
    }
    run_git(dir, &["add", "."]);
    run_git(dir, &["commit", "-qm", "reviewed"]);
    let rev = run_git(dir, &["rev-parse", "HEAD"]).trim().to_owned();

    // Establish an actual git replace spoofing object against ledger/service.py.
    let blob_oid = run_git(dir, &["rev-parse", &format!("{rev}:ledger/service.py")])
        .trim()
        .to_owned();
    let spoof_oid = hash_object(dir, b"spoofed");
    run_git(dir, &["replace", &blob_oid, &spoof_oid]);

    std::fs::write(
        dir.join("ledger/service.py"),
        b"def f():\r\n    return 42\r\n",
    )
    .unwrap();
    run_git(dir, &["rm", "-q", "ledger/removed.py", "ledger/now_sub"]);
    #[cfg(unix)]
    {
        std::fs::remove_file(dir.join("ledger/now_link.py")).unwrap();
        std::os::unix::fs::symlink("service.py", dir.join("ledger/now_link.py")).unwrap();
    }
    let sub = dir.join("ledger/now_sub");
    std::fs::create_dir_all(&sub).unwrap();
    init_repo(&sub, "origin", "https://github.com/acme/sub.git");
    std::fs::write(sub.join("inner.py"), "x = 1\n").unwrap();
    run_git(&sub, &["add", "."]);
    run_git(&sub, &["commit", "-qm", "sub"]);
    run_git(
        dir,
        &[
            "add",
            "ledger/service.py",
            "ledger/now_link.py",
            "ledger/now_sub",
        ],
    );
    run_git(dir, &["commit", "-qm", "evolved"]);
    let local_head = run_git(dir, &["rev-parse", "HEAD"]).trim().to_owned();

    // Dirty both staged index and unstaged working tree on ledger/stable [1].py.
    std::fs::write(dir.join("ledger/stable [1].py"), b"staged\n").unwrap();
    run_git(dir, &["add", "ledger/stable [1].py"]);
    std::fs::write(dir.join("ledger/stable [1].py"), b"unstaged\n").unwrap();

    let (s_v1, s_st, s_rm, s_ln, s_sb) = (
        sha256_hex(v1),
        sha256_hex(stable),
        sha256_hex(removed),
        sha256_hex(linked),
        sha256_hex(sub_init),
    );
    let mk = |l, p, d| file_ref(l, p, &rev, d);
    let bad = "a".repeat(64);
    let code_refs = vec![
        mk("svc:match", "ledger/service.py", Some(&s_v1)),
        mk("svc:contradict", "ledger/service.py", Some(&bad)),
        mk("stable:nodigest", "ledger/stable [1].py", None),
        mk("rm:match", "ledger/removed.py", Some(&s_rm)),
        mk("link:head", "ledger/now_link.py", Some(&s_ln)),
        mk("sub:head", "ledger/now_sub", Some(&s_sb)),
        mk("miss:rev", "ledger/never_existed.py", Some(&s_st)),
        mk("stable:bad", "ledger/stable [1].py", Some("bad")),
    ];

    let server = MockServer::new(base_review(&rev, code_refs, Vec::new()));
    let origin = serve(server.clone()).await;

    let out = run_cli(&origin, dir, &["evidence", "inspect", REVIEW_ID, "--json"]).await;
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(server.take_requests(), expected_inspect_requests());

    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["schema"], "proofline.evidence-inspection.v1");
    assert_eq!(doc["reviewed_head_sha"], rev);
    assert_eq!(doc["local_head_sha"], local_head);

    let s = &doc["summary"];
    assert_eq!(s["total_references"], 8);
    assert_eq!(s["eligible_references"], 8);
    assert_eq!(s["outside_scope_references"], 0);
    assert_eq!(s["unique_files"], 6);
    assert_eq!(s["unique_files_changed_at_local_head"], 1);
    assert_eq!(s["unique_files_absent_at_local_head"], 1);
    assert_eq!(s["integrity"]["matched"], 4);
    assert_eq!(s["integrity"]["mismatch"], 1);
    assert_eq!(s["integrity"]["not_recorded"], 1);
    assert_eq!(s["integrity"]["unavailable"], 2);

    assert_ref(&doc, "svc:match", "matched", None, "changed", None);
    assert_ref(&doc, "svc:contradict", "mismatch", None, "changed", None);
    assert_ref(
        &doc,
        "stable:nodigest",
        "not_recorded",
        None,
        "unchanged",
        None,
    );
    assert_ref(&doc, "rm:match", "matched", None, "absent", None);
    assert_ref(
        &doc,
        "sub:head",
        "matched",
        None,
        "unavailable",
        Some("unsupported_object_type"),
    );
    assert_ref(
        &doc,
        "miss:rev",
        "unavailable",
        Some("reviewed_path_absent"),
        "unavailable",
        Some("reviewed_path_absent"),
    );
    assert_ref(
        &doc,
        "stable:bad",
        "unavailable",
        Some("malformed_recorded_digest"),
        "unchanged",
        None,
    );
    #[cfg(unix)]
    assert_ref(
        &doc,
        "link:head",
        "matched",
        None,
        "unavailable",
        Some("unsupported_object_type"),
    );
}

#[tokio::test]
async fn inspect_handles_env_lane_exclusions_and_sanitizes_terminal_output() {
    let repo = tempfile::tempdir().unwrap();
    let dir = repo.path();
    init_repo(dir, "origin", "https://github.com/acme/service.git");

    let stable = b"stable = True\n";
    std::fs::create_dir_all(dir.join("ledger")).unwrap();
    std::fs::write(dir.join("ledger/stable [1].py"), stable).unwrap();
    run_git(dir, &["add", "."]);
    run_git(dir, &["commit", "-qm", "reviewed"]);
    let rev = run_git(dir, &["rev-parse", "HEAD"]).trim().to_owned();

    let s_st = sha256_hex(stable);
    let mk = |l, p, d| file_ref(l, p, &rev, d);

    let mut world = file_ref("db\u{1b}[2J\u{202e}cluster", "", &rev, None);
    world["kind"] = json!("world_entity");
    world["provenance_status"] = json!("PINNED_WORLD_ENTITY");
    world["repository_path"] = Value::Null;
    world["commit_sha"] = Value::Null;

    let mut comp = mk("comp:ref", "infra/main.tf", None);
    comp["kind"] = json!("companion_repository_file");
    comp["companion_repository"] = json!("acme/infra");

    let mut unv = mk("unv:ref", "ledger/stable [1].py", None);
    unv["provenance_status"] = json!("LEGACY_UNSTRUCTURED");

    let code_refs = vec![mk("code:stable", "ledger/stable [1].py", Some(&s_st))];
    let env_refs = vec![
        mk("env:stable", "ledger/stable [1].py", Some(&s_st)),
        world,
        comp,
        unv,
        file_ref("diff:commit", "ledger/stable [1].py", &"1".repeat(40), None),
        mk("bad:path", "../etc/passwd", None),
    ];

    let server = MockServer::new(base_review(&rev, code_refs, env_refs));
    let origin = serve(server.clone()).await;

    let json_out = run_cli(&origin, dir, &["evidence", "inspect", REVIEW_ID, "--json"]).await;
    assert_eq!(json_out.status.code(), Some(0), "{json_out:?}");
    assert_eq!(server.take_requests(), expected_inspect_requests());

    let doc: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(doc["summary"]["total_references"], 7);
    assert_eq!(doc["summary"]["eligible_references"], 2);
    assert_eq!(doc["summary"]["outside_scope_references"], 5);
    assert_eq!(doc["summary"]["unique_files"], 1);
    assert_eq!(by_label(&doc, "code:stable")["lane"], "CODE");
    assert_eq!(by_label(&doc, "env:stable")["lane"], "ENV");
    assert_ref(&doc, "code:stable", "matched", None, "unchanged", None);
    assert_ref(&doc, "env:stable", "matched", None, "unchanged", None);

    for (label, reason) in [
        ("db\u{1b}[2J\u{202e}cluster", "non_repository_file"),
        ("comp:ref", "companion_repository"),
        ("unv:ref", "unverified_provenance"),
        ("diff:commit", "different_commit"),
        ("bad:path", "invalid_path"),
    ] {
        assert_ref(
            &doc,
            label,
            "outside_scope",
            Some(reason),
            "outside_scope",
            Some(reason),
        );
    }

    let text_out = run_cli(&origin, dir, &["evidence", "inspect", REVIEW_ID]).await;
    assert_eq!(text_out.status.code(), Some(0));
    assert_eq!(server.take_requests(), expected_inspect_requests());
    let text = String::from_utf8(text_out.stdout).unwrap();
    assert!(
        text.contains("2 eligible references inspected (1 unique source file)"),
        "{text}"
    );
    assert!(text.contains("5 references outside scope"), "{text}");
    assert!(
        text.contains("Uncommitted changes are not inspected."),
        "{text}"
    );
    assert!(
        text.contains("do not establish finding validity."),
        "{text}"
    );
    assert!(!text.contains('\u{1b}') && !text.contains('\u{202e}') && !text.contains(TOKEN));
}

#[tokio::test]
async fn inspect_handles_stale_code_assessment_and_shallow_clone() {
    let root = tempfile::tempdir().unwrap();
    let remote = root.path().join("remote");
    std::fs::create_dir_all(&remote).unwrap();
    init_repo(&remote, "origin", "https://github.com/acme/service.git");
    let v1 = b"v1 = 1\n";
    std::fs::write(remote.join("keep.py"), v1).unwrap();
    std::fs::write(remote.join("gone.py"), b"gone\n").unwrap();
    run_git(&remote, &["add", "."]);
    run_git(&remote, &["commit", "-qm", "reviewed"]);
    let rev = run_git(&remote, &["rev-parse", "HEAD"]).trim().to_owned();

    // Stale code_assessment (mismatched head_commit_sha) is excluded with a warning.
    let s1 = sha256_hex(v1);
    let mut stale = base_review(
        &rev,
        vec![file_ref("keep", "keep.py", &rev, Some(&s1))],
        Vec::new(),
    );
    stale["code_assessment"]["head_commit_sha"] = json!("9".repeat(40));
    let stale_origin = serve(MockServer::new(stale)).await;

    let out = run_cli(
        &stale_origin,
        &remote,
        &["evidence", "inspect", REVIEW_ID, "--json"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0));
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["summary"]["eligible_references"], 0);
    assert_eq!(doc["warnings"][0]["code"], "CODE_ASSESSMENT_UNAVAILABLE");

    let text = String::from_utf8(
        run_cli(&stale_origin, &remote, &["evidence", "inspect", REVIEW_ID])
            .await
            .stdout,
    )
    .unwrap();
    assert!(text.contains("0 eligible source references inspected") && !text.contains("matched"));

    // Shallow clone missing the reviewed commit reports unavailable for local_head.
    std::fs::write(remote.join("keep.py"), b"v2 = 2\n").unwrap();
    run_git(&remote, &["rm", "-q", "gone.py"]);
    run_git(&remote, &["add", "keep.py"]);
    run_git(&remote, &["commit", "-qm", "latest"]);

    let shallow = root.path().join("shallow");
    clone_repo(&remote, &shallow, "--depth=1");

    let refs = vec![
        file_ref("keep", "keep.py", &rev, Some(&s1)),
        file_ref("gone", "gone.py", &rev, None),
    ];
    let origin = serve(MockServer::new(base_review(&rev, refs, Vec::new()))).await;
    let out = run_cli(
        &origin,
        &shallow,
        &["evidence", "inspect", REVIEW_ID, "--json"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0));
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_ref(
        &doc,
        "keep",
        "unavailable",
        Some("reviewed_commit_missing"),
        "unavailable",
        Some("reviewed_commit_missing"),
    );
    assert_ref(
        &doc,
        "gone",
        "not_recorded",
        None,
        "unavailable",
        Some("reviewed_commit_missing"),
    );
}

#[tokio::test]
async fn inspect_enforces_identity_binding_preconditions_partial_clones_and_remote_sanitization() {
    let root = tempfile::tempdir().unwrap();
    let repo = root.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    init_repo(&repo, "upstream", "https://github.com/acme/service.git");
    run_git(&repo, &["config", "uploadpack.allowFilter", "true"]);
    let body = b"print(1)\n";
    std::fs::write(repo.join("a.py"), body).unwrap();
    run_git(&repo, &["add", "a.py"]);
    run_git(&repo, &["commit", "-qm", "init"]);
    let head = run_git(&repo, &["rev-parse", "HEAD"]).trim().to_owned();

    let s = sha256_hex(body);
    let ok_review = base_review(
        &head,
        vec![file_ref("a", "a.py", &head, Some(&s))],
        Vec::new(),
    );
    let ok_server = MockServer::new(ok_review.clone());
    let ok_origin = serve(ok_server.clone()).await;

    let ok_out = run_cli(
        &ok_origin,
        &repo,
        &[
            "evidence", "inspect", REVIEW_ID, "--remote", "upstream", "--json",
        ],
    )
    .await;
    assert_eq!(ok_out.status.code(), Some(0));
    assert_eq!(ok_server.take_requests(), expected_inspect_requests());

    // `--repo` override is rejected before any HTTP call.
    let bad_flag = run_cli(
        &ok_origin,
        &repo,
        &["evidence", "inspect", REVIEW_ID, "--repo", "acme/service"],
    )
    .await;
    assert_eq!(bad_flag.status.code(), Some(1));
    assert!(ok_server.take_requests().is_empty());

    // Terminal control characters in a Git error are sanitized.
    let bad_rem = run_cli(
        &ok_origin,
        &repo,
        &[
            "evidence",
            "inspect",
            REVIEW_ID,
            "--remote",
            "bad\u{1b}[31mrem",
        ],
    )
    .await;
    assert_eq!(bad_rem.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&bad_rem.stderr).contains('\u{1b}'));

    for (field, value, expected) in [
        ("id", json!(OTHER_REVIEW_ID), OTHER_REVIEW_ID),
        (
            "repository_id",
            Value::Null,
            "records no repository identity",
        ),
        ("kind", json!("PATCH"), "pull-request reviews"),
        (
            "head_commit_sha",
            json!("not-a-sha"),
            "full head commit SHA",
        ),
    ] {
        let mut doc = ok_review.clone();
        doc[field] = value;
        let origin = serve(MockServer::new(doc)).await;
        let out = run_cli(
            &origin,
            &repo,
            &["evidence", "inspect", REVIEW_ID, "--remote", "upstream"],
        )
        .await;
        assert_eq!(out.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&out.stderr).contains(expected));
    }

    // Real partial clone tests both repo mismatch before Git inspection and partial-clone refusal.
    let partial = root.path().join("partial");
    clone_repo(&repo, &partial, "--filter=blob:none");

    let mut wrong_repo = ok_review;
    wrong_repo["repository_id"] = json!(OTHER_REPO_ID);
    let wrong_origin = serve(MockServer::new(wrong_repo)).await;
    let mismatch = run_cli(&wrong_origin, &partial, &["evidence", "inspect", REVIEW_ID]).await;
    assert_eq!(mismatch.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&mismatch.stderr).contains("belongs to repository"));

    let partial_out = run_cli(&ok_origin, &partial, &["evidence", "inspect", REVIEW_ID]).await;
    assert_eq!(partial_out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&partial_out.stderr).contains("partial or promisor Git clones")
    );
}
