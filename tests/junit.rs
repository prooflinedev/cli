//! End-to-end tests that execute the real `proofline` binary against a loopback
//! HTTP server to verify `findings --review ID --junit` and `ci review --junit`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::{Json, Router};
use serde_json::{Value, json};
use tokio::process::Command;
use uuid::Uuid;

const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
const REPO_ID: &str = "0190f3a0-0000-7000-8000-000000000010";
const REVIEW: &str = "0190f3a0-0000-7000-8000-000000000033";
const ASSESSMENT: &str = "0190f3a0-0000-7000-8000-000000000044";
const CODE_ASSESSMENT: &str = "0190f3a0-0000-7000-8000-000000000055";
const FINDING_ENV: &str = "0190f3a0-0000-7000-8000-000000000066";
const FINDING_RESOLVED: &str = "0190f3a0-0000-7000-8000-000000000077";
const FINDING_NOTE: &str = "0190f3a0-0000-7000-8000-000000000088";
const HEAD: &str = "0123456789abcdef0123456789abcdef01234567";
const BASE: &str = "89abcdef0123456789abcdef0123456789abcdef";
const OTHER_COMMIT: &str = "fedcba9876543210fedcba9876543210fedcba98";
const TOKEN: &str = "pld_junitsynthetictoken";
const PRIVATE_VALUE: &str = "raw-world-evidence-must-never-leak";
const FINGERPRINT: &str = "9b1d3a5c7e9f2b4d6a8c0e1f3a5b7d9c2e4f6a8b0c1d5f3c9a7e1b2d4c6a8e0f";

#[derive(Clone)]
struct Console {
    review: Value,
    requests: Arc<Mutex<Vec<(Method, String)>>>,
}

impl Console {
    fn new(review: Value) -> Self {
        Self {
            review,
            requests: Arc::default(),
        }
    }
}

fn authorized(headers: &HeaderMap) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        == Some(format!("Bearer {TOKEN}").as_str())
}

async fn handle_repo_names(
    State(console): State<Console>,
    Path(organization): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    console
        .requests
        .lock()
        .unwrap()
        .push((method, uri.path().to_owned()));
    if !authorized(&headers) || organization != ORG {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(json!({
        "repositories": [
            { "id": REPO_ID, "full_name": "acme/app" }
        ]
    }))
    .into_response()
}

async fn handle_reviews_list(
    State(console): State<Console>,
    Path(organization): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    console
        .requests
        .lock()
        .unwrap()
        .push((method, uri.path().to_owned()));
    if !authorized(&headers) || organization != ORG {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(json!({
        "items": [
            {
                "id": REVIEW,
                "kind": "PULL_REQUEST",
                "status": "COMPLETED",
                "created_at": "2026-12-28T10:00:00Z",
                "head_commit_sha": HEAD,
                "pull_request_number": 7,
                "repository_id": REPO_ID,
                "run_number": 1
            }
        ],
        "next_cursor": null,
        "truncated": false,
        "filters": { "repositories": [] }
    }))
    .into_response()
}

async fn handle_review_detail(
    State(console): State<Console>,
    Path((organization, review)): Path<(String, Uuid)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    console
        .requests
        .lock()
        .unwrap()
        .push((method.clone(), uri.path().to_owned()));
    if !authorized(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if method != Method::GET {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    if organization != ORG || review != REVIEW.parse::<Uuid>().unwrap() {
        return StatusCode::NOT_FOUND.into_response();
    }
    Json(console.review).into_response()
}

async fn serve(console: Console) -> String {
    let app = Router::new()
        .route(
            "/api/v1/organizations/{organization}/repository-names",
            any(handle_repo_names),
        )
        .route(
            "/api/v1/organizations/{organization}/reviews",
            any(handle_reviews_list),
        )
        .route(
            "/api/v1/organizations/{organization}/reviews/{review}",
            any(handle_review_detail),
        )
        .with_state(console);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{address}")
}

async fn run_cli(origin: &str, args: &[&str]) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .env("PROOFLINE_TOKEN", TOKEN)
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env_remove("GITHUB_ACTIONS")
        .env_remove("GITLAB_CI")
        .env_remove("COMMIT_SHA")
        .args(["--base-url", origin, "--org", ORG])
        .args(args);
    tokio::time::timeout(Duration::from_secs(15), command.output())
        .await
        .expect("CLI timed out")
        .expect("CLI failed to run")
}

fn completed_review_document() -> Value {
    json!({
        "id": REVIEW,
        "kind": "PULL_REQUEST",
        "status": "COMPLETED",
        "assessment_count": 1,
        "base_commit_sha": BASE,
        "head_commit_sha": HEAD,
        "pull_request_number": 7,
        "repository_id": REPO_ID,
        "repository_full_name": "acme/app",
        "run_number": 1,
        "environment_coverage": "CHECKED",
        "open_items": {
            "open_findings": 1,
            "serious_findings": 1
        },
        "operator_world_secret": PRIVATE_VALUE,
        "code_assessment": {
            "id": CODE_ASSESSMENT,
            "status": "COMPLETED",
            "base_commit_sha": BASE,
            "head_commit_sha": HEAD,
            "findings": [
                {
                    "id": FINDING_RESOLVED,
                    "finding_fingerprint": null,
                    "severity": "WARNING",
                    "risk_domain": "error_handling",
                    "claim": "Swallowed error in cleanup",
                    "impact": "Cleanup failure hidden",
                    "lifecycle_state": "RESOLVED",
                    "remediation": null,
                    "evidence_refs": [
                        {
                            "kind": "repository_file",
                            "label": "src/cleanup.rs:9",
                            "provenance_status": "VERIFIED_REPOSITORY_READ",
                            "repository_path": "src/cleanup.rs",
                            "start_line": 9,
                            "end_line": 9,
                            "commit_sha": OTHER_COMMIT,
                            "companion_repository": null
                        }
                    ]
                },
                {
                    "id": FINDING_NOTE,
                    "finding_fingerprint": null,
                    "severity": "NOTE",
                    "risk_domain": "maintainability",
                    "claim": "Helper could be simplified",
                    "impact": "Minor readability cost",
                    "lifecycle_state": "OPEN",
                    "remediation": null,
                    "evidence_refs": []
                }
            ],
            "incompleteness_kind": null,
            "reason_codes": null
        },
        "assessments": [
            {
                "id": ASSESSMENT,
                "environment_display_name": "prod <eu> & \"west\"",
                "status": "COMPLETED",
                "findings": [
                    {
                        "id": FINDING_ENV,
                        "finding_fingerprint": FINGERPRINT,
                        "severity": "SERIOUS",
                        "risk_domain": "iam_permissions",
                        "claim": "Role lacks s3:GetObject on <bucket> & \u{202E}prefix",
                        "impact": "Startup fails in production",
                        "lifecycle_state": "OPEN",
                        "remediation": "Grant s3:GetObject on the deployment bucket.",
                        "evidence_refs": [
                            {
                                "kind": "repository_file",
                                "label": "infra/iam.tf:18-24",
                                "provenance_status": "VERIFIED_REPOSITORY_READ",
                                "repository_path": "infra/iam.tf",
                                "start_line": 18,
                                "end_line": 24,
                                "commit_sha": HEAD,
                                "companion_repository": null
                            },
                            {
                                "kind": "world_resource",
                                "label": PRIVATE_VALUE,
                                "provenance_status": "OBSERVED",
                                "repository_path": null,
                                "start_line": null,
                                "end_line": null,
                                "commit_sha": null,
                                "companion_repository": null
                            }
                        ]
                    }
                ],
                "checks": {
                    "receipt_recorded": true,
                    "status": "READY",
                    "families": [
                        {
                            "name": "iam",
                            "outcome": "READY",
                            "lifecycle": "GATING",
                            "detail": PRIVATE_VALUE,
                            "unresolved_reason": null
                        }
                    ]
                },
                "incompleteness_kind": null,
                "reason_codes": null,
                "release_evidence_gap": null
            }
        ]
    })
}

#[tokio::test]
async fn findings_junit_exports_closed_projection_and_verified_head_locations() {
    let origin = serve(Console::new(completed_review_document())).await;
    let output = run_cli(&origin, &["findings", "--review", REVIEW, "--junit"]).await;
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let xml = String::from_utf8(output.stdout).expect("stdout must be UTF-8");
    assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"));
    assert!(xml.contains(
        "<testsuites name=\"Proofline\" tests=\"3\" failures=\"1\" errors=\"0\" skipped=\"2\">"
    ));
    assert!(xml.contains("file=\"infra/iam.tf\" line=\"18\""));
    assert!(xml.contains(&format!("Fingerprint: {FINGERPRINT}")));
    assert!(xml.contains("Role lacks s3:GetObject on &lt;bucket&gt; &amp; \u{FFFD}prefix"));
    assert!(xml.contains("prod &lt;eu&gt; &amp; &quot;west&quot;"));
    assert!(!xml.contains("file=\"src/cleanup.rs\""));
    assert!(!xml.contains(PRIVATE_VALUE));
    assert!(!xml.contains('\u{202E}'));
}

#[tokio::test]
async fn findings_junit_records_errors_for_incomplete_review_and_gaps() {
    let mut doc = completed_review_document();
    doc["assessments"][0]["status"] = json!("INCOMPLETE");
    doc["assessments"][0]["reason_codes"] = json!(["OUT_OF_CREDITS"]);
    let origin = serve(Console::new(doc)).await;
    let output = run_cli(&origin, &["findings", "--review", REVIEW, "--junit"]).await;
    assert_eq!(output.status.code(), Some(2));
    let xml = String::from_utf8(output.stdout).expect("stdout must be UTF-8");
    assert!(xml.contains("errors=\"2\""));
    assert!(xml.contains("<error type=\"OUT_OF_CREDITS\""));
    assert!(xml.contains("<error type=\"REVIEW_RESULT_INCOMPLETE\""));
}

#[tokio::test]
async fn findings_junit_refuses_non_pr_subject_and_unsupported_severity() {
    let mut local = completed_review_document();
    local["kind"] = json!("LOCAL_PATCH");
    let origin = serve(Console::new(local)).await;
    let output = run_cli(&origin, &["findings", "--review", REVIEW, "--junit"]).await;
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("JUnit XML export requires a retained pull-request review"));

    let mut bad_sev = completed_review_document();
    bad_sev["assessments"][0]["findings"][0]["severity"] = json!("EXTREME");
    let origin = serve(Console::new(bad_sev)).await;
    let output = run_cli(&origin, &["findings", "--review", REVIEW, "--junit"]).await;
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("unsupported severity EXTREME"));
}

#[tokio::test]
async fn ci_review_junit_writes_report_file_and_respects_fail_on() {
    let origin = serve(Console::new(completed_review_document())).await;
    let temp = tempfile::tempdir().unwrap();
    let report_path = temp.path().join("proofline-junit.xml");
    let report_arg = report_path.to_str().unwrap();
    let output = run_cli(
        &origin,
        &[
            "ci",
            "review",
            "--repo",
            "acme/app",
            "--commit",
            HEAD,
            "--junit",
            report_arg,
            "--fail-on",
            "serious",
            "--timeout",
            "1",
        ],
    )
    .await;
    assert_eq!(
        output.status.code(),
        Some(3),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let xml = std::fs::read_to_string(&report_path).expect("JUnit report file should exist");
    assert!(xml.contains(
        "<testsuites name=\"Proofline\" tests=\"3\" failures=\"1\" errors=\"0\" skipped=\"2\">"
    ));
    assert!(xml.contains("file=\"infra/iam.tf\" line=\"18\""));
    assert!(!xml.contains(PRIVATE_VALUE));
}
