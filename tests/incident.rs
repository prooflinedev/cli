//! `proofline incident` against a loopback console: the dossier joins the
//! review, its findings and gaps, the frozen merge gate, and the deploy checks
//! for one commit.

use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, header};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Value, json};

const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
const TOKEN: &str = "pld_secretsecretsecret";
const REPOSITORY: &str = "0190f3a0-0000-7000-8000-000000000022";
const REVIEW: &str = "0190f3a0-0000-7000-8000-000000000033";
const ASSESSMENT: &str = "0190f3a0-0000-7000-8000-000000000044";
const FINDING: &str = "0190f3a0-0000-7000-8000-000000000055";
const ENVIRONMENT: &str = "0190f3a0-0000-7000-8000-000000000066";
const BASE: &str = "1111111111111111111111111111111111111111";
const MERGE: &str = "2222222222222222222222222222222222222222";
const HEAD: &str = "89abcdef0123456789abcdef0123456789abcdef";

#[derive(Clone, Default)]
struct Fake {
    with_review: bool,
    deploy_recorded: bool,
}

async fn origins(State(_fake): State<Fake>, headers: HeaderMap) -> Json<Value> {
    assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
    Json(json!({
        "repositories": [{ "id": REPOSITORY, "full_name": "acme/web" }],
    }))
}

async fn reviews(State(fake): State<Fake>, RawQuery(query): RawQuery) -> Json<Value> {
    let searched = query
        .as_deref()
        .is_some_and(|query| query.contains("search="));
    let items = if fake.with_review && searched {
        vec![json!({
            "id": REVIEW,
            "kind": "PULL_REQUEST",
            "status": "COMPLETED",
            "created_at": "2026-12-01T10:00:00Z",
            "head_commit_sha": HEAD,
            "pull_request_number": 42,
            "repository_id": REPOSITORY,
            "run_number": 7,
        })]
    } else {
        Vec::new()
    };
    Json(json!({
        "items": items,
        "next_cursor": null,
        "truncated": false,
        "filters": { "repositories": [{ "id": REPOSITORY, "name": "acme/web" }] },
    }))
}

async fn review(Path(id): Path<String>, headers: HeaderMap) -> Json<Value> {
    assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
    assert_eq!(id, REVIEW);
    Json(json!({
        "id": REVIEW,
        "kind": "PULL_REQUEST",
        "status": "COMPLETED",
        "assessment_count": 1,
        "assessments": [{
            "id": ASSESSMENT,
            "environment_display_name": "production",
            "status": "INCOMPLETE",
            "findings": [{
                "id": FINDING,
                "finding_fingerprint": "iam-read-bucket",
                "severity": "SERIOUS",
                "risk_domain": "IAM_PERMISSIONS",
                "claim": "The task role can read the production bucket.",
                "impact": "Any task in this service can read customer data.",
                "lifecycle_state": "OPEN",
                "remediation": "Scope the policy to the service prefix.",
                "evidence_refs": [{
                    "kind": "FILE",
                    "label": "policy",
                    "provenance_status": "VERIFIED",
                    "repository_path": "infra/iam.tf",
                    "start_line": 12,
                    "end_line": 14,
                    "commit_sha": HEAD,
                    "companion_repository": null,
                }],
            }],
            "checks": {
                "receipt_recorded": true,
                "status": "READY",
                "families": [{
                    "name": "db_connections",
                    "outcome": "NOT_READY",
                    "lifecycle": "GATING",
                    "detail": null,
                    "unresolved_reason": "CAPACITY_UNKNOWN",
                }],
            },
            "incompleteness_kind": "CAPACITY_UNKNOWN",
            "reason_codes": ["CAPACITY_UNKNOWN"],
            "release_evidence_gap": null,
        }],
        "code_assessment": null,
        "base_commit_sha": BASE,
        "head_commit_sha": HEAD,
        "open_items": { "open_findings": 1, "serious_findings": 1 },
        "pull_request_number": 42,
        "repository_id": REPOSITORY,
        "repository_full_name": "acme/web",
        "run_number": 7,
        "environment_coverage": "CHECKED",
        "merge_gate": {
            "status": "BLOCKED",
            "decision": "BLOCK",
            "reason_code": "SERIOUS_FINDING",
            "blocking_severity": "SERIOUS",
            "severity_applied": "SERIOUS",
            "policy_version": "2026-11-30.1",
            "decided_at": "2026-12-01T10:00:00Z",
            "finding_count": 1,
            "assessment_count": 1,
            "bypassed_at": "2026-12-01T10:05:00Z",
            "merged_pull_request_number": 42,
            "merged_by_login": "alice",
            "merged_by_github_user_id": 123,
            "merge_commit_sha": MERGE,
        },
    }))
}

async fn deploys(State(fake): State<Fake>, headers: HeaderMap) -> Json<Value> {
    assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
    if !fake.deploy_recorded {
        return Json(json!({ "recorded": false, "deploys": [] }));
    }
    Json(json!({
        "recorded": true,
        "deploys": [{
            "environment_id": ENVIRONMENT,
            "github_environment": "production",
            "deployment_task": "deploy:web",
            "state": "VERIFIED",
            "regressed": true,
            "checkpoints": [
                {
                    "checkpoint": "landing",
                    "result": "HEALTHY",
                    "due_at": "2026-12-01T10:10:00Z",
                    "gaps": [],
                },
                {
                    "checkpoint": "20m",
                    "result": "REGRESSED",
                    "due_at": "2026-12-01T10:30:00Z",
                    "gaps": ["ERROR_RATE"],
                },
            ],
            "gaps": ["ERROR_RATE"],
            "deploy_url": "https://proofline.sh/orgs/by-id/example/deploys/1",
            "verification_ended": true,
        }],
    }))
}

async fn serve(fake: Fake) -> String {
    let app = Router::new()
        .route(
            &format!("/api/v1/organizations/{ORG}/repository-names"),
            get(origins),
        )
        .route(&format!("/api/v1/organizations/{ORG}/reviews"), get(reviews))
        .route(
            &format!("/api/v1/organizations/{ORG}/reviews/{{id}}"),
            get(review),
        )
        .route(
            &format!(
                "/api/v1/organizations/{ORG}/repositories/{REPOSITORY}/commits/{{sha}}/deploy-verifications"
            ),
            get(deploys),
        )
        .with_state(fake);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{address}")
}

async fn incident(origin: &str, args: &[&str]) -> std::process::Output {
    let directory = tempfile::tempdir().unwrap();
    tokio::time::timeout(
        std::time::Duration::from_secs(15),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"))
            .args(["--base-url", origin, "--org", ORG, "incident"])
            .args(args)
            .env("PROOFLINE_TOKEN", TOKEN)
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                "unix:path=/proofline-test-unavailable-bus",
            )
            .env("PROOFLINE_NO_UPDATE_CHECK", "1")
            .env("PATH", "")
            .current_dir(directory.path())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap()
    .unwrap()
}

fn stdout(output: &std::process::Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

#[tokio::test]
async fn the_dossier_joins_the_review_gate_and_deploys() {
    let origin = serve(Fake {
        with_review: true,
        deploy_recorded: true,
    })
    .await;
    let output = incident(&origin, &["--commit", HEAD, "--repo", "acme/web"]).await;
    assert!(output.status.success(), "{output:?}");
    let text = stdout(&output);
    for expected in [
        "# Incident evidence",
        "Merge gate: BLOCKED (BLOCK)",
        "Bypass: recorded at 2026-12-01T10:05:00Z, merged as pull request #42 by alice (GitHub user 123); merge commit",
        "**SERIOUS** `IAM_PERMISSIONS`",
        "infra/iam.tf:12-14",
        "20m: REGRESSED",
        "gaps: ERROR_RATE",
        "Assessment production is INCOMPLETE",
        "Check db_connections of assessment production is NOT_READY",
        "## Not established",
    ] {
        assert!(text.contains(expected), "missing {expected:?} in\n{text}");
    }
}

#[tokio::test]
async fn json_keeps_the_raw_review_and_deploy_documents() {
    let origin = serve(Fake {
        with_review: true,
        deploy_recorded: true,
    })
    .await;
    let output = incident(&origin, &["--commit", HEAD, "--repo", "acme/web", "--json"]).await;
    assert!(output.status.success(), "{output:?}");
    let document: Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(document["schema"], "proofline.incident.v1");
    assert_eq!(document["commit_sha"], HEAD);
    assert_eq!(document["review"]["outcome"], "INCOMPLETE");
    assert_eq!(document["review"]["merge_gate"]["decision"], "BLOCK");
    assert_eq!(document["review_document"]["head_commit_sha"], HEAD);
    assert_eq!(document["deploy_verifications"]["recorded"], true);
    assert_eq!(
        document["deploy_verifications"]["deploys"][0]["checkpoints"][1]["result"],
        "REGRESSED"
    );
}

#[tokio::test]
async fn an_unreviewed_commit_still_reports_its_deploy_state() {
    let origin = serve(Fake {
        with_review: false,
        deploy_recorded: false,
    })
    .await;
    let output = incident(&origin, &["--commit", HEAD, "--repo", "acme/web"]).await;
    assert!(output.status.success(), "{output:?}");
    let text = stdout(&output);
    assert!(text.contains("none recorded at this commit"), "{text}");
    assert!(
        text.contains("No deploy of this commit is recorded"),
        "{text}"
    );
    assert!(
        text.contains("No review of this commit is recorded"),
        "{text}"
    );

    let output = incident(&origin, &["--commit", HEAD, "--repo", "acme/web", "--json"]).await;
    assert!(output.status.success(), "{output:?}");
    let document: Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert!(document["review"].is_null(), "{document}");
    assert_eq!(document["deploy_verifications"]["recorded"], false);
}

#[tokio::test]
async fn a_short_commit_is_refused_before_any_request() {
    let origin = serve(Fake::default()).await;
    let output = incident(&origin, &["--commit", "89abcdef", "--repo", "acme/web"]).await;
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(stdout(&output).is_empty(), "{output:?}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("89abcdef"), "{stderr}");
}
