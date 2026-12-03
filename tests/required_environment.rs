//! CI policy against a local console. No account or cloud connection is used.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::http::{HeaderMap, header};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Value, json};

const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
const REPO: &str = "0190f3a0-0000-7000-8000-000000000002";
const REVIEW: &str = "0190f3a0-0000-7000-8000-000000000003";
const HEAD: &str = "89abcdef0123456789abcdef0123456789abcdef";

fn environment(key: &str, state: &str) -> Value {
    json!({
        "environment_external_key": key,
        // A display name is deliberately not the key.
        "environment_display_name": "Shared display name",
        "state": state,
        "reason": null,
    })
}

fn review() -> Value {
    json!({
        "id": REVIEW, "kind": "PULL_REQUEST", "status": "COMPLETED",
        "head_commit_sha": HEAD, "repository_id": REPO,
        "pull_request_number": 12, "run_number": 1,
        "assessment_count": 1,
        "assessments": [{
            "id": "0190f3a0-0000-7000-8000-000000000004",
            "environment_display_name": "Shared display name",
            "status": "COMPLETED", "findings": [],
            "checks": {"receipt_recorded": true, "status": "READY", "families": []},
        }],
        "open_items": {"open_findings": 0, "serious_findings": 0},
        "environments": [environment("production", "CHECKED")],
    })
}

struct Console {
    origin: String,
    requests: Arc<Mutex<Vec<String>>>,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Console {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn console(responses: Vec<Value>) -> Console {
    assert!(!responses.is_empty());
    let reads = Arc::new(AtomicUsize::new(0));
    let app = Router::new()
        .route(
            &format!("/api/v1/organizations/{ORG}/repository-names"),
            get(|| async {
                Json(json!({"repositories": [{"id": REPO, "full_name": "acme/app"}]}))
            }),
        )
        .route(
            &format!("/api/v1/organizations/{ORG}/reviews"),
            get(|| async {
                Json(json!({
                    "items": [{
                        "id": REVIEW, "kind": "PULL_REQUEST", "status": "COMPLETED",
                        "created_at": "2026-12-01T00:00:00Z", "head_commit_sha": HEAD,
                        "repository_id": REPO, "pull_request_number": 12, "run_number": 1,
                    }],
                    "next_cursor": null, "truncated": false,
                    "filters": {"repositories": [], "environments": [], "authors": []},
                }))
            }),
        )
        .route(
            &format!("/api/v1/organizations/{ORG}/reviews/{REVIEW}"),
            get(move |headers: HeaderMap| {
                assert_eq!(headers[header::AUTHORIZATION], "Bearer test-only-token");
                let i = reads
                    .fetch_add(1, Ordering::SeqCst)
                    .min(responses.len() - 1);
                let response = responses[i].clone();
                async { Json(response) }
            }),
        );
    let requests = Arc::new(Mutex::new(Vec::new()));
    let observed = Arc::clone(&requests);
    let app = app.layer(axum::middleware::from_fn(
        move |request: axum::extract::Request, next: axum::middleware::Next| {
            let observed = Arc::clone(&observed);
            async move {
                observed
                    .lock()
                    .unwrap()
                    .push(format!("{} {}", request.method(), request.uri()));
                next.run(request).await
            }
        },
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Console {
        origin,
        requests,
        server,
    }
}

async fn run(console: &Console, extra: &[&str]) -> std::process::Output {
    let mut args = vec!["--json"];
    args.extend_from_slice(extra);
    run_output(console, &args).await
}

async fn run_output(console: &Console, extra: &[&str]) -> std::process::Output {
    let directory = tempfile::tempdir().unwrap();
    // The polling test waits through the CLI's initial five-second interval.
    tokio::time::timeout(
        std::time::Duration::from_secs(15),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"))
            .env_clear()
            .env("PROOFLINE_TOKEN", "test-only-token")
            .env("PROOFLINE_NO_UPDATE_CHECK", "1")
            .env("PATH", "")
            .args(["--base-url", &console.origin, "--org", ORG, "ci", "review"])
            .args(["--repo", "acme/app", "--commit", HEAD])
            .args(extra)
            .current_dir(directory.path())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap()
    .unwrap()
}

#[tokio::test]
async fn required_environment_blocks_a_staging_only_review() {
    let mut document = review();
    let mut production = environment("production", "NOT_APPLICABLE");
    production["reason"] = json!("PULL_REQUEST_REVIEWS_OFF");
    document["environments"] = json!([environment("staging", "CHECKED"), production]);
    let console = console(vec![document.clone()]).await;

    let ordinary = run(&console, &[]).await;
    assert_eq!(
        ordinary.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&ordinary.stderr)
    );
    let staging = run(&console, &["--require-environment", "staging"]).await;
    assert_eq!(
        staging.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&staging.stderr)
    );
    assert_eq!(ordinary.stdout, staging.stdout);

    let production = run(&console, &["--require-environment", "production"]).await;
    assert_eq!(
        production.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&production.stderr)
    );
    let stderr = String::from_utf8_lossy(&production.stderr);
    assert!(
        stderr.contains("production") && stderr.contains("NOT_APPLICABLE"),
        "{stderr}"
    );
    assert!(stderr.contains("PULL_REQUEST_REVIEWS_OFF"), "{stderr}");
    assert!(!stderr.contains("without `open_items`"), "{stderr}");
    assert_eq!(ordinary.stdout, production.stdout);
    let result: Value = serde_json::from_slice(&production.stdout).unwrap();
    assert_eq!(result["outcome"], "COMPLETED");
    assert_eq!(result["review"], document);

    // The policy adds no API call or review request.
    let requests = console.requests.lock().unwrap();
    assert_eq!(requests.len(), 9);
    for group in requests.chunks_exact(3) {
        assert!(group[0].ends_with("/repository-names"));
        assert!(group[1].contains("/reviews?"));
        assert!(group[2].ends_with(&format!("/reviews/{REVIEW}")));
        assert!(group.iter().all(|request| request.starts_with("GET ")));
    }
}

#[tokio::test]
async fn required_environment_preserves_completeness_and_findings_precedence() {
    for (assessment, target, open, expected) in [
        ("COMPLETED", "CHECKED", Some([0, 0]), 0),
        ("COMPLETED", "CHECKED", Some([1, 1]), 3),
        ("COMPLETED", "CHECKED", None, 4),
        ("COMPLETED", "NOT_CHECKED", Some([1, 1]), 2),
        ("COMPLETED", "NOT_CHECKED", None, 2),
        ("INCOMPLETE", "CHECKED", Some([1, 1]), 2),
    ] {
        let mut document = review();
        document["assessments"][0]["status"] = json!(assessment);
        document["environments"][0]["state"] = json!(target);
        document["open_items"] = open.map_or(
            Value::Null,
            |[all, serious]| json!({"open_findings": all, "serious_findings": serious}),
        );
        let console = console(vec![document]).await;
        let output = run(
            &console,
            &[
                "--require-environment",
                "production",
                "--fail-on",
                "serious",
            ],
        )
        .await;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(expected),
            "{assessment} {target} {open:?}: {stderr}"
        );
        assert_eq!(stderr.contains("without `open_items`"), expected == 4);
        assert_eq!(
            stderr.contains("at or above the --fail-on severity"),
            expected == 3
        );
        if assessment == "INCOMPLETE" {
            assert!(!stderr.contains("Required environment"), "{stderr}");
        }
    }
}

#[tokio::test]
async fn required_environment_uses_the_final_poll_response() {
    let mut running = review();
    running["status"] = json!("RUNNING");
    let mut completed = review();
    completed.as_object_mut().unwrap().remove("environments");
    let console = console(vec![running, completed.clone()]).await;
    let output = run(&console, &["--require-environment", "production"]).await;
    assert_eq!(
        output.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["review"], completed);
    assert_eq!(console.requests.lock().unwrap().len(), 4);
}

#[tokio::test]
async fn required_environment_cannot_override_the_requested_subject() {
    for field in ["id", "kind", "head_commit_sha", "repository_id"] {
        let mut document = review();
        document[field] = match field {
            "kind" => json!("DEPLOYMENT"),
            "head_commit_sha" => json!("fedcba9876543210fedcba9876543210fedcba98"),
            _ => json!("0190f3a0-0000-7000-8000-000000000099"),
        };
        let console = console(vec![document]).await;
        let output = run(&console, &["--require-environment", "production"]).await;
        assert_eq!(
            output.status.code(),
            Some(1),
            "{field}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stdout.is_empty());
    }
}

#[tokio::test]
async fn required_environment_rejects_empty_or_repeated_keys_before_http() {
    let console = console(vec![review()]).await;
    for args in [
        vec!["--require-environment", ""],
        vec!["--require-environment", " \t"],
        vec![
            "--require-environment",
            "production",
            "--require-environment",
            "staging",
        ],
    ] {
        let output = run(&console, &args).await;
        assert_eq!(
            output.status.code(),
            Some(1),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stdout.is_empty());
    }
    assert!(console.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn required_environment_reports_gaps_without_changing_the_default_path() {
    let mut conflicting = environment("production", "CHECKED");
    conflicting["unfinished_inventory_incomplete"] = json!(true);
    for (evidence, explanation) in [
        (None, "no environment evidence"),
        (Some(Value::Null), "no environment evidence"),
        (Some(json!([])), "no entry with that exact external key"),
        (Some(json!({})), "could not be read"),
        (
            Some(json!([environment("Production", "CHECKED")])),
            "no entry with that exact external key",
        ),
        (
            Some(json!([
                environment("production", "CHECKED"),
                environment("production", "NOT_CHECKED")
            ])),
            "more than one entry",
        ),
        (
            Some(json!([environment("production", "CHECKING")])),
            "CHECKING rather than CHECKED",
        ),
        (
            Some(json!([environment("production", "FUTURE_STATE")])),
            "FUTURE_STATE rather than CHECKED",
        ),
        (Some(json!([conflicting])), "also records evidence"),
    ] {
        let mut document = review();
        if let Some(evidence) = evidence {
            document["environments"] = evidence;
        } else {
            document.as_object_mut().unwrap().remove("environments");
        }
        let console = console(vec![document]).await;
        let ordinary = run(&console, &[]).await;
        assert_eq!(
            ordinary.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&ordinary.stderr)
        );
        let required = run(&console, &["--require-environment", "production"]).await;
        let stderr = String::from_utf8_lossy(&required.stderr);
        assert_eq!(required.status.code(), Some(2), "{stderr}");
        assert!(stderr.contains(explanation), "{stderr}");
        assert_eq!(ordinary.stdout, required.stdout);
    }
}

#[tokio::test]
async fn required_environment_rejects_positional_environment_arrays() {
    for evidence in [
        json!([["production", "CHECKED", null, false, false]]),
        json!([
            environment("production", "CHECKED"),
            ["staging", "CHECKED", null, false, false]
        ]),
    ] {
        let mut document = review();
        document["environments"] = evidence;
        let console = console(vec![document]).await;
        let ordinary = run(&console, &[]).await;
        assert_eq!(ordinary.status.code(), Some(0));
        let required = run(&console, &["--require-environment", "production"]).await;
        let stderr = String::from_utf8_lossy(&required.stderr);
        assert_eq!(required.status.code(), Some(2), "{stderr}");
        assert!(stderr.contains("could not be read"), "{stderr}");
        assert_eq!(ordinary.stdout, required.stdout);
        assert_eq!(console.requests.lock().unwrap().len(), 6);
    }
}

#[tokio::test]
async fn required_environment_does_not_treat_code_only_as_environment_evidence() {
    let mut document = review();
    document.as_object_mut().unwrap().remove("environments");
    document["assessments"] = json!([]);
    document["assessment_count"] = json!(0);
    document["code_assessment"] = json!({
        "id": "0190f3a0-0000-7000-8000-000000000005",
        "status": "COMPLETED", "head_commit_sha": HEAD,
        "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
        "findings": [],
    });
    let console = console(vec![document]).await;
    let ordinary = run(&console, &[]).await;
    assert_eq!(
        ordinary.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&ordinary.stderr)
    );
    let required = run(&console, &["--require-environment", "production"]).await;
    assert_eq!(
        required.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&required.stderr)
    );
    assert_eq!(ordinary.stdout, required.stdout);
}

#[tokio::test]
async fn required_environment_preserves_unfinished_review_outcomes() {
    for (status, exit) in [("RUNNING", 4), ("FAILED", 2), ("STOPPED", 2)] {
        let mut document = review();
        document["status"] = json!(status);
        document.as_object_mut().unwrap().remove("environments");
        let console = console(vec![document]).await;
        let output = run(
            &console,
            &["--timeout", "0", "--require-environment", "production"],
        )
        .await;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(exit), "{status}: {stderr}");
        assert!(!stderr.contains("Required environment"), "{stderr}");
        assert_eq!(console.requests.lock().unwrap().len(), 3);
    }
}

#[tokio::test]
async fn required_environment_explains_the_gap_in_text_mode() {
    let mut document = review();
    document["environments"] = json!([environment("staging", "CHECKED")]);
    let console = console(vec![document]).await;
    let output = run_output(&console, &["--require-environment", "production"]).await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("Required environment `production`"),
        "{stderr}"
    );
    assert!(
        stderr.contains("no entry with that exact external key"),
        "{stderr}"
    );
    assert!(!output.stdout.is_empty());
    assert!(serde_json::from_slice::<Value>(&output.stdout).is_err());
}
