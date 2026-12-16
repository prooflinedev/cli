//! `proofline ci failures` reads one retained review, not CI logs or a new run.

use std::sync::{Arc, Mutex};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Value, json};
use tokio::process::Command;
use uuid::Uuid;

const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
const REVIEW: &str = "0190f3a0-0000-7000-8000-000000000033";
const OTHER_REVIEW: &str = "0190f3a0-0000-7000-8000-000000000044";
const TOKEN: &str = "pld_ci_failure_test_token";
const HEAD: &str = "0123456789abcdef0123456789abcdef01234567";
const OTHER_HEAD: &str = "89abcdef0123456789abcdef0123456789abcdef";

#[derive(Clone)]
struct Console {
    document: Value,
    requests: Arc<Mutex<Vec<String>>>,
}

async fn review(
    State(console): State<Console>,
    Path((organization, review)): Path<(String, Uuid)>,
    headers: HeaderMap,
) -> Response {
    let path = format!("/api/v1/organizations/{organization}/reviews/{review}");
    console.requests.lock().unwrap().push(path);
    if headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        != Some(format!("Bearer {TOKEN}").as_str())
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(console.document).into_response()
}

async fn serve(document: Value) -> (String, Arc<Mutex<Vec<String>>>) {
    let requests: Arc<Mutex<Vec<String>>> = Arc::default();
    let console = Console {
        document,
        requests: requests.clone(),
    };
    let app = Router::new()
        .route(
            "/api/v1/organizations/{organization}/reviews/{review}",
            get(review),
        )
        .with_state(console);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{address}"), requests)
}

fn detail(id: &str, observation: Value) -> Value {
    json!({
        "id": id,
        "kind": "PULL_REQUEST",
        "status": "COMPLETED",
        "assessment_count": 0,
        "assessments": [],
        "head_commit_sha": HEAD,
        "open_items_observation": observation,
    })
}

fn observation(failures: Value) -> Value {
    json!({
        "observed_at": "2026-12-09T10:11:12Z",
        "reviewed_head_sha": HEAD,
        "current_head_sha": OTHER_HEAD,
        "head_state": "OUTDATED",
        "ci_failures": failures,
        "ci_failures_omitted": 2,
        "ci_runs_pending": 3,
        "ci_runs_unfinished": 4,
    })
}

async fn cli(origin: &str, json_output: bool) -> std::process::Output {
    let directory = tempfile::tempdir().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_proofline"));
    command.args([
        "--base-url",
        origin,
        "--org",
        ORG,
        "ci",
        "failures",
        "--review",
        REVIEW,
    ]);
    if json_output {
        command.arg("--json");
    }
    command
        .env("PROOFLINE_TOKEN", TOKEN)
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/missing/test-bus")
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env("PATH", "")
        .current_dir(directory.path())
        .output()
        .await
        .unwrap()
}

#[tokio::test]
async fn reports_diagnosis_and_gap_counts_from_one_review_read_outside_a_checkout() {
    let document = detail(
        REVIEW,
        observation(json!([
            {
                "job_name": "unit tests\u{001b}[2J",
                "timed_out": false,
                "run_attempt": 2,
                "attribution": "CAUSED_BY_CHANGE",
                "failed_step": "Run tests",
            },
            {
                "job_name": "pre-existing failure",
                "timed_out": false,
                "run_attempt": 1,
                "attribution": "PRE_EXISTING_ON_BASE",
                "failed_step": "Compile",
            },
            {
                "job_name": "flaky infrastructure",
                "timed_out": false,
                "run_attempt": 3,
                "attribution": "FLAKY_OR_INFRASTRUCTURE",
            },
            {
                "job_name": "environment setup",
                "timed_out": false,
                "run_attempt": 1,
                "attribution": "ENVIRONMENT_STATE",
            },
            {
                "job_name": "integration tests",
                "timed_out": true,
                "run_attempt": 1,
                "attribution": "UNKNOWN",
                "undiagnosed": "LOG_UNAVAILABLE",
            },
        ])),
    );
    let (origin, requests) = serve(document).await;

    let output = cli(&origin, true).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["ci_verdict"], "NOT_EVALUATED");
    assert_eq!(report["observation_available"], true);
    assert_eq!(report["observation"]["head_state"], "OUTDATED");
    assert_eq!(report["observation"]["ci_failures_omitted"], 2);
    assert_eq!(report["observation"]["ci_runs_pending"], 3);
    assert_eq!(report["observation"]["ci_runs_unfinished"], 4);
    assert_eq!(
        report["observation"]["ci_failures"][0]["job_name"],
        "unit tests�[2J"
    );
    assert_eq!(
        report["observation"]["ci_failures"][0]["attribution"],
        "CAUSED_BY_CHANGE"
    );
    assert_eq!(
        report["observation"]["ci_failures"][1]["attribution"],
        "PRE_EXISTING_ON_BASE"
    );
    assert_eq!(
        report["observation"]["ci_failures"][2]["attribution"],
        "FLAKY_OR_INFRASTRUCTURE"
    );
    assert_eq!(
        report["observation"]["ci_failures"][3]["attribution"],
        "ENVIRONMENT_STATE"
    );
    assert_eq!(
        report["observation"]["ci_failures"][4]["undiagnosed"],
        "LOG_UNAVAILABLE"
    );
    assert_eq!(
        *requests.lock().unwrap(),
        vec![format!("/api/v1/organizations/{ORG}/reviews/{REVIEW}")]
    );
}

#[tokio::test]
async fn unavailable_and_empty_observations_do_not_claim_ci_passed() {
    for (observation_value, available) in [(Value::Null, false), (observation(json!([])), true)] {
        let (origin, _) = serve(detail(REVIEW, observation_value)).await;
        let output = cli(&origin, true).await;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["ci_verdict"], "NOT_EVALUATED");
        assert_eq!(report["observation_available"], available);
    }
}

#[tokio::test]
async fn missing_observation_fields_are_treated_as_unavailable() {
    let mut document = detail(REVIEW, Value::Null);
    document
        .as_object_mut()
        .unwrap()
        .remove("open_items_observation");
    let (origin, _) = serve(document).await;

    let output = cli(&origin, true).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["observation_available"], false);
    assert_eq!(report["observation"], Value::Null);
}

#[tokio::test]
async fn text_output_explains_unavailable_observation_without_claiming_ci_passed() {
    let (origin, _) = serve(detail(REVIEW, Value::Null)).await;

    let output = cli(&origin, false).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("CI verdict: not evaluated by this command"));
    assert!(stdout.contains("CI failure observation: unavailable"));
    assert!(stdout.contains("This does not establish that CI passed."));
}

#[tokio::test]
async fn rejects_an_observation_with_an_unknown_cause_and_no_reason() {
    let document = detail(
        REVIEW,
        observation(json!([{
            "job_name": "unit tests",
            "timed_out": false,
            "run_attempt": 1,
            "attribution": "UNKNOWN",
        }])),
    );
    let (origin, _) = serve(document).await;

    let output = cli(&origin, true).await;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("inconsistent attribution details"));
}

#[tokio::test]
async fn refuses_a_review_endpoint_that_returns_a_different_review() {
    let (origin, _) = serve(detail(OTHER_REVIEW, Value::Null)).await;
    let output = cli(&origin, true).await;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("requested review"));
}

#[tokio::test]
async fn rejects_malformed_counts_and_head_state_types() {
    for (field, invalid_value) in [("ci_runs_pending", json!(-1)), ("head_state", json!(7))] {
        let mut malformed = observation(json!([]));
        malformed[field] = invalid_value;
        let (origin, _) = serve(detail(REVIEW, malformed)).await;

        let output = cli(&origin, true).await;
        assert!(!output.status.success(), "accepted malformed field {field}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("invalid CI failure observation"),
            "unexpected error for {field}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[tokio::test]
async fn rejects_zero_run_attempt_and_unexpected_undiagnosed_reason() {
    let bad_failures = [
        json!({
            "job_name": "zero attempt",
            "timed_out": false,
            "run_attempt": 0,
            "attribution": "CAUSED_BY_CHANGE",
        }),
        json!({
            "job_name": "unexpected reason",
            "timed_out": false,
            "run_attempt": 1,
            "attribution": "CAUSED_BY_CHANGE",
            "undiagnosed": "LOG_UNAVAILABLE",
        }),
    ];
    for failure in bad_failures {
        let (origin, _) = serve(detail(REVIEW, observation(json!([failure])))).await;
        let output = cli(&origin, true).await;
        assert!(!output.status.success());
    }
}
