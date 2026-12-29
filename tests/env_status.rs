//! `proofline env status --synced-after` against a loopback API: how a
//! wait treats an older receipt, and its exit codes.

use std::sync::{Arc, Mutex};

use axum::extract::{Request, State};
use axum::http::header;
use axum::response::{IntoResponse as _, Response};
use axum::{Json, Router};
use serde_json::{Value, json};

const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
const ENVIRONMENT: &str = "0190f3a0-0000-7000-8000-0000000000ee";
const TOKEN: &str = "pld_envstatussecret";

const BEFORE: &str = "2026-12-29T09:15:00.250Z";
const APPLIED: &str = "2026-12-29T10:00:00Z";
const AFTER: &str = "2026-12-29T10:07:30.5Z";

/// Answers each read with the next document and repeats the last one.
#[derive(Clone)]
struct Fake {
    documents: Arc<[Value]>,
    reads: Arc<Mutex<usize>>,
}

impl Fake {
    fn reads(&self) -> usize {
        *self.reads.lock().unwrap()
    }
}

async fn answer(State(fake): State<Fake>, request: Request) -> Response {
    assert_eq!(
        request.uri().path(),
        format!("/v2/orgs/{ORG}/environments/{ENVIRONMENT}/sync-status")
    );
    assert_eq!(
        request.headers()[header::AUTHORIZATION],
        format!("Bearer {TOKEN}")
    );
    let mut reads = fake.reads.lock().unwrap();
    let document = &fake.documents[(*reads).min(fake.documents.len() - 1)];
    *reads += 1;
    Json(document).into_response()
}

async fn serve(documents: Vec<Value>) -> (String, Fake) {
    let fake = Fake {
        documents: documents.into(),
        reads: Arc::default(),
    };
    let app = Router::new().fallback(answer).with_state(fake.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (origin, fake)
}

async fn run(origin: &str, args: &[&str]) -> std::process::Output {
    let home = tempfile::tempdir().unwrap();
    tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"))
        .args(["--base-url", origin, "env", "status", ENVIRONMENT])
        .args(args)
        .env_clear()
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/proofline-test-unavailable-bus",
        )
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env("PATH", "")
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path())
        .env("PROOFLINE_TOKEN", TOKEN)
        .env("PROOFLINE_ORGANIZATION_ID", ORG)
        .current_dir(home.path())
        .output()
        .await
        .unwrap()
}

fn stderr(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn printed(output: &std::process::Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap()
}

fn receipt(status: &str, qualified: bool, synced_at: Option<&str>) -> Value {
    json!({
        "environment_id": ENVIRONMENT,
        "external_key": "production",
        "display_name": "Production",
        "cloud_connections": [],
        "repositories": [],
        "sync_status": {
            "status": status,
            "qualified_for_authority": qualified,
            "resource_count": 412,
            "synced_at": synced_at,
            "outcome": null,
        },
    })
}

#[tokio::test]
async fn a_wait_reads_past_receipts_recorded_before_the_time() {
    let fresh = receipt("COMPLETE", true, Some(AFTER));
    let (origin, fake) = serve(vec![
        receipt("COMPLETE", true, Some(BEFORE)),
        receipt("FAILED", false, Some(BEFORE)),
        receipt("RUNNING", false, Some(BEFORE)),
        fresh.clone(),
    ])
    .await;
    let output = run(
        &origin,
        &[
            "--synced-after",
            APPLIED,
            "--wait",
            "60",
            "--interval",
            "1",
            "--json",
        ],
    )
    .await;
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(fake.reads(), 4);
    assert_eq!(printed(&output), fresh);
}

#[tokio::test]
async fn without_a_time_a_wait_still_accepts_the_latest_complete_receipt() {
    let (origin, fake) = serve(vec![receipt("COMPLETE", true, Some(BEFORE))]).await;
    let output = run(&origin, &["--wait", "60"]).await;
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(fake.reads(), 1);
}

#[tokio::test]
async fn a_wait_that_sees_only_an_older_receipt_times_out_and_names_both_times() {
    let stale = receipt("COMPLETE", true, Some(BEFORE));
    let (origin, _) = serve(vec![stale.clone()]).await;
    let output = run(
        &origin,
        &["--synced-after", APPLIED, "--wait", "1", "--json"],
    )
    .await;
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert_eq!(printed(&output), stale);
    let stderr = stderr(&output);
    assert!(stderr.contains("Timed out after 1s"), "{stderr}");
    assert!(stderr.contains(APPLIED), "{stderr}");
    assert!(stderr.contains(BEFORE), "{stderr}");
}

#[tokio::test]
async fn a_receipt_time_the_cli_cannot_read_is_an_error_not_a_current_sync() {
    let (origin, _) = serve(vec![receipt("COMPLETE", true, Some("yesterday"))]).await;
    let output = run(&origin, &["--synced-after", APPLIED, "--wait", "60"]).await;
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(stderr(&output).contains("yesterday"), "{}", stderr(&output));
}

#[tokio::test]
async fn a_wait_ends_on_a_failure_recorded_after_the_time() {
    let failed = receipt("FAILED", false, Some(AFTER));
    let (origin, fake) = serve(vec![receipt("FAILED", false, None), failed.clone()]).await;
    let output = run(
        &origin,
        &[
            "--synced-after",
            APPLIED,
            "--wait",
            "60",
            "--interval",
            "1",
            "--json",
        ],
    )
    .await;
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert_eq!(fake.reads(), 2);
    assert_eq!(printed(&output), failed);
}

#[tokio::test]
async fn with_a_time_an_unqualified_receipt_is_not_reported_as_complete() {
    let (origin, _) = serve(vec![receipt("COMPLETE", false, Some(AFTER))]).await;
    let output = run(&origin, &["--synced-after", APPLIED, "--wait", "1"]).await;
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    for text in [stdout, stderr(&output)] {
        assert!(text.contains("PENDING_AUTHORITY"), "{text}");
        assert!(!text.contains("COMPLETE"), "{text}");
    }
}

#[tokio::test]
async fn without_a_time_a_failure_ends_a_wait_but_not_a_single_read() {
    let failed = receipt("FAILED", false, Some(BEFORE));
    let (origin, _) = serve(vec![failed.clone()]).await;
    let output = run(&origin, &["--json"]).await;
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(printed(&output), failed);
    let output = run(&origin, &["--wait", "60"]).await;
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
}

#[tokio::test]
async fn a_time_without_a_wait_is_refused_before_any_read() {
    let (origin, fake) = serve(vec![receipt("COMPLETE", true, Some(AFTER))]).await;
    let output = run(&origin, &["--synced-after", APPLIED]).await;
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(stderr(&output).contains("--wait"), "{}", stderr(&output));
    assert_eq!(fake.reads(), 0);
}

#[tokio::test]
async fn a_time_that_is_not_rfc_3339_is_refused_before_any_read() {
    let (origin, fake) = serve(vec![receipt("COMPLETE", true, Some(AFTER))]).await;
    for time in [
        "1h",
        "2026-12-29",
        "26-12-29T10:00:00Z",
        "2026-02-30T10:00:00Z",
        "2026-12-29T10:00:00.garbageZ",
        "999999999999999-01-01T00:00:00Z",
    ] {
        let output = run(&origin, &["--synced-after", time, "--wait", "1"]).await;
        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        assert!(stderr(&output).contains("RFC 3339"), "{}", stderr(&output));
    }
    assert_eq!(fake.reads(), 0);
}
