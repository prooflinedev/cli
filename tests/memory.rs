//! `proofline memory` against a loopback API: the reads' routes and queries,
//! JSON and text output, the console handoff of `retire` and `policy`, and the
//! refusals a caller without the Memory private beta or a grant sees.

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::Request;
use axum::http::{StatusCode, header};
use axum::response::IntoResponse as _;
use serde_json::{Value, json};

const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
const REPO: &str = "0190f3a0-0000-7000-8000-0000000000aa";
const TOKEN: &str = "pld_memorysecret";

async fn serve(
    handler: impl Fn(&str) -> (StatusCode, Value) + Send + Sync + 'static,
) -> (String, Arc<Mutex<Vec<(String, String)>>>) {
    let received = Arc::<Mutex<Vec<(String, String)>>>::default();
    let seen = Arc::clone(&received);
    let handler = Arc::new(handler);
    let app = Router::new().fallback(move |request: Request| {
        let seen = Arc::clone(&seen);
        let handler = Arc::clone(&handler);
        async move {
            let path = request.uri().to_string();
            let authorization = request
                .headers()
                .get(header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .to_owned();
            let (status, reply) = handler(&path);
            seen.lock().unwrap().push((path, authorization));
            let content_type = if status.is_success() {
                "application/json"
            } else {
                "application/problem+json"
            };
            (
                status,
                [(header::CONTENT_TYPE, content_type)],
                reply.to_string(),
            )
                .into_response()
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (origin, received)
}

async fn run(origin: &str, args: &[&str]) -> std::process::Output {
    let home = tempfile::tempdir().unwrap();
    tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"))
        .args(["--base-url", origin, "memory"])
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

fn stdout(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn tree() -> Value {
    json!({
        "head_sha": "h1",
        "can_add_policy": true,
        "groups": {
            "policy": [{"path": format!("repos/{REPO}/policy/retries.md"), "name": "retries.md", "scope_name": "acme/api", "bytes": 120}],
            "decisions": [{"path": format!("repos/{REPO}/decisions/pr-7.md"), "name": "pr-7.md", "scope_name": "acme/api", "bytes": 80}],
            "kian_runtime": [],
            "observations": []
        },
        "next_cursor": "c2"
    })
}

fn file(retired: bool, can_retire: bool) -> Value {
    json!({
        "head_sha": "h1",
        "content": "Retry twice.\n",
        "can_promote": false,
        "retired": retired,
        "can_retire": can_retire,
        "history": [{"sha": "c1", "committed_at": "2026-12-01T00:00:00Z"}],
        "history_truncated": false,
        "history_position": null,
        "next_history_cursor": null,
        "change": null
    })
}

#[tokio::test]
async fn list_reads_the_tree_with_its_filters_and_prints_json_off_a_terminal() {
    let (origin, received) = serve(|_| (StatusCode::OK, tree())).await;
    let output = run(&origin, &["list", "--repo", REPO, "--cursor", "c1"]).await;
    assert!(output.status.success(), "{}", stderr(&output));
    let printed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(printed, tree());
    let received = received.lock().unwrap();
    let (path, authorization) = received.last().unwrap();
    assert_eq!(
        path,
        &format!("/v2/orgs/{ORG}/memory/tree?repository_id={REPO}&cursor=c1")
    );
    assert_eq!(authorization, &format!("Bearer {TOKEN}"));
}

#[tokio::test]
async fn policy_lists_the_same_tree_and_names_the_console_page_for_a_new_rule() {
    let (origin, received) = serve(|_| (StatusCode::OK, tree())).await;
    let output = run(&origin, &["policy", "--json"]).await;
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        tree()
    );
    assert!(
        received
            .lock()
            .unwrap()
            .iter()
            .any(|(path, _)| path == &format!("/v2/orgs/{ORG}/memory/tree"))
    );
    // JSON callers get the document alone; the console note is for people.
    assert!(!stderr(&output).contains("/memory"), "{}", stderr(&output));
}

#[tokio::test]
async fn show_reads_one_file_at_a_selected_change() {
    let (origin, received) = serve(|_| (StatusCode::OK, file(false, true))).await;
    let path = format!("repos/{REPO}/policy/retries.md");
    let output = run(&origin, &["show", &path, "--change", "c1", "--json"]).await;
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        file(false, true)
    );
    let received = received.lock().unwrap();
    assert_eq!(
        received.last().unwrap().0,
        format!(
            "/v2/orgs/{ORG}/memory/file?path=repos%2F{REPO}%2Fpolicy%2Fretries.md&change_sha=c1"
        )
    );
}

#[tokio::test]
async fn retire_prints_the_console_page_only_for_a_policy_the_caller_may_retire() {
    let path = format!("repos/{REPO}/policy/retries.md");
    let (origin, _) = serve(|_| (StatusCode::OK, file(false, true))).await;
    let output = run(&origin, &["retire", &path]).await;
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        stdout(&output).trim(),
        format!("{origin}/orgs/by-id/{ORG}/memory/policy/{path}")
    );

    let (origin, _) = serve(|_| (StatusCode::OK, file(false, false))).await;
    let output = run(&origin, &["retire", &path]).await;
    assert!(!output.status.success());
    assert!(stdout(&output).is_empty());
    assert!(
        stderr(&output).contains("administrator of its repository"),
        "{}",
        stderr(&output)
    );

    let (origin, _) = serve(|_| (StatusCode::OK, file(true, false))).await;
    let output = run(&origin, &["retire", &path]).await;
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("already retired"),
        "{}",
        stderr(&output)
    );
}

#[tokio::test]
async fn an_organization_without_the_memory_beta_is_told_so() {
    let (origin, _) = serve(|_| {
        (
            StatusCode::FORBIDDEN,
            json!({
                "type": "https://proofline.sh/problems/private-beta-required",
                "title": "Private beta required",
                "status": 403,
                "code": "private_beta_required",
                "detail": "Memory is in private beta."
            }),
        )
    })
    .await;
    for args in [&["list"][..], &["decisions"], &["show", "org/policy/a.md"]] {
        let output = run(&origin, args).await;
        assert!(!output.status.success(), "{args:?}");
        assert!(stdout(&output).is_empty(), "{args:?}");
        assert!(
            stderr(&output).to_lowercase().contains("private beta"),
            "{args:?}: {}",
            stderr(&output)
        );
    }
}

#[tokio::test]
async fn a_missing_file_and_a_refused_scope_read_as_such() {
    let (origin, _) = serve(|path| {
        if path.contains("/memory/file") {
            (
                StatusCode::NOT_FOUND,
                json!({"title": "Not Found", "status": 404}),
            )
        } else {
            (
                StatusCode::FORBIDDEN,
                json!({"title": "Forbidden", "status": 403}),
            )
        }
    })
    .await;
    let output = run(&origin, &["show", "org/policy/gone.md"]).await;
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("no memory file or revision at `org/policy/gone.md`"),
        "{}",
        stderr(&output)
    );
    let output = run(&origin, &["observations", "--repo", REPO]).await;
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("cannot read this memory scope"),
        "{}",
        stderr(&output)
    );
}
