//! `proofline init` against a stubbed MCP endpoint: its exit codes and its
//! installed and not-installed paths. The scoped sign-in case also exercises
//! the device flow and credential file for a host without a keychain.

use std::process::Output;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use axum::response::{IntoResponse as _, Response};
use axum::routing::post;
use serde_json::{Value, json};

const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
const TOKEN: &str = "pld_CLI_INIT_SYNTHETIC_TOKEN";
const INSTALL: &str = "https://github.com/apps/proofline/installations/new";
const GUIDE: &str = include_str!("../src/setup_guide.md");

/// One answer to a `tools/call`: an HTTP failure, or a tool result.
#[derive(Clone)]
enum Answer {
    Http(StatusCode),
    Result(Value),
}

fn status(blockers: &Value) -> Answer {
    Answer::Result(json!({
        "isError": false,
        "content": [],
        "structuredContent": {"ok": true, "data": {"blockers": blockers, "refresh_after_ms": 10}},
    }))
}

fn not_installed() -> Answer {
    status(&json!([{
        "code": "GITHUB_NOT_INSTALLED",
        "action": {"label": "Install the GitHub App", "external_url": INSTALL},
    }]))
}

const PENDING: &str =
    "An approval request is out. Setup moves the moment a GitHub organization owner approves it.";

fn approval_pending() -> Answer {
    status(&json!([{
        "code": "GITHUB_APPROVAL_PENDING",
        "owner": "GITHUB_OWNER",
        "detail": PENDING,
        "action": {"label": "Install the GitHub App", "external_url": INSTALL},
    }]))
}

fn installed() -> Answer {
    status(&json!([{"code": "MODEL_MISSING"}]))
}

/// Serves `answers` in order, repeating the last, and counts the calls.
async fn serve(answers: Vec<Answer>) -> (String, Arc<Mutex<Vec<Value>>>) {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&calls);
    let app = Router::new().route(
        "/mcp",
        post(move |body: axum::Json<Value>| {
            let seen = Arc::clone(&seen);
            let answers = answers.clone();
            async move { answer(&body.0, &seen, &answers) }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (origin, calls)
}

fn answer(body: &Value, seen: &Mutex<Vec<Value>>, answers: &[Answer]) -> Response {
    match body["method"].as_str().unwrap() {
        "initialize" => axum::Json(json!({"jsonrpc": "2.0", "id": 1,
            "result": {"protocolVersion": "2025-11-25"}}))
        .into_response(),
        "notifications/initialized" => StatusCode::ACCEPTED.into_response(),
        "tools/call" => {
            let mut seen = seen.lock().unwrap();
            seen.push(body["params"].clone());
            match &answers[(seen.len() - 1).min(answers.len() - 1)] {
                Answer::Http(status) => status.into_response(),
                Answer::Result(result) => {
                    axum::Json(json!({"jsonrpc": "2.0", "id": 2, "result": result})).into_response()
                }
            }
        }
        method => panic!("unexpected MCP method {method}"),
    }
}

async fn init(origin: &str, args: &[&str]) -> Output {
    let home = tempfile::tempdir().unwrap();
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .args(["--base-url", origin, "--org", ORG, "init", "--no-browser"])
        .args(args)
        .env("PROOFLINE_TOKEN", TOKEN)
        .env("HOME", home.path())
        // An environment token must work without a reachable keychain bus.
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/proofline-test-unavailable-bus",
        )
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env("PATH", "")
        .current_dir(home.path());
    tokio::time::timeout(Duration::from_secs(15), command.kill_on_drop(true).output())
        .await
        .unwrap()
        .unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[tokio::test]
async fn an_installed_organization_gets_the_brief_and_exit_zero() {
    let (origin, calls) = serve(vec![installed()]).await;
    let output = init(&origin, &[]).await;
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let brief = String::from_utf8_lossy(&output.stdout);
    assert_eq!(brief, GUIDE);
    assert!(brief.contains("proofline config plan --file change.yaml --repo REPOSITORY_ID"));
    assert!(brief.contains("proofline config approval APPROVAL_ID"));
    assert!(brief.contains("`--wait SECONDS`"));
    assert!(brief.contains("proofline config propose change.json"));
    assert!(!stderr(&output).contains(INSTALL));
    assert_eq!(
        *calls.lock().unwrap(),
        [json!({"name": "get_setup_status", "arguments": {"organization_id": ORG}})]
    );
}

#[tokio::test]
async fn a_missing_installation_prints_its_link_and_continues_once_recorded() {
    let (origin, calls) = serve(vec![not_installed(), not_installed(), installed()]).await;
    let output = init(&origin, &[]).await;
    let stderr = stderr(&output);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    assert_eq!(String::from_utf8_lossy(&output.stdout), GUIDE);
    // The address stands alone on its line, once, however long the wait.
    assert_eq!(stderr.lines().filter(|line| *line == INSTALL).count(), 1);
    assert_eq!(calls.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn an_installation_not_recorded_in_time_exits_two_without_the_brief() {
    let (origin, _) = serve(vec![not_installed()]).await;
    let output = init(&origin, &["--timeout", "0"]).await;
    let stderr = stderr(&output);
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert!(output.stdout.is_empty());
    assert!(stderr.lines().any(|line| line == INSTALL), "{stderr}");
    assert!(stderr.contains("rerun the same init command"), "{stderr}");
}

#[tokio::test]
async fn a_refused_token_exits_three() {
    let not_authorized = Answer::Result(json!({
        "isError": true,
        "content": [],
        "structuredContent": {"ok": false, "error": {
            "code": "NOT_AUTHORIZED", "message": "setup:write is required", "retryable": false}},
    }));
    for answer in [Answer::Http(StatusCode::UNAUTHORIZED), not_authorized] {
        let (origin, _) = serve(vec![answer]).await;
        let output = init(&origin, &[]).await;
        let stderr = stderr(&output);
        assert_eq!(output.status.code(), Some(3), "{stderr}");
        assert!(output.stdout.is_empty());
        assert!(stderr.contains("proofline setup guide"), "{stderr}");
        assert!(!stderr.contains(TOKEN));
    }
}

#[tokio::test]
async fn an_api_failure_exits_four() {
    let (origin, _) = serve(vec![Answer::Http(StatusCode::SERVICE_UNAVAILABLE)]).await;
    let output = init(&origin, &[]).await;
    assert_eq!(output.status.code(), Some(4), "{}", stderr(&output));
    assert!(output.stdout.is_empty());

    // Nothing listens on a port the listener released.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let closed = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let output = init(&closed, &[]).await;
    assert_eq!(output.status.code(), Some(4), "{}", stderr(&output));
}

/// A scoped signup must leave another team's valid sign-in untouched if the
/// browser returns a credential for the wrong team.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn scoped_init_refuses_another_organization_before_status_or_storage() {
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const OTHER: &str = "0190f3a0-0000-7000-8000-000000000002";
    let challenges = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&challenges);
    let status_calls = Arc::new(AtomicUsize::new(0));
    let calls = Arc::clone(&status_calls);
    let app = Router::new()
        .route(
            "/auth/device/code",
            post(move |body: axum::Json<Value>| {
                seen.lock().unwrap().push(body.0);
                async {
                    axum::Json(json!({
                        "device_code": "fixture", "user_code": "TEST-CODE",
                        "verification_uri": "https://proofline.example/auth/device",
                        "expires_in": 300, "interval": 1
                    }))
                }
            }),
        )
        .route(
            "/auth/device/token",
            post(|| async {
                axum::Json(
                    json!({"access_token": "fixture-returned", "organization_id": OTHER,
                "scope": "setup:write", "expires_in": 300}),
                )
            }),
        )
        .route(
            "/mcp",
            post(move || {
                calls.fetch_add(1, Ordering::SeqCst);
                async { StatusCode::FORBIDDEN }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let home = tempfile::tempdir().unwrap();
    let directory = home.path().join("proofline");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let file = directory.join("credentials.json");
    let stored = json!({(&origin): {
        "token": "fixture-stored", "organization_id": OTHER, "scope": "setup:write",
        "expires_at": proofline_cli::device::now() + 3600
    }})
    .to_string();
    std::fs::write(&file, &stored).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();

    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .args([
            "--base-url",
            &origin,
            "init",
            "--org",
            ORG,
            "--organization",
            "github/Northstar",
            "--no-browser",
        ])
        .env_remove("PROOFLINE_TOKEN")
        .env("XDG_CONFIG_HOME", home.path())
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/proofline-test-unavailable-bus",
        )
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .current_dir(home.path());
    let output = tokio::time::timeout(Duration::from_secs(15), command.kill_on_drop(true).output())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(output.status.code(), Some(3), "{}", stderr(&output));
    let challenges = challenges.lock().unwrap();
    assert_eq!(challenges.len(), 1);
    assert_eq!(challenges[0]["organization"], "github/Northstar");
    assert_eq!(status_calls.load(Ordering::SeqCst), 0);
    assert_eq!(std::fs::read_to_string(file).unwrap(), stored);
}

#[tokio::test]
async fn a_pending_request_names_the_owner_and_continues_once_approved() {
    let (origin, calls) = serve(vec![approval_pending(), approval_pending(), installed()]).await;
    let output = init(&origin, &[]).await;
    let stderr = stderr(&output);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    assert_eq!(String::from_utf8_lossy(&output.stdout), GUIDE);
    assert!(stderr.contains("organization owner to approve"), "{stderr}");
    assert!(
        !stderr.contains("has no GitHub App installation"),
        "{stderr}"
    );
    // The request's address and the server's sentence appear once.
    assert_eq!(stderr.lines().filter(|line| *line == INSTALL).count(), 1);
    assert_eq!(stderr.matches(PENDING).count(), 1, "{stderr}");
    assert_eq!(calls.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn a_pending_request_not_approved_in_time_exits_two_naming_the_owner() {
    let (origin, _) = serve(vec![approval_pending()]).await;
    let output = init(&origin, &["--timeout", "0"]).await;
    let stderr = stderr(&output);
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert!(output.stdout.is_empty());
    assert!(stderr.lines().any(|line| line == INSTALL), "{stderr}");
    assert!(
        stderr.contains("Ask an organization owner to approve it at the address above, then rerun the same init command."),
        "{stderr}"
    );
    assert!(
        !stderr.contains("Install it at the address above"),
        "{stderr}"
    );
}

#[tokio::test]
async fn a_request_made_during_the_wait_turns_the_instruction_to_the_owner() {
    let (origin, _) = serve(vec![not_installed(), approval_pending(), installed()]).await;
    let output = init(&origin, &[]).await;
    let stderr = stderr(&output);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    let missing = stderr
        .find("has no GitHub App installation")
        .expect(&stderr);
    let pending = stderr.find("organization owner to approve").expect(&stderr);
    assert!(missing < pending, "{stderr}");
    // The same address is printed again under the owner's instruction.
    assert_eq!(stderr.lines().filter(|line| *line == INSTALL).count(), 2);
}
