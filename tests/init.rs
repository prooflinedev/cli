//! `proofline init` against a stubbed MCP endpoint: its exit codes and its
//! installed and not-installed paths. The scoped sign-in case also exercises
//! the device flow and credential file for a host without a keychain.

use std::path::Path;
use std::process::Output;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::Query;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use axum::routing::post;
use serde_json::{Value, json};

const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
const TOKEN: &str = "pld_CLI_INIT_SYNTHETIC_TOKEN";
const INSTALL: &str = "https://github.com/apps/proofline/installations/new";
const GUIDE: &str = include_str!("../src/setup_guide.md");
const APPROVAL: &str = "https://proofline.example/auth/device";
const ENDED: &str = "The browser sign-in that approved this agent has ended; sign in to Proofline in the browser, then reconnect the agent and approve setup:write again.";
const RENEWED: &str = "fixture-renewed";
/// The scopes `proofline init` asks for; a stored sign-in holding them all is reused.
const SETUP_SCOPES: &str =
    "reviews:read findings:read guidance:read reviews:request setup:write org:read org:configure";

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

fn tool_error(code: &str, message: &str, retryable: bool) -> Answer {
    Answer::Result(json!({
        "isError": true,
        "content": [],
        "structuredContent": {"ok": false, "error": {
            "code": code, "message": message, "retryable": retryable}},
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

const SETTINGS: &str = "https://github.com/organizations/acme/settings/installations/7";

/// A connected installation: setup status names its settings address.
fn installed() -> Answer {
    with_data(json!({"blockers": [{"code": "MODEL_MISSING"}],
        "first_pull_request_review_complete": false, "gaps": [],
        "github_installation_settings_url": SETTINGS, "refresh_after_ms": 10}))
}

/// No GitHub blocker and no installation receipt, as the server answers for a
/// GitLab organization, and an older server for any organization.
fn unconfirmed() -> Answer {
    with_data(json!({"blockers": [{"code": "MODEL_MISSING"}], "refresh_after_ms": 10}))
}

fn with_data(data: Value) -> Answer {
    Answer::Result(json!({
        "isError": false,
        "content": [],
        "structuredContent": {"ok": true, "data": data},
    }))
}

struct StatusRead {
    params: Value,
    authorization: String,
}

async fn serve(answers: Vec<Answer>) -> (String, Arc<Mutex<Vec<StatusRead>>>) {
    serve_with(Router::new(), answers).await
}

/// Serves `answers` in order, repeating the last, and records the calls.
async fn serve_with(app: Router, answers: Vec<Answer>) -> (String, Arc<Mutex<Vec<StatusRead>>>) {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&calls);
    let app = app.route(
        "/mcp",
        post(move |headers: HeaderMap, body: axum::Json<Value>| {
            let seen = Arc::clone(&seen);
            let answers = answers.clone();
            async move { answer(&headers, &body.0, &seen, &answers) }
        }),
    );
    (serve_app(app).await, calls)
}

async fn serve_app(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    origin
}

fn answer(
    headers: &HeaderMap,
    body: &Value,
    seen: &Mutex<Vec<StatusRead>>,
    answers: &[Answer],
) -> Response {
    match body["method"].as_str().unwrap() {
        "initialize" => axum::Json(json!({"jsonrpc": "2.0", "id": 1,
            "result": {"protocolVersion": "2025-11-25"}}))
        .into_response(),
        "notifications/initialized" => StatusCode::ACCEPTED.into_response(),
        "tools/call" => {
            let mut seen = seen.lock().unwrap();
            seen.push(StatusRead {
                params: body["params"].clone(),
                authorization: headers[header::AUTHORIZATION].to_str().unwrap().to_owned(),
            });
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
    let mut command = init_command(origin, home.path());
    command
        .args(["--org", ORG])
        .args(args)
        .env("PATH", "")
        .env("PROOFLINE_TOKEN", TOKEN);
    run_init(command).await
}

fn init_command(origin: &str, home: &Path) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
    command.args(["--base-url", origin, "init", "--no-browser"]);
    isolate(&mut command, home);
    command.env(
        "PATH",
        Path::new(env!("CARGO_BIN_EXE_proofline")).parent().unwrap(),
    );
    command
}

/// Keeps a run away from the developer's sign-ins, keychain and update check.
fn isolate(command: &mut tokio::process::Command, home: &Path) {
    command
        .env_remove("PROOFLINE_TOKEN")
        .env_remove("PROOFLINE_ORGANIZATION_ID")
        .env_remove("PROOFLINE_CA_CERT")
        .env_remove("PROOFLINE_CLERK_DISCOVERY")
        .env_remove("PROOFLINE_CLERK_ISSUER")
        .env_remove("PROOFLINE_CLERK_CLIENT_ID")
        .env_remove("CLAUDE_CONFIG_DIR")
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home)
        // An environment token must work without a reachable keychain bus.
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/proofline-test-unavailable-bus",
        )
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env("PATH", "")
        .current_dir(home);
}

async fn run_init(mut command: tokio::process::Command) -> Output {
    tokio::time::timeout(Duration::from_secs(15), command.kill_on_drop(true).output())
        .await
        .unwrap()
        .unwrap()
}

/// The ladder a piped init printed before the pointer, which follows it
/// after one blank line.
fn ladder(output: &Output) -> String {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let ladder = stdout
        .strip_suffix(&format!("\n{GUIDE}"))
        .unwrap_or_else(|| panic!("the pointer does not end the output: {stdout}"));
    assert!(ladder.contains("\nRung 1  First review: "), "{ladder}");
    ladder.to_owned()
}

/// What the ladder runs this test binary as: its path, since the isolated
/// PATH finds no `proofline`.
fn program() -> String {
    std::fs::canonicalize(env!("CARGO_BIN_EXE_proofline"))
        .unwrap()
        .display()
        .to_string()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Run with git available, so the checkout and its remote go through the same
/// lookup as a real init. Only one host and path are linked in this organization.
async fn checkout_init(origin: &str, remote: Option<&str>, flags: &[&str]) -> Output {
    let home = tempfile::tempdir().unwrap();
    if let Some(remote) = remote {
        for args in [&["init", "-q"][..], &["remote", "add", "origin", remote]] {
            let status = std::process::Command::new("git")
                .current_dir(home.path())
                .args(args)
                .status()
                .unwrap();
            assert!(status.success());
        }
    }
    let mut command = init_command(origin, home.path());
    command
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("PROOFLINE_TOKEN", TOKEN)
        .args(["--org", ORG])
        .args(flags);
    let output = run_init(command).await;
    assert!(output.status.success(), "{}", stderr(&output));
    output
}

async fn linked_source(provider: &str, host: &str, name: &str, status: Answer) -> String {
    let expected = json!({"provider":provider, "host":host, "full_name":name});
    let app = Router::new().route(
        &format!("/api/v1/organizations/{ORG}/review-repository-source"),
        axum::routing::get(
            move |headers: HeaderMap, Query(query): Query<Value>| async move {
                assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
                if query == expected {
                    axum::Json(json!({"repository_id":"0190f3a0-0000-7000-8000-000000000002"}))
                        .into_response()
                } else {
                    StatusCode::NOT_FOUND.into_response()
                }
            },
        ),
    );
    serve_with(app, vec![status]).await.0
}

#[tokio::test]
async fn init_names_the_linked_checkout_before_organization_candidates() {
    for (host, remote) in [
        ("github.com", "https://github.com/acme/api.git"),
        ("code.example.org", "git@code.example.org:acme/api.git"),
    ] {
        let origin = linked_source("github", host, "acme/api", installed()).await;
        let output = checkout_init(&origin, Some(remote), &[]).await;
        let text = String::from_utf8(output.stdout).unwrap();
        let scoped = text.find("reviews candidates --search acme/api ").unwrap();
        let all = text.find("reviews candidates   ").unwrap();
        assert!(scoped < all);
        for step in [
            "review --repo acme/api --pr N",
            "config get --explain --repo acme/api",
            "doctor --repo acme/api",
        ] {
            assert!(text.contains(&format!("--org {ORG} {step} ")), "{text}");
        }
        assert!(!text.contains("OWNER/REPO"), "{text}");
    }
}

#[tokio::test]
async fn init_json_keeps_the_gitlab_subgroup_and_merge_request_steps() {
    let status = with_data(
        json!({"gitlab_connection":"CONNECTED", "gaps":[], "code_review":"ON", "blockers":[]}),
    );
    let name = "group/sub/api";
    let origin = linked_source("gitlab", "code.example.org", name, status).await;
    let output = checkout_init(
        &origin,
        Some("ssh://git@code.example.org/group/sub/api.git"),
        &["--json"],
    )
    .await;
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["repository"], name);
    assert_eq!(result["organization_id"], ORG);
    let lines = serde_json::from_value::<Vec<String>>(result["ladder"].clone())
        .unwrap()
        .join("\n");
    assert!(lines.contains("merge request"));
    assert!(!lines.contains("reviews candidates"));
    assert!(lines.contains("config get --explain --repo group/sub/api "));
    assert!(lines.contains("doctor --repo group/sub/api "));
}

/// A reported Slack rung sets Rung 3 even when the sign-in cannot read the
/// connection list, as `setup status` prints it.
#[tokio::test]
async fn rung_three_prints_the_reported_slack_state_without_the_connection_list() {
    for (state, purpose) in [
        (
            "in_progress",
            "Slack: in progress. See where the connection stands",
        ),
        (
            "attention_required",
            "Slack: needs attention. See the reason",
        ),
    ] {
        let (origin, _) = serve(vec![with_data(json!({"blockers": [],
            "first_pull_request_review_complete": true, "gaps": [],
            "github_installation_settings_url": SETTINGS, "refresh_after_ms": 10,
            "rungs": [{"rung": 3, "step": "slack", "state": state}]}))])
        .await;
        let output = init(&origin, &[]).await;
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        let ladder = ladder(&output);
        // PROOFLINE_TOKEN lacks org:read, so init reads no connection list.
        assert!(ladder.contains("login --add-scope org:read"), "{ladder}");
        let rung = ladder
            .lines()
            .find(|line| line.starts_with("  Rung 3  "))
            .expect("the ladder includes the Slack rung");
        assert!(
            flat(rung).ends_with(&format!("connections list --kind messages {purpose}")),
            "{rung}"
        );
    }
}

const SLACK_UNKNOWN: &str = "see whether Slack is connected. Connecting requires admission to the Slack private beta. https://proofline.sh/help/connect-slack/";

/// Setup status for an installed organization, with Rung 3 in `slack` when
/// the server reports it.
fn slack_status(slack: Option<&str>) -> Answer {
    let mut data = json!({"blockers": [], "first_pull_request_review_complete": true,
        "gaps": [], "github_installation_settings_url": SETTINGS, "refresh_after_ms": 10});
    if let Some(state) = slack {
        data["rungs"] = json!([{"rung": 3, "step": "slack", "state": state}]);
    }
    with_data(data)
}

/// Serves setup status and the organization's connection list, answering
/// the list with `list`, and records each list read's Authorization header.
async fn serve_connections(
    status: Answer,
    list: Result<Value, StatusCode>,
) -> (String, Arc<Mutex<Vec<String>>>) {
    let reads = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&reads);
    let app = Router::new().route(
        &format!("/v2/orgs/{ORG}/connections"),
        axum::routing::get(move |headers: HeaderMap| {
            seen.lock()
                .unwrap()
                .push(headers[header::AUTHORIZATION].to_str().unwrap().to_owned());
            let list = list.clone();
            async move {
                match list {
                    Ok(document) => axum::Json(document).into_response(),
                    Err(status) => status.into_response(),
                }
            }
        }),
    );
    let (origin, _) = serve_with(app, vec![status]).await;
    (origin, reads)
}

/// A connection list with a connected Slack installation.
fn slack_connected() -> Value {
    json!({"items": [{"group": "messages", "provider": "SLACK", "state": "connected"}]})
}

/// Run init with a stored setup sign-in holding org:read and a Clerk API
/// sign-in for the same organization beside it, and return its exit code
/// and Rung 3 from the text or JSON ladder.
#[cfg(target_os = "linux")]
async fn stored_rung_three(origin: &str, json: bool) -> (Option<i32>, String) {
    let home = tempfile::tempdir().unwrap();
    let (file, _) = store_sign_in(home.path(), origin, ORG);
    let mut records: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    records[format!("{origin}#clerk-api")] = json!({
        "token": "fixture-clerk-api", "organization_id": ORG, "scope": null,
        "expires_at": proofline_cli::device::now() + 3600
    });
    std::fs::write(&file, records.to_string()).unwrap();
    let mut command = init_command(origin, home.path());
    if json {
        command.arg("--json");
    }
    let output = run_init(command).await;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let lines: Vec<String> = if json {
        let report: Value = serde_json::from_str(stdout.trim()).unwrap();
        serde_json::from_value(report["ladder"].clone()).unwrap()
    } else {
        ladder(&output).lines().map(ToOwned::to_owned).collect()
    };
    let rung = lines
        .iter()
        .find(|line| line.trim_start().starts_with("Rung 3  "))
        .unwrap_or_else(|| panic!("no Slack rung: {stdout} {}", stderr(&output)));
    (output.status.code(), flat(rung))
}

/// A reported Slack rung decides Rung 3 in the text and JSON ladders, so a
/// sign-in that could read the connection list sends no request for it.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_reported_slack_rung_sends_no_connection_list_read() {
    for (state, purpose) in [
        (
            "not_started",
            "Slack: not connected. Connecting requires admission to the Slack private beta. https://proofline.sh/help/connect-slack/",
        ),
        (
            "in_progress",
            "Slack: in progress. See where the connection stands",
        ),
        (
            "attention_required",
            "Slack: needs attention. See the reason",
        ),
        ("complete", "Slack: connected. See the workspace"),
    ] {
        let (origin, reads) =
            serve_connections(slack_status(Some(state)), Ok(slack_connected())).await;
        for json in [false, true] {
            let (code, rung) = stored_rung_three(&origin, json).await;
            assert_eq!(code, Some(0), "{state}");
            assert!(
                rung.ends_with(&format!("connections list --kind messages {purpose}")),
                "{state}: {rung}"
            );
        }
        assert!(reads.lock().unwrap().is_empty(), "{state}");
    }
}

/// The service can omit all rungs or just Slack. Either way, init reads
/// the connection list once with the setup sign-in.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_older_service_reads_slack_once_with_the_setup_sign_in() {
    let settings_only = with_data(
        json!({"blockers": [], "first_pull_request_review_complete": false,
        "gaps": [], "github_installation_settings_url": SETTINGS, "refresh_after_ms": 10,
        "rungs": [{"rung": 2, "step": "settings_file", "state": "complete"}]}),
    );
    for status in [slack_status(None), settings_only] {
        let (origin, reads) = serve_connections(status, Ok(slack_connected())).await;
        let (code, rung) = stored_rung_three(&origin, false).await;
        assert_eq!(code, Some(0));
        assert!(
            rung.ends_with("Slack: connected. See the workspace"),
            "{rung}"
        );
        assert_eq!(*reads.lock().unwrap(), ["Bearer fixture-stored"]);
    }
}

/// A failed connection list read leaves Rung 3 without a state.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_failed_slack_read_keeps_the_unknown_state() {
    let (origin, reads) =
        serve_connections(slack_status(None), Err(StatusCode::INTERNAL_SERVER_ERROR)).await;
    let (code, rung) = stored_rung_three(&origin, false).await;
    assert_eq!(code, Some(0));
    assert!(rung.ends_with(SLACK_UNKNOWN), "{rung}");
    assert_eq!(reads.lock().unwrap().len(), 1);
}

/// A sign-in without org:read sends no connection list read and keeps the
/// unknown state.
#[tokio::test]
async fn a_sign_in_without_read_scope_sends_no_slack_read() {
    let (origin, reads) = serve_connections(slack_status(None), Ok(slack_connected())).await;
    let output = init(&origin, &[]).await;
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let ladder = ladder(&output);
    let rung = ladder
        .lines()
        .find(|line| line.starts_with("  Rung 3  "))
        .expect("the ladder includes the Slack rung");
    assert!(flat(rung).ends_with(SLACK_UNKNOWN), "{rung}");
    assert!(reads.lock().unwrap().is_empty());
}

/// Setup status whose Rung 2 is in `state` and names `repository` as the one
/// whose settings file needs attention.
fn settings_rung(mut data: Value, state: &str, repository: &str) -> Answer {
    data["rungs"] = json!([{"rung": 2, "step": "settings_file", "state": state,
        "attention_repository": {"full_name": repository}}]);
    with_data(data)
}

/// Output with each run of whitespace collapsed, as the ladder pads its
/// commands into a column.
fn flat(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The brief with Rung 2 naming `affected` and every other step `checkout`.
fn brief_for(affected: &str, checkout: &str, note: &str) -> String {
    GUIDE
        .split_inclusive('\n')
        .map(|line| {
            if line.starts_with("- **Rung 2,") {
                format!(
                    "{}{note}\n",
                    line.replace("OWNER/REPO", affected).trim_end()
                )
            } else {
                line.replace("OWNER/REPO", checkout)
            }
        })
        .collect()
}

#[tokio::test]
async fn rung_two_names_the_repository_whose_settings_file_needs_attention() {
    assert_eq!(GUIDE.matches("\n- **Rung 2,").count(), 1);
    let github = json!({"blockers": [], "gaps": [], "first_pull_request_review_complete": false,
        "github_installation_settings_url": SETTINGS});
    let gitlab =
        json!({"gitlab_connection":"CONNECTED", "gaps":[], "code_review":"ON", "blockers":[]});
    // A checkout of one repository while another's file needs attention, on
    // Enterprise Server and in a GitLab subgroup.
    for (provider, remote, checkout, affected, data) in [
        (
            "github",
            "git@code.example.org:acme/web.git",
            "acme/web",
            "acme/api",
            &github,
        ),
        (
            "gitlab",
            "ssh://git@code.example.org/group/sub/web.git",
            "group/sub/web",
            "group/sub/api",
            &gitlab,
        ),
    ] {
        let status = || settings_rung(data.clone(), "attention_required", affected);
        let origin = linked_source(provider, "code.example.org", checkout, status()).await;
        let output = checkout_init(&origin, Some(remote), &["--brief"]).await;
        let text = String::from_utf8(output.stdout).unwrap();
        let note = format!(
            " This checkout is {checkout}: run `doctor --repo {affected}` in a checkout of {affected}, not here."
        );
        let ladder = text
            .strip_suffix(&format!("\n{}", brief_for(affected, checkout, &note)))
            .unwrap_or_else(|| panic!("the brief does not end the output: {text}"));
        let ladder = flat(ladder);
        assert!(
            ladder.contains(&format!(
                "Rung 2 Repository YAML: needs attention in {affected}. "
            )),
            "{ladder}"
        );
        let doctor = format!(
            "--org {ORG} doctor --repo {affected} run in a checkout of {affected}, not this checkout of {checkout}, to validate the local draft"
        );
        for step in [
            format!("--org {ORG} config get --explain --repo {affected} "),
            doctor,
        ] {
            assert!(ladder.contains(&step), "{ladder}");
        }
        // Rung 1 keeps the checkout where it names a repository; GitLab's
        // step names none.
        if provider == "github" {
            let first_review = format!("--org {ORG} review --repo {checkout} --pr N ");
            assert!(ladder.contains(&first_review), "{ladder}");
        }
        assert!(!ladder.contains("OWNER/REPO"), "{ladder}");

        let origin = linked_source(provider, "code.example.org", checkout, status()).await;
        let output = checkout_init(&origin, Some(remote), &["--json"]).await;
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["repository"], checkout);
        let lines = result["ladder"].to_string();
        assert!(
            lines.contains(&format!("doctor --repo {affected} ")),
            "{lines}"
        );
        assert!(
            !lines.contains(&format!("doctor --repo {checkout} ")),
            "{lines}"
        );
    }

    let remote = Some("git@code.example.org:acme/api.git");
    let plain = "run in that repository's checkout to validate the local draft";
    // The checkout is the affected repository, or a finished rung still
    // carries a name: every example keeps the checkout and nothing is added.
    for (state, affected) in [("attention_required", "acme/api"), ("complete", "acme/web")] {
        let status = settings_rung(github.clone(), state, affected);
        let origin = linked_source("github", "code.example.org", "acme/api", status).await;
        let text = String::from_utf8(checkout_init(&origin, remote, &[]).await.stdout).unwrap();
        assert!(text.ends_with(&format!("\n{}", GUIDE.replace("OWNER/REPO", "acme/api"))));
        let text = flat(&text);
        assert!(
            text.contains(&format!("doctor --repo acme/api {plain}")),
            "{text}"
        );
        assert!(!text.contains("acme/web"), "{text}");
    }
    // No linked checkout: Rung 2 alone names the affected repository.
    let status = settings_rung(github.clone(), "attention_required", "acme/api");
    let origin = linked_source("github", "code.example.org", "acme/api", status).await;
    let text = String::from_utf8(checkout_init(&origin, None, &[]).await.stdout).unwrap();
    let ladder = text
        .strip_suffix(&format!("\n{}", brief_for("acme/api", "OWNER/REPO", "")))
        .unwrap_or_else(|| panic!("the brief does not end the output: {text}"));
    let ladder = flat(ladder);
    assert!(
        ladder.contains(&format!("doctor --repo acme/api {plain}")),
        "{ladder}"
    );
    assert!(
        ladder.contains("review --repo OWNER/REPO --pr N"),
        "{ladder}"
    );
    // An older server reports no rungs: the checkout fills every example.
    let origin = linked_source("github", "code.example.org", "acme/api", with_data(github)).await;
    let text = String::from_utf8(checkout_init(&origin, remote, &[]).await.stdout).unwrap();
    assert!(text.ends_with(&format!("\n{}", GUIDE.replace("OWNER/REPO", "acme/api"))));
    assert!(
        flat(&text).contains(&format!("doctor --repo acme/api {plain}")),
        "{text}"
    );
}

#[tokio::test]
async fn init_preserves_the_generic_ladder_for_an_unlinked_remote() {
    let origin = linked_source("github", "code.example.org", "acme/api", installed()).await;
    let outside = checkout_init(&origin, None, &[]).await;
    let remote = Some("https://github.com/acme/api.git");
    let unlinked = checkout_init(&origin, remote, &[]).await;
    assert_eq!(unlinked.stdout, outside.stdout);
    assert!(ladder(&outside).contains("review --repo OWNER/REPO --pr N"));
    let output = checkout_init(&origin, remote, &["--json"]).await;
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(result["repository"].is_null());
    assert!(!result.to_string().contains("acme/api"));
}

#[tokio::test]
async fn setup_guide_prints_the_same_brief_without_sign_in() {
    let home = tempfile::tempdir().unwrap();
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
    isolate(&mut command, home.path());
    command.args(["--base-url", "http://127.0.0.1:1", "setup", "guide"]);
    let output = run_init(command).await;
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(output.stdout, GUIDE.as_bytes());
}

#[test]
fn setup_guide_distinguishes_gitlab_reads_from_draft_validation() {
    for required in [
        "proofline login --add-scope org:read --add-scope org:configure",
        "proofline config get --repo group/subgroup/name --explain",
        "`setup:write` or `org:configure`",
        "override pages can be empty",
        "`validate_repo_config` | `proofline doctor --repo",
        "GitLab Developer or higher",
    ] {
        assert!(
            GUIDE.contains(required),
            "missing in setup_guide.md: {required}"
        );
    }
}

#[test]
fn setup_guide_orders_cloud_setup_by_provider_and_preserves_rung_1_stop() {
    let mut remaining = GUIDE;
    for step in [
        "proofline connect aws --installer",
        "proofline connect aws --wait",
        "integration.aws.verify",
        "CONNECTED",
        "proofline env bind ENVIRONMENT_ID --connection ID:REGION",
        "proofline env create --name NAME --connection ID:REGION",
        "proofline env list",
        "`proofline env create --name NAME --repo OWNER/REPO`",
        "proofline env list",
    ] {
        remaining = remaining
            .split_once(step)
            .unwrap_or_else(|| panic!("missing or out of order: {step}"))
            .1;
    }
    assert!(!remaining.contains("--connection"));
    for provider in ["gcp", "azure"] {
        let proposal = format!("proofline connect {provider} --environment-id ENVIRONMENT_ID");
        let (before, arguments) = remaining
            .split_once(&proposal)
            .unwrap_or_else(|| panic!("missing after environment readback: {proposal}"));
        assert!(before.contains(&format!("proofline connect {provider} --installer")));
        assert!(arguments.split('`').next().unwrap().ends_with(" --wait"));
        assert!(arguments.contains(&format!(
            "proofline connect verify CONNECTION_ID --provider {provider}"
        )));
    }
    assert!(GUIDE.contains("Brief version 11"));
    for required in [
        "Stop when the ladder says `Rung 1  First review: done.`",
        "aws sts get-caller-identity",
        "gcloud config get-value project",
        "az account show",
        "explicit user confirmation",
        "proofline env status ENVIRONMENT_ID --wait",
        "`list_environments`",
        "`get_environment_sync_status`",
        "qualified `COMPLETE`",
        "qualified_for_authority: true",
    ] {
        assert!(
            GUIDE.contains(required),
            "missing in setup_guide.md: {required}"
        );
    }
}

#[tokio::test]
async fn an_installed_organization_gets_the_brief_and_exit_zero() {
    let (origin, calls) = serve(vec![installed()]).await;
    let output = init(&origin, &[]).await;
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let ladder = ladder(&output);
    // A piped run runs this binary by its full path, since PATH finds none.
    let program = program();
    let prefix = format!("{program} --base-url {origin} --org {ORG} ");
    assert!(
        ladder.starts_with(&format!(
            "Signed in to Proofline organization {ORG}.\n\
             The GitHub App is installed.\n\
             \n\
             Rung 0  Sign-in: done. `proofline` on PATH is not this CLI; run later commands as {program}.\n\
             Rung 1  First review: not done.\n"
        )),
        "{ladder}"
    );
    for command in [
        format!("  {prefix}reviews candidates "),
        format!("  {prefix}review --repo OWNER/REPO --pr N "),
        format!(
            "PROOFLINE_TOKEN takes precedence over a stored sign-in. If it lacks org:read, replace it or unset it before signing in.\n          {prefix}login --add-scope org:read --no-browser "
        ),
        format!(
            "org:read in the browser\n  Rung 2  Repository YAML\n          {prefix}config get "
        ),
        format!("          {prefix}config get --explain --repo OWNER/REPO "),
        format!("          {prefix}doctor --repo OWNER/REPO "),
        format!("  Rung 3  {prefix}connections list "),
        format!("  Rung 4  {prefix}connections list "),
    ] {
        assert!(ladder.contains(&command), "{command}\n{ladder}");
    }
    let slack_rung = ladder
        .lines()
        .find(|line| line.starts_with("  Rung 3  "))
        .expect("the ladder includes the Slack rung");
    assert!(
        slack_rung.ends_with(
            "Connecting requires admission to the Slack private beta. https://proofline.sh/help/connect-slack/"
        ),
        "{slack_rung}"
    );
    assert!(ladder.contains("use the repository and pull request number from the list"));
    // The pointer names each hosted tool beside its command and restates no
    // setting, schema or exit-code rule of its own.
    let printed = String::from_utf8_lossy(&output.stdout);
    for tool in [
        "`get_setup_status` | `proofline setup status --json`",
        "`get_config` | `proofline config get --explain`",
        "`plan_config` | `proofline config plan --file change.yaml`",
        "`apply_config`",
        "`proofline config apply --file change.yaml --revision REVISION --idempotency-key UUID`",
        "`list_operations` | `proofline config operations`",
        "`get_config_schema` | `proofline config schema`",
        "`proofline config schema KEY --json`",
        "`list_config_overrides` | `proofline config overrides [KEY]`",
        "`next_cursor` as `cursor`",
        "even after an empty page",
        "until `next_cursor` is `null`",
        "`describe_operation` | `proofline config describe OPERATION --param NAME=VALUE`",
    ] {
        assert!(printed.contains(tool), "{tool}");
    }
    assert!(GUIDE.lines().count() < 60);
    assert!(!stderr(&output).contains(INSTALL));
    let calls = calls.lock().unwrap();
    let [read] = calls.as_slice() else {
        panic!("expected exactly one setup status read");
    };
    assert_eq!(
        read.params,
        json!({"name": "get_setup_status", "arguments": {"organization_id": ORG}})
    );
    assert_eq!(read.authorization, format!("Bearer {TOKEN}"));
}

#[tokio::test]
async fn the_brief_reports_the_tokens_resolved_organization() {
    for args in [&[][..], &["--brief"][..]] {
        let listed = with_data(json!({"organizations": [{"organization_id": ORG}]}));
        let status = with_data(json!({
            "blockers": [],
            "gaps": [],
            "github_installation_settings_url": SETTINGS,
        }));
        let (origin, calls) = serve(vec![listed, status]).await;
        let home = tempfile::tempdir().unwrap();
        let mut command = init_command(&origin, home.path());
        command.args(args).env("PROOFLINE_TOKEN", TOKEN);
        let output = run_init(command).await;
        let receipt = stderr(&output);
        let brief = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.code(), Some(0), "{receipt}");
        assert!(!receipt.contains(TOKEN));
        assert!(!brief.contains(TOKEN));
        ladder(&output);
        let organization = receipt
            .lines()
            .find_map(|line| {
                line.strip_prefix("Signed in to Proofline organization ")?
                    .strip_suffix('.')
            })
            .unwrap_or_else(|| panic!("missing organization receipt for {args:?}: {receipt}"));
        assert_eq!(organization, ORG);

        let mut follow_up = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
        isolate(&mut follow_up, home.path());
        follow_up
            .args([
                "--base-url",
                &origin,
                "--org",
                organization,
                "setup",
                "status",
            ])
            .env("PROOFLINE_TOKEN", TOKEN);
        let output = run_init(follow_up).await;
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            "Setup has no gaps.\n"
        );

        let calls = calls.lock().unwrap();
        let [lookup, init_status, follow_up_status] = calls.as_slice() else {
            panic!("expected an organization lookup and two setup status reads");
        };
        assert_eq!(
            lookup.params,
            json!({"name": "list_organizations", "arguments": {}})
        );
        for read in [init_status, follow_up_status] {
            assert_eq!(
                read.params,
                json!({"name": "get_setup_status", "arguments": {"organization_id": ORG}})
            );
        }
    }
}

#[tokio::test]
async fn a_token_with_several_organizations_needs_a_selection() {
    let listed = with_data(json!({"organizations": [
        {"organization_id": ORG},
        {"organization_id": "0190f3a0-0000-7000-8000-000000000002"},
    ]}));
    let (origin, calls) = serve(vec![listed]).await;
    let home = tempfile::tempdir().unwrap();
    let mut command = init_command(&origin, home.path());
    command.args(["--brief"]).env("PROOFLINE_TOKEN", TOKEN);
    let output = run_init(command).await;
    let stderr = stderr(&output);
    assert_eq!(output.status.code(), Some(3), "{stderr}");
    assert!(output.stdout.is_empty());
    assert!(
        stderr.contains("does not name a single organization"),
        "{stderr}"
    );
    assert!(!stderr.contains("Signed in to Proofline organization"));
    assert!(!stderr.contains(TOKEN));
    let calls = calls.lock().unwrap();
    let [lookup] = calls.as_slice() else {
        panic!("expected only an organization lookup");
    };
    assert_eq!(lookup.params["name"], "list_organizations");
}

/// Runs init under `script`, so its standard output is a terminal, and
/// returns the exit code and what the terminal showed.
#[cfg(target_os = "linux")]
async fn init_in_terminal(origin: &str, flags: &str) -> (Option<i32>, String) {
    let home = tempfile::tempdir().unwrap();
    let line = format!(
        "'{}' --base-url '{origin}' init --no-browser --org {ORG} {flags}",
        env!("CARGO_BIN_EXE_proofline")
    );
    let mut command = tokio::process::Command::new("/usr/bin/script");
    command.args(["--quiet", "--return", "--command", &line, "/dev/null"]);
    isolate(&mut command, home.path());
    command
        .env("PROOFLINE_TOKEN", TOKEN)
        .env("SHELL", "/bin/sh");
    let output = run_init(command).await;
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).replace("\r\n", "\n"),
    )
}

#[tokio::test]
async fn recorded_first_reviews_show_their_status_without_requesting_another() {
    let review = "0190f3a0-0000-7000-8000-000000000002";
    for (record, expected) in [
        (
            json!({"blockers": [{
                "code": "FIRST_REVIEW_RUNNING", "detail": "Proofline is reviewing acme/api #7."
            }]}),
            "Proofline is reviewing acme/api #7.".to_owned(),
        ),
        (
            json!({"stopped_first_review": {"review_id": review, "outcome": "FAILED"}}),
            format!("findings --review {review}"),
        ),
        (
            json!({"first_pull_request_review_complete": true}),
            "Rung 1  First review: done. Setup can stop here.".to_owned(),
        ),
    ] {
        let mut data = json!({
            "blockers": [], "gaps": [], "github_installation_settings_url": SETTINGS,
            "first_review_closed_only": true,
            "console_url": "https://console.example/orgs/github/acme",
        });
        data.as_object_mut()
            .unwrap()
            .extend(record.as_object().unwrap().clone());
        let (origin, calls) = serve(vec![with_data(data)]).await;
        let output = init(&origin, &[]).await;
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        let shown = ladder(&output);
        assert!(shown.contains(&expected), "{shown}");
        for guidance in [
            "reviews candidates",
            "setup candidates",
            "review --repo",
            "step=review",
        ] {
            assert!(!shown.contains(guidance), "{shown}");
        }
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].params["name"], "get_setup_status");
    }
}

#[tokio::test]
async fn a_closed_only_first_review_points_to_the_browser_step() {
    let (origin, calls) = serve(vec![with_data(json!({
        "blockers": [], "gaps": [], "github_installation_settings_url": SETTINGS,
        "first_review_closed_only": true,
        "console_url": "https://console.example/orgs/github/acme",
        "first_review_candidates": [],
    }))])
    .await;
    let output = init(&origin, &[]).await;
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let shown = ladder(&output);
    assert!(
        shown.contains(&format!(
            "a recently closed one and asks you to confirm its review:\n    https://console.example/orgs/by-id/{ORG}/setup?step=review\n"
        )),
        "{shown}"
    );
    for command in ["reviews candidates", "review --repo"] {
        assert!(!shown.contains(command), "{shown}");
    }
    assert!(shown.contains(" setup status "), "{shown}");
    // The terminal reads setup status alone; the browser previews the pull request.
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].params["name"], "get_setup_status");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_terminal_gets_the_ladder_and_brief_adds_the_pointer() {
    let (origin, _) = serve(vec![with_data(json!({
        "blockers": [], "gaps": [{
            "code": "NO_REPOSITORY_ACCESS",
            "scope": {"kind": "organization"},
            "sentence": "Add a repository in the installation settings at github_repository_access_url.",
            "command": "proofline setup status --json"
        }],
        "github_installation_settings_url": SETTINGS,
        "github_repository_access_url": SETTINGS
    }))])
    .await;
    let (code, shown) = init_in_terminal(&origin, "").await;
    assert_eq!(code, Some(0), "{shown}");
    // The test service is a non-default origin given only on the command
    // line, so each copied command names it and the organization.
    let program = program();
    let target = format!("{program} --base-url {origin} --org {ORG} ");
    let ladder = format!(
        "Signed in to Proofline organization {ORG}.\n\
         The GitHub App is installed.\n\
         \n\
         Rung 0  Sign-in: done. `proofline` on PATH is not this CLI; run later commands as {program}.\n\
         Rung 1  First review: not done.\n  \
         Setup gaps:\n    \
         Organization  Add a repository in the installation settings at {SETTINGS}.  {target}setup status --json\n"
    );
    assert!(shown.contains(&ladder), "{shown}");
    for command in [
        format!("{target}setup status "),
        format!(
            "Rungs 2 to 4 need org:read. PROOFLINE_TOKEN takes precedence over a stored sign-in. If it lacks org:read, replace it or unset it before signing in.\n          {target}login --add-scope org:read --no-browser "
        ),
        format!("Rung 2  Repository YAML\n          {target}config get --explain "),
        format!("{target}config get --explain --repo OWNER/REPO "),
    ] {
        assert!(shown.contains(&format!("  {command}")), "{shown}");
    }
    let validation_command = format!("{target}doctor --repo OWNER/REPO ");
    let validation = shown
        .lines()
        .find(|line| line.trim_start().starts_with(&validation_command))
        .expect("the ladder names the repository in the validation command");
    assert!(validation.contains("that repository's checkout"), "{shown}");
    assert!(validation.contains("current write access"), "{shown}");
    for command in ["reviews candidates", "setup candidates", "review --repo"] {
        assert!(!shown.contains(command), "{shown}");
    }
    assert!(
        shown.contains("`proofline setup guide` prints the pointer"),
        "{shown}"
    );
    assert!(!shown.contains(TOKEN), "{shown}");
    assert!(!shown.contains("Brief version"), "{shown}");

    let (code, shown) = init_in_terminal(&origin, "--brief").await;
    assert_eq!(code, Some(0), "{shown}");
    assert!(
        shown.contains(&format!("Signed in to Proofline organization {ORG}.\n")),
        "{shown}"
    );
    assert!(shown.contains(&GUIDE.replace("\r\n", "\n")), "{shown}");
}

/// The unconfirmed-installation line, whose status command reads the
/// signed-in organization on the same service with this binary.
fn unconfirmed_line(origin: &str) -> String {
    format!(
        "Setup status neither records a GitHub App installation nor asks for one, as for an organization whose code is on another provider. `{} --base-url {origin} --org {ORG} setup status` lists what setup needs.",
        program()
    )
}

#[tokio::test]
async fn an_organization_without_a_github_receipt_gets_the_brief_without_an_install_claim() {
    let (origin, calls) = serve(vec![unconfirmed()]).await;
    let output = init(&origin, &[]).await;
    let stderr = stderr(&output);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    ladder(&output);
    assert!(
        stderr.contains(&format!(
            "{} The setup brief follows.",
            unconfirmed_line(&origin)
        )),
        "{stderr}"
    );
    for claim in ["is installed", "Install", "Waiting", "github.com"] {
        assert!(!stderr.contains(claim), "{stderr}");
    }
    // Waiting cannot change an answer that names no GitHub step.
    assert_eq!(calls.lock().unwrap().len(), 1);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_terminal_summary_without_a_github_receipt_claims_no_installation() {
    let (origin, _) = serve(vec![unconfirmed()]).await;
    let (code, shown) = init_in_terminal(&origin, "").await;
    assert_eq!(code, Some(0), "{shown}");
    assert!(
        shown.contains(&format!(
            "Signed in to Proofline organization {ORG}.\n{}\n",
            unconfirmed_line(&origin)
        )),
        "{shown}"
    );
    for claim in ["is installed", "Install", "Waiting"] {
        assert!(!shown.contains(claim), "{shown}");
    }
}

#[tokio::test]
async fn a_missing_installation_prints_its_link_and_continues_once_recorded() {
    let (origin, calls) = serve(vec![not_installed(), not_installed(), installed()]).await;
    let output = init(&origin, &[]).await;
    let stderr = stderr(&output);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    ladder(&output);
    // The address stands alone on its line, once, however long the wait.
    assert_eq!(stderr.lines().filter(|line| *line == INSTALL).count(), 1);
    assert_eq!(calls.lock().unwrap().len(), 3);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn headless_init_prints_its_sign_in_and_install_addresses() {
    use std::os::unix::fs::PermissionsExt as _;

    let challenges = Arc::new(Mutex::new(Vec::new()));
    let (origin, calls) = serve_with(
        device_routes(ORG, &challenges),
        vec![not_installed(), installed()],
    )
    .await;
    let home = tempfile::tempdir().unwrap();
    let browser = home.path().join("lynx");
    std::fs::write(
        &browser,
        "#!/bin/sh\nprintf '%s\\n' \"$1\" >> opened-addresses\n",
    )
    .unwrap();
    std::fs::set_permissions(&browser, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
    isolate(&mut command, home.path());
    command
        .args(["--base-url", &origin, "init"])
        .env("BROWSER", &browser)
        .env("SSH_CONNECTION", "remote")
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("WSL_INTEROP");

    let output = run_init(command).await;
    let shown = stderr(&output);
    assert_eq!(output.status.code(), Some(0), "{shown}");
    ladder(&output);
    assert!(shown.lines().any(|line| line == APPROVAL), "{shown}");
    assert!(shown.lines().any(|line| line == INSTALL), "{shown}");
    assert_eq!(challenges.lock().unwrap().len(), 1);
    assert_eq!(calls.lock().unwrap().len(), 2);
    let launched = home.path().join("opened-addresses");
    assert!(
        !launched.exists(),
        "{:?}",
        std::fs::read_to_string(launched)
    );
}

#[tokio::test]
async fn an_installation_not_recorded_in_time_exits_two_without_the_brief() {
    let (origin, calls) = serve(vec![not_installed()]).await;
    let output = init(&origin, &["--timeout", "0"]).await;
    let stderr = stderr(&output);
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert!(output.stdout.is_empty());
    assert_eq!(calls.lock().unwrap().len(), 1);
    assert!(stderr.lines().any(|line| line == INSTALL), "{stderr}");
    assert!(stderr.contains("rerun the same init command"), "{stderr}");
}

/// Setup status that asks for the App but names no install address.
fn not_installed_without_address() -> Answer {
    status(&json!([{"code": "GITHUB_NOT_INSTALLED"}]))
}

/// Without an install address, the waiting and timeout lines name a setup
/// command for the signed-in organization on the same service, run by this
/// binary although PATH finds another `proofline`, and keep a bundle given
/// on the command line. A bundle the environment selects stays there.
#[cfg(unix)]
#[tokio::test]
async fn an_addressless_install_names_setup_for_this_organization_service_and_binary() {
    use std::os::unix::fs::PermissionsExt as _;

    let home = tempfile::tempdir().unwrap();
    let other = home.path().join("other bin");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("proofline"), "#!/bin/sh\nexit 9\n").unwrap();
    std::fs::set_permissions(
        other.join("proofline"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let directory = home.path().join("corp certs");
    std::fs::create_dir_all(&directory).unwrap();
    let bundle = directory.join("it's root.pem");
    std::fs::copy(
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ca-cert.pem"),
        &bundle,
    )
    .unwrap();
    let bundle = std::fs::canonicalize(bundle).unwrap();
    let quoted = format!("'{}'", bundle.display().to_string().replace('\'', r"'\''"));

    let run = |origin: &str, explicit: bool| {
        let mut command = init_command(origin, home.path());
        command
            .args(["--org", ORG, "--timeout", "0"])
            .env("PATH", &other)
            .env("PROOFLINE_TOKEN", TOKEN);
        if explicit {
            command.arg("--ca-cert").arg(&bundle);
        } else {
            command.env("PROOFLINE_CA_CERT", &bundle);
        }
        run_init(command)
    };

    let (origin, _) = serve(vec![not_installed_without_address()]).await;
    let output = run(&origin, true).await;
    let shown = stderr(&output);
    assert_eq!(output.status.code(), Some(2), "{shown}");
    assert!(output.stdout.is_empty());
    let setup = format!(
        "{} --base-url {origin} --org {ORG} --ca-cert {quoted} setup",
        program()
    );
    assert!(
        shown.contains(&format!(
            "setup status names no install address. Run `{setup}` to open installation."
        )),
        "{shown}"
    );
    assert!(
        shown.contains(&format!(
            "Run `{setup}` to install it, then rerun the same init command."
        )),
        "{shown}"
    );
    assert!(!shown.contains("`proofline setup"), "{shown}");
    assert!(!shown.contains(TOKEN) && !shown.contains("BEGIN CERTIFICATE"));

    let (origin, _) = serve(vec![not_installed_without_address()]).await;
    let output = run(&origin, false).await;
    let shown = stderr(&output);
    assert_eq!(output.status.code(), Some(2), "{shown}");
    let setup = format!("{} --base-url {origin} --org {ORG} setup", program());
    assert_eq!(
        shown.matches(&format!("Run `{setup}` to")).count(),
        2,
        "{shown}"
    );
    assert!(!shown.contains("--ca-cert"), "{shown}");
}

#[tokio::test]
async fn a_refused_token_exits_three() {
    for (answer, reason) in [
        (Answer::Http(StatusCode::UNAUTHORIZED), "HTTP 401"),
        (
            tool_error("NOT_AUTHORIZED", "setup:write is required", false),
            "setup:write is required",
        ),
        (tool_error("NOT_AUTHENTICATED", ENDED, false), ENDED),
    ] {
        let challenges = Arc::new(Mutex::new(Vec::new()));
        let (origin, _) = serve_with(device_routes(ORG, &challenges), vec![answer]).await;
        let output = init(&origin, &[]).await;
        let stderr = stderr(&output);
        assert_eq!(output.status.code(), Some(3), "{stderr}");
        assert!(output.stdout.is_empty());
        assert!(stderr.contains(reason), "{stderr}");
        assert!(stderr.contains("proofline setup guide"), "{stderr}");
        assert!(!stderr.contains(TOKEN));
        assert!(challenges.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn an_api_failure_exits_four() {
    for answer in [
        Answer::Http(StatusCode::SERVICE_UNAVAILABLE),
        tool_error("BACKEND_UNAVAILABLE", "setup status failed", true),
    ] {
        let (origin, _) = serve(vec![answer]).await;
        let output = init(&origin, &[]).await;
        assert_eq!(output.status.code(), Some(4), "{}", stderr(&output));
        assert!(output.stdout.is_empty());
    }

    let output = init(&closed_origin(), &[]).await;
    assert_eq!(output.status.code(), Some(4), "{}", stderr(&output));
}

/// Nothing listens on a port the listener released.
fn closed_origin() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let closed = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    closed
}

/// A token without an organization ID asks the server for its organization;
/// an outage there is a retry, not a refusal.
#[tokio::test]
async fn an_unavailable_organization_lookup_exits_four() {
    let run = |origin: String| async move {
        let home = tempfile::tempdir().unwrap();
        let mut command = init_command(&origin, home.path());
        command.env("PROOFLINE_TOKEN", TOKEN);
        run_init(command).await
    };
    let mut origins = Vec::new();
    for status in [
        StatusCode::SERVICE_UNAVAILABLE,
        StatusCode::TOO_MANY_REQUESTS,
    ] {
        origins.push(serve(vec![Answer::Http(status)]).await.0);
    }
    origins.push(closed_origin());
    for origin in origins {
        let output = run(origin).await;
        let stderr = stderr(&output);
        assert_eq!(output.status.code(), Some(4), "{stderr}");
        assert!(output.stdout.is_empty());
        assert!(stderr.contains("try again later"), "{stderr}");
        assert!(!stderr.contains(TOKEN));
    }

    let (origin, _) = serve(vec![Answer::Http(StatusCode::UNAUTHORIZED)]).await;
    let output = run(origin).await;
    assert_eq!(output.status.code(), Some(3), "{}", stderr(&output));
}

/// A fresh sign-in reads the deployment's sign-in configuration first; an
/// outage there is a retry, while a 404 still selects the device flow.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_unavailable_sign_in_configuration_exits_four() {
    let mut origins = Vec::new();
    for status in [
        StatusCode::SERVICE_UNAVAILABLE,
        StatusCode::TOO_MANY_REQUESTS,
    ] {
        let challenges = Arc::new(Mutex::new(Vec::new()));
        let routes = device_routes(ORG, &challenges).route(
            "/auth/clerk/cli-config",
            axum::routing::get(move || async move { status }),
        );
        origins.push(serve_with(routes, vec![installed()]).await.0);
    }
    origins.push(closed_origin());
    for origin in origins {
        let home = tempfile::tempdir().unwrap();
        let mut command = init_command(&origin, home.path());
        command.args(["--org", ORG]);
        let output = run_init(command).await;
        assert_eq!(output.status.code(), Some(4), "{}", stderr(&output));
        assert!(output.stdout.is_empty());
    }
}

fn doctor_hint(diagnostics: &str) -> &str {
    diagnostics
        .lines()
        .filter_map(|line| line.strip_prefix("Run `")?.split_once('`'))
        .map(|(command, _)| command)
        .find(|command| command.contains("doctor --env"))
        .expect(diagnostics)
}

#[tokio::test]
async fn a_broken_ca_bundle_points_to_the_offline_preflight() {
    let challenges = Arc::new(Mutex::new(Vec::new()));
    let (origin, calls) = serve_with(device_routes(ORG, &challenges), vec![installed()]).await;
    let home = tempfile::tempdir().unwrap();
    let mut command = init_command(&origin, home.path());
    let missing = "team's missing.pem";
    command.args(["--org", ORG, "--ca-cert", missing]);
    let output = run_init(command).await;
    let diagnostics = stderr(&output);
    assert_eq!(output.status.code(), Some(1), "{diagnostics}");
    assert!(diagnostics.contains(missing), "{diagnostics}");
    let hint = doctor_hint(&diagnostics);
    assert!(
        hint.starts_with(&format!("proofline --base-url {origin} --ca-cert ")),
        "{hint}"
    );
    #[cfg(unix)]
    {
        let bundle = home.path().canonicalize().unwrap().join(missing);
        let mut copied = tokio::process::Command::new("/bin/sh");
        isolate(&mut copied, home.path());
        copied.args(["-c", hint]).env(
            "PATH",
            Path::new(env!("CARGO_BIN_EXE_proofline")).parent().unwrap(),
        );
        let doctor = run_init(copied).await;
        let report = String::from_utf8_lossy(&doctor.stdout);
        assert_eq!(doctor.status.code(), Some(1), "{}", stderr(&doctor));
        assert!(
            report.contains(&format!(
                "--ca-cert: {} is unavailable or invalid",
                bundle.display()
            )),
            "{report}"
        );
        assert!(
            report.contains("not probed until the CA settings above are fixed"),
            "{report}"
        );
    }
    assert!(output.stdout.is_empty());
    assert!(challenges.lock().unwrap().is_empty());
    assert!(calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn preflight_inherits_trust_and_never_repeats_an_invalid_origin() {
    let home = tempfile::tempdir().unwrap();
    for (origin, expected) in [
        (
            proofline_cli::origin::DEFAULT_ORIGIN,
            "proofline doctor --env",
        ),
        (
            "https://user:url-canary@private.invalid",
            "proofline doctor --env --offline",
        ),
        ("invalid-url-canary", "proofline doctor --env --offline"),
    ] {
        let mut command = init_command(origin, home.path());
        command
            .env("PROOFLINE_CA_CERT", "inherited.pem")
            .env("PROOFLINE_TOKEN", TOKEN);
        let output = run_init(command).await;
        let diagnostics = stderr(&output);
        assert_eq!(output.status.code(), Some(1), "{diagnostics}");
        assert!(output.stdout.is_empty());
        assert!(diagnostics.contains("inherited.pem"), "{diagnostics}");
        assert_eq!(doctor_hint(&diagnostics), expected);
        for secret in ["url-canary", "private.invalid", TOKEN] {
            assert!(!diagnostics.contains(secret), "{diagnostics}");
        }
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn sign_in_preflight_prints_a_doctor_command_that_probes_only_the_selected_service() {
    let challenges = Arc::new(Mutex::new(Vec::new()));
    let probes = Arc::new(Mutex::new(0));
    let seen = Arc::clone(&probes);
    let app = device_routes(ORG, &challenges).route(
        "/auth/clerk/cli-config",
        axum::routing::get(move || async move {
            *seen.lock().unwrap() += 1;
            StatusCode::NOT_FOUND
        }),
    );
    let (origin, calls) = serve_with(app, vec![installed()]).await;
    let home = tempfile::tempdir().unwrap();
    let bundle = "team's root.pem";
    let pem = include_str!("fixtures/ca-cert.pem");
    std::fs::write(home.path().join(bundle), pem).unwrap();
    let mut command = init_command(&origin, home.path());
    command
        .args(["--ca-cert", bundle])
        .env("PATH", "")
        .env("HTTPS_PROXY", "http://proxy-user:proxy-canary@[broken");
    let output = run_init(command).await;
    let diagnostics = stderr(&output);
    assert_eq!(output.status.code(), Some(1), "{diagnostics}");
    assert!(output.stdout.is_empty());
    assert!(diagnostics.contains("invalid proxy URL"), "{diagnostics}");
    assert!(
        !diagnostics.contains("proxy-canary") && !diagnostics.contains("BEGIN CERTIFICATE"),
        "{diagnostics}"
    );
    assert_eq!(*probes.lock().unwrap(), 0);

    let hint = doctor_hint(&diagnostics);
    assert!(
        hint.starts_with(&format!("{} --base-url {origin} --ca-cert ", program())),
        "{hint}"
    );
    let mut copied = tokio::process::Command::new("/bin/sh");
    isolate(&mut copied, home.path());
    copied.args(["-c", hint]).env("NO_PROXY", "127.0.0.1");
    let doctor = run_init(copied).await;
    let report = String::from_utf8_lossy(&doctor.stdout);
    assert!(
        report.contains(&format!(
            "--ca-cert: {} contains PEM certificates",
            home.path().join(bundle).display()
        )),
        "{report}"
    );
    assert_eq!(*probes.lock().unwrap(), 1, "{report}");
    assert!(challenges.lock().unwrap().is_empty());
    assert!(calls.lock().unwrap().is_empty());
}

/// Record every request. A 404 lets default discovery fall back to device sign-in.
#[cfg(target_os = "linux")]
async fn sign_in_requests() -> (String, Arc<Mutex<Vec<String>>>) {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&requests);
    let app = Router::new().fallback(move |uri: axum::http::Uri| async move {
        seen.lock().unwrap().push(uri.path().to_owned());
        StatusCode::NOT_FOUND
    });
    (serve_app(app).await, requests)
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn preflight_rejects_invalid_clerk_settings_before_any_request() {
    let (origin, requests) = sign_in_requests().await;
    let home = tempfile::tempdir().unwrap();
    let bundle = home
        .path()
        .canonicalize()
        .unwrap()
        .join("corporate root.pem");
    std::fs::write(&bundle, include_str!("fixtures/ca-cert.pem")).unwrap();
    let issuer = ("PROOFLINE_CLERK_ISSUER", "https://issuer-canary.invalid");
    let client = ("PROOFLINE_CLERK_CLIENT_ID", "client-canary");
    let invalid = (
        "PROOFLINE_CLERK_ISSUER",
        "https://issuer-canary.invalid/path",
    );
    for (variables, problem) in [
        (&[issuer][..], "PROOFLINE_CLERK_CLIENT_ID is not"),
        (&[client][..], "PROOFLINE_CLERK_ISSUER is not"),
        (&[invalid, client][..], "does not name a Clerk issuer"),
    ] {
        let mut command = init_command(&origin, home.path());
        command
            .args(["--ca-cert", "corporate root.pem"])
            .env("PATH", "")
            .envs(variables.iter().copied());
        let output = run_init(command).await;
        let diagnostics = stderr(&output);
        assert!(requests.lock().unwrap().is_empty());
        assert_eq!(output.status.code(), Some(1), "{diagnostics}");
        assert!(output.stdout.is_empty());
        assert!(!diagnostics.contains("canary"), "{diagnostics}");
        assert!(diagnostics.contains(problem), "{diagnostics}");
        assert!(
            diagnostics.contains("Set PROOFLINE_CLERK_ISSUER")
                && diagnostics
                    .contains("PROOFLINE_CLERK_CLIENT_ID to its client ID, or unset both"),
            "{diagnostics}"
        );
        assert_eq!(
            doctor_hint(&diagnostics),
            format!(
                "{} --base-url {origin} --ca-cert '{}' doctor --env",
                program(),
                bundle.display()
            )
        );
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn preflight_leaves_issuer_and_deployment_discovery_to_sign_in() {
    let (origin, requests) = sign_in_requests().await;
    let home = tempfile::tempdir().unwrap();
    let mut explicit = init_command(&origin, home.path());
    explicit
        .env("PROOFLINE_CLERK_ISSUER", &origin)
        .env("PROOFLINE_CLERK_CLIENT_ID", "client");
    let mut discovery = init_command(&origin, home.path());
    discovery.env("PROOFLINE_CLERK_DISCOVERY", "1");
    let default = init_command(&origin, home.path());
    for (command, expected) in [
        (explicit, &["/.well-known/oauth-authorization-server"][..]),
        (discovery, &["/auth/clerk/cli-config"][..]),
        (
            default,
            &["/auth/clerk/cli-config", "/auth/device/code"][..],
        ),
    ] {
        let output = run_init(command).await;
        let paths = std::mem::take(&mut *requests.lock().unwrap());
        assert_eq!(paths, expected, "{}", stderr(&output));
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_reusable_sign_in_skips_clerk_preflight() {
    let (origin, calls) = serve(vec![installed()]).await;
    let home = tempfile::tempdir().unwrap();
    store_sign_in(home.path(), &origin, ORG);
    let mut command = init_command(&origin, home.path());
    command
        .args(["--org", ORG])
        .env("PROOFLINE_CLERK_CLIENT_ID", "client-canary");
    let output = run_init(command).await;
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(!stderr(&output).contains("PROOFLINE_CLERK_ISSUER"));
    assert_eq!(
        calls.lock().unwrap()[0].authorization,
        "Bearer fixture-stored"
    );
}

/// A bundle given with `--ca-cert` reaches every copied service command as
/// one quoted shell word naming the file, never its contents. The same file
/// selected by `PROOFLINE_CA_CERT` stays in the environment that later
/// commands from the same shell inherit, so the ladder prints as without one.
#[cfg(unix)]
#[tokio::test]
async fn an_explicit_ca_bundle_reaches_every_copied_command() {
    let home = tempfile::tempdir().unwrap();
    let directory = home.path().join("corp certs");
    std::fs::create_dir_all(&directory).unwrap();
    let bundle = directory.join("it's root.pem");
    let pem = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/ca-cert.pem"
    ))
    .unwrap();
    std::fs::write(&bundle, &pem).unwrap();
    let bundle = std::fs::canonicalize(bundle).unwrap();
    let quoted = format!("'{}'", bundle.display().to_string().replace('\'', r"'\''"));

    let (origin, _) = serve(vec![installed()]).await;
    let with_bundle = |flags: &[&str]| {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
        isolate(&mut command, home.path());
        command
            .args(["--base-url", &origin, "init"])
            .args(flags)
            .args(["--org", ORG, "--ca-cert"])
            .arg(&bundle)
            .env("PROOFLINE_TOKEN", TOKEN);
        command
    };
    let output = run_init(with_bundle(&["--no-browser"])).await;
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let explicit = ladder(&output);
    let prefix = format!(
        "{} --base-url {origin} --org {ORG} --ca-cert {quoted} ",
        program()
    );
    let login = format!("{prefix}login --add-scope org:read");
    let assert_login = |text: &str, expected: &str| {
        let commands: Vec<_> = text
            .lines()
            .filter_map(|line| line.strip_suffix("approve org:read in the browser"))
            .map(str::trim)
            .collect();
        assert_eq!(commands, [expected], "{text}");
    };
    assert_login(&explicit, &format!("{login} --no-browser"));
    for command in [
        "reviews candidates ",
        "review --repo OWNER/REPO --pr N ",
        "setup status ",
        "config get --explain --repo OWNER/REPO ",
        "doctor --repo OWNER/REPO ",
        "connections list ",
    ] {
        assert!(
            explicit.contains(&format!("{prefix}{command}")),
            "{command}: {explicit}"
        );
    }
    assert_eq!(
        explicit.matches(&program()).count(),
        explicit.matches(&prefix).count() + 1,
        "{explicit}"
    );
    let body = pem.lines().nth(1).unwrap();
    assert!(!explicit.contains("BEGIN CERTIFICATE") && !explicit.contains(body));
    assert!(!explicit.contains(TOKEN));

    for (flags, expected) in [
        (
            ["--json", "--no-browser"].as_slice(),
            format!("{login} --no-browser"),
        ),
        (&["--json"][..], login),
    ] {
        let output = run_init(with_bundle(flags)).await;
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let lines: Vec<String> = serde_json::from_value(report["ladder"].clone()).unwrap();
        assert_login(&lines.join("\n"), &expected);
    }

    let (inherited_origin, _) = serve(vec![installed()]).await;
    let mut command = init_command(&inherited_origin, home.path());
    command
        .args(["--org", ORG])
        .env("PROOFLINE_CA_CERT", &bundle)
        .env("PATH", "")
        .env("PROOFLINE_TOKEN", TOKEN);
    let output = run_init(command).await;
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let inherited = ladder(&output);
    assert!(!inherited.contains("--ca-cert"), "{inherited}");
    assert_eq!(
        inherited.replace(&inherited_origin, "ORIGIN"),
        explicit
            .replace(&format!(" --ca-cert {quoted}"), "")
            .replace(&origin, "ORIGIN")
    );
}

/// Init's ladder and `doctor --env` resolve `proofline` on PATH the same way:
/// the first entry the user may execute, with symbolic links followed, so a
/// non-executable file cannot shadow the running binary in either.
#[cfg(unix)]
#[tokio::test]
async fn the_ladder_and_doctor_agree_on_the_proofline_path_runs() {
    use std::os::unix::fs::PermissionsExt as _;

    let binary = Path::new(env!("CARGO_BIN_EXE_proofline"));
    let bins = tempfile::tempdir().unwrap();
    let entry = |directory: &str, mode: Option<u32>| {
        let directory = bins.path().join(directory);
        std::fs::create_dir_all(&directory).unwrap();
        let file = directory.join("proofline");
        match mode {
            Some(mode) => {
                std::fs::write(&file, "#!/bin/sh\nexit 0\n").unwrap();
                std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
            }
            None => std::os::unix::fs::symlink(binary, &file).unwrap(),
        }
        directory
    };
    let plain = entry("plain", Some(0o644));
    let alternate = entry("alternate", Some(0o755));
    let linked = entry("linked", None);
    let running = binary.parent().unwrap().to_path_buf();
    let this = "Rung 0  Sign-in: done.\n".to_owned();
    let other = format!(
        "Rung 0  Sign-in: done. `proofline` on PATH is not this CLI; run later commands as {}.\n",
        program()
    );
    for (path, rung) in [
        (Some(vec![plain.clone(), running.clone()]), &this),
        (Some(vec![plain.clone(), linked.clone()]), &this),
        (
            Some(vec![plain.clone(), alternate.clone(), running]),
            &other,
        ),
        (None, &other),
    ] {
        let path = path.map(|directories| std::env::join_paths(directories).unwrap());
        let (origin, _) = serve(vec![installed()]).await;
        let home = tempfile::tempdir().unwrap();
        let mut init = init_command(&origin, home.path());
        let mut doctor = tokio::process::Command::new(binary);
        doctor.args(["doctor", "--env", "--offline", "--json"]);
        isolate(&mut doctor, home.path());
        for command in [&mut init, &mut doctor] {
            match &path {
                Some(path) => command.env("PATH", path),
                None => command.env_remove("PATH"),
            };
        }
        init.args(["--org", ORG]).env("PROOFLINE_TOKEN", TOKEN);
        let output = run_init(init).await;
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        let ladder = ladder(&output);
        assert!(ladder.contains(rung.as_str()), "{path:?}: {ladder}");

        let report: Value = serde_json::from_slice(&run_init(doctor).await.stdout).unwrap();
        let check = report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["name"] == "PATH")
            .unwrap();
        if rung == &this {
            assert_eq!(check["detail"], program(), "{path:?}");
            assert!(check.get("fix").is_none(), "{path:?}: {check}");
        } else {
            assert!(check["fix"].is_string(), "{path:?}: {check}");
        }
    }
}

/// Runs a fresh init by its absolute path with `path` as PATH and the
/// working directory's `.mcp.json` set to `project_config` when given, and
/// returns its output after one device sign-in for setup.
#[cfg(target_os = "linux")]
async fn absolute_path_init(path: Option<&str>, project_config: Option<&[u8]>) -> Output {
    use std::os::unix::fs::PermissionsExt as _;

    let challenges = Arc::new(Mutex::new(Vec::new()));
    let (origin, calls) = serve_with(device_routes(ORG, &challenges), vec![installed()]).await;
    let home = tempfile::tempdir().unwrap();
    let mut command = init_command(&origin, home.path());
    command.args(["--org", ORG]).env("PATH", "");
    let bundle = home.path().join("root.pem");
    std::fs::copy(
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ca-cert.pem"),
        &bundle,
    )
    .unwrap();
    command.args(["--ca-cert", "root.pem"]);
    if let Some(script) = path {
        let bin = home.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let other = bin.join("proofline");
        std::fs::write(&other, script).unwrap();
        std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o700)).unwrap();
        command.env("PATH", bin);
    }
    if let Some(config) = project_config {
        std::fs::write(home.path().join(".mcp.json"), config).unwrap();
    }
    let output = run_init(command).await;
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(challenges.lock().unwrap().len(), 1, "one setup sign-in");
    assert_eq!(calls.lock().unwrap().len(), 1, "one setup status read");
    if project_config.is_none() {
        for scope in ["user", "project"] {
            let repair = format!(
                "{} --base-url {origin} agent install claude-code --scope {scope}",
                program()
            );
            assert!(stderr(&output).contains(&repair), "{}", stderr(&output));
        }
    }
    // Init registers no MCP server on its way through.
    assert_eq!(
        std::fs::read(home.path().join(".mcp.json")).ok().as_deref(),
        project_config
    );
    assert!(!home.path().join(".claude.json").exists());
    output
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_absolute_path_init_signs_in_when_path_finds_another_cli_or_none() {
    for (path, found) in [
        (None, "proofline was not found"),
        (
            Some("#!/bin/sh\nexit 0\n"),
            "resolves before the running executable",
        ),
    ] {
        let output = absolute_path_init(path, None).await;
        let diagnostics = stderr(&output);
        // The shared PATH diagnostic precedes the sign-in, which proceeds.
        let diagnostic = diagnostics.find(found).expect(&diagnostics);
        assert!(diagnostic < diagnostics.find(APPROVAL).expect(&diagnostics));
        assert!(diagnostics.contains("first on PATH"), "{diagnostics}");
        assert!(diagnostics.contains("CLI setup continues"), "{diagnostics}");
        let ladder = ladder(&output);
        assert!(
            ladder.contains(&format!(
                "Rung 0  Sign-in: done. `proofline` on PATH is not this CLI; run later commands as {}.",
                program()
            )),
            "{ladder}"
        );
        assert!(
            ladder.contains(&format!("{} --base-url ", program())),
            "{ladder}"
        );
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn unreadable_claude_configuration_reports_its_fix_and_lets_init_sign_in() {
    let output = absolute_path_init(None, Some(b"not json")).await;
    let diagnostics = stderr(&output);
    assert!(
        diagnostics.contains("Claude Code project config: "),
        "{diagnostics}"
    );
    assert!(
        diagnostics.contains("contains a JSON object with an mcpServers object"),
        "{diagnostics}"
    );
    assert!(
        diagnostics.find("CLI setup continues").expect(&diagnostics)
            < diagnostics.find(APPROVAL).expect(&diagnostics)
    );
    ladder(&output);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn unreadable_claude_configuration_and_stale_deployment_let_init_sign_in() {
    let stale = serde_json::json!({
        "mcpServers": {
            "proofline": {"type": "http", "url": "https://stale-canary.invalid/mcp"}
        }
    })
    .to_string();
    let output = absolute_path_init(None, Some(stale.as_bytes())).await;
    let diagnostics = stderr(&output);
    assert!(
        diagnostics.contains("Claude Code project config: "),
        "{diagnostics}"
    );
    assert!(
        diagnostics.contains("targets a different Proofline deployment than "),
        "{diagnostics}"
    );
    assert!(
        diagnostics.contains("agent install claude-code --scope project."),
        "{diagnostics}"
    );
    assert!(!diagnostics.contains("canary"), "{diagnostics}");
    assert!(
        diagnostics.find("CLI setup continues").expect(&diagnostics)
            < diagnostics.find(APPROVAL).expect(&diagnostics)
    );
    ladder(&output);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn one_setup_sign_in_covers_every_optional_rung() {
    // An older deployment without Clerk discovery signs in through the device flow.
    let challenges = Arc::new(Mutex::new(Vec::new()));
    let (origin, _) = serve_with(device_routes(ORG, &challenges), vec![installed()]).await;
    let home = tempfile::tempdir().unwrap();
    let mut command = init_command(&origin, home.path());
    command.args(["--org", ORG]);
    let output = run_init(command).await;
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let challenges = challenges.lock().unwrap();
    let [challenge] = challenges.as_slice() else {
        panic!("expected one sign-in for setup");
    };
    assert_eq!(
        challenge["scopes"],
        json!(SETUP_SCOPES.split_whitespace().collect::<Vec<_>>())
    );

    let ladder = ladder(&output);
    assert!(GUIDE.contains("`doctor --env`"));
    let diagnostics = stderr(&output);
    let preflight = diagnostics
        .find("Claude Code project config:")
        .expect(&diagnostics);
    assert!(preflight < diagnostics.find(APPROVAL).expect(&diagnostics));
    let prefix = format!("proofline --base-url {origin} --org {ORG} ");
    let (first_review, optional) = ladder
        .split_once("\nOptional, when the person asks for one:\n")
        .unwrap_or_else(|| panic!("the optional rungs are missing: {ladder}"));
    assert!(
        first_review.contains(&format!("{prefix}review --repo OWNER/REPO --pr N ")),
        "{ladder}"
    );
    assert!(!ladder.contains("login"), "{ladder}");
    let mut lines = optional.lines();
    assert_eq!(lines.next(), Some("  Rung 2  Repository YAML"));
    for subcommand in [
        "config get --explain --repo OWNER/REPO",
        "doctor --repo OWNER/REPO",
    ] {
        assert!(
            lines
                .next()
                .unwrap_or_default()
                .trim_start()
                .starts_with(&format!("{prefix}{subcommand} ")),
            "{ladder}"
        );
    }
    for rung in ["Rung 3", "Rung 4"] {
        assert!(
            lines
                .next()
                .unwrap_or_default()
                .starts_with(&format!("  {rung}  {prefix}connections list ")),
            "{ladder}"
        );
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn older_setup_sign_ins_upgrade_once_and_keep_other_scopes() {
    for missing in ["org:read", "org:configure"] {
        let challenges = Arc::new(Mutex::new(Vec::new()));
        let (origin, _) = serve_with(device_routes(ORG, &challenges), vec![installed()]).await;
        let home = tempfile::tempdir().unwrap();
        let mut held = SETUP_SCOPES
            .split_whitespace()
            .filter(|&scope| scope != missing)
            .collect::<Vec<_>>();
        held.push("scans:request");
        store_sign_in_with(home.path(), &origin, ORG, &held.join(" "));
        let mut command = init_command(&origin, home.path());
        command.args(["--org", ORG]);
        let output = run_init(command).await;
        let diagnostic = stderr(&output);
        assert!(output.status.success(), "{diagnostic}");
        assert!(
            diagnostic.contains(&format!("The stored sign-in lacks {missing}.")),
            "{diagnostic}"
        );
        assert!(
            diagnostic.contains("rerun `proofline init`"),
            "{diagnostic}"
        );
        assert!(!ladder(&output).contains("login"));
        let challenges = challenges.lock().unwrap();
        let [challenge] = challenges.as_slice() else {
            panic!("expected one upgrade");
        };
        held.push(missing);
        assert_eq!(challenge["scopes"], json!(held));
    }
}

fn device_routes(approved_org: &'static str, challenges: &Arc<Mutex<Vec<Value>>>) -> Router {
    let seen = Arc::clone(challenges);
    Router::new()
        .route(
            "/auth/device/code",
            post(move |body: axum::Json<Value>| {
                seen.lock().unwrap().push(body.0);
                async {
                    axum::Json(json!({
                        "device_code": "fixture", "user_code": "TEST-CODE",
                        "verification_uri": APPROVAL,
                        "expires_in": 300, "interval": 1
                    }))
                }
            }),
        )
        .route(
            "/auth/device/token",
            post(move || async move {
                axum::Json(
                    json!({"access_token": RENEWED, "organization_id": approved_org,
                "scope": SETUP_SCOPES, "expires_in": 300}),
                )
            }),
        )
}

#[cfg(target_os = "linux")]
fn store_sign_in(home: &Path, origin: &str, org: &str) -> (std::path::PathBuf, String) {
    store_sign_in_with(home, origin, org, SETUP_SCOPES)
}

#[cfg(target_os = "linux")]
fn store_sign_in_with(
    home: &Path,
    origin: &str,
    org: &str,
    scope: &str,
) -> (std::path::PathBuf, String) {
    use std::os::unix::fs::PermissionsExt as _;

    let directory = home.join("proofline");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let file = directory.join("credentials.json");
    let stored = json!({(origin): {
        "token": "fixture-stored", "organization_id": org, "scope": scope,
        "expires_at": proofline_cli::device::now() + 3600
    }})
    .to_string();
    std::fs::write(&file, &stored).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    (file, stored)
}

/// A scoped signup must leave another team's valid sign-in untouched if the
/// browser returns a credential for the wrong team.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn scoped_init_refuses_another_organization_before_status_or_storage() {
    const OTHER: &str = "0190f3a0-0000-7000-8000-000000000002";
    let challenges = Arc::new(Mutex::new(Vec::new()));
    let (origin, status_calls) =
        serve_with(device_routes(OTHER, &challenges), vec![installed()]).await;
    let home = tempfile::tempdir().unwrap();
    let (file, stored) = store_sign_in(home.path(), &origin, OTHER);
    let mut command = init_command(&origin, home.path());
    command.args(["--org", ORG, "--organization", "github/Northstar"]);
    let output = run_init(command).await;
    assert_eq!(output.status.code(), Some(3), "{}", stderr(&output));
    let challenges = challenges.lock().unwrap();
    assert_eq!(challenges.len(), 1);
    assert_eq!(challenges[0]["organization"], "github/Northstar");
    assert!(status_calls.lock().unwrap().is_empty());
    assert_eq!(std::fs::read_to_string(file).unwrap(), stored);
}

/// `--organization` alone names the target, and the stored grant is for
/// another organization or one the server does not confirm: the stored token
/// reads only its own organization listing, and setup starts after the named
/// sign-in.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_named_organization_signs_in_again_when_the_stored_grant_is_not_confirmed_as_it() {
    const OTHER: &str = "0190f3a0-0000-7000-8000-000000000002";
    for listed in [
        json!([{"organization_id": OTHER, "github_login": "acme"}]),
        json!([{"organization_id": OTHER, "github_login": null}]),
        json!([{"organization_id": ORG, "github_login": "northstar"}]),
        json!([{"organization_id": OTHER, "github_login": "northstar",
                "source": {"provider": "gitlab", "host": "gitlab.com"}}]),
    ] {
        let challenges = Arc::new(Mutex::new(Vec::new()));
        let (origin, calls) = serve_with(
            device_routes(ORG, &challenges),
            vec![with_data(json!({"organizations": listed})), installed()],
        )
        .await;
        let home = tempfile::tempdir().unwrap();
        let scope = format!("{SETUP_SCOPES} scans:request");
        store_sign_in_with(home.path(), &origin, OTHER, &scope);
        let mut command = init_command(&origin, home.path());
        command.args(["--organization", "github/Northstar"]);
        let output = run_init(command).await;
        let stderr = stderr(&output);
        assert_eq!(output.status.code(), Some(0), "{stderr}");
        assert!(
            stderr.contains(&format!(
                "The stored sign-in for organization {OTHER} is not confirmed as github/Northstar."
            )),
            "{stderr}"
        );
        assert!(
            stderr.contains(&format!("Signed in to Proofline organization {ORG}.")),
            "{stderr}"
        );
        let challenges = challenges.lock().unwrap();
        assert_eq!(challenges.len(), 1);
        assert_eq!(challenges[0]["organization"], "github/Northstar");
        let requested: Vec<&str> = challenges[0]["scopes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|scope| scope.as_str().unwrap())
            .collect();
        for scope in scope.split_whitespace() {
            assert!(requested.contains(&scope), "{requested:?} lacks {scope}");
        }
        let calls = calls.lock().unwrap();
        let [lookup, status] = calls.as_slice() else {
            panic!("expected an organization lookup and one setup status read");
        };
        assert_eq!(
            lookup.params,
            json!({"name": "list_organizations", "arguments": {}})
        );
        assert_eq!(lookup.authorization, "Bearer fixture-stored");
        assert_eq!(
            status.params,
            json!({"name": "get_setup_status", "arguments": {"organization_id": ORG}})
        );
        assert_eq!(status.authorization, format!("Bearer {RENEWED}"));
    }
}

/// A name in neither accepted form confirms no stored grant, so init reads
/// no organization listing and sends the name to the sign-in unchanged, for
/// the server to refuse or resolve.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_named_organization_in_another_form_signs_in_with_the_name_unchanged() {
    for named in ["northstar", "bitbucket/northstar", "gitlab/platform//web"] {
        let challenges = Arc::new(Mutex::new(Vec::new()));
        let (origin, calls) = serve_with(device_routes(ORG, &challenges), vec![installed()]).await;
        let home = tempfile::tempdir().unwrap();
        store_sign_in(home.path(), &origin, ORG);
        let mut command = init_command(&origin, home.path());
        command.args(["--organization", named]);
        let output = run_init(command).await;
        let stderr = stderr(&output);
        assert_eq!(output.status.code(), Some(0), "{stderr}");
        assert!(
            stderr.contains(&format!(
                "The stored sign-in for organization {ORG} is not confirmed as {named}."
            )),
            "{stderr}"
        );
        assert_eq!(challenges.lock().unwrap()[0]["organization"], named);
        let calls = calls.lock().unwrap();
        let [status] = calls.as_slice() else {
            panic!("expected only the setup status read");
        };
        assert_eq!(status.params["name"], "get_setup_status");
    }
}

/// The server confirms the stored grant's organization as the named one, so
/// init reuses the grant without a sign-in: a GitHub organization by its
/// login, and a GitLab group by its path on the host the server recorded.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_named_organization_reuses_the_stored_grant_the_server_confirms() {
    const OTHER: &str = "0190f3a0-0000-7000-8000-000000000002";
    for (named, entry) in [
        (
            "github/Northstar",
            json!({"organization_id": ORG, "github_login": "northstar",
                   "source": {"provider": "github", "host": "github.com"}}),
        ),
        (
            "gitlab/Platform/Web",
            json!({"organization_id": ORG, "github_login": "platform/web",
                   "source": {"provider": "gitlab", "host": "gitlab.com"}}),
        ),
        (
            "gitlab/platform/web",
            json!({"organization_id": ORG, "github_login": "Platform/Web",
                   "source": {"provider": "gitlab", "host": "git.acme.example:8443"}}),
        ),
    ] {
        reuses_the_confirmed_stored_grant(OTHER, named, entry).await;
    }
}

#[cfg(target_os = "linux")]
async fn reuses_the_confirmed_stored_grant(other: &'static str, named: &str, entry: Value) {
    let challenges = Arc::new(Mutex::new(Vec::new()));
    let listed = with_data(json!({"organizations": [
        {"organization_id": other, "github_login": "acme"},
        entry,
    ]}));
    let (origin, calls) =
        serve_with(device_routes(other, &challenges), vec![listed, installed()]).await;
    let home = tempfile::tempdir().unwrap();
    let (file, stored) = store_sign_in(home.path(), &origin, ORG);
    let mut command = init_command(&origin, home.path());
    command.args(["--organization", named]);
    let output = run_init(command).await;
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(challenges.lock().unwrap().is_empty());
    assert_eq!(std::fs::read_to_string(file).unwrap(), stored);
    let calls = calls.lock().unwrap();
    let [lookup, status] = calls.as_slice() else {
        panic!("expected an organization lookup and one setup status read");
    };
    assert_eq!(lookup.params["name"], "list_organizations");
    assert_eq!(
        status.params,
        json!({"name": "get_setup_status", "arguments": {"organization_id": ORG}})
    );
    assert_eq!(status.authorization, "Bearer fixture-stored");
}

/// A Clerk API sign-in on the same machine must not send the commands `init`
/// prints to a second MCP consent: they read with the setup grant it used.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_printed_setup_reads_keep_the_setup_grant_beside_a_clerk_api_sign_in() {
    let (origin, calls) = serve(vec![installed()]).await;
    let home = tempfile::tempdir().unwrap();
    let (file, _) = store_sign_in(home.path(), &origin, ORG);
    let mut records: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    records[format!("{origin}#clerk-api")] = json!({
        "token": "fixture-clerk-api", "organization_id": ORG, "scope": null,
        "expires_at": proofline_cli::device::now() + 3600
    });
    let stored = records.to_string();
    std::fs::write(&file, &stored).unwrap();

    let output = run_init(init_command(&origin, home.path())).await;
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let ladder = ladder(&output);
    let prefix = format!("proofline --base-url {origin} --org {ORG} ");
    assert!(
        ladder.contains(&format!("{prefix}setup status ")),
        "{ladder}"
    );

    for read in ["setup status", "setup candidates"] {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
        command.args(format!("{prefix}{read}").split_whitespace().skip(1));
        isolate(&mut command, home.path());
        let output = run_init(command).await;
        assert_eq!(output.status.code(), Some(0), "{read}: {}", stderr(&output));
        assert!(!stderr(&output).contains("login"), "{}", stderr(&output));
    }
    assert_eq!(std::fs::read_to_string(file).unwrap(), stored);
    let calls = calls.lock().unwrap();
    let tools: Vec<_> = calls
        .iter()
        .map(|call| call.params["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        tools,
        [
            "get_setup_status",
            "get_setup_status",
            "list_setup_candidates"
        ]
    );
    for call in calls.iter() {
        assert_eq!(call.authorization, "Bearer fixture-stored");
        assert_eq!(call.params["arguments"]["organization_id"], ORG);
    }
}

/// `--org` or `PROOFLINE_TOKEN` already selects the organization, so a rerun
/// that also names it resumes with that selection and no lookup.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_explicit_selector_resumes_without_confirming_the_named_organization() {
    for token in [None, Some(TOKEN)] {
        let challenges = Arc::new(Mutex::new(Vec::new()));
        let (origin, calls) = serve_with(device_routes(ORG, &challenges), vec![installed()]).await;
        let home = tempfile::tempdir().unwrap();
        store_sign_in(home.path(), &origin, ORG);
        let mut command = init_command(&origin, home.path());
        command.args(["--org", ORG, "--organization", "github/Northstar"]);
        if let Some(token) = token {
            command.env("PROOFLINE_TOKEN", token);
        }
        let output = run_init(command).await;
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        assert!(challenges.lock().unwrap().is_empty());
        let ladder = ladder(&output);
        assert_eq!(
            ladder.contains("PROOFLINE_TOKEN takes precedence"),
            token.is_some(),
            "{ladder}"
        );
        assert_eq!(
            ladder.contains("login --add-scope"),
            token.is_some(),
            "{ladder}"
        );
        assert!(!ladder.contains("org:configure"), "{ladder}");
        let calls = calls.lock().unwrap();
        let [status] = calls.as_slice() else {
            panic!("expected only a setup status read");
        };
        assert_eq!(status.params["name"], "get_setup_status");
        assert_eq!(
            status.authorization,
            format!("Bearer {}", token.unwrap_or("fixture-stored"))
        );
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_ended_setup_session_renews_a_stored_sign_in_only_once() {
    use std::os::unix::fs::PermissionsExt as _;

    for (second, exit) in [
        (installed(), 0),
        (tool_error("NOT_AUTHENTICATED", ENDED, false), 3),
    ] {
        let challenges = Arc::new(Mutex::new(Vec::new()));
        let (origin, reads) = serve_with(
            device_routes(ORG, &challenges),
            vec![tool_error("NOT_AUTHENTICATED", ENDED, false), second],
        )
        .await;
        let home = tempfile::tempdir().unwrap();
        store_sign_in(home.path(), &origin, ORG);
        let browser = home.path().join("browser");
        std::fs::write(&browser, "#!/bin/sh\n: > opened-address\n").unwrap();
        std::fs::set_permissions(&browser, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut command = init_command(&origin, home.path());
        command
            .args(["--org", ORG, "--organization", "github/Northstar"])
            .env("BROWSER", &browser);
        let output = run_init(command).await;
        let stderr = stderr(&output);
        assert_eq!(output.status.code(), Some(exit), "{stderr}");
        if exit == 0 {
            ladder(&output);
        } else {
            assert!(output.stdout.is_empty());
        }
        assert!(stderr.lines().any(|line| line == APPROVAL), "{stderr}");
        assert!(!home.path().join("opened-address").exists());
        if exit == 3 {
            assert!(
                stderr
                    .lines()
                    .any(|line| line == format!("proofline: {ENDED}")),
                "{stderr}"
            );
        }
        let challenges = challenges.lock().unwrap();
        assert_eq!(challenges.len(), 1);
        assert_eq!(challenges[0]["organization"], "github/Northstar");
        let reads = reads.lock().unwrap();
        let [first, retry] = reads.as_slice() else {
            panic!("expected an initial check and one retry")
        };
        assert_eq!(first.authorization, "Bearer fixture-stored");
        assert_eq!(retry.authorization, format!("Bearer {RENEWED}"));
        assert_eq!(retry.params, first.params);
        assert_eq!(retry.params["arguments"]["organization_id"], ORG);
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn renewal_cannot_replace_the_stored_organization_when_no_org_flag_was_set() {
    const OTHER: &str = "0190f3a0-0000-7000-8000-000000000002";
    let challenges = Arc::new(Mutex::new(Vec::new()));
    let (origin, reads) = serve_with(
        device_routes(OTHER, &challenges),
        vec![tool_error("NOT_AUTHENTICATED", ENDED, false), installed()],
    )
    .await;
    let home = tempfile::tempdir().unwrap();
    let (file, stored) = store_sign_in(home.path(), &origin, ORG);
    let output = run_init(init_command(&origin, home.path())).await;
    assert_eq!(output.status.code(), Some(3), "{}", stderr(&output));
    assert!(output.stdout.is_empty());
    assert_eq!(std::fs::read_to_string(file).unwrap(), stored);
    assert_eq!(reads.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_pending_request_names_the_owner_and_continues_once_approved() {
    let (origin, calls) = serve(vec![approval_pending(), approval_pending(), installed()]).await;
    let output = init(&origin, &[]).await;
    let stderr = stderr(&output);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    ladder(&output);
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
    let (origin, calls) = serve(vec![approval_pending()]).await;
    let output = init(&origin, &["--timeout", "0"]).await;
    let stderr = stderr(&output);
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert!(output.stdout.is_empty());
    assert_eq!(calls.lock().unwrap().len(), 1);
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

/// When no current setup grant serves `setup status` or `setup candidates`,
/// recovery commands keep the running executable, selected deployment,
/// requested organization and explicit CA bundle without duplicating `--org`,
/// leaking tokens, or calling Proofline before a credential is selected.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn setup_read_sign_in_repairs_keep_the_deployment_executable_and_ca_bundle() {
    const OTHER_ORG: &str = "0190f3a0-0000-7000-8000-000000000002";
    const API_TOKEN: &str = "pld_CLERK_API_SECRET_CANARY";
    const MCP_TOKEN: &str = "pld_CLERK_MCP_SECRET_CANARY";
    const READS: [&[&str]; 2] = [&["setup", "status"], &["setup", "candidates"]];

    let home = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(home.path()).unwrap();
    let bin_dir = root.join("cli bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let bin_path = bin_dir.join("proofline");
    if std::fs::hard_link(env!("CARGO_BIN_EXE_proofline"), &bin_path).is_err() {
        std::fs::copy(env!("CARGO_BIN_EXE_proofline"), &bin_path).unwrap();
    }
    let quoted_program = format!("'{}'", bin_path.display());

    let ca_dir = root.join("corp certs");
    std::fs::create_dir_all(&ca_dir).unwrap();
    let ca_path = ca_dir.join("root bundle.pem");
    std::fs::copy(
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ca-cert.pem"),
        &ca_path,
    )
    .unwrap();
    let quoted_ca = format!("'{}'", ca_path.display());

    let (origin, calls) = serve(vec![installed()]).await;
    let service_prefix = format!("{quoted_program} --base-url {origin} --ca-cert {quoted_ca} ");
    let credentials_file = root.join("proofline/credentials.json");
    std::fs::create_dir_all(credentials_file.parent().unwrap()).unwrap();
    let run = |args: &[&str], org: Option<&str>, ca_env: bool| {
        let mut command = tokio::process::Command::new(&bin_path);
        command.args(["--base-url", &origin]);
        if let Some(org) = org {
            command.args(["--org", org]);
        }
        command.arg("--ca-cert").arg(&ca_path).args(args);
        isolate(&mut command, &root);
        command.env_remove("PROOFLINE_TOKEN");
        command.env_remove("PROOFLINE_ORGANIZATION_ID");
        command.env_remove("PROOFLINE_CA_CERT");
        if ca_env {
            command.env("PROOFLINE_CA_CERT", &ca_path);
        }
        run_init(command)
    };

    // 1. Clerk API-only sign-in (with and without --org) and mismatched MCP grant.
    for (slot, stored_org, stored_token, requested, named) in [
        ("clerk-api", ORG, API_TOKEN, None, "ORGANIZATION_ID"),
        ("clerk-api", ORG, API_TOKEN, Some(ORG), ORG),
        ("clerk-mcp", OTHER_ORG, MCP_TOKEN, Some(ORG), ORG),
    ] {
        let stored = json!({
            format!("{origin}#{slot}"): {
                "token": stored_token,
                "organization_id": stored_org,
                "scope": null,
                "expires_at": proofline_cli::device::now() + 3600
            }
        })
        .to_string();
        std::fs::write(&credentials_file, &stored).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&credentials_file, std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        let expected = format!("{service_prefix}login --mcp --org {named}");
        for read in READS {
            let output = run(read, requested, false).await;
            assert_eq!(output.status.code(), Some(1), "{slot} {read:?}");
            assert!(output.stdout.is_empty());
            let error = stderr(&output);
            assert!(
                error.contains(&format!("run `{expected}`")),
                "expected `{expected}` in: {error}"
            );
            assert_eq!(error.matches("--org ").count(), 1, "{error}");
            assert!(!error.contains(&format!("--org {OTHER_ORG}`")), "{error}");
            assert!(!error.contains(stored_token), "{error}");
        }
        assert_eq!(std::fs::read_to_string(&credentials_file).unwrap(), stored);
    }

    // Expired Clerk MCP grant without a refresh token names the same deployment login.
    let expired_mcp = json!({
        format!("{origin}#clerk-mcp"): {
            "token": MCP_TOKEN,
            "organization_id": ORG,
            "scope": null,
            "expires_at": 1
        }
    })
    .to_string();
    std::fs::write(&credentials_file, &expired_mcp).unwrap();
    let expected_expired = format!("{service_prefix}login --mcp --org {ORG}");
    for read in READS {
        let output = run(read, Some(ORG), false).await;
        assert_eq!(output.status.code(), Some(1), "expired {read:?}");
        let error = stderr(&output);
        assert!(
            error.contains(&format!("run `{expected_expired}` again")),
            "expected `{expected_expired}` in: {error}"
        );
        assert_eq!(error.matches("--org ").count(), 1, "{error}");
        assert!(!error.contains(MCP_TOKEN), "{error}");
    }
    assert_eq!(
        std::fs::read_to_string(&credentials_file).unwrap(),
        expired_mcp
    );

    // 2. Missing credentials: setup init hint keeps executable, origin, org and CA.
    std::fs::remove_file(&credentials_file).unwrap();
    for (requested, init_command) in [
        (
            Some(ORG),
            format!("{quoted_program} --base-url {origin} --org {ORG} --ca-cert {quoted_ca} init"),
        ),
        (
            None,
            format!("{quoted_program} --base-url {origin} --ca-cert {quoted_ca} init"),
        ),
    ] {
        for read in READS {
            let output = run(read, requested, false).await;
            assert_eq!(output.status.code(), Some(1), "{requested:?} {read:?}");
            assert!(output.stdout.is_empty());
            let error = stderr(&output);
            assert!(
                error.contains(&format!("hint: run `{init_command}`\n")),
                "expected `{init_command}` in: {error}"
            );
            assert_eq!(
                error.matches("--org ").count(),
                usize::from(requested.is_some()),
                "{error}"
            );
        }
    }
    // Same CA selected by PROOFLINE_CA_CERT stays in the environment instead.
    let output = run(READS[0], Some(ORG), true).await;
    assert_eq!(output.status.code(), Some(1));
    let error = stderr(&output);
    let env_ca_init = format!("{quoted_program} --base-url {origin} --org {ORG} init");
    assert!(
        error.contains(&format!("hint: run `{env_ca_init}`\n")),
        "expected `{env_ca_init}` in: {error}"
    );
    assert!(!error.contains("--ca-cert"), "{error}");

    // None of the credential failures made an outbound request.
    assert!(calls.lock().unwrap().is_empty());

    // 3. Refused reads (HTTP 401, NOT_AUTHORIZED, NOT_AUTHENTICATED) keep the
    //    same setup init target and never print the bearer token.
    for (answer, marker) in [
        (Answer::Http(StatusCode::UNAUTHORIZED), "to sign in again"),
        (
            tool_error("NOT_AUTHORIZED", "setup:write is required", false),
            "If a required scope is missing, run `",
        ),
        (tool_error("NOT_AUTHENTICATED", ENDED, false), ENDED),
    ] {
        let (refuse_origin, refuse_calls) = serve(vec![answer]).await;
        let expected_init = format!(
            "{quoted_program} --base-url {refuse_origin} --org {ORG} --ca-cert {quoted_ca} init"
        );
        for read in READS {
            let mut command = tokio::process::Command::new(&bin_path);
            command
                .args(["--base-url", &refuse_origin, "--org", ORG])
                .arg("--ca-cert")
                .arg(&ca_path)
                .args(read);
            isolate(&mut command, &root);
            command.env("PROOFLINE_TOKEN", TOKEN);
            command.env_remove("PROOFLINE_ORGANIZATION_ID");
            command.env_remove("PROOFLINE_CA_CERT");
            let output = run_init(command).await;
            assert_eq!(output.status.code(), Some(1), "{read:?} {marker}");
            let error = stderr(&output);
            assert!(error.contains(marker), "{error}");
            assert!(
                error.contains(&expected_init),
                "expected `{expected_init}` in: {error}"
            );
            assert_eq!(error.matches("--org ").count(), 1, "{error}");
            assert!(!error.contains(TOKEN), "{error}");
            assert!(!String::from_utf8_lossy(&output.stdout).contains(TOKEN));
        }
        assert_eq!(refuse_calls.lock().unwrap().len(), 2);
    }
}
