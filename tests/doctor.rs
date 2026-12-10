//! `proofline doctor` against a loopback stand-in for the API v2 validate
//! route: invalid keys, a valid file, no file, a repository ID that needs no
//! lookup and a refused credential; and its `--status` mode against a loopback
//! API v2 status route.

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};

const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
const TOKEN: &str = "pld_secretsecretsecret";
const REPOSITORY: &str = "0190f3a0-0000-7000-8000-000000000022";
const YAML: &str = "version: 2\nreview:\n  depth: deepest\n";

type Reply = Arc<dyn Fn() -> Response + Send + Sync>;

#[derive(Clone)]
struct Fake {
    requests: Arc<AtomicUsize>,
    bodies: Arc<Mutex<Vec<Value>>>,
    reply: Reply,
}

async fn validate(
    State(fake): State<Fake>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
    fake.bodies.lock().unwrap().push(body);
    (fake.reply)()
}

fn answer(body: Value) -> Reply {
    Arc::new(move || Json(body.clone()).into_response())
}

async fn serve(reply: Reply) -> (String, Fake) {
    let requests = Arc::new(AtomicUsize::new(0));
    let fake = Fake {
        requests: Arc::clone(&requests),
        bodies: Arc::default(),
        reply,
    };
    let app = Router::new()
        .route(
            &format!("/api/v1/organizations/{ORG}/repository-names"),
            get(|| async {
                Json(json!({ "repositories": [{ "id": REPOSITORY, "full_name": "acme/web" }] }))
            }),
        )
        .route(
            &format!("/v2/orgs/{ORG}/repos/{REPOSITORY}/config:validate"),
            post(validate),
        )
        .layer(axum::middleware::from_fn(
            move |request, next: axum::middleware::Next| {
                requests.fetch_add(1, Ordering::Relaxed);
                async move { next.run(request).await }
            },
        ))
        .with_state(fake.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{address}"), fake)
}

/// Runs `doctor` from a subdirectory of a checkout holding `yaml`, if any.
async fn doctor(origin: &str, yaml: Option<&str>, args: &[&str]) -> std::process::Output {
    let checkout = tempfile::tempdir().unwrap();
    if let Some(yaml) = yaml {
        std::fs::write(checkout.path().join(".proofline.yaml"), yaml).unwrap();
    }
    doctor_in(origin, checkout.path(), args).await
}

async fn doctor_in(origin: &str, root: &Path, args: &[&str]) -> std::process::Output {
    doctor_for(origin, root, "acme/web", args).await
}

async fn doctor_for(origin: &str, root: &Path, repo: &str, args: &[&str]) -> std::process::Output {
    std::fs::create_dir_all(root.join(".git")).unwrap();
    let nested = root.join("src");
    std::fs::create_dir_all(&nested).unwrap();
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .args(["--base-url", origin, "--org", ORG, "doctor", "--repo", repo])
        .args(args)
        .env("PROOFLINE_TOKEN", TOKEN)
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/proofline-test-unavailable-bus",
        )
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env_remove("NO_COLOR")
        .env_remove("CLICOLOR_FORCE")
        .env("TERM", "xterm")
        .env("PATH", "")
        .current_dir(&nested);
    tokio::time::timeout(
        std::time::Duration::from_secs(15),
        command.kill_on_drop(true).output(),
    )
    .await
    .unwrap()
    .unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The route's 422 for an invalid file.
fn invalid() -> Reply {
    refused(json!([
        {"key": "review.depth", "line": 3, "reason": "unknown variant `deepest`"},
        {"key": "review.mode", "line": null, "reason": "an organization rule locks this key"},
    ]))
}

/// The route's 422 with `errors`, which the published schema lets be empty.
fn refused(errors: Value) -> Reply {
    Arc::new(move || {
        let mut response = (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "type": "urn:proofline:api:v2:invalid_configuration",
                "title": "Unprocessable Entity",
                "status": 422,
                "detail": "Correct the listed errors in the configuration file.",
                "errors": errors,
                "notices": [],
            })),
        )
            .into_response();
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            "application/problem+json".parse().unwrap(),
        );
        response
    })
}

#[tokio::test]
async fn doctor_prints_each_invalid_key_and_exits_nonzero() {
    let (origin, fake) = serve(invalid()).await;
    let output = doctor(&origin, Some(YAML), &[]).await;
    assert_eq!(output.status.code(), Some(1), "{}", text(&output.stderr));
    assert_eq!(*fake.bodies.lock().unwrap(), [json!({"yaml": YAML})]);
    assert_eq!(
        text(&output.stdout),
        ".proofline.yaml:3: review.depth: unknown variant `deepest`\n\
         .proofline.yaml: review.mode: an organization rule locks this key\n",
        "{}",
        text(&output.stderr)
    );
    let styled = doctor(&origin, Some(YAML), &["--color=always"]).await;
    assert_eq!(styled.status.code(), Some(1));
    assert_eq!(
        text(&styled.stdout),
        "\u{1b}[1;31m.proofline.yaml:3:\u{1b}[0m review.depth: unknown variant `deepest`\n\
         \u{1b}[1;31m.proofline.yaml:\u{1b}[0m review.mode: an organization rule locks this key\n"
    );
}

#[tokio::test]
async fn doctor_json_lists_the_same_diagnostics() {
    let (origin, _) = serve(invalid()).await;
    let output = doctor(&origin, Some(YAML), &["--json"]).await;
    assert_eq!(output.status.code(), Some(1), "{}", text(&output.stderr));
    let printed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        printed,
        json!({
            "file": ".proofline.yaml",
            "status": "INVALID",
            "errors": [
                {"file": ".proofline.yaml", "line": 3, "key": "review.depth", "message": "unknown variant `deepest`"},
                {"file": ".proofline.yaml", "line": null, "key": "review.mode", "message": "an organization rule locks this key"},
            ],
            "notices": [],
        })
    );
}

#[tokio::test]
async fn doctor_accepts_a_valid_file() {
    let (origin, fake) = serve(answer(json!({"status": "VALID", "notices": []}))).await;
    let mut yaml = "version: 3\n#".to_owned();
    yaml.push_str(&"x".repeat(64 * 1024 - yaml.len()));
    let output = doctor(&origin, Some(&yaml), &[]).await;
    assert_eq!(*fake.bodies.lock().unwrap(), [json!({"yaml": yaml})]);
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        ".proofline.yaml has no invalid keys.\n"
    );
}

/// A 422 refusal with no located error still fails, in text and JSON, while
/// the 200 VALID control above passes.
#[tokio::test]
async fn doctor_fails_a_refusal_without_diagnostics() {
    let (origin, _) = serve(refused(json!([]))).await;
    let output = doctor(&origin, Some(YAML), &[]).await;
    assert_eq!(output.status.code(), Some(1), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        "Proofline refused .proofline.yaml without naming an invalid key.\n"
    );

    let output = doctor(&origin, Some(YAML), &["--json"]).await;
    assert_eq!(output.status.code(), Some(1), "{}", text(&output.stderr));
    let printed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        printed,
        json!({"file": ".proofline.yaml", "status": "INVALID", "errors": [], "notices": []})
    );
}

/// A 200 that does not say VALID is no validation: the command fails and
/// prints no result.
#[tokio::test]
async fn doctor_fails_an_answer_without_a_valid_status() {
    let (origin, _) = serve(answer(json!({"notices": []}))).await;
    for args in [&[][..], &["--json"]] {
        let output = doctor(&origin, Some(YAML), args).await;
        assert_eq!(output.status.code(), Some(1), "{}", text(&output.stderr));
        assert_eq!(text(&output.stdout), "");
        assert!(
            text(&output.stderr).contains("without a VALID status; the file was not checked"),
            "{}",
            text(&output.stderr)
        );
    }
}

/// With a repository ID in `--repo`, the API v2 validation is the only request.
#[tokio::test]
async fn doctor_with_a_repository_id_sends_only_the_validation() {
    let (origin, fake) = serve(answer(json!({
        "status": "VALID",
        "notices": [{"key": "legacy", "line": 2, "reason": "does nothing"}],
    })))
    .await;
    let checkout = tempfile::tempdir().unwrap();
    std::fs::write(checkout.path().join(".proofline.yaml"), YAML).unwrap();
    let output = doctor_for(&origin, checkout.path(), REPOSITORY, &[]).await;
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        ".proofline.yaml:2: notice: legacy: does nothing\n\
         .proofline.yaml has no invalid keys.\n"
    );
    assert_eq!(*fake.bodies.lock().unwrap(), [json!({"yaml": YAML})]);
    assert_eq!(fake.requests.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn doctor_without_a_file_names_the_checkout_and_sends_nothing() {
    let (origin, fake) = serve(invalid()).await;
    let output = doctor(&origin, None, &[]).await;
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(text(&output.stdout), format!("{ABSENT}\n"));
    assert!(fake.bodies.lock().unwrap().is_empty());

    // A branch that deletes its tracked file: the merge base still has one,
    // so the message speaks for this checkout alone.
    let checkout = tempfile::tempdir().unwrap();
    let git = |args: &[&str]| {
        let status = std::process::Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
            .args(args)
            .current_dir(checkout.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?}");
    };
    git(&["init", "--quiet"]);
    std::fs::write(checkout.path().join(".proofline.yaml"), YAML).unwrap();
    git(&["add", ".proofline.yaml"]);
    git(&["commit", "--quiet", "-m", "config"]);
    git(&["rm", "--quiet", ".proofline.yaml"]);
    let deleted = doctor_in(&origin, checkout.path(), &[]).await;
    assert!(deleted.status.success(), "{}", text(&deleted.stderr));
    assert_eq!(text(&deleted.stdout), format!("{ABSENT}\n"));
    assert_eq!(fake.requests.load(Ordering::Relaxed), 0);
    let json = doctor(&origin, None, &["--json"]).await;
    assert!(json.status.success());
    let printed: Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(printed["status"], "ABSENT");
    assert_eq!(printed["file"], Value::Null);
}

const ABSENT: &str = "No .proofline.yaml or .proofline.yml in this checkout, so the CLI checked nothing and sent nothing. A pull request's review reads the file at its merge base, which can still have one.";

async fn assert_local_refusal(checkout: &Path, filename: &str, reason: &str) {
    let (origin, fake) = serve(invalid()).await;
    let output = doctor_in(&origin, checkout, &["--json"]).await;
    assert_eq!(fake.requests.load(Ordering::Relaxed), 0);
    assert_eq!(output.status.code(), Some(1));
    let printed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(output.stderr.is_empty(), "{}", text(&output.stderr));
    assert_eq!(
        printed,
        json!({
            "file": filename,
            "status": "INVALID",
            "errors": [{"file": filename, "line": null, "key": "", "message": reason}],
            "notices": [],
        })
    );
}

#[tokio::test]
async fn doctor_reports_invalid_utf8_before_connecting() {
    let (origin, fake) = serve(invalid()).await;
    for filename in [".proofline.yaml", ".proofline.yml"] {
        let checkout = tempfile::tempdir().unwrap();
        std::fs::write(checkout.path().join(filename), b"\xff\xfev\0").unwrap();
        let reason = "configuration must be UTF-8 text";
        assert_local_refusal(checkout.path(), filename, reason).await;

        let output = doctor_in(&origin, checkout.path(), &[]).await;
        assert_eq!(fake.requests.load(Ordering::Relaxed), 0);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stderr.is_empty(), "{}", text(&output.stderr));
        assert_eq!(text(&output.stdout), format!("{filename}: {reason}\n"));
    }
}

#[tokio::test]
async fn doctor_rejects_an_oversized_file_before_connecting() {
    let checkout = tempfile::tempdir().unwrap();
    std::fs::write(
        checkout.path().join(".proofline.yml"),
        vec![b' '; 64 * 1024 + 1],
    )
    .unwrap();
    assert_local_refusal(
        checkout.path(),
        ".proofline.yml",
        "configuration exceeds the 64 KiB file limit",
    )
    .await;
}

#[tokio::test]
async fn doctor_checks_both_names_before_reading_either_entry() {
    let checkout = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(checkout.path().join(".proofline.yaml")).unwrap();
    assert_local_refusal(
        checkout.path(),
        ".proofline.yaml",
        "configuration entry must be a regular file",
    )
    .await;
    std::fs::write(checkout.path().join(".proofline.yml"), "").unwrap();
    assert_local_refusal(
        checkout.path(),
        ".proofline.yaml",
        "both .proofline.yaml and .proofline.yml exist; keep one configuration file",
    )
    .await;
}

#[cfg(unix)]
#[tokio::test]
async fn doctor_refuses_a_symbolic_link_before_connecting() {
    let checkout = tempfile::tempdir().unwrap();
    let target = checkout.path().join("empty");
    std::fs::write(&target, "").unwrap();
    std::os::unix::fs::symlink(target, checkout.path().join(".proofline.yaml")).unwrap();
    assert_local_refusal(
        checkout.path(),
        ".proofline.yaml",
        "configuration entry must be a regular file",
    )
    .await;
}

#[tokio::test]
async fn doctor_names_the_permission_a_refused_credential_lacks() {
    let (origin, _) = serve(Arc::new(|| {
        (
            StatusCode::FORBIDDEN,
            Json(json!({
                "title": "forbidden",
                "status": 403,
                "detail": "this API token needs the org:read scope\u{1b}[2J",
            })),
        )
            .into_response()
    }))
    .await;
    let output = doctor(&origin, Some(YAML), &[]).await;
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains("this API token needs the org:read scope"),
        "{stderr}"
    );
    assert!(
        stderr.ends_with("\nhint: to add the scope, run `proofline login --add-scope org:read`\n"),
        "{stderr}"
    );
    assert!(stderr.contains("scope\u{fffd}[2J"), "{stderr}");
    assert!(!stderr.contains('\u{1b}'), "{stderr}");

    let styled = doctor(&origin, Some(YAML), &["--color=always"]).await;
    assert_eq!(styled.status.code(), Some(1));
    assert!(styled.stdout.is_empty());
    assert_eq!(
        text(&styled.stderr),
        stderr
            .replacen("error:", "\u{1b}[1;31merror:\u{1b}[0m", 1)
            .replacen("\nhint:", "\n\u{1b}[1mhint:\u{1b}[0m", 1)
    );
}

/// A loopback v2 status route. The count covers every request the stand-in
/// receives, so an MCP discovery or a retry shows up in it.
async fn serve_status(reply: Reply) -> (String, Arc<Mutex<usize>>) {
    let reads = Arc::new(Mutex::new(0));
    let counted = Arc::clone(&reads);
    let app = Router::new()
        .route(
            &format!("/v2/orgs/{ORG}/status"),
            get(move |headers: HeaderMap| {
                let reply = Arc::clone(&reply);
                async move {
                    assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
                    reply()
                }
            }),
        )
        .layer(axum::middleware::from_fn(
            move |request, next: axum::middleware::Next| {
                *counted.lock().unwrap() += 1;
                async move { next.run(request).await }
            },
        ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{address}"), reads)
}

/// Runs `doctor --status` outside any checkout with an environment token for
/// `ORG`.
async fn doctor_status(origin: &str, args: &[&str]) -> std::process::Output {
    doctor_status_as(origin, &["--org", ORG], args).await
}

/// Runs `doctor --status` outside any checkout with an environment token and
/// the `global` options before the command.
async fn doctor_status_as(origin: &str, global: &[&str], args: &[&str]) -> std::process::Output {
    let directory = tempfile::tempdir().unwrap();
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .args(["--base-url", origin])
        .args(global)
        .args(["doctor", "--status"])
        .args(args)
        .env("PROOFLINE_TOKEN", TOKEN)
        .env_remove("PROOFLINE_ORGANIZATION_ID")
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env("PATH", "")
        .current_dir(directory.path());
    tokio::time::timeout(
        std::time::Duration::from_secs(15),
        command.kill_on_drop(true).output(),
    )
    .await
    .unwrap()
    .unwrap()
}

#[tokio::test]
async fn doctor_status_prints_the_v2_setup_gaps_without_a_checkout() {
    let status = json!({"gaps": [
        {"code": "GITHUB_APP_NOT_INSTALLED", "scope": {"kind": "organization"},
         "sentence": "Install the GitHub App.", "command": "proofline init"},
        {"code": "CODE_REVIEWS_OFF",
         "scope": {"kind": "repository", "repository_id": REPOSITORY, "full_name": "acme/web\u{1b}[2J"},
         "sentence": "Enable code reviews.", "command": "proofline config get --repo OWNER/REPO"},
    ]});
    let owner_gaps = json!({"gaps": [
        {"code": "GITHUB_APP_SUSPENDED", "scope": {"kind": "organization"},
         "sentence": "Restore the GitHub App.", "command": "proofline doctor --status"},
        {"code": "GITHUB_PERMISSIONS_PENDING", "scope": {"kind": "organization"},
         "sentence": "Accept the new permissions.", "command": "proofline doctor --status"}
    ]});
    let access_url = "https://github.com/organizations/acme/settings/installations/12345";
    let mut linked = owner_gaps.clone();
    linked["github_repository_access_url"] = json!(access_url);
    let owner_lines = format!(
        "Organization  Restore the GitHub App.  proofline --org {ORG} doctor --status\n\
         Organization  Accept the new permissions.  proofline --org {ORG} doctor --status\n"
    );
    let linked_lines = format!("{owner_lines}Manage GitHub access at {access_url}\n");
    let no_gaps = format!(
        "No setup gaps were reported. This view does not show waits such as the GitHub repository import. Run `proofline setup status --org {ORG}` for details.\n"
    );
    let expected_gaps = format!(
        "Organization  Install the GitHub App.  proofline --org {ORG} init\n\
         acme/web\u{FFFD}[2J  Enable code reviews.  proofline --org {ORG} config get --repo OWNER/REPO\n"
    );
    // The model and cloud gap sentences point to the setup blockers, so the
    // text names the setup read that carries them, once for any number.
    let blocker_gaps = json!({"gaps": [
        {"code": "REVIEW_MODEL_UNAVAILABLE", "scope": {"kind": "organization"},
         "sentence": "Read the model blocker.", "command": "proofline setup status --json"},
        {"code": "CLOUD_ACCESS_FAILING", "scope": {"kind": "organization"},
         "sentence": "Read the cloud blockers.", "command": "proofline setup status --json"},
    ]});
    let environment_gap = json!({"gaps": [
        {"code": "ENVIRONMENT_NOT_CONNECTED", "scope": {"kind": "organization"},
         "sentence": "Connect the environment.", "command": "proofline setup status --json"},
    ]});
    let details = format!(
        "The setup blockers hold the model and cloud details these gaps name. With your setup sign-in, run `proofline setup status --org {ORG} --json` to read them.\n"
    );
    let blocker_lines = format!(
        "Organization  Read the model blocker.  proofline --org {ORG} setup status --json\n\
         Organization  Read the cloud blockers.  proofline --org {ORG} setup status --json\n{details}"
    );
    let environment_lines = format!(
        "Organization  Connect the environment.  proofline --org {ORG} setup status --json\n{details}"
    );
    for (body, expected) in [
        (blocker_gaps, blocker_lines.as_str()),
        (environment_gap, environment_lines.as_str()),
        (status.clone(), expected_gaps.as_str()),
        (owner_gaps, owner_lines.as_str()),
        (linked, linked_lines.as_str()),
        // The v2 gap list is empty while the repository import runs.
        (json!({"gaps": []}), no_gaps.as_str()),
    ] {
        let (origin, reads) = serve_status(answer(body.clone())).await;
        let output = doctor_status(&origin, &[]).await;
        assert!(output.status.success(), "{}", text(&output.stderr));
        // Each printed command names the service the command selected.
        assert_eq!(
            text(&output.stdout),
            expected.replace("proofline ", &format!("proofline --base-url {origin} "))
        );
        let output = doctor_status(&origin, &["--json"]).await;
        assert!(output.status.success(), "{}", text(&output.stderr));
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap(),
            body
        );
        assert_eq!(*reads.lock().unwrap(), 2);
    }

    // A status mode reads no checkout, so it takes no repository.
    let (origin, reads) = serve_status(answer(status)).await;
    let output = doctor(&origin, Some(YAML), &["--status"]).await;
    assert_eq!(output.status.code(), Some(1), "{}", text(&output.stderr));
    assert!(text(&output.stderr).contains("cannot be used with"));
    assert_eq!(*reads.lock().unwrap(), 0);
}

#[tokio::test]
async fn doctor_status_names_the_scope_a_refused_credential_lacks() {
    let (origin, reads) = serve_status(Arc::new(|| {
        (
            StatusCode::FORBIDDEN,
            [(header::CONTENT_TYPE, "application/problem+json")],
            Json(json!({
                "title": "Forbidden",
                "status": 403,
                "detail": "this API token needs the org:read scope",
            })),
        )
            .into_response()
    }))
    .await;
    let output = doctor_status(&origin, &[]).await;
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = text(&output.stderr);
    assert!(stderr.contains("needs the org:read scope"), "{stderr}");
    assert!(
        stderr.contains(&format!(
            "proofline --base-url {origin} setup status --org {ORG}`, or add `--json` for the recorded blocker details"
        )),
        "{stderr}"
    );
    assert!(!stderr.contains("proofline login"), "{stderr}");
    // One read: no MCP discovery and no retry after the refusal.
    assert_eq!(*reads.lock().unwrap(), 1);
}

#[tokio::test]
async fn doctor_status_reports_an_unavailable_service_after_one_read() {
    let (origin, reads) = serve_status(Arc::new(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::CONTENT_TYPE, "application/problem+json")],
            Json(json!({
                "title": "Service Unavailable",
                "status": 503,
                "detail": "the status read is unavailable",
            })),
        )
            .into_response()
    }))
    .await;
    let output = doctor_status(&origin, &[]).await;
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains("the status read is unavailable"),
        "{stderr}"
    );
    assert_eq!(*reads.lock().unwrap(), 1);
}

#[tokio::test]
async fn doctor_status_refuses_an_environment_token_without_an_organization() {
    let (origin, reads) = serve_status(answer(json!({"gaps": []}))).await;
    let output = doctor_status_as(&origin, &[], &[]).await;
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = text(&output.stderr);
    assert!(stderr.contains("--org ORGANIZATION_ID"), "{stderr}");
    assert!(stderr.contains("PROOFLINE_ORGANIZATION_ID"), "{stderr}");
    assert_eq!(*reads.lock().unwrap(), 0);
}

/// Writes a credential file the CLI will read, with `mode` on the file.
#[cfg(unix)]
fn store_credential(config: &Path, origin: &str, scope: &str, mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;

    let directory = config.join("proofline");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let file = directory.join("credentials.json");
    std::fs::write(
        &file,
        json!({(origin): {
            "token": TOKEN, "organization_id": ORG, "scope": scope
        }})
        .to_string(),
    )
    .unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Runs `doctor --credentials --json` with `config` as the configuration
/// directory and no environment token, so a stored file is what the CLI reads.
async fn doctor_credentials(config: &Path, args: &[&str]) -> std::process::Output {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .args([
            "--base-url",
            "http://127.0.0.1:9",
            "--org",
            ORG,
            "doctor",
            "--credentials",
            "--json",
        ])
        .args(args)
        .env_remove("PROOFLINE_TOKEN")
        .env_remove("PROOFLINE_ORGANIZATION_ID")
        .env("XDG_CONFIG_HOME", config)
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/proofline-test-unavailable-bus",
        )
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env("PATH", "")
        .current_dir(config);
    tokio::time::timeout(
        std::time::Duration::from_secs(15),
        command.kill_on_drop(true).output(),
    )
    .await
    .unwrap()
    .unwrap()
}

#[tokio::test]
async fn doctor_credentials_reports_an_environment_token() {
    let directory = tempfile::tempdir().unwrap();
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .args([
            "--base-url",
            "http://127.0.0.1:9",
            "--org",
            ORG,
            "doctor",
            "--credentials",
            "--json",
        ])
        .env("PROOFLINE_TOKEN", TOKEN)
        .env("XDG_CONFIG_HOME", directory.path())
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/proofline-test-unavailable-bus",
        )
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env("PATH", "")
        .current_dir(directory.path());
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        command.kill_on_drop(true).output(),
    )
    .await
    .unwrap()
    .unwrap();

    assert!(output.status.success(), "{}", text(&output.stderr));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["source"], "environment");
    assert_eq!(report["organization"], ORG);
    // The CLI cannot read a Proofline token's scopes offline.
    assert_eq!(report["scopes"], Value::Null);
    assert_eq!(report["warnings"], json!([]));
}

#[cfg(unix)]
#[tokio::test]
async fn doctor_credentials_flags_an_over_broad_stored_sign_in() {
    let directory = tempfile::tempdir().unwrap();
    store_credential(
        directory.path(),
        "http://127.0.0.1:9",
        "reviews:read findings:read setup:write org:configure",
        0o600,
    );

    let output = doctor_credentials(directory.path(), &[]).await;

    assert!(output.status.success(), "{}", text(&output.stderr));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["source"], "file");
    assert_eq!(report["organization"], ORG);
    assert_eq!(
        report["scopes"],
        json!([
            "reviews:read",
            "findings:read",
            "setup:write",
            "org:configure"
        ])
    );
    assert_eq!(report["file"]["mode"], "0600");
    assert_eq!(report["file"]["owner_only"], true);
    let warnings = report["warnings"].as_array().unwrap();
    assert!(
        warnings
            .iter()
            .any(|warning| warning.as_str().unwrap().contains(
                "setup:write, org:configure, which the read-only review commands do not need"
            )),
        "{warnings:?}"
    );
    assert!(
        report["hint"]
            .as_str()
            .unwrap()
            .contains("proofline login --scope \"reviews:read findings:read guidance:read\""),
        "{}",
        report["hint"]
    );
}

#[cfg(unix)]
#[tokio::test]
async fn doctor_credentials_refuses_a_file_other_users_can_read() {
    let directory = tempfile::tempdir().unwrap();
    store_credential(
        directory.path(),
        "http://127.0.0.1:9",
        "reviews:read findings:read guidance:read",
        0o644,
    );

    let output = doctor_credentials(directory.path(), &[]).await;

    assert_eq!(output.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["source"], "none");
    assert_eq!(report["file"]["mode"], "0644");
    assert_eq!(report["file"]["owner_only"], false);
    let warnings = report["warnings"].as_array().unwrap();
    assert!(
        warnings.iter().any(|warning| warning
            .as_str()
            .unwrap()
            .contains("reachable by other users")),
        "{warnings:?}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn doctor_credentials_strict_fails_on_a_warning() {
    let directory = tempfile::tempdir().unwrap();
    store_credential(
        directory.path(),
        "http://127.0.0.1:9",
        "reviews:read findings:read setup:write org:configure",
        0o600,
    );

    let output = doctor_credentials(directory.path(), &["--strict"]).await;

    assert_eq!(output.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(!report["warnings"].as_array().unwrap().is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn doctor_credentials_strict_passes_clean_read_scopes() {
    let directory = tempfile::tempdir().unwrap();
    store_credential(
        directory.path(),
        "http://127.0.0.1:9",
        "reviews:read findings:read guidance:read",
        0o600,
    );

    let output = doctor_credentials(directory.path(), &["--strict"]).await;

    assert!(output.status.success(), "{}", text(&output.stderr));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["warnings"], json!([]));
}

/// Runs `doctor --credentials` in text mode, with `config` as the
/// configuration directory and no environment token.
async fn doctor_credentials_text(config: &Path) -> std::process::Output {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .args([
            "--base-url",
            "http://127.0.0.1:9",
            "--org",
            ORG,
            "doctor",
            "--credentials",
        ])
        .env_remove("PROOFLINE_TOKEN")
        .env_remove("PROOFLINE_ORGANIZATION_ID")
        .env("XDG_CONFIG_HOME", config)
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/proofline-test-unavailable-bus",
        )
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env("PATH", "")
        .current_dir(config);
    tokio::time::timeout(
        std::time::Duration::from_secs(15),
        command.kill_on_drop(true).output(),
    )
    .await
    .unwrap()
    .unwrap()
}

#[cfg(unix)]
#[tokio::test]
async fn doctor_credentials_text_reports_source_scopes_and_a_hint() {
    let directory = tempfile::tempdir().unwrap();
    store_credential(
        directory.path(),
        "http://127.0.0.1:9",
        "reviews:read findings:read setup:write org:configure",
        0o600,
    );

    let output = doctor_credentials_text(directory.path()).await;
    let stdout = text(&output.stdout);

    assert!(output.status.success(), "{stdout}");
    assert!(stdout.contains("source: file"), "{stdout}");
    assert!(stdout.contains(&format!("organization: {ORG}")), "{stdout}");
    assert!(
        stdout.contains("scopes: reviews:read findings:read setup:write org:configure"),
        "{stdout}"
    );
    assert!(stdout.contains("warning:"), "{stdout}");
    assert!(stdout.contains("hint: proofline login --scope"), "{stdout}");
}

#[cfg(unix)]
#[tokio::test]
async fn doctor_credentials_text_never_prints_an_environment_token() {
    let directory = tempfile::tempdir().unwrap();
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .args([
            "--base-url",
            "http://127.0.0.1:9",
            "--org",
            ORG,
            "doctor",
            "--credentials",
        ])
        .env("PROOFLINE_TOKEN", TOKEN)
        .env("XDG_CONFIG_HOME", directory.path())
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/proofline-test-unavailable-bus",
        )
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env("PATH", "")
        .current_dir(directory.path());

    let output = command.output().await.unwrap();
    let stdout = text(&output.stdout);
    let stderr = text(&output.stderr);

    assert!(stdout.contains("source: environment"), "{stdout}");
    assert!(!stdout.contains(TOKEN), "{stdout}");
    assert!(!stderr.contains(TOKEN), "{stderr}");
}

#[tokio::test]
async fn strict_requires_credentials() {
    let directory = tempfile::tempdir().unwrap();
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .args([
            "--base-url",
            "http://127.0.0.1:9",
            "--org",
            ORG,
            "doctor",
            "--strict",
        ])
        .env_remove("PROOFLINE_TOKEN")
        .env("XDG_CONFIG_HOME", directory.path())
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env("PATH", "")
        .current_dir(directory.path());

    let output = command.output().await.unwrap();

    assert!(!output.status.success());
    assert!(
        text(&output.stderr).contains("--credentials"),
        "{}",
        text(&output.stderr)
    );
}

#[cfg(unix)]
#[tokio::test]
async fn doctor_credentials_json_has_the_documented_shape() {
    let directory = tempfile::tempdir().unwrap();
    store_credential(
        directory.path(),
        "http://127.0.0.1:9",
        "reviews:read findings:read setup:write org:configure",
        0o600,
    );

    let output = doctor_credentials(directory.path(), &[]).await;

    assert!(output.status.success(), "{}", text(&output.stderr));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["source"], "file");
    assert_eq!(report["organization"], ORG);
    assert_eq!(
        report["scopes"],
        json!([
            "reviews:read",
            "findings:read",
            "setup:write",
            "org:configure"
        ])
    );
    assert!(
        report["file"]["path"]
            .as_str()
            .unwrap()
            .ends_with("proofline/credentials.json")
    );
    assert_eq!(report["file"]["mode"], "0600");
    assert_eq!(report["file"]["owner_only"], true);
    assert!(!report["warnings"].as_array().unwrap().is_empty());
    assert!(
        report["hint"]
            .as_str()
            .unwrap()
            .contains("proofline login --scope")
    );
}

/// Writes `entries` as the credential file, with the directory and file
/// permissions the loader accepts.
fn store_entries(config: &Path, entries: Value) {
    use std::os::unix::fs::PermissionsExt as _;

    let directory = config.join("proofline");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let file = directory.join("credentials.json");
    std::fs::write(&file, entries.to_string()).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn doctor_credentials_explains_an_mcp_only_sign_in() {
    let directory = tempfile::tempdir().unwrap();
    store_entries(
        directory.path(),
        json!({
            "http://127.0.0.1:9#clerk-mcp": {
                "token": TOKEN,
                "organization_id": ORG,
                "scope": "findings:read"
            }
        }),
    );

    let output = doctor_credentials(directory.path(), &[]).await;

    assert_eq!(output.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["source"], "none");
    let warnings: Vec<&str> = report["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|warning| warning.as_str().unwrap())
        .collect();
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("MCP-only sign-in")),
        "{warnings:?}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn doctor_credentials_does_not_claim_mcp_only_with_a_device_sign_in() {
    let directory = tempfile::tempdir().unwrap();
    store_entries(
        directory.path(),
        json!({
            "http://127.0.0.1:9": {
                "token": TOKEN,
                "organization_id": ORG,
                "scope": "reviews:read findings:read guidance:read"
            },
            "http://127.0.0.1:9#clerk-mcp": {
                "token": TOKEN,
                "organization_id": ORG,
                "scope": "findings:read"
            }
        }),
    );

    let output = doctor_credentials(directory.path(), &[]).await;

    assert!(output.status.success(), "{}", text(&output.stderr));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["source"], "file");
    let warnings: Vec<&str> = report["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|warning| warning.as_str().unwrap())
        .collect();
    assert!(
        !warnings
            .iter()
            .any(|warning| warning.contains("MCP-only sign-in")),
        "{warnings:?}"
    );
}
