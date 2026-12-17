//! `proofline doctor` against a loopback stand-in for the API v2 validate
//! route: invalid keys, a valid file, no file, a repository ID that needs no
//! lookup, full paths and source remotes, and a refused credential. Status mode uses a loopback
//! API v2 status route.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};

const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
const TOKEN: &str = "pld_secretsecretsecret";
const REPOSITORY: &str = "0190f3a0-0000-7000-8000-000000000022";
const YAML: &str = "version: 3\nexclude_generated: true\nstrictness: STRICT\n";

type Reply = Arc<dyn Fn() -> Response + Send + Sync>;

#[derive(Clone)]
struct Fake {
    requests: Arc<AtomicUsize>,
    selectors: Arc<Mutex<Vec<Value>>>,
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

async fn validate_named(
    state: State<Fake>,
    Query(query): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
    body: Json<Value>,
) -> Response {
    state.selectors.lock().unwrap().push(json!(query));
    validate(state, headers, body).await
}

fn answer(body: Value) -> Reply {
    Arc::new(move || Json(body.clone()).into_response())
}

async fn serve(reply: Reply) -> (String, Fake) {
    let requests = Arc::new(AtomicUsize::new(0));
    let fake = Fake {
        requests: Arc::clone(&requests),
        selectors: Arc::default(),
        bodies: Arc::default(),
        reply,
    };
    let app = Router::new()
        .route(
            &format!("/v2/orgs/{ORG}/repos/config:validate"),
            post(validate_named),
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
    doctor_for(origin, root, &["--repo", "acme/web"], args).await
}

async fn doctor_for(
    origin: &str,
    root: &Path,
    selector: &[&str],
    args: &[&str],
) -> std::process::Output {
    std::fs::create_dir_all(root.join(".git")).unwrap();
    let nested = root.join("src");
    std::fs::create_dir_all(&nested).unwrap();
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .args(["--base-url", origin, "--org", ORG, "doctor"])
        .args(selector)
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
        .env_remove("PROOFLINE_SOURCE_PROVIDER")
        .current_dir(&nested);
    if selector.contains(&"--repo") {
        command.env("PATH", "");
    }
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
        {"key": "strictness", "line": 3, "reason": "must be LOW, DEFAULT or HIGH"},
        {"key": "exclude_generated", "line": null, "reason": "an organization rule locks this key"},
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
        ".proofline.yaml:3: strictness: must be LOW, DEFAULT or HIGH\n\
         .proofline.yaml: exclude_generated: an organization rule locks this key\n",
        "{}",
        text(&output.stderr)
    );
    let styled = doctor(&origin, Some(YAML), &["--color=always"]).await;
    assert_eq!(styled.status.code(), Some(1));
    assert_eq!(
        text(&styled.stdout),
        "\u{1b}[1;31m.proofline.yaml:3:\u{1b}[0m strictness: must be LOW, DEFAULT or HIGH\n\
         \u{1b}[1;31m.proofline.yaml:\u{1b}[0m exclude_generated: an organization rule locks this key\n"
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
                {"file": ".proofline.yaml", "line": 3, "key": "strictness", "message": "must be LOW, DEFAULT or HIGH"},
                {"file": ".proofline.yaml", "line": null, "key": "exclude_generated", "message": "an organization rule locks this key"},
            ],
            "notices": [],
        })
    );
}

#[tokio::test]
async fn doctor_json_escapes_terminal_controls_and_keeps_the_values() {
    let reason = "unknown variant \u{202e}`deepest`\u{1b}[2J";
    let (origin, _) = serve(refused(json!([
        {"key": "review.depth", "line": 3, "reason": reason},
    ])))
    .await;
    let output = doctor(&origin, Some(YAML), &["--json"]).await;
    assert_eq!(output.status.code(), Some(1), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    assert!(
        !stdout.contains('\u{202e}') && !stdout.contains('\u{1b}'),
        "{stdout:?}"
    );
    assert!(stdout.contains(r"\u202e"), "{stdout}");
    let printed: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(printed["errors"][0]["message"], reason);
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

#[tokio::test]
async fn doctor_validates_a_full_path_and_qualified_remotes_with_one_request_each() {
    let (origin, fake) = serve(answer(json!({"status":"VALID","notices":[]}))).await;
    let checkout = tempfile::tempdir().unwrap();
    let root = checkout.path();
    for args in [
        &["init", "--quiet"][..],
        &["remote", "add", "origin", "git@git.acme.test:acme/web.git"],
        &[
            "remote",
            "add",
            "upstream",
            "https://gitlab.com/group/sub/project.git",
        ],
    ] {
        assert!(
            std::process::Command::new("git")
                .args(args)
                .current_dir(root)
                .status()
                .unwrap()
                .success()
        );
    }
    std::fs::write(root.join(".proofline.yaml"), YAML).unwrap();
    let enterprise = json!({"provider":"github","host":"git.acme.test","full_name":"acme/web"});
    let gitlab = json!({"provider":"gitlab","host":"gitlab.com","full_name":"group/sub/project"});
    for (selector, expected) in [
        (&["--repo", "acme/web"][..], json!({"full_name":"acme/web"})),
        (
            &["--repo", "group/sub/project"],
            json!({"full_name":"group/sub/project"}),
        ),
        (&[], enterprise.clone()),
        (&["--remote", "upstream"], gitlab),
        (&["--repo", "git@git.acme.test:acme/web.git"], enterprise),
    ] {
        let output = doctor_for(&origin, root, selector, &[]).await;
        assert!(output.status.success(), "{}", text(&output.stderr));
        assert_eq!(fake.selectors.lock().unwrap().pop(), Some(expected));
    }
    assert_eq!(fake.requests.load(Ordering::Relaxed), 5);
    assert_eq!(fake.bodies.lock().unwrap().len(), 5);
}

/// A remote whose host settles no provider is validated under each provider
/// in turn until one has the repository: GitHub Enterprise Server on the first
/// request, a self-managed GitLab on the second. A host no provider has, and
/// an explicit provider that does not have it, fail without a result.
#[tokio::test]
async fn doctor_validates_an_unrecognized_host_under_the_provider_that_has_it() {
    for (registered, selector, asked, valid) in [
        (Some("github"), &[][..], &["github"][..], true),
        (Some("gitlab"), &[], &["github", "gitlab"], true),
        (Some("git"), &[], &["github", "gitlab", "git"], true),
        (None, &[], &["github", "gitlab", "git"], false),
        (
            Some("gitlab"),
            &["--source-provider", "gitlab"],
            &["gitlab"],
            true,
        ),
        (
            Some("gitlab"),
            &["--source-provider", "github"],
            &["github"],
            false,
        ),
    ] {
        // The stand-in answers the n-th request as the provider asked n-th.
        let turn = Arc::new(AtomicUsize::new(0));
        let (origin, fake) = serve(Arc::new(move || {
            let provider = asked[turn.fetch_add(1, Ordering::Relaxed)];
            if Some(provider) == registered {
                return Json(json!({"status":"VALID","notices":[]})).into_response();
            }
            (
                StatusCode::NOT_FOUND,
                Json(json!({
                    "type": "urn:proofline:api:v2:not_found",
                    "title": "Not Found",
                    "status": 404,
                    "detail": "Not found.",
                })),
            )
                .into_response()
        }))
        .await;
        let checkout = tempfile::tempdir().unwrap();
        let root = checkout.path();
        for args in [
            &["init", "--quiet"][..],
            &[
                "remote",
                "add",
                "origin",
                "git@code.example.test:group/sub/project.git",
            ],
        ] {
            let status = std::process::Command::new("git")
                .args(args)
                .current_dir(root)
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?}");
        }
        std::fs::write(root.join(".proofline.yaml"), YAML).unwrap();
        let output = doctor_for(&origin, root, selector, &[]).await;
        let stderr = text(&output.stderr);
        let case = format!("{registered:?} {selector:?}: {stderr}");
        assert_eq!(output.status.success(), valid, "{case}");
        let sent: Vec<Value> = asked
            .iter()
            .map(|provider| {
                json!({"provider": provider, "host": "code.example.test", "full_name": "group/sub/project"})
            })
            .collect();
        assert_eq!(*fake.selectors.lock().unwrap(), sent, "{case}");
        if registered.is_none() {
            assert!(
                stderr.contains("registers no repository group/sub/project on code.example.test")
                    && stderr.contains("--source-provider")
                    && stderr.contains("PROOFLINE_SOURCE_PROVIDER"),
                "{case}"
            );
        }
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
    let output = doctor_for(&origin, checkout.path(), &["--repo", REPOSITORY], &[]).await;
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

const ABSENT: &str = "No .proofline.yaml or .proofline.yml in this checkout, so the CLI checked nothing and sent nothing. A change's review reads the file at its merge base, which can still have one.";

fn absent(change: &str) -> String {
    ABSENT.replacen("A change's", &format!("A {change}'s"), 1)
}

#[tokio::test]
async fn doctor_without_a_file_names_the_change_in_the_remotes_provider_noun() {
    let (origin, fake) = serve(invalid()).await;
    for (remote, change) in [
        ("https://github.com/acme/web.git", "pull request"),
        ("git@gitlab.com:acme/web.git", "merge request"),
        // Before a file exists the CLI sends nothing, so a host that settles
        // no provider gets the neutral noun: GitHub Enterprise Server and a
        // self-managed GitLab alike.
        ("https://github.example.com/acme/web.git", "change"),
        ("git@code.example.com:group/sub/project.git", "change"),
    ] {
        let checkout = tempfile::tempdir().unwrap();
        for args in [
            &["init", "--quiet"][..],
            &["remote", "add", "origin", remote],
        ] {
            let status = std::process::Command::new("git")
                .args(args)
                .current_dir(checkout.path())
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?}");
        }
        let output = doctor_for(&origin, checkout.path(), &[], &[]).await;
        assert!(output.status.success(), "{}", text(&output.stderr));
        assert_eq!(
            text(&output.stdout),
            format!("{}\n", absent(change)),
            "{remote}"
        );
    }
    // A host-qualified --repo names the provider without reading git.
    let checkout = tempfile::tempdir().unwrap();
    let selector = ["--repo", "gitlab.com:acme/web"];
    let output = doctor_for(&origin, checkout.path(), &selector, &[]).await;
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        format!("{}\n", absent("merge request"))
    );
    assert_eq!(fake.requests.load(Ordering::Relaxed), 0);
}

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
                "code": "scope_required",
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
    // `PROOFLINE_TOKEN` blocks login, so it is replaced or unset first.
    assert!(
        stderr.ends_with(&format!("\nhint: replace `PROOFLINE_TOKEN` with a token that has the org:read scope, or unset it and run `{} --base-url {origin} --org {ORG} login --add-scope org:read`\n", program_word())),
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

#[tokio::test]
async fn doctor_reports_validation_refusals_with_only_the_supported_hint() {
    for (status, problem_type, code, detail, hint) in [
        (
            StatusCode::FORBIDDEN,
            None,
            None,
            "this API token needs the org:read scope",
            Some(
                "replace `PROOFLINE_TOKEN` with a token that has the org:read scope, or unset it and run `PROGRAM --base-url ORIGIN --org ORG login --add-scope org:read`",
            ),
        ),
        (
            StatusCode::UNAUTHORIZED,
            None,
            None,
            "authentication required; sign in at /auth/github/start",
            Some("replace `PROOFLINE_TOKEN` with a valid token for this organization"),
        ),
        (
            StatusCode::UNAUTHORIZED,
            None,
            None,
            "The Proofline token has expired.",
            Some("replace `PROOFLINE_TOKEN` with a valid token for this organization"),
        ),
        (
            StatusCode::FORBIDDEN,
            None,
            Some("repository_write_access_required"),
            "this needs your GitHub write access to the repository",
            Some("ask a repository administrator for write access"),
        ),
        (
            StatusCode::FORBIDDEN,
            None,
            Some("repository_write_access_required"),
            "this needs your GitLab project write access",
            Some("ask a repository administrator for write access"),
        ),
        (
            StatusCode::FORBIDDEN,
            None,
            Some("sso_required"),
            "acme requires single sign-on",
            Some("complete single sign-on in the Proofline console, then retry"),
        ),
        (
            StatusCode::FORBIDDEN,
            None,
            None,
            "This credential has org:read but needs additional authorization.",
            None,
        ),
        (
            StatusCode::NOT_FOUND,
            Some("urn:proofline:api:v2:not_found"),
            None,
            "Not found.",
            None,
        ),
        (
            StatusCode::FORBIDDEN,
            None,
            Some("private_beta_required"),
            "Repository validation is in private beta.",
            None,
        ),
    ] {
        let (origin, fake) = serve(Arc::new(move || {
            (
                status,
                [(header::CONTENT_TYPE, "application/problem+json")],
                Json(json!({
                    "type": problem_type,
                    "title": status.canonical_reason(),
                    "status": status.as_u16(),
                    "code": code,
                    "detail": detail,
                })),
            )
                .into_response()
        }))
        .await;
        let checkout = tempfile::tempdir().unwrap();
        std::fs::write(checkout.path().join(".proofline.yaml"), YAML).unwrap();
        let output = doctor_for(
            &origin,
            checkout.path(),
            &["--repo", REPOSITORY],
            &["--json"],
        )
        .await;
        assert_eq!(output.status.code(), Some(1), "{detail}");
        assert!(output.stdout.is_empty(), "{detail}");
        assert_eq!(fake.requests.load(Ordering::Relaxed), 1, "{detail}");
        assert_eq!(*fake.bodies.lock().unwrap(), [json!({"yaml": YAML})]);

        let stderr = text(&output.stderr);
        assert!(stderr.contains(detail), "{stderr}");
        assert_eq!(
            stderr.lines().find_map(|line| line.strip_prefix("hint: ")),
            hint.map(|hint| hint
                .replace("PROGRAM", &program_word())
                .replace("ORIGIN", &origin)
                .replace("ORG", ORG))
                .as_deref(),
            "{stderr}"
        );
        if status == StatusCode::NOT_FOUND {
            assert_eq!(
                stderr,
                format!("error: {origin} returned HTTP 404: {detail}\n")
            );
        }
        if code == Some("private_beta_required") {
            assert!(
                stderr.contains("Settings → Workspace → General & Notifications → Private beta"),
                "{stderr}"
            );
        }
    }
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

fn program_word() -> String {
    let path = env!("CARGO_BIN_EXE_proofline");
    if cfg!(windows) {
        format!("& \"{path}\"")
    } else if path
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'-' | b'_'))
    {
        path.to_owned()
    } else {
        format!("'{}'", path.replace('\'', r"'\''"))
    }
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
    let linked_lines = format!(
        "{owner_lines}Manage GitHub access in the existing installation's settings at {access_url}\n"
    );
    let expected_gaps = format!(
        "Organization  Install the GitHub App.  proofline --org {ORG} init\n\
         acme/web\u{FFFD}[2J  Enable code reviews.  proofline --org {ORG} config get --repo OWNER/REPO\n"
    );
    // A missing App prints the recorded install page, which also shows a
    // request waiting for approval; a legacy response without it, or an
    // address that is not HTTPS, leaves the gap's command alone.
    let install_url = "https://github.com/apps/proofline/installations/new?state=abc";
    let mut missing = status.clone();
    missing["github_app_install_url"] = json!(install_url);
    let missing_lines = format!(
        "{expected_gaps}Install the GitHub App, or see a request waiting for an organization owner's approval, at {install_url}\n"
    );
    let request_url = "https://github.com/organizations/acme/settings/installations/requests/7";
    let mut pending = status.clone();
    pending["github_app_install_url"] = json!(request_url);
    let pending_lines = missing_lines.replace(install_url, request_url);
    let mut unusable = status.clone();
    unusable["github_app_install_url"] = json!("javascript:alert(1)");
    // Each address keeps its own label when a read carries both.
    let mut both = missing.clone();
    both["github_repository_access_url"] = json!(access_url);
    let both_lines = format!(
        "{missing_lines}Manage GitHub access in the existing installation's settings at {access_url}\n"
    );
    // The install page names no installation step once the App gap closed.
    let mut closed = owner_gaps.clone();
    closed["github_app_install_url"] = json!(install_url);
    let no_gaps = format!(
        "No setup gaps were reported. This view does not show waits such as an import still running. Run `proofline setup status --org {ORG}` for details.\n"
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
        (missing, missing_lines.as_str()),
        (pending, pending_lines.as_str()),
        (unusable, expected_gaps.as_str()),
        (both, both_lines.as_str()),
        (closed, owner_lines.as_str()),
        (owner_gaps, owner_lines.as_str()),
        (linked, linked_lines.as_str()),
        // The v2 gap list is empty while an import runs, and the read names
        // no provider, so a GitHub, GitLab.com or self-managed GitLab
        // organization reads the same provider-neutral sentence.
        (json!({"gaps": []}), no_gaps.as_str()),
        (
            json!({"gaps": [], "github_repository_access_url": "https://gitlab.com/acme"}),
            no_gaps.as_str(),
        ),
        (
            json!({"gaps": [], "github_repository_access_url": "https://gitlab.example.com/acme"}),
            no_gaps.as_str(),
        ),
    ] {
        let (origin, reads) = serve_status(answer(body.clone())).await;
        let output = doctor_status(&origin, &[]).await;
        assert!(output.status.success(), "{}", text(&output.stderr));
        // Each printed command names the running CLI (PATH is empty) and the
        // selected service.
        let program = program_word();
        assert_eq!(
            text(&output.stdout),
            expected.replace("proofline ", &format!("{program} --base-url {origin} "))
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

/// A root bundle given only with `--ca-cert` reaches each command the status
/// view prints as its absolute path, so a copy run from a repository checkout
/// keeps the read's trust. An inherited `PROOFLINE_CA_CERT` stays in the
/// environment, and a read without a bundle names none.
#[cfg(unix)]
#[tokio::test]
async fn doctor_status_carries_an_explicit_ca_bundle_into_copied_commands() {
    let home = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(home.path()).unwrap();
    let read = home.join("read");
    let checkout = home.join("repository checkout");
    std::fs::create_dir_all(read.join("corp certs")).unwrap();
    std::fs::create_dir_all(&checkout).unwrap();
    std::fs::copy(
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ca-cert.pem"),
        read.join("corp certs/it's root.pem"),
    )
    .unwrap();
    let relative = "corp certs/it's root.pem";
    let absolute = read.join(relative).display().to_string();
    let quoted = format!("'{}'", absolute.replace('\'', r"'\''"));
    let run = |origin: &str, directory: &Path, ca_cert: Option<&str>, inherited: bool| {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
        command
            .args(["--base-url", origin, "--org", ORG])
            .env("PROOFLINE_TOKEN", TOKEN)
            .env_remove("PROOFLINE_ORGANIZATION_ID")
            .env_remove("PROOFLINE_CA_CERT")
            .env("PROOFLINE_NO_UPDATE_CHECK", "1")
            .env("PATH", "")
            .current_dir(directory)
            .kill_on_drop(true);
        match (ca_cert, inherited) {
            (Some(ca_cert), true) => {
                command.env("PROOFLINE_CA_CERT", ca_cert);
            }
            (Some(ca_cert), false) => {
                command.args(["--ca-cert", ca_cert]);
            }
            (None, _) => {}
        }
        command.args(["doctor", "--status"]);
        async move {
            tokio::time::timeout(std::time::Duration::from_secs(15), command.output())
                .await
                .unwrap()
                .unwrap()
        }
    };

    let program = program_word();
    let gaps = json!({"gaps": [
        {"code": "GITHUB_APP_SUSPENDED", "scope": {"kind": "organization"},
         "sentence": "Restore the GitHub App.", "command": "proofline doctor --status"},
    ]});
    let (origin, reads) = serve_status(answer(gaps)).await;
    let gap_command =
        format!("{program} --base-url {origin} --org {ORG} --ca-cert {quoted} doctor --status");
    let output = run(&origin, &read, Some(relative), false).await;
    assert!(output.status.success(), "{}", text(&output.stderr));
    let printed = text(&output.stdout);
    assert_eq!(
        printed,
        format!("Organization  Restore the GitHub App.  {gap_command}\n")
    );

    // The copy runs as printed from the checkout, where PATH is empty and the
    // relative CA path names nothing.
    let mut shell = tokio::process::Command::new("/bin/sh");
    shell
        .args(["-c", &gap_command])
        .env("PATH", "")
        .env("PROOFLINE_TOKEN", TOKEN)
        .env_remove("PROOFLINE_ORGANIZATION_ID")
        .env_remove("PROOFLINE_CA_CERT")
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .current_dir(&checkout)
        .kill_on_drop(true);
    let output = tokio::time::timeout(std::time::Duration::from_secs(15), shell.output())
        .await
        .unwrap()
        .unwrap();
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(text(&output.stdout), printed);

    let bare = printed.replace(&format!(" --ca-cert {quoted}"), "");
    for inherited in [
        run(&origin, &read, Some(relative), true).await,
        run(&origin, &read, None, false).await,
    ] {
        assert!(inherited.status.success(), "{}", text(&inherited.stderr));
        assert_eq!(text(&inherited.stdout), bare);
    }
    assert_eq!(*reads.lock().unwrap(), 4);

    // The empty-set sentence names the setup read with the same CLI and trust.
    let (origin, _) = serve_status(answer(json!({"gaps": []}))).await;
    let output = run(&origin, &read, Some(relative), false).await;
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert!(
        text(&output.stdout).contains(&format!(
            "Run `{program} --base-url {origin} --ca-cert {quoted} setup status --org {ORG}` for details."
        )),
        "{}",
        text(&output.stdout)
    );
}

#[cfg(unix)]
#[tokio::test]
async fn doctor_status_copied_commands_follow_the_running_cli_across_path_and_spaces() {
    use std::ffi::OsStr;
    use std::os::unix::fs::PermissionsExt as _;

    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let spaced_bin = root.join("my cli");
    let shadow_bin = root.join("shadow");
    std::fs::create_dir_all(&spaced_bin).unwrap();
    std::fs::create_dir_all(&shadow_bin).unwrap();
    let binary = spaced_bin.join("proofline");
    if std::fs::hard_link(env!("CARGO_BIN_EXE_proofline"), &binary).is_err() {
        std::fs::copy(env!("CARGO_BIN_EXE_proofline"), &binary).unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let shadow = shadow_bin.join("proofline");
    std::fs::write(&shadow, "#!/bin/sh\nexit 99\n").unwrap();
    std::fs::set_permissions(&shadow, std::fs::Permissions::from_mode(0o755)).unwrap();

    let cert_dir = root.join("corp certs");
    std::fs::create_dir_all(&cert_dir).unwrap();
    let bundle = cert_dir.join("it's root.pem");
    std::fs::copy(
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ca-cert.pem"),
        &bundle,
    )
    .unwrap();
    let quoted_binary = format!("'{}'", binary.display());
    let quoted_bundle = format!("'{}'", bundle.display().to_string().replace('\'', r"'\''"));

    let body = json!({"gaps": [
        {"code": "CLOUD_ACCESS_FAILING", "scope": {"kind": "organization"},
         "sentence": "Read the cloud blockers.", "command": "proofline doctor --status"},
    ]});
    let (origin, reads) = serve_status(answer(body.clone())).await;

    let run = |path: &OsStr, extra: &[&str]| {
        let mut command = tokio::process::Command::new(&binary);
        command
            .args([
                "--base-url",
                &origin,
                "--org",
                ORG,
                "--ca-cert",
                bundle.to_str().unwrap(),
                "doctor",
                "--status",
            ])
            .args(extra)
            .env("PATH", path)
            .env("PROOFLINE_TOKEN", TOKEN)
            .env_remove("PROOFLINE_ORGANIZATION_ID")
            .env_remove("PROOFLINE_CA_CERT")
            .env("PROOFLINE_NO_UPDATE_CHECK", "1")
            .current_dir(&root)
            .kill_on_drop(true);
        async move {
            tokio::time::timeout(std::time::Duration::from_secs(15), async move {
                // On Linux, a sibling test thread that forks while a copied
                // binary's write descriptor is open can briefly trigger
                // `ETXTBSY` until the child reaches `execve`.
                loop {
                    match command.output().await {
                        Ok(output) => return output,
                        Err(error) if error.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                            tokio::task::yield_now().await;
                        }
                        Err(error) => panic!("failed to run command: {error}"),
                    }
                }
            })
            .await
            .unwrap()
        }
    };

    for (path, expected_program) in [
        (OsStr::new(""), quoted_binary.as_str()),
        (shadow_bin.as_os_str(), quoted_binary.as_str()),
        (spaced_bin.as_os_str(), "proofline"),
    ] {
        let output = run(path, &[]).await;
        assert!(output.status.success(), "{}", text(&output.stderr));
        let stdout = text(&output.stdout);
        let expected_gap = format!(
            "{expected_program} --base-url {origin} --org {ORG} --ca-cert {quoted_bundle} doctor --status"
        );
        let expected_details = format!(
            "{expected_program} --base-url {origin} --ca-cert {quoted_bundle} setup status --org {ORG} --json"
        );
        assert_eq!(
            stdout,
            format!(
                "Organization  Read the cloud blockers.  {expected_gap}\n\
                 The setup blockers hold the model and cloud details these gaps name. With your setup sign-in, run `{expected_details}` to read them.\n"
            )
        );

        // Execute the copied gap command in a shell with the same PATH so a
        // shadowing binary would fail with exit 99 if selected.
        let before = *reads.lock().unwrap();
        let mut shell = tokio::process::Command::new("/bin/sh");
        shell
            .args(["-c", &expected_gap])
            .env("PATH", path)
            .env("PROOFLINE_TOKEN", TOKEN)
            .env_remove("PROOFLINE_ORGANIZATION_ID")
            .env_remove("PROOFLINE_CA_CERT")
            .env("PROOFLINE_NO_UPDATE_CHECK", "1")
            .current_dir(&root)
            .kill_on_drop(true);
        let copied = tokio::time::timeout(std::time::Duration::from_secs(15), shell.output())
            .await
            .unwrap()
            .unwrap();
        assert!(copied.status.success(), "{}", text(&copied.stderr));
        assert_eq!(text(&copied.stdout), stdout);
        assert_eq!(*reads.lock().unwrap(), before + 1);

        // Machine-readable JSON stays unchanged regardless of PATH.
        let json_output = run(path, &["--json"]).await;
        assert!(
            json_output.status.success(),
            "{}",
            text(&json_output.stderr)
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&json_output.stdout).unwrap(),
            body
        );
    }

    // Credential refusal stays on the short `proofline` spelling even when shadowed.
    let (refused_origin, _) = serve_status(Arc::new(|| {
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
    let refused = tokio::process::Command::new(&binary)
        .args([
            "--base-url",
            &refused_origin,
            "--org",
            ORG,
            "doctor",
            "--status",
        ])
        .env("PATH", &shadow_bin)
        .env("PROOFLINE_TOKEN", TOKEN)
        .env_remove("PROOFLINE_ORGANIZATION_ID")
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .output()
        .await
        .unwrap();
    assert_eq!(refused.status.code(), Some(1));
    assert!(
        text(&refused.stderr).contains(&format!(
            "`proofline --base-url {refused_origin} setup status --org {ORG}`"
        )),
        "{}",
        text(&refused.stderr)
    );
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

fn stored_command(home: &Path) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .env_clear()
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home)
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/proofline-test-unavailable-bus",
        )
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .current_dir(home)
        .kill_on_drop(true);
    command
}

#[tokio::test]
async fn doctor_status_pins_gap_commands_to_the_stored_api_organization() {
    const MCP_ORG: &str = "0190f3a0-0000-7000-8000-000000000002";
    let (origin, reads) = serve_status(answer(json!({"gaps": [
        {"code": "CLOUD_ACCESS_FAILING", "scope": {"kind": "organization"},
         "sentence": "Read the cloud blockers.", "command": "proofline setup status --json"},
        {"code": "CODE_REVIEWS_OFF",
         "scope": {"kind": "repository", "repository_id": REPOSITORY, "full_name": "acme/web"},
         "sentence": "Enable code reviews.", "command": "proofline config get --repo OWNER/REPO"}
    ]})))
    .await;
    let home = tempfile::tempdir().unwrap();
    let config = home.path().join("proofline");
    std::fs::create_dir_all(&config).unwrap();
    let file = config.join("credentials.json");
    let records = json!({
        format!("{origin}#clerk-api"): {"token": TOKEN, "organization_id": ORG},
        format!("{origin}#clerk-mcp"): {"token": "test-mcp-token", "organization_id": MCP_ORG}
    });
    std::fs::write(&file, records.to_string()).unwrap();
    std::fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();

    for global in [&[][..], &["--org", ORG]] {
        let before = *reads.lock().unwrap();
        let output = stored_command(home.path())
            .args(["--base-url", &origin])
            .args(global)
            .args(["doctor", "--status"])
            .output()
            .await
            .unwrap();
        assert!(output.status.success(), "{}", text(&output.stderr));
        assert_eq!(*reads.lock().unwrap(), before + 1);
        let stdout = text(&output.stdout);
        let mut lines = stdout.lines();
        let setup = lines
            .next()
            .unwrap()
            .strip_prefix("Organization  Read the cloud blockers.  ")
            .unwrap();
        let program = program_word();
        let prefix = format!("{program} --base-url {origin} --org {ORG}");
        assert_eq!(setup, format!("{prefix} setup status --json"));
        assert_eq!(
            lines.next().unwrap(),
            format!("acme/web  Enable code reviews.  {prefix} config get --repo acme/web")
        );

        let copied = stored_command(home.path())
            .args(
                setup
                    .strip_prefix(&format!("{program} "))
                    .unwrap()
                    .split_whitespace(),
            )
            .output()
            .await
            .unwrap();
        let stderr = text(&copied.stderr);
        assert!(!copied.status.success());
        assert!(
            stderr.contains(&format!(
                "MCP sign-in to {origin} is for organization {MCP_ORG}"
            )),
            "{stderr}"
        );
        assert_eq!(*reads.lock().unwrap(), before + 1);
    }
}

/// A stored sign-in that lacks `org:read` gets the login on the running
/// executable and the selected service, organization and root bundle, never a
/// token (#70460, #79519).
#[tokio::test]
async fn doctor_gives_a_stored_sign_in_the_scope_login_on_its_service() {
    let (origin, fake) = serve(Arc::new(|| {
        (
            StatusCode::FORBIDDEN,
            Json(json!({
                "title": "forbidden",
                "status": 403,
                "code": "scope_required",
                "detail": "this API token needs the org:read scope",
            })),
        )
            .into_response()
    }))
    .await;
    let home = tempfile::tempdir().unwrap();
    let config = home.path().join("proofline");
    std::fs::create_dir_all(&config).unwrap();
    let file = config.join("credentials.json");
    let record = json!({"token": TOKEN, "organization_id": ORG, "scope": "reviews:read"});
    std::fs::write(&file, json!({ &origin: record }).to_string()).unwrap();
    std::fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let checkout = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(checkout.path().join(".git")).unwrap();
    std::fs::write(checkout.path().join(".proofline.yaml"), YAML).unwrap();
    std::fs::create_dir_all(checkout.path().join("corp certs")).unwrap();
    std::fs::copy(
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ca-cert.pem"),
        checkout.path().join("corp certs/it's root.pem"),
    )
    .unwrap();
    let bundle = checkout.path().join("corp certs/it's root.pem");
    let bundle = format!("'{}'", bundle.to_str().unwrap().replace('\'', r"'\''"));
    let program = program_word();
    let cases: [(&[&str], String); 2] = [
        (&[], format!("{program} --base-url {origin}")),
        (
            &["--org", ORG, "--ca-cert", "corp certs/it's root.pem"],
            format!("{program} --base-url {origin} --org {ORG} --ca-cert {bundle}"),
        ),
    ];
    for (requests, (global, prefix)) in (1..).zip(cases) {
        let output = stored_command(home.path())
            .args(["--base-url", &origin])
            .args(global)
            .args(["doctor", "--repo", "acme/web"])
            .current_dir(checkout.path())
            .output()
            .await
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert_eq!(fake.requests.load(Ordering::Relaxed), requests);
        let stderr = text(&output.stderr);
        assert!(
            stderr.ends_with(&format!(
                "\nhint: run `{prefix} login --add-scope org:read`\n"
            )),
            "{stderr}"
        );
        for stream in [&output.stdout, &output.stderr] {
            assert!(!text(stream).contains(TOKEN), "{output:?}");
        }
    }
}

#[test]
fn environment_preflight_runs_offline_with_broken_trust_and_redacts_proxy_settings() {
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("work-profile");
    std::fs::create_dir_all(&profile).unwrap();
    std::fs::write(
        profile.join(".claude.json"),
        br#"{"mcpServers":{"proofline":{"command":"proofline"}}}"#,
    )
    .unwrap();
    std::fs::write(directory.path().join(".mcp.json"), b"{}").unwrap();
    let missing = directory.path().join("missing.pem");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_proofline"))
        .current_dir(directory.path())
        .env("CLAUDE_CONFIG_DIR", &profile)
        .env("HTTPS_PROXY", "http://user:proxy-canary@example.invalid")
        .env("ALL_PROXY", "http://all-proxy.invalid")
        .env_remove("HTTP_PROXY")
        .env("http_proxy", "http://http-proxy.invalid")
        .env("NO_PROXY", "intranet-canary.invalid")
        .env("REQUESTS_CA_BUNDLE", &missing)
        .env("PATH", directory.path())
        .args(["doctor", "--env", "--offline", "--json"])
        .output()
        .unwrap();
    let report = String::from_utf8(output.stdout).unwrap();
    let body: Value = serde_json::from_str(&report).unwrap();
    let detail = |name| {
        body["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["name"] == name)
            .unwrap()["detail"]
            .as_str()
            .unwrap()
    };
    assert!(detail("PATH").contains(env!("CARGO_BIN_EXE_proofline")));
    assert!(detail("Claude Code project config").contains("has no Proofline entry"));
    assert!(detail("Claude Code user config").contains("contains a Proofline entry"));
    assert!(detail("HTTPS_PROXY").starts_with("HTTPS_PROXY is set."));
    assert!(detail("ALL_PROXY").starts_with("ALL_PROXY is set."));
    assert!(detail("HTTP_PROXY").starts_with("http_proxy is set."));
    assert!(detail("NO_PROXY").contains("includes only hosts that should connect directly"));
    assert!(!output.status.success());
    for name in [
        "PATH",
        "CLAUDE_CONFIG_DIR",
        ".mcp.json",
        "managed-mcp.json",
        "HTTPS_PROXY",
        "NO_PROXY",
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
    ] {
        assert!(report.contains(name), "missing {name}: {report}");
    }
    assert!(report.contains("work-profile") && report.contains("missing.pem"));
    assert!(!report.contains("proxy-canary") && !report.contains("intranet-canary"));
}

#[test]
fn environment_preflight_names_bypasses_of_the_selected_console_and_clerk_issuer() {
    let directory = tempfile::tempdir().unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_proofline"))
        .current_dir(directory.path())
        .env("HOME", directory.path())
        .env_remove("NO_PROXY")
        .env(
            "no_proxy",
            "unrelated.invalid, .CONSOLE.invalid, clerk.invalid, proofline.sh",
        )
        .env("PROOFLINE_BASE_URL", "https://different-console.invalid")
        .env("PROOFLINE_CLERK_ISSUER", "https://id.clerk.invalid")
        .env("PROOFLINE_CLERK_CLIENT_ID", "test-client")
        .args([
            "--base-url",
            "https://team.console.invalid:444",
            "doctor",
            "--env",
            "--offline",
        ])
        .output()
        .unwrap();
    let report = text(&output.stdout);
    assert!(
        report.contains("\".CONSOLE.invalid\" matches team.console.invalid"),
        "{report}"
    );
    assert!(
        report.contains("\"clerk.invalid\" matches id.clerk.invalid"),
        "{report}"
    );
    assert!(!report.contains("unrelated.invalid") && !report.contains("proofline.sh"));
}

/// Init lets CLI setup continue past this; the standalone check still refuses
/// configuration that would keep Claude Code's stdio checks from passing.
#[test]
fn environment_preflight_refuses_unreadable_claude_configuration_alone() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(directory.path().join(".mcp.json"), b"not json").unwrap();
    let binary = std::fs::canonicalize(env!("CARGO_BIN_EXE_proofline")).unwrap();
    let output = std::process::Command::new(&binary)
        .current_dir(directory.path())
        .env("HOME", directory.path())
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("HTTPS_PROXY")
        .env_remove("https_proxy")
        .env_remove("SSL_CERT_FILE")
        .env_remove("REQUESTS_CA_BUNDLE")
        .env_remove("NODE_EXTRA_CA_CERTS")
        .env("PATH", binary.parent().unwrap())
        .args(["doctor", "--env", "--offline"])
        .output()
        .unwrap();
    let report = text(&output.stdout);
    assert_eq!(output.status.code(), Some(1), "{report}");
    assert!(report.contains("Claude Code project config: "), "{report}");
    assert!(report.contains("mcpServers object"), "{report}");
    assert!(!report.contains("CLI setup continues"), "{report}");
}

/// Claude Code connects to a remote entry through its own Node runtime,
/// which reads only `NODE_EXTRA_CA_CERTS`; a stdio entry runs this CLI, which
/// reads every CA setting.
#[test]
fn environment_preflight_names_node_extra_ca_certs_only_for_a_remote_entry() {
    const NAME: &str = "Claude Code CA trust";
    let fixture = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ca-cert.pem");
    let binary = std::fs::canonicalize(env!("CARGO_BIN_EXE_proofline")).unwrap();
    let run = |server: Value, env: &[(&str, &str)], args: &[&str]| {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(
            directory.path().join(".claude.json"),
            json!({"mcpServers": {"proofline": server}}).to_string(),
        )
        .unwrap();
        let mut command = std::process::Command::new(&binary);
        command
            .current_dir(directory.path())
            .env("HOME", directory.path())
            .env("PATH", binary.parent().unwrap());
        for name in [
            "CLAUDE_CONFIG_DIR",
            "HTTPS_PROXY",
            "https_proxy",
            "SSL_CERT_FILE",
            "REQUESTS_CA_BUNDLE",
            "NODE_EXTRA_CA_CERTS",
            "PROOFLINE_CA_CERT",
        ] {
            command.env_remove(name);
        }
        let output = command
            .envs(env.iter().copied())
            .args(args)
            .args(["doctor", "--env", "--offline", "--json"])
            .output()
            .unwrap();
        let body: Value = serde_json::from_slice(&output.stdout).unwrap();
        body["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["name"] == NAME)
            .cloned()
    };
    let remote = || json!({"type": "http", "url": "https://mcp.example.invalid/mcp"});
    for (env, args, setting) in [
        (&[("SSL_CERT_FILE", fixture)][..], &[][..], "SSL_CERT_FILE"),
        (
            &[("REQUESTS_CA_BUNDLE", fixture)],
            &[],
            "REQUESTS_CA_BUNDLE",
        ),
        (&[], &["--ca-cert", fixture], "--ca-cert"),
    ] {
        let check = run(remote(), env, args).unwrap_or_else(|| panic!("no {NAME} for {setting}"));
        assert!(
            check["detail"].as_str().unwrap().contains(setting),
            "{check}"
        );
        assert!(
            check["fix"]
                .as_str()
                .unwrap()
                .contains("Export NODE_EXTRA_CA_CERTS"),
            "{check}"
        );
    }
    let both = [("SSL_CERT_FILE", fixture), ("NODE_EXTRA_CA_CERTS", fixture)];
    assert_eq!(run(remote(), &both, &[]), None);
    assert_eq!(run(remote(), &[], &[]), None);
    let stdio = json!({"type": "stdio", "command": "proofline"});
    assert_eq!(run(stdio, &[("SSL_CERT_FILE", fixture)], &[]), None);
}

#[tokio::test]
async fn environment_preflight_checks_plugin_trust_beside_local_stdio_offline() {
    let directory = tempfile::tempdir().unwrap();
    let cwd = directory.path().canonicalize().unwrap();
    let profile = cwd.join("work profile");
    std::fs::create_dir_all(&profile).unwrap();
    std::fs::write(
        profile.join("settings.json"),
        json!({"enabledPlugins":{"proofline@proofline":true}}).to_string(),
    )
    .unwrap();
    let server = json!({"type":"stdio","command":"proofline","args":["argument-canary"]});
    std::fs::write(
        profile.join(".claude.json"),
        json!({"projects":{cwd.to_str().unwrap():{"mcpServers":{"proofline":server}}}}).to_string(),
    )
    .unwrap();
    let ca = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ca-cert.pem");
    let binary = Path::new(env!("CARGO_BIN_EXE_proofline"))
        .canonicalize()
        .unwrap();
    let run = || {
        let mut command = environment_doctor(&cwd, "https://proofline.sh");
        command
            .env("PATH", binary.parent().unwrap())
            .env("CLAUDE_CONFIG_DIR", &profile)
            .env("SSL_CERT_FILE", ca)
            .env("HTTPS_PROXY", "http://user:proxy-canary@example.invalid")
            .arg("--offline");
        command
    };
    for json in [true, false] {
        let mut command = run();
        if json {
            command.arg("--json");
        }
        let output = command.output().await.unwrap();
        let report = text(&output.stdout);
        assert!(!output.status.success(), "{report}");
        assert!(
            report.contains("effective local Proofline entry"),
            "{report}"
        );
        assert!(report.contains("Export NODE_EXTRA_CA_CERTS"), "{report}");
        for stream in [&report, &text(&output.stderr)] {
            assert!(!stream.contains("proxy-canary") && !stream.contains("argument-canary"));
        }
        if json {
            assert!(check_detail(&report, "Claude Code CA trust").contains("SSL_CERT_FILE"));
        }
    }
    let fixed = run()
        .env("NODE_EXTRA_CA_CERTS", ca)
        .arg("--json")
        .output()
        .await
        .unwrap();
    let report = text(&fixed.stdout);
    assert!(fixed.status.success(), "{report}");
    assert!(!report.contains("Claude Code CA trust"), "{report}");
}

/// The installer keeps an existing entry, so only doctor can point at a
/// registration whose absolute binary moved away.
#[test]
fn environment_preflight_names_a_stale_absolute_claude_command() {
    let directory = tempfile::tempdir().unwrap();
    let binary = std::fs::canonicalize(env!("CARGO_BIN_EXE_proofline")).unwrap();
    let moved = directory.path().join("old-install/proofline");
    let run = |command: &Path| {
        std::fs::write(
            directory.path().join(".claude.json"),
            json!({"mcpServers": {"proofline": {"type": "stdio", "command": command}}}).to_string(),
        )
        .unwrap();
        let output = std::process::Command::new(&binary)
            .current_dir(directory.path())
            .env("HOME", directory.path())
            .env_remove("CLAUDE_CONFIG_DIR")
            .env_remove("HTTPS_PROXY")
            .env_remove("https_proxy")
            .env_remove("SSL_CERT_FILE")
            .env_remove("REQUESTS_CA_BUNDLE")
            .env_remove("NODE_EXTRA_CA_CERTS")
            .env("PATH", binary.parent().unwrap())
            .args(["doctor", "--env", "--offline"])
            .output()
            .unwrap();
        (output.status.code(), text(&output.stdout))
    };
    let (code, report) = run(&moved);
    assert_eq!(code, Some(1), "{report}");
    assert!(
        report.contains(&format!("{} does not exist", moved.display())),
        "{report}"
    );
    assert!(
        report.contains("then run proofline agent install claude-code --scope user."),
        "{report}"
    );
    let (code, report) = run(&binary);
    assert_eq!(code, Some(0), "{report}");
    assert!(!report.contains("does not exist"), "{report}");
}

/// The plugin is enabled in the selected profile's `settings.json`, and its
/// server follows `PROOFLINE_BASE_URL`.
#[test]
fn environment_preflight_recognizes_the_plugin_in_the_selected_profile() {
    let directory = tempfile::tempdir().unwrap();
    let home = directory.path();
    let checkout = home.join("checkout");
    let profile = home.join("work profile");
    std::fs::create_dir_all(&checkout).unwrap();
    let binary = std::fs::canonicalize(env!("CARGO_BIN_EXE_proofline")).unwrap();
    let enable = |path: &Path, enabled: bool| {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            path,
            json!({"enabledPlugins": {"proofline@proofline": enabled}}).to_string(),
        )
        .unwrap();
    };
    let run = |profile: Option<&Path>| {
        let mut command = std::process::Command::new(&binary);
        command
            .current_dir(&checkout)
            .env("HOME", home)
            .env("PATH", binary.parent().unwrap())
            .env("PROOFLINE_BASE_URL", "https://private.example")
            .env("PROOFLINE_NO_UPDATE_CHECK", "1");
        for name in [
            "CLAUDE_CONFIG_DIR",
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
            "ALL_PROXY",
            "all_proxy",
            "SSL_CERT_FILE",
            "REQUESTS_CA_BUNDLE",
            "NODE_EXTRA_CA_CERTS",
            "PROOFLINE_CA_CERT",
        ] {
            command.env_remove(name);
        }
        if let Some(profile) = profile {
            command.env("CLAUDE_CONFIG_DIR", profile);
        }
        let output = command
            .args(["doctor", "--env", "--offline", "--json"])
            .output()
            .unwrap();
        (output.status.code(), text(&output.stdout))
    };

    let default_settings = home.join(".claude/settings.json");
    let profile_settings = profile.join("settings.json");
    enable(&default_settings, true);
    enable(&profile_settings, false);
    for (selected, settings, other) in [
        (None, &default_settings, &profile_settings),
        (
            Some(profile.as_path()),
            &profile_settings,
            &default_settings,
        ),
    ] {
        let (code, report) = run(selected);
        assert_eq!(code, Some(0), "{report}");
        assert_eq!(
            check_detail(&report, "Claude Code plugin"),
            format!(
                "proofline@proofline is enabled in {} and its server URL is https://private.example/mcp",
                settings.display()
            )
        );
        assert!(!report.contains("agent install"), "{report}");

        // Disabling it where Claude Code reads it leaves no registration.
        enable(settings, false);
        enable(other, true);
        let (_, report) = run(selected);
        assert_eq!(
            check_detail(&report, "Claude Code plugin"),
            format!("proofline@proofline is disabled in {}", settings.display())
        );
        assert!(
            check_detail(&report, "Claude Code user config").contains("--scope user"),
            "{report}"
        );
    }

    // Beside a manual HTTP entry for the selected service, the plugin still
    // starts its own server, so its destination is checked on its own.
    enable(&default_settings, true);
    let user = home.join(".claude.json");
    let project = checkout.join(".mcp.json");
    let matching = json!({"mcpServers": {"proofline": {"type": "http", "url": "https://private.example/mcp"}}}).to_string();
    let run_beside = |plugin_base: Option<&str>, json_mode: bool| {
        let mut command = std::process::Command::new(&binary);
        command
            .current_dir(&checkout)
            .env("HOME", home)
            .env("PATH", binary.parent().unwrap())
            .env("PROOFLINE_NO_UPDATE_CHECK", "1")
            .env_remove("PROOFLINE_BASE_URL")
            .env_remove("CLAUDE_CONFIG_DIR");
        for name in [
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
            "ALL_PROXY",
            "all_proxy",
            "SSL_CERT_FILE",
            "REQUESTS_CA_BUNDLE",
            "NODE_EXTRA_CA_CERTS",
            "PROOFLINE_CA_CERT",
        ] {
            command.env_remove(name);
        }
        if let Some(base) = plugin_base {
            command.env("PROOFLINE_BASE_URL", base);
        }
        command.args([
            "--base-url",
            "https://private.example",
            "doctor",
            "--env",
            "--offline",
        ]);
        if json_mode {
            command.arg("--json");
        }
        let output = command.output().unwrap();
        (output.status.code(), text(&output.stdout))
    };
    let fix =
        "Set PROOFLINE_BASE_URL to https://private.example in the shell that starts Claude Code.";
    for (path, name) in [
        (&user, "Claude Code user config"),
        (&project, "Claude Code project config"),
    ] {
        std::fs::write(path, &matching).unwrap();
        for (plugin_base, plugin_url) in [
            (None, "https://proofline.sh/mcp"),
            (Some("https://other.example"), "https://other.example/mcp"),
        ] {
            let (code, report) = run_beside(plugin_base, false);
            assert_eq!(code, Some(1), "{report}");
            assert!(
                report.contains(&format!(
                    "its server URL is {plugin_url}, which targets a different Proofline deployment than https://private.example"
                )),
                "{report}"
            );
            assert!(report.contains(fix), "{report}");
            let (code, report) = run_beside(plugin_base, true);
            assert_eq!(code, Some(1), "{report}");
            let parsed: Value = serde_json::from_str(&report).unwrap();
            let row = |check: &str| {
                parsed["checks"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|row| row["name"] == check)
                    .unwrap()
                    .clone()
            };
            assert_eq!(row("Claude Code plugin")["fix"], fix, "{report}");
            assert!(row(name).get("fix").is_none(), "{report}");
        }
        let (code, report) = run_beside(Some("https://private.example"), true);
        assert_eq!(code, Some(0), "{report}");
        assert_eq!(std::fs::read_to_string(path).unwrap(), matching);
    }
}

#[cfg(unix)]
#[test]
fn claude_repairs_keep_the_running_binary_and_service() {
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::Command;

    let home = tempfile::tempdir().unwrap();
    let root = home.path().canonicalize().unwrap();
    let profile = root.join("custom profile");
    std::fs::create_dir_all(&profile).unwrap();
    let user = profile.join(".claude.json");
    let stale = json!({"mcpServers":{"proofline":{"command":root.join("gone")}}}).to_string();
    std::fs::write(&user, &stale).unwrap();
    let shadow = root.join("proofline");
    std::fs::write(&shadow, "#!/bin/sh\nexit 99\n").unwrap();
    std::fs::set_permissions(&shadow, std::fs::Permissions::from_mode(0o755)).unwrap();
    let bundle = "team's root.pem";
    std::fs::copy(
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ca-cert.pem"),
        root.join(bundle),
    )
    .unwrap();
    let binary = Path::new(env!("CARGO_BIN_EXE_proofline"))
        .canonicalize()
        .unwrap();
    let origin = "https://private.example:8443";
    let run = |service: &str, json: bool| {
        let mut cmd = Command::new(&binary);
        cmd.current_dir(&root)
            .env("HOME", &root)
            .env("PATH", &root)
            .env("CLAUDE_CONFIG_DIR", &profile)
            .env("HTTPS_PROXY", "http://user:proxy-canary@example.invalid")
            .env("PROOFLINE_TOKEN", "token-canary")
            .args([
                "--base-url",
                service,
                "--ca-cert",
                bundle,
                "doctor",
                "--env",
                "--offline",
            ]);
        if json {
            cmd.arg("--json");
        }
        let output = cmd.output().unwrap();
        assert_eq!(output.status.code(), Some(1));
        let report = text(&output.stdout);
        for secret in ["proxy-canary", "token-canary", "BEGIN CERTIFICATE"] {
            assert!(!report.contains(secret), "{report}");
        }
        report
    };
    let report = run(origin, false);
    let diagnostics: Value = serde_json::from_str(&run(origin, true)).unwrap();
    for (name, field, scope) in [
        ("Claude Code project config", "detail", "project"),
        ("Claude Code user config", "fix", "user"),
    ] {
        let check = diagnostics["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .unwrap();
        let advice = check[field].as_str().unwrap();
        assert!(report.contains(advice), "{report}");
        let command = advice
            .rsplit_once("run ")
            .unwrap()
            .1
            .strip_suffix('.')
            .unwrap();
        if scope == "user" {
            std::fs::set_permissions(&user, std::fs::Permissions::from_mode(0o400)).unwrap();
            let preview = run(origin, false);
            let install = command.strip_suffix(" --scope user").unwrap();
            assert!(
                preview.contains(&format!(
                    "file owner to replace the proofline entry with the one {install} --print"
                )),
                "{preview}"
            );
            assert!(!preview.contains("Remove the proofline entry"), "{preview}");
        }
        let args = Command::new("/bin/sh")
            .arg("-c")
            .arg(format!(r#"set -- {command}; printf '%s\0' "$@""#))
            .output()
            .unwrap();
        assert!(args.status.success());
        let words = String::from_utf8(args.stdout).unwrap();
        assert_eq!(
            words.split_terminator('\0').collect::<Vec<_>>(),
            [
                binary.to_str().unwrap(),
                "--base-url",
                origin,
                "agent",
                "install",
                "claude-code",
                "--scope",
                scope
            ]
        );
    }
    let invalid = run("https://user:proxy-canary@private.example", false);
    assert!(!invalid.contains("agent install"), "{invalid}");
    assert!(invalid.contains("--base-url"), "{invalid}");
    assert_eq!(std::fs::read_to_string(&user).unwrap(), stale);
    assert!(!root.join(".mcp.json").exists());
}

/// `doctor --env` with a clean proxy, trust and Clerk environment, run from
/// `directory` against `origin`.
fn environment_doctor(directory: &Path, origin: &str) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
    command.current_dir(directory).env("HOME", directory);
    for name in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
        "PROOFLINE_CA_CERT",
        "CLAUDE_CONFIG_DIR",
        "PROOFLINE_BASE_URL",
        "PROOFLINE_CLERK_ISSUER",
        "PROOFLINE_CLERK_CLIENT_ID",
        "PROOFLINE_CLERK_DISCOVERY",
    ] {
        command.env_remove(name);
    }
    command
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .args(["--base-url", origin, "doctor", "--env"]);
    command
}

fn check_detail(report: &str, name: &str) -> String {
    let body: Value = serde_json::from_str(report).unwrap();
    body["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == name)
        .unwrap_or_else(|| panic!("no {name} check: {report}"))["detail"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn environment_preflight_skips_the_unused_issuer_for_device_sign_in() {
    use tokio::io::AsyncReadExt;

    // Drop each request without an HTTP response so the selected issuer fails.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    let hits = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&hits);
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            if socket.read_u8().await.is_ok() {
                counted.fetch_add(1, Ordering::Relaxed);
            }
        }
    });

    let directory = tempfile::tempdir().unwrap();
    let binary = std::fs::canonicalize(env!("CARGO_BIN_EXE_proofline")).unwrap();
    let skipped = "not probed: the deployment uses Proofline device sign-in by default";
    for default in [Some(false), None] {
        let mut settings = json!({"issuer": issuer, "client_id": "cli"});
        if let Some(value) = default {
            settings["default"] = json!(value);
        }
        let app = Router::new().route(
            "/auth/clerk/cli-config",
            get(move || async move { Json(settings) }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let doctor = || {
            let mut command = environment_doctor(directory.path(), &origin);
            command
                .env("PATH", binary.parent().unwrap())
                .env("NO_PROXY", "localhost");
            command
        };

        let output = doctor().output().await.unwrap();
        let stdout = text(&output.stdout);
        assert_eq!(hits.load(Ordering::Relaxed), 0);
        assert!(output.status.success(), "{stdout}");
        assert!(
            stdout.contains(&format!("Clerk issuer: {skipped}")),
            "{stdout}"
        );

        let output = doctor().arg("--json").output().await.unwrap();
        let stdout = text(&output.stdout);
        assert!(output.status.success(), "{stdout}");
        assert_eq!(check_detail(&stdout, "Clerk issuer"), skipped);
        assert!(check_detail(&stdout, "Proofline origin").contains("is reachable (HTTP 200)"));
        assert!(!check_detail(&stdout, "NO_PROXY").contains("matches localhost"));
        assert_eq!(hits.load(Ordering::Relaxed), 0);

        let output = doctor()
            .env("PROOFLINE_CLERK_DISCOVERY", "1")
            .arg("--json")
            .output()
            .await
            .unwrap();
        let stdout = text(&output.stdout);
        assert!(!output.status.success(), "{stdout}");
        assert!(
            check_detail(&stdout, "Clerk issuer").starts_with(&format!("{issuer} is unreachable"))
        );
        assert!(check_detail(&stdout, "NO_PROXY").contains("matches localhost"));
        assert_eq!(hits.swap(0, Ordering::Relaxed), 1);
    }
}

/// A bypass of the selected issuer stays advisory.
#[tokio::test]
async fn environment_preflight_checks_no_proxy_against_the_discovered_issuer() {
    let app = Router::new().route(
        "/auth/clerk/cli-config",
        get(|| async {
            Json(json!({"issuer": "https://localhost:9", "client_id": "cli", "default": true}))
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let directory = tempfile::tempdir().unwrap();

    let output = environment_doctor(directory.path(), &origin)
        .env("no_proxy", "nomatch.invalid, localhost")
        .arg("--json")
        .output()
        .await
        .unwrap();
    let report = text(&output.stdout);
    assert_eq!(
        check_detail(&report, "NO_PROXY"),
        "no_proxy is set. Warning: \"localhost\" matches localhost and bypasses any configured proxy."
    );
    assert!(
        check_detail(&report, "Clerk issuer").starts_with("https://localhost:9 is unreachable")
    );
    let body: Value = serde_json::from_str(&report).unwrap();
    let no_proxy = body["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == "NO_PROXY")
        .unwrap();
    assert!(no_proxy.get("fix").is_none(), "{report}");

    let output = environment_doctor(directory.path(), &origin)
        .env("no_proxy", "nomatch.invalid")
        .arg("--json")
        .output()
        .await
        .unwrap();
    let report = text(&output.stdout);
    assert_eq!(
        check_detail(&report, "NO_PROXY"),
        "no_proxy is set. Check that the bypass list includes only hosts that should connect directly."
    );
}

/// Half an explicit Clerk pair fails the issuer check in text and JSON
/// without naming the value, and no published issuer replaces it.
#[tokio::test]
async fn environment_preflight_refuses_half_a_clerk_pair_without_another_issuer() {
    let published = Arc::new(AtomicUsize::new(0));
    let reads = Arc::clone(&published);
    let app = Router::new().route(
        "/auth/clerk/cli-config",
        get(move || {
            reads.fetch_add(1, Ordering::Relaxed);
            async { Json(json!({"issuer": "https://localhost:9", "client_id": "cli"})) }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let directory = tempfile::tempdir().unwrap();

    let json_output = environment_doctor(directory.path(), &origin)
        .env("PROOFLINE_CLERK_ISSUER", "https://issuer-canary.invalid")
        .env("no_proxy", "localhost")
        .arg("--json")
        .output()
        .await
        .unwrap();
    assert!(!json_output.status.success());
    let report = text(&json_output.stdout);
    assert_eq!(
        check_detail(&report, "Clerk issuer"),
        "not probed: PROOFLINE_CLERK_ISSUER is set but PROOFLINE_CLERK_CLIENT_ID is not; set both to sign in through Clerk, or neither"
    );
    assert!(check_detail(&report, "Proofline origin").contains("is reachable"));
    assert!(
        !check_detail(&report, "NO_PROXY").contains("matches"),
        "{report}"
    );

    let text_output = environment_doctor(directory.path(), &origin)
        .env("PROOFLINE_CLERK_ISSUER", "https://issuer-canary.invalid")
        .output()
        .await
        .unwrap();
    assert!(!text_output.status.success());
    let shown = text(&text_output.stdout);
    assert!(
        shown.contains(
            "Clerk issuer: not probed: PROOFLINE_CLERK_ISSUER is set but PROOFLINE_CLERK_CLIENT_ID is not"
        ) && shown.contains("  Set PROOFLINE_CLERK_ISSUER to your Clerk instance's HTTPS origin"),
        "{shown}"
    );
    for output in [&json_output, &text_output] {
        for stream in [&output.stdout, &output.stderr] {
            assert!(!text(stream).contains("canary"), "{output:?}");
        }
    }
    // Each run read the origin's answer once.
    assert_eq!(published.load(Ordering::Relaxed), 2);
}

/// Discovery allows HTTP 404 only when Clerk is optional. Required 404, 5xx
/// responses, malformed JSON and invalid settings (including an empty client
/// ID) fail the issuer check in text and JSON without echoing response data or
/// probing an issuer, while valid discovery and explicit pairs still succeed.
#[tokio::test]
async fn environment_preflight_fails_on_unusable_published_clerk_settings_and_allows_optional_404()
{
    let issuer_hits = Arc::new(AtomicUsize::new(0));
    let counted_issuer = Arc::clone(&issuer_hits);
    let issuer_app = Router::new().route(
        "/",
        get(move || {
            counted_issuer.fetch_add(1, Ordering::Relaxed);
            async { StatusCode::OK }
        }),
    );
    let issuer_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer_origin = format!("http://{}", issuer_listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(issuer_listener, issuer_app).await.unwrap() });

    let origin_hits = Arc::new(AtomicUsize::new(0));
    let counted_origin = Arc::clone(&origin_hits);
    let reply: Arc<Mutex<(StatusCode, String)>> =
        Arc::new(Mutex::new((StatusCode::NOT_FOUND, String::new())));
    let current_reply = Arc::clone(&reply);
    let origin_app = Router::new().route(
        "/auth/clerk/cli-config",
        get(move || {
            counted_origin.fetch_add(1, Ordering::Relaxed);
            let (status, body) = current_reply.lock().unwrap().clone();
            async move { (status, body) }
        }),
    );
    let origin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", origin_listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(origin_listener, origin_app).await.unwrap() });

    let directory = tempfile::tempdir().unwrap();
    let binary = std::fs::canonicalize(env!("CARGO_BIN_EXE_proofline")).unwrap();
    let run = |discovery: bool, json_mode: bool, extra_env: &[(&str, &str)]| {
        let mut command = environment_doctor(directory.path(), &origin);
        command.env("PATH", binary.parent().unwrap());
        if discovery {
            command.env("PROOFLINE_CLERK_DISCOVERY", "1");
        }
        for (key, value) in extra_env {
            command.env(key, value);
        }
        if json_mode {
            command.arg("--json");
        }
        async move { command.output().await.unwrap() }
    };

    // Optional 404 succeeds without probing an issuer.
    *reply.lock().unwrap() = (StatusCode::NOT_FOUND, "not-found-canary".to_owned());
    for json_mode in [false, true] {
        let output = run(false, json_mode, &[]).await;
        let stdout = text(&output.stdout);
        assert!(output.status.success(), "{stdout}");
        assert!(
            stdout.contains("not probed: the Proofline origin publishes no Clerk sign-in"),
            "{stdout}"
        );
        if json_mode {
            let body: Value = serde_json::from_str(&stdout).unwrap();
            let issuer = body["checks"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["name"] == "Clerk issuer")
                .unwrap();
            assert!(issuer.get("fix").is_none(), "{stdout}");
        }
        assert!(!stdout.contains("canary"), "{stdout}");
    }

    // Required 404 fails with an actionable fix in text and JSON.
    for json_mode in [false, true] {
        let output = run(true, json_mode, &[]).await;
        let stdout = text(&output.stdout);
        assert_eq!(output.status.code(), Some(1), "{stdout}");
        assert!(
            stdout.contains(
                "not probed: the Proofline origin publishes no Clerk sign-in, which PROOFLINE_CLERK_DISCOVERY=1 requires"
            ),
            "{stdout}"
        );
        assert!(
            stdout.contains("unset PROOFLINE_CLERK_DISCOVERY"),
            "{stdout}"
        );
        assert!(!stdout.contains("canary"), "{stdout}");
    }
    assert_eq!(origin_hits.load(Ordering::Relaxed), 4);
    assert_eq!(issuer_hits.load(Ordering::Relaxed), 0);

    // 5xx, malformed JSON and empty client ID fail in both optional and
    // required discovery without echoing response data or probing any issuer.
    let failing_cases = [
        (
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"error":"upstream-secret-canary"}"#.to_owned(),
            "not probed: the Proofline origin returned HTTP 503 for /auth/clerk/cli-config",
        ),
        (
            StatusCode::OK,
            "{malformed-secret-canary".to_owned(),
            "not probed: the Proofline origin published no valid Clerk settings",
        ),
        (
            StatusCode::OK,
            json!({
                "issuer": issuer_origin,
                "client_id": "   ",
                "extra": "payload-secret-canary"
            })
            .to_string(),
            "not probed: the Proofline origin published no valid Clerk settings",
        ),
    ];
    let mut expected_origin_hits = 4;
    for (status, body, expected_detail) in failing_cases {
        *reply.lock().unwrap() = (status, body);
        for discovery in [false, true] {
            for json_mode in [false, true] {
                let output = run(discovery, json_mode, &[]).await;
                expected_origin_hits += 1;
                let stdout = text(&output.stdout);
                let stderr = text(&output.stderr);
                assert_eq!(
                    output.status.code(),
                    Some(1),
                    "{status} discovery={discovery} json={json_mode}: {stdout}"
                );
                assert!(stdout.contains(expected_detail), "{stdout}");
                assert!(!stdout.contains("PROOFLINE_CLERK_DISCOVERY"), "{stdout}");
                if json_mode {
                    let parsed: Value = serde_json::from_str(&stdout).unwrap();
                    let issuer = parsed["checks"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .find(|row| row["name"] == "Clerk issuer")
                        .unwrap();
                    assert_eq!(issuer["detail"], expected_detail);
                    assert!(issuer["fix"].as_str().is_some_and(|fix| !fix.is_empty()));
                } else {
                    assert!(
                        stdout.contains(&format!("Clerk issuer: {expected_detail}\n  ")),
                        "{stdout}"
                    );
                }
                assert!(!stdout.contains("canary") && !stderr.contains("canary"));
            }
        }
    }
    assert_eq!(origin_hits.load(Ordering::Relaxed), expected_origin_hits);
    assert_eq!(issuer_hits.load(Ordering::Relaxed), 0);

    // Valid discovery probes the published issuer and passes.
    *reply.lock().unwrap() = (
        StatusCode::OK,
        json!({"issuer": issuer_origin, "client_id": "cli", "default": true}).to_string(),
    );
    let output = run(false, true, &[]).await;
    expected_origin_hits += 1;
    let stdout = text(&output.stdout);
    assert!(output.status.success(), "{stdout}");
    assert!(
        check_detail(&stdout, "Clerk issuer").contains("is reachable (HTTP 200)"),
        "{stdout}"
    );
    assert_eq!(origin_hits.load(Ordering::Relaxed), expected_origin_hits);
    assert_eq!(issuer_hits.load(Ordering::Relaxed), 1);

    // A valid explicit pair still probes the explicit issuer even when the
    // origin returns a 5xx on `/auth/clerk/cli-config`.
    *reply.lock().unwrap() = (
        StatusCode::SERVICE_UNAVAILABLE,
        "origin-error-canary".to_owned(),
    );
    let output = run(
        false,
        true,
        &[
            ("PROOFLINE_CLERK_ISSUER", &issuer_origin),
            ("PROOFLINE_CLERK_CLIENT_ID", "explicit-client-canary"),
        ],
    )
    .await;
    expected_origin_hits += 1;
    let stdout = text(&output.stdout);
    assert!(output.status.success(), "{stdout}");
    assert!(
        check_detail(&stdout, "Clerk issuer").contains("is reachable (HTTP 200)"),
        "{stdout}"
    );
    assert!(!stdout.contains("canary"), "{stdout}");
    assert_eq!(origin_hits.load(Ordering::Relaxed), expected_origin_hits);
    assert_eq!(issuer_hits.load(Ordering::Relaxed), 2);
}

#[cfg(unix)]
#[tokio::test]
async fn environment_preflight_detects_stale_and_legacy_claude_entries_without_touching_their_targets()
 {
    use std::os::unix::fs::PermissionsExt as _;

    let selected_hits = Arc::new(AtomicUsize::new(0));
    let counted_selected = Arc::clone(&selected_hits);
    let selected_app = Router::new().route(
        "/auth/clerk/cli-config",
        get(move || {
            counted_selected.fetch_add(1, Ordering::Relaxed);
            async { StatusCode::NOT_FOUND }
        }),
    );
    let selected_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let selected_origin = format!("http://{}", selected_listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(selected_listener, selected_app).await.unwrap() });

    let stale_hits = Arc::new(AtomicUsize::new(0));
    let counted_stale = Arc::clone(&stale_hits);
    let stale_app = Router::new().fallback(get(move || {
        counted_stale.fetch_add(1, Ordering::Relaxed);
        async { StatusCode::OK }
    }));
    let stale_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stale_origin = format!("http://{}", stale_listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(stale_listener, stale_app).await.unwrap() });

    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let profile = root.join("custom profile");
    std::fs::create_dir_all(&profile).unwrap();
    let user = profile.join(".claude.json");
    let project = root.join(".mcp.json");

    // A working executable named `proofline` that creates a sentinel if run.
    let sentinel = root.join("executed-sentinel");
    let old_bin_dir = root.join("old-bin");
    std::fs::create_dir_all(&old_bin_dir).unwrap();
    let working_command = old_bin_dir.join("proofline");
    std::fs::write(
        &working_command,
        format!("#!/bin/sh\ntouch '{}'\nexit 99\n", sentinel.display()),
    )
    .unwrap();
    std::fs::set_permissions(&working_command, std::fs::Permissions::from_mode(0o755)).unwrap();

    let binary = std::fs::canonicalize(env!("CARGO_BIN_EXE_proofline")).unwrap();
    let write_server = |path: &Path, server: Value| {
        std::fs::write(
            path,
            json!({"mcpServers": {"proofline": server}}).to_string(),
        )
        .unwrap();
    };
    let hosted = |origin: &str| json!({"type": "http", "url": format!("{origin}/mcp")});
    let run = |offline: bool, json_mode: bool| {
        let mut command = environment_doctor(&root, &selected_origin);
        command
            .env("PATH", binary.parent().unwrap())
            .env("CLAUDE_CONFIG_DIR", &profile);
        if offline {
            command.arg("--offline");
        }
        if json_mode {
            command.arg("--json");
        }
        async move { command.output().await.unwrap() }
    };

    // Online: a hosted entry for another deployment fails the user config check
    // while the selected origin is reachable, so a mismatch reads apart from a
    // failed connection.
    write_server(&user, hosted(&stale_origin));
    for json_mode in [false, true] {
        let output = run(false, json_mode).await;
        let stdout = text(&output.stdout);
        let stderr = text(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{stdout}");
        assert!(!stdout.contains(&stale_origin), "{stdout}");
        assert!(!stderr.contains(&stale_origin), "{stderr}");
        assert!(
            stdout.contains(&format!(
                "targets a different Proofline deployment than {selected_origin}"
            )),
            "{stdout}"
        );
        assert!(
            stdout.contains(&format!(
                "proofline --base-url {selected_origin} agent install claude-code --scope user."
            )),
            "{stdout}"
        );
        if json_mode {
            assert!(
                check_detail(&stdout, "Proofline origin").contains("is reachable (HTTP 404)"),
                "{stdout}"
            );
        }
    }
    assert_eq!(selected_hits.load(Ordering::Relaxed), 2);

    // A legacy bridge entry for the selected deployment still fails: the
    // bridge it starts is retired.
    write_server(
        &user,
        json!({
            "type": "stdio",
            "command": working_command,
            "args": ["--base-url", &selected_origin, "mcp"]
        }),
    );
    let legacy = run(true, false).await;
    let stdout = text(&legacy.stdout);
    assert_eq!(legacy.status.code(), Some(1), "{stdout}");
    assert!(
        stdout.contains("which starts the retired proofline mcp bridge"),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!(
            "Run proofline --base-url {selected_origin} agent install claude-code --scope user to replace it with the hosted MCP server."
        )),
        "{stdout}"
    );

    // A hand-written bare `mcp` launch of the Proofline command, by name or
    // path, also starts the retired bridge. The installer keeps such an
    // entry, so the fix removes it first. Doctor neither runs nor rewrites it.
    let bare = |command: Value| json!({"command": command, "args": ["mcp"], "env": {"PROOFLINE_TOKEN": "bare-canary"}});
    let user_fix = format!(
        "Remove the proofline entry from {}, then run proofline --base-url {selected_origin} agent install claude-code --scope user.",
        user.display()
    );
    let project_fix = format!(
        "Remove the proofline entry from {}, then run proofline --base-url {selected_origin} agent install claude-code --scope project.",
        project.display()
    );
    let local_fix =
        "Run claude mcp remove proofline --scope local in this directory, then rerun this check.";
    let cases = [
        (
            "Claude Code user config",
            &user,
            bare(json!("proofline")),
            user_fix.as_str(),
        ),
        (
            "Claude Code user config",
            &user,
            bare(json!(working_command)),
            user_fix.as_str(),
        ),
        (
            "Claude Code project config",
            &project,
            bare(json!(binary)),
            project_fix.as_str(),
        ),
        (
            "Claude Code local config",
            &user,
            json!({"projects": {root.to_str().unwrap(): {"mcpServers": {"proofline": bare(json!("proofline"))}}}}),
            local_fix,
        ),
    ];
    for (name, path, server, fix) in cases {
        if name == "Claude Code local config" {
            std::fs::write(path, server.to_string()).unwrap();
        } else {
            write_server(path, server);
        }
        let before = std::fs::read(path).unwrap();
        for json_mode in [false, true] {
            let output = run(true, json_mode).await;
            let stdout = text(&output.stdout);
            assert_eq!(output.status.code(), Some(1), "{name}: {stdout}");
            assert!(!stdout.contains("canary"), "{stdout}");
            assert!(!text(&output.stderr).contains("canary"));
            if json_mode {
                let detail = check_detail(&stdout, name);
                assert!(
                    detail.contains("which starts the retired proofline mcp bridge"),
                    "{name}: {stdout}"
                );
                let parsed: Value = serde_json::from_str(&stdout).unwrap();
                let row = parsed["checks"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|row| row["name"] == name)
                    .unwrap();
                assert_eq!(row["fix"], fix, "{stdout}");
            } else {
                assert!(
                    stdout.contains("which starts the retired proofline mcp bridge"),
                    "{stdout}"
                );
                assert!(stdout.contains(fix), "{stdout}");
            }
        }
        assert_eq!(std::fs::read(path).unwrap(), before, "{name}");
        std::fs::remove_file(path).unwrap();
    }

    // The hosted entry of the selected deployment passes.
    write_server(&user, hosted(&selected_origin));
    let matched = run(true, false).await;
    assert_eq!(matched.status.code(), Some(0), "{}", text(&matched.stdout));

    // A matching project entry shadows a stale user entry, and a stale project
    // entry overrides a matching user entry.
    write_server(&user, hosted(&stale_origin));
    write_server(&project, hosted(&selected_origin));
    let shadowed = run(true, false).await;
    assert_eq!(
        shadowed.status.code(),
        Some(0),
        "{}",
        text(&shadowed.stdout)
    );

    write_server(&user, hosted(&selected_origin));
    write_server(&project, hosted(&stale_origin));
    let project_stale = run(true, true).await;
    let stdout = text(&project_stale.stdout);
    assert_eq!(project_stale.status.code(), Some(1), "{stdout}");
    let parsed: Value = serde_json::from_str(&stdout).unwrap();
    let check = |name: &str| {
        parsed["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["name"] == name)
            .unwrap()
            .clone()
    };
    assert!(
        check("Claude Code project config")["fix"]
            .as_str()
            .unwrap()
            .ends_with(&format!(
                "proofline --base-url {selected_origin} agent install claude-code --scope project."
            )),
        "{stdout}"
    );
    assert!(
        check("Claude Code user config").get("fix").is_none(),
        "{stdout}"
    );

    // Indirect, non-MCP-path and malformed effective project entries stay
    // unclassified and shadow a stale user entry.
    write_server(&user, hosted(&stale_origin));
    for server in [
        json!({"type": "http", "url": &stale_origin}),
        json!({"command": "/bin/sh", "args": ["-c", format!("proofline --base-url {stale_origin} mcp")]}),
        json!({"command": working_command, "args": [1]}),
        json!({"command": "/bin/sh", "args": ["mcp"]}),
        json!({"command": "${PROOFLINE_BIN}", "args": ["mcp"]}),
    ] {
        write_server(&project, server);
        let unclassified = run(true, false).await;
        assert_eq!(
            unclassified.status.code(),
            Some(0),
            "{}",
            text(&unclassified.stdout)
        );
    }

    assert_eq!(stale_hits.load(Ordering::Relaxed), 0);
    assert!(
        !sentinel.exists(),
        "doctor must never execute launch command"
    );
}
