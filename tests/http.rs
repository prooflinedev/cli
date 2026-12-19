//! The CLI against a loopback stand-in for the console: device sign-in, the
//! refusals that keep a token on its origin, and reading a review.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use proofline_cli::api::{
    Api, ApiError, ConfigurationProblem, ConfigurationViolation, FileOwner, Http, LockOwner,
};
use proofline_cli::device::{self, DeviceError};
use proofline_cli::origin::Origin;
use secrecy::{ExposeSecret as _, SecretString};
use serde_json::{Value, json};
use uuid::Uuid;

const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
const OTHER_ORG: &str = "0190f3a0-0000-7000-8000-000000000002";
const TOKEN: &str = "pld_secretsecretsecret";
const SETUP_LOGIN: &str = "proofline init";
const REPOSITORY: &str = "0190f3a0-0000-7000-8000-000000000022";
const SELECTED_REVIEW: &str = "0190f3a0-0000-7000-8000-000000000033";

#[tokio::test]
async fn coverage_upload_preserves_the_tested_commit_and_reports_refusals() {
    let directory = tempfile::tempdir().unwrap();
    let report = directory.path().join("packages/a/coverage/lcov.info");
    let content = "TN:\nSF:src/lib.rs\nDA:1,1\nDA:2,0\nend_of_record\n";
    for path in [
        "packages/a/coverage/lcov.info",
        "packages/b/coverage/lcov.info",
    ] {
        let path = directory.path().join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }
    let requests = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&requests);
    let sha = "a".repeat(40);
    let expected_sha = sha.clone();
    let app = Router::new().route(
        &format!("/api/v1/organizations/{ORG}/repositories/{REPOSITORY}/coverage-reports"),
        post(move |headers: HeaderMap, Json(body): Json<Value>| {
            let observed = Arc::clone(&observed);
            let expected_sha = expected_sha.clone();
            async move {
                assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
                assert_eq!(
                    body,
                    json!({
                        "tested_sha": expected_sha,
                        "reports": [
                            { "name": "packages/a/coverage/lcov.info", "content": content },
                            { "name": "packages/b/coverage/lcov.info", "content": content },
                        ],
                    })
                );
                let attempt = observed.fetch_add(1, Ordering::SeqCst);
                if attempt >= 2 {
                    return (
                        StatusCode::UNPROCESSABLE_ENTITY,
                        Json(
                            json!({"title": "unprocessable coverage upload", "status": 422,
                            "detail": "GitHub has no commit at the tested SHA"}),
                        ),
                    );
                }
                (
                    if attempt == 0 {
                        StatusCode::CREATED
                    } else {
                        StatusCode::OK
                    },
                    Json(
                        json!({ "report_id": SELECTED_REVIEW, "tested_sha": expected_sha,
                        "created": attempt == 0, "formats": ["LCOV"],
                        "instrumented_lines": 2, "covered_lines": 1 }),
                    ),
                )
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let args = [
        "coverage",
        "upload",
        "--repository-id",
        REPOSITORY,
        "--commit",
        &sha,
        "--report",
        "./packages/a/coverage/lcov.info",
        "--report",
        "packages/b/coverage/lcov.info",
        "--json",
    ];
    for created in [true, false] {
        let output = cli_in(&origin, &args, directory.path()).await;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["created"], created);
        assert_eq!(result["tested_sha"], sha);
        assert_eq!(result["covered_lines"], 1);
        assert_eq!(result["instrumented_lines"], 2);
    }
    let output = cli_in(&origin, &args, directory.path()).await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("HTTP 422"));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(TOKEN));
    assert_eq!(requests.load(Ordering::SeqCst), 3);
    let output = cli(
        &origin,
        &[
            "coverage",
            "upload",
            "--repository-id",
            REPOSITORY,
            "--commit",
            "main",
            "--report",
            report.to_str().unwrap(),
        ],
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("full lowercase 40-character SHA"));
    assert_eq!(requests.load(Ordering::SeqCst), 3);
    server.abort();
}

#[tokio::test]
async fn coverage_upload_rejects_ambiguous_and_oversized_files_before_http() {
    let directory = tempfile::tempdir().unwrap();
    let report = directory.path().join("lcov.info");
    std::fs::write(&report, "SF:lib.rs\nDA:1,1\nend_of_record\n").unwrap();
    let path = report.to_str().unwrap();
    let sha = "a".repeat(40);
    // This origin has no server: validation must fail before HTTP or credentials.
    let args = [
        "coverage",
        "upload",
        "--repository-id",
        REPOSITORY,
        "--commit",
        &sha,
        "--report",
        path,
        "--report",
        path,
    ];
    let output = cli("http://127.0.0.1:1", &args).await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("report names must be distinct"));
    std::fs::File::create(&report)
        .unwrap()
        .set_len((30 << 20) + 1)
        .unwrap();
    let output = cli("http://127.0.0.1:1", &args[..8]).await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("larger than 30 MiB"));
}

async fn cli(origin: &str, args: &[&str]) -> std::process::Output {
    let directory = tempfile::tempdir().unwrap();
    cli_in(origin, args, directory.path()).await
}

async fn cli_in(origin: &str, args: &[&str], directory: &std::path::Path) -> std::process::Output {
    cli_for_organization(origin, args, directory, ORG, true).await
}

async fn cli_for_organization(
    origin: &str,
    args: &[&str],
    directory: &std::path::Path,
    organization: &str,
    use_flag: bool,
) -> std::process::Output {
    cli_with_token(origin, args, directory, organization, use_flag, TOKEN).await
}

async fn cli_with_token(
    origin: &str,
    args: &[&str],
    directory: &std::path::Path,
    organization: &str,
    use_flag: bool,
    token: &str,
) -> std::process::Output {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .args(["--base-url", origin])
        .env("PROOFLINE_TOKEN", token)
        // An explicit token must work without a reachable keychain bus.
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/proofline-test-unavailable-bus",
        )
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env("PATH", "")
        .current_dir(directory);
    if use_flag {
        // A flag takes precedence over a different environment target.
        command.args(["--org", organization]).env(
            "PROOFLINE_ORGANIZATION_ID",
            if organization == ORG { OTHER_ORG } else { ORG },
        );
    } else {
        command.env("PROOFLINE_ORGANIZATION_ID", organization);
    }
    tokio::time::timeout(
        std::time::Duration::from_secs(15),
        command.args(args).kill_on_drop(true).output(),
    )
    .await
    .unwrap()
    .unwrap()
}

#[tokio::test]
async fn status_preserves_metadata_and_reports_failed_checks_with_exit_one() {
    for status in [
        Some(StatusCode::OK),
        Some(StatusCode::UNAUTHORIZED),
        Some(StatusCode::FORBIDDEN),
        None,
    ] {
        let requests = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&requests);
        let setup_reads = Arc::new(AtomicUsize::new(0));
        let observed_setup = Arc::clone(&setup_reads);
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let origin = format!("http://{}", socket.local_addr().unwrap());
        // With no server, the socket stays bound until the loop ends and never
        // listens, so connections to it are refused. A dropped listener freed
        // its port, and another test's server could bind it and accept the
        // token (#43815).
        let server =
            status.map(|status| {
                let listener = socket.listen(1024).unwrap();
                let app = Router::new().route(
                &format!("/api/v1/organizations/{ORG}/reviews"),
                get(move |headers: HeaderMap| {
                    let observed = Arc::clone(&observed);
                    async move {
                        assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
                        observed.fetch_add(1, Ordering::SeqCst);
                        let body = if status.is_success() {
                            json!({
                                "items": [], "next_cursor": null, "truncated": false,
                                "filters": { "repositories": [] },
                            })
                        } else {
                            json!({ "title": "Access refused", "status": status.as_u16() })
                        };
                        (status, Json(body))
                    }
                }),
            )
            .route(
                &format!("/api/v1/organizations/{ORG}/agent-delegation"),
                get(|headers: HeaderMap| async move {
                    assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
                    Json(json!({ "scopes": ["setup:write", "org:configure"], "state": "ENDED" }))
                }),
            )
            .route(
                "/mcp",
                post(move || async move {
                    observed_setup.fetch_add(1, Ordering::SeqCst);
                    StatusCode::FORBIDDEN
                }),
            );
                tokio::spawn(async move {
                    axum::serve(listener, app).await.unwrap();
                })
            });
        let output = cli(&origin, &["status"]).await;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        // With no `proofline` on PATH, each repair names this binary, the
        // service and the token's organization once.
        let prefix = format!(
            "{} --base-url {origin} --org {ORG} ",
            std::fs::canonicalize(env!("CARGO_BIN_EXE_proofline"))
                .unwrap()
                .display()
        );
        assert!(stdout.contains(&format!("console: {origin}")), "{stdout}");
        assert!(stdout.contains(&format!("organization: {ORG}")), "{stdout}");
        assert!(stdout.contains("token: PROOFLINE_TOKEN"), "{stdout}");
        assert!(!stdout.contains(TOKEN));
        assert!(!stderr.contains(TOKEN));
        if status == Some(StatusCode::OK) {
            assert_eq!(output.status.code(), Some(0), "{stderr}");
            assert!(stdout.contains("server: accepted the token"), "{stdout}");
            // The token still reads reviews after the browser sign-in that
            // approved its setup grants ended, and status says how to renew them.
            assert!(
                stdout.contains("setup delegation: ended for setup:write, org:configure"),
                "{stdout}"
            );
            // A browser sign-in cannot renew it while PROOFLINE_TOKEN is set.
            assert!(
                stdout.contains(&format!(
                    "review access still works. Unset PROOFLINE_TOKEN, then run `{prefix}init` and approve it in the browser\n"
                )),
                "{stdout}"
            );
            assert!(stderr.is_empty(), "{stderr}");
        } else {
            assert_eq!(output.status.code(), Some(1), "{stderr}");
            assert!(stdout.contains("server:"), "{stdout}");
            assert!(!stdout.contains("accepted the token"), "{stdout}");
            assert!(stderr.starts_with("error: "), "{stderr}");
            if let Some(status) = status {
                assert!(
                    stderr.contains(&format!("HTTP {}", status.as_u16())),
                    "{stderr}"
                );
            }
            if status == Some(StatusCode::UNAUTHORIZED) {
                assert!(
                    stdout.lines().any(|line| line
                        == format!(
                            "server: the token is expired, revoked or malformed; PROOFLINE_TOKEN takes precedence over a stored sign-in; replace it with a working token, or unset it and run `{prefix}login`"
                        )),
                    "{stdout}"
                );
            }
        }
        assert_eq!(
            requests.load(Ordering::SeqCst),
            usize::from(status.is_some())
        );
        assert_eq!(setup_reads.load(Ordering::SeqCst), 0);
        if let Some(server) = server {
            server.abort();
        }
    }
}

#[tokio::test]
async fn findings_timeout_applies_only_to_waiting_and_never_panics() {
    for (timeout, wait, code, reads) in [
        ("18446744073709551615", false, 2, 1),
        ("18446744073709551615", true, 1, 0),
        ("307445734561825860", true, 1, 0),
        ("0", true, 2, 1),
        ("1", true, 0, 2),
    ] {
        let requests = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&requests);
        let app = Router::new().route(
            &format!("/api/v1/organizations/{ORG}/reviews/{SELECTED_REVIEW}"),
            get(move |headers: HeaderMap| {
                let observed = Arc::clone(&observed);
                async move {
                    assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
                    let running = observed.fetch_add(1, Ordering::SeqCst) == 0;
                    Json(json!({
                        "id": SELECTED_REVIEW,
                        "kind": "PULL_REQUEST",
                        "status": if running { "RUNNING" } else { "COMPLETED" },
                        "assessment_count": 1,
                        "assessments": [{
                            "id": "0190f3a0-0000-7000-8000-000000000044",
                            "environment_display_name": "production",
                            "status": if running { "RUNNING" } else { "COMPLETED" },
                            "findings": [],
                            "checks": { "receipt_recorded": true, "status": "READY", "families": [] },
                        }],
                    }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut args = vec![
            "findings",
            "--review",
            SELECTED_REVIEW,
            "--json",
            "--timeout",
            timeout,
        ];
        if wait {
            args.push("--wait");
        }
        let output = cli(&origin, &args).await;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(code),
            "timeout={timeout}, wait={wait}: {stderr}"
        );
        assert_eq!(requests.load(Ordering::SeqCst), reads);
        assert!(!stderr.contains("panicked"), "{stderr}");
        if code == 1 {
            assert!(output.stdout.is_empty());
            assert!(stderr.contains("too large to wait"), "{stderr}");
        } else {
            let document: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(document["review"]["id"], SELECTED_REVIEW);
            assert_eq!(
                document["outcome"],
                if code == 0 {
                    json!("COMPLETED")
                } else {
                    Value::Null
                }
            );
        }
        server.abort();
    }
}

#[tokio::test]
async fn asynchronous_pull_request_acknowledgment_respects_json_without_polling() {
    for existing in [false, true] {
        let fixture = ReviewRequestFixture::new(StatusCode::OK, existing, false);
        let origin = serve_review_request(fixture.clone()).await.to_string();
        let output = cli(
            &origin,
            &[
                "review",
                "--repo",
                "acme/web",
                "--pr",
                "42",
                "--no-wait",
                "--json",
                "--timeout",
                "18446744073709551615",
            ],
        )
        .await;
        assert_eq!(
            output.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let acknowledgment: Value = serde_json::from_slice(&output.stdout).unwrap();
        let mut expected = json!({
            "review_id": SELECTED_REVIEW,
            "review_url": format!("{}/orgs/by-id/{ORG}/reviews/{SELECTED_REVIEW}", origin.trim_end_matches('/')),
        });
        if !existing {
            expected["model_warning"] = rules_only_warning();
        }
        assert_eq!(acknowledgment, expected, "existing={existing}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            stderr
                .matches("This review checks fixed rules only: No model is set up.")
                .count(),
            usize::from(!existing),
            "{stderr}"
        );
        assert!(!stderr.contains('\u{1b}'), "{stderr}");
        assert_eq!(fixture.requests.lock().unwrap().len(), 1);
        assert!(fixture.detail_reads.lock().unwrap().is_empty());
    }
}

#[derive(Clone, Default)]
struct Fake {
    polls: Arc<AtomicUsize>,
    report_organization: bool,
    summary: Option<Value>,
}

async fn code() -> Json<Value> {
    Json(json!({
        "device_code": "d".repeat(52),
        "user_code": "WDJB-MJHT",
        "verification_uri": "http://127.0.0.1/auth/device",
        "verification_uri_complete": "http://127.0.0.1/auth/device?user_code=WDJB-MJHT",
        "expires_in": 600,
        "interval": 1,
    }))
}

async fn token(State(fake): State<Fake>, Json(body): Json<Value>) -> Response {
    assert_eq!(
        body["grant_type"],
        "urn:ietf:params:oauth:grant-type:device_code"
    );
    assert_eq!(body["device_code"], "d".repeat(52));
    if fake.polls.fetch_add(1, Ordering::SeqCst) == 0 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "authorization_pending" })),
        )
            .into_response();
    }
    let mut issued = json!({
        "access_token": TOKEN,
        "token_type": "Bearer",
        "expires_in": 1_209_600,
        "scope": "reviews:read findings:read",
    });
    if fake.report_organization {
        issued["organization_id"] = json!(ORG);
    }
    Json(issued).into_response()
}

async fn review(State(fake): State<Fake>, headers: HeaderMap) -> Response {
    if headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        != Some(&format!("Bearer {TOKEN}"))
    {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "title": "Unauthorized", "status": 401 })),
        )
            .into_response();
    }
    let mut body = json!({
        "id": "0190f3a0-0000-7000-8000-0000000000aa",
        "public_key": "rev_0190f3a00000700080000000000000aa",
        "kind": "PULL_REQUEST",
        "status": "COMPLETED",
        "assessment_count": 1,
        "environment_display_names": ["production"],
        "finding_count": 0,
        "trigger_origin": "MANUAL",
        "publication": "WITHHELD",
        "created_at": "2026-01-01T00:00:00Z",
        "stoppable": false,
        "related_reviews": [],
        "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
        "head_commit_sha": "89abcdef0123456789abcdef0123456789abcdef",
        "subjects": [{
            "id": "0190f3a0-0000-7000-8000-0000000000cc",
            "kind": "GIT_REVISION",
            "role": "PRIMARY",
            "commit_sha": "89abcdef0123456789abcdef0123456789abcdef",
            "release_authorizations": [],
        }],
        "assessments": [{
            "id": "0190f3a0-0000-7000-8000-0000000000bb",
            "environment_display_name": "production",
            "status": "INCOMPLETE",
            "incompleteness_kind": "WORLD_UNAVAILABLE",
            "reason_codes": ["WORLD_UNAVAILABLE"],
            "findings": [],
            "domains": [],
            "checks": { "receipt_recorded": true, "status": "READY", "families": [] },
        }],
        "code_assessment": {
            "id": "0190f3a0-0000-7000-8000-0000000000dd",
            "head_commit_sha": "89abcdef0123456789abcdef0123456789abcdef",
            "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
            "status": "COMPLETED",
            "findings": [],
            "an_added_code_field": {"retained": true},
        },
        "actions": {
            "rerun": false, "publish": false, "stop": false, "validate_findings": false, "promote_findings": false,
        },
        "pull_request_number": 42,
        "repository_full_name": "acme/web",
        "an_added_field": true,
    });
    if let Some(summary) = fake.summary {
        body["change_summary"] = summary;
    }
    Json(body).into_response()
}

async fn serve(fake: Fake) -> Origin {
    let app = Router::new()
        .route("/auth/device/code", post(code))
        .route("/auth/device/token", post(token))
        .route(
            &format!("/api/v1/organizations/{ORG}/reviews/{{id}}"),
            get(review),
        )
        .route(
            "/api/v1/organizations/{org}/reviews",
            get(|| async {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, "https://elsewhere.example/")],
                )
            }),
        )
        .route(
            "/v2/orgs/{org}/repos/{repo}/pulls/{n}/reviews",
            post(|| async {
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "title": "Review not started",
                        "status": 400,
                        "detail": "No environment links acme/web.\u{1b}[2J",
                        "repository_name": "web",
                        "refusal": { "reason": "NO_LINKED_ENVIRONMENT" },
                    })),
                )
            }),
        )
        .with_state(fake);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Origin::parse(&format!("http://{address}")).unwrap()
}

fn org() -> Uuid {
    ORG.parse().unwrap()
}

#[tokio::test]
async fn device_sign_in_waits_for_approval_and_keeps_the_organization() {
    let fake = Fake {
        report_organization: true,
        ..Fake::default()
    };
    let http = Http::new(serve(fake.clone()).await).unwrap();
    let challenge = device::start(&http, &[], None).await.unwrap();
    assert_eq!(challenge.user_code.expose_secret(), "WDJB-MJHT");
    assert!(format!("{challenge:?}").contains("REDACTED"));
    assert!(!format!("{challenge:?}").contains("WDJB"));
    let credential = device::finish(&http, &challenge, None).await.unwrap();
    assert_eq!(fake.polls.load(Ordering::SeqCst), 2);
    assert_eq!(credential.organization_id, org());
    assert_eq!(credential.token.expose_secret(), TOKEN);
    assert_eq!(
        credential.scope.as_deref(),
        Some("reviews:read findings:read")
    );
    assert!(!format!("{credential:?}").contains(TOKEN));
}

#[tokio::test]
async fn a_server_that_omits_the_organization_needs_one_named() {
    let http = Http::new(serve(Fake::default()).await).unwrap();
    let challenge = device::start(&http, &["reviews:read".to_owned()], None)
        .await
        .unwrap();
    assert!(matches!(
        device::finish(&http, &challenge, None).await,
        Err(DeviceError::OrganizationUnknown(_))
    ));
    let challenge = device::start(&http, &[], None).await.unwrap();
    let named = device::finish(&http, &challenge, Some(org()))
        .await
        .unwrap();
    assert_eq!(named.organization_id, org());
}

#[tokio::test]
async fn a_review_reads_with_unknown_fields_and_keeps_its_gap() {
    let published = json!({
        "head_sha": "89abcdef0123456789abcdef0123456789abcdef",
        "base_sha": "0123456789abcdef0123456789abcdef01234567",
        "files": [{
            "path": "src/new.rs", "previous_path": "src/old.rs", "status": "renamed",
            "additions": 3, "deletions": 1, "depth": "STANDARD",
        }],
        "route": "SHORT",
        "prose_outcome": "PUBLISHED",
        "prose": {
            "headline": "[withheld] <script>literal text</script>",
            "paragraphs": ["Moves the request handler."],
            "notable_paths": ["src/new.rs"],
        },
    });
    let mut withheld = published.clone();
    withheld["prose"] = Value::Null;
    for summary in [None, Some(Value::Null), Some(published), Some(withheld)] {
        let origin = serve(Fake {
            summary: summary.clone(),
            ..Fake::default()
        })
        .await;
        let console = origin.to_string();
        let api = Api::new(Http::new(origin).unwrap(), SecretString::from(TOKEN), org());
        let id = "0190f3a0-0000-7000-8000-0000000000aa".parse().unwrap();
        let (raw, detail) = api.review(id).await.unwrap();
        assert_eq!(raw["an_added_field"], true);
        assert_eq!(raw.get("change_summary"), summary.as_ref());
        assert_eq!(
            raw["head_commit_sha"],
            "89abcdef0123456789abcdef0123456789abcdef"
        );
        assert_eq!(
            raw["base_commit_sha"],
            "0123456789abcdef0123456789abcdef01234567"
        );
        let state = proofline_cli::outcome::terminal(&detail);
        assert_eq!(state, Some(proofline_cli::outcome::Outcome::Incomplete));

        let output = cli(
            &console,
            &[
                "findings",
                "--review",
                "0190f3a0-0000-7000-8000-0000000000aa",
                "--json",
            ],
        )
        .await;
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["schema"], "proofline.review-result.v1");
        assert_eq!(result["outcome"], "INCOMPLETE");
        assert_eq!(result["review"], raw);
        let schema_output = cli(&console, &["review", "--schema"]).await;
        assert!(schema_output.status.success(), "{schema_output:?}");
        let result_schema: Value = serde_json::from_slice(&schema_output.stdout).unwrap();
        jsonschema::validator_for(&result_schema)
            .unwrap()
            .validate(&result)
            .unwrap();
        // The editor result reads the same review under the same outcome and
        // exit status, without the raw document.
        let output = cli(
            &console,
            &[
                "findings",
                "--review",
                "0190f3a0-0000-7000-8000-0000000000aa",
                "--editor",
            ],
        )
        .await;
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        let editor: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(editor["schema"], "proofline.editor-result.v1");
        assert_eq!(editor["outcome"], "INCOMPLETE");
        assert_eq!(editor["review_url"], result["review_url"]);
        assert_eq!(editor["head"], "89abcdef0123456789abcdef0123456789abcdef");
        assert!(editor.get("review").is_none());
        assert!(!editor["incomplete"].as_array().unwrap().is_empty());

        let wrong = Api::new(
            Http::new(serve(Fake::default()).await).unwrap(),
            SecretString::from("pld_other"),
            org(),
        );
        assert_eq!(wrong.review(id).await.unwrap_err().status(), Some(401));
    }
}

#[tokio::test]
async fn redirects_are_refused_so_the_token_stays_on_its_origin() {
    let api = Api::new(
        Http::new(serve(Fake::default()).await).unwrap(),
        SecretString::from(TOKEN),
        org(),
    );
    let error = api.reviews(None, None, None).await.unwrap_err();
    assert_eq!(error.status(), Some(302));
}

#[tokio::test]
async fn a_refused_review_request_names_the_reason_without_terminal_control() {
    let api = Api::new(
        Http::new(serve(Fake::default()).await).unwrap(),
        SecretString::from(TOKEN),
        org(),
    );
    let error = api.request_review(Uuid::nil(), 7).await.unwrap_err();
    let ApiError::Problem { status, detail, .. } = &error else {
        panic!("expected a problem, got {error:?}");
    };
    assert_eq!(*status, 400);
    assert_eq!(detail, "No environment links acme/web.\u{FFFD}[2J");
}

/// The error a review read returns when every route answers with `body`.
async fn refused_with(status: StatusCode, body: Value) -> ApiError {
    let app = Router::new().fallback(move || {
        let body = body.clone();
        async move {
            (
                status,
                [(header::CONTENT_TYPE, "application/problem+json")],
                body.to_string(),
            )
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let origin = Origin::parse(&format!("http://{address}")).unwrap();
    let api = Api::new(Http::new(origin).unwrap(), SecretString::from(TOKEN), org());
    api.review(Uuid::nil()).await.unwrap_err()
}

fn v2(kind: &str, members: Value) -> Value {
    let mut body = json!({
        "type": format!("urn:proofline:api:v2:{kind}"),
        "title": "Configuration not written",
        "status": 409,
        "detail": "The write was refused.",
    });
    body.as_object_mut()
        .unwrap()
        .extend(members.as_object().unwrap().clone());
    body
}

#[tokio::test]
async fn v2_configuration_problems_keep_their_type_and_recovery_members() {
    let cases = [
        (
            v2(
                "key_owned_by_file",
                json!({ "key": "review_depth", "owner": {
                    "path": ".proofline.yaml\u{1b}[2J", "commit_sha": "0a1b", "line": 7 } }),
            ),
            ConfigurationProblem::KeyOwnedByFile {
                key: "review_depth".to_owned(),
                owner: FileOwner {
                    path: ".proofline.yaml\u{FFFD}[2J".to_owned(),
                    commit_sha: "0a1b".to_owned(),
                    line: 7,
                },
            },
        ),
        (
            v2(
                "key_locked",
                json!({ "key": "review_depth", "owner": {
                    "layer": "enterprise", "resource_id": "ent_1" } }),
            ),
            ConfigurationProblem::KeyLocked {
                key: "review_depth".to_owned(),
                owner: LockOwner {
                    layer: "enterprise".to_owned(),
                    resource_id: "ent_1".to_owned(),
                },
            },
        ),
        (
            v2(
                "approval_required",
                json!({ "approval_id": "apr_1",
                    "approval_url": "https://proofline.example/approvals/apr_1",
                    "approval_categories": ["data_retention", "model_routing"] }),
            ),
            ConfigurationProblem::ApprovalRequired {
                approval_id: "apr_1".to_owned(),
                approval_url: "https://proofline.example/approvals/apr_1".to_owned(),
                approval_categories: vec!["data_retention".to_owned(), "model_routing".to_owned()],
            },
        ),
        (
            v2(
                "invalid_configuration",
                json!({ "errors": [{ "key": "retention.days", "reason": "must be at most 365" }] }),
            ),
            ConfigurationProblem::InvalidConfiguration {
                errors: vec![ConfigurationViolation {
                    key: "retention.days".to_owned(),
                    reason: "must be at most 365".to_owned(),
                }],
            },
        ),
    ];
    for (body, expected) in cases {
        let kind = body["type"].as_str().unwrap().to_owned();
        let error = refused_with(StatusCode::CONFLICT, body).await;
        assert_eq!(error.status(), Some(409));
        assert_eq!(error.problem_type(), Some(kind.as_str()));
        assert_eq!(error.configuration(), Some(&expected), "{kind}");
        let ApiError::Problem { detail, .. } = &error else {
            panic!("expected a problem, got {error:?}");
        };
        assert_eq!(detail, "The write was refused.");
    }
}

#[tokio::test]
async fn legacy_unknown_and_malformed_problems_stay_plain_http_errors() {
    let legacy = refused_with(
        StatusCode::FORBIDDEN,
        json!({ "title": "Forbidden", "detail": "No access.\u{1b}[2J",
            "code": "repository_write_access_required" }),
    )
    .await;
    assert_eq!(legacy.status(), Some(403));
    assert_eq!(legacy.code(), Some("repository_write_access_required"));
    assert_eq!(legacy.problem_type(), None);
    assert_eq!(legacy.configuration(), None);
    assert!(
        legacy
            .to_string()
            .ends_with("HTTP 403: No access.\u{FFFD}[2J")
    );

    let unknown = refused_with(
        StatusCode::CONFLICT,
        v2("request_id_conflict", json!({ "key": "review_depth" })),
    )
    .await;
    assert_eq!(unknown.status(), Some(409));
    assert_eq!(
        unknown.problem_type(),
        Some("urn:proofline:api:v2:request_id_conflict")
    );
    assert_eq!(unknown.configuration(), None);

    for malformed in [
        v2("approval_required", json!({ "approval_id": "apr_1" })),
        v2(
            "key_locked",
            json!({ "key": "review_depth", "owner": "enterprise" }),
        ),
        v2("invalid_configuration", json!({ "errors": "many" })),
    ] {
        let error = refused_with(StatusCode::CONFLICT, malformed).await;
        assert_eq!(error.status(), Some(409));
        assert!(error.problem_type().is_some());
        assert_eq!(error.configuration(), None);
        assert!(
            error
                .to_string()
                .ends_with("HTTP 409: The write was refused.")
        );
    }

    let unreadable = refused_with(StatusCode::CONFLICT, json!("not a problem")).await;
    assert_eq!(unreadable.status(), Some(409));
    assert_eq!(unreadable.problem_type(), None);
    assert!(unreadable.to_string().ends_with("HTTP 409: Conflict"));
}

#[tokio::test]
async fn stopping_uses_one_post_and_confirms_the_selected_stopped_review() {
    let review_id = Uuid::parse_str(SELECTED_REVIEW).unwrap();
    let acknowledgment = json!({
        "review_id": SELECTED_REVIEW,
        "status": "STOPPED",
        "stopped_by": {"github_user_id": 123, "login": "reviewer"},
        "stopped_at": "2026-01-01T00:00:00Z",
        "a_compatible_addition": true,
    });
    let mut wrong_review = acknowledgment.clone();
    wrong_review["review_id"] = json!(Uuid::nil());
    let mut running = acknowledgment.clone();
    running["status"] = json!("RUNNING");
    for (status, body, json_output, success) in [
        (StatusCode::OK, acknowledgment.clone(), false, true),
        (StatusCode::OK, acknowledgment.clone(), true, true),
        (StatusCode::OK, wrong_review, true, false),
        (StatusCode::OK, running, true, false),
        (
            StatusCode::FORBIDDEN,
            json!({"detail": "live read access is required\u{1b}[2J"}),
            true,
            false,
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"detail": "GitHub could not confirm read access"}),
            false,
            false,
        ),
        (StatusCode::FOUND, json!({}), false, false),
    ] {
        let requests = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&requests);
        let response_body = body;
        let app = Router::new().route(
            &format!("/api/v1/organizations/{ORG}/reviews/{{id}}/stop"),
            post(
                move |Path(id): Path<Uuid>, headers: HeaderMap, body: Bytes| {
                    let observed = Arc::clone(&observed);
                    let response_body = response_body.clone();
                    async move {
                        assert_eq!(id, review_id);
                        assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
                        assert!(body.is_empty());
                        observed.fetch_add(1, Ordering::SeqCst);
                        (status, Json(response_body))
                    }
                },
            ),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut args = vec!["stop", SELECTED_REVIEW];
        if json_output {
            args.push("--json");
        }
        let output = cli(&origin, &args).await;
        assert_eq!(output.status.success(), success, "{status}: {output:?}");
        assert_eq!(requests.load(Ordering::SeqCst), 1, "{status}: {output:?}");
        assert!(
            !output
                .stdout
                .windows(TOKEN.len())
                .any(|bytes| bytes == TOKEN.as_bytes())
        );
        assert!(
            !output
                .stderr
                .windows(TOKEN.len())
                .any(|bytes| bytes == TOKEN.as_bytes())
        );
        assert!(!output.stderr.contains(&0x1b));
        if success && json_output {
            let returned: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(returned, acknowledgment);
        } else if success {
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(text.contains(SELECTED_REVIEW));
        } else {
            assert!(
                output.stdout.is_empty(),
                "a refused stop cannot acknowledge success"
            );
        }
        server.abort();
    }
}

#[tokio::test]
async fn an_incomplete_review_is_not_success_in_either_output() {
    let origin = serve(Fake::default()).await.to_string();
    for json in [false, true] {
        let mut args = vec![
            "proofline",
            "--base-url",
            &origin,
            "--org",
            ORG,
            "findings",
            "--review",
            "0190f3a0-0000-7000-8000-0000000000aa",
        ];
        if json {
            args.push("--json");
        }
        let cli = <proofline_cli::Cli as clap::Parser>::try_parse_from(args).unwrap();
        let verdict = proofline_cli::run(cli, Some(SecretString::from(TOKEN)))
            .await
            .unwrap();
        assert_eq!(verdict, proofline_cli::Verdict::NotComplete, "json: {json}");
    }
}

type ReviewRequests = Vec<(HeaderMap, Vec<u8>)>;

#[derive(Clone)]
struct ReviewRequestFixture {
    requests: Arc<Mutex<ReviewRequests>>,
    detail_reads: Arc<Mutex<Vec<Uuid>>>,
    status: StatusCode,
    existing: bool,
    incomplete: bool,
}

impl ReviewRequestFixture {
    fn new(status: StatusCode, existing: bool, incomplete: bool) -> Self {
        Self {
            requests: Arc::default(),
            detail_reads: Arc::default(),
            status,
            existing,
            incomplete,
        }
    }
}

async fn request_repository(headers: HeaderMap) -> Json<Value> {
    assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
    Json(json!({
        "items": [],
        "next_cursor": null,
        "truncated": false,
        "filters": {"repositories": [{"id": REPOSITORY, "name": "acme/web"}]},
    }))
}

async fn requested_review(
    State(fixture): State<ReviewRequestFixture>,
    Path((repository, number)): Path<(Uuid, u64)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    assert_eq!(repository, REPOSITORY.parse::<Uuid>().unwrap());
    assert_eq!(number, 42);
    assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
    fixture
        .requests
        .lock()
        .unwrap()
        .push((headers, body.to_vec()));
    if !fixture.status.is_success() {
        let detail = if fixture.status == StatusCode::BAD_REQUEST {
            "This requester has no assigned seat."
        } else {
            "Current write authority is unavailable.\u{1b}[2J"
        };
        return (
            fixture.status,
            [(header::RETRY_AFTER, "0")],
            Json(json!({
                "title": "Review not started",
                "status": fixture.status.as_u16(),
                "detail": detail,
            })),
        )
            .into_response();
    }
    let mut started = json!({
        "review_id": SELECTED_REVIEW,
        "run_number": 7,
        "existing": fixture.existing,
        "automatic_reviews_paused": false,
    });
    // The server warns only on a review this request started.
    if !fixture.existing {
        started["model_warning"] = rules_only_warning();
    }
    Json(started).into_response()
}

fn rules_only_warning() -> Value {
    json!({
        "reason_code": "MODEL_NOT_CONFIGURED",
        "cause": "No model is set up.\u{1b}[2J Choose one in Settings.",
    })
}

async fn selected_review(
    State(fixture): State<ReviewRequestFixture>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Json<Value> {
    assert_eq!(id, SELECTED_REVIEW.parse::<Uuid>().unwrap());
    assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
    assert_eq!(fixture.requests.lock().unwrap().len(), 1);
    fixture.detail_reads.lock().unwrap().push(id);
    Json(json!({
        "id": id,
        "kind": "PULL_REQUEST",
        "status": "COMPLETED",
        "publication": if fixture.existing {"PUBLISHED"} else {"WITHHELD"},
        "assessment_count": 1,
        "assessments": [{
            "id": "0190f3a0-0000-7000-8000-000000000044",
            "environment_display_name": "production",
            "status": if fixture.incomplete {"INCOMPLETE"} else {"COMPLETED"},
            "incompleteness_kind": fixture.incomplete.then_some("WORLD_UNAVAILABLE"),
            "findings": [],
            "checks": {"receipt_recorded": true, "status": "READY", "families": []},
        }],
        "head_commit_sha": "0123456789abcdef0123456789abcdef01234567",
        "pull_request_number": 42,
        "repository_full_name": "acme/web",
        "run_number": 7,
    }))
}

async fn serve_review_request(fixture: ReviewRequestFixture) -> Origin {
    let app = Router::new()
        .route(
            &format!("/api/v1/organizations/{ORG}/reviews"),
            get(request_repository),
        )
        .route(
            &format!("/api/v1/organizations/{ORG}/repository-names"),
            get(|| async {
                Json(json!({ "repositories": [{ "id": REPOSITORY, "full_name": "acme/web" }] }))
            }),
        )
        .route(
            &format!("/api/v1/organizations/{ORG}/reviews/{{id}}"),
            get(selected_review),
        )
        .route(
            &format!("/v2/orgs/{ORG}/repos/{{repository}}/pulls/{{number}}/reviews"),
            post(requested_review),
        )
        .with_state(fixture);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Origin::parse(&format!("http://{address}")).unwrap()
}

#[tokio::test]
async fn full_review_preserves_default_wire_and_follows_the_server_selected_run() {
    for (full, existing, incomplete, no_wait) in [
        (false, true, false, false),
        (true, false, false, false),
        (true, true, false, false),
        (true, true, true, false),
        (true, true, true, true),
    ] {
        for json in [false, true] {
            let fixture = ReviewRequestFixture::new(StatusCode::OK, existing, incomplete);
            let origin = serve_review_request(fixture.clone()).await.to_string();
            let mut args = vec![
                "proofline",
                "--base-url",
                &origin,
                "--org",
                ORG,
                "review",
                "--repo",
                "acme/web",
                "--pr",
                "42",
            ];
            if full {
                args.push("--full");
            }
            if json {
                args.push("--json");
            }
            if no_wait {
                args.push("--no-wait");
            }
            let cli = <proofline_cli::Cli as clap::Parser>::try_parse_from(args).unwrap();
            let verdict = proofline_cli::run(cli, Some(SecretString::from(TOKEN)))
                .await
                .unwrap();
            assert_eq!(
                verdict,
                if incomplete && !no_wait {
                    proofline_cli::Verdict::NotComplete
                } else {
                    proofline_cli::Verdict::Done
                },
                "full={full}, existing={existing}, incomplete={incomplete}, json={json}, no_wait={no_wait}"
            );
            let requests = fixture.requests.lock().unwrap();
            assert_eq!(requests.len(), 1);
            let (headers, body) = &requests[0];
            if full {
                assert_eq!(headers[header::CONTENT_TYPE], "application/json");
                assert_eq!(
                    serde_json::from_slice::<Value>(body).unwrap(),
                    json!({"mode": "FULL"})
                );
            } else {
                assert!(body.is_empty());
                assert!(!headers.contains_key(header::CONTENT_TYPE));
            }
            assert_eq!(
                *fixture.detail_reads.lock().unwrap(),
                if no_wait {
                    Vec::new()
                } else {
                    vec![SELECTED_REVIEW.parse::<Uuid>().unwrap()]
                }
            );
        }
    }
}

#[tokio::test]
async fn full_review_refusals_do_not_retry_or_fall_back_to_default() {
    for status in [
        StatusCode::BAD_REQUEST,
        StatusCode::UNAUTHORIZED,
        StatusCode::FORBIDDEN,
        StatusCode::NOT_FOUND,
        StatusCode::TOO_MANY_REQUESTS,
        StatusCode::SERVICE_UNAVAILABLE,
    ] {
        let fixture = ReviewRequestFixture::new(status, false, false);
        let origin = serve_review_request(fixture.clone()).await.to_string();
        let args = [
            "proofline",
            "--base-url",
            &origin,
            "--org",
            ORG,
            "review",
            "--repo",
            "acme/web",
            "--pr",
            "42",
            "--full",
        ];
        let cli = <proofline_cli::Cli as clap::Parser>::try_parse_from(args).unwrap();
        let error = proofline_cli::run(cli, Some(SecretString::from(TOKEN)))
            .await
            .unwrap_err();
        let display = format!("{error:#}");
        assert!(display.contains(&format!("HTTP {}", status.as_u16())));
        if status == StatusCode::BAD_REQUEST {
            assert!(display.contains("This requester has no assigned seat."));
        } else {
            assert!(display.contains("Current write authority is unavailable.\u{FFFD}[2J"));
        }
        assert!(!display.contains('\u{1b}'));
        assert!(!display.contains(TOKEN));
        let requests = fixture.requests.lock().unwrap();
        assert_eq!(requests.len(), 1, "status={status}");
        assert_eq!(
            serde_json::from_slice::<Value>(&requests[0].1).unwrap(),
            json!({"mode": "FULL"})
        );
        assert!(fixture.detail_reads.lock().unwrap().is_empty());
    }

    let fixture = ReviewRequestFixture::new(StatusCode::OK, false, false);
    let origin = serve_review_request(fixture.clone()).await.to_string();
    let args = [
        "proofline",
        "--base-url",
        &origin,
        "--org",
        "0190f3a0-0000-7000-8000-000000000099",
        "review",
        "--repo",
        "acme/web",
        "--pr",
        "42",
        "--full",
    ];
    let cli = <proofline_cli::Cli as clap::Parser>::try_parse_from(args).unwrap();
    let error = proofline_cli::run(cli, Some(SecretString::from(TOKEN)))
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("HTTP 404"));
    assert!(fixture.requests.lock().unwrap().is_empty());
    assert!(fixture.detail_reads.lock().unwrap().is_empty());
}

const FIRST_REPOSITORY: &str = "0190f3a0-0000-7000-8000-0000000000cc";

/// A console where `acme/new` is connected but has never been reviewed: the
/// review collection names no repository, and only `/repository-names` does.
async fn unreviewed(requested: Arc<AtomicUsize>) -> Origin {
    let app = Router::new()
        .route(
            &format!("/api/v1/organizations/{ORG}/reviews"),
            get(|| async {
                Json(json!({
                    "items": [],
                    "next_cursor": null,
                    "truncated": false,
                    "filters": { "repositories": [], "environments": [], "authors": [] },
                }))
            }),
        )
        .route(
            &format!("/api/v1/organizations/{ORG}/repository-names"),
            get(|| async {
                Json(json!({ "repositories": [
                    { "id": "0190f3a0-0000-7000-8000-0000000000ce", "full_name": "acme/legacy" },
                    { "id": FIRST_REPOSITORY, "full_name": "acme/new" },
                    { "id": "0190f3a0-0000-7000-8000-0000000000cf", "full_name": "acme/twin" },
                    { "id": "0190f3a0-0000-7000-8000-0000000000d0", "full_name": "Acme/Twin" },
                ] }))
            }),
        )
        .route(
            &format!("/v2/orgs/{ORG}/repos/{FIRST_REPOSITORY}/pulls/7/reviews"),
            post(move || async move {
                requested.fetch_add(1, Ordering::SeqCst);
                Json(json!({
                    "review_id": "0190f3a0-0000-7000-8000-0000000000dd",
                    "run_number": 1,
                    "existing": false,
                    "automatic_reviews_paused": false,
                }))
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Origin::parse(&format!("http://{address}")).unwrap()
}

#[tokio::test]
async fn the_first_review_of_an_unreviewed_repository_is_requested_by_name() {
    let requested = Arc::new(AtomicUsize::new(0));
    let origin = unreviewed(Arc::clone(&requested)).await.to_string();
    let review = |repository: &'static str| {
        let origin = origin.clone();
        async move {
            let cli = <proofline_cli::Cli as clap::Parser>::try_parse_from([
                "proofline",
                "--base-url",
                &origin,
                "--org",
                ORG,
                "review",
                "--pr",
                "7",
                "--no-wait",
                "--repo",
                repository,
            ])
            .unwrap();
            proofline_cli::run(cli, Some(SecretString::from(TOKEN))).await
        }
    };
    assert_eq!(
        review("Acme/New").await.unwrap(),
        proofline_cli::Verdict::Done
    );
    assert_eq!(requested.load(Ordering::SeqCst), 1);

    let refused = review("acme/other").await.unwrap_err().to_string();
    assert!(
        refused.starts_with("acme/other is not a repository in organization"),
        "{refused}"
    );
    assert_eq!(requested.load(Ordering::SeqCst), 1);

    let ambiguous = review("acme/twin").await.unwrap_err().to_string();
    assert!(
        ambiguous.ends_with("lists more than one repository named acme/twin, so the CLI cannot tell which one to use"),
        "{ambiguous}"
    );
    assert_eq!(requested.load(Ordering::SeqCst), 1);
}

const DEPARTED_REPOSITORY: &str = "0190f3a0-0000-7000-8000-0000000000ee";
const DEPARTED_HEAD: &str = "0123456789abcdef0123456789abcdef01234567";

/// A console where `acme/old` has left the installation but keeps an
/// authorized review: `/repository-names` omits it, the review collection
/// still names it. It records each review list and pull-request route read.
async fn departed() -> (Origin, Arc<Mutex<Vec<String>>>) {
    let page = || async {
        Json(json!({
            // A newer audit at the same head, which no head
            // selection takes: its findings are in its report.
            "items": [{
                "id": "0190f3a0-0000-7000-8000-0000000000ab",
                "kind": "REVISION_SCAN",
                "audit_mode": "CODE_ONLY",
                "status": "COMPLETED",
                "created_at": "2026-10-02T00:00:00Z",
                "head_commit_sha": DEPARTED_HEAD,
                "pull_request_number": null,
                "repository_id": DEPARTED_REPOSITORY,
                "run_number": 1,
            }, {
                "id": "0190f3a0-0000-7000-8000-0000000000aa",
                "kind": "PULL_REQUEST",
                "status": "COMPLETED",
                "created_at": "2026-10-01T00:00:00Z",
                "head_commit_sha": DEPARTED_HEAD,
                "pull_request_number": 9,
                "repository_id": DEPARTED_REPOSITORY,
                "run_number": 1,
            }],
            "next_cursor": null,
            "truncated": false,
            "filters": {
                "repositories": [{ "id": DEPARTED_REPOSITORY, "name": "acme/old" }],
                "environments": [],
                "authors": [],
            },
        }))
    };
    let app = Router::new()
        .route(&format!("/api/v1/organizations/{ORG}/reviews"), get(page))
        .route(
            &format!("/api/v1/organizations/{ORG}/reviews/pr/{{repository}}/{{number}}"),
            get(page),
        )
        .route(
            &format!("/api/v1/organizations/{ORG}/review-repository-source"),
            get(|uri: axum::http::Uri| async move {
                if uri.query()
                    == Some("provider=github&host=github.com&full_name=Acme%2FOld&history=true")
                {
                    Json(json!({"repository_id": DEPARTED_REPOSITORY})).into_response()
                } else {
                    StatusCode::NOT_FOUND.into_response()
                }
            }),
        )
        .route(
            &format!("/api/v1/organizations/{ORG}/repository-names"),
            get(|| async { Json(json!({ "repositories": [] })) }),
        )
        .route(
            &format!("/api/v1/organizations/{ORG}/reviews/{{id}}"),
            get(review),
        )
        .with_state(Fake::default());
    let reads = Arc::new(Mutex::new(Vec::new()));
    let observed = Arc::clone(&reads);
    let app = app.layer(axum::middleware::from_fn(
        move |request: axum::extract::Request, next: axum::middleware::Next| {
            let observed = Arc::clone(&observed);
            async move {
                let uri = request.uri();
                if uri.path().ends_with("/reviews") || uri.path().contains("/reviews/pr/") {
                    observed.lock().unwrap().push(uri.to_string());
                }
                next.run(request).await
            }
        },
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (Origin::parse(&format!("http://{address}")).unwrap(), reads)
}

#[tokio::test]
async fn findings_of_a_departed_repository_still_resolve_through_its_reviews() {
    let (origin, reads) = departed().await;
    let origin = origin.to_string();
    let run = |selector: [&'static str; 2], command: &'static str, repo: &'static str| {
        let origin = origin.clone();
        async move {
            let mut args = vec!["proofline", "--base-url", &origin, "--org", ORG, command];
            args.extend(selector);
            if command == "review" {
                args.push("--no-wait");
            }
            args.extend(["--repo", repo]);
            let cli = <proofline_cli::Cli as clap::Parser>::try_parse_from(args).unwrap();
            proofline_cli::run(cli, Some(SecretString::from(TOKEN))).await
        }
    };
    // The fixture review is complete with an incomplete assessment, so a
    // command that found it reads NotComplete rather than failing. The
    // detail route serves only the pull-request review, so a head selection
    // that took the newer audit fails as a wrong review.
    // A pull request is found through its own route, with no page of the
    // organization's review list (#34229).
    let head_search =
        format!("/reviews?limit=50&repository={DEPARTED_REPOSITORY}&search={DEPARTED_HEAD}");
    for (selector, sent) in [
        (["--pr", "9"], vec!["/reviews/pr/Old/9"]),
        (
            ["--head", DEPARTED_HEAD],
            vec!["/reviews?limit=1", &head_search],
        ),
    ] {
        assert_eq!(
            run(selector, "findings", "Acme/Old").await.unwrap(),
            proofline_cli::Verdict::NotComplete,
            "{selector:?}"
        );
        let prefix = format!("/api/v1/organizations/{ORG}");
        let sent: Vec<String> = sent.iter().map(|read| format!("{prefix}{read}")).collect();
        assert_eq!(*reads.lock().unwrap(), sent, "{selector:?}");
        reads.lock().unwrap().clear();
    }
    let cli = <proofline_cli::Cli as clap::Parser>::try_parse_from([
        "proofline",
        "--base-url",
        &origin,
        "--org",
        ORG,
        "findings",
        "--review",
        "0190f3a0-0000-7000-8000-0000000000aa",
    ])
    .unwrap();
    assert_eq!(
        proofline_cli::run(cli, Some(SecretString::from(TOKEN)))
            .await
            .unwrap(),
        proofline_cli::Verdict::NotComplete
    );
    let remote = "git@github.com:Acme/Old.git";
    for selector in [["--pr", "9"], ["--head", DEPARTED_HEAD]] {
        assert_eq!(
            run(selector, "findings", remote).await.unwrap(),
            proofline_cli::Verdict::NotComplete
        );
    }
    assert!(run(["--pr", "9"], "review", remote).await.is_err());
    // A new review needs a connected repository, which acme/old no longer is.
    let refused = run(["--pr", "9"], "review", "Acme/Old")
        .await
        .unwrap_err()
        .to_string();
    assert!(
        refused.starts_with("Acme/Old is not a repository in organization"),
        "{refused}"
    );
}

const CI_REPOSITORY: &str = "0190f3a0-0000-7000-8000-0000000000f0";
const CI_REVIEW: &str = "0190f3a0-0000-7000-8000-0000000000f1";
const CI_HEAD: &str = "89abcdef0123456789abcdef0123456789abcdef";

#[derive(Debug, Clone, Copy)]
struct CiCodeFinding {
    only: bool,
    severity: Option<&'static str>,
    lifecycle_state: &'static str,
    risk_domain: &'static str,
    /// The head the CODE record names, `CI_HEAD` unless it is of another subject.
    head: &'static str,
    /// The CODE record's status, the assessment's unless set.
    status: Option<&'static str>,
}

/// A console that lists `kind` at `CI_HEAD` in `acme/app` and serves its detail
/// with `status` and an assessment in `assessment`. With `open`, the
/// ENV assessment lists one finding, WARNING when `open` counts no serious
/// finding and SERIOUS otherwise, and the review counts `open` as its open
/// and serious findings. As on the server, the counts hold both lanes under
/// their decisions: `[0, 0]` beside a listed finding means a person dismissed
/// it. It also accepts a review request for pull request 12, which answers
/// with `CI_REVIEW`. Every request path is recorded, so a test can tell that
/// nothing was requested.
async fn ci_console(
    kind: &'static str,
    status: StatusCode,
    assessment: &'static str,
    open: Option<[u64; 2]>,
    code: Option<CiCodeFinding>,
) -> (String, Arc<Mutex<Vec<String>>>) {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let findings = match open {
        None => json!([]),
        Some([open_findings, serious_findings]) => json!([{
            "id": "0190f3a0-0000-7000-8000-0000000000f3",
            "severity": if serious_findings == 0 && open_findings > 0 { "WARNING" } else { "SERIOUS" },
            "risk_domain": "data_integrity",
            "claim": "Orders are dropped on retry.",
            "impact": "orders are lost",
            "lifecycle_state": "NEW",
            "evidence_refs": [],
        }]),
    };
    let open_items = open.map(|[open_findings, serious_findings]| {
        json!({
            "open_findings": open_findings,
            "serious_findings": serious_findings,
            "accepted_risks": 0,
            "not_assessed": [],
        })
    });
    let app = Router::new()
        // The GitHub Actions runner's OIDC token endpoint and the exchange.
        .route(
            "/github/token",
            get(
                |headers: HeaderMap,
                 axum::extract::RawQuery(query): axum::extract::RawQuery| async move {
                    assert_eq!(headers[header::AUTHORIZATION], "Bearer runner-secret");
                    let host = headers[header::HOST].to_str().unwrap();
                    let audience = format!("http://{host}/ci");
                    assert!(
                        url::form_urlencoded::parse(query.unwrap().as_bytes())
                            .any(|(name, value)| name == "audience" && value == audience)
                    );
                    Json(json!({ "value": "signed-job-identity" }))
                },
            ),
        )
        .route(
            "/api/v1/ci/github-actions/credentials",
            post(
                |headers: HeaderMap, axum::extract::RawQuery(query): axum::extract::RawQuery| async move {
                assert_eq!(headers[header::AUTHORIZATION], "Bearer signed-job-identity");
                // A pull-request job names the head for the exchange to verify.
                assert_eq!(query, Some(format!("pull_request_head={CI_HEAD}")));
                Json(json!({
                    "organization_id": ORG,
                    "repository_id": CI_REPOSITORY,
                    "token": TOKEN,
                    "expires_at": "2026-10-01T01:00:00Z",
                }))
            }),
        )
        .route(
            &format!("/api/v1/organizations/{ORG}/repository-names"),
            get(|| async {
                Json(json!({ "repositories": [{ "id": CI_REPOSITORY, "full_name": "acme/app" }] }))
            }),
        )
        .route(
            &format!("/api/v1/organizations/{ORG}/reviews"),
            get(move || async move {
                Json(json!({
                    "items": [{
                        "id": CI_REVIEW,
                        "kind": kind,
                        "status": "COMPLETED",
                        "created_at": "2026-10-01T00:00:00Z",
                        "head_commit_sha": CI_HEAD,
                        "pull_request_number": 12,
                        "repository_id": CI_REPOSITORY,
                        "run_number": 1,
                    }],
                    "next_cursor": null,
                    "truncated": false,
                    "filters": { "repositories": [], "environments": [], "authors": [] },
                }))
            }),
        )
        .route(
            &format!(
                "/v2/orgs/{ORG}/repos/{CI_REPOSITORY}/pulls/12/reviews"
            ),
            post(|| async {
                Json(json!({
                    "review_id": CI_REVIEW,
                    "run_number": 1,
                    "existing": true,
                    "automatic_reviews_paused": false,
                }))
            }),
        )
        .route(
            &format!("/api/v1/organizations/{ORG}/reviews/{CI_REVIEW}"),
            get(move || {
                let (findings, open_items) = (findings.clone(), open_items.clone());
                async move {
                    if !status.is_success() {
                        return (
                            status,
                            Json(json!({ "title": "Unavailable", "status": status.as_u16() })),
                        )
                            .into_response();
                    }
                    let mut document = json!({
                        "id": CI_REVIEW,
                        "kind": "PULL_REQUEST",
                        "status": "COMPLETED",
                        "head_commit_sha": CI_HEAD,
                        "pull_request_number": 12,
                        "run_number": 1,
                        "assessment_count": 1,
                        "open_items": open_items,
                        "assessments": [{
                            "id": "0190f3a0-0000-7000-8000-0000000000f2",
                            "environment_display_name": "production",
                            "status": assessment,
                            "findings": findings,
                            "checks": { "receipt_recorded": true, "status": "READY", "families": [] },
                        }],
                    });
                    if let Some(code) = code {
                        let findings = code.severity.map_or_else(
                            || json!([]),
                            |severity| json!([{
                                "id": "0190f3a0-0000-7000-8000-0000000000f5",
                                "severity": severity,
                                "risk_domain": code.risk_domain,
                                "claim": "Orders are dropped on retry.",
                                "impact": "orders are lost",
                                "lifecycle_state": code.lifecycle_state,
                                "evidence_refs": [],
                            }]),
                        );
                        document["code_assessment"] = json!({
                            "id": "0190f3a0-0000-7000-8000-0000000000f4",
                            "status": code.status.unwrap_or(assessment),
                            "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
                            "head_commit_sha": code.head,
                            "findings": findings,
                        });
                        if code.only {
                            document["assessment_count"] = json!(0);
                            document["assessments"] = json!([]);
                        }
                    }
                    Json(document).into_response()
                }
            }),
        );
    let observed = Arc::clone(&requests);
    let app = app.layer(axum::middleware::from_fn(
        move |request: axum::extract::Request, next: axum::middleware::Next| {
            let observed = Arc::clone(&observed);
            async move {
                observed.lock().unwrap().push(format!(
                    "{} {}",
                    request.method(),
                    request.uri().path()
                ));
                next.run(request).await
            }
        },
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (origin, requests)
}

struct CiCase {
    listed: &'static str,
    status: StatusCode,
    assessment: &'static str,
    commit: Option<&'static str>,
    code: i32,
    /// `executionSuccessful` of the written SARIF, or `None` when none is written.
    sarif: Option<bool>,
    open: Option<[u64; 2]>,
    code_finding: Option<CiCodeFinding>,
}

#[tokio::test]
async fn ci_review_attaches_to_the_head_review_and_keeps_unknown_apart_in_its_exit_code() {
    let case = |listed, status, assessment, commit, code, sarif| CiCase {
        listed,
        status,
        assessment,
        commit,
        code,
        sarif,
        open: None,
        code_finding: None,
    };
    let mut cases = vec![
        case(
            "PULL_REQUEST",
            StatusCode::OK,
            "COMPLETED",
            None,
            0,
            Some(true),
        ),
        case(
            "PULL_REQUEST",
            StatusCode::OK,
            "INCOMPLETE",
            Some(CI_HEAD),
            2,
            Some(false),
        ),
        // A deployment review of the same commit is not the pull request's.
        case(
            "DEPLOYMENT",
            StatusCode::OK,
            "COMPLETED",
            Some(CI_HEAD),
            4,
            None,
        ),
        case(
            "PULL_REQUEST",
            StatusCode::INTERNAL_SERVER_ERROR,
            "COMPLETED",
            Some(CI_HEAD),
            4,
            None,
        ),
        case(
            "PULL_REQUEST",
            StatusCode::OK,
            "COMPLETED",
            Some("main"),
            1,
            None,
        ),
    ];
    let mut withheld = case(
        "PULL_REQUEST",
        StatusCode::OK,
        "COMPLETED",
        None,
        0,
        Some(false),
    );
    withheld.open = Some([1, 1]);
    withheld.code_finding = Some(CiCodeFinding {
        only: false,
        severity: Some("SERIOUS"),
        lifecycle_state: "NEW",
        risk_domain: "[withheld: environment value]",
        head: CI_HEAD,
        status: None,
    });
    cases.push(withheld);
    for CiCase {
        listed: kind,
        status,
        assessment,
        commit,
        code,
        sarif,
        open,
        code_finding,
    } in cases
    {
        let (origin, requests) = ci_console(kind, status, assessment, open, code_finding).await;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("proofline.sarif");
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
        command
            .args(["--base-url", &origin, "--org", ORG, "ci", "review"])
            .args(["--repo", "acme/app", "--timeout", "0", "--json", "--sarif"])
            .arg(&path)
            .env("PROOFLINE_TOKEN", TOKEN)
            .env("COMMIT_SHA", CI_HEAD)
            .env_remove("GITHUB_SHA")
            .env("PATH", "")
            .current_dir(directory.path())
            .kill_on_drop(true);
        if let Some(commit) = commit {
            command.args(["--commit", commit]);
        }
        let output = tokio::time::timeout(std::time::Duration::from_secs(15), command.output())
            .await
            .unwrap()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(code),
            "{kind} {status} {assessment}: {stderr}"
        );
        assert!(!stderr.contains(TOKEN));
        let requests = requests.lock().unwrap();
        assert!(
            requests.iter().all(|request| request.starts_with("GET ")),
            "{requests:?}"
        );
        if code == 1 {
            assert!(requests.is_empty(), "{requests:?}");
        }
        match sarif {
            Some(success) => {
                let document: Value =
                    serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
                assert_eq!(
                    document["runs"][0]["invocations"][0]["executionSuccessful"],
                    success
                );
                let result: Value = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(result["review"]["id"], CI_REVIEW);
                if code_finding.is_some() {
                    let run = &document["runs"][0];
                    let findings = run["results"].as_array().unwrap();
                    assert_eq!(findings.len(), 1);
                    assert_eq!(
                        findings[0]["properties"]["findingId"],
                        "0190f3a0-0000-7000-8000-0000000000f3"
                    );
                    assert!(
                        run["invocations"][0]["toolExecutionNotifications"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|notification| notification["properties"]["reasonCode"]
                                == "CODE_ASSESSMENT_UNAVAILABLE")
                    );
                    assert_eq!(
                        result["review"]["code_assessment"]["findings"][0]["risk_domain"],
                        "[withheld: environment value]"
                    );
                }
            }
            None => assert!(!path.exists()),
        }
    }
}

#[tokio::test]
async fn ci_review_on_a_pull_request_event_reviews_the_head_not_the_merge_commit() {
    let (origin, _) = ci_console("PULL_REQUEST", StatusCode::OK, "COMPLETED", None, None).await;
    // GitHub's merge commit, which no review has as its head.
    let merge = "0123456789abcdef0123456789abcdef01234567";
    let cases = [
        (json!({ "pull_request": { "head": { "sha": CI_HEAD } } }), 0),
        // Without the head the job names it; the merge commit is never used.
        (json!({ "pull_request": { "number": 7 } }), 1),
    ];
    for (payload, code) in cases {
        let directory = tempfile::tempdir().unwrap();
        let event = directory.path().join("event.json");
        std::fs::write(&event, payload.to_string()).unwrap();
        let output = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"))
                .args(["--base-url", &origin, "--org", ORG, "ci", "review"])
                .args(["--repo", "acme/app", "--timeout", "0"])
                .env("PROOFLINE_TOKEN", TOKEN)
                .env_remove("COMMIT_SHA")
                .env("GITHUB_SHA", merge)
                .env("GITHUB_EVENT_NAME", "pull_request")
                .env("GITHUB_EVENT_PATH", &event)
                .env("PATH", "")
                .current_dir(directory.path())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .unwrap()
        .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(code), "{payload}: {stderr}");
    }
}

/// A runner that issues the job's token, and a console whose credential
/// exchange answers `status`.
async fn failing_exchange(status: StatusCode) -> String {
    let app = Router::new()
        .route(
            "/github/token",
            get(|| async { Json(json!({ "value": "signed-job-identity" })) }),
        )
        .route(
            "/api/v1/ci/github-actions/credentials",
            post(move || async move {
                (
                    status,
                    Json(json!({ "title": "Exchange", "status": status.as_u16() })),
                )
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    origin
}

#[tokio::test]
async fn ci_review_in_github_actions_exchanges_the_jobs_oidc_token_for_its_credential() {
    let (console, requests) =
        ci_console("PULL_REQUEST", StatusCode::OK, "COMPLETED", None, None).await;
    // A refused exchange is the caller's error. One Proofline could not serve
    // is an outage, like any other request it fails.
    let cases = [
        (console, 0),
        (failing_exchange(StatusCode::NOT_FOUND).await, 1),
        (failing_exchange(StatusCode::SERVICE_UNAVAILABLE).await, 4),
    ];
    for (origin, code) in cases {
        let directory = tempfile::tempdir().unwrap();
        let output = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"))
                .args(["--base-url", &origin, "ci", "review", "--repo", "acme/app"])
                .args(["--timeout", "0", "--commit", CI_HEAD])
                .env_remove("PROOFLINE_TOKEN")
                .env_remove("PROOFLINE_ORGANIZATION_ID")
                .env(
                    "ACTIONS_ID_TOKEN_REQUEST_URL",
                    format!("{origin}/github/token?api-version=2.0"),
                )
                .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "runner-secret")
                .env("GITHUB_EVENT_NAME", "pull_request")
                .env("PATH", "")
                .current_dir(directory.path())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .unwrap()
        .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(code), "{stderr}");
        for secret in ["runner-secret", "signed-job-identity", TOKEN] {
            assert!(!stderr.contains(secret));
            assert!(!String::from_utf8_lossy(&output.stdout).contains(secret));
        }
    }
    let requests = requests.lock().unwrap();
    assert_eq!(
        requests.get(..2).unwrap(),
        [
            "GET /github/token",
            "POST /api/v1/ci/github-actions/credentials"
        ],
        "{requests:?}"
    );
}

#[tokio::test]
async fn ci_review_fail_on_exits_three_for_an_open_finding_of_a_complete_review() {
    let code = |only, severity, lifecycle_state| {
        Some(CiCodeFinding {
            only,
            severity,
            lifecycle_state,
            risk_domain: "logic",
            head: CI_HEAD,
            status: None,
        })
    };
    // An open SERIOUS CODE finding recorded for another head.
    let other_subject = |only| {
        Some(CiCodeFinding {
            only,
            severity: Some("SERIOUS"),
            lifecycle_state: "NEW",
            risk_domain: "logic",
            head: "fedcba9876543210fedcba9876543210fedcba98",
            status: None,
        })
    };
    // An open SERIOUS finding of a partial CODE assessment beside the
    // environment.
    let partial = Some(CiCodeFinding {
        only: false,
        severity: Some("SERIOUS"),
        lifecycle_state: "NEW",
        risk_domain: "logic",
        head: CI_HEAD,
        status: Some("INCOMPLETE"),
    });
    // The server's counts hold the findings of both lanes under their
    // decisions, so they alone decide the threshold. The exit codes are
    // without the flag, under `warning` and under `serious`.
    let cases = [
        // A person dismissed the finding, so nothing is open.
        (Some([0, 0]), "COMPLETED", None, [0, 0, 0]),
        (Some([1, 1]), "COMPLETED", None, [0, 3, 3]),
        (Some([1, 0]), "COMPLETED", None, [0, 3, 0]),
        // A threshold that cannot be measured is never a pass.
        (None, "COMPLETED", None, [0, 4, 4]),
        // A review that did not finish exits 2 whatever it found.
        (Some([1, 1]), "INCOMPLETE", None, [2, 2, 2]),
        // An open SERIOUS CODE finding, as the server counts it.
        (
            Some([1, 1]),
            "COMPLETED",
            code(true, Some("SERIOUS"), "NEW"),
            [0, 3, 3],
        ),
        // A person dismissed the CODE finding, so nothing is open although
        // its lifecycle is still NEW.
        (
            Some([0, 0]),
            "COMPLETED",
            code(true, Some("SERIOUS"), "NEW"),
            [0, 0, 0],
        ),
        (
            Some([1, 0]),
            "COMPLETED",
            code(true, Some("WARNING"), "NEW"),
            [0, 3, 0],
        ),
        (
            Some([0, 0]),
            "COMPLETED",
            code(true, None, "NEW"),
            [0, 0, 0],
        ),
        (
            Some([0, 0]),
            "COMPLETED",
            code(true, Some("SERIOUS"), "RESOLVED"),
            [0, 0, 0],
        ),
        (
            None,
            "COMPLETED",
            code(true, Some("SERIOUS"), "NEW"),
            [0, 4, 4],
        ),
        (
            Some([1, 1]),
            "INCOMPLETE",
            code(true, Some("SERIOUS"), "NEW"),
            [2, 2, 2],
        ),
        // The counts hold both lanes: the ENV and the CODE finding.
        (
            Some([2, 2]),
            "COMPLETED",
            code(false, Some("SERIOUS"), "NEW"),
            [0, 3, 3],
        ),
        // The complete environment completes the review beside a partial
        // CODE assessment, and the server counts the partial assessment's
        // open finding too, so it reaches both thresholds.
        (Some([2, 2]), "COMPLETED", partial, [0, 3, 3]),
        // A CODE record of another head does not complete a CODE-only review.
        // Beside a complete environment the review completes, and its counts
        // decide.
        (Some([1, 1]), "COMPLETED", other_subject(true), [2, 2, 2]),
        (Some([0, 0]), "COMPLETED", other_subject(false), [0, 0, 0]),
    ];
    for (open, assessment, code_finding, codes) in cases {
        // Exit 2 is the CLI's reading of an incomplete review.
        let outcome = if codes[0] == 2 {
            "INCOMPLETE"
        } else {
            "COMPLETED"
        };
        let (origin, _) = ci_console(
            "PULL_REQUEST",
            StatusCode::OK,
            assessment,
            open,
            code_finding,
        )
        .await;
        // `review --pr` measures a pull-request review as `ci review` does.
        let commands: [&[&str]; 2] = [
            &["ci", "review", "--repo", "acme/app", "--commit", CI_HEAD],
            &["review", "--repo", "acme/app", "--pr", "12"],
        ];
        for (command, (fail_on, code)) in commands.into_iter().flat_map(|command| {
            [None, Some("warning"), Some("serious")]
                .into_iter()
                .zip(codes)
                .map(move |case| (command, case))
        }) {
            let mut args = command.to_vec();
            args.extend(["--timeout", "0", "--json"]);
            if let Some(threshold) = fail_on {
                args.extend(["--fail-on", threshold]);
            }
            let output = cli(&origin, &args).await;
            let stderr = String::from_utf8_lossy(&output.stderr);
            let case = format!(
                "{} {open:?} {assessment} {fail_on:?} {code_finding:?}: {stderr}",
                command[0]
            );
            assert_eq!(output.status.code(), Some(code), "{case}");
            assert_eq!(
                stderr.contains("at or above the --fail-on severity"),
                code == 3,
                "{case}"
            );
            assert_eq!(stderr.contains("without `open_items`"), code == 4, "{case}");
            // The flag changes the exit code only: the result keeps its shape,
            // and `outcome` still reads completeness.
            let result: Value = serde_json::from_slice(&output.stdout).unwrap();
            let keys: BTreeSet<&str> = result
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            assert_eq!(
                keys,
                BTreeSet::from(["schema", "outcome", "review_url", "review"]),
                "{case}"
            );
            assert_eq!(result["schema"], "proofline.review-result.v1", "{case}");
            assert_eq!(result["outcome"], outcome, "{case}");
        }
    }
    // A threshold the CLI does not offer is a usage error, not an incomplete
    // review, and nothing is read.
    let (origin, requests) =
        ci_console("PULL_REQUEST", StatusCode::OK, "COMPLETED", None, None).await;
    let mut args = vec!["ci", "review", "--repo", "acme/app", "--commit", CI_HEAD];
    args.extend(["--fail-on", "critical"]);
    let output = cli(&origin, &args).await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("warning, serious"));
    assert!(requests.lock().unwrap().is_empty());
}

/// A console whose search page names `CI_REVIEW` as the pull-request review of
/// `CI_HEAD`, but whose `/reviews/{CI_REVIEW}` detail disagrees with that: the
/// body it serves names a different review id and a different head commit, as
/// a stale search index or a mixed-up cache response would. `confirm_ci_subject`
/// refuses that detail on every `ci review` path, before `ci_verdict` reads it,
/// and `sarif::validate_subject` refuses it again when `--sarif` is passed.
async fn mismatched_identity_console() -> String {
    let other_review = "0190f3a0-0000-7000-8000-0000000000e1";
    let other_head = "fedcba9876543210fedcba9876543210fedcba98";
    let app = Router::new()
        .route(
            &format!("/api/v1/organizations/{ORG}/repository-names"),
            get(|| async {
                Json(json!({ "repositories": [{ "id": CI_REPOSITORY, "full_name": "acme/app" }] }))
            }),
        )
        .route(
            &format!("/api/v1/organizations/{ORG}/reviews"),
            get(|| async {
                Json(json!({
                    "items": [{
                        "id": CI_REVIEW,
                        "kind": "PULL_REQUEST",
                        "status": "COMPLETED",
                        "created_at": "2026-10-01T00:00:00Z",
                        "head_commit_sha": CI_HEAD,
                        "pull_request_number": 12,
                        "repository_id": CI_REPOSITORY,
                        "run_number": 1,
                    }],
                    "next_cursor": null,
                    "truncated": false,
                    "filters": { "repositories": [], "environments": [], "authors": [] },
                }))
            }),
        )
        .route(
            &format!("/api/v1/organizations/{ORG}/reviews/{CI_REVIEW}"),
            get(move || async move {
                Json(json!({
                    "id": other_review,
                    "kind": "PULL_REQUEST",
                    "status": "COMPLETED",
                    "assessment_count": 1,
                    "assessments": [{
                        "id": "0190f3a0-0000-7000-8000-0000000000f2",
                        "environment_display_name": "production",
                        "status": "COMPLETED",
                        "findings": [],
                        "checks": { "receipt_recorded": true, "status": "READY", "families": [] },
                    }],
                    "open_items": { "open_findings": 0, "serious_findings": 0, "accepted_risks": 0, "not_assessed": [] },
                    "head_commit_sha": other_head,
                    "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
                    "pull_request_number": 99,
                    "repository_full_name": "acme/app",
                    "run_number": 1,
                }))
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    origin
}

#[tokio::test]
async fn ci_review_refuses_a_completed_review_whose_detail_names_another_review_and_head() {
    let origin = mismatched_identity_console().await;
    let args = [
        "ci",
        "review",
        "--repo",
        "acme/app",
        "--commit",
        CI_HEAD,
        "--timeout",
        "0",
        "--json",
    ];
    let output = cli(&origin, &args).await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    // The CLI asked about CI_HEAD and found CI_REVIEW for it, then fetched a
    // detail that names a different review id and a different head commit.
    // That is exactly the mismatch `sarif::validate_subject` already refuses
    // for `--sarif`; the plain and `--json` paths must refuse it too rather
    // than report success for a result that was never confirmed to be the
    // review, or the commit, under test.
    assert_ne!(
        output.status.code(),
        Some(0),
        "exited successfully for a detail naming a different review and head: {stderr}"
    );
    assert!(!stderr.contains(TOKEN));

    // With `--sarif` the same mismatch is refused before any SARIF is
    // written.
    let directory = tempfile::tempdir().unwrap();
    let sarif_path = directory.path().join("proofline.sarif");
    let mut sarif_args = args.to_vec();
    sarif_args.extend(["--sarif", sarif_path.to_str().unwrap()]);
    let sarif_output = cli_in(&origin, &sarif_args, directory.path()).await;
    let sarif_stderr = String::from_utf8_lossy(&sarif_output.stderr);
    assert_eq!(sarif_output.status.code(), Some(1), "{sarif_stderr}");
    assert!(
        sarif_stderr.contains("but the server returned review"),
        "{sarif_stderr}"
    );
    assert!(!sarif_path.exists());
}

/// A console whose search page names `CI_REVIEW` as the pull-request review
/// of `CI_HEAD` in `acme/app` (repository id `CI_REPOSITORY`), and whose
/// `/reviews/{CI_REVIEW}` detail reports `id`, `head`, `kind` and
/// `repository_id` exactly as given, with `status` and an otherwise clean
/// completed environment assessment. `repository_full_name` is always
/// `acme/app`: the repository check compares ids, not names, so the name
/// never needs to vary to exercise it. `mismatched_identity_console`
/// mismatches a review id and a head commit together; this isolates one
/// field at a time, so each check `confirm_ci_subject` makes is exercised on
/// its own, and lets a still-running status exercise the same checks
/// mid-poll.
async fn identity_console(
    id: &'static str,
    head: &'static str,
    kind: &'static str,
    repository_id: &'static str,
    status: &'static str,
) -> String {
    let app = Router::new()
        .route(
            &format!("/api/v1/organizations/{ORG}/repository-names"),
            get(|| async {
                Json(json!({ "repositories": [{ "id": CI_REPOSITORY, "full_name": "acme/app" }] }))
            }),
        )
        .route(
            &format!("/api/v1/organizations/{ORG}/reviews"),
            get(|| async {
                Json(json!({
                    "items": [{
                        "id": CI_REVIEW,
                        "kind": "PULL_REQUEST",
                        "status": "COMPLETED",
                        "created_at": "2026-10-01T00:00:00Z",
                        "head_commit_sha": CI_HEAD,
                        "pull_request_number": 12,
                        "repository_id": CI_REPOSITORY,
                        "run_number": 1,
                    }],
                    "next_cursor": null,
                    "truncated": false,
                    "filters": { "repositories": [], "environments": [], "authors": [] },
                }))
            }),
        )
        .route(
            &format!("/api/v1/organizations/{ORG}/reviews/{CI_REVIEW}"),
            get(move || async move {
                Json(json!({
                    "id": id,
                    "kind": kind,
                    "status": status,
                    "assessment_count": 1,
                    "assessments": [{
                        "id": "0190f3a0-0000-7000-8000-0000000000f2",
                        "environment_display_name": "production",
                        "status": "COMPLETED",
                        "findings": [],
                        "checks": { "receipt_recorded": true, "status": "READY", "families": [] },
                    }],
                    "open_items": { "open_findings": 0, "serious_findings": 0, "accepted_risks": 0, "not_assessed": [] },
                    "head_commit_sha": head,
                    "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
                    "pull_request_number": 12,
                    "repository_id": repository_id,
                    "repository_full_name": "acme/app",
                    "run_number": 1,
                }))
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    origin
}

const OTHER_REVIEW_ID: &str = "0190f3a0-0000-7000-8000-0000000000e1";
const OTHER_HEAD_COMMIT: &str = "fedcba9876543210fedcba9876543210fedcba98";
const OTHER_REPOSITORY_ID: &str = "0190f3a0-0000-7000-8000-0000000000f9";

#[tokio::test]
async fn ci_review_refuses_a_detail_that_mismatches_one_identity_field_at_a_time() {
    // Each case matches every identity field except the one named, so the
    // specific check that catches it is unambiguous.
    let cases = [
        (
            "head commit",
            CI_REVIEW,
            OTHER_HEAD_COMMIT,
            "PULL_REQUEST",
            CI_REPOSITORY,
        ),
        (
            "review id",
            OTHER_REVIEW_ID,
            CI_HEAD,
            "PULL_REQUEST",
            CI_REPOSITORY,
        ),
        ("kind", CI_REVIEW, CI_HEAD, "DEPLOYMENT", CI_REPOSITORY),
        (
            "repository",
            CI_REVIEW,
            CI_HEAD,
            "PULL_REQUEST",
            OTHER_REPOSITORY_ID,
        ),
    ];
    for (mismatched, id, head, kind, repository_id) in cases {
        let origin = identity_console(id, head, kind, repository_id, "COMPLETED").await;
        let output = cli(
            &origin,
            &[
                "ci",
                "review",
                "--repo",
                "acme/app",
                "--commit",
                CI_HEAD,
                "--timeout",
                "0",
                "--json",
            ],
        )
        .await;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_ne!(
            output.status.code(),
            Some(0),
            "a detail mismatched on {mismatched} alone was accepted: {stderr}"
        );
        assert!(!stderr.contains(TOKEN), "{mismatched}: {stderr}");
    }
}

/// Before `confirm_ci_subject`, `--sarif` refused a detail naming the wrong
/// review id (`sarif::validate_subject` already checked that), but not one
/// that kept the requested id while naming a different head commit: nothing
/// compared the SARIF-eligible head it validates against the commit CI was
/// actually asked about. This is consistent with the plain and `--json`
/// paths now, rather than a narrower guarantee.
#[tokio::test]
async fn ci_review_sarif_also_refuses_a_matching_id_with_a_mismatched_head_commit() {
    let origin = identity_console(
        CI_REVIEW,
        OTHER_HEAD_COMMIT,
        "PULL_REQUEST",
        CI_REPOSITORY,
        "COMPLETED",
    )
    .await;
    let directory = tempfile::tempdir().unwrap();
    let sarif_path = directory.path().join("proofline.sarif");
    let output = cli_in(
        &origin,
        &[
            "ci",
            "review",
            "--repo",
            "acme/app",
            "--commit",
            CI_HEAD,
            "--timeout",
            "0",
            "--json",
            "--sarif",
            sarif_path.to_str().unwrap(),
        ],
        directory.path(),
    )
    .await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(!stderr.contains(TOKEN));
    assert!(!sarif_path.exists());
}

/// A mismatched id must be refused as soon as it is read, whether or not the
/// review it names has finished: waiting out the timeout on a review that
/// was never the one requested would just delay the same wrong answer.
#[tokio::test]
async fn ci_review_refuses_a_mismatched_id_while_the_named_review_is_still_running() {
    let origin = identity_console(
        OTHER_REVIEW_ID,
        CI_HEAD,
        "PULL_REQUEST",
        CI_REPOSITORY,
        "RUNNING",
    )
    .await;
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        cli(
            &origin,
            &[
                "ci",
                "review",
                "--repo",
                "acme/app",
                "--commit",
                CI_HEAD,
                "--timeout",
                "1",
                "--json",
            ],
        ),
    )
    .await
    .expect("a mismatched id should be refused well before the one-minute timeout elapses");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_ne!(output.status.code(), Some(0), "{stderr}");
    assert!(!stderr.contains(TOKEN));
}

/// A GitHub rename (or an alias the console still resolves to the same
/// repository) changes `repository_full_name` but not the repository's id.
/// `confirm_ci_subject` compares the detail's `repository_id` against the id
/// `connected_repository` resolved for `--repo acme/app`, not the name, so a
/// detail that reports the repository's new name, `acme/renamed`, alongside
/// its unchanged id must still be accepted.
#[tokio::test]
async fn ci_review_accepts_a_review_whose_detail_names_the_repository_by_its_new_name() {
    let app = Router::new()
        .route(
            &format!("/api/v1/organizations/{ORG}/repository-names"),
            get(|| async {
                Json(json!({ "repositories": [{ "id": CI_REPOSITORY, "full_name": "acme/app" }] }))
            }),
        )
        .route(
            &format!("/api/v1/organizations/{ORG}/reviews"),
            get(|| async {
                Json(json!({
                    "items": [{
                        "id": CI_REVIEW,
                        "kind": "PULL_REQUEST",
                        "status": "COMPLETED",
                        "created_at": "2026-10-01T00:00:00Z",
                        "head_commit_sha": CI_HEAD,
                        "pull_request_number": 12,
                        "repository_id": CI_REPOSITORY,
                        "run_number": 1,
                    }],
                    "next_cursor": null,
                    "truncated": false,
                    "filters": { "repositories": [], "environments": [], "authors": [] },
                }))
            }),
        )
        .route(
            &format!("/api/v1/organizations/{ORG}/reviews/{CI_REVIEW}"),
            get(|| async {
                Json(json!({
                    "id": CI_REVIEW,
                    "kind": "PULL_REQUEST",
                    "status": "COMPLETED",
                    "assessment_count": 1,
                    "assessments": [{
                        "id": "0190f3a0-0000-7000-8000-0000000000f2",
                        "environment_display_name": "production",
                        "status": "COMPLETED",
                        "findings": [],
                        "checks": { "receipt_recorded": true, "status": "READY", "families": [] },
                    }],
                    "open_items": { "open_findings": 0, "serious_findings": 0, "accepted_risks": 0, "not_assessed": [] },
                    "head_commit_sha": CI_HEAD,
                    "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
                    "pull_request_number": 12,
                    "repository_id": CI_REPOSITORY,
                    "repository_full_name": "acme/renamed",
                    "run_number": 1,
                }))
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let output = cli(
        &origin,
        &[
            "ci",
            "review",
            "--repo",
            "acme/app",
            "--commit",
            CI_HEAD,
            "--timeout",
            "0",
            "--json",
        ],
    )
    .await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["outcome"], "COMPLETED");
    assert_eq!(result["review"]["repository_full_name"], "acme/renamed");
}

#[tokio::test]
async fn ci_review_annotations_put_open_findings_on_the_diff_as_escaped_workflow_commands() {
    let finding = |id: &str, severity: &str, lifecycle_state: &str, claim: &str, refs: Value| {
        json!({
            "id": id,
            "severity": severity,
            "risk_domain": "data_integrity",
            "claim": claim,
            "impact": "orders are lost",
            "lifecycle_state": lifecycle_state,
            "evidence_refs": refs,
        })
    };
    let reference = |commit: &str| {
        json!([{
            "kind": "repository_file",
            "label": "src/app.rs",
            "provenance_status": "VERIFIED_REPOSITORY_READ",
            "repository_path": "src/app.rs",
            "start_line": 3,
            "end_line": 5,
            "commit_sha": commit,
            "companion_repository": null,
        }])
    };
    let findings = json!([
        // Model text that tries to end its command and start another.
        finding(
            "0190f3a0-0000-7000-8000-0000000000a1",
            "SERIOUS",
            "NEW",
            "Retries drop 100% of orders, then\n::add-mask::secret",
            reference(CI_HEAD),
        ),
        // Cited at another commit, so it has no place on this diff.
        finding(
            "0190f3a0-0000-7000-8000-0000000000a2",
            "WARNING",
            "NEW",
            "Stale cache.",
            reference("fedcba9876543210fedcba9876543210fedcba98"),
        ),
        finding(
            "0190f3a0-0000-7000-8000-0000000000a3",
            "SERIOUS",
            "RESOLVED",
            "Already fixed.",
            json!([]),
        ),
    ]);
    let app = Router::new()
        .route(
            &format!("/api/v1/organizations/{ORG}/repository-names"),
            get(|| async {
                Json(json!({ "repositories": [{ "id": CI_REPOSITORY, "full_name": "acme/app" }] }))
            }),
        )
        .route(
            &format!("/api/v1/organizations/{ORG}/reviews"),
            get(|| async {
                Json(json!({
                    "items": [{
                        "id": CI_REVIEW,
                        "kind": "PULL_REQUEST",
                        "status": "COMPLETED",
                        "created_at": "2026-10-01T00:00:00Z",
                        "head_commit_sha": CI_HEAD,
                        "pull_request_number": 12,
                        "repository_id": CI_REPOSITORY,
                        "run_number": 1,
                    }],
                    "next_cursor": null,
                    "truncated": false,
                    "filters": { "repositories": [], "environments": [], "authors": [] },
                }))
            }),
        )
        .route(
            &format!("/api/v1/organizations/{ORG}/reviews/{CI_REVIEW}"),
            get(move || {
                let findings = findings.clone();
                async move {
                    Json(json!({
                        "id": CI_REVIEW,
                        "kind": "PULL_REQUEST",
                        "status": "COMPLETED",
                        "head_commit_sha": CI_HEAD,
                        "pull_request_number": 12,
                        "run_number": 1,
                        "assessment_count": 1,
                        "open_items": {
                            "open_findings": 2,
                            "serious_findings": 1,
                            "accepted_risks": 0,
                            "not_assessed": [],
                        },
                        "assessments": [{
                            "id": "0190f3a0-0000-7000-8000-0000000000f2",
                            "environment_display_name": "production",
                            "status": "COMPLETED",
                            "findings": findings,
                            "checks": { "receipt_recorded": true, "status": "READY", "families": [] },
                        }],
                    }))
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let mut args = vec!["ci", "review", "--repo", "acme/app", "--commit", CI_HEAD];
    args.extend(["--timeout", "0", "--json"]);
    let commands = |output: &std::process::Output| -> Vec<String> {
        String::from_utf8_lossy(&output.stderr)
            .lines()
            .filter(|line| line.starts_with("::"))
            .map(str::to_owned)
            .collect()
    };

    let plain = cli(&origin, &args).await;
    assert_eq!(plain.status.code(), Some(0));
    assert!(commands(&plain).is_empty(), "annotations are opt-in");

    args.push("--annotations");
    let annotated = cli(&origin, &args).await;
    assert_eq!(annotated.status.code(), Some(0));
    assert_eq!(
        commands(&annotated),
        [
            "::error file=src/app.rs,line=3,endLine=5,title=Proofline production%3A data_integrity::Retries drop 100%25 of orders, then%0A::add-mask::secret%0A%0Aorders are lost",
            "::warning title=Proofline production%3A data_integrity::Stale cache.%0A%0Aorders are lost",
        ]
    );
    // Annotations go to stderr, so the result on stdout keeps its shape.
    let result: Value = serde_json::from_slice(&annotated.stdout).unwrap();
    assert_eq!(result["outcome"], "COMPLETED");
}

#[tokio::test]
async fn native_tools_keep_tenant_paths_and_reruns_make_one_attempt() {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&requests);
    let app = Router::new().fallback(move |request: axum::extract::Request| {
        let seen = Arc::clone(&seen);
        async move {
            assert_eq!(
                request.headers()[header::AUTHORIZATION],
                format!("Bearer {TOKEN}")
            );
            let path = request.uri().path().to_owned();
            assert!(path.starts_with(&format!("/api/v1/organizations/{ORG}/")));
            seen.lock()
                .unwrap()
                .push((request.method().clone(), path.clone()));
            if path.ends_with("/rerun") {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    [(header::RETRY_AFTER, "0")],
                    Json(json!({"detail":"unavailable"})),
                )
                    .into_response();
            }
            if path.ends_with("/exports/reviews") {
                return (
                    [
                        ("content-type", "text/csv"),
                        ("x-proofline-export-version", "1"),
                        ("x-proofline-export-settled-until", "2026-10-25T00:00:00Z"),
                        ("x-proofline-export-next-cursor", "opaque-next"),
                    ],
                    "dataset_version,claim\r\n1,\"a,b\"\r\n",
                )
                    .into_response();
            }
            if path.contains("/exports/") {
                return (
                    [
                        ("content-type", "application/x-ndjson"),
                        ("x-proofline-export-version", "2"),
                        ("x-proofline-export-settled-until", "2026-10-25T00:00:00Z"),
                    ],
                    "{\"dataset_version\":2}\n",
                )
                    .into_response();
            }
            if path.ends_with("repository-names") {
                return Json(
                    json!({"repositories": [{"id": REPOSITORY, "full_name":"owner/repo"}]}),
                )
                .into_response();
            }
            Json(json!({"untrusted_text":"literal\u{001b}[2J", "items":[]})).into_response()
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let output = cli(&origin, &["fix-prompt", SELECTED_REVIEW]).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!output.stdout.contains(&27));
    let output = cli(&origin, &["rerun", SELECTED_REVIEW, "--no-wait"]).await;
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        requests
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, path)| path.ends_with("/rerun"))
            .count(),
        1
    );
    let output = cli(
        &origin,
        &[
            "export",
            "reviews",
            "--from",
            "2026-10-01T00:00:00Z",
            "--to",
            "2026-10-25T00:00:00Z",
            "--format",
            "csv",
        ],
    )
    .await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"dataset_version,claim\r\n1,\"a,b\"\r\n");
    assert!(String::from_utf8_lossy(&output.stderr).contains("next-cursor: opaque-next"));
    // Version 2 of the finding datasets is accepted; other datasets stay at 1.
    for (dataset, accepted) in [
        ("findings", true),
        ("finding_validations", true),
        ("spend", false),
    ] {
        let output = cli(
            &origin,
            &[
                "export",
                dataset,
                "--from",
                "2026-10-01T00:00:00Z",
                "--to",
                "2026-10-25T00:00:00Z",
                "--format",
                "ndjson",
            ],
        )
        .await;
        assert_eq!(output.status.success(), accepted, "{dataset}");
        if accepted {
            assert_eq!(output.stdout, b"{\"dataset_version\":2}\n", "{dataset}");
        }
    }
    server.abort();
}

/// The pull-request review routes take the repository's name without its
/// owner. The CLI takes `owner/name`, sends the name, and uses the runs only
/// when the response's filters confirm that full name, so another owner's
/// repository with the same name is never shown. Neither command reads the
/// organization's review list (#34229).
#[tokio::test]
async fn history_and_run_send_the_matched_name_without_its_owner() {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&requests);
    let prefix = format!("/api/v1/organizations/{ORG}");
    let app = Router::new().fallback(move |request: axum::extract::Request| {
        let seen = Arc::clone(&seen);
        let prefix = prefix.clone();
        async move {
            let path = request.uri().path().to_owned();
            seen.lock().unwrap().push(path.clone());
            if path == format!("{prefix}/review-repository-source") {
                assert_eq!(request.uri().query(), Some("provider=github&host=github.com&full_name=owner%2Frepo&history=true"));
                return Json(json!({"repository_id": REPOSITORY}));
            }
            if path.eq_ignore_ascii_case(&format!("{prefix}/reviews/pr/Repo/7")) {
                if let Some(query) = request.uri().query() {
                    assert_eq!(query, format!("repository={REPOSITORY}"));
                }
                return Json(json!({
                    "items": [{"id": SELECTED_REVIEW, "repository_id": REPOSITORY, "kind": "PULL_REQUEST", "status": "COMPLETED", "created_at": "2026-11-29", "pull_request_number": 7, "run_number": 2}],
                    "filters": {"repositories": [{"id": REPOSITORY, "name": "Owner/Repo"}]}, "truncated": false,
                }));
            }
            if path.eq_ignore_ascii_case(&format!("{prefix}/reviews/pr/Repo/7/runs/2")) || path == format!("{prefix}/reviews/{SELECTED_REVIEW}") {
                return Json(json!({"run_number": 2}));
            }
            Json(json!({}))
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let checkout = tempfile::tempdir().unwrap();
    for args in [
        ["init", "--quiet"].as_slice(),
        &["remote", "add", "origin", "git@github.com:owner/repo.git"],
    ] {
        let status = tokio::process::Command::new("git")
            .args(args)
            .current_dir(checkout.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .status()
            .await
            .unwrap();
        assert!(status.success());
    }
    let reads = |requests: &Mutex<Vec<String>>| {
        requests
            .lock()
            .unwrap()
            .drain(..)
            .filter(|path| path.contains("/reviews"))
            .collect::<Vec<_>>()
    };
    // The runs read carries the name as given; the run read, the name the
    // filters confirmed.
    let runs = format!("/api/v1/organizations/{ORG}/reviews/pr/repo/7");
    let run = format!("/api/v1/organizations/{ORG}/reviews/pr/Repo/7/runs/2");
    for (args, sent) in [
        (
            vec!["history", "--repo", "owner/repo", "--pr", "7"],
            vec![runs.clone()],
        ),
        (vec!["history", "--pr", "7"], vec![runs.clone()]),
        (vec!["history", "--pr", "7", "--json"], vec![runs.clone()]),
        (
            vec!["run", "--repo", "owner/repo", "--pr", "7", "--run", "2"],
            vec![runs.clone(), run.clone()],
        ),
        (
            vec![
                "run",
                "--repo",
                "owner/repo",
                "--pr",
                "7",
                "--run",
                "2",
                "--json",
            ],
            vec![runs.clone(), run.clone()],
        ),
        (
            vec!["run", "--pr", "7", "--run", "2"],
            vec![
                runs.clone(),
                format!("/api/v1/organizations/{ORG}/reviews/{SELECTED_REVIEW}"),
            ],
        ),
    ] {
        let output = cli_with_git(&origin, &args, checkout.path()).await;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{args:?}: {stderr}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("\"run_number\": 2"),
            "{args:?}"
        );
        assert_eq!(reads(&requests), sent, "{args:?}");
    }
    for args in [
        vec!["history", "--repo", "other/repo", "--pr", "7"],
        vec!["run", "--repo", "other/repo", "--pr", "7", "--run", "2"],
    ] {
        let output = cli(&origin, &args).await;
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("other/repo has no reviews"),
            "{args:?}"
        );
        assert!(output.stdout.is_empty(), "{args:?}");
        assert_eq!(reads(&requests), std::slice::from_ref(&runs), "{args:?}");
    }
    server.abort();
}

#[tokio::test]
async fn routing_off_a_terminal_and_with_json_prints_the_unchanged_document() {
    let routing = json!({"status": "SUPPORTED", "version": "v3",
        "plan": {"repository_id": REPOSITORY, "base_sha": "a", "head_sha": "b",
                 "change_digest_sha256": "c", "files": [], "assessments": [], "fallback_causes": []},
        "findings": []});
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&requests);
    let body = routing.clone();
    let app = Router::new().fallback(move |request: axum::extract::Request| {
        let seen = Arc::clone(&seen);
        let body = body.clone();
        async move {
            let path = request.uri().path().to_owned();
            seen.lock().unwrap().push(path.clone());
            if path.ends_with("/routing") {
                return Json(body);
            }
            Json(json!({}))
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let path = format!("/api/v1/organizations/{ORG}/reviews/{SELECTED_REVIEW}/routing");
    for args in [
        vec!["routing", SELECTED_REVIEW],
        vec!["routing", SELECTED_REVIEW, "--json"],
    ] {
        let output = cli(&origin, &args).await;
        assert!(output.status.success(), "{args:?}: {output:?}");
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap(),
            routing,
            "{args:?}"
        );
        let sent: Vec<String> = requests
            .lock()
            .unwrap()
            .drain(..)
            .filter(|sent| sent.contains("/reviews/"))
            .collect();
        assert_eq!(sent, std::slice::from_ref(&path), "{args:?}");
    }
    server.abort();
}

/// A review page with an audit beside an ordinary review.
fn reviews_page() -> Value {
    json!({
        "items": [
            {"id": SELECTED_REVIEW, "kind": "REVISION_SCAN", "audit_mode": "CODE_ONLY",
             "status": "COMPLETED", "finding_count": 0},
            {"id": REPOSITORY, "kind": "PULL_REQUEST", "audit_mode": null,
             "status": "COMPLETED", "finding_count": 0}
        ],
        "truncated": true,
        "next_cursor": "next"
    })
}

#[tokio::test]
async fn review_candidates_help_covers_both_providers_and_search() {
    for args in [
        &["reviews", "--help"][..],
        &["reviews", "candidates", "--help"],
    ] {
        let output = cli("http://127.0.0.1:1", args).await;
        assert!(output.status.success(), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        let help = text.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(help.contains("GitHub pull requests"), "{help}");
        assert!(help.contains("GitLab merge requests"), "{help}");
        if args.contains(&"candidates") {
            assert!(help.contains("up to 20"), "{help}");
            assert!(help.contains("--search"), "{help}");
            assert!(
                help.contains("title, path, author login or number"),
                "{help}"
            );
        }
    }
}

#[tokio::test]
async fn review_candidates_pipe_and_json_keep_the_document_and_only_read_once() {
    let page = json!({
        "items": [{
            "repository_id": REPOSITORY, "repository_full_name": "acme/ops/api",
            "pull_request_number": 12, "head_sha": "a".repeat(40),
            "title": "Retry\n\u{1b}[2J", "extra": true
        }],
        "truncated": true
    });
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&requests);
    let response = page.clone();
    let app = Router::new().fallback(move |request: axum::extract::Request| {
        seen.lock()
            .unwrap()
            .push(format!("{} {}", request.method(), request.uri()));
        std::future::ready(Json(response.clone()))
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let path = format!("GET /v2/orgs/{ORG}/first-review-candidates");
    for (args, expected) in [
        (&["reviews", "candidates"][..], path.clone()),
        (
            &[
                "reviews",
                "candidates",
                "--search",
                "ops/api & retry",
                "--json",
            ],
            format!("{path}?search=ops%2Fapi+%26+retry"),
        ),
    ] {
        let output = cli(&origin, args).await;
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            output.stdout,
            format!("{}\n", serde_json::to_string_pretty(&page).unwrap()).as_bytes()
        );
        assert_eq!(std::mem::take(&mut *requests.lock().unwrap()), [expected]);
    }
    server.abort();
}

#[tokio::test]
async fn reviews_resolves_a_full_repository_name_and_reads_the_bounded_page() {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&requests);
    let app = Router::new().fallback(move |request: axum::extract::Request| {
        let seen = Arc::clone(&seen);
        async move {
            assert_eq!(request.method(), axum::http::Method::GET);
            assert_eq!(request.headers()[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
            let uri = request.uri().to_string().trim_end_matches('?').to_owned();
            seen.lock().unwrap().push(uri.clone());
            if uri == format!("/api/v1/organizations/{ORG}/review-repository-source?full_name=Acme%2FWeb.Service") {
                return Json(json!({"repository_id": REPOSITORY})).into_response();
            }
            if uri.starts_with(&format!("/v2/orgs/{ORG}/repos/{REPOSITORY}/reviews")) {
                return Json(reviews_page()).into_response();
            }
            (
                StatusCode::NOT_FOUND,
                Json(json!({"type": "urn:proofline:api:v2:not_found", "title": "Not Found",
                    "status": 404, "detail": "repository not found"})),
            )
                .into_response()
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let resolve = format!(
        "/api/v1/organizations/{ORG}/review-repository-source?full_name=Acme%2FWeb.Service"
    );
    let reviews = format!("/v2/orgs/{ORG}/repos/{REPOSITORY}/reviews");
    let head = "c".repeat(40);
    for (filters, path) in [
        (vec![], reviews.clone()),
        (
            vec!["--pr", "7", "--head-sha", &head],
            format!("{reviews}?pull_request_number=7&head_sha={head}"),
        ),
    ] {
        let mut args = vec!["reviews", "--repo", "Acme/Web.Service"];
        args.extend(filters);
        let output = cli(&origin, &args).await;
        assert!(output.status.success(), "{args:?}: {output:?}");
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap(),
            reviews_page()
        );
        assert_eq!(
            std::mem::take(&mut *requests.lock().unwrap()),
            [resolve.clone(), path]
        );
    }

    let missing = cli(&origin, &["reviews", "--repo", "acme/missing"]).await;
    assert_eq!(missing.status.code(), Some(1), "{missing:?}");
    assert!(missing.stdout.is_empty());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("repository not found"));
    assert_eq!(
        std::mem::take(&mut *requests.lock().unwrap()),
        [format!(
            "/api/v1/organizations/{ORG}/review-repository-source?full_name=acme%2Fmissing"
        )]
    );

    let conflict = cli(
        &origin,
        &[
            "reviews",
            "--repo",
            "Acme/Web.Service",
            "--repository-id",
            REPOSITORY,
        ],
    )
    .await;
    assert_eq!(conflict.status.code(), Some(1), "{conflict:?}");
    let error = String::from_utf8_lossy(&conflict.stderr);
    assert!(
        error.contains("cannot be used with")
            && error.contains("--repo")
            && error.contains("--repository-id"),
        "{error}"
    );
    assert!(requests.lock().unwrap().is_empty());
    server.abort();
}

/// The continuation that page one of a pull request's history prints reads
/// page two through the same command, scoped to the named repository when
/// another owner's repository has the same name, without reading page one
/// again. The last page has no continuation.
#[tokio::test]
async fn history_reads_the_page_its_continuation_names() {
    const OTHER: &str = "6f2f3c55-7f4b-4b53-9d9e-3c6b2d7f0e11";
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&requests);
    let route = format!("/api/v1/organizations/{ORG}/reviews/pr/repo/7");
    let app = Router::new().fallback(move |request: axum::extract::Request| {
        let seen = Arc::clone(&seen);
        let route = route.clone();
        async move {
            let path = request.uri().path().to_owned();
            let query = request.uri().query().unwrap_or_default().to_owned();
            seen.lock().unwrap().push(format!("{path}?{query}"));
            assert_eq!(path, route);
            let filters = json!({"repositories": [
                {"id": REPOSITORY, "name": "owner/repo"},
                {"id": OTHER, "name": "other/repo"}
            ]});
            let run = |number: u64| json!({"id": SELECTED_REVIEW, "repository_id": REPOSITORY, "kind": "PULL_REQUEST", "status": "COMPLETED", "created_at": "2026-11-29", "pull_request_number": 7, "run_number": number});
            Json(if query.contains("cursor=page-2") {
                json!({"items": [run(1)], "filters": filters, "truncated": false, "next_cursor": null})
            } else {
                json!({"items": [run(2)], "filters": filters, "truncated": true, "next_cursor": "page-2"})
            })
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let first = cli(&origin, &["history", "--repo", "owner/repo", "--pr", "7"]).await;
    assert!(first.status.success(), "{first:?}");
    let page: Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(page["items"][0]["run_number"], 2);
    let cursor = page["next_cursor"].as_str().unwrap().to_owned();
    let page_one_reads = std::mem::take(&mut *requests.lock().unwrap());
    assert!(
        page_one_reads.iter().all(|read| !read.contains("cursor")),
        "{page_one_reads:?}"
    );

    let second = cli(
        &origin,
        &[
            "history",
            "--repo",
            "owner/repo",
            "--pr",
            "7",
            "--cursor",
            &cursor,
        ],
    )
    .await;
    assert!(second.status.success(), "{second:?}");
    let page: Value = serde_json::from_slice(&second.stdout).unwrap();
    assert_eq!(page["items"][0]["run_number"], 1);
    assert!(page["next_cursor"].is_null());
    let reads = requests.lock().unwrap().clone();
    assert!(
        reads.iter().all(|read| read.contains("cursor=page-2")),
        "{reads:?}"
    );
    assert!(
        reads
            .last()
            .unwrap()
            .contains(&format!("repository={REPOSITORY}")),
        "{reads:?}"
    );
    server.abort();
}

/// The CLI in `directory` with `git` on its path, for commands that read the
/// checkout's remote.
async fn cli_with_git(
    origin: &str,
    args: &[&str],
    directory: &std::path::Path,
) -> std::process::Output {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .args(["--base-url", origin, "--org", ORG])
        .env("PROOFLINE_TOKEN", TOKEN)
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/proofline-test-unavailable-bus",
        )
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .current_dir(directory);
    tokio::time::timeout(
        std::time::Duration::from_secs(15),
        command.args(args).kill_on_drop(true).output(),
    )
    .await
    .unwrap()
    .unwrap()
}

#[tokio::test]
async fn native_session_and_collection_keep_scope_cursor_and_single_start() {
    let starts = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&starts);
    let app = Router::new()
        .route(
            &format!("/api/v1/organizations/{ORG}/reviews"),
            get(|uri: axum::http::Uri| async move {
                assert!(uri.query().unwrap().contains("cursor=a%2Fb%2B"));
                Json(reviews_page())
            }),
        )
        .route(
            &format!("/api/v1/organizations/{ORG}/findings/{SELECTED_REVIEW}/agent-sessions"),
            post(move |headers: HeaderMap, Json(body): Json<Value>| {
                let observed = Arc::clone(&observed);
                async move {
                    assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
                    assert_eq!(
                        body,
                        json!({"connection_id": REPOSITORY, "prompt_digest":"confirmed-digest"})
                    );
                    observed.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(json!({"detail":"start uncertain; inspect vendor"})),
                    )
                }
            })
            .get(|headers: HeaderMap| async move {
                assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
                Json(json!([{"id": REPOSITORY, "status": "STARTING"}]))
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    // Piped output is the JSON page, with or without `--json`.
    for json in [false, true] {
        let mut args = vec!["reviews", "--cursor", "a/b+"];
        if json {
            args.push("--json");
        }
        let listed = cli(&origin, &args).await;
        assert!(
            listed.status.success(),
            "{}",
            String::from_utf8_lossy(&listed.stderr)
        );
        // An audit row keeps its `audit_mode` and zero `finding_count`.
        assert_eq!(
            serde_json::from_slice::<Value>(&listed.stdout).unwrap(),
            reviews_page()
        );
    }
    let started = cli(
        &origin,
        &[
            "session",
            "start",
            SELECTED_REVIEW,
            "--connection-id",
            REPOSITORY,
            "--prompt-digest",
            "confirmed-digest",
        ],
    )
    .await;
    assert!(!started.status.success());
    assert_eq!(starts.load(Ordering::SeqCst), 1);
    // The caller has no session ID; the finding's list shows whether the start was recorded.
    let listed = cli(&origin, &["session", "list", SELECTED_REVIEW]).await;
    assert!(
        listed.status.success(),
        "{}",
        String::from_utf8_lossy(&listed.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&listed.stdout).unwrap()[0]["id"],
        REPOSITORY
    );
    assert_eq!(starts.load(Ordering::SeqCst), 1);
    server.abort();
}

#[tokio::test]
async fn session_start_sends_the_previewed_credential_generation() {
    const GENERATION: &str = "0190f3a0-0000-7000-8000-000000000044";
    let app = Router::new().route(
        &format!("/api/v1/organizations/{ORG}/findings/{SELECTED_REVIEW}/agent-sessions"),
        post(|Json(body): Json<Value>| async move {
            assert_eq!(
                body,
                json!({
                    "connection_id": REPOSITORY,
                    "prompt_digest": "confirmed-digest",
                    "credential_generation": GENERATION,
                })
            );
            (
                StatusCode::CREATED,
                Json(json!({"id": REPOSITORY, "status": "REQUESTED"})),
            )
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let started = cli(
        &origin,
        &[
            "session",
            "start",
            SELECTED_REVIEW,
            "--connection-id",
            REPOSITORY,
            "--prompt-digest",
            "confirmed-digest",
            "--credential-generation",
            GENERATION,
        ],
    )
    .await;
    assert!(
        started.status.success(),
        "{}",
        String::from_utf8_lossy(&started.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&started.stdout).unwrap()["status"],
        "REQUESTED"
    );
    server.abort();
}

#[tokio::test]
async fn native_knowledge_negotiates_and_reports_a_tool_refusal() {
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&calls);
    let app = Router::new().route("/mcp", post(move |headers: HeaderMap, Json(body): Json<Value>| {
        let observed = Arc::clone(&observed);
        async move {
            assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
            match observed.fetch_add(1, Ordering::SeqCst) {
                0 => {
                    assert_eq!(body["method"], "initialize");
                    Json(json!({"jsonrpc":"2.0", "id":1, "result":{"protocolVersion":"2025-11-25"}})).into_response()
                }
                1 => {
                    assert_eq!(body["method"], "notifications/initialized");
                    StatusCode::ACCEPTED.into_response()
                }
                2 => {
                    assert_eq!(headers["mcp-protocol-version"], "2025-11-25");
                    assert_eq!(body["params"], json!({"name":"get_wiki_page", "arguments":{"organization_id":ORG, "repository":"owner/name", "page_key":"index", "commit":"a".repeat(40)}}));
                    Json(json!({"jsonrpc":"2.0", "id":2, "result":{"isError":true, "content":[{"type":"text", "text":"RESOURCE_NOT_FOUND"}]}})).into_response()
                }
                _ => panic!("tool call retried"),
            }
        }
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let output = cli(
        &origin,
        &[
            "wiki",
            "get",
            "index",
            "--repo",
            "owner/name",
            "--commit",
            &"a".repeat(40),
        ],
    )
    .await;
    assert!(!output.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap()["isError"],
        true
    );
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    server.abort();
}

#[tokio::test]
async fn setup_handoff_uses_customer_routes_without_a_token() {
    let org = "00000000-0000-4000-8000-000000000123";
    let scoped = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"))
        .env_remove("PROOFLINE_TOKEN")
        .args(["--org", org, "setup", "--print"])
        .output()
        .await
        .unwrap();
    assert!(scoped.status.success());
    assert_eq!(
        String::from_utf8(scoped.stdout).unwrap().trim(),
        format!("https://proofline.sh/orgs/by-id/{org}/setup")
    );
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"))
        .env_remove("PROOFLINE_TOKEN")
        .args(["setup", "--print", "--organization", "example-org"])
        .output()
        .await
        .unwrap();
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        "https://proofline.sh/orgs/github/example-org/setup"
    );
    let custom_origin = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"))
        .env_remove("PROOFLINE_TOKEN")
        .args([
            "--base-url",
            "https://proofline.enterprise.example",
            "--org",
            org,
            "setup",
            "--print",
        ])
        .output()
        .await
        .unwrap();
    assert!(custom_origin.status.success());
    assert_eq!(
        String::from_utf8(custom_origin.stdout).unwrap().trim(),
        format!("https://proofline.enterprise.example/orgs/by-id/{org}/setup")
    );
}

#[cfg(target_os = "linux")]
#[test]
fn setup_prints_the_address_when_headless_or_the_browser_fails() {
    use std::os::unix::fs::PermissionsExt as _;

    let home = tempfile::tempdir().unwrap();
    let browser = home.path().join("lynx");
    std::fs::write(&browser, "#!/bin/sh\n: > opened-address\nexit 1\n").unwrap();
    std::fs::set_permissions(&browser, std::fs::Permissions::from_mode(0o700)).unwrap();

    for headless in [true, false] {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
        command
            .args(["--base-url", "https://proofline.example", "setup"])
            .env_clear()
            .env("HOME", home.path())
            .env("PATH", "")
            .env("XDG_DATA_DIRS", home.path())
            .env("PROOFLINE_NO_UPDATE_CHECK", "1")
            .env("PROOFLINE_TEST_CONTAINER_ROOT", home.path())
            .env("BROWSER", &browser)
            .current_dir(home.path());
        if headless {
            command.env("SSH_CONNECTION", "remote");
        } else {
            command.env("DISPLAY", ":1");
        }
        let output = command.output().unwrap();
        assert_eq!(output.stdout, b"https://proofline.example/orgs\n");
        assert!(
            output.status.success(),
            "headless={headless}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(home.path().join("opened-address").exists(), !headless);
    }
}

#[tokio::test]
async fn fix_commands_preserve_context_and_never_retry_verification() {
    let calls = Arc::new(Mutex::new(Vec::<Value>::new()));
    let observed = Arc::clone(&calls);
    let app = Router::new().route("/mcp", post(move |headers: HeaderMap, Json(body): Json<Value>| {
        let observed = Arc::clone(&observed);
        async move {
            assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
            if body["method"] == "initialize" {
                return Json(json!({"jsonrpc":"2.0", "id":1, "result":{"protocolVersion":"2025-11-25"}})).into_response();
            }
            if body["method"] == "notifications/initialized" {
                return StatusCode::ACCEPTED.into_response();
            }
            observed.lock().unwrap().push(body["params"].clone());
            if body["params"]["name"] == "request_reverification" {
                return (StatusCode::SERVICE_UNAVAILABLE, [(header::RETRY_AFTER, "0")], "private failure").into_response();
            }
            Json(json!({"jsonrpc":"2.0", "id":2, "result":{"content":[], "structuredContent":{"status":"UNAVAILABLE", "items":null}}})).into_response()
        }
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    for args in [
        vec!["fix", "list", "--repo", "owner/name", "--pr", "7"],
        vec!["fix", "context", SELECTED_REVIEW],
        vec!["fix", "status", SELECTED_REVIEW],
    ] {
        let output = cli(&origin, &args).await;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["structuredContent"]["status"], "UNAVAILABLE");
        assert!(result["structuredContent"]["items"].is_null());
    }
    let sha = "a".repeat(40);
    let output = cli(
        &origin,
        &[
            "fix",
            "verify",
            "--review",
            SELECTED_REVIEW,
            "--findings",
            SELECTED_REVIEW,
            "--commit",
            &sha,
            "--note",
            "fixed code",
        ],
    )
    .await;
    assert!(!output.status.success());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("private failure"));
    assert_eq!(
        *calls.lock().unwrap(),
        vec![
            json!({"name":"list_open_findings", "arguments":{"organization_id":ORG, "repository":"owner/name", "pull_request_number":7}}),
            json!({"name":"get_fix_context", "arguments":{"organization_id":ORG, "finding_id":SELECTED_REVIEW}}),
            json!({"name":"get_reverification", "arguments":{"organization_id":ORG, "request_id":SELECTED_REVIEW}}),
            json!({"name":"request_reverification", "arguments":{"organization_id":ORG, "review_id":SELECTED_REVIEW, "finding_ids":[SELECTED_REVIEW], "commit_sha":sha, "note":"fixed code"}}),
        ]
    );
    let output = cli(
        &origin,
        &[
            "fix",
            "verify",
            "--review",
            SELECTED_REVIEW,
            "--findings",
            SELECTED_REVIEW,
            "--commit",
            "main",
        ],
    )
    .await;
    assert!(!output.status.success());
    assert_eq!(calls.lock().unwrap().len(), 4);
    server.abort();
}

// Configuration uses opaque hosted results: sensitivity, scope and tenant rules
// must continue to come from the server, even as its operation catalog grows.
struct ConfigServer {
    origin: String,
    calls: Arc<Mutex<Vec<Value>>>,
    frames: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl ConfigServer {
    async fn start(result: Value) -> Self {
        Self::with_routes(result, Router::new()).await
    }

    async fn with_routes(result: Value, routes: Router) -> Self {
        Self::with_token(result, routes, TOKEN).await
    }

    async fn with_token(result: Value, routes: Router, token: &'static str) -> Self {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let frames = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&calls);
        let observed_frames = Arc::clone(&frames);
        let app = routes.route(
            "/mcp",
            post(move |headers: HeaderMap, Json(body): Json<Value>| {
                let calls = Arc::clone(&observed);
                let frames = Arc::clone(&observed_frames);
                let result = result.clone();
                async move {
                    assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {token}"));
                    assert_eq!(body["jsonrpc"], "2.0");
                    frames.fetch_add(1, Ordering::SeqCst);
                    match body["method"].as_str().unwrap() {
                        "initialize" => {
                            assert_eq!(body["params"]["protocolVersion"], "2025-11-25");
                            Json(json!({"jsonrpc":"2.0", "id":body["id"],
                                "result":{"protocolVersion":"2025-11-25"}}))
                            .into_response()
                        }
                        "notifications/initialized" => StatusCode::ACCEPTED.into_response(),
                        "tools/call" => {
                            assert_eq!(headers["mcp-protocol-version"], "2025-11-25");
                            calls.lock().unwrap().push(body["params"].clone());
                            Json(json!({"jsonrpc":"2.0", "id":body["id"], "result":result}))
                                .into_response()
                        }
                        method => panic!("unexpected MCP method: {method}"),
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            origin,
            calls,
            frames,
            task,
        }
    }

    fn requests(&self) -> Vec<Value> {
        self.calls.lock().unwrap().clone()
    }
}

impl Drop for ConfigServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn configuration_result(data: Value) -> Value {
    let body = json!({"ok":true, "data":data});
    json!({"isError":false, "structuredContent":body,
        "content":[{"type":"text", "text":body.to_string()}],
        "_meta":{"untrustedContentHint":true}})
}

fn status_routes() -> Router {
    Router::new()
        .route(
            &format!("/api/v1/organizations/{ORG}/reviews"),
            get(|| async {
                Json(json!({
                    "items": [], "next_cursor": null, "truncated": false,
                    "filters": { "repositories": [] },
                }))
            }),
        )
        .route(
            &format!("/api/v1/organizations/{ORG}/agent-delegation"),
            get(|| async { Json(json!({"scopes":["setup:write"], "state":"ACTIVE"})) }),
        )
}

#[tokio::test]
async fn setup_status_prints_each_scoped_gap_or_the_empty_set_and_preserves_json() {
    // The server's sentence names the status field where the address belongs.
    const ACCESS_LOST: &str = "The Proofline GitHub App can no longer read this repository, \
        which an environment reads, and a GitHub organization owner adds it again in the \
        installation settings at github_repository_access_url.";
    const ACCESS_URL: &str = "https://github.com/organizations/acme/settings/installations/42";
    let gaps = json!([
        {"code":"GITHUB_APP_NOT_INSTALLED", "scope":{"kind":"organization"},
         "sentence":"Install the GitHub App.", "command":"proofline setup --print"},
        {"code":"CODE_REVIEWS_OFF",
         "scope":{"kind":"repository","repository_id":REPOSITORY,"full_name":"acme/web"},
         "sentence":"Enable code reviews.", "command":"proofline config get --repo OWNER/REPO"},
        {"code":"REPOSITORY_ACCESS_LOST",
         "scope":{"kind":"repository","repository_id":REPOSITORY,"full_name":"acme/web"},
         "sentence":ACCESS_LOST, "command":"proofline setup status --json"},
        {"code":"REPOSITORY_DISABLED",
         "scope":{"kind":"repository","repository_id":REPOSITORY,"full_name":"acme/web;extra\u{1b}[2J"},
         "sentence":"Check repository settings.", "command":"proofline config get --repo OWNER/REPO"}
    ]);
    let expected_gaps = format!(
        "Organization  Install the GitHub App.  proofline setup --print\n\
         acme/web  Enable code reviews.  proofline --org {ORG} config get --repo acme/web\n\
         acme/web  {}  proofline --org {ORG} setup status --json\n\
         acme/web;extra\u{fffd}[2J  Check repository settings.  proofline --org {ORG} config get --repo OWNER/REPO\n",
        ACCESS_LOST.replace("github_repository_access_url", ACCESS_URL)
    );
    for (gaps, expected) in [
        (gaps, expected_gaps.as_str()),
        (json!([]), "Setup has no gaps.\n"),
    ] {
        let result = configuration_result(json!({
            "gaps":gaps, "blockers":[], "revision":7, "github_repository_access_url":ACCESS_URL
        }));
        let server = ConfigServer::with_routes(result.clone(), status_routes()).await;
        let output = cli(&server.origin, &["status"]).await;
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{output:?}");
        assert!(
            stdout.contains("server: accepted the token for reviews"),
            "{stdout}"
        );
        assert!(
            stdout.contains("setup delegation: active for setup:write"),
            "{stdout}"
        );
        assert!(stdout.ends_with(&on(&server.origin, expected)), "{stdout}");
        assert_eq!(
            server.requests(),
            [json!({"name":"get_setup_status", "arguments":{"organization_id":ORG}})]
        );

        let output = cli(&server.origin, &["setup", "status"]).await;
        assert!(output.status.success());
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            on(&server.origin, expected)
        );
        let output = cli(&server.origin, &["setup", "status", "--json"]).await;
        assert!(output.status.success());
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap(),
            result
        );
    }

    // Older servers omit gaps entirely. Keep their status available during rollout.
    let old = configuration_result(json!({"revision":6, "blockers":[]}));
    let server = ConfigServer::start(old.clone()).await;
    let output = cli(&server.origin, &["setup", "status"]).await;
    assert!(output.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        old
    );
}

#[tokio::test]
async fn setup_gaps_keep_the_explicit_organization_in_copied_commands() {
    let result = configuration_result(json!({
        "organizations": [{"organization_id": OTHER_ORG}, {"organization_id": ORG}],
        "gaps": [
            {"scope":{"kind":"organization"}, "sentence":"Restore GitHub App access.",
             "command":"proofline setup status --json"},
            {"scope":{"kind":"repository","full_name":"acme/web"}, "sentence":"Enable code reviews.",
             "command":"proofline config get --repo OWNER/REPO"}
        ],
        "blockers": []
    }));
    let server = ConfigServer::with_routes(result.clone(), status_routes()).await;
    // `copied` runs a printed command as is, so it reaches the test service
    // only through the `--base-url` the command names.
    let copied = |args: &[&str]| {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
        command
            .args(args)
            .env_remove("PROOFLINE_BASE_URL")
            .env("PROOFLINE_TOKEN", TOKEN)
            .env_remove("PROOFLINE_ORGANIZATION_ID")
            .env("PROOFLINE_NO_UPDATE_CHECK", "1")
            .env("PATH", "")
            .kill_on_drop(true);
        async move {
            tokio::time::timeout(std::time::Duration::from_secs(15), command.output())
                .await
                .unwrap()
                .unwrap()
        }
    };
    let without_org = copied(&["--base-url", &server.origin, "setup", "status"]).await;
    assert!(!without_org.status.success());
    assert!(
        String::from_utf8_lossy(&without_org.stderr)
            .contains("does not name a single organization")
    );
    let output = copied(&[
        "--base-url",
        &server.origin,
        "--org",
        ORG,
        "setup",
        "status",
    ])
    .await;
    assert!(output.status.success(), "{output:?}");
    let setup = String::from_utf8(output.stdout).unwrap();
    let output = copied(&["--base-url", &server.origin, "--org", ORG, "status"]).await;
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).ends_with(&setup));
    for (line, expected) in setup.lines().zip([
        format!("proofline --org {ORG} setup status --json"),
        format!("proofline --org {ORG} config get --repo acme/web"),
    ]) {
        let (_, command) = line.rsplit_once("  ").unwrap();
        assert_eq!(command, on(&server.origin, &expected));
        let args = command
            .strip_prefix(&format!("{} ", program_word()))
            .unwrap()
            .split_ascii_whitespace()
            .collect::<Vec<_>>();
        let output = copied(&args).await;
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap(),
            result
        );
    }
    let read = json!({"name":"get_setup_status", "arguments":{"organization_id":ORG}});
    assert_eq!(
        server.requests(),
        [
            json!({"name":"list_organizations", "arguments":{}}),
            read.clone(),
            read.clone(),
            read,
            json!({"name":"get_configuration", "arguments":{"organization_id":ORG,"repository":"acme/web"}})
        ]
    );
}

/// A root bundle given only with `--ca-cert` reaches each copied setup repair
/// as its absolute path, so the copy keeps the read's trust when it runs from
/// another directory, such as a repository checkout. The same file selected by
/// `PROOFLINE_CA_CERT` stays in the environment instead.
#[cfg(unix)]
#[tokio::test]
async fn setup_repairs_carry_an_explicit_ca_bundle_to_another_directory() {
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

    let result = configuration_result(json!({
        "gaps": [{"scope":{"kind":"organization"}, "sentence":"Restore GitHub App access.",
                  "command":"proofline setup status --json"}],
        "blockers": []
    }));
    let server = ConfigServer::with_routes(result.clone(), status_routes()).await;
    let program = program_word();
    let expected = format!(
        "{program} --base-url {} --org {ORG} --ca-cert {quoted} setup status --json",
        server.origin
    );
    let run = |args: &[&str], directory: &std::path::Path, ca_cert: Option<&str>| {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
        command
            .args(["--base-url", &server.origin, "--org", ORG])
            .args(args)
            .env("PROOFLINE_TOKEN", TOKEN)
            .env_remove("PROOFLINE_ORGANIZATION_ID")
            .env_remove("PROOFLINE_CA_CERT")
            .env("PROOFLINE_NO_UPDATE_CHECK", "1")
            .env("PATH", "")
            .current_dir(directory)
            .kill_on_drop(true);
        if let Some(ca_cert) = ca_cert {
            command.env("PROOFLINE_CA_CERT", ca_cert);
        }
        async move {
            tokio::time::timeout(std::time::Duration::from_secs(15), command.output())
                .await
                .unwrap()
                .unwrap()
        }
    };
    for view in [&["setup", "status"][..], &["status"]] {
        let output = run(&[&["--ca-cert", relative][..], view].concat(), &read, None).await;
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        let line = stdout.lines().last().unwrap();
        let (_, command) = line.rsplit_once("  ").unwrap();
        assert_eq!(command, expected, "{view:?}");

        // The copy runs as printed from the checkout, where PATH is empty and
        // the relative CA path names nothing.
        let mut shell = tokio::process::Command::new("/bin/sh");
        shell
            .args(["-c", command])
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
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap(),
            result
        );

        // Without a bundle, or with the inherited one, the command names none.
        let inherited = run(view, &read, Some(relative)).await;
        assert!(inherited.status.success(), "{inherited:?}");
        let without = run(view, &read, None).await;
        assert!(without.status.success(), "{without:?}");
        let bare = expected.replace(&format!(" --ca-cert {quoted}"), "");
        for output in [inherited, without] {
            let stdout = String::from_utf8(output.stdout).unwrap();
            assert!(!stdout.contains("--ca-cert"), "{stdout}");
            assert!(stdout.ends_with(&format!("  {bare}\n")), "{stdout}");
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn setup_and_status_copied_commands_follow_the_running_cli_across_path_and_spaces() {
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

    let result = configuration_result(json!({
        "gaps": [{"scope":{"kind":"organization"}, "sentence":"Restore GitHub App access.",
                  "command":"proofline setup status --json"}],
        "blockers": []
    }));
    let server = ConfigServer::with_routes(result.clone(), status_routes()).await;
    let run = |path: &OsStr, args: &[&str]| {
        let mut command = tokio::process::Command::new(&binary);
        command
            .args([
                "--base-url",
                &server.origin,
                "--org",
                ORG,
                "--ca-cert",
                bundle.to_str().unwrap(),
            ])
            .args(args)
            .env("PATH", path)
            .env("PROOFLINE_TOKEN", TOKEN)
            .env_remove("PROOFLINE_ORGANIZATION_ID")
            .env_remove("PROOFLINE_CA_CERT")
            .env("PROOFLINE_NO_UPDATE_CHECK", "1")
            .current_dir(&root)
            .kill_on_drop(true);
        async move {
            tokio::time::timeout(std::time::Duration::from_secs(15), async move {
                // During the fallback copy, a sibling test can fork and inherit
                // the write descriptor. Linux returns ETXTBSY until that child execs.
                let mut retries = 0;
                loop {
                    match command.output().await {
                        Ok(output) => return output,
                        Err(err)
                            if err.kind() == std::io::ErrorKind::ExecutableFileBusy
                                && retries < 20 =>
                        {
                            retries += 1;
                            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                        }
                        Err(err) => panic!("failed to run copied proofline binary: {err}"),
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
        let expected = format!(
            "{expected_program} --base-url {} --org {ORG} --ca-cert {quoted_bundle} setup status --json",
            server.origin
        );

        for view in [&["setup", "status"][..], &["status"]] {
            let output = run(path, view).await;
            assert!(output.status.success(), "{output:?}");
            let stdout = String::from_utf8(output.stdout).unwrap();
            let line = stdout.lines().last().unwrap();
            let (_, command) = line.rsplit_once("  ").unwrap();
            assert_eq!(command, expected, "{view:?}");

            // Execute the printed command in a shell with the same PATH to
            // confirm it reaches the intended executable, never the shadow.
            let mut shell = tokio::process::Command::new("/bin/sh");
            shell
                .args(["-c", command])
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
            assert!(copied.status.success(), "{copied:?}");
            assert_eq!(
                serde_json::from_slice::<Value>(&copied.stdout).unwrap(),
                result
            );
        }

        // JSON outputs remain unchanged regardless of PATH.
        let setup_json = run(path, &["setup", "status", "--json"]).await;
        assert!(setup_json.status.success(), "{setup_json:?}");
        assert_eq!(
            serde_json::from_slice::<Value>(&setup_json.stdout).unwrap(),
            result
        );
        let status_json = run(path, &["status", "--json"]).await;
        assert!(status_json.status.success(), "{status_json:?}");
        let status_body: Value = serde_json::from_slice(&status_json.stdout).unwrap();
        assert_eq!(
            status_body["setup"]["gaps"],
            result["structuredContent"]["data"]["gaps"]
        );
    }
}

/// Hosted MCP settings reads and change applications name the running
/// executable, selected service, organization and explicit CA in each
/// recovery: the setup sign-in when none is stored, after a refused grant and
/// for a missing setup scope. A shadowing `proofline` on `PATH` is never named.
#[cfg(unix)]
#[tokio::test]
async fn config_mcp_recovery_keeps_deployment_executable_and_ca() {
    use std::os::unix::fs::PermissionsExt as _;

    const CONNECTION: &str = "0190f3a0-0000-7000-8000-000000000044";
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
    let ca_dir = root.join("corp certs");
    std::fs::create_dir_all(&ca_dir).unwrap();
    let ca_path = ca_dir.join("it's root.pem");
    std::fs::copy(
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ca-cert.pem"),
        &ca_path,
    )
    .unwrap();
    let quoted_ca = format!("'{}'", ca_path.display().to_string().replace('\'', r"'\''"));
    let program = format!("'{}'", binary.display());
    let init = |origin: &str| {
        format!("{program} --base-url {origin} --org {ORG} --ca-cert {quoted_ca} init")
    };
    let run = |origin: String, args: &'static [&'static str], token: bool| {
        let mut command = tokio::process::Command::new(&binary);
        command
            .args(["--base-url", &origin, "--org", ORG])
            .arg("--ca-cert")
            .arg(&ca_path)
            .args(args)
            .env("HOME", &root)
            .env("XDG_CONFIG_HOME", &root)
            .env_remove("PROOFLINE_ORGANIZATION_ID")
            .env_remove("PROOFLINE_CA_CERT")
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                "unix:path=/proofline-test-unavailable-bus",
            )
            .env("PROOFLINE_NO_UPDATE_CHECK", "1")
            .env("PATH", &shadow_bin)
            .current_dir(&root)
            .kill_on_drop(true);
        if token {
            command.env("PROOFLINE_TOKEN", TOKEN);
        } else {
            command.env_remove("PROOFLINE_TOKEN");
        }
        async move {
            tokio::time::timeout(std::time::Duration::from_secs(15), command.output())
                .await
                .unwrap()
                .unwrap()
        }
    };
    let commands: [&'static [&'static str]; 3] = [
        &["config", "get"],
        &[
            "config",
            "get",
            "--gcp-installer",
            CONNECTION,
            "--namespace",
            "payments",
        ],
        &["config", "apply", SELECTED_REVIEW],
    ];
    let checked = |stderr: &str| {
        assert_eq!(stderr.matches("--org ").count(), 1, "{stderr}");
        assert_eq!(stderr.matches("--ca-cert ").count(), 1, "{stderr}");
        assert!(!stderr.contains(TOKEN), "{stderr}");
        assert!(!stderr.contains("BEGIN CERTIFICATE"), "{stderr}");
        assert!(!stderr.contains("`proofline "), "{stderr}");
    };

    let server = ConfigServer::start(configuration_result(json!({}))).await;
    let body = json!({"ok":false,"error":{"code":"NOT_AUTHORIZED",
        "message":"This agent's sign-in lacks the setup:write permission.","retryable":false}});
    let not_authorized = json!({"isError":true,"structuredContent":body,
        "content":[{"type":"text","text":body.to_string()}]});
    let refusal = ConfigServer::start(not_authorized.clone()).await;
    let app = Router::new().route("/mcp", post(|| async { StatusCode::UNAUTHORIZED }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let refused = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    for args in commands {
        // No stored sign-in: no MCP call, and the setup sign-in for this service.
        let output = run(server.origin.clone(), args, false).await;
        assert_eq!(output.status.code(), Some(1), "{args:?} {output:?}");
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.ends_with(&format!("\nhint: run `{}`\n", init(&server.origin))),
            "{args:?} {stderr}"
        );
        checked(&stderr);
        assert_eq!(server.frames.load(Ordering::SeqCst), 0);

        // A refused grant stops after the one request it made.
        let output = run(refused.clone(), args, true).await;
        assert_eq!(output.status.code(), Some(1), "{args:?} {output:?}");
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.ends_with(&format!(
                "\nhint: run `{}` to sign in again\n",
                init(&refused)
            )),
            "{args:?} {stderr}"
        );
        checked(&stderr);

        // A missing setup scope keeps the tool refusal and sends nothing more.
        let before = refusal.requests().len();
        let output = run(refusal.origin.clone(), args, true).await;
        assert_eq!(output.status.code(), Some(1), "{args:?} {output:?}");
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap(),
            not_authorized
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(&format!(
                "If a required scope is missing, run `{}`.\n",
                init(&refusal.origin)
            )),
            "{args:?} {stderr}"
        );
        checked(&stderr);
        assert_eq!(refusal.requests().len(), before + 1);
    }
    task.abort();
}

/// `ask`, `wiki` and `architecture` call MCP tools. A missing, expired or
/// other-organization MCP sign-in beside a stored API sign-in names
/// `login --mcp` with the running executable, selected service, organization
/// and explicit CA. Nothing is sent, and a shadowing `proofline` on `PATH` is
/// never named.
#[cfg(unix)]
#[tokio::test]
async fn knowledge_mcp_sign_in_hint_keeps_deployment_executable_and_ca() {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    const OTHER: &str = "0190f3a0-0000-7000-8000-000000000002";
    const MCP_TOKEN: &str = "mcp-token-SYNTHETIC";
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
    let ca_dir = root.join("corp certs");
    std::fs::create_dir_all(&ca_dir).unwrap();
    let ca_path = ca_dir.join("it's root.pem");
    std::fs::copy(
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ca-cert.pem"),
        &ca_path,
    )
    .unwrap();
    let quoted_ca = format!("'{}'", ca_path.display().to_string().replace('\'', r"'\''"));
    let server = ConfigServer::start(configuration_result(json!({}))).await;
    let origin = server.origin.clone();
    let login = format!(
        "`'{}' --base-url {origin} --ca-cert {quoted_ca} login --mcp --org {ORG}`",
        binary.display()
    );
    let config = root.join("proofline");
    std::fs::create_dir_all(&config).unwrap();
    let later = device::now() + 3600;
    let record = |token: &str, org: &str, expires_at: u64| json!({"token":token, "organization_id":org, "scope":null, "expires_at":expires_at});

    for (mcp, reason) in [
        (None, "no MCP sign-in"),
        (Some(record(MCP_TOKEN, ORG, 1)), "expired"),
        (Some(record(MCP_TOKEN, OTHER, later)), "is for organization"),
    ] {
        let mut stored = json!({format!("{origin}#clerk-api"): record(TOKEN, ORG, later)});
        if let Some(mcp) = mcp {
            stored[format!("{origin}#clerk-mcp")] = mcp;
        }
        let _ = std::fs::remove_file(config.join("credentials.json"));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(config.join("credentials.json"))
            .unwrap();
        std::io::Write::write_all(&mut file, stored.to_string().as_bytes()).unwrap();
        drop(file);

        for args in [
            &["wiki", "list", "--repo", "owner/name"][..],
            &["wiki", "get", "index", "--repo", "owner/name"],
            &["architecture", REPOSITORY],
            &["ask", "--repo", "owner/name", "Where is auth?"],
        ] {
            let output = tokio::time::timeout(
                std::time::Duration::from_secs(15),
                tokio::process::Command::new(&binary)
                    .args(["--base-url", &origin, "--org", ORG])
                    .arg("--ca-cert")
                    .arg(&ca_path)
                    .args(args)
                    .env("HOME", &root)
                    .env("XDG_CONFIG_HOME", &root)
                    .env_remove("PROOFLINE_TOKEN")
                    .env_remove("PROOFLINE_ORGANIZATION_ID")
                    .env_remove("PROOFLINE_CA_CERT")
                    .env(
                        "DBUS_SESSION_BUS_ADDRESS",
                        "unix:path=/proofline-test-unavailable-bus",
                    )
                    .env("PROOFLINE_NO_UPDATE_CHECK", "1")
                    .env("PATH", &shadow_bin)
                    .current_dir(&root)
                    .kill_on_drop(true)
                    .output(),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(output.status.code(), Some(1), "{args:?} {output:?}");
            assert!(output.stdout.is_empty(), "{args:?}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                stderr.contains(reason) && stderr.contains(&login),
                "{args:?} {stderr}"
            );
            assert_eq!(stderr.matches("--org ").count(), 1, "{stderr}");
            assert_eq!(stderr.matches("--ca-cert ").count(), 1, "{stderr}");
            for secret in [TOKEN, MCP_TOKEN, "BEGIN CERTIFICATE"] {
                assert!(!stderr.contains(secret), "{stderr}");
            }
            assert_eq!(server.frames.load(Ordering::SeqCst), 0, "{args:?}");
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn setup_status_recovery_keeps_deployment_executable_and_ca() {
    let home = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(home.path()).unwrap();
    let ca_dir = root.join("corp certs");
    std::fs::create_dir_all(&ca_dir).unwrap();
    let ca_path = ca_dir.join("it's root.pem");
    std::fs::copy(
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ca-cert.pem"),
        &ca_path,
    )
    .unwrap();
    let quoted_ca = format!("'{}'", ca_path.display().to_string().replace('\'', r"'\''"));
    let program = std::fs::canonicalize(env!("CARGO_BIN_EXE_proofline"))
        .unwrap()
        .display()
        .to_string();

    // Missing credentials: no MCP call, setup init hint keeps deployment, org and CA.
    let server = ConfigServer::start(configuration_result(json!({"gaps": []}))).await;
    let expected_init = format!(
        "{program} --base-url {} --org {ORG} --ca-cert {quoted_ca} init",
        server.origin
    );
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"))
            .args(["--base-url", &server.origin, "--org", ORG])
            .arg("--ca-cert")
            .arg(&ca_path)
            .args(["setup", "status"])
            .env("HOME", &root)
            .env("XDG_CONFIG_HOME", &root)
            .env_remove("PROOFLINE_TOKEN")
            .env_remove("PROOFLINE_ORGANIZATION_ID")
            .env_remove("PROOFLINE_CA_CERT")
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                "unix:path=/proofline-test-unavailable-bus",
            )
            .env("PROOFLINE_NO_UPDATE_CHECK", "1")
            .env("PATH", "")
            .current_dir(&root)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&format!("hint: run `{expected_init}`\n")),
        "{stderr}"
    );
    assert_eq!(server.frames.load(Ordering::SeqCst), 0);

    // Refused read: HTTP 401 keeps the same target in the sign-in-again hint.
    let app = Router::new().route("/mcp", post(|| async { StatusCode::UNAUTHORIZED }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let refused_origin = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let refused_init =
        format!("{program} --base-url {refused_origin} --org {ORG} --ca-cert {quoted_ca} init");
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"))
            .args(["--base-url", &refused_origin, "--org", ORG])
            .arg("--ca-cert")
            .arg(&ca_path)
            .args(["setup", "status"])
            .env("PROOFLINE_TOKEN", TOKEN)
            .env_remove("PROOFLINE_ORGANIZATION_ID")
            .env_remove("PROOFLINE_CA_CERT")
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                "unix:path=/proofline-test-unavailable-bus",
            )
            .env("PROOFLINE_NO_UPDATE_CHECK", "1")
            .env("PATH", "")
            .current_dir(&root)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    task.abort();
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&format!("hint: run `{refused_init}` to sign in again\n")),
        "{stderr}"
    );
    assert_eq!(stderr.matches("--org ").count(), 1, "{stderr}");
    assert!(!stderr.contains(TOKEN), "{stderr}");
}

// #65075: an empty gap list beside a recorded first review reads as that
// review, with the setup prompt's precedence: completion, then a running review
// or retry, then the latest stopped attempt and the command that opens it.
#[tokio::test]
async fn setup_status_reports_the_recorded_first_review_ahead_of_its_gaps() {
    const REVIEW: &str = "0f9c7a4e-4c1e-4b5e-9a57-1f2d3c4b5a69";
    let running = json!({
        "code":"FIRST_REVIEW_RUNNING", "lane":"REVIEW", "owner":"PROOFLINE",
        "subject":{"kind":"ORGANIZATION","id":ORG},
        "detail":"Proofline is reviewing a pull request.\nIt takes a few minutes.",
    });
    let gap = json!({
        "code":"CODE_REVIEWS_OFF", "scope":{"kind":"repository","full_name":"acme/web"},
        "sentence":"Enable code reviews.", "command":"proofline config get --repo OWNER/REPO",
    });
    let gap_line = format!(
        "acme/web  Enable code reviews.  proofline --org {ORG} config get --repo acme/web\n"
    );
    let stopped = |outcome: &str| json!({"review_id":REVIEW, "outcome":outcome, "ended_at":"2026-12-08T10:00:00Z"});
    let open = format!("proofline --org {ORG} findings --review {REVIEW}");
    let next = "It reviews the next pull request in a repository the GitHub App can read.";
    let running_line = "First review  Proofline is reviewing a pull request. It takes a few minutes.  \
                        Read setup status again once the review finishes.\n";
    let failed_line = format!(
        "First review {REVIEW}  Proofline could not finish reviewing the first pull request. {next}  {open}\n"
    );
    let without_promise = format!(
        "First review {REVIEW}  Proofline could not finish reviewing the first pull request.  {open}\n"
    );
    let completed_line = "First pull request review complete.\n";
    let cases = [
        // A retry runs after an incomplete attempt: the running review wins.
        (
            json!({"gaps":[], "blockers":[running.clone()], "stopped_first_review":null,
                "first_pull_request_review_complete":false}),
            running_line.to_owned(),
        ),
        (
            json!({"gaps":[], "blockers":[running.clone()], "stopped_first_review":stopped("INCOMPLETE"),
                "first_pull_request_review_complete":false}),
            running_line.to_owned(),
        ),
        (
            json!({"gaps":[], "blockers":[], "stopped_first_review":stopped("FAILED"),
                "first_pull_request_review_complete":false, "code_review":"ON"}),
            failed_line.clone(),
        ),
        // #72920: with code review off, or a server that omits the policy, the
        // stopped review keeps its command but promises no next review.
        (
            json!({"gaps":[], "blockers":[], "stopped_first_review":stopped("FAILED"),
                "first_pull_request_review_complete":false, "code_review":"OFF"}),
            without_promise.clone(),
        ),
        (
            json!({"gaps":[], "blockers":[], "stopped_first_review":stopped("FAILED"),
                "first_pull_request_review_complete":false}),
            without_promise.clone(),
        ),
        (
            json!({"gaps":[], "blockers":[], "stopped_first_review":stopped("INCOMPLETE"),
                "first_pull_request_review_complete":false, "deployments_only_reviews":true}),
            format!(
                "First review {REVIEW}  Proofline reviewed the first pull request but could not finish.  {open}\n"
            ),
        ),
        (
            // #72058: a gap or a repository import stands before the next
            // review, so the stopped review promises none.
            json!({"gaps":[gap.clone()], "blockers":[], "stopped_first_review":stopped("FAILED"),
                "first_pull_request_review_complete":false, "code_review":"ON"}),
            format!("{without_promise}{gap_line}"),
        ),
        (
            json!({"gaps":[], "blockers":[{"code":"GITHUB_IMPORT_FAILED",
                "detail":"The import failed."}], "stopped_first_review":stopped("FAILED"),
                "first_pull_request_review_complete":false, "code_review":"ON"}),
            format!("{without_promise}GitHub repository import failed: The import failed.\n"),
        ),
        (
            json!({"gaps":[], "blockers":[], "stopped_first_review":null,
                "first_pull_request_review_complete":true}),
            completed_line.to_owned(),
        ),
        // A recorded completion takes precedence over stale first-review activity.
        (
            json!({"gaps":[], "blockers":[running], "stopped_first_review":stopped("FAILED"),
                "first_pull_request_review_complete":true}),
            completed_line.to_owned(),
        ),
        (
            json!({"gaps":[gap], "blockers":[{"code":"GITHUB_IMPORT_RUNNING",
                "detail":"The import from GitHub is still running."}],
                "first_pull_request_review_complete":true}),
            format!(
                "{completed_line}GitHub repository import is running: The import from GitHub is still running.\n\
                 Read setup status again once the import finishes.\n{gap_line}"
            ),
        ),
        (
            json!({"gaps":[], "blockers":[], "first_pull_request_review_complete":false}),
            "Setup has no gaps.\n".to_owned(),
        ),
        (
            json!({"gaps":[], "blockers":[]}),
            "Setup has no gaps.\n".to_owned(),
        ),
    ];
    for (data, expected) in cases {
        let result = configuration_result(data);
        let server = ConfigServer::with_routes(result.clone(), status_routes()).await;
        let output = cli(&server.origin, &["setup", "status"]).await;
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            on(&server.origin, &expected)
        );
        // #72058: plain status ends with the same lines from its one read.
        let output = cli(&server.origin, &["status"]).await;
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.ends_with(&format!(
                "setup delegation: active for setup:write\n{}",
                on(&server.origin, &expected)
            )),
            "{stdout}"
        );
        assert_eq!(server.requests().len(), 2);
        let output = cli(&server.origin, &["status", "--json"]).await;
        assert!(output.status.success(), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            report["setup"]["gaps"],
            result["structuredContent"]["data"]["gaps"]
        );
        let output = cli(&server.origin, &["setup", "status", "--json"]).await;
        assert!(output.status.success());
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap(),
            result
        );
    }
}

// #82589: when only a recently closed pull request can take the first review,
// both status commands name the organization's First review step in the
// browser in place of "Setup has no gaps.", and JSON stays the server's.
#[tokio::test]
async fn status_names_the_browser_step_for_a_closed_first_review() {
    let page = format!("https://console.enterprise.example/orgs/by-id/{ORG}/setup?step=review");
    let handoff = format!(
        "First review  No open pull request can take the first review. The First review step \
         in the browser shows a recently closed one and asks you to confirm its review.  {page}\n"
    );
    let closed = |extra: Value| {
        let mut data = json!({"gaps":[], "blockers":[], "first_pull_request_review_complete":false,
            "first_review_closed_only":true,
            "console_url":"https://console.enterprise.example/orgs/github/acme"});
        for (key, value) in extra.as_object().unwrap() {
            data[key] = value.clone();
        }
        data
    };
    let cases = [
        (closed(json!({})), handoff.clone()),
        (
            closed(json!({"console_url":"http://console.enterprise.example"})),
            "Setup has no gaps.\n".to_owned(),
        ),
        (
            closed(json!({"console_url":null})),
            "Setup has no gaps.\n".to_owned(),
        ),
        (
            closed(json!({"first_review_closed_only":false})),
            "Setup has no gaps.\n".to_owned(),
        ),
        (
            closed(json!({"blockers":[{"code":"GITHUB_IMPORT_RUNNING",
                "detail":"The import is running."}]})),
            "GitHub repository import is running: The import is running.\n\
             Read setup status again once the import finishes.\n"
                .to_owned(),
        ),
        (
            closed(json!({"first_pull_request_review_complete":true})),
            "First pull request review complete.\n".to_owned(),
        ),
    ];
    for (data, expected) in cases {
        let result = configuration_result(data);
        let server = ConfigServer::with_routes(result.clone(), status_routes()).await;
        let output = cli(&server.origin, &["setup", "status"]).await;
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            on(&server.origin, &expected)
        );
        let output = cli(&server.origin, &["status"]).await;
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.ends_with(&format!(
                "setup delegation: active for setup:write\n{}",
                on(&server.origin, &expected)
            )),
            "{stdout}"
        );
        let output = cli(&server.origin, &["setup", "status", "--json"]).await;
        assert!(output.status.success());
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap(),
            result
        );
    }
}

// #64369: a member's App request waits on a GitHub organization owner. The
// status keeps the missing-App gap, so text status names the owner's step
// in its place rather than another `proofline init`.
#[tokio::test]
async fn setup_status_names_the_owner_approval_in_place_of_a_pending_app_install() {
    let missing = json!({
        "code":"GITHUB_APP_NOT_INSTALLED", "scope":{"kind":"organization"},
        "sentence":"Install the GitHub App.", "command":"proofline init",
    });
    let other = json!({
        "code":"CODE_REVIEWS_OFF", "scope":{"kind":"repository","full_name":"acme/web"},
        "sentence":"Enable code reviews.", "command":"proofline config get --repo OWNER/REPO",
    });
    let request = "https://github.com/organizations/acme/settings/installations/requests";
    let pending = json!({
        "code":"GITHUB_APPROVAL_PENDING", "lane":"GITHUB", "owner":"CUSTOMER",
        "subject":{"kind":"ORGANIZATION","id":ORG},
        "detail":"An approval request is out.",
        "action":{"label":"Review the request", "external_url":request},
    });
    let mut unlinked = pending.clone();
    unlinked["action"] = Value::Null;
    let owner = "Organization  A GitHub organization owner must approve the existing GitHub App request. \
                 Installing it again does not replace that approval.";
    let other_line = format!(
        "acme/web  Enable code reviews.  proofline --org {ORG} config get --repo acme/web\n"
    );
    for (blockers, expected) in [
        (
            json!([pending]),
            format!("{owner}  {request}\n{other_line}"),
        ),
        (
            json!([unlinked]),
            format!(
                "{owner}  Ask a GitHub organization owner to approve the request on GitHub.\n{other_line}"
            ),
        ),
        // A genuinely missing App, with no request out, keeps its install command.
        (
            json!([]),
            format!(
                "Organization  Install the GitHub App.  proofline --org {ORG} init\n{other_line}"
            ),
        ),
    ] {
        let result = configuration_result(json!({
            "gaps":[missing.clone(), other.clone()], "blockers":blockers, "revision":7,
        }));
        let server = ConfigServer::with_routes(result.clone(), status_routes()).await;
        let expected = on(&server.origin, &expected);
        let output = cli(&server.origin, &["setup", "status"]).await;
        assert!(output.status.success(), "{output:?}");
        assert_eq!(String::from_utf8_lossy(&output.stdout), expected);

        // Piped status prints the same gap lines after the delegation.
        let output = cli(&server.origin, &["status"]).await;
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.ends_with(&format!(
                "setup delegation: active for setup:write\n{expected}"
            )),
            "{stdout}"
        );

        let output = cli(&server.origin, &["setup", "status", "--json"]).await;
        assert!(output.status.success());
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap(),
            result
        );
    }
}

#[tokio::test]
async fn setup_and_plain_status_report_the_github_import_instead_of_an_empty_gap_list() {
    let running = json!({
        "code":"GITHUB_IMPORT_RUNNING", "lane":"REPOSITORIES", "owner":"SYSTEM",
        "subject":{"kind":"ORGANIZATION","id":ORG},
        "detail":"The import from GitHub\nis still running.", "expected_within_seconds":60,
    });
    let mut failed = running.clone();
    failed["code"] = json!("GITHUB_IMPORT_FAILED");
    failed["owner"] = json!("PROOFLINE_OPERATOR");
    failed["detail"] = json!("The import failed. It retries on the next GitHub event.");
    let mut recoverable = failed.clone();
    recoverable["action"] = json!({
        "label":"Install the GitHub App\u{1b}[2J",
        "external_url":"https://github.com/apps/proofline/installations/new",
    });
    let gap = json!({
        "code":"NO_REPOSITORY_ACCESS", "scope":{"kind":"organization"},
        "sentence":"The GitHub App reaches no repository.", "command":"proofline setup status --json",
    });
    let gap_line = format!(
        "Organization  The GitHub App reaches no repository.  proofline --org {ORG} setup status --json\n"
    );
    for (blockers, gaps, expected) in [
        (
            json!([running]),
            json!([]),
            "GitHub repository import is running: The import from GitHub is still running.\n\
             Read setup status again once the import finishes.\n"
                .to_owned(),
        ),
        (
            json!([failed]),
            json!([]),
            "GitHub repository import failed: The import failed. It retries on the next GitHub event.\n"
                .to_owned(),
        ),
        (
            json!([recoverable]),
            json!([gap]),
            format!(
                "GitHub repository import failed: The import failed. It retries on the next GitHub event.\n\
                 Action  Install the GitHub App\u{FFFD}[2J  https://github.com/apps/proofline/installations/new\n\
                 {gap_line}"
            ),
        ),
        // A later read without the import blocker reports its actual gaps.
        (json!([]), json!([gap]), gap_line),
    ] {
        let result = configuration_result(json!({"gaps":gaps, "blockers":blockers, "revision":7}));
        let server = ConfigServer::with_routes(result.clone(), status_routes()).await;
        let output = cli(&server.origin, &["setup", "status"]).await;
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(stdout, on(&server.origin, &expected));
        assert!(!stdout.contains("no gaps"), "{stdout}");
        let read = json!({"name":"get_setup_status", "arguments":{"organization_id":ORG}});
        assert_eq!(server.requests(), std::slice::from_ref(&read));

        // Plain status prints the same lines after its credential diagnostics.
        let output = cli(&server.origin, &["status"]).await;
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("setup delegation: active for setup:write\n"),
            "{stdout}"
        );
        assert!(
            stdout.ends_with(&on(&server.origin, &expected)),
            "{stdout}"
        );
        assert!(!stdout.contains("no gaps"), "{stdout}");
        assert_eq!(server.requests(), [read.clone(), read]);

        let output = cli(&server.origin, &["setup", "status", "--json"]).await;
        assert!(output.status.success());
        assert_eq!(serde_json::from_slice::<Value>(&output.stdout).unwrap(), result);
    }
}

#[tokio::test]
async fn status_json_reports_the_account_server_and_setup_gaps() {
    let gaps = json!([
        {"code":"GITHUB_APP_NOT_INSTALLED", "scope":{"kind":"organization"},
         "sentence":"Install the GitHub App.", "command":"proofline init"}
    ]);
    let result = configuration_result(json!({"gaps":gaps, "blockers":[], "revision":7}));
    let server = ConfigServer::with_routes(result, status_routes()).await;
    let output = cli(&server.origin, &["status", "--json"]).await;
    assert!(output.status.success(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report,
        json!({
            "signed_in": true,
            "console": server.origin,
            "organization": {"id": ORG, "name": null},
            "credential": {"source": "environment", "kind": "proofline"},
            "scopes": null,
            "expires_at": null,
            "expired": false,
            "server": {
                "probe": "reviews", "reachable": true, "accepted": true,
                "http_status": null, "error": null,
            },
            "setup": {
                "delegation": {"state": "active", "scopes": ["setup:write"]},
                "delegation_error": null,
                "gaps": gaps,
                "blockers": [],
                "gaps_error": null,
            },
        })
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains(TOKEN));
}

#[cfg(unix)]
#[tokio::test]
async fn signed_out_status_keeps_the_pipe_empty_and_answers_json() {
    let directory = tempfile::tempdir().unwrap();
    for (args, json) in [(&["status"][..], false), (&["status", "--json"][..], true)] {
        let output = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"))
                .args(["--base-url", "https://signed-out.example"])
                .args(args)
                .env_remove("PROOFLINE_TOKEN")
                .env_remove("PROOFLINE_ORGANIZATION_ID")
                .env("XDG_CONFIG_HOME", directory.path())
                .env(
                    "DBUS_SESSION_BUS_ADDRESS",
                    "unix:path=/proofline-test-unavailable-bus",
                )
                .env("PROOFLINE_NO_UPDATE_CHECK", "1")
                .current_dir(directory.path())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        if json {
            assert!(output.stderr.is_empty(), "{output:?}");
            assert_eq!(
                serde_json::from_slice::<Value>(&output.stdout).unwrap(),
                json!({"signed_in": false, "console": "https://signed-out.example"})
            );
        } else {
            // A script reading the pipe still gets nothing, and the error says why.
            assert!(output.stdout.is_empty(), "{output:?}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                stderr.contains("not signed in to https://signed-out.example"),
                "{stderr}"
            );
        }
    }
}

#[tokio::test]
async fn status_distinguishes_unavailable_setup_gaps_from_an_empty_set() {
    for result in [
        configuration_result(json!({"blockers":[]})),
        configuration_result(json!({"gaps":{}})),
        json!({"isError":true, "structuredContent":{
            "ok":false, "error":{"code":"NOT_AUTHORIZED"}, "data":{"gaps":[]}
        }}),
    ] {
        let server = ConfigServer::with_routes(result, status_routes()).await;
        let output = cli(&server.origin, &["status"]).await;
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{output:?}");
        assert!(
            stdout.contains("server: accepted the token for reviews"),
            "{stdout}"
        );
        assert!(stdout.contains("setup gaps: unavailable"), "{stdout}");
        assert!(!stdout.contains("Setup has no gaps"), "{stdout}");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn status_keeps_review_and_scan_only_sign_ins_out_of_setup() {
    let paths = Arc::new(Mutex::new(Vec::new()));
    let observed = Arc::clone(&paths);
    let routes = status_routes()
        .route(
            &format!("/api/v1/organizations/{ORG}/scan-repository-names"),
            get(|| async { Json(json!({"repositories":[]})) }),
        )
        .route_layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let observed = Arc::clone(&observed);
                async move {
                    observed
                        .lock()
                        .unwrap()
                        .push(request.uri().path().to_owned());
                    next.run(request).await
                }
            },
        ));
    let server = ConfigServer::with_routes(configuration_result(json!({"gaps":[]})), routes).await;
    for (scope, label, probe, route) in [
        ("reviews:read", "reviews", "reviews", "reviews"),
        (
            "scans:request",
            "the repository-name lookup",
            "scans",
            "scan-repository-names",
        ),
    ] {
        let output = status_with_stored_sign_in(&server.origin, scope, None, &[]).await;
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{output:?}");
        let expected = format!("server: accepted the token for {label}");
        assert!(stdout.lines().any(|line| line == expected), "{stdout}");
        assert!(!stdout.contains("setup delegation"), "{stdout}");
        assert!(!stdout.contains("Setup has no gaps"), "{stdout}");

        let output = status_with_stored_sign_in(&server.origin, scope, None, &["--json"]).await;
        assert!(output.status.success(), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["scopes"], json!([scope]));
        assert_eq!(report["server"]["probe"], probe);
        assert_eq!(report["server"]["accepted"], true);
        assert_eq!(report["setup"], Value::Null);

        let path = format!("/api/v1/organizations/{ORG}/{route}");
        assert_eq!(
            std::mem::take(&mut *paths.lock().unwrap()),
            [path.clone(), path]
        );
    }
    assert_eq!(server.frames.load(Ordering::SeqCst), 0);
}

#[cfg(unix)]
#[tokio::test]
async fn status_names_the_setup_sign_in_in_both_renewal_lines() {
    let routes = Router::new().route(
        &format!("/api/v1/organizations/{ORG}/reviews"),
        get(|headers: HeaderMap| async move {
            assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({"title":"Access refused", "status":401})),
            )
        }),
    );
    let server = ConfigServer::with_routes(configuration_result(json!({})), routes).await;
    for (scope, command) in [
        ("reviews:read setup:write", "init"),
        ("reviews:read org:configure", "init"),
        ("reviews:read", "login"),
    ] {
        let login = format!(
            "proofline --base-url {} --org {ORG} {command}",
            server.origin
        );
        let output = status_with_stored_sign_in(&server.origin, scope, Some(1), &[]).await;
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        for line in [
            format!("expires: expired; run `{login}`"),
            format!("server: the token is expired, revoked or malformed; run `{login}`"),
        ] {
            assert!(stdout.lines().any(|actual| actual == line), "{stdout}");
        }
        assert!(!stdout.contains(TOKEN), "{stdout}");
        assert!(!stderr.contains(TOKEN), "{stderr}");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn status_sign_in_repairs_follow_the_running_cli_service_and_ca() {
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

    let probes = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&probes);
    let routes = Router::new().route(
        &format!("/api/v1/organizations/{ORG}/reviews"),
        get(move || {
            observed.fetch_add(1, Ordering::SeqCst);
            async {
                (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"title":"Access refused", "status":401})),
                )
            }
        }),
    );
    let server = ConfigServer::with_routes(configuration_result(json!({})), routes).await;
    let config = root.join("config");
    std::fs::create_dir_all(config.join("proofline")).unwrap();
    std::fs::write(
        config.join("proofline/credentials.json"),
        json!({
            &server.origin: {"token":TOKEN, "organization_id":ORG, "scope":"reviews:read setup:write", "expires_at":1}
        })
        .to_string(),
    )
    .unwrap();
    std::fs::set_permissions(
        config.join("proofline/credentials.json"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();

    // `--ca-cert` names the bundle; PROOFLINE_CA_CERT leaves it in the environment.
    for (explicit, expected) in [
        (
            true,
            format!(
                "{quoted_binary} --base-url {} --org {ORG} --ca-cert {quoted_bundle} init",
                server.origin
            ),
        ),
        (
            false,
            format!(
                "{quoted_binary} --base-url {} --org {ORG} init",
                server.origin
            ),
        ),
    ] {
        let mut command = tokio::process::Command::new(&binary);
        command.args(["--base-url", &server.origin, "--org", ORG]);
        if explicit {
            command
                .arg("--ca-cert")
                .arg(&bundle)
                .env_remove("PROOFLINE_CA_CERT");
        } else {
            command.env("PROOFLINE_CA_CERT", &bundle);
        }
        let output = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            command
                .arg("status")
                .env_remove("PROOFLINE_TOKEN")
                .env_remove("PROOFLINE_ORGANIZATION_ID")
                .env("XDG_CONFIG_HOME", &config)
                .env(
                    "DBUS_SESSION_BUS_ADDRESS",
                    "unix:path=/proofline-test-unavailable-bus",
                )
                .env("PROOFLINE_NO_UPDATE_CHECK", "1")
                .env("PATH", &shadow_bin)
                .current_dir(&root)
                .kill_on_drop(true)
                .output(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in [
            format!("expires: expired; run `{expected}`"),
            format!("server: the token is expired, revoked or malformed; run `{expected}`"),
        ] {
            assert!(stdout.lines().any(|actual| actual == line), "{stdout}");
        }
        assert!(!stdout.contains(TOKEN), "{stdout}");
        assert!(!String::from_utf8_lossy(&output.stderr).contains(TOKEN));
    }
    // Printing a repair sent nothing beyond each status probe.
    assert_eq!(probes.load(Ordering::SeqCst), 2);
}

#[cfg(unix)]
async fn status_with_stored_sign_in(
    origin: &str,
    scope: &str,
    expires_at: Option<u64>,
    args: &[&str],
) -> std::process::Output {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("proofline");
    std::fs::create_dir_all(&config).unwrap();
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(config.join("credentials.json"))
        .unwrap();
    write!(
        file,
        "{}",
        json!({
            origin: {"token":TOKEN, "organization_id":ORG, "scope":scope, "expires_at":expires_at}
        })
    )
    .unwrap();
    tokio::time::timeout(
        std::time::Duration::from_secs(15),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"))
            .args(["--base-url", origin, "--org", ORG, "status"])
            .args(args)
            .env_remove("PROOFLINE_TOKEN")
            .env_remove("PROOFLINE_CA_CERT")
            .env("XDG_CONFIG_HOME", directory.path())
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                "unix:path=/proofline-test-unavailable-bus",
            )
            .env("PROOFLINE_NO_UPDATE_CHECK", "1")
            // This CLI is the first `proofline` on PATH, so repairs name it plainly.
            .env(
                "PATH",
                std::path::Path::new(env!("CARGO_BIN_EXE_proofline"))
                    .parent()
                    .unwrap(),
            )
            .current_dir(directory.path())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap()
    .unwrap()
}

#[tokio::test]
async fn config_reads_forward_selectors_filters_and_route_parameters_and_print_the_result() {
    let cases = [
        (
            vec!["get"],
            "get_configuration",
            json!({}),
            json!({"target":{"kind":"ORGANIZATION","id":ORG},"problems":[],"operations":[]}),
        ),
        (
            vec!["get", "--environment", REPOSITORY],
            "get_configuration",
            json!({"environment_id":REPOSITORY}),
            json!({"target":{"kind":"ENVIRONMENT","id":REPOSITORY}}),
        ),
        (
            vec!["get", "--repo", "owner/name"],
            "get_configuration",
            json!({"repository":"owner/name"}),
            json!({"target":{"kind":"REPOSITORY","id":REPOSITORY}}),
        ),
        (
            vec![
                "get",
                "--gcp-installer",
                REPOSITORY,
                "--namespace",
                "payments",
                "--namespace",
                "checkout",
            ],
            "get_configuration",
            json!({"gcp_installer":{"connection_id":REPOSITORY,"namespaces":["payments","checkout"]}}),
            json!({"target":{"kind":"ORGANIZATION","id":ORG},"problems":[],"operations":[]}),
        ),
    ];
    for (args, name, mut arguments, data) in cases {
        arguments["organization_id"] = json!(ORG);
        let result = configuration_result(data);
        let server = ConfigServer::start(result.clone()).await;
        let mut command = vec!["config"];
        command.extend(args);
        let output = cli(&server.origin, &command).await;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap(),
            result
        );
        assert!(output.stderr.is_empty());
        assert_eq!(
            server.requests(),
            vec![json!({"name":name,"arguments":arguments})]
        );
        assert_eq!(server.frames.load(Ordering::SeqCst), 3);
    }
}

#[tokio::test]
async fn config_apply_prints_the_route_result_or_sensitive_approval_and_exits_when_held() {
    for sensitive in [false, true] {
        let data = if sensitive {
            json!({"applied":false,"reason":"An administrator must approve this change in the browser.",
                "approval_url":format!("https://proofline.sh/orgs/by-id/{ORG}/configuration-changes/{SELECTED_REVIEW}"),
                "change":{"id":SELECTED_REVIEW}})
        } else {
            // Successful hosted apply results have a route status, not applied:true.
            json!({"operation":"repository.wiki_settings.update","status":200,"response":{"enabled":true},
                "previous_revision":"a".repeat(64),"revision":"b".repeat(64),"change_id":SELECTED_REVIEW,"replayed":false})
        };
        let result = configuration_result(data);
        // Piped and `--json` output both print the result unchanged.
        for flags in [&[][..], &["--json"]] {
            let server = ConfigServer::start(result.clone()).await;
            let mut args = vec!["config", "apply", SELECTED_REVIEW];
            args.extend(flags);
            let output = cli(&server.origin, &args).await;
            // A held change exits 2, like `config apply --file` awaiting approval.
            assert_eq!(output.status.code(), Some(if sensitive { 2 } else { 0 }));
            assert_eq!(
                serde_json::from_slice::<Value>(&output.stdout).unwrap(),
                result
            );
            assert_eq!(
                server.requests(),
                vec![
                    json!({"name":"apply_change","arguments":{"organization_id":ORG,"change_id":SELECTED_REVIEW}})
                ]
            );
            assert_eq!(server.frames.load(Ordering::SeqCst), 3);
        }
    }
}

const PRIVATE_BETA_GUIDANCE: &str = "An organization administrator can open Settings → Workspace → General & Notifications → Private beta, select “Show features in private beta” and choose “Request access” for the feature.";

#[tokio::test]
async fn config_refusals_keep_server_reasons_and_do_not_retry_or_apply() {
    for (args, code, message) in [
        (
            vec!["config", "get"],
            "NOT_AUTHORIZED",
            "This agent's sign-in lacks the setup:write permission; reconnect the agent and approve setup:write as an organization administrator.",
        ),
        (
            vec!["config", "get"],
            "NOT_AUTHENTICATED",
            "The browser sign-in that approved this agent has ended; sign in to Proofline in the browser, then reconnect the agent and approve setup:write again.",
        ),
        (
            vec!["setup", "status", "--json"],
            "NOT_AUTHENTICATED",
            "The browser sign-in that approved this agent has ended; sign in to Proofline in the browser, then reconnect the agent and approve setup:write again.",
        ),
        (
            vec!["config", "apply", SELECTED_REVIEW],
            "PRIVATE_BETA_REQUIRED",
            "Slack is in private beta.",
        ),
        (
            vec!["config", "apply", SELECTED_REVIEW],
            "INVALID_INPUT",
            "The revision changed; current revision is bbbbbbbb.",
        ),
        (
            vec!["config", "get", "--environment", REPOSITORY],
            "RESOURCE_NOT_FOUND",
            "Environment not found",
        ),
        (
            vec!["config", "get", "--repo", "another/repository"],
            "RESOURCE_NOT_FOUND",
            "Repository not found",
        ),
        (
            vec!["config", "apply", SELECTED_REVIEW],
            "RESOURCE_NOT_FOUND",
            "Configuration change not found",
        ),
        (
            vec![
                "config",
                "get",
                "--environment",
                REPOSITORY,
                "--repo",
                "owner/name",
            ],
            "INVALID_INPUT",
            "Choose an environment or repository, not both",
        ),
    ] {
        let body = json!({"ok":false,"error":{"code":code,"message":message,"retryable":false}});
        let result = json!({"isError":true,"structuredContent":body,
            "content":[{"type":"text","text":body.to_string()}]});
        let server = ConfigServer::start(result.clone()).await;
        let output = cli(&server.origin, &args).await;
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap(),
            result
        );
        assert!(!String::from_utf8_lossy(&output.stdout).contains(TOKEN));
        let stderr = String::from_utf8_lossy(&output.stderr);
        let program = std::fs::canonicalize(env!("CARGO_BIN_EXE_proofline"))
            .unwrap()
            .display()
            .to_string();
        let expected_login = format!("{program} --base-url {} --org {ORG} init", server.origin);
        match code {
            "PRIVATE_BETA_REQUIRED" => {
                assert!(
                    stderr.contains(&format!("{message} {PRIVATE_BETA_GUIDANCE}")),
                    "{stderr}"
                );
                assert!(!stderr.contains(SETUP_LOGIN), "{stderr}");
            }
            "NOT_AUTHORIZED" => assert!(stderr.contains(&expected_login), "{stderr}"),
            // The server's reason, then the setup sign-in on its own line.
            "NOT_AUTHENTICATED" => assert!(
                stderr.contains(&format!("{message}\n{expected_login}\n")),
                "{stderr}"
            ),
            _ => assert!(!stderr.contains(SETUP_LOGIN), "{stderr}"),
        }
        assert!(!stderr.contains(TOKEN), "{stderr}");
        assert_eq!(server.requests().len(), 1);
        assert_eq!(server.frames.load(Ordering::SeqCst), 3);
    }

    // Human-mode `setup status` (without `--json`) must not dump the raw MCP envelope to stdout.
    let message = "The browser sign-in that approved this agent has ended; sign in to Proofline in the browser, then reconnect the agent and approve setup:write again.";
    let body = json!({"ok":false,"error":{"code":"NOT_AUTHENTICATED","message":message,"retryable":false}});
    let result = json!({"isError":true,"structuredContent":body,
        "content":[{"type":"text","text":body.to_string()}]});
    let server = ConfigServer::start(result).await;
    let output = cli(&server.origin, &["setup", "status"]).await;
    assert_eq!(output.status.code(), Some(1));
    assert!(
        output.stdout.is_empty(),
        "unexpected stdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    let program = std::fs::canonicalize(env!("CARGO_BIN_EXE_proofline"))
        .unwrap()
        .display()
        .to_string();
    let expected_login = format!("{program} --base-url {} --org {ORG} init", server.origin);
    assert!(
        stderr.contains(&format!("{message}\n{expected_login}\n")),
        "{stderr}"
    );
    assert!(!stderr.contains(TOKEN), "{stderr}");
}

#[tokio::test]
async fn config_input_and_credential_failures_make_no_tool_call() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("change.json");
    let server = ConfigServer::start(configuration_result(json!({}))).await;
    let path = file.to_str().unwrap();
    for bytes in [None, Some(b"not json".as_slice()), Some(b"[]".as_slice())] {
        if let Some(bytes) = bytes {
            std::fs::write(&file, bytes).unwrap();
        }
        let output = cli(&server.origin, &["config", "propose", path]).await;
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.is_empty());
    }
    let output = cli(
        &server.origin,
        &[
            "config",
            "describe",
            "operation",
            "--param",
            "missing-equals",
        ],
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("NAME=VALUE"));
    assert_eq!(server.frames.load(Ordering::SeqCst), 0);

    let output = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"))
            .args(["--base-url", &server.origin, "config", "get"])
            .env_remove("PROOFLINE_TOKEN")
            .env_remove("PROOFLINE_ORGANIZATION_ID")
            .env("PROOFLINE_NO_UPDATE_CHECK", "1")
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&format!(" --base-url {} init`\n", server.origin)),
        "{stderr}"
    );
    assert_eq!(server.frames.load(Ordering::SeqCst), 0);
}

// A shared bearer can authorize both targets; each invocation must name its own
// selected organization, even when the tool has no other arguments.
/// Piped stdout and `--json` keep the tool result that the wiki and
/// architecture reads printed before they had a terminal view.
#[tokio::test]
async fn wiki_architecture_and_ask_reads_keep_the_tool_result_off_a_terminal() {
    let directory = tempfile::tempdir().unwrap();
    let result = configuration_result(json!({
        "repository_id": REPOSITORY,
        "build": {"id": REPOSITORY, "commit_sha": "a".repeat(40), "generator_version": "1", "finished_at": null},
        "pages": [],
        "page_key": "index",
        "body_markdown": {"untrusted_text": "# Index"}
    }));
    let server = ConfigServer::start(result.clone()).await;
    for args in [
        vec!["wiki", "list", "--repo", "owner/name"],
        vec!["wiki", "get", "index", "--repo", "owner/name"],
        vec!["architecture", REPOSITORY],
        vec!["ask", "--repo", "owner/name", "Where is auth?"],
    ] {
        for json_flag in [false, true] {
            let mut args = args.clone();
            if json_flag {
                args.push("--json");
            }
            let output =
                cli_for_organization(&server.origin, &args, directory.path(), ORG, true).await;
            assert!(output.status.success(), "{args:?}: {output:?}");
            let printed: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(printed, result, "{args:?}");
        }
    }
}

#[tokio::test]
async fn native_mcp_commands_send_each_selected_organization() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("change.json");
    std::fs::write(&file, r#"{"operation":"repository.wiki_settings.update","parameters":{},"input":{"enabled":true}}"#).unwrap();
    let cases = [
        (
            vec!["wiki", "list", "--repo", "owner/name"],
            "list_wiki_pages",
        ),
        (
            vec!["wiki", "get", "index", "--repo", "owner/name"],
            "get_wiki_page",
        ),
        (
            vec!["ask", "--repo", "owner/name", "Where is auth?"],
            "ask_codebase",
        ),
        (
            vec!["architecture", REPOSITORY],
            "get_architecture_document",
        ),
        (vec!["plan", "get", SELECTED_REVIEW], "get_plan"),
        (
            vec!["plan", "implement", SELECTED_REVIEW],
            "start_plan_implementation",
        ),
        (
            vec!["plan", "implementation", SELECTED_REVIEW],
            "get_plan_implementation",
        ),
        (
            vec!["fix", "list", "--repo", "owner/name", "--pr", "7"],
            "list_open_findings",
        ),
        (vec!["fix", "context", SELECTED_REVIEW], "get_fix_context"),
        (vec!["fix", "status", SELECTED_REVIEW], "get_reverification"),
        (
            vec![
                "fix",
                "verify",
                "--review",
                SELECTED_REVIEW,
                "--findings",
                SELECTED_REVIEW,
                "--commit",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ],
            "request_reverification",
        ),
        (vec!["config", "get"], "get_configuration"),
        (vec!["config", "apply", SELECTED_REVIEW], "apply_change"),
    ];
    let server = ConfigServer::start(configuration_result(json!({}))).await;
    for (args, tool) in cases {
        for organization in [ORG, OTHER_ORG] {
            for use_flag in [false, true] {
                let output = cli_for_organization(
                    &server.origin,
                    &args,
                    directory.path(),
                    organization,
                    use_flag,
                )
                .await;
                assert!(
                    output.status.success(),
                    "{args:?}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                let requests = server.requests();
                let request = requests.last().unwrap();
                assert_eq!(request["name"], tool);
                assert_eq!(
                    request["arguments"]["organization_id"], organization,
                    "{args:?}"
                );
            }
        }
    }
    assert_eq!(server.requests().len(), 52);
    assert_eq!(server.frames.load(Ordering::SeqCst), 156);

    // A personal token names no organization, and the console shows no ID to
    // copy: the CLI asks the server for the token's only organization.
    let listed = configuration_result(json!({"organizations":[{"organization_id":ORG}]}));
    let server = ConfigServer::start(listed).await;
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"))
            .args(["--base-url", &server.origin, "setup", "status"])
            .env("PROOFLINE_TOKEN", TOKEN)
            .env_remove("PROOFLINE_ORGANIZATION_ID")
            .env("PROOFLINE_NO_UPDATE_CHECK", "1")
            .env("PATH", "")
            .current_dir(directory.path())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let requests = server.requests();
    assert_eq!(requests[0]["name"], "list_organizations");
    assert_eq!(requests[1]["name"], "get_setup_status");
    assert_eq!(requests[1]["arguments"]["organization_id"], ORG);
}

#[tokio::test]
async fn foreign_native_targets_preserve_server_refusals_without_fallback_or_retry() {
    let body = json!({"ok":false,"error":{"code":"NOT_AUTHORIZED","message":"The selected organization is not authorized","retryable":false}});
    let result = json!({"isError":true,"structuredContent":body,"content":[{"type":"text","text":body.to_string()}]});
    // This fixture represents a bearer restricted to ORG, refusing OTHER_ORG.
    let server = ConfigServer::start(result.clone()).await;
    for args in [
        vec!["wiki", "list", "--repo", "owner/name"],
        vec![
            "fix",
            "verify",
            "--review",
            SELECTED_REVIEW,
            "--findings",
            SELECTED_REVIEW,
            "--commit",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ],
        vec!["setup", "status", "--json"],
        vec!["config", "get"],
        vec!["config", "apply", SELECTED_REVIEW],
    ] {
        let directory = tempfile::tempdir().unwrap();
        let output =
            cli_for_organization(&server.origin, &args, directory.path(), OTHER_ORG, true).await;
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap(),
            result
        );
        assert!(!String::from_utf8_lossy(&output.stderr).contains(TOKEN));
    }
    let requests = server.requests();
    assert_eq!(requests.len(), 5);
    assert!(
        requests
            .iter()
            .all(|request| request["arguments"]["organization_id"] == OTHER_ORG)
    );
    assert_eq!(server.frames.load(Ordering::SeqCst), 15);
}

#[tokio::test]
async fn ci_deploy_with_a_commit_and_selector_needs_no_workflow_run_event_file() {
    // Keep ownership of the endpoint and close connections without an HTTP response.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let directory = tempfile::tempdir().unwrap();
    let missing = directory.path().join("event.json");
    let cases: [(&[&str], i32); 6] = [
        (&["--commit", CI_HEAD, "--run", "8", "--attempt", "2"], 4),
        (&["--commit", CI_HEAD, "--run", "8"], 4),
        (&["--commit", CI_HEAD, "--deployment", "9"], 4),
        (&["--commit", CI_HEAD, "--aws-run", "7"], 4),
        // The event still supplies the run or the commit, so its absence is refused before any read.
        (&["--commit", CI_HEAD], 1),
        (&["--run", "8", "--attempt", "2"], 1),
    ];
    for (flags, code) in cases {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
        command
            .args(["--base-url", &origin, "--org", ORG, "ci", "deploy"])
            .args(["--repo", "acme/app", "--timeout", "0"])
            .args(flags)
            .env("PROOFLINE_TOKEN", TOKEN)
            .env_remove("COMMIT_SHA")
            .env_remove("GITHUB_RUN_ID")
            .env_remove("ACTIONS_ID_TOKEN_REQUEST_URL")
            .env_remove("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
            .env("GITHUB_EVENT_NAME", "workflow_run")
            .env("GITHUB_EVENT_PATH", &missing)
            .env("PATH", "")
            .current_dir(directory.path())
            .kill_on_drop(true);
        let mut connected = false;
        let output = tokio::time::timeout(std::time::Duration::from_secs(15), async {
            let output = command.output();
            tokio::pin!(output);
            loop {
                tokio::select! {
                    biased;
                    connection = listener.accept() => {
                        connected = true;
                        drop(connection.unwrap());
                    }
                    result = &mut output => break result,
                }
            }
        })
        .await
        .unwrap()
        .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(code), "{flags:?}: {stderr}");
        assert_eq!(connected, code == 4, "{flags:?}: {stderr}");
        if code == 1 {
            assert!(
                stderr.contains(
                    "the workflow_run event payload names no completed run. Set the commit with \
                     --commit or COMMIT_SHA and select the deploy with --deployment for a GitHub \
                     deployment, --aws-run for a CodePipeline or Amplify run, or --run for a \
                     GitHub Actions run"
                ),
                "{flags:?}: {stderr}"
            );
            assert!(
                stderr
                    .trim_end()
                    .ends_with(". See https://proofline.sh/help/ci-deploy-refused-read/"),
                "{flags:?}: {stderr}"
            );
        } else {
            assert!(
                !stderr.contains("the workflow_run event payload names no completed run"),
                "{flags:?}: {stderr}"
            );
        }
    }
}

#[tokio::test]
async fn ci_deploy_selector_mismatch_omits_private_beta_note_when_another_target_is_verified() {
    const VERIFY_PRIVATE_BETA_HINT: &str = "Verify is in private beta. If this organization has not joined it, an organization administrator can open Settings → Workspace → General & Notifications → Private beta, select “Show features in private beta” and choose “Request access” for Verify.";
    const WORKSPACE_BREADCRUMB: &str =
        "Settings → Workspace → General & Notifications → Private beta";

    let deploy_json = |environment_id: &str,
                       github_environment: &str,
                       state: &str,
                       landing: Option<&str>,
                       url: &str| {
        json!({
            "environment_id": environment_id,
            "github_environment": github_environment,
            "deployment_task": "deploy",
            "workflow_run_id": 7,
            "workflow_run_attempt": 1,
            "workflow_run_attempts": [1],
            "state": state,
            "regressed": false,
            "checkpoints": [
                { "checkpoint": "LANDING", "result": landing, "due_at": "2026-11-21T00:00:00Z" },
                { "checkpoint": "MINUTES_20", "result": null, "due_at": "2026-11-21T00:20:00Z" },
                { "checkpoint": "HOUR_1", "result": null, "due_at": "2026-11-21T01:00:00Z" },
                { "checkpoint": "DAY_1", "result": null, "due_at": "2026-11-22T00:00:00Z" }
            ],
            "gaps": [],
            "deploy_url": url
        })
    };
    let verified_staging = deploy_json(
        "0190f3a0-0000-7000-8000-0000000000e1",
        "staging",
        "VERIFIED",
        Some("HEALTHY"),
        "https://console.proofline.example/deploys/1",
    );
    let verified_production = deploy_json(
        "0190f3a0-0000-7000-8000-0000000000e2",
        "production",
        "VERIFIED",
        Some("HEALTHY"),
        "https://console.proofline.example/deploys/2",
    );
    let unverified_staging = deploy_json(
        "0190f3a0-0000-7000-8000-0000000000e1",
        "staging",
        "UNVERIFIED",
        None,
        "https://console.proofline.example/deploys/1",
    );
    let unverified_production = deploy_json(
        "0190f3a0-0000-7000-8000-0000000000e2",
        "production",
        "UNVERIFIED",
        None,
        "https://console.proofline.example/deploys/2",
    );
    let selector_ending = format!(
        "Proofline recorded 1 deploy of acme/app at {CI_HEAD}, and none matches --environment-id, --aws-run, --github-environment, --task, --deployment, --run or --attempt after 0 minutes. The result is not established."
    );
    let unverified_ending = format!(
        "Proofline has no Verify result for the deploy of acme/app at {CI_HEAD}, as when Verify was off at its landing: https://console.proofline.example/deploys/2. The result is not established."
    );
    let no_record_ending = format!(
        "No deploy of acme/app at {CI_HEAD} was recorded after 0 minutes. The result is not established."
    );
    let unverified_text_line = "production deploy run 7 attempt 1: LANDING NOT_RECORDED; state UNVERIFIED; gaps none; https://console.proofline.example/deploys/2\n";
    let verified_text_line = "production deploy run 7 attempt 1: LANDING HEALTHY; state VERIFIED; gaps none; https://console.proofline.example/deploys/2\n";
    let cases = [
        (
            "verified other target excluded by selector",
            json!({ "recorded": true, "deploys": [verified_staging.clone()] }),
            2,
            false,
            selector_ending.as_str(),
            "",
        ),
        (
            "unverified selected deploy alongside verified other target",
            json!({ "recorded": true, "deploys": [verified_staging, unverified_production] }),
            2,
            true,
            unverified_ending.as_str(),
            unverified_text_line,
        ),
        (
            "no deploy recorded for commit",
            json!({ "recorded": false, "deploys": [] }),
            2,
            true,
            no_record_ending.as_str(),
            "",
        ),
        (
            "unverified other target excluded by selector",
            json!({ "recorded": true, "deploys": [unverified_staging] }),
            2,
            true,
            selector_ending.as_str(),
            "",
        ),
        (
            "checked selected deploy",
            json!({ "recorded": true, "deploys": [verified_production] }),
            0,
            false,
            "No regression observed at LANDING.",
            verified_text_line,
        ),
    ];

    for (name, body, expected_code, expects_beta_note, expected_last_line, expected_text_stdout) in
        cases
    {
        for json_mode in [true, false] {
            let reads = Arc::new(AtomicUsize::new(0));
            let counted = Arc::clone(&reads);
            let response = body.clone();
            let app = Router::new()
                .route(
                    &format!("/api/v1/organizations/{ORG}/repository-names"),
                    get(|| async {
                        Json(json!({ "repositories": [{ "id": REPOSITORY, "full_name": "acme/app" }] }))
                    }),
                )
                .route(
                    &format!(
                        "/api/v1/organizations/{ORG}/repositories/{REPOSITORY}/commits/{CI_HEAD}/deploy-verifications"
                    ),
                    get(move || {
                        let counted = Arc::clone(&counted);
                        let response = response.clone();
                        async move {
                            counted.fetch_add(1, Ordering::SeqCst);
                            Json(response)
                        }
                    }),
                );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let directory = tempfile::tempdir().unwrap();
            let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
            command
                .args(["--base-url", &origin, "--org", ORG, "ci", "deploy"])
                .args([
                    "--repo",
                    "acme/app",
                    "--commit",
                    CI_HEAD,
                    "--environment",
                    "production",
                    "--timeout",
                    "0",
                ]);
            if json_mode {
                command.arg("--json");
            }
            let output = tokio::time::timeout(
                std::time::Duration::from_secs(15),
                command
                    .env("PROOFLINE_TOKEN", TOKEN)
                    .env("PROOFLINE_NO_UPDATE_CHECK", "1")
                    .env_remove("GITHUB_EVENT_NAME")
                    .env_remove("GITHUB_EVENT_PATH")
                    .env_remove("GITHUB_RUN_ID")
                    .env_remove("COMMIT_SHA")
                    .env_remove("ACTIONS_ID_TOKEN_REQUEST_URL")
                    .env_remove("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
                    .current_dir(directory.path())
                    .kill_on_drop(true)
                    .output(),
            )
            .await
            .unwrap()
            .unwrap();
            server.abort();

            let mode = if json_mode { "json" } else { "text" };
            let stdout = String::from_utf8(output.stdout).unwrap();
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert_eq!(
                output.status.code(),
                Some(expected_code),
                "{name} ({mode}): {stderr}"
            );
            assert_eq!(reads.load(Ordering::SeqCst), 1, "{name} ({mode}): {stderr}");
            if json_mode {
                assert_eq!(
                    serde_json::from_str::<Value>(&stdout).unwrap(),
                    body,
                    "{name} ({mode}): {stdout}"
                );
            } else {
                assert_eq!(stdout, expected_text_stdout, "{name} ({mode}): {stdout}");
            }
            assert!(
                !stdout.contains("private beta"),
                "{name} ({mode}): {stdout}"
            );
            assert!(
                !stderr.contains("Private beta page"),
                "{name} ({mode}): {stderr}"
            );
            assert!(
                !stderr.contains("Settings → Organization"),
                "{name} ({mode}): {stderr}"
            );
            assert!(
                !stderr.contains("Settings → Private beta"),
                "{name} ({mode}): {stderr}"
            );
            let stderr_lines: Vec<&str> = stderr.lines().collect();
            if expects_beta_note {
                assert_eq!(
                    stderr_lines,
                    vec![VERIFY_PRIVATE_BETA_HINT, expected_last_line],
                    "{name} ({mode}): {stderr}"
                );
                assert_eq!(
                    stderr.matches(WORKSPACE_BREADCRUMB).count(),
                    1,
                    "{name} ({mode}): {stderr}"
                );
            } else {
                assert_eq!(
                    stderr_lines,
                    vec![expected_last_line],
                    "{name} ({mode}): {stderr}"
                );
                assert_eq!(
                    stderr.matches(WORKSPACE_BREADCRUMB).count(),
                    0,
                    "{name} ({mode}): {stderr}"
                );
            }
        }
    }

    #[cfg(target_os = "linux")]
    for (name, body, expected_code, expects_beta_note, expected_text_line, expected_last_line) in [
        (
            "terminal unverified deploy",
            json!({
                "recorded": true,
                "deploys": [deploy_json(
                    "0190f3a0-0000-7000-8000-0000000000e2",
                    "production",
                    "UNVERIFIED",
                    None,
                    "https://console.proofline.example/deploys/2",
                )]
            }),
            2,
            true,
            unverified_text_line.trim_end(),
            unverified_ending.as_str(),
        ),
        (
            "terminal checked deploy",
            json!({
                "recorded": true,
                "deploys": [deploy_json(
                    "0190f3a0-0000-7000-8000-0000000000e2",
                    "production",
                    "VERIFIED",
                    Some("HEALTHY"),
                    "https://console.proofline.example/deploys/2",
                )]
            }),
            0,
            false,
            verified_text_line.trim_end(),
            "No regression observed at LANDING.",
        ),
    ] {
        let app = Router::new()
            .route(
                &format!("/api/v1/organizations/{ORG}/repository-names"),
                get(|| async {
                    Json(json!({ "repositories": [{ "id": REPOSITORY, "full_name": "acme/app" }] }))
                }),
            )
            .route(
                &format!(
                    "/api/v1/organizations/{ORG}/repositories/{REPOSITORY}/commits/{CI_HEAD}/deploy-verifications"
                ),
                get(move || {
                    let body = body.clone();
                    async move { Json(body) }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let directory = tempfile::tempdir().unwrap();
        let line = format!(
            "'{}' --base-url '{origin}' --org '{ORG}' ci deploy --repo acme/app --commit '{CI_HEAD}' --environment production --timeout 0",
            env!("CARGO_BIN_EXE_proofline"),
        );
        let output = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            tokio::process::Command::new("/usr/bin/script")
                .args(["--quiet", "--return", "--command", &line, "/dev/null"])
                .env("SHELL", "/bin/sh")
                .env("PROOFLINE_TOKEN", TOKEN)
                .env("PROOFLINE_NO_UPDATE_CHECK", "1")
                .env_remove("GITHUB_EVENT_NAME")
                .env_remove("GITHUB_EVENT_PATH")
                .env_remove("GITHUB_RUN_ID")
                .env_remove("COMMIT_SHA")
                .env_remove("ACTIONS_ID_TOKEN_REQUEST_URL")
                .env_remove("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
                .current_dir(directory.path())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .unwrap()
        .unwrap();
        server.abort();

        let shown = String::from_utf8_lossy(&output.stdout).replace("\r\n", "\n");
        assert_eq!(output.status.code(), Some(expected_code), "{name}: {shown}");
        assert!(shown.contains(expected_text_line), "{name}: {shown}");
        assert!(shown.contains(expected_last_line), "{name}: {shown}");
        assert!(!shown.contains("Private beta page"), "{name}: {shown}");
        if expects_beta_note {
            assert!(shown.contains(VERIFY_PRIVATE_BETA_HINT), "{name}: {shown}");
            assert_eq!(
                shown.matches(WORKSPACE_BREADCRUMB).count(),
                1,
                "{name}: {shown}"
            );
        } else {
            assert!(
                !shown.contains("Verify is in private beta."),
                "{name}: {shown}"
            );
            assert_eq!(
                shown.matches(WORKSPACE_BREADCRUMB).count(),
                0,
                "{name}: {shown}"
            );
        }
    }
}

const APPROVAL: &str = "0190f3a0-0000-7000-8000-0000000000a1";
const APPROVAL_ENTERPRISE: &str = "0190f3a0-0000-7000-8000-0000000000e1";
const ENTERPRISE_READ_GRANT: &str = "ple_enterpriseapprovals";

/// Serves one approval read and records every request, so a test sees an MCP
/// call or a second read.
async fn approval_server(status: StatusCode, reply: Value) -> (Origin, Arc<Mutex<Vec<String>>>) {
    approval_sequence(TOKEN, vec![(status, reply)], None).await
}

/// Serves `replies` in order, the last one again for any later request, and
/// records every request. The selected reply can be delayed past the deadline.
async fn approval_sequence(
    token: &'static str,
    replies: Vec<(StatusCode, Value)>,
    slow_reply: Option<usize>,
) -> (Origin, Arc<Mutex<Vec<String>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&seen);
    let app = Router::new().fallback(move |request: axum::extract::Request| {
        let recorded = Arc::clone(&recorded);
        let replies = replies.clone();
        async move {
            assert_eq!(
                request.headers()[header::AUTHORIZATION],
                format!("Bearer {token}")
            );
            let served = {
                let mut recorded = recorded.lock().unwrap();
                recorded.push(format!("{} {}", request.method(), request.uri()));
                recorded.len() - 1
            };
            if slow_reply == Some(served) {
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            }
            let (status, reply) = &replies[served.min(replies.len() - 1)];
            let kind = if status.is_success() {
                "application/json"
            } else {
                "application/problem+json"
            };
            (*status, [(header::CONTENT_TYPE, kind)], reply.to_string()).into_response()
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = Origin::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (origin, seen)
}

fn approval_receipt(status: &str) -> Value {
    json!({
        "id": APPROVAL,
        "status": status,
        "base_revision": "rev-7",
        "approval_categories": ["SPEND"],
        "changes": {"code_review_ceiling_microdollars": {"before": 20_000_000, "after": "[masked]"}},
        "expires_at": "2026-12-06T10:00:00Z",
    })
}

#[tokio::test]
async fn config_approval_prints_the_receipt_from_one_v2_read() {
    // `approved` stands for a terminal status this CLI does not know yet.
    // Piped stdout and `--json` print the same receipt.
    for (status, json_flag) in [
        ("pending", false),
        ("expired", false),
        ("approved", false),
        ("pending", true),
    ] {
        let receipt = approval_receipt(status);
        let (origin, seen) = approval_server(StatusCode::OK, receipt.clone()).await;
        let mut args = vec!["config", "approval", APPROVAL];
        if json_flag {
            args.push("--json");
        }
        let output = cli(&origin.to_string(), &args).await;
        assert!(output.status.success(), "{output:?}");
        let printed: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(printed, receipt);
        assert_eq!(
            *seen.lock().unwrap(),
            [format!("GET /v2/orgs/{ORG}/approvals/{APPROVAL}")]
        );
    }
}

#[tokio::test]
async fn config_approval_reports_a_typed_refusal_without_retrying() {
    let (origin, seen) = approval_server(
        StatusCode::NOT_FOUND,
        json!({
            "type": "urn:proofline:api:v2:not_found",
            "title": "Not Found",
            "status": 404,
            "detail": "No approval with this ID is visible to this caller.",
        }),
    )
    .await;
    let output = cli(&origin.to_string(), &["config", "approval", APPROVAL]).await;
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("urn:proofline:api:v2:not_found"),
        "{stderr}"
    );
    assert!(stderr.contains("No approval with this ID"), "{stderr}");
    assert_eq!(
        *seen.lock().unwrap(),
        [format!("GET /v2/orgs/{ORG}/approvals/{APPROVAL}")]
    );

    for (code, detail) in [
        (
            "not_authorized",
            "This credential is repository-restricted.",
        ),
        ("sso_required", "Complete single sign-on."),
        ("private_beta_required", "This feature is in private beta."),
    ] {
        let (origin, seen) = approval_server(
            StatusCode::FORBIDDEN,
            json!({"type": "urn:proofline:api:v2:forbidden", "title": "Forbidden",
                "status": 403, "code": code, "detail": detail}),
        )
        .await;
        let output = cli(&origin.to_string(), &["config", "approval", APPROVAL]).await;
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(detail), "{stderr}");
        assert!(!stderr.contains("login"), "{stderr}");
        assert_eq!(*seen.lock().unwrap(), approval_reads(1));
    }
}

#[cfg(unix)]
#[tokio::test]
async fn config_approval_sign_in_keeps_the_service_organization_and_explicit_ca() {
    let home = tempfile::tempdir().unwrap();
    let root = home.path().canonicalize().unwrap();
    let ca = "corporate root.pem";
    std::fs::copy(
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ca-cert.pem"),
        root.join(ca),
    )
    .unwrap();
    let command = |origin: &Origin| {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
        command
            .args(["--base-url", &origin.to_string(), "--org", ORG])
            .args(["config", "approval", APPROVAL])
            .env_clear()
            .env("HOME", &root)
            .env("XDG_CONFIG_HOME", &root)
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                "unix:path=/proofline-test-unavailable-bus",
            )
            .env("PROOFLINE_NO_UPDATE_CHECK", "1")
            .env("PATH", "")
            .current_dir(&root);
        command
    };
    let login = |origin: &Origin| {
        format!(
            "{} --base-url {origin} --org {ORG} --ca-cert '{}' login --add-scope org:read",
            program_word(),
            root.join(ca).display()
        )
    };
    let (origin, seen) = approval_server(StatusCode::OK, approval_receipt("pending")).await;
    let output = command(&origin)
        .args(["--ca-cert", ca])
        .output()
        .await
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.ends_with(&format!("\nhint: run `{}`\n", login(&origin))),
        "{stderr}"
    );
    assert!(seen.lock().unwrap().is_empty());

    for wait in [false, true] {
        let mut replies = Vec::new();
        if wait {
            replies.push((StatusCode::OK, approval_receipt("pending")));
        }
        let problem = if wait {
            json!({"status": 403, "title": "Forbidden", "code": "scope_required"})
        } else {
            json!({"status": 403, "title": "Forbidden",
                "detail": "this API token needs the org:read scope"})
        };
        replies.push((StatusCode::FORBIDDEN, problem));
        let (origin, seen) = approval_sequence(TOKEN, replies, None).await;
        let mut read = command(&origin);
        if wait {
            read.args(["--wait", "10", "--interval", "1"]);
        }
        let output = read
            .env("PROOFLINE_TOKEN", TOKEN)
            .args(["--ca-cert", ca])
            .output()
            .await
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.ends_with(&format!(
            "\nhint: replace `PROOFLINE_TOKEN` with a token that has the org:read scope, or unset it and run `{}`\n",
            login(&origin)
        )), "{stderr}");
        assert_eq!(stderr.matches("--ca-cert").count(), 1);
        assert!(!stderr.contains(TOKEN) && !stderr.contains("BEGIN CERTIFICATE"));
        assert_eq!(
            *seen.lock().unwrap(),
            approval_reads(if wait { 2 } else { 1 })
        );
    }

    let (origin, seen) = approval_server(
        StatusCode::UNAUTHORIZED,
        json!({"title": "Unauthorized", "status": 401, "detail": "The credential expired."}),
    )
    .await;
    let output = command(&origin)
        .env("PROOFLINE_TOKEN", TOKEN)
        .env("PROOFLINE_CA_CERT", ca)
        .output()
        .await
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.ends_with(&format!(
        "\nhint: replace `PROOFLINE_TOKEN` with a valid token that has the org:read scope, or unset it and run `{} --base-url {origin} --org {ORG} login --add-scope org:read`\n",
        program_word()
    )), "{stderr}");
    assert!(!stderr.contains(ca), "{stderr}");
    assert_eq!(*seen.lock().unwrap(), approval_reads(1));
}

#[tokio::test]
async fn config_approval_sends_one_read_when_throttled_or_unavailable() {
    for (status, kind) in [
        (
            StatusCode::TOO_MANY_REQUESTS,
            "urn:proofline:api:v2:rate_limited",
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "urn:proofline:api:v2:unavailable",
        ),
    ] {
        let problem = json!({"type": kind, "title": "Try later", "status": status.as_u16()});
        let (origin, seen) = approval_server(status, problem.clone()).await;
        let output = cli(&origin.to_string(), &["config", "approval", APPROVAL]).await;
        assert_eq!(output.status.code(), Some(1), "{status}: {output:?}");
        assert!(output.stdout.is_empty(), "{status}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(kind), "{status}: {stderr}");
        assert_eq!(*seen.lock().unwrap(), approval_reads(1), "{status}");

        // While waiting, only a pending receipt schedules another read.
        let (code, printed, stderr, seen) = approval_wait(vec![(status, problem)], None).await;
        assert_eq!(code, Some(1), "{status}: {stderr}");
        assert_eq!(printed, None, "{status}");
        assert!(stderr.contains(kind), "{status}: {stderr}");
        assert_eq!(seen, approval_reads(1), "{status}");
    }
}

/// `config approval --wait` against `replies`: the exit code, the printed
/// receipt if any, the diagnostics and the requests it sent.
async fn approval_wait(
    replies: Vec<(StatusCode, Value)>,
    slow_reply: Option<usize>,
) -> (Option<i32>, Option<Value>, String, Vec<String>) {
    let (origin, seen) = approval_sequence(TOKEN, replies, slow_reply).await;
    let output = cli(
        &origin.to_string(),
        &[
            "config",
            "approval",
            APPROVAL,
            "--wait",
            "2",
            "--interval",
            "1",
        ],
    )
    .await;
    let seen = seen.lock().unwrap().clone();
    (
        output.status.code(),
        serde_json::from_slice(&output.stdout).ok(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
        seen,
    )
}

fn approval_reads(count: usize) -> Vec<String> {
    vec![format!("GET /v2/orgs/{ORG}/approvals/{APPROVAL}"); count]
}

#[tokio::test]
async fn config_approval_wait_stops_at_a_decision_or_expiry() {
    let pending = || (StatusCode::OK, approval_receipt("pending"));
    // `approved` stands for a status this CLI does not know yet.
    for (last, exit, diagnostic) in [
        ("applied", 0, None),
        ("rejected", 3, Some("the approval is rejected")),
        ("expired", 3, Some("the approval is expired")),
        ("approved", 3, Some("not counted as applied")),
    ] {
        let receipt = approval_receipt(last);
        let (code, printed, stderr, seen) =
            approval_wait(vec![pending(), (StatusCode::OK, receipt.clone())], None).await;
        assert_eq!(code, Some(exit), "{last}: {stderr}");
        assert_eq!(printed, Some(receipt), "{last}");
        assert_eq!(seen, approval_reads(2), "{last}");
        // A log gets the pending status once, as a plain line.
        assert!(
            stderr.starts_with("Approval is pending (0s)...\n"),
            "{last}: {stderr:?}"
        );
        assert!(!stderr.contains(['\r', '\x1b']), "{last}: {stderr:?}");
        match diagnostic {
            Some(diagnostic) => assert!(stderr.contains(diagnostic), "{last}: {stderr}"),
            None => assert_eq!(stderr, "Approval is pending (0s)...\n"),
        }
    }
}

#[tokio::test]
async fn config_approval_wait_ends_at_its_deadline_or_a_refusal() {
    // Still pending at the deadline: reads at 0 s and 1 s, but not at 2 s.
    let receipt = approval_receipt("pending");
    let (code, printed, stderr, seen) =
        approval_wait(vec![(StatusCode::OK, receipt.clone())], None).await;
    assert_eq!(code, Some(2), "{stderr}");
    assert_eq!(printed, Some(receipt.clone()));
    assert!(stderr.contains("still pending after 2 seconds"), "{stderr}");
    assert_eq!(seen, approval_reads(2));

    // A refusal while waiting ends the wait and prints no receipt.
    let (code, printed, stderr, seen) = approval_wait(
        vec![
            (StatusCode::OK, receipt),
            (
                StatusCode::NOT_FOUND,
                json!({"type": "urn:proofline:api:v2:not_found", "title": "Not Found", "status": 404}),
            ),
        ],
        None,
    )
    .await;
    assert_eq!(code, Some(1), "{stderr}");
    assert_eq!(printed, None);
    assert!(
        stderr.contains("urn:proofline:api:v2:not_found"),
        "{stderr}"
    );
    assert_eq!(seen, approval_reads(2));
}

#[tokio::test]
async fn config_approval_wait_preserves_only_receipts_before_its_deadline() {
    let pending = approval_receipt("pending");
    let applied = approval_receipt("applied");
    let (first_slow, second_slow) = tokio::join!(
        approval_wait(vec![(StatusCode::OK, applied.clone())], Some(0)),
        approval_wait(
            vec![(StatusCode::OK, pending.clone()), (StatusCode::OK, applied)],
            Some(1),
        ),
    );
    let (code, printed, stderr, seen) = second_slow;
    assert_eq!(code, Some(2), "{stderr}");
    assert_eq!(printed, Some(pending));
    assert_eq!(seen, approval_reads(2));

    let (code, printed, stderr, seen) = first_slow;
    assert_eq!(code, Some(1), "{stderr}");
    assert_eq!(printed, None);
    assert!(
        stderr.contains("no approval status was received"),
        "{stderr}"
    );
    assert_eq!(seen, approval_reads(1));
}

#[tokio::test]
async fn config_approval_refuses_an_environment_token_without_an_organization() {
    let (origin, seen) = approval_server(StatusCode::OK, approval_receipt("pending")).await;
    let directory = tempfile::tempdir().unwrap();
    for wait in [&[][..], &["--wait", "2"]] {
        let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"))
            .args(["--base-url", &origin.to_string()])
            .args(["config", "approval", APPROVAL])
            .args(wait)
            .env("PROOFLINE_TOKEN", TOKEN)
            .env_remove("PROOFLINE_ORGANIZATION_ID")
            .env("PROOFLINE_NO_UPDATE_CHECK", "1")
            .env("PATH", "")
            .current_dir(directory.path())
            .output()
            .await
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("--org or PROOFLINE_ORGANIZATION_ID"),
            "{output:?}"
        );
    }
    assert!(seen.lock().unwrap().is_empty());
}

fn enterprise_approval_command(origin: &Origin) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .args([
            "--base-url",
            &origin.to_string(),
            "config",
            "approval",
            APPROVAL,
        ])
        .args(["--enterprise", APPROVAL_ENTERPRISE])
        .env("PROOFLINE_TOKEN", ENTERPRISE_READ_GRANT)
        .env_remove("PROOFLINE_ORGANIZATION_ID")
        .env("PROOFLINE_NO_UPDATE_CHECK", "1");
    command
}

fn enterprise_approval_read() -> String {
    format!("GET /v2/enterprises/{APPROVAL_ENTERPRISE}/approvals/{APPROVAL}")
}

fn enterprise_approval_receipt(status: &str) -> Value {
    let mut receipt = json!({
        "id": APPROVAL,
        "status": status,
        "approval_categories": ["spend"],
        "changes": {"code_review_ceiling_microdollars": {"before": 20_000_000, "after": "[masked]"}},
        "expires_at": "2026-12-06T10:00:00Z",
    });
    if matches!(status, "applied" | "rejected") {
        receipt["decided_at"] = json!("2026-12-06T09:00:00Z");
    }
    receipt
}

#[tokio::test]
async fn config_approval_reads_an_enterprise_receipt_once() {
    for status in ["pending", "expired", "applied", "rejected"] {
        let receipt = enterprise_approval_receipt(status);
        let (origin, seen) = approval_sequence(
            ENTERPRISE_READ_GRANT,
            vec![(StatusCode::OK, receipt.clone())],
            None,
        )
        .await;
        let output = enterprise_approval_command(&origin).output().await.unwrap();
        assert!(output.status.success(), "{status}: {output:?}");
        let printed: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(printed, receipt);
        assert_eq!(*seen.lock().unwrap(), [enterprise_approval_read()]);
    }
}

#[tokio::test]
async fn config_approval_waits_on_the_same_enterprise_receipt_until_applied() {
    let receipt = enterprise_approval_receipt("applied");
    let (origin, seen) = approval_sequence(
        ENTERPRISE_READ_GRANT,
        vec![
            (StatusCode::OK, enterprise_approval_receipt("pending")),
            (StatusCode::OK, receipt.clone()),
        ],
        None,
    )
    .await;
    let output = enterprise_approval_command(&origin)
        .args(["--wait", "5", "--interval", "1"])
        .output()
        .await
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let printed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(printed, receipt);
    assert_eq!(*seen.lock().unwrap(), vec![enterprise_approval_read(); 2]);
}

#[tokio::test]
async fn config_approval_refuses_an_enterprise_with_an_organization_or_no_grant() {
    let (origin, seen) = approval_sequence(
        ENTERPRISE_READ_GRANT,
        vec![(StatusCode::OK, enterprise_approval_receipt("pending"))],
        None,
    )
    .await;
    let mut flag = enterprise_approval_command(&origin);
    flag.args(["--org", ORG]);
    let mut env = enterprise_approval_command(&origin);
    env.env("PROOFLINE_ORGANIZATION_ID", ORG);
    let mut no_grant = enterprise_approval_command(&origin);
    no_grant.env_remove("PROOFLINE_TOKEN");
    for (mut command, diagnostic) in [
        (flag, "takes no organization"),
        (env, "takes no organization"),
        (
            no_grant,
            "needs an enterprise grant: set it as PROOFLINE_TOKEN",
        ),
    ] {
        let output = command.output().await.unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(stderr.contains(diagnostic), "{stderr}");
    }
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn config_approval_reports_enterprise_target_and_scope_refusals() {
    let not_found = "urn:proofline:api:v2:not_found";
    let required_scope = "This operation needs an enterprise grant with the required scope or an administrator session.";
    for (status, problem, diagnostic) in [
        (
            StatusCode::NOT_FOUND,
            json!({"type": not_found, "title": "Not Found", "status": 404}),
            not_found,
        ),
        (
            StatusCode::FORBIDDEN,
            json!({"title": "forbidden", "status": 403, "detail": required_scope}),
            required_scope,
        ),
    ] {
        let (origin, seen) =
            approval_sequence(ENTERPRISE_READ_GRANT, vec![(status, problem)], None).await;
        let output = enterprise_approval_command(&origin).output().await.unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        assert!(stderr.contains(diagnostic), "{stderr}");
        assert!(!stderr.contains(ENTERPRISE_READ_GRANT), "{stderr}");
        assert_eq!(*seen.lock().unwrap(), [enterprise_approval_read()]);
    }
}

const PERSONAL_ASK_TOKEN: &str = "plp_ask_fixture";
#[tokio::test]
async fn ask_starts_and_reads_a_private_question_with_the_personal_grant_alone() {
    const INVESTIGATION: &str = "0190f3a0-0000-7000-8000-000000000044";
    let receipt = json!({
        "id": INVESTIGATION, "environment_id": "0190f3a0-0000-7000-8000-000000000045",
        "status": "RUNNING", "result": null
    });
    let asked: Arc<Mutex<Vec<Value>>> = Arc::default();
    let recorded = Arc::clone(&asked);
    let reads = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&reads);
    let served = receipt.clone();
    let routes = Router::new()
        .route(
            &format!("/api/v1/organizations/{ORG}/investigations/questions"),
            post(move |headers: HeaderMap, Json(body): Json<Value>| {
                let recorded = Arc::clone(&recorded);
                async move {
                    assert_eq!(
                        headers[header::AUTHORIZATION],
                        format!("Bearer {PERSONAL_ASK_TOKEN}")
                    );
                    recorded.lock().unwrap().push(body);
                    (
                        StatusCode::CREATED,
                        Json(json!({"outcome": "STARTED", "investigation_id": INVESTIGATION})),
                    )
                }
            }),
        )
        .route(
            &format!("/api/v1/organizations/{ORG}/investigations/questions/{INVESTIGATION}"),
            get(move |headers: HeaderMap| {
                let counted = Arc::clone(&counted);
                let served = served.clone();
                async move {
                    assert_eq!(
                        headers[header::AUTHORIZATION],
                        format!("Bearer {PERSONAL_ASK_TOKEN}")
                    );
                    counted.fetch_add(1, Ordering::SeqCst);
                    Json(served)
                }
            }),
        );
    let server = ConfigServer::with_token(Value::Null, routes, PERSONAL_ASK_TOKEN).await;
    let directory = tempfile::tempdir().unwrap();
    let args = [
        "ask",
        "--repo",
        "acme/api",
        "production: why did checkout fail?",
    ];
    let mut json_args = args.to_vec();
    json_args.push("--json");
    for args in [args.as_slice(), &json_args] {
        let output = cli_with_token(
            &server.origin,
            args,
            directory.path(),
            ORG,
            false,
            PERSONAL_ASK_TOKEN,
        )
        .await;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let printed: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(printed, receipt);
    }
    assert_eq!(server.frames.load(Ordering::SeqCst), 0);
    assert_eq!(reads.load(Ordering::SeqCst), 2);
    let asked = asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 2);
    assert_eq!(asked[0]["repository"], "acme/api");
    assert_eq!(asked[0]["question"], "production: why did checkout fail?");
    assert_eq!(asked[0]["request_key"], asked[1]["request_key"]);
    assert_eq!(asked[0]["request_key"].as_str().unwrap().len(), 64);
}

#[tokio::test]
async fn ask_blocks_on_a_refused_environment_start_without_another_call() {
    let directory = tempfile::tempdir().unwrap();
    for outcome in [
        json!({
            "outcome": "CHOOSE_ENVIRONMENT",
            "environments": [{"key": "prod", "name": "Production"}, {"key": "stage", "name": "Staging"}],
            "named": []
        }),
        json!({"outcome": "NO_ENVIRONMENT"}),
        json!({"outcome": "UNUSABLE_START", "detail": "The start is after the question was asked."}),
    ] {
        let served = outcome.clone();
        let routes = Router::new()
            .route(
                &format!("/api/v1/organizations/{ORG}/investigations/questions"),
                post(move || {
                    let served = served.clone();
                    async move { Json(served) }
                }),
            )
            .route(
                &format!("/api/v1/organizations/{ORG}/investigations/questions/{{id}}"),
                get(|| async { panic!("a refused start has no investigation to read") }),
            );
        let server = ConfigServer::with_token(
            configuration_result(json!({"status": "ANSWERED"})),
            routes,
            PERSONAL_ASK_TOKEN,
        )
        .await;
        for json_flag in [false, true] {
            let mut args = vec!["ask", "--repo", "acme/api", "why did checkout fail?"];
            if json_flag {
                args.push("--json");
            }
            let output = cli_with_token(
                &server.origin,
                &args,
                directory.path(),
                ORG,
                false,
                PERSONAL_ASK_TOKEN,
            )
            .await;
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            assert_eq!(
                serde_json::from_slice::<Value>(&output.stdout).unwrap(),
                outcome
            );
        }
        assert_eq!(server.frames.load(Ordering::SeqCst), 0, "{outcome}");
    }
}

#[tokio::test]
async fn ask_routes_code_questions_to_mcp_and_preserves_a_private_start_refusal() {
    let directory = tempfile::tempdir().unwrap();
    let pointer = json!({"environment_question": true, "detail": "Ask with a personal grant."});
    let code = json!({"status": "ANSWERED"});
    let args = ["ask", "--repo", "acme/api", "example"];
    for (status, data, token) in [
        (StatusCode::OK, &code, PERSONAL_ASK_TOKEN),
        (StatusCode::FORBIDDEN, &code, PERSONAL_ASK_TOKEN),
        (StatusCode::FORBIDDEN, &pointer, PERSONAL_ASK_TOKEN),
        (StatusCode::FORBIDDEN, &pointer, TOKEN),
    ] {
        let routes = Router::new().route(
            &format!("/api/v1/organizations/{ORG}/investigations/questions"),
            post(move |headers: HeaderMap| async move {
                assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {PERSONAL_ASK_TOKEN}"));
                let body = if status == StatusCode::OK {
                    json!({"outcome": "CODE_QUESTION"})
                } else {
                    json!({"title": "Forbidden", "status": 403, "detail": "Private beta admission required."})
                };
                (status, Json(body))
            }),
        );
        let result = configuration_result(data.clone());
        let server = ConfigServer::with_token(result.clone(), routes, token).await;
        let output =
            cli_with_token(&server.origin, &args, directory.path(), ORG, false, token).await;
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap(),
            result
        );
        assert_eq!(server.requests()[0]["name"], "ask_codebase");
        if data == &pointer && token == PERSONAL_ASK_TOKEN {
            assert!(!output.status.success());
            assert!(
                String::from_utf8_lossy(&output.stderr)
                    .contains("Private beta admission required.")
            );
        } else {
            assert!(output.status.success(), "{output:?}");
        }
    }
}

#[tokio::test]
async fn fix_and_session_private_beta_refusals_direct_admin_to_settings() {
    let expected = format!("Fixes are in private beta. {PRIVATE_BETA_GUIDANCE}");

    let body = json!({
        "ok": false,
        "error": {
            "code": "PRIVATE_BETA_REQUIRED",
            "message": "Fixes are in private beta. An organization administrator can request access in Settings -> Organization -> Private beta.",
            "retryable": false
        }
    });
    let mcp_result = json!({
        "isError": true,
        "structuredContent": body,
        "content": [{"type": "text", "text": body.to_string()}]
    });
    let server = ConfigServer::start(mcp_result.clone()).await;
    for args in [
        vec!["fix", "context", SELECTED_REVIEW],
        vec![
            "fix",
            "verify",
            "--review",
            SELECTED_REVIEW,
            "--findings",
            SELECTED_REVIEW,
            "--commit",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ],
        vec!["fix", "status", SELECTED_REVIEW],
    ] {
        let output = cli(&server.origin, &args).await;
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap(),
            mcp_result
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(&expected), "{args:?}: {stderr}");
        assert_eq!(stderr.matches("Settings").count(), 1, "{args:?}: {stderr}");
        assert!(!stderr.contains(TOKEN), "{stderr}");
    }

    let app = Router::new().fallback(|| async {
        (
            StatusCode::FORBIDDEN,
            Json(json!({
                "title": "forbidden",
                "status": 403,
                "detail": "Fixes are in private beta. An organization administrator can request access in Settings → Organization → Private beta.",
                "code": "private_beta_required"
            })),
        )
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let rest_server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    for args in [
        vec!["fix-prompt", SELECTED_REVIEW],
        vec!["session", "prompt", SELECTED_REVIEW],
    ] {
        let output = cli(&origin, &args).await;
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(&expected), "{args:?}: {stderr}");
        assert_eq!(stderr.matches("Settings").count(), 1, "{args:?}: {stderr}");
        assert!(!stderr.contains("proofline login"), "{args:?}: {stderr}");
        assert!(!stderr.contains(TOKEN), "{stderr}");
    }
    rest_server.abort();
}

#[tokio::test]
async fn ask_coded_private_beta_refusal_skips_mcp_and_directs_admin_to_settings() {
    let directory = tempfile::tempdir().unwrap();
    let routes = Router::new().route(
        &format!("/api/v1/organizations/{ORG}/investigations/questions"),
        post(|| async {
            (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "title": "forbidden",
                    "status": 403,
                    "detail": "Investigations are in private beta for this organization. An organization administrator can request access in the console.",
                    "code": "private_beta_required"
                })),
            )
        }),
    );
    let server = ConfigServer::with_token(
        configuration_result(json!({"status": "ANSWERED"})),
        routes,
        PERSONAL_ASK_TOKEN,
    )
    .await;
    let output = cli_with_token(
        &server.origin,
        &["ask", "--repo", "acme/api", "why did checkout fail?"],
        directory.path(),
        ORG,
        false,
        PERSONAL_ASK_TOKEN,
    )
    .await;
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(server.requests().is_empty(), "should not fall back to MCP");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&format!(
            "Investigations are in private beta for this organization. {PRIVATE_BETA_GUIDANCE}"
        )),
        "{stderr}"
    );
    assert!(!stderr.contains("in the console."), "{stderr}");
}

#[tokio::test]
async fn guidance_off_a_terminal_and_with_json_prints_the_unchanged_document() {
    let guidance = json!({"repository_id": REPOSITORY, "additional_prompt": null,
        "rules": [{"owner": "organization", "name": "style", "revision": 1, "blocks_merge": false,
                   "path_globs": [], "untrusted_text": "Prefer small PRs."}]});
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&requests);
    let body = guidance.clone();
    let app = Router::new().fallback(move |request: axum::extract::Request| {
        let seen = Arc::clone(&seen);
        let body = body.clone();
        async move {
            let path = request.uri().path().to_owned();
            seen.lock().unwrap().push(path.clone());
            if path.ends_with("/review-repository-source") {
                return Json(json!({"repository_id": REPOSITORY}));
            }
            if path.ends_with("/review-guidance") {
                return Json(body);
            }
            Json(json!({}))
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let checkout = tempfile::tempdir().unwrap();
    for args in [
        ["init", "--quiet"].as_slice(),
        &["remote", "add", "origin", "git@github.com:owner/repo.git"],
    ] {
        let status = tokio::process::Command::new("git")
            .args(args)
            .current_dir(checkout.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .status()
            .await
            .unwrap();
        assert!(status.success());
    }
    let path = format!("/api/v1/organizations/{ORG}/repositories/{REPOSITORY}/review-guidance");
    for args in [vec!["guidance"], vec!["guidance", "--json"]] {
        let output = cli_with_git(&origin, &args, checkout.path()).await;
        assert!(output.status.success(), "{args:?}: {output:?}");
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap(),
            guidance,
            "{args:?}"
        );
        let reads: Vec<String> = requests
            .lock()
            .unwrap()
            .drain(..)
            .filter(|sent| sent.ends_with("/review-guidance"))
            .collect();
        assert_eq!(reads, std::slice::from_ref(&path), "{args:?}");
    }
    server.abort();
}

/// A remote host that settles no provider is resolved under the provider the
/// organization registers for it, GitHub asked first. A recognized host and
/// an explicit choice each cost one read. An unregistered host names both
/// ways to choose.
#[tokio::test]
async fn an_unrecognized_remote_host_takes_the_provider_the_organization_registers() {
    type Case = (
        &'static str,
        Option<&'static str>,
        &'static [&'static str],
        &'static [&'static str],
    );
    let registered = Arc::new(Mutex::new(String::new()));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let (answers, seen) = (Arc::clone(&registered), Arc::clone(&requests));
    let app = Router::new().fallback(move |request: axum::extract::Request| {
        let (answers, seen) = (Arc::clone(&answers), Arc::clone(&seen));
        async move {
            if !request.uri().path().ends_with("/review-repository-source") {
                return Json(json!({"repository_id": REPOSITORY, "rules": []})).into_response();
            }
            let query = request.uri().query().unwrap_or_default().to_owned();
            seen.lock().unwrap().push(query.clone());
            if query == *answers.lock().unwrap() {
                return Json(json!({"repository_id": REPOSITORY})).into_response();
            }
            (
                StatusCode::NOT_FOUND,
                Json(json!({"type": "urn:proofline:api:v2:not_found", "title": "Not Found",
                    "status": 404, "detail": "repository not found", "code": "repository_not_found"})),
            )
                .into_response()
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let query = |provider: &str, host: &str| {
        format!("provider={provider}&host={host}&full_name=team%2Fsub%2Fapi")
    };
    let asked = |providers: &[&str], host: &str| -> Vec<String> {
        providers
            .iter()
            .map(|provider| query(provider, host))
            .collect()
    };
    // (remote host, registered provider, extra arguments, providers asked)
    let cases: [Case; 7] = [
        ("gitlab.com", Some("gitlab"), &[], &["gitlab"]),
        (
            "code.example.test",
            Some("gitlab"),
            &[],
            &["github", "gitlab"],
        ),
        ("ghe.example.test", Some("github"), &[], &["github"]),
        (
            "git.example.test",
            Some("git"),
            &[],
            &["github", "gitlab", "git"],
        ),
        (
            "code.example.test",
            Some("gitlab"),
            &["--source-provider", "gitlab"],
            &["gitlab"],
        ),
        // The explicit choice wins even where the organization registers another.
        (
            "code.example.test",
            Some("gitlab"),
            &["--source-provider", "github"],
            &["github"],
        ),
        ("code.example.test", None, &[], &["github", "gitlab", "git"]),
    ];
    for (host, provider, extra, expected) in cases {
        let checkout = tempfile::tempdir().unwrap();
        let remote = format!("git@{host}:team/sub/api.git");
        for args in [
            ["init", "--quiet"].as_slice(),
            &["remote", "add", "origin", &remote],
        ] {
            let status = tokio::process::Command::new("git")
                .args(args)
                .current_dir(checkout.path())
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .status()
                .await
                .unwrap();
            assert!(status.success());
        }
        *registered.lock().unwrap() = provider
            .map(|provider| query(provider, host))
            .unwrap_or_default();
        let mut args = vec!["guidance", "--json"];
        args.extend_from_slice(extra);
        let output = cli_with_git(&origin, &args, checkout.path()).await;
        assert_eq!(
            std::mem::take(&mut *requests.lock().unwrap()),
            asked(expected, host),
            "{host} {extra:?}"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        let resolves = provider.is_some_and(|provider| expected.last() == Some(&provider));
        assert_eq!(
            output.status.success(),
            resolves,
            "{host} {extra:?}: {stderr}"
        );
        if provider.is_none() {
            assert!(
                stderr.contains("registers no repository team/sub/api on code.example.test")
                    && stderr.contains("--source-provider")
                    && stderr.contains("PROOFLINE_SOURCE_PROVIDER"),
                "{stderr}"
            );
        }
    }
    server.abort();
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

/// Give each expected command the running binary and selected test service.
fn on(origin: &str, text: &str) -> String {
    text.replace(
        "proofline --org",
        &format!("{} --base-url {origin} --org", program_word()),
    )
}

/// Runs git in `dir` without user or system configuration and returns its
/// trimmed output.
fn git_at(dir: &std::path::Path, args: &[&str]) -> String {
    let output = std::process::Command::new("git")
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.test",
            "-c",
            "init.defaultBranch=main",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

/// Commits `files` in `dir`, on `parent` when one is named, and returns the
/// commit.
fn commit_files(
    dir: &std::path::Path,
    parent: Option<&str>,
    files: &[(&str, &str)],
    message: &str,
) -> String {
    if let Some(parent) = parent {
        git_at(dir, &["checkout", "--quiet", "--detach", parent]);
    }
    for (path, text) in files {
        let path = dir.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    git_at(dir, &["add", "--all"]);
    git_at(dir, &["commit", "--quiet", "-m", message]);
    git_at(dir, &["rev-parse", "HEAD"])
}

#[tokio::test]
async fn reviews_overlap_groups_open_pull_requests_by_what_they_add() {
    let root = tempfile::tempdir().unwrap();
    let work = root.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    git_at(root.path(), &["init", "--quiet", "--bare", "origin.git"]);
    git_at(&work, &["init", "--quiet"]);
    let client = "export class Client {\n  async waitForReview(id: string) {}\n}\n";
    let main = commit_files(&work, None, &[("src/client.ts", client)], "Start");
    let cancel = commit_files(
        &work,
        Some(&main),
        &[(
            "src/client.ts",
            "export class Client {\n  async waitForReview(id: string, { signal }: { signal?: AbortSignal } = {}) {\n    signal?.throwIfAborted();\n    signal?.addEventListener('abort', stop);\n  }\n}\n",
        )],
        "Let callers cancel waitForReview",
    );
    let abort = commit_files(
        &work,
        Some(&main),
        &[(
            "src/client.ts",
            "export class Client {\n  async waitForReview(id: string, options: { abortSignal?: AbortSignal }) {\n    if (options.abortSignal?.aborted) throw options.abortSignal.reason;\n    options.abortSignal?.addEventListener('abort', stop);\n  }\n}\n",
        )],
        "Abort a review wait",
    );
    let budget = commit_files(
        &work,
        Some(&main),
        &[
            (
                "src/coverage.ts",
                "export const budget = (report: Report) => MAX_UPLOAD_BYTES - encodedSize(report);\n",
            ),
            // Tests say how a change is checked, so they do not make it overlap.
            (
                "tests/coverage.test.ts",
                "abortSignal waitForReview addEventListener cancel throwIfAborted\n",
            ),
        ],
        "Bound coverage reads by the upload budget",
    );
    git_at(&work, &["remote", "add", "origin", "../origin.git"]);
    git_at(
        &work,
        &[
            "push",
            "--quiet",
            "origin",
            &format!("{main}:refs/heads/main"),
        ],
    );
    for (number, head) in [(1, &cancel), (2, &abort), (3, &budget), (4, &cancel)] {
        git_at(
            &work,
            &[
                "push",
                "--quiet",
                "origin",
                &format!("{head}:refs/pull/{number}/head"),
            ],
        );
    }
    let missing = "e".repeat(40);
    let row = |number: u64, title: &str, state: &str, head: Value| {
        json!({
            "id": Uuid::now_v7(), "kind": "PULL_REQUEST", "status": "COMPLETED",
            "pull_request_number": number, "pull_request_title": title,
            "pull_request_state": state, "head_commit_sha": head, "source_provider": "github",
        })
    };
    // Newest first, as the review list orders them.
    let pages = [
        json!({"items": [
            row(2, "Abort a review wait", "OPEN", json!(abort)),
            row(4, "Cancel a review wait (closed)", "CLOSED", json!(cancel)),
            row(1, "Let callers cancel waitForReview with an AbortSignal", "OPEN", json!(cancel)),
        ], "next_cursor": "c2", "truncated": false, "filters": {"repositories": []}}),
        json!({"items": [
            row(3, "Bound coverage reads by the upload budget", "OPEN", json!(budget)),
            row(5, "Deleted branch", "OPEN", json!(missing)),
            row(6, "Patch review", "OPEN", json!("not-a-commit")),
            row(7, "No head", "OPEN", Value::Null),
        ], "next_cursor": null, "truncated": false, "filters": {"repositories": []}}),
    ];
    // Above zero, every page leads to another, to reach the page bound.
    let endless = Arc::new(AtomicUsize::new(0));
    let pages_read = Arc::clone(&endless);
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&requests);
    let app = Router::new().fallback(move |request: axum::extract::Request| {
        let uri = request.uri().to_string();
        seen.lock().unwrap().push(uri.clone());
        let body = if uri.contains("/review-repository-source?") {
            json!({"repository_id": REPOSITORY})
        } else if uri.ends_with("/reviews?limit=1") {
            json!({"items": [], "next_cursor": null, "truncated": false,
                "filters": {"repositories": [{"id": REPOSITORY, "name": "acme/api"}]}})
        } else if pages_read.load(Ordering::SeqCst) > 0 {
            let page = pages_read.fetch_add(1, Ordering::SeqCst);
            json!({"items": [], "next_cursor": format!("p{page}"), "truncated": false,
                "filters": {"repositories": []}})
        } else if uri.contains("cursor=c2") {
            pages[1].clone()
        } else {
            pages[0].clone()
        };
        std::future::ready(Json(body))
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let overlap = |args: &'static [&'static str], directory: std::path::PathBuf| {
        let origin = origin.clone();
        async move {
            let mut all = vec!["reviews", "overlap"];
            all.extend(args);
            cli_with_git(&origin, &all, &directory).await
        }
    };
    let failure = |output: &std::process::Output| {
        assert!(!output.status.success(), "{output:?}");
        String::from_utf8_lossy(&output.stderr).into_owned()
    };
    let numbers = |list: &Value| -> Vec<u64> {
        list.as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["number"].as_u64().unwrap())
            .collect()
    };

    // A remote whose default branch is unknown stops the command before any
    // request, with the fix.
    git_at(
        root.path(),
        &[
            "clone",
            "--quiet",
            "--no-local",
            "origin.git",
            "unreachable",
        ],
    );
    let unreachable = root.path().join("unreachable");
    git_at(&unreachable, &["remote", "add", "other", "../missing.git"]);
    let output = overlap(
        &["--repo", "acme/api", "--remote", "other"],
        unreachable.clone(),
    )
    .await;
    assert!(failure(&output).contains("run `git remote set-head other --auto`"));
    assert!(requests.lock().unwrap().is_empty());

    // An unreachable remote: nothing can be fetched, so every open pull
    // request is skipped with the reason, and the command still answers.
    git_at(
        &unreachable,
        &["remote", "set-url", "origin", "../missing.git"],
    );
    let output = overlap(&["--repo", "acme/api", "--json"], unreachable.clone()).await;
    assert!(output.status.success(), "{output:?}");
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(document["compared"], 0);
    assert_eq!(numbers(&document["skipped"]), [1, 2, 3, 5, 6, 7]);
    for entry in document["skipped"].as_array().unwrap().iter().take(4) {
        assert!(
            entry["reason"]
                .as_str()
                .unwrap()
                .contains("could not be fetched"),
            "{entry}"
        );
    }
    requests.lock().unwrap().clear();

    // Like a network clone, this one has no pull request head until the
    // command fetches it, and it maps pull request refs to tracking refs, which
    // the command must not touch.
    git_at(
        root.path(),
        &["clone", "--quiet", "--no-local", "origin.git", "checkout"],
    );
    let checkout = root.path().join("checkout");
    git_at(
        &checkout,
        &[
            "config",
            "--add",
            "remote.origin.fetch",
            "+refs/pull/*/head:refs/remotes/origin/pr/*",
        ],
    );
    let present = |sha: &str| {
        std::process::Command::new("git")
            .args(["cat-file", "-e", &format!("{sha}^{{commit}}")])
            .current_dir(&checkout)
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap()
            .success()
    };
    assert!(!present(&cancel) && !present(&abort) && !present(&budget));
    let refs_before = git_at(&checkout, &["for-each-ref"]);
    let output = overlap(&["--repo", "acme/api", "--json"], checkout.clone()).await;
    assert!(output.status.success(), "{output:?}");
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(document["repository"], "acme/api");
    assert_eq!(document["compared"], 3, "{document}");
    let groups: Vec<Vec<u64>> = document["groups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|group| numbers(&group["pull_requests"]))
        .collect();
    assert_eq!(groups, [[1, 2]], "{document}");
    assert!(
        document["groups"][0]["shared"]
            .as_array()
            .unwrap()
            .iter()
            .any(|term| term == "abortsignal"),
        "{document}"
    );
    assert_eq!(numbers(&document["skipped"]), [5, 6, 7], "{document}");
    assert_eq!(
        document["skipped"][0]["reason"],
        format!("head commit {missing} is not in this checkout")
    );
    assert_eq!(
        document["skipped"][1]["reason"],
        "its latest review's head \"not-a-commit\" is not a commit"
    );
    assert_eq!(
        document["skipped"][2]["reason"],
        "its latest review records no head commit"
    );
    assert_eq!(document["truncated"], false);
    let list = format!(
        "/api/v1/organizations/{ORG}/reviews?limit=50&repository={REPOSITORY}&kind=PULL_REQUEST&include_filters=false"
    );
    assert_eq!(
        std::mem::take(&mut *requests.lock().unwrap()),
        [
            format!("/api/v1/organizations/{ORG}/reviews?limit=1"),
            list.clone(),
            format!("{list}&cursor=c2"),
        ]
    );
    // The heads were fetched as commits only: no ref, FETCH_HEAD or file changed.
    assert!(present(&cancel) && present(&abort) && present(&budget));
    assert_eq!(git_at(&checkout, &["for-each-ref"]), refs_before);
    assert!(!checkout.join(".git/FETCH_HEAD").exists());
    assert_eq!(git_at(&checkout, &["status", "--porcelain"]), "");

    // A clone URL resolves on its host under its provider, as other
    // repository commands do.
    let output = overlap(
        &[
            "--repo",
            "https://github.com/acme/api.git",
            "--pr",
            "2",
            "--json",
        ],
        checkout.clone(),
    )
    .await;
    assert!(output.status.success(), "{output:?}");
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(document["pull_request"]["number"], 2);
    let overlaps = document["overlaps"].as_array().unwrap();
    assert_eq!(numbers(&document["overlaps"]), [1], "{document}");
    assert!(overlaps[0]["similarity"].as_f64().unwrap() >= 0.3);
    assert_eq!(
        requests.lock().unwrap()[0],
        format!(
            "/api/v1/organizations/{ORG}/review-repository-source?provider=github&host=github.com&full_name=acme%2Fapi&history=true"
        )
    );

    // A remote that names another repository, as `origin` does in a fork's
    // checkout, is named on stderr, since heads and the base come from it.
    git_at(
        &checkout,
        &[
            "remote",
            "add",
            "fork",
            "https://github.invalid/someone/api.git",
        ],
    );
    git_at(&checkout, &["update-ref", "refs/remotes/fork/HEAD", &main]);
    let output = overlap(
        &["--repo", "acme/api", "--remote", "fork", "--json"],
        checkout.clone(),
    )
    .await;
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("Git remote \"fork\" names someone/api, not acme/api"),
        "{output:?}"
    );
    let output = overlap(&["--repo", "acme/api", "--pr", "4"], checkout.clone()).await;
    assert!(failure(&output).contains("#4 is not an open pull request with a review in acme/api"));
    let output = overlap(&["--repo", "acme/api", "--pr", "6"], checkout.clone()).await;
    assert!(failure(&output).contains(
        "#6 cannot be compared: its latest review's head \"not-a-commit\" is not a commit"
    ));
    let output = overlap(
        &["--repo", "acme/api", "--threshold", "1.5"],
        checkout.clone(),
    )
    .await;
    assert!(failure(&output).contains("--threshold takes a number between 0 and 1"));

    // The list stops after 20 pages, and says so rather than call an older
    // pull request closed.
    requests.lock().unwrap().clear();
    endless.store(1, Ordering::SeqCst);
    let output = overlap(&["--repo", "acme/api", "--pr", "999"], checkout.clone()).await;
    assert!(
        failure(&output).contains(
            "#999 is not among the 1000 most recently reviewed pull requests of acme/api"
        )
    );
    let listed = requests
        .lock()
        .unwrap()
        .iter()
        .filter(|uri| uri.contains("limit=50"))
        .count();
    assert_eq!(listed, 20);
    server.abort();
}

#[tokio::test]
async fn reviews_overlap_leaves_a_checked_out_submodule_alone() {
    let root = tempfile::tempdir().unwrap();
    git_at(root.path(), &["init", "--quiet", "--bare", "lib.git"]);
    git_at(root.path(), &["init", "--quiet", "--bare", "app.git"]);
    for dir in ["libwork", "appwork"] {
        std::fs::create_dir_all(root.path().join(dir)).unwrap();
        git_at(&root.path().join(dir), &["init", "--quiet"]);
    }
    let lib = root.path().join("libwork");
    let app = root.path().join("appwork");
    commit_files(&lib, None, &[("a.txt", "a\n")], "a");
    git_at(
        &lib,
        &["push", "--quiet", "../lib.git", "HEAD:refs/heads/main"],
    );
    git_at(
        &app,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "--quiet",
            "add",
            "../lib.git",
            "lib",
        ],
    );
    let main = commit_files(&app, None, &[("app.txt", "app\n")], "Add lib");
    git_at(
        &app,
        &[
            "push",
            "--quiet",
            "../app.git",
            &format!("{main}:refs/heads/main"),
        ],
    );
    // The checkout's submodule has only the first library commit.
    git_at(
        root.path(),
        &[
            "-c",
            "protocol.file.allow=always",
            "clone",
            "--quiet",
            "--no-local",
            "--recurse-submodules",
            "app.git",
            "checkout",
        ],
    );
    let checkout = root.path().join("checkout");
    git_at(&checkout, &["config", "protocol.file.allow", "always"]);
    commit_files(&lib, None, &[("b.txt", "b\n")], "b");
    git_at(
        &lib,
        &["push", "--quiet", "../lib.git", "HEAD:refs/heads/main"],
    );
    git_at(
        &app.join("lib"),
        &[
            "-c",
            "protocol.file.allow=always",
            "pull",
            "--quiet",
            "origin",
            "main",
        ],
    );
    git_at(&app, &["add", "lib"]);
    git_at(&app, &["commit", "--quiet", "-m", "Bump lib"]);
    let bump = git_at(&app, &["rev-parse", "HEAD"]);
    git_at(
        &app,
        &[
            "push",
            "--quiet",
            "../app.git",
            &format!("{bump}:refs/pull/1/head"),
        ],
    );

    let page = json!({"items": [{
        "id": Uuid::now_v7(), "kind": "PULL_REQUEST", "status": "COMPLETED", "created_at": "2026-12-19T00:00:00Z",
        "pull_request_number": 1, "pull_request_title": "Bump lib", "pull_request_state": "OPEN",
        "head_commit_sha": bump, "source_provider": "github",
    }], "next_cursor": null, "truncated": false, "filters": {"repositories": [{"id": REPOSITORY, "name": "acme/app"}]}});
    let app_router = Router::new()
        .fallback(move |_: axum::extract::Request| std::future::ready(Json(page.clone())));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app_router).await.unwrap() });

    let submodule_refs = git_at(&checkout.join("lib"), &["for-each-ref"]);
    let output = cli_with_git(
        &origin,
        &["reviews", "overlap", "--repo", "acme/app", "--json"],
        &checkout,
    )
    .await;
    assert!(output.status.success(), "{output:?}");
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(document["compared"], 1, "{document}");
    assert_eq!(
        git_at(&checkout.join("lib"), &["for-each-ref"]),
        submodule_refs
    );
    assert!(!checkout.join(".git/modules/lib/FETCH_HEAD").exists());
    server.abort();
}

#[tokio::test]
async fn reviews_overlap_compares_with_the_remotes_current_default_branch() {
    let root = tempfile::tempdir().unwrap();
    let work = root.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    git_at(root.path(), &["init", "--quiet", "--bare", "origin.git"]);
    git_at(&work, &["init", "--quiet"]);
    git_at(&work, &["remote", "add", "origin", "../origin.git"]);
    let first = commit_files(&work, None, &[("README.md", "app\n")], "Start");
    git_at(
        &work,
        &[
            "push",
            "--quiet",
            "origin",
            &format!("{first}:refs/heads/main"),
        ],
    );
    // The checkout's tracking ref stays at the first commit.
    git_at(
        root.path(),
        &["clone", "--quiet", "--no-local", "origin.git", "checkout"],
    );
    let checkout = root.path().join("checkout");
    let retries = "export const retryPolicy = { backoffJitter: true, maxRetries: 5, retryableStatuses: [429, 503], circuitBreaker: 'halfOpen' };\n";
    let second = commit_files(
        &work,
        Some(&first),
        &[("src/retry.ts", retries)],
        "Add a retry policy",
    );
    git_at(
        &work,
        &[
            "push",
            "--quiet",
            "origin",
            &format!("{second}:refs/heads/main"),
        ],
    );
    let coverage = commit_files(
        &work,
        Some(&second),
        &[(
            "src/coverage.ts",
            "export const coverageBudget = uploadBytes - encodedReport;\n",
        )],
        "Bound coverage uploads",
    );
    let docs = commit_files(
        &work,
        Some(&second),
        &[("src/locale.ts", "export const localeFallback = 'en-GB';\n")],
        "Choose a locale fallback",
    );
    for (number, head) in [(1, &coverage), (2, &docs)] {
        git_at(
            &work,
            &[
                "push",
                "--quiet",
                "origin",
                &format!("{head}:refs/pull/{number}/head"),
            ],
        );
    }
    let row = |number: u64, title: &str, head: &str| {
        json!({
            "id": Uuid::now_v7(), "kind": "PULL_REQUEST", "status": "COMPLETED",
            "created_at": "2026-12-19T00:00:00Z", "pull_request_number": number,
            "pull_request_title": title, "pull_request_state": "OPEN",
            "head_commit_sha": head, "source_provider": "github",
        })
    };
    let page = json!({
        "items": [row(1, "Bound coverage uploads", &coverage), row(2, "Choose a locale fallback", &docs)],
        "next_cursor": null, "truncated": false,
        "filters": {"repositories": [{"id": REPOSITORY, "name": "acme/app"}]},
    });
    let app = Router::new()
        .fallback(move |_: axum::extract::Request| std::future::ready(Json(page.clone())));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let refs_before = git_at(&checkout, &["for-each-ref"]);
    let output = cli_with_git(
        &origin,
        &[
            "reviews",
            "overlap",
            "--repo",
            "acme/app",
            "--threshold",
            "0.1",
            "--json",
        ],
        &checkout,
    )
    .await;
    assert!(output.status.success(), "{output:?}");
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    // Compared with the stale tracking ref, both diffs would carry the retry
    // policy and group; compared with the remote's default branch, neither does.
    assert_eq!(document["compared"], 2, "{document}");
    assert_eq!(document["groups"], json!([]), "{document}");
    assert_eq!(git_at(&checkout, &["for-each-ref"]), refs_before);
    assert_eq!(git_at(&checkout, &["rev-parse", "origin/main"]), first);
    server.abort();
}
