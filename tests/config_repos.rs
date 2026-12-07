//! `proofline config overrides` and `proofline config repos` against a loopback
//! stand-in: single-page API v2 reads, filter forwarding, contract checking,
//! refusal guidance, and token silence.

use std::collections::VecDeque;
use std::path::Path;
use std::process::Output;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::IntoResponse;
use axum::{Json, Router};
use serde_json::{Value, json};
use tokio::process::Command;

const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
const REPO_A: &str = "0190f3a0-0000-7000-8000-000000000021";
const REPO_B: &str = "0190f3a0-0000-7000-8000-000000000022";
const TOKEN: &str = "pld_secret_config_repos_token";

#[derive(Debug)]
struct RecordedRequest {
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
}

#[derive(Clone)]
struct StubReply {
    status: StatusCode,
    retry_after: Option<&'static str>,
    body: Value,
}

type Received = Arc<Mutex<Vec<RecordedRequest>>>;

async fn serve_sequence(replies: Vec<StubReply>) -> (String, Received) {
    let received = Received::default();
    let seen = Arc::clone(&received);
    let queue = Arc::new(Mutex::new(VecDeque::from(replies)));
    let app = Router::new().fallback(
        move |method: Method, uri: Uri, headers: HeaderMap, body: Bytes| {
            let seen = Arc::clone(&seen);
            let queue = Arc::clone(&queue);
            async move {
                seen.lock().unwrap().push(RecordedRequest {
                    method,
                    uri,
                    headers,
                    body,
                });
                let reply = queue.lock().unwrap().pop_front().unwrap_or(StubReply {
                    status: StatusCode::INTERNAL_SERVER_ERROR,
                    retry_after: None,
                    body: json!({"detail": "unexpected extra request"}),
                });
                let mut response = (reply.status, Json(reply.body)).into_response();
                if let Some(seconds) = reply.retry_after {
                    response
                        .headers_mut()
                        .insert(header::RETRY_AFTER, HeaderValue::from_static(seconds));
                }
                response
            }
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (origin, received)
}

async fn serve_ok(body: Value) -> (String, Received) {
    serve_sequence(vec![StubReply {
        status: StatusCode::OK,
        retry_after: None,
        body,
    }])
    .await
}

fn cli(origin: &str, directory: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .kill_on_drop(true)
        .args(["--base-url", origin])
        .env_remove("PROOFLINE_ORGANIZATION_ID")
        .env_remove("PROOFLINE_CLERK_DISCOVERY")
        .env_remove("PROOFLINE_CLERK_CLIENT_ID")
        .env_remove("PROOFLINE_CLERK_ISSUER")
        .env("PROOFLINE_TOKEN", TOKEN)
        .env("XDG_CONFIG_HOME", directory)
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/proofline-test-unavailable-bus",
        )
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env("PATH", "")
        .current_dir(directory);
    command
}

async fn run_cli(mut command: Command) -> Output {
    let output = tokio::time::timeout(Duration::from_secs(15), command.output())
        .await
        .expect("CLI subprocess timed out")
        .unwrap();
    for stream in [&output.stdout, &output.stderr] {
        assert!(
            !String::from_utf8_lossy(stream).contains(TOKEN),
            "CLI leaked PROOFLINE_TOKEN: {output:?}"
        );
    }
    output
}

fn assert_auth_get(request: &RecordedRequest, expected_uri: &str) {
    assert_eq!(request.method, Method::GET);
    assert_eq!(request.uri.to_string(), expected_uri);
    assert_eq!(
        request.headers[header::AUTHORIZATION],
        format!("Bearer {TOKEN}")
    );
    assert_eq!(request.headers[header::ACCEPT], "application/json");
    assert!(request.body.is_empty());
}

#[tokio::test]
async fn config_overrides_forwards_filters_preserves_unknown_fields_and_follows_empty_pages() {
    let directory = tempfile::tempdir().unwrap();
    let group_page = json!({
        "items": [
            {
                "key": "strictness",
                "count": 2,
                "repositories": [
                    {
                        "repository_id": REPO_A,
                        "full_name": "acme/api",
                        "source": "api",
                        "future_item_field": "retained"
                    }
                ]
            }
        ],
        "next_cursor": "c1",
        "future_page_field": {"kept": true}
    });
    let key_page = json!({
        "items": [
            {
                "repository_id": REPO_A,
                "full_name": "acme/api",
                "source": "file",
                "file_source": {
                    "path": ".proofline.yaml",
                    "commit_sha": "0123456789abcdef0123456789abcdef01234567",
                    "line": 12
                },
                "future_item_field": "retained"
            },
            {
                "repository_id": REPO_B,
                "full_name": "acme/web",
                "source": "api",
                "key": "extra_additive_field",
                "count": 1,
                "repositories": []
            }
        ],
        "next_cursor": "c2"
    });
    let empty_key_page = json!({
        "items": [],
        "next_cursor": "c3",
        "future_empty_note": "continue_traversal"
    });

    let (origin, received) = serve_sequence(vec![
        StubReply {
            status: StatusCode::OK,
            retry_after: None,
            body: group_page.clone(),
        },
        StubReply {
            status: StatusCode::OK,
            retry_after: None,
            body: key_page.clone(),
        },
        StubReply {
            status: StatusCode::OK,
            retry_after: None,
            body: empty_key_page.clone(),
        },
    ])
    .await;

    let mut first = cli(&origin, directory.path());
    first.args(["--org", ORG, "config", "overrides"]);
    let first_out = run_cli(first).await;
    assert!(first_out.status.success(), "{first_out:?}");
    assert!(first_out.stderr.is_empty(), "{first_out:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&first_out.stdout).unwrap(),
        group_page
    );

    let mut second = cli(&origin, directory.path());
    second.args([
        "--org",
        ORG,
        "config",
        "overrides",
        "--key",
        " strictness ",
        "--limit",
        "10",
        "--cursor",
        "c1",
    ]);
    let second_out = run_cli(second).await;
    assert!(second_out.status.success(), "{second_out:?}");
    assert!(second_out.stderr.is_empty(), "{second_out:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&second_out.stdout).unwrap(),
        key_page
    );

    let mut third = cli(&origin, directory.path());
    third.args([
        "--org",
        ORG,
        "config",
        "overrides",
        "--key",
        "strictness",
        "--cursor",
        "c2",
    ]);
    let third_out = run_cli(third).await;
    assert!(third_out.status.success(), "{third_out:?}");
    assert!(third_out.stderr.is_empty(), "{third_out:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&third_out.stdout).unwrap(),
        empty_key_page
    );

    let requests = received.lock().unwrap();
    assert_eq!(requests.len(), 3);
    assert_auth_get(&requests[0], &format!("/v2/orgs/{ORG}/config/overrides"));
    assert_auth_get(
        &requests[1],
        &format!("/v2/orgs/{ORG}/config/overrides?key=strictness&limit=10&cursor=c1"),
    );
    assert_auth_get(
        &requests[2],
        &format!("/v2/orgs/{ORG}/config/overrides?key=strictness&cursor=c2"),
    );
}

#[tokio::test]
async fn config_repos_forwards_reviewed_search_limit_and_cursor() {
    let directory = tempfile::tempdir().unwrap();
    let page = json!({
        "items": [
            {
                "repository_id": REPO_B,
                "full_name": "acme/web-portal",
                "enabled": false,
                "overrides": {
                    "enabled": "file",
                    "strictness": "api"
                },
                "file_overrides_known": true,
                "future_repo_field": 7
            }
        ],
        "next_cursor": "c2",
        "future_page_field": "kept"
    });
    let final_page = json!({
        "items": [],
        "next_cursor": null
    });

    let (origin, received) = serve_sequence(vec![
        StubReply {
            status: StatusCode::OK,
            retry_after: None,
            body: page.clone(),
        },
        StubReply {
            status: StatusCode::OK,
            retry_after: None,
            body: final_page.clone(),
        },
    ])
    .await;

    let mut filtered = cli(&origin, directory.path());
    filtered.args([
        "--org",
        ORG,
        "config",
        "repos",
        "--reviewed",
        "false",
        "--search",
        " web ",
        "--limit",
        "25",
        "--cursor",
        "c1",
    ]);
    let filtered_out = run_cli(filtered).await;
    assert!(filtered_out.status.success(), "{filtered_out:?}");
    assert!(filtered_out.stderr.is_empty(), "{filtered_out:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&filtered_out.stdout).unwrap(),
        page
    );

    let mut env_org = cli(&origin, directory.path());
    env_org
        .env("PROOFLINE_ORGANIZATION_ID", ORG)
        .args(["config", "repos"]);
    let env_out = run_cli(env_org).await;
    assert!(env_out.status.success(), "{env_out:?}");
    assert!(env_out.stderr.is_empty(), "{env_out:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&env_out.stdout).unwrap(),
        final_page
    );

    let requests = received.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_auth_get(
        &requests[0],
        &format!("/v2/orgs/{ORG}/repos?reviewed=false&search=web&limit=25&cursor=c1"),
    );
    assert_auth_get(&requests[1], &format!("/v2/orgs/{ORG}/repos"));
}

#[tokio::test]
async fn config_overrides_and_repos_reject_malformed_or_wrong_mode_payloads() {
    let directory = tempfile::tempdir().unwrap();
    let group_payload = json!({
        "items": [
            {
                "key": "strictness",
                "count": 1,
                "repositories": []
            }
        ],
        "next_cursor": null
    });
    let repo_items_payload = json!({
        "items": [
            {
                "repository_id": REPO_A,
                "full_name": "acme/api",
                "source": "api"
            }
        ],
        "next_cursor": null
    });

    for (args, payload) in [
        (
            &["--org", ORG, "config", "overrides", "--key", "strictness"][..],
            group_payload,
        ),
        (
            &["--org", ORG, "config", "overrides"][..],
            repo_items_payload,
        ),
        (
            &["--org", ORG, "config", "overrides"][..],
            json!({"next_cursor": null}),
        ),
        (
            &["--org", ORG, "config", "overrides"][..],
            json!([[], null]),
        ),
        (
            &["--org", ORG, "config", "repos"][..],
            json!({"repositories": []}),
        ),
        (&["--org", ORG, "config", "repos"][..], json!([[], null])),
    ] {
        let (origin, received) = serve_ok(payload).await;
        let mut cmd = cli(&origin, directory.path());
        cmd.args(args);
        let output = run_cli(cmd).await;
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("sent a response this CLI cannot read"),
            "{args:?}: {stderr}"
        );
        assert_eq!(received.lock().unwrap().len(), 1, "{args:?}");
    }
}

#[tokio::test]
async fn config_overrides_and_repos_stop_before_http_on_invalid_local_inputs() {
    let directory = tempfile::tempdir().unwrap();
    let (origin, received) = serve_ok(json!({"items": [], "next_cursor": null})).await;

    for (args, expected_fragment) in [
        (
            &["config", "overrides"][..],
            "pass --org ORGANIZATION_ID or set PROOFLINE_ORGANIZATION_ID",
        ),
        (
            &["config", "repos"][..],
            "pass --org ORGANIZATION_ID or set PROOFLINE_ORGANIZATION_ID",
        ),
        (
            &["--org", ORG, "config", "overrides", "--key", ""][..],
            "supply a setting key for --key",
        ),
        (
            &["--org", ORG, "config", "overrides", "--key", "   "][..],
            "supply a setting key for --key",
        ),
        (
            &["--org", ORG, "config", "overrides", "--key", "bad\nkey"][..],
            "supply a setting key for --key",
        ),
        (
            &["--org", ORG, "config", "overrides", "--cursor", ""][..],
            "supply a continuation cursor for --cursor",
        ),
        (
            &["--org", ORG, "config", "overrides", "--cursor", "   "][..],
            "supply a continuation cursor for --cursor",
        ),
        (
            &["--org", ORG, "config", "repos", "--search", ""][..],
            "supply search text for --search",
        ),
        (
            &["--org", ORG, "config", "repos", "--search", "   "][..],
            "supply search text for --search",
        ),
        (
            &["--org", ORG, "config", "repos", "--search", "bad\nsearch"][..],
            "supply search text for --search",
        ),
        (
            &["--org", ORG, "config", "repos", "--cursor", ""][..],
            "supply a continuation cursor for --cursor",
        ),
        (
            &["--org", ORG, "config", "repos", "--cursor", "   "][..],
            "supply a continuation cursor for --cursor",
        ),
    ] {
        let mut cmd = cli(&origin, directory.path());
        cmd.args(args);
        let output = run_cli(cmd).await;
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(expected_fragment),
            "{args:?}: expected {expected_fragment:?} in {stderr:?}"
        );
    }
    assert_eq!(received.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn config_overrides_and_repos_send_one_read_and_classify_refusals() {
    let directory = tempfile::tempdir().unwrap();

    for subcommand in ["overrides", "repos"] {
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
            let (origin, received) = serve_sequence(vec![StubReply {
                status,
                retry_after: Some("1"),
                body: json!({
                    "type": kind,
                    "title": "Try later",
                    "status": status.as_u16(),
                    "detail": "temporary limit"
                }),
            }])
            .await;
            let mut cmd = cli(&origin, directory.path());
            cmd.args(["--org", ORG, "config", subcommand]);
            let output = run_cli(cmd).await;
            assert_eq!(
                output.status.code(),
                Some(1),
                "{subcommand} {status}: {output:?}"
            );
            assert!(output.stdout.is_empty(), "{subcommand} {status}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains(kind), "{subcommand} {status}: {stderr}");
            assert_eq!(
                received.lock().unwrap().len(),
                1,
                "{subcommand} {status} must not retry"
            );
        }

        let (origin_401, received_401) = serve_sequence(vec![StubReply {
            status: StatusCode::UNAUTHORIZED,
            retry_after: None,
            body: json!({
                "type": "urn:proofline:api:v2:unauthorized",
                "title": "Unauthorized",
                "status": 401,
                "detail": "authentication required"
            }),
        }])
        .await;
        let mut cmd_401 = cli(&origin_401, directory.path());
        cmd_401.args(["--org", ORG, "config", subcommand]);
        let out_401 = run_cli(cmd_401).await;
        assert_eq!(out_401.status.code(), Some(1), "{subcommand}: {out_401:?}");
        assert!(out_401.stdout.is_empty());
        let stderr_401 = String::from_utf8_lossy(&out_401.stderr);
        assert!(
            stderr_401.contains(
                "replace PROOFLINE_TOKEN with one that has org:read, or unset it and run `proofline login --scope org:read`"
            ),
            "{subcommand}: {stderr_401}"
        );
        assert_eq!(received_401.lock().unwrap().len(), 1);

        let (origin_scope, received_scope) = serve_sequence(vec![StubReply {
            status: StatusCode::FORBIDDEN,
            retry_after: None,
            body: json!({
                "type": "urn:proofline:api:v2:forbidden",
                "title": "Forbidden",
                "status": 403,
                "detail": "this API token needs the org:read scope"
            }),
        }])
        .await;
        let mut cmd_scope = cli(&origin_scope, directory.path());
        cmd_scope.args(["--org", ORG, "config", subcommand]);
        let out_scope = run_cli(cmd_scope).await;
        assert_eq!(
            out_scope.status.code(),
            Some(1),
            "{subcommand}: {out_scope:?}"
        );
        assert!(out_scope.stdout.is_empty());
        let stderr_scope = String::from_utf8_lossy(&out_scope.stderr);
        assert!(
            stderr_scope.contains(
                "needs the org:read scope: replace PROOFLINE_TOKEN with one that has org:read, or unset it and run `proofline login --scope org:read`"
            ),
            "{subcommand}: {stderr_scope}"
        );
        assert_eq!(received_scope.lock().unwrap().len(), 1);

        let (origin_restricted, received_restricted) = serve_sequence(vec![StubReply {
            status: StatusCode::FORBIDDEN,
            retry_after: None,
            body: json!({
                "type": "urn:proofline:api:v2:forbidden",
                "title": "Forbidden",
                "status": 403,
                "detail": "this token has org:read, but is restricted to one repository"
            }),
        }])
        .await;
        let mut cmd_restricted = cli(&origin_restricted, directory.path());
        cmd_restricted.args(["--org", ORG, "config", subcommand]);
        let out_restricted = run_cli(cmd_restricted).await;
        assert_eq!(
            out_restricted.status.code(),
            Some(1),
            "{subcommand}: {out_restricted:?}"
        );
        assert!(out_restricted.stdout.is_empty());
        let stderr_restricted = String::from_utf8_lossy(&out_restricted.stderr);
        assert!(
            stderr_restricted.contains("repository-restricted"),
            "{subcommand}: {stderr_restricted}"
        );
        assert!(
            !stderr_restricted.contains("proofline login --scope org:read"),
            "{subcommand}: {stderr_restricted}"
        );
        assert_eq!(received_restricted.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn config_overrides_and_repos_warn_once_per_unrecognized_override_source() {
    let directory = tempfile::tempdir().unwrap();
    let raw_source = "enterprise\u{1b}[31m";
    let safe_source = "enterprise\u{FFFD}[31m";

    for (args, page) in [
        (
            &["--org", ORG, "config", "overrides"][..],
            json!({
                "items": [
                    {
                        "key": "strictness",
                        "count": 2,
                        "repositories": [
                            {
                                "repository_id": REPO_A,
                                "full_name": "acme/api",
                                "source": raw_source
                            },
                            {
                                "repository_id": REPO_B,
                                "full_name": "acme/web",
                                "source": raw_source
                            }
                        ]
                    }
                ],
                "next_cursor": null
            }),
        ),
        (
            &["--org", ORG, "config", "overrides", "--key", "strictness"][..],
            json!({
                "items": [
                    {
                        "repository_id": REPO_A,
                        "full_name": "acme/api",
                        "source": raw_source
                    },
                    {
                        "repository_id": REPO_B,
                        "full_name": "acme/web",
                        "source": raw_source
                    }
                ],
                "next_cursor": null
            }),
        ),
        (
            &["--org", ORG, "config", "repos"][..],
            json!({
                "items": [
                    {
                        "repository_id": REPO_A,
                        "full_name": "acme/api",
                        "enabled": true,
                        "overrides": {
                            "strictness": raw_source,
                            "enabled": raw_source
                        },
                        "file_overrides_known": true
                    }
                ],
                "next_cursor": null
            }),
        ),
    ] {
        let (origin, _) = serve_ok(page.clone()).await;
        let mut cmd = cli(&origin, directory.path());
        cmd.args(args);
        let output = run_cli(cmd).await;
        assert!(output.status.success(), "{args:?}: {output:?}");
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap(),
            page
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        let lines: Vec<&str> = stderr.lines().collect();
        assert_eq!(lines.len(), 1, "{args:?}: {stderr:?}");
        assert!(
            lines[0].contains(&format!("unrecognized override source `{safe_source}`")),
            "{args:?}: {stderr:?}"
        );
        assert!(!stderr.contains('\u{1b}'), "{args:?}: {stderr:?}");
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn stored_sign_in_reads_once_for_its_organization_and_refuses_another_org() {
    use std::os::unix::fs::PermissionsExt as _;

    let other = "0190f3a0-0000-7000-8000-000000000002";
    for (subcommand, expected_uri, page) in [
        (
            "overrides",
            format!("/v2/orgs/{ORG}/config/overrides"),
            json!({ "items": [], "next_cursor": null }),
        ),
        (
            "repos",
            format!("/v2/orgs/{ORG}/repos"),
            json!({ "items": [], "next_cursor": null }),
        ),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let (origin, received) = serve_ok(page.clone()).await;
        let config = directory.path().join("proofline");
        std::fs::create_dir_all(&config).unwrap();
        let file = config.join("credentials.json");
        std::fs::write(
            &file,
            json!({(&origin): {
                "token": TOKEN,
                "organization_id": ORG,
                "scope": "org:read"
            }})
            .to_string(),
        )
        .unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();

        let mut cmd = cli(&origin, directory.path());
        cmd.env_remove("PROOFLINE_TOKEN")
            .args(["config", subcommand]);
        let output = run_cli(cmd).await;
        assert_eq!(output.status.code(), Some(0), "{subcommand}: {output:?}");
        assert!(output.stderr.is_empty(), "{subcommand}: {output:?}");
        let stdout: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(stdout, page);

        let mut refused_cmd = cli(&origin, directory.path());
        refused_cmd
            .env_remove("PROOFLINE_TOKEN")
            .args(["--org", other, "config", subcommand]);
        let refused = run_cli(refused_cmd).await;
        assert_eq!(refused.status.code(), Some(1), "{subcommand}: {refused:?}");
        assert!(refused.stdout.is_empty(), "{subcommand}: {refused:?}");
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(stderr.contains(ORG), "{subcommand}: {stderr}");

        let requests = received.lock().unwrap();
        assert_eq!(requests.len(), 1, "{subcommand}");
        assert_auth_get(&requests[0], &expected_uri);
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn stored_sign_in_refusals_advise_login_without_mentioning_env_token() {
    use std::os::unix::fs::PermissionsExt as _;

    for subcommand in ["overrides", "repos"] {
        for (status, body, expected) in [
            (
                StatusCode::UNAUTHORIZED,
                json!({
                    "type": "urn:proofline:api:v2:unauthorized",
                    "title": "Unauthorized",
                    "status": 401,
                    "detail": "authentication required"
                }),
                "needs a valid sign-in with the org:read scope: run `proofline login --scope org:read`",
            ),
            (
                StatusCode::FORBIDDEN,
                json!({
                    "type": "urn:proofline:api:v2:forbidden",
                    "title": "Forbidden",
                    "status": 403,
                    "detail": "this API token needs the org:read scope"
                }),
                "needs the org:read scope: run `proofline login --scope org:read`",
            ),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let (origin, received) = serve_sequence(vec![StubReply {
                status,
                retry_after: None,
                body,
            }])
            .await;
            let config = directory.path().join("proofline");
            std::fs::create_dir_all(&config).unwrap();
            let file = config.join("credentials.json");
            std::fs::write(
                &file,
                json!({(&origin): {
                    "token": TOKEN,
                    "organization_id": ORG,
                    "scope": "org:read"
                }})
                .to_string(),
            )
            .unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();

            let mut cmd = cli(&origin, directory.path());
            cmd.env_remove("PROOFLINE_TOKEN")
                .args(["config", subcommand]);
            let output = run_cli(cmd).await;
            assert_eq!(
                output.status.code(),
                Some(1),
                "{subcommand} {status}: {output:?}"
            );
            assert!(output.stdout.is_empty(), "{subcommand} {status}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains(expected), "{subcommand} {status}: {stderr}");
            assert!(
                !stderr.contains("PROOFLINE_TOKEN"),
                "{subcommand} {status}: {stderr}"
            );
            assert_eq!(received.lock().unwrap().len(), 1);
        }
    }
}
