//! `--all` on paged reads: one merged document, bounded pages, an explicit
//! truncation marker, and a failure that names the cursor to resume from.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Value, json};

const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
const TOKEN: &str = "pld_secretsecretsecret";
const REPOSITORY: &str = "0190f3a0-0000-7000-8000-000000000022";
const SELECTED_REVIEW: &str = "0190f3a0-0000-7000-8000-000000000033";

async fn cli(origin: &str, args: &[&str]) -> std::process::Output {
    let directory = tempfile::tempdir().unwrap();
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .args(["--base-url", origin, "--org", ORG])
        .args(args)
        .env("PROOFLINE_TOKEN", TOKEN)
        // An explicit token must work without a reachable keychain bus.
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/proofline-test-unavailable-bus",
        )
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

/// Every request the stand-in saw: path and query pairs.
type Log = Arc<Mutex<Vec<(String, Vec<(String, String)>)>>>;

fn log_requests(log: &Log, uri: &Uri, headers: &HeaderMap) {
    assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
    let pairs = uri
        .query()
        .map(|query| {
            query
                .split('&')
                .filter(|pair| !pair.is_empty())
                .map(|pair| {
                    let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
                    (name.to_owned(), value.to_owned())
                })
                .collect()
        })
        .unwrap_or_default();
    log.lock().unwrap().push((uri.path().to_owned(), pairs));
}

fn review(id: &str) -> Value {
    json!({
        "id": id,
        "kind": "PULL_REQUEST",
        "status": "COMPLETED",
        "head_commit_sha": "0123456789abcdef0123456789abcdef01234567",
        "run_number": 7,
        "repository_id": REPOSITORY,
        "pull_request_number": 42,
        "repository_full_name": "acme/web",
    })
}

fn reviews_page(ids: &[&str], next: Option<&str>) -> Value {
    json!({
        "items": ids.iter().map(|id| review(id)).collect::<Vec<_>>(),
        "next_cursor": next,
        "truncated": next.is_some(),
        "filters": {"repositories": []},
    })
}

#[derive(Clone)]
struct StandIn {
    log: Log,
}

async fn serve(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{address}")
}

#[tokio::test]
async fn reviews_all_merges_pages_reuses_filters_and_prints_one_document() {
    let log: Log = Arc::default();
    let state = StandIn {
        log: Arc::clone(&log),
    };
    let app = Router::new()
        .route(
            &format!("/api/v1/organizations/{ORG}/reviews"),
            get(
                |State(state): State<StandIn>, uri: Uri, headers: HeaderMap| async move {
                    log_requests(&state.log, &uri, &headers);
                    let query = uri.query().unwrap_or_default();
                    if query.contains("cursor=p2") {
                        Json(reviews_page(&["r2", "r3"], None))
                    } else if query.contains("cursor=") {
                        panic!("unexpected cursor in {query}");
                    } else {
                        // r2 repeats on the next page and passes through.
                        Json(reviews_page(&["r1", "r2"], Some("p2")))
                    }
                },
            ),
        )
        .with_state(state);
    let origin = serve(app).await;

    // Non-TTY output implies JSON, with or without `--json`.
    let output = cli(&origin, &["reviews", "--all", "--search", "type:scan"]).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    let ids: Vec<&str> = document["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["r1", "r2", "r2", "r3"]);
    assert_eq!(document["next_cursor"], Value::Null);
    assert_eq!(document["truncated"], false);
    assert_eq!(document["filters"]["repositories"], json!([]));

    // Every page kept the original filters and changed only the cursor.
    let requests = log.lock().unwrap();
    assert_eq!(requests.len(), 2);
    for (path, pairs) in requests.iter() {
        assert_eq!(path, &format!("/api/v1/organizations/{ORG}/reviews"));
        assert!(
            pairs.contains(&("limit".to_owned(), "50".to_owned())),
            "{pairs:?}"
        );
        assert!(
            pairs.contains(&("query".to_owned(), "type%3Ascan".to_owned())),
            "{pairs:?}"
        );
    }
    assert!(!requests[0].1.iter().any(|(name, _)| name == "cursor"));
    assert!(
        requests[1]
            .1
            .contains(&("cursor".to_owned(), "p2".to_owned())),
        "{:?}",
        requests[1].1
    );
}

#[tokio::test]
async fn reviews_without_all_keeps_the_single_page_shape() {
    let log: Log = Arc::default();
    let state = StandIn {
        log: Arc::clone(&log),
    };
    let app = Router::new()
        .route(
            &format!("/api/v1/organizations/{ORG}/reviews"),
            get(
                |State(state): State<StandIn>, uri: Uri, headers: HeaderMap| async move {
                    log_requests(&state.log, &uri, &headers);
                    Json(reviews_page(&["r1"], Some("p2")))
                },
            ),
        )
        .with_state(state);
    let origin = serve(app).await;
    let output = cli(&origin, &["reviews", "--json"]).await;
    assert!(output.status.success());
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(document["items"].as_array().unwrap().len(), 1);
    assert_eq!(document["next_cursor"], "p2");
    assert_eq!(log.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn reviews_all_stops_at_max_pages_with_truncation_and_cursor() {
    let app = Router::new().route(
        &format!("/api/v1/organizations/{ORG}/reviews"),
        get(|uri: Uri| async move {
            let query = uri.query().unwrap_or_default();
            if query.contains("cursor=p2") {
                Json(reviews_page(&["r2"], Some("p3")))
            } else if query.contains("cursor=p3") {
                Json(reviews_page(&["r3"], None))
            } else {
                Json(reviews_page(&["r1"], Some("p2")))
            }
        }),
    );
    let origin = serve(app).await;
    let output = cli(&origin, &["reviews", "--all", "--max-pages", "2", "--json"]).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    let ids: Vec<&str> = document["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["r1", "r2"]);
    assert_eq!(document["truncated"], true);
    assert_eq!(document["next_cursor"], "p3");
}

#[tokio::test]
async fn reviews_all_zero_results_and_one_full_page_succeed() {
    for (ids, next) in [(&[][..], None), (&["r1", "r2"][..], None)] {
        let app = Router::new().route(
            &format!("/api/v1/organizations/{ORG}/reviews"),
            get(move || async move { Json(reviews_page(ids, next)) }),
        );
        let origin = serve(app).await;
        let output = cli(&origin, &["reviews", "--all", "--json"]).await;
        assert!(output.status.success());
        let document: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(document["items"].as_array().unwrap().len(), ids.len());
        assert_eq!(document["truncated"], false);
        assert_eq!(document["next_cursor"], Value::Null);
    }
}

#[tokio::test]
async fn reviews_all_fails_on_a_later_page_without_printing_partial_output() {
    let app = Router::new().route(
        &format!("/api/v1/organizations/{ORG}/reviews"),
        get(|uri: Uri| async move {
            if uri.query().unwrap_or_default().contains("cursor=p2") {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"title": "internal error", "status": 500})),
                )
                    .into_response()
            } else {
                Json(reviews_page(&["r1"], Some("p2"))).into_response()
            }
        }),
    );
    let origin = serve(app).await;
    let output = cli(&origin, &["reviews", "--all", "--json"]).await;
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty(), "partial output escaped");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("page 2 failed; resume with --cursor p2"),
        "{stderr}"
    );
}

#[tokio::test]
async fn reviews_all_refuses_a_repeating_cursor() {
    let app = Router::new().route(
        &format!("/api/v1/organizations/{ORG}/reviews"),
        get(|uri: Uri| async move {
            if uri.query().unwrap_or_default().contains("cursor=") {
                Json(reviews_page(&["r2"], Some("loop")))
            } else {
                Json(reviews_page(&["r1"], Some("loop")))
            }
        }),
    );
    let origin = serve(app).await;
    let output = cli(&origin, &["reviews", "--all", "--json"]).await;
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("would never end"), "{stderr}");
}

#[tokio::test]
async fn reviews_all_retries_a_rate_limited_later_page() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let state_attempts = Arc::clone(&attempts);
    let app = Router::new().route(
        &format!("/api/v1/organizations/{ORG}/reviews"),
        get(move |uri: Uri| {
            let attempts = Arc::clone(&state_attempts);
            async move {
                if uri.query().unwrap_or_default().contains("cursor=p2") {
                    if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            [(header::RETRY_AFTER, "0")],
                            Json(json!({"title": "busy", "status": 503})),
                        )
                            .into_response();
                    }
                    return Json(reviews_page(&["r2"], None)).into_response();
                }
                Json(reviews_page(&["r1"], Some("p2"))).into_response()
            }
        }),
    );
    let origin = serve(app).await;
    let output = cli(&origin, &["reviews", "--all", "--json"]).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(document["items"].as_array().unwrap().len(), 2);
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn reviews_all_reports_an_expired_token_on_a_later_page() {
    let app = Router::new().route(
        &format!("/api/v1/organizations/{ORG}/reviews"),
        get(|uri: Uri| async move {
            if uri.query().unwrap_or_default().contains("cursor=p2") {
                (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"title": "unauthorized", "status": 401})),
                )
                    .into_response()
            } else {
                Json(reviews_page(&["r1"], Some("p2"))).into_response()
            }
        }),
    );
    let origin = serve(app).await;
    let output = cli(&origin, &["reviews", "--all", "--json"]).await;
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("page 2 failed; resume with --cursor p2"),
        "{stderr}"
    );
    assert!(stderr.contains("proofline login"), "{stderr}");
}

#[tokio::test]
async fn all_is_refused_with_cursor_and_on_non_paging_commands_before_any_request() {
    let requests = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&requests);
    let app = Router::new().fallback(move || {
        let observed = Arc::clone(&observed);
        async move {
            observed.fetch_add(1, Ordering::SeqCst);
            Json(json!({}))
        }
    });
    let origin = serve(app).await;
    for args in [
        &["reviews", "--all", "--cursor", "p2"][..],
        &["reviews", "--all", "--pr", "7"],
        &["reviews", "--all", "--repo", "acme/web"],
        &["reviews", "candidates", "--all"],
        &[
            "history", "--pr", "7", "--repo", "acme/web", "--all", "--cursor", "p2",
        ],
        &["rules", "list", "--all", "--cursor", "p2"],
        &["learnings", "list", "--all", "--cursor", "p2"],
        &["reviews", "--max-pages", "2"],
    ] {
        let output = cli(&origin, args).await;
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(!output.status.success(), "{args:?}");
    }
    assert_eq!(requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn learnings_all_merges_pages_and_caps_total_records_with_limit() {
    let log: Log = Arc::default();
    let state = StandIn {
        log: Arc::clone(&log),
    };
    let app = Router::new()
        .route(
            &format!("/v2/orgs/{ORG}/learnings"),
            get(
                |State(state): State<StandIn>, uri: Uri, headers: HeaderMap| async move {
                    log_requests(&state.log, &uri, &headers);
                    let query = uri.query().unwrap_or_default();
                    if query.contains("cursor=l3") {
                        Json(json!({"items": [{"id": "l4"}], "next_cursor": null}))
                    } else if query.contains("cursor=l2") {
                        Json(json!({"items": [{"id": "l3"}], "next_cursor": null}))
                    } else if query.contains("limit=5") {
                        // Ignores the record cap: the cap still trims the total.
                        Json(json!({
                            "items": [
                                {"id": "l1"}, {"id": "l2"}, {"id": "l3"},
                                {"id": "l4"}, {"id": "l5"}, {"id": "l6"},
                            ],
                            "next_cursor": "l2",
                        }))
                    } else if query.contains("limit=3") {
                        Json(json!({
                            "items": [{"id": "l1"}, {"id": "l2"}, {"id": "l3"}],
                            "next_cursor": "l3",
                        }))
                    } else {
                        Json(json!({
                            "items": [{"id": "l1"}],
                            "next_cursor": "l2",
                        }))
                    }
                },
            ),
        )
        .with_state(state);
    let origin = serve(app).await;

    let output = cli(
        &origin,
        &[
            "learnings",
            "list",
            "--all",
            "--status",
            "proposed",
            "--repository",
            REPOSITORY,
            "--json",
        ],
    )
    .await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    let ids: Vec<&str> = document["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["l1", "l3"]);
    assert_eq!(document["truncated"], false);
    assert_eq!(document["next_cursor"], Value::Null);

    // Both pages kept the filters and only the second named a cursor.
    {
        let requests = log.lock().unwrap();
        assert_eq!(requests.len(), 2);
        for (path, pairs) in requests.iter() {
            assert_eq!(path, &format!("/v2/orgs/{ORG}/learnings"));
            assert!(
                pairs.contains(&("repository_id".to_owned(), REPOSITORY.to_owned())),
                "{pairs:?}"
            );
            assert!(
                pairs.contains(&("status".to_owned(), "proposed".to_owned())),
                "{pairs:?}"
            );
        }
        assert!(!requests[0].1.iter().any(|(name, _)| name == "cursor"));
        assert!(
            requests[1]
                .1
                .contains(&("cursor".to_owned(), "l2".to_owned()))
        );
    }

    // `--limit` under `--all` caps the total records, slicing an overshooting
    // page and marking the document truncated with the cursor to resume from.
    let output = cli(
        &origin,
        &["learnings", "list", "--all", "--limit", "5", "--json"],
    )
    .await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    let ids: Vec<&str> = document["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["l1", "l2", "l3", "l4", "l5"]);
    assert_eq!(document["truncated"], true);
    // Trimming dropped l6; the cursor would resume past it, so none is named.
    assert_eq!(document["next_cursor"], Value::Null);

    // Stopping exactly on a page boundary keeps the lossless cursor, and
    // resuming from it reaches the records that follow.
    let output = cli(
        &origin,
        &["learnings", "list", "--all", "--limit", "3", "--json"],
    )
    .await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(document["items"].as_array().unwrap().len(), 3);
    assert_eq!(document["truncated"], true);
    assert_eq!(document["next_cursor"], "l3");
    let output = cli(
        &origin,
        &[
            "learnings",
            "list",
            "--limit",
            "3",
            "--cursor",
            "l3",
            "--json",
        ],
    )
    .await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let resumed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(resumed["items"][0]["id"], "l4");
}

#[tokio::test]
async fn rules_all_merges_pages_and_keeps_the_limit_on_every_page() {
    let log: Log = Arc::default();
    let state = StandIn {
        log: Arc::clone(&log),
    };
    let app = Router::new()
        .route(
            &format!("/v2/orgs/{ORG}/rules"),
            get(
                |State(state): State<StandIn>, uri: Uri, headers: HeaderMap| async move {
                    log_requests(&state.log, &uri, &headers);
                    if uri.query().unwrap_or_default().contains("cursor=r2") {
                        Json(json!({
                            "items": [{"name": "c", "owner": "ORGANIZATION"}],
                            "next_cursor": null,
                            "truncated": false,
                        }))
                    } else {
                        Json(json!({
                            "items": [
                                {"name": "a", "owner": "ORGANIZATION"},
                                {"name": "b", "owner": "ORGANIZATION"},
                            ],
                            "next_cursor": "r2",
                            "truncated": true,
                        }))
                    }
                },
            ),
        )
        .with_state(state);
    let origin = serve(app).await;
    let output = cli(
        &origin,
        &["rules", "list", "--all", "--limit", "3", "--json"],
    )
    .await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    let names: Vec<&str> = document["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["a", "b", "c"]);
    assert_eq!(document["truncated"], false);
    let requests = log.lock().unwrap();
    assert_eq!(requests.len(), 2);
    for (path, pairs) in requests.iter() {
        assert_eq!(path, &format!("/v2/orgs/{ORG}/rules"));
        assert!(
            pairs.contains(&("limit".to_owned(), "3".to_owned())),
            "{pairs:?}"
        );
    }
    assert!(!requests[0].1.iter().any(|(name, _)| name == "cursor"));
    assert!(
        requests[1]
            .1
            .contains(&("cursor".to_owned(), "r2".to_owned()))
    );
}

#[tokio::test]
async fn history_all_merges_pages_with_cursor_only_and_reports_a_later_failure() {
    let log: Log = Arc::default();
    let state = StandIn {
        log: Arc::clone(&log),
    };
    let route = format!("/api/v1/organizations/{ORG}/reviews/pr/repo/7");
    let app = Router::new()
        .route(
            &route,
            get(
                |State(state): State<StandIn>, uri: Uri, headers: HeaderMap| async move {
                    log_requests(&state.log, &uri, &headers);
                    let filters =
                        json!({"repositories": [{"id": REPOSITORY, "name": "owner/repo"}]});
                    let run = |number: u64| {
                        json!({
                            "id": SELECTED_REVIEW,
                            "repository_id": REPOSITORY,
                            "kind": "PULL_REQUEST",
                            "status": "COMPLETED",
                            "pull_request_number": 7,
                            "run_number": number,
                        })
                    };
                    if uri.query().unwrap_or_default().contains("cursor=page-2") {
                        Json(json!({
                            "items": [run(1)],
                            "filters": filters,
                            "truncated": false,
                            "next_cursor": null,
                        }))
                    } else {
                        Json(json!({
                            "items": [run(2)],
                            "filters": filters,
                            "truncated": true,
                            "next_cursor": "page-2",
                        }))
                    }
                },
            ),
        )
        .with_state(state);
    let origin = serve(app).await;
    let output = cli(
        &origin,
        &[
            "history",
            "--repo",
            "owner/repo",
            "--pr",
            "7",
            "--all",
            "--json",
        ],
    )
    .await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    let runs: Vec<&Value> = document["items"].as_array().unwrap().iter().collect();
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[0]["run_number"], 2);
    assert_eq!(runs[1]["run_number"], 1);
    assert_eq!(document["truncated"], false);
    assert_eq!(document["next_cursor"], Value::Null);
    {
        let requests = log.lock().unwrap();
        assert_eq!(requests.len(), 2);
        for (path, pairs) in requests.iter() {
            assert_eq!(path, &route);
            assert!(!pairs.iter().any(|(name, _)| name == "repository"));
        }
        assert!(!requests[0].1.iter().any(|(name, _)| name == "cursor"));
        assert!(
            requests[1]
                .1
                .contains(&("cursor".to_owned(), "page-2".to_owned()))
        );
    }

    // A later-page failure names the page and the cursor to resume from.
    let failing = Router::new().route(
        &route,
        get(|uri: Uri| async move {
            let filters = json!({"repositories": [{"id": REPOSITORY, "name": "owner/repo"}]});
            if uri.query().unwrap_or_default().contains("cursor=page-2") {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"title": "internal error", "status": 500})),
                )
                    .into_response();
            }
            Json(json!({
                "items": [],
                "filters": filters,
                "truncated": true,
                "next_cursor": "page-2",
            }))
            .into_response()
        }),
    );
    let failing_origin = serve(failing).await;
    let output = cli(
        &failing_origin,
        &[
            "history",
            "--repo",
            "owner/repo",
            "--pr",
            "7",
            "--all",
            "--json",
        ],
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("page 2 failed; resume with --cursor page-2"),
        "{stderr}"
    );
}

#[tokio::test]
async fn history_all_keeps_the_first_pages_route_for_an_ambiguous_name() {
    let log: Log = Arc::default();
    let state = StandIn {
        log: Arc::clone(&log),
    };
    let other = "0190f3a0-0000-7000-8000-0000000000d2";
    let route = format!("/api/v1/organizations/{ORG}/reviews/pr/repo/7");
    let filters = json!({"repositories": [
        {"id": REPOSITORY, "name": "owner/repo"},
        {"id": other, "name": "other/repo"},
    ]});
    let app = Router::new()
        .route(
            &route,
            get(
                |State(state): State<StandIn>, uri: Uri, headers: HeaderMap| async move {
                    log_requests(&state.log, &uri, &headers);
                    let query = uri.query().unwrap_or_default();
                    let run = |number: u64| {
                        json!({
                            "id": SELECTED_REVIEW,
                            "repository_id": REPOSITORY,
                            "kind": "PULL_REQUEST",
                            "status": "COMPLETED",
                            "pull_request_number": 7,
                            "run_number": number,
                        })
                    };
                    if !query.contains("repository=") {
                        // The unscoped probe the CLI uses to resolve the name.
                        return Json(json!({
                            "items": [],
                            "filters": filters,
                            "truncated": false,
                            "next_cursor": "ignored",
                        }));
                    }
                    if query.contains("cursor=page-2") {
                        Json(json!({
                            "items": [run(1)],
                            "filters": filters,
                            "truncated": false,
                            "next_cursor": null,
                        }))
                    } else {
                        Json(json!({
                            "items": [run(2)],
                            "filters": filters,
                            "truncated": true,
                            "next_cursor": "page-2",
                        }))
                    }
                },
            ),
        )
        .with_state(state);
    let origin = serve(app).await;
    let output = cli(
        &origin,
        &[
            "history",
            "--repo",
            "owner/repo",
            "--pr",
            "7",
            "--all",
            "--json",
        ],
    )
    .await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    let runs: Vec<&Value> = document["items"].as_array().unwrap().iter().collect();
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[0]["run_number"], 2);
    assert_eq!(runs[1]["run_number"], 1);
    let requests = log.lock().unwrap();
    assert_eq!(requests.len(), 3);
    assert!(!requests[0].1.iter().any(|(name, _)| name == "repository"));
    assert!(!requests[0].1.iter().any(|(name, _)| name == "cursor"));
    for request in &requests[1..] {
        assert_eq!(request.0, route);
        assert!(
            request
                .1
                .contains(&("repository".to_owned(), REPOSITORY.to_owned())),
            "{:?}",
            request.1
        );
    }
    assert!(!requests[1].1.iter().any(|(name, _)| name == "cursor"));
    assert!(
        requests[2]
            .1
            .contains(&("cursor".to_owned(), "page-2".to_owned()))
    );
}

#[tokio::test]
async fn reviews_all_transport_failure_on_a_later_page_exits_one() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = vec![0u8; 8192];
        let _ = socket.read(&mut request).await.unwrap();
        let page = reviews_page(&["r1"], Some("p2")).to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
            page.len(),
            page
        );
        socket.write_all(response.as_bytes()).await.unwrap();
        // The next page's connection closes before any response.
        let (socket, _) = listener.accept().await.unwrap();
        drop(socket);
    });
    let output = cli(&origin, &["reviews", "--all", "--json"]).await;
    server.abort();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("page 2 failed; resume with --cursor p2"),
        "{stderr}"
    );
    assert!(!stderr.contains("hint: run `proofline login`"), "{stderr}");
}

async fn spawn_with_closed_stdout(origin: &str, args: &[&str]) -> (Option<i32>, String) {
    use std::process::Stdio;

    let directory = tempfile::tempdir().unwrap();
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .args(["--base-url", origin, "--org", ORG])
        .args(args)
        .env("PROOFLINE_TOKEN", TOKEN)
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/proofline-test-unavailable-bus",
        )
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env("PATH", "")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .current_dir(directory.path());
    let mut child = command.spawn().unwrap();
    // Closing the read end makes the child's next stdout write a broken pipe.
    drop(child.stdout.take());
    let status = tokio::time::timeout(std::time::Duration::from_secs(15), child.wait())
        .await
        .unwrap()
        .unwrap();
    let mut stderr = Vec::new();
    if let Some(mut pipe) = child.stderr.take() {
        tokio::io::AsyncReadExt::read_to_end(&mut pipe, &mut stderr)
            .await
            .unwrap();
    }
    (status.code(), String::from_utf8_lossy(&stderr).into_owned())
}

#[tokio::test]
async fn reviews_all_closed_stdout_exits_zero_and_later_page_failure_exits_one() {
    let app = Router::new().route(
        &format!("/api/v1/organizations/{ORG}/reviews"),
        get(|uri: Uri| async move {
            if uri.query().unwrap_or_default().contains("cursor=p2") {
                Json(reviews_page(&["r2"], None))
            } else {
                Json(reviews_page(&["r1"], Some("p2")))
            }
        }),
    );
    let origin = serve(app).await;
    let (code, stderr) = spawn_with_closed_stdout(&origin, &["reviews", "--all", "--json"]).await;
    assert_eq!(code, Some(0));
    assert!(stderr.is_empty(), "{stderr}");

    let failing = Router::new().route(
        &format!("/api/v1/organizations/{ORG}/reviews"),
        get(|uri: Uri| async move {
            if uri.query().unwrap_or_default().contains("cursor=p2") {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"title": "internal error", "status": 500})),
                )
                    .into_response();
            }
            Json(reviews_page(&["r1"], Some("p2"))).into_response()
        }),
    );
    let failing_origin = serve(failing).await;
    let (code, stderr) =
        spawn_with_closed_stdout(&failing_origin, &["reviews", "--all", "--json"]).await;
    assert_eq!(code, Some(1));
    assert!(
        stderr.contains("page 2 failed; resume with --cursor p2"),
        "{stderr}"
    );
}
