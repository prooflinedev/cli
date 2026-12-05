//! `proofline stats` against a loopback stand-in for the console: it reads
//! every page of the `reviews` export for one window and reports each
//! repository's review outcomes and turnaround.

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::http::{HeaderMap, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::{Value, json};

const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
const TOKEN: &str = "pld_secretsecretsecret";
const HORIZON: &str = "2026-10-25T00:00:00Z";
const TO: &str = "2026-10-25T00:00:00Z";
/// Each `--from` selects how the stand-in pages its answer.
const PAGED: &str = "2026-10-01T00:00:00Z";
const MOVING_HORIZON: &str = "2026-10-02T00:00:00Z";
const REPEATED_CURSOR: &str = "2026-10-03T00:00:00Z";
const OLD_VERSION: &str = "2026-10-04T00:00:00Z";
const API: &str = "0190f3a0-0000-7000-8000-0000000000a1";
const WEB: &str = "0190f3a0-0000-7000-8000-0000000000a2";
/// A repository the organization no longer owns: the export keeps its ID
/// and drops its name.
const DEPARTED: &str = "0190f3a0-0000-7000-8000-0000000000a3";

fn row(repository: Option<&str>, status: &str, seconds: Option<u64>) -> Value {
    // Created at 10:00:00; the fixtures finish within the same day.
    let completed_at = seconds.map(|seconds| {
        let clock = 10 * 3_600 + seconds;
        format!(
            "2026-10-05T{:02}:{:02}:{:02}Z",
            clock / 3_600,
            clock % 3_600 / 60,
            clock % 60
        )
    });
    json!({
        "dataset_version": 1,
        "organization_id": ORG,
        "review_id": "0190f3a0-0000-7000-8000-000000000033",
        "kind": "PULL_REQUEST",
        "status": status,
        "trigger_origin": "AUTOMATIC",
        "created_at": "2026-10-05T10:00:00Z",
        "completed_at": completed_at,
        "repository_full_name": repository,
        "repository_id": match repository {
            Some("acme/api") => Some(API),
            Some("acme/web") => Some(WEB),
            _ => None,
        },
    })
}

fn with(mut row: Value, field: &str, value: Value) -> Value {
    row[field] = value;
    row
}

fn page(rows: &[Value], horizon: &str, next: Option<&str>) -> Response {
    let body: String = rows.iter().map(|row| format!("{row}\n")).collect();
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        "application/x-ndjson; charset=utf-8".parse().unwrap(),
    );
    headers.insert("x-proofline-export-version", "1".parse().unwrap());
    headers.insert("x-proofline-export-settled-until", horizon.parse().unwrap());
    if let Some(next) = next {
        headers.insert("x-proofline-export-next-cursor", next.parse().unwrap());
    }
    (headers, body).into_response()
}

/// Serves the reviews export and records each request's query.
async fn serve() -> (String, Arc<Mutex<Vec<Vec<(String, String)>>>>) {
    let queries = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&queries);
    let app = Router::new().route(
        &format!("/api/v1/organizations/{ORG}/exports/reviews"),
        get(move |headers: HeaderMap, uri: Uri| {
            let seen = Arc::clone(&seen);
            async move {
                assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
                assert!(
                    headers
                        .get_all(header::ACCEPT)
                        .iter()
                        .any(|accept| accept == "application/x-ndjson")
                );
                let query: Vec<(String, String)> =
                    url::form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes())
                        .into_owned()
                        .collect();
                seen.lock().unwrap().push(query.clone());
                let value = |key: &str| {
                    query
                        .iter()
                        .find(|(name, _)| name == key)
                        .map(|(_, value)| value.clone())
                };
                let cursor = value("cursor");
                match (value("from").unwrap().as_str(), cursor.as_deref()) {
                    (PAGED, None) => page(
                        &[
                            row(Some("acme/api"), "COMPLETED", Some(120)),
                            row(Some("acme/api"), "COMPLETED", Some(600)),
                            row(Some("acme/web"), "FAILED", Some(60)),
                            row(Some("acme/web"), "RUNNING", None),
                        ],
                        HORIZON,
                        Some("page-2"),
                    ),
                    (PAGED, Some("page-2")) => page(
                        &[
                            row(Some("acme/api"), "COMPLETED", Some(60)),
                            row(Some("acme/api"), "INCOMPLETE", Some(900)),
                            row(Some("acme/web"), "COMPLETED", Some(3_725)),
                            row(None, "SUPERSEDED", None),
                            // Not pull-request reviews: left out unless --kind selects them.
                            with(
                                row(Some("acme/api"), "FAILED", Some(30)),
                                "kind",
                                json!("REVISION_SCAN"),
                            ),
                            with(
                                row(Some("acme/web"), "COMPLETED", Some(20)),
                                "kind",
                                json!("PATCH"),
                            ),
                            with(
                                row(None, "COMPLETED", Some(90)),
                                "repository_id",
                                json!(DEPARTED),
                            ),
                        ],
                        HORIZON,
                        None,
                    ),
                    // Every page of this window names the same next cursor.
                    (MOVING_HORIZON, None) | (REPEATED_CURSOR, _) => {
                        page(&[], HORIZON, Some("page-2"))
                    }
                    (MOVING_HORIZON, Some(_)) => page(&[], "2026-10-25T00:05:00Z", None),
                    (OLD_VERSION, _) => {
                        let mut response = page(&[], HORIZON, None);
                        response
                            .headers_mut()
                            .insert("x-proofline-export-version", "9".parse().unwrap());
                        response
                    }
                    other => panic!("unexpected request {other:?}"),
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (origin, queries)
}

async fn cli(origin: &str, args: &[&str]) -> std::process::Output {
    let directory = tempfile::tempdir().unwrap();
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .args(["--base-url", origin, "--org", ORG])
        .env("PROOFLINE_TOKEN", TOKEN)
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/proofline-test-unavailable-bus",
        )
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env("PATH", "")
        .current_dir(directory.path());
    tokio::time::timeout(
        std::time::Duration::from_secs(15),
        command.args(args).kill_on_drop(true).output(),
    )
    .await
    .unwrap()
    .unwrap()
}

fn stats_args<'a>(from: &'a str, extra: &[&'a str]) -> Vec<&'a str> {
    let mut args = vec!["stats", "--from", from, "--to", TO];
    args.extend_from_slice(extra);
    args
}

#[tokio::test]
async fn stats_reads_every_page_and_reports_turnaround_per_repository() {
    let (origin, queries) = serve().await;

    let output = cli(&origin, &stats_args(PAGED, &["--json"])).await;

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let group = |repository: &str, id: Option<&str>, counts: [u64; 6], turnaround: Value| {
        let [reviews, completed, incomplete, failed, unfinished, other] = counts;
        json!({
            "repository": repository, "repository_id": id,
            "reviews": reviews, "completed": completed, "incomplete": incomplete,
            "failed": failed, "unfinished": unfinished, "other": other,
            "seconds_to_complete": turnaround,
        })
    };
    let only =
        |seconds: u64| json!({"p50": seconds, "p90": seconds, "p99": seconds, "max": seconds});
    assert_eq!(
        report,
        json!({
            "from": PAGED,
            "to": TO,
            "settled_until": HORIZON,
            "pages": 2,
            "kinds": ["PULL_REQUEST"],
            "excluded_reviews": 2,
            "repositories": [
                group("(no repository)", None, [1, 0, 0, 0, 0, 1], Value::Null),
                group(DEPARTED, Some(DEPARTED), [1, 1, 0, 0, 0, 0], only(90)),
                group(
                    "acme/api",
                    Some(API),
                    [4, 3, 1, 0, 0, 0],
                    json!({"p50": 120, "p90": 600, "p99": 600, "max": 600}),
                ),
                group("acme/web", Some(WEB), [3, 1, 0, 1, 1, 0], only(3_725)),
            ],
            "all": group(
                "all",
                None,
                [9, 5, 1, 1, 1, 1],
                json!({"p50": 120, "p90": 3725, "p99": 3725, "max": 3725}),
            ),
        })
    );

    // The second page keeps the window and format and adds only the cursor.
    let queries = queries.lock().unwrap().clone();
    let base = vec![
        ("from".to_owned(), PAGED.to_owned()),
        ("to".to_owned(), TO.to_owned()),
        ("format".to_owned(), "ndjson".to_owned()),
    ];
    let mut continued = base.clone();
    continued.push(("cursor".to_owned(), "page-2".to_owned()));
    assert_eq!(queries, [base, continued]);
}

#[tokio::test]
async fn stats_prints_a_table_with_readable_durations() {
    let (origin, _) = serve().await;

    let output = cli(&origin, &stats_args(PAGED, &[])).await;

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let table = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<Vec<&str>> = table
        .lines()
        .map(|line| line.split_whitespace().collect())
        .collect();
    assert_eq!(
        lines,
        [
            vec![
                "repository",
                "reviews",
                "completed",
                "incomplete",
                "failed",
                "unfinished",
                "other",
                "p50",
                "p90",
                "p99",
                "max"
            ],
            vec![
                "(no",
                "repository)",
                "1",
                "0",
                "0",
                "0",
                "0",
                "1",
                "-",
                "-",
                "-",
                "-"
            ],
            vec![
                DEPARTED, "1", "1", "0", "0", "0", "0", "1m30s", "1m30s", "1m30s", "1m30s"
            ],
            vec![
                "acme/api", "4", "3", "1", "0", "0", "0", "2m00s", "10m00s", "10m00s", "10m00s"
            ],
            vec![
                "acme/web", "3", "1", "0", "1", "1", "0", "1h02m", "1h02m", "1h02m", "1h02m"
            ],
            vec![
                "all", "9", "5", "1", "1", "1", "1", "2m00s", "1h02m", "1h02m", "1h02m"
            ],
        ],
        "{table}"
    );
    let progress = String::from_utf8_lossy(&output.stderr);
    assert!(
        progress.contains(&format!("settled-until: {HORIZON}"))
            && progress.contains("left out 2 reviews of other kinds"),
        "{progress}"
    );
}

#[tokio::test]
async fn stats_counts_the_kinds_that_kind_selects() {
    let (origin, _) = serve().await;

    let output = cli(
        &origin,
        &stats_args(
            PAGED,
            &["--kind", "pull_request", "--kind", "patch", "--json"],
        ),
    )
    .await;

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["kinds"], json!(["PULL_REQUEST", "PATCH"]));
    assert_eq!(report["excluded_reviews"], 1, "only the scan is left out");
    let web = &report["repositories"][3];
    assert_eq!(web["repository"], "acme/web");
    assert_eq!([&web["reviews"], &web["completed"]], [4, 2]);
    assert_eq!(web["seconds_to_complete"]["p50"], 20);
    assert_eq!(report["all"]["reviews"], 10);
    assert_eq!(report["all"]["seconds_to_complete"]["p50"], 90);
}

#[tokio::test]
async fn stats_refuses_a_horizon_that_moves_a_cursor_that_repeats_or_an_unknown_version() {
    let (origin, _) = serve().await;

    for (from, reason) in [
        (MOVING_HORIZON, "settled horizon changed"),
        (REPEATED_CURSOR, "repeated a continuation cursor"),
        (OLD_VERSION, "unsupported export format or version"),
    ] {
        let output = cli(&origin, &stats_args(from, &["--json"])).await;

        assert_eq!(output.status.code(), Some(1), "{from}");
        assert!(
            output.stdout.is_empty(),
            "{from}: a partial report is never printed"
        );
        let diagnostic = String::from_utf8_lossy(&output.stderr);
        assert!(diagnostic.contains(reason), "{from}: {diagnostic}");
        assert!(!diagnostic.contains(TOKEN));
    }
}
