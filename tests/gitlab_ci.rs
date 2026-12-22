//! `proofline ci review` in a GitLab CI job, signed in with the job's ID token.

use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::RawQuery;
use axum::http::{HeaderMap, header};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use serde_json::json;

const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
const REPOSITORY: &str = "0190f3a0-0000-7000-8000-0000000000f0";
const REVIEW: &str = "0190f3a0-0000-7000-8000-0000000000f1";
const HEAD: &str = "89abcdef0123456789abcdef0123456789abcdef";
/// A merged-results pipeline's commit, which no review names.
const MERGED: &str = "fedcba9876543210fedcba9876543210fedcba98";
const TOKEN: &str = "plj_secretsecretsecret";

/// An unsigned token whose claims name `audience`, shaped as GitLab's.
fn id_token(audience: &str) -> String {
    let encode = |part: String| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(part);
    format!(
        "{}.{}.job-signature",
        encode(json!({ "alg": "RS256" }).to_string()),
        encode(json!({ "aud": audience, "sub": "project_path:acme/app" }).to_string()),
    )
}

/// A console that exchanges a GitLab CI job's ID token and holds one
/// completed review of `HEAD`. It records the path of every request.
async fn console() -> (String, Arc<Mutex<Vec<String>>>) {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .route(
            "/api/v1/ci/gitlab/credentials",
            post(
                |headers: HeaderMap, RawQuery(query): RawQuery, body: Bytes| async move {
                    let host = headers[header::HOST].to_str().unwrap();
                    let expected = id_token(&format!("http://{host}/ci"));
                    assert_eq!(
                        headers[header::AUTHORIZATION].to_str().unwrap(),
                        format!("Bearer {expected}")
                    );
                    // The signed token is the whole request.
                    assert_eq!(query, None);
                    assert!(body.is_empty());
                    Json(json!({
                        "organization_id": ORG,
                        "repository_id": REPOSITORY,
                        "token": TOKEN,
                        "expires_at": "2026-10-01T01:00:00Z",
                    }))
                },
            ),
        )
        .route(
            &format!("/api/v1/organizations/{ORG}/repository-names"),
            get(|headers: HeaderMap| async move {
                assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
                Json(json!({ "repositories": [{ "id": REPOSITORY, "full_name": "acme/app" }] }))
            }),
        )
        .route(
            &format!("/api/v1/organizations/{ORG}/reviews"),
            get(|| async {
                Json(json!({
                    "items": [{
                        "id": REVIEW,
                        "kind": "PULL_REQUEST",
                        "status": "COMPLETED",
                        "created_at": "2026-10-01T00:00:00Z",
                        "head_commit_sha": HEAD,
                        "pull_request_number": 12,
                        "repository_id": REPOSITORY,
                        "run_number": 1,
                    }],
                    "next_cursor": null,
                    "truncated": false,
                    "filters": { "repositories": [], "environments": [], "authors": [] },
                }))
            }),
        )
        .route(
            &format!("/api/v1/organizations/{ORG}/reviews/{REVIEW}"),
            get(|| async {
                Json(json!({
                    "id": REVIEW,
                    "kind": "PULL_REQUEST",
                    "status": "COMPLETED",
                    "head_commit_sha": HEAD,
                    "pull_request_number": 12,
                    "run_number": 1,
                    "assessment_count": 1,
                    "open_items": null,
                    "assessments": [{
                        "id": "0190f3a0-0000-7000-8000-0000000000f2",
                        "environment_display_name": "production",
                        "status": "COMPLETED",
                        "findings": [],
                        "checks": { "receipt_recorded": true, "status": "READY", "families": [] },
                    }],
                }))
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

/// Runs `proofline ci review` with only `job` from a CI runner's environment.
async fn ci_review(origin: &str, job: &[(&str, &str)]) -> std::process::Output {
    let directory = tempfile::tempdir().unwrap();
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .args(["--base-url", origin, "ci", "review", "--repo", "acme/app"])
        .args(["--timeout", "0"])
        .env("PATH", "")
        .current_dir(directory.path())
        .kill_on_drop(true);
    for name in [
        "PROOFLINE_TOKEN",
        "PROOFLINE_ORGANIZATION_ID",
        "PROOFLINE_ID_TOKEN",
        "COMMIT_SHA",
        "GITHUB_SHA",
        "GITHUB_ACTIONS",
        "GITHUB_EVENT_NAME",
        "ACTIONS_ID_TOKEN_REQUEST_URL",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
        "GITLAB_CI",
        "CI_COMMIT_SHA",
        "CI_MERGE_REQUEST_IID",
        "CI_MERGE_REQUEST_SOURCE_BRANCH_SHA",
    ] {
        command.env_remove(name);
    }
    command.envs(job.iter().copied());
    tokio::time::timeout(std::time::Duration::from_secs(15), command.output())
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn a_gitlab_ci_job_exchanges_its_id_token_and_reads_the_review_of_its_commit() {
    let (origin, requests) = console().await;
    let token = id_token(&format!("{origin}/ci"));
    let jobs: [&[(&str, &str)]; 2] = [
        // A branch pipeline tests its commit.
        &[("CI_COMMIT_SHA", HEAD)],
        // A merge request pipeline tests the source head, which a
        // merged-results pipeline's own commit is not.
        &[
            ("CI_COMMIT_SHA", MERGED),
            ("CI_MERGE_REQUEST_SOURCE_BRANCH_SHA", HEAD),
            ("CI_MERGE_REQUEST_IID", "12"),
        ],
    ];
    for job in jobs {
        let mut environment = vec![
            ("GITLAB_CI", "true"),
            ("PROOFLINE_ID_TOKEN", token.as_str()),
        ];
        environment.extend_from_slice(job);
        let output = ci_review(&origin, &environment).await;
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.code(), Some(0), "{job:?}: {stderr}");
        assert!(stdout.contains(REVIEW), "{job:?}: {stdout}");
        for secret in [token.as_str(), TOKEN, "job-signature"] {
            assert!(!stderr.contains(secret), "{job:?}");
            assert!(!stdout.contains(secret), "{job:?}");
        }
        let requests = std::mem::take(&mut *requests.lock().unwrap());
        assert_eq!(
            requests.first().map(String::as_str),
            Some("POST /api/v1/ci/gitlab/credentials"),
            "{requests:?}"
        );
        // The review existed, so the job asked for none.
        assert!(
            !requests.iter().any(|request| request.ends_with("/review")),
            "{requests:?}"
        );
    }
}

#[tokio::test]
async fn a_gitlab_ci_job_without_a_token_for_this_audience_is_told_the_id_tokens_entry() {
    let (origin, requests) = console().await;
    let entry = format!("id_tokens: {{ PROOFLINE_ID_TOKEN: {{ aud: {origin}/ci }} }}");
    let elsewhere = id_token("https://gitlab.com");
    let cases: [(&[(&str, &str)], &str); 3] = [
        (&[], "this GitLab CI job has no PROOFLINE_ID_TOKEN"),
        (
            &[("PROOFLINE_ID_TOKEN", " ")],
            "this GitLab CI job has no PROOFLINE_ID_TOKEN",
        ),
        (
            &[("PROOFLINE_ID_TOKEN", elsewhere.as_str())],
            "PROOFLINE_ID_TOKEN is not signed for",
        ),
    ];
    for (job, message) in cases {
        let mut environment = vec![("GITLAB_CI", "true"), ("CI_COMMIT_SHA", HEAD)];
        environment.extend_from_slice(job);
        let output = ci_review(&origin, &environment).await;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{message}: {stderr}");
        assert!(stderr.contains(message), "{stderr}");
        assert!(stderr.contains(&entry), "{stderr}");
        assert!(!stderr.contains(&elsewhere), "{stderr}");
        assert!(output.stdout.is_empty());
    }
    // A refused token is never sent.
    assert!(requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn an_id_token_is_read_only_in_a_gitlab_ci_job_without_a_stored_token() {
    let (origin, requests) = console().await;
    let token = id_token(&format!("{origin}/ci"));
    // Outside GitLab CI the variable is not a credential, and the job's
    // commit variables name nothing.
    let output = ci_review(
        &origin,
        &[
            ("PROOFLINE_ID_TOKEN", token.as_str()),
            ("CI_COMMIT_SHA", HEAD),
        ],
    )
    .await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("name the commit under test with --commit"),
        "{stderr}"
    );
    assert!(requests.lock().unwrap().is_empty());

    // A stored token is used as it is on any runner: nothing is exchanged.
    let output = ci_review(
        &origin,
        &[
            ("GITLAB_CI", "true"),
            ("PROOFLINE_ID_TOKEN", token.as_str()),
            ("CI_COMMIT_SHA", HEAD),
            ("PROOFLINE_TOKEN", TOKEN),
            ("PROOFLINE_ORGANIZATION_ID", ORG),
        ],
    )
    .await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    let requests = requests.lock().unwrap();
    assert!(
        !requests
            .iter()
            .any(|request| request.contains("/ci/gitlab/")),
        "{requests:?}"
    );
}
