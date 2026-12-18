//! Real checkout collection and the local refusal boundary before any HTTP.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Output;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::{Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use tokio::process::Command;
use tokio::sync::oneshot;

const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
const REPOSITORY: &str = "0190f3a0-0000-7000-8000-000000000022";
const REVIEW: &str = "0190f3a0-0000-7000-8000-000000000033";
const FINDING: &str = "0190f3a0-0000-7000-8000-000000000044";
const TOKEN: &str = "local-patch-test-token";

#[derive(Clone)]
struct Fixture {
    requests: Arc<AtomicUsize>,
    uploads: Arc<Mutex<Vec<Value>>>,
    commit_requests: Arc<Mutex<Vec<Value>>>,
    file_requests: Arc<Mutex<Vec<Value>>>,
    authorized: bool,
    findings: Vec<Value>,
    /// With a value, a partial CODE assessment holds `findings`; see
    /// `settled_review`.
    partial_code: Option<PartialCode>,
}

/// The review around a partial CODE assessment.
#[derive(Clone, Copy, Debug)]
struct PartialCode {
    /// One complete environment assessment without findings sits beside it.
    environment: bool,
    /// It is of the review's head commit, not another.
    same_head: bool,
    /// It is of the review's base commit, not another.
    same_base: bool,
}

async fn observe(State(fixture): State<Fixture>, request: Request, next: Next) -> Response {
    fixture.requests.fetch_add(1, Ordering::SeqCst);
    next.run(request).await
}

async fn repositories(State(fixture): State<Fixture>, headers: HeaderMap) -> Response {
    assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
    if !fixture.authorized {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "title": "Repository access refused",
                "status": 403,
                "detail": "This token cannot read the connected repository.",
            })),
        )
            .into_response();
    }
    Json(json!({
        "repositories": [{ "id": REPOSITORY, "full_name": "acme/web" }],
    }))
    .into_response()
}

async fn upload(
    State(fixture): State<Fixture>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Json<Value> {
    assert!(fixture.authorized);
    assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
    let verify: Vec<Value> = body["verify_finding_ids"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|id| json!({ "finding_id": id, "iteration": 1 }))
        .collect();
    fixture.uploads.lock().unwrap().push(body);
    Json(json!({
        "review_id": REVIEW,
        "existing": false,
        "patch_digest": "a".repeat(64),
        "verify": verify,
    }))
}

/// A settled review that re-verified `FINDING`: of the pushed commit once one
/// was requested, else of the patch. Its environment assessment holds the
/// fixture's findings. With `partial_code` set, an `INCOMPLETE` code-only
/// assessment holds them instead, as `PartialCode` describes.
async fn settled_review(State(fixture): State<Fixture>, headers: HeaderMap) -> Json<Value> {
    assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
    let commit = !fixture.commit_requests.lock().unwrap().is_empty();
    let mut document = json!({
        "id": REVIEW,
        "kind": if commit { "COMMIT" } else { "PATCH" },
        "status": "COMPLETED",
        "assessment_count": 1,
        "assessments": [{
            "id": REVIEW,
            "environment_display_name": "production",
            "status": "COMPLETED",
            "findings": fixture.findings,
            "checks": { "receipt_recorded": true, "status": "READY", "families": [] },
            "incompleteness_kind": null,
            "reason_codes": null,
            "release_evidence_gap": null,
        }],
        "code_assessment": null,
        "base_commit_sha": "b".repeat(40),
        "head_commit_sha": "c".repeat(40),
        "open_items": null,
        "pull_request_number": null,
        "repository_full_name": "acme/web",
        "run_number": null,
        "local_reverifications": [{
            "finding_id": FINDING,
            "iteration": 1,
            "outcome": "RESOLVED_VERIFIED",
            "checks": [],
            "stored_check": {
                "check_id": FINDING,
                "command": "cargo test orders::keeps_lost_orders",
                "last_result": {
                    "source": "RERUN",
                    "result": "FAILED",
                    "commit_sha": "d".repeat(40),
                    "reason": "STILL_FAILS",
                },
            },
        }],
    });
    if let Some(PartialCode {
        environment,
        same_head,
        same_base,
    }) = fixture.partial_code
    {
        document["code_assessment"] = json!({
            "id": FINDING,
            "status": "INCOMPLETE",
            "base_commit_sha": if same_base { "b" } else { "f" }.repeat(40),
            "head_commit_sha": if same_head { "c" } else { "e" }.repeat(40),
            "findings": fixture.findings,
        });
        if environment {
            document["assessments"][0]["findings"] = json!([]);
        } else {
            document["assessments"] = json!([]);
        }
        document["assessment_count"] = json!(document["assessments"].as_array().unwrap().len());
    }
    Json(document)
}

async fn commit_review(
    State(fixture): State<Fixture>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Json<Value> {
    assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
    fixture.commit_requests.lock().unwrap().push(body);
    Json(json!({ "review_id": REVIEW, "existing": false }))
}

async fn file_review(
    State(fixture): State<Fixture>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Json<Value> {
    assert!(fixture.authorized);
    assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
    fixture.file_requests.lock().unwrap().push(body);
    Json(json!({ "review_id": REVIEW, "existing": false }))
}

struct Server {
    origin: String,
    fixture: Fixture,
    shutdown: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl Server {
    async fn start(authorized: bool) -> Self {
        Self::with_findings(authorized, Vec::new()).await
    }

    async fn with_findings(authorized: bool, findings: Vec<Value>) -> Self {
        Self::serve(authorized, findings, None).await
    }

    async fn serve(
        authorized: bool,
        findings: Vec<Value>,
        partial_code: Option<PartialCode>,
    ) -> Self {
        let fixture = Fixture {
            requests: Arc::default(),
            uploads: Arc::default(),
            commit_requests: Arc::default(),
            file_requests: Arc::default(),
            authorized,
            findings,
            partial_code,
        };
        let app = Router::new()
            .route(
                &format!("/api/v1/organizations/{ORG}/repository-names"),
                get(repositories),
            )
            .route(
                &format!("/api/v1/organizations/{ORG}/review-repository-source"),
                get(|Query(query): Query<HashMap<String, String>>| async move {
                    let admitted = matches!(
                        (query["provider"].as_str(), query["host"].as_str()),
                        ("git", "source.example")
                            | ("gitlab", "gitlab.com")
                            | ("github", "ghe.example")
                    );
                    if admitted
                        && (query["full_name"] == "engineering/payments/web"
                            || (query["host"] == "ghe.example" && query["full_name"] == "acme/web"))
                    {
                        Json(json!({"repository_id": REPOSITORY})).into_response()
                    } else {
                        StatusCode::NOT_FOUND.into_response()
                    }
                }),
            )
            .route(
                &format!("/api/v1/organizations/{ORG}/repositories/{REPOSITORY}/patch-reviews"),
                post(upload),
            )
            .route(
                &format!("/api/v1/organizations/{ORG}/repositories/{REPOSITORY}/commit-reviews"),
                post(commit_review),
            )
            .route(
                &format!("/api/v1/organizations/{ORG}/repositories/{REPOSITORY}/file-reviews"),
                post(file_review),
            )
            .route(
                &format!("/api/v1/organizations/{ORG}/reviews/{REVIEW}"),
                get(settled_review),
            )
            .fallback(|| async { StatusCode::NOT_FOUND })
            .with_state(fixture.clone())
            .layer(middleware::from_fn_with_state(fixture.clone(), observe));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let (shutdown, stopped) = oneshot::channel();
        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move { stopped.await.unwrap() })
                .await
                .unwrap();
        });
        Self {
            origin,
            fixture,
            shutdown,
            task,
        }
    }

    fn assert_no_requests(&self) {
        assert_eq!(self.fixture.requests.load(Ordering::SeqCst), 0);
        assert!(self.fixture.uploads.lock().unwrap().is_empty());
    }

    async fn close(self) {
        self.shutdown.send(()).unwrap();
        self.task.await.unwrap();
    }
}

struct Checkout {
    temporary: tempfile::TempDir,
    base: String,
}

impl Checkout {
    async fn new(files: &[(&str, &str)]) -> Self {
        let mut checkout = Self {
            temporary: tempfile::tempdir().unwrap(),
            base: String::new(),
        };
        tokio::fs::create_dir_all(checkout.root()).await.unwrap();
        tokio::fs::write(checkout.config(), "").await.unwrap();
        checkout.git(&["init", "-q", "-b", "main"]).await;
        checkout
            .git(&["config", "user.name", "Local patch test"])
            .await;
        checkout
            .git(&["config", "user.email", "local-patch@example.test"])
            .await;
        for (path, text) in files {
            checkout.write(path, text).await;
        }
        checkout.git(&["add", "--all"]).await;
        checkout
            .git(&["commit", "--allow-empty", "-qm", "base"])
            .await;
        checkout.base = String::from_utf8(checkout.git(&["rev-parse", "HEAD"]).await)
            .unwrap()
            .trim()
            .to_owned();
        checkout
            .git(&["update-ref", "refs/remotes/origin/main", &checkout.base])
            .await;
        checkout
            .git(&[
                "symbolic-ref",
                "refs/remotes/origin/HEAD",
                "refs/remotes/origin/main",
            ])
            .await;
        checkout
    }

    fn root(&self) -> PathBuf {
        self.temporary.path().join("repo")
    }

    fn config(&self) -> PathBuf {
        self.temporary.path().join("gitconfig")
    }

    async fn write(&self, path: &str, text: &str) {
        let file = self.root().join(path);
        tokio::fs::create_dir_all(file.parent().unwrap())
            .await
            .unwrap();
        tokio::fs::write(file, text).await.unwrap();
    }

    fn git_environment(&self, command: &mut Command) {
        command
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", self.config());
    }

    async fn git(&self, args: &[&str]) -> Vec<u8> {
        let mut command = Command::new("git");
        command.current_dir(self.root()).args(args);
        self.git_environment(&mut command);
        let output = command.output().await.unwrap();
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    }

    async fn index(&self) -> Vec<u8> {
        tokio::fs::read(self.root().join(".git/index"))
            .await
            .unwrap()
    }

    async fn blob_id(&self, path: &str) -> String {
        String::from_utf8(self.git(&["hash-object", "--no-filters", "--", path]).await)
            .unwrap()
            .trim()
            .to_owned()
    }

    async fn has_object(&self, sha: &str) -> bool {
        let mut command = Command::new("git");
        command
            .current_dir(self.root())
            .args(["cat-file", "-e", sha]);
        self.git_environment(&mut command);
        command.output().await.unwrap().status.success()
    }

    async fn review(&self, server: &Server, allowed: &[&str], flags: &[&str]) -> Output {
        let mut flags = flags.to_vec();
        flags.push("--no-wait");
        self.review_and_wait(server, allowed, &flags).await
    }

    async fn review_and_wait(&self, server: &Server, allowed: &[&str], flags: &[&str]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_proofline"));
        command
            .current_dir(self.root())
            .env("PROOFLINE_TOKEN", TOKEN)
            .args([
                "--base-url",
                &server.origin,
                "--org",
                ORG,
                "review",
                "--repo",
                "acme/web",
            ])
            .args(flags);
        self.git_environment(&mut command);
        for path in allowed {
            command.args(["--allow-path", path]);
        }
        command.output().await.unwrap()
    }

    // Independent plain-patch producer: raw metadata must never reach HTTP.
    async fn staged_patch(&self) -> String {
        self.git(&["add", "--all"]).await;
        self.index_patch().await
    }

    async fn index_patch(&self) -> String {
        String::from_utf8(
            self.git(&[
                "-c",
                "core.quotePath=false",
                "-c",
                "diff.renames=true",
                "-c",
                "diff.suppressBlankEmpty=false",
                "diff",
                "--cached",
                "--find-renames",
                "--no-relative",
                "--no-ext-diff",
                "--no-textconv",
                "--no-color",
                "--src-prefix=a/",
                "--dst-prefix=b/",
                &self.base,
                "--",
            ])
            .await,
        )
        .unwrap()
    }
}

fn assert_refusal(output: &Output, diagnostic: &str, secret: &str) {
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(diagnostic), "{stderr}");
    assert!(stderr.contains("--allow-path"), "{stderr}");
    assert!(!stderr.contains(secret));
    assert!(!stderr.contains(TOKEN));
}

#[tokio::test]
async fn asynchronous_patch_acknowledgment_respects_json_without_polling() {
    let checkout = Checkout::new(&[("kept.txt", "base\n")]).await;
    checkout.write("kept.txt", "changed\n").await;
    for json_output in [false, true] {
        let server = Server::start(true).await;
        let mut flags = vec!["--timeout", "18446744073709551615"];
        if json_output {
            flags.push("--json");
        }
        let output = checkout.review(&server, &[], &flags).await;
        assert_eq!(
            output.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let url = format!("{}/orgs/by-id/{ORG}/reviews/{REVIEW}", server.origin);
        if json_output {
            let acknowledgment: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(
                acknowledgment,
                json!({ "review_id": REVIEW, "review_url": url })
            );
        } else {
            assert_eq!(
                String::from_utf8(output.stdout).unwrap(),
                format!("{url}\n")
            );
        }
        assert_eq!(server.fixture.requests.load(Ordering::SeqCst), 2);
        assert_eq!(server.fixture.uploads.lock().unwrap().len(), 1);
        server.close().await;
    }
}

/// `--verify` sends the named findings with the local patch and, once the
/// review settles, prints each one's local outcome.
#[tokio::test]
async fn verify_sends_the_findings_and_prints_their_local_outcomes() {
    let checkout = Checkout::new(&[("kept.txt", "base\n")]).await;
    checkout.write("kept.txt", "fixed\n").await;
    let server = Server::start(true).await;
    let output = checkout
        .review_and_wait(&server, &[], &["--verify", FINDING])
        .await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    let uploads = server.fixture.uploads.lock().unwrap().clone();
    assert_eq!(uploads.len(), 1);
    assert_eq!(uploads[0]["verify_finding_ids"], json!([FINDING]));
    assert!(
        stderr.contains(&format!(
            "Re-verifying finding {FINDING} against the local changes (request 1 of 3)."
        )),
        "{stderr}"
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.contains(&format!("  {FINDING}  RESOLVED_VERIFIED  (request 1 of 3)")),
        "{stdout}"
    );
    // The finding's stored check gives the command to run locally and its
    // last result, under the finding it belongs to.
    let check = stdout
        .lines()
        .skip_while(|line| !line.contains(FINDING))
        .skip(1)
        .take(2)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        check.contains("cargo test orders::keeps_lost_orders"),
        "{stdout}"
    );
    assert!(
        check.contains("FAILED")
            && check.contains("STILL_FAILS")
            && check.contains(&"d".repeat(40)),
        "{stdout}"
    );
    server.close().await;
}

#[tokio::test]
async fn local_selection_uploads_only_selected_bytes_and_refuses_before_http() {
    let github = format!("ghp_{}", "S".repeat(36));
    let checkout = Checkout::new(&[("kept.txt", "base\n"), (".gitignore", "ignored/\n")]).await;
    checkout.write("kept.txt", "staged version\n").await;
    checkout.git(&["add", "kept.txt"]).await;
    let staged_patch = checkout.index_patch().await;
    checkout
        .write("kept.txt", &format!("unstaged {github}\n"))
        .await;
    checkout.write(".env.local", "SETTING=local\n").await;
    checkout.write("new file.txt", "explicit addition\n").await;
    checkout
        .write("ignored/secret.txt", &format!("{github}\n"))
        .await;
    let index = checkout.index().await;
    let server = Server::start(true).await;

    for flags in [
        vec!["--staged", "--include-untracked"],
        vec!["--staged", "--pr", "7"],
        vec!["--include-untracked", "--pr", "7"],
        vec!["--verify", FINDING, "--pr", "7"],
    ] {
        let output = checkout.review(&server, &[], &flags).await;
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains(TOKEN));
        server.assert_no_requests();
        assert_eq!(checkout.index().await, index);
    }

    let output = checkout.review(&server, &[], &[]).await;
    assert_refusal(&output, "\"kept.txt\":1 (new line)", &github);
    server.assert_no_requests();
    let output = checkout.review(&server, &[], &["--staged"]).await;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        *server.fixture.uploads.lock().unwrap(),
        vec![json!({ "base_commit_sha": checkout.base, "patch": staged_patch })]
    );
    assert_eq!(checkout.index().await, index);

    checkout.write("kept.txt", "working-tree version\n").await;
    let output = checkout.review(&server, &[".env.local"], &[]).await;
    assert!(output.status.success(), "{output:?}");
    let uploads = server.fixture.uploads.lock().unwrap().clone();
    assert_eq!(uploads.len(), 2);
    assert_eq!(uploads[1]["base_commit_sha"], checkout.base);
    let patch = uploads[1]["patch"].as_str().unwrap();
    assert!(patch.contains("+working-tree version\n"));
    for unselected in [".env.local", "new file.txt", "ignored/secret.txt", &github] {
        assert!(!patch.contains(unselected), "{patch}");
    }

    let requests = server.fixture.requests.load(Ordering::SeqCst);
    let output = checkout
        .review(&server, &[], &["--include-untracked"])
        .await;
    assert_refusal(&output, "sensitive .env path \".env.local\"", &github);
    assert_eq!(server.fixture.requests.load(Ordering::SeqCst), requests);
    assert_eq!(*server.fixture.uploads.lock().unwrap(), uploads);
    assert_eq!(checkout.index().await, index);
    let output = checkout
        .review(&server, &[".env.local"], &["--include-untracked"])
        .await;
    assert!(output.status.success(), "{output:?}");
    let uploads = server.fixture.uploads.lock().unwrap().clone();
    assert_eq!(uploads.len(), 3);
    assert_eq!(uploads[2]["base_commit_sha"], checkout.base);
    let patch = uploads[2]["patch"].as_str().unwrap();
    assert!(patch.contains("diff --git a/.env.local b/.env.local"));
    assert!(patch.contains("diff --git a/new file.txt b/new file.txt"));
    assert!(patch.contains("+explicit addition\n"));
    assert!(!patch.contains("ignored/secret.txt"));
    assert!(!patch.contains(&github));
    assert_eq!(checkout.index().await, index);
    server.close().await;

    let checkout = Checkout::new(&[]).await;
    for number in 0..3_001 {
        checkout
            .write(&format!("generated/{number}.txt"), "public text\n")
            .await;
    }
    let index = checkout.index().await;
    let server = Server::start(true).await;
    let output = checkout.review(&server, &[], &[]).await;
    assert!(output.status.success(), "{output:?}");
    let output = checkout
        .review(&server, &[], &["--include-untracked"])
        .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("3,000 files"));
    server.assert_no_requests();
    assert_eq!(checkout.index().await, index);
    server.close().await;
}

#[tokio::test]
async fn added_context_deleted_and_quoted_content_refuses_before_http() {
    let github = format!("ghp_{}", "A".repeat(36));
    let private = "-----BEGIN RSA PRIVATE KEY-----";
    let base = format!("first\n{private}\nthird\nfourth\n");
    let context = format!("first\n{private}\nthird\nchanged\n");
    let added = format!("first\n{github}\n");
    let quoted = "src/clé\t\"quoted\".txt";
    for (path, before, after, diagnostic, secret) in [
        (
            "new.txt",
            None,
            added.as_str(),
            "\"new.txt\":2 (new line)",
            github.as_str(),
        ),
        (
            "context.txt",
            Some(base.as_str()),
            context.as_str(),
            "\"context.txt\":2 (new line)",
            private,
        ),
        (
            "deleted.txt",
            Some(base.as_str()),
            "first\nthird\nfourth\n",
            "\"deleted.txt\":2 (base line)",
            private,
        ),
        (
            quoted,
            None,
            added.as_str(),
            "\"src/clé\\t\\\"quoted\\\".txt\":2 (new line)",
            github.as_str(),
        ),
    ] {
        let files: Vec<_> = before.into_iter().map(|text| (path, text)).collect();
        let checkout = Checkout::new(&files).await;
        checkout.write(path, after).await;
        let index = checkout.index().await;
        let server = Server::start(true).await;
        let flags: &[&str] = if before.is_none() {
            &["--include-untracked"]
        } else {
            &[]
        };
        let output = checkout.review(&server, &[], flags).await;
        assert_refusal(&output, diagnostic, secret);
        assert!(!output.stderr.contains(&b'\t'));
        server.assert_no_requests();
        assert_eq!(checkout.index().await, index);
        server.close().await;
    }
}

#[tokio::test]
async fn exact_overrides_keep_other_paths_blocked_and_upload_the_original_patch() {
    let github = format!("ghp_{}", "B".repeat(36));
    let checkout = Checkout::new(&[]).await;
    checkout.write(".env.local", "SETTING=value\n").await;
    checkout
        .write("nested/token.txt", &format!("first\n{github}\n"))
        .await;
    let expected = checkout.staged_patch().await;
    let index = checkout.index().await;
    let server = Server::start(true).await;
    for (allowed, diagnostic) in [
        (vec![], "sensitive .env path \".env.local\""),
        (vec![".env.local"], "\"nested/token.txt\":2 (new line)"),
        (vec!["*"], "sensitive .env path \".env.local\""),
        (
            vec![".env.local", "nested"],
            "\"nested/token.txt\":2 (new line)",
        ),
    ] {
        let output = checkout.review(&server, &allowed, &[]).await;
        assert_refusal(&output, diagnostic, &github);
        server.assert_no_requests();
        assert_eq!(checkout.index().await, index);
    }
    let output = checkout
        .review(&server, &[".env.local", "nested/token.txt"], &[])
        .await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains(REVIEW));
    assert_eq!(server.fixture.requests.load(Ordering::SeqCst), 2);
    assert_eq!(
        *server.fixture.uploads.lock().unwrap(),
        vec![json!({ "base_commit_sha": checkout.base, "patch": expected })]
    );
    assert_eq!(checkout.index().await, index);
    server.close().await;
}

#[tokio::test]
async fn a_sensitive_rename_requires_both_exact_endpoints() {
    let private = "-----BEGIN PRIVATE KEY-----";
    let checkout = Checkout::new(&[(".env.old", private)]).await;
    tokio::fs::create_dir_all(checkout.root().join("config"))
        .await
        .unwrap();
    tokio::fs::rename(
        checkout.root().join(".env.old"),
        checkout.root().join("config/.env.prod"),
    )
    .await
    .unwrap();
    let expected = checkout.staged_patch().await;
    assert!(expected.contains("rename from .env.old"));
    assert!(expected.contains("rename to config/.env.prod"));
    assert!(!expected.contains(private));
    let index = checkout.index().await;
    let server = Server::start(true).await;
    for (allowed, diagnostic) in [
        (vec![], "sensitive .env path \".env.old\""),
        (vec![".env.old"], "sensitive .env path \"config/.env.prod\""),
    ] {
        let output = checkout.review(&server, &allowed, &[]).await;
        assert_refusal(&output, diagnostic, private);
        server.assert_no_requests();
    }
    let output = checkout
        .review(&server, &[".env.old", "config/.env.prod"], &[])
        .await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        *server.fixture.uploads.lock().unwrap(),
        vec![json!({ "base_commit_sha": checkout.base, "patch": expected })]
    );
    assert_eq!(checkout.index().await, index);
    server.close().await;
}

/// A writer advances topic just before Git reads the head. At either tip
/// the range spans a single commit, so sending the mixed pair would be wrong.
#[cfg(unix)]
#[tokio::test]
async fn a_branch_advance_during_range_resolution_refuses_before_http() {
    use std::os::unix::fs::PermissionsExt;

    let checkout = Checkout::new(&[("kept.txt", "base\n")]).await;
    checkout
        .git(&["commit", "--allow-empty", "-qm", "middle"])
        .await;
    checkout.git(&["branch", "topic"]).await;
    checkout
        .git(&["commit", "--allow-empty", "-qm", "tip"])
        .await;
    let bin = checkout.temporary.path().join("bin");
    tokio::fs::create_dir(&bin).await.unwrap();
    let wrapper = bin.join("git");
    tokio::fs::write(
        &wrapper,
        r#"#!/bin/sh
PATH=${PATH#*:}
export PATH
case "$*" in
  *'topic^{commit}') git update-ref refs/heads/topic HEAD || exit $? ;;
esac
exec git "$@"
"#,
    )
    .await
    .unwrap();
    tokio::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755))
        .await
        .unwrap();
    let paths = std::env::var_os("PATH").unwrap();
    let paths =
        std::env::join_paths(std::iter::once(bin).chain(std::env::split_paths(&paths))).unwrap();
    let server = Server::start(true).await;
    let mut command = Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .current_dir(checkout.root())
        .env("PATH", paths)
        .env("PROOFLINE_TOKEN", TOKEN)
        .args([
            "--base-url",
            &server.origin,
            "--org",
            ORG,
            "review",
            "--repo",
            "acme/web",
            "--range",
            "topic~1..topic",
            "--no-wait",
        ]);
    checkout.git_environment(&mut command);
    let output = command.output().await.unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("changed"));
    server.assert_no_requests();
    server.close().await;
}

/// Pushed commits are pinned in the checkout and sent as two exact SHAs:
/// no patch leaves the machine, and a conflicting selection or a name the
/// checkout cannot resolve is refused before any request.
#[tokio::test]
async fn pushed_commits_send_two_exact_shas_and_no_patch() {
    let github = format!("ghp_{}", "C".repeat(36));
    let checkout = Checkout::new(&[("kept.txt", "base\n")]).await;
    checkout.write("kept.txt", &format!("{github}\n")).await;
    checkout.git(&["commit", "-qam", "pushed"]).await;
    let head = String::from_utf8(checkout.git(&["rev-parse", "HEAD"]).await)
        .unwrap()
        .trim()
        .to_owned();
    // An unpushed edit stays local: a commit review reads GitHub's commits.
    checkout.write("kept.txt", "unpushed working tree\n").await;
    let server = Server::start(true).await;
    for flags in [
        vec!["--commit", "HEAD", "--range", "main~1..main"],
        vec!["--commit", "HEAD", "--staged"],
        vec!["--range", "main~1..main", "--pr", "7"],
        vec!["--range", "main...main~1"],
        vec!["--range", "main..missing"],
        vec!["--range", "missing..main"],
        vec!["--commit", "no-such-branch"],
        vec!["--commit", "HEAD~1"],
    ] {
        let output = checkout.review(&server, &[], &flags).await;
        assert_eq!(output.status.code(), Some(1), "{flags:?}");
        assert!(output.stdout.is_empty(), "{flags:?}");
        server.assert_no_requests();
    }
    let output = checkout
        .review(&server, &["kept.txt"], &["--commit", "HEAD"])
        .await;
    assert_eq!(output.status.code(), Some(1));
    server.assert_no_requests();

    let expected = json!({ "base_commit_sha": checkout.base, "head_commit_sha": head });
    let exact = format!("{}..{head}", checkout.base);
    for flags in [
        vec!["--commit", "HEAD"],
        vec!["--range", "main~1..main"],
        vec!["--range", &exact],
    ] {
        let start = server.fixture.commit_requests.lock().unwrap().len();
        let output = checkout.review(&server, &[], &flags).await;
        assert!(
            output.status.success(),
            "{flags:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            &server.fixture.commit_requests.lock().unwrap()[start..],
            std::slice::from_ref(&expected)
        );
    }
    for (remote, provider, accepted) in [
        ("git@gitlab.com:engineering/payments/web.git", None, true),
        ("git@ghe.example:acme/web.git", None, true),
        (
            "https://source.example/engineering/payments/web.git",
            Some("git"),
            true,
        ),
        (
            "https://other.example/engineering/payments/web.git",
            Some("git"),
            false,
        ),
    ] {
        checkout.git(&["config", "remote.origin.url", remote]).await;
        let mut command = Command::new(env!("CARGO_BIN_EXE_proofline"));
        command
            .current_dir(checkout.root())
            .env("PROOFLINE_TOKEN", TOKEN)
            .args([
                "--base-url",
                &server.origin,
                "--org",
                ORG,
                "review",
                "--range",
                "main~1..main",
                "--no-wait",
            ]);
        if let Some(provider) = provider {
            command.args(["--source-provider", provider]);
        }
        checkout.git_environment(&mut command);
        let result = command.output().await.unwrap();
        assert_eq!(
            result.status.success(),
            accepted,
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
    assert_eq!(
        *server.fixture.commit_requests.lock().unwrap(),
        vec![expected; 6]
    );
    assert!(server.fixture.uploads.lock().unwrap().is_empty());
    server.close().await;
}

/// `--fail-on` exits 3 at or above the threshold and refuses `--no-wait`.
#[tokio::test]
async fn fail_on_exits_three_for_a_pushed_commit_finding_at_the_threshold() {
    let checkout = Checkout::new(&[("kept.txt", "base\n")]).await;
    checkout.write("kept.txt", "pushed\n").await;
    checkout.git(&["commit", "-qam", "pushed"]).await;
    let finding = |severity: &str| {
        json!({
            "id": FINDING,
            "finding_fingerprint": null,
            "severity": severity,
            "risk_domain": "resource_capacity",
            "claim": "The pool outgrows the database's connection limit.",
            "impact": "New connections are refused during the rollout.",
            "lifecycle_state": "NEW",
            "remediation": null,
            "evidence_refs": [],
        })
    };
    for (findings, flags, code) in [
        (vec![finding("SERIOUS")], vec!["--fail-on", "serious"], 3),
        (vec![finding("SERIOUS")], vec!["--fail-on", "warning"], 3),
        (vec![finding("WARNING")], vec!["--fail-on", "serious"], 0),
        (vec![finding("SERIOUS")], vec![], 0),
        (vec![], vec!["--fail-on", "warning"], 0),
    ] {
        let server = Server::with_findings(true, findings).await;
        let mut flags = flags.clone();
        flags.extend(["--commit", "HEAD"]);
        let output = checkout.review_and_wait(&server, &[], &flags).await;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(code), "{flags:?}: {stderr}");
        assert_eq!(
            stderr.contains("at or above the --fail-on severity"),
            code == 3,
            "{flags:?}: {stderr}"
        );
        assert_eq!(server.fixture.commit_requests.lock().unwrap().len(), 1);
        server.close().await;
    }
    // A partial CODE assessment's open finding counts once an environment
    // completes the review; alone, the review stays incomplete. One of
    // another head or base commit counts for nothing.
    for (partial, code) in [
        (
            PartialCode {
                environment: true,
                same_head: true,
                same_base: true,
            },
            3,
        ),
        (
            PartialCode {
                environment: false,
                same_head: true,
                same_base: true,
            },
            2,
        ),
        (
            PartialCode {
                environment: true,
                same_head: false,
                same_base: true,
            },
            0,
        ),
        (
            PartialCode {
                environment: true,
                same_head: true,
                same_base: false,
            },
            0,
        ),
    ] {
        let same_commits = partial.same_head && partial.same_base;
        let partial = Some(partial);
        let server = Server::serve(true, vec![finding("SERIOUS")], partial).await;
        let flags = ["--fail-on", "serious", "--commit", "HEAD"];
        let output = checkout.review_and_wait(&server, &[], &flags).await;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(code), "{partial:?}: {stderr}");
        if !same_commits {
            server.close().await;
            continue;
        }
        // Either way the output keeps the partial record, its gap and the
        // finding it recorded.
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("Code-only: INCOMPLETE"),
            "{partial:?}: {stdout}"
        );
        assert!(
            stdout.contains("The pool outgrows the database's connection limit."),
            "{partial:?}: {stdout}"
        );
        server.close().await;
    }
    let server = Server::start(true).await;
    let output = checkout
        .review(&server, &[], &["--fail-on", "serious", "--commit", "HEAD"])
        .await;
    assert_eq!(output.status.code(), Some(1));
    server.assert_no_requests();
    server.close().await;
}

/// Even the root commit is a valid whole-file subject; the index and working
/// tree cannot change its selected paths or contribute source bytes.
#[tokio::test]
async fn named_files_send_one_pinned_commit_and_ignore_local_changes() {
    let checkout = Checkout::new(&[("kept.txt", "committed\n"), ("other.txt", "other\n")]).await;
    checkout
        .write("kept.txt", "unpushed text must not leave this checkout\n")
        .await;
    checkout.write("untracked.txt", "local only\n").await;
    let before = checkout.index().await;
    let server = Server::start(true).await;
    for flags in [
        vec!["--files", "kept.txt"],
        vec!["--commit", "HEAD", "--files", "untracked.txt"],
        vec!["--commit", "HEAD", "--files", "kept.txt", "--staged"],
        vec!["--range", "HEAD~1..HEAD", "--files", "kept.txt"],
        vec!["--commit", "HEAD", "--files", "../kept.txt"],
    ] {
        let output = checkout.review(&server, &[], &flags).await;
        assert!(!output.status.success(), "{flags:?}");
        server.assert_no_requests();
    }
    let output = checkout
        .review(
            &server,
            &[],
            &[
                "--commit",
                "HEAD",
                "--files",
                "other.txt",
                "kept.txt",
                "kept.txt",
            ],
        )
        .await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        *server.fixture.file_requests.lock().unwrap(),
        vec![json!({
            "commit_sha": checkout.base, "paths": ["kept.txt", "other.txt"],
        })]
    );
    assert!(server.fixture.uploads.lock().unwrap().is_empty());
    assert!(server.fixture.commit_requests.lock().unwrap().is_empty());
    assert_eq!(checkout.index().await, before);
    server.close().await;
}

#[tokio::test]
async fn a_local_override_still_requires_repository_authorization() {
    let checkout = Checkout::new(&[]).await;
    checkout.write(".env", "SETTING=value\n").await;
    let index = checkout.index().await;
    let server = Server::start(false).await;
    let output = checkout
        .review(&server, &[".env"], &["--include-untracked"])
        .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("This token cannot read the connected repository.")
    );
    assert_eq!(server.fixture.requests.load(Ordering::SeqCst), 1);
    assert!(server.fixture.uploads.lock().unwrap().is_empty());
    assert_eq!(checkout.index().await, index);
    server.close().await;
}

#[tokio::test]
async fn local_path_selects_one_literal_file_and_preserves_the_index() {
    let checkout = Checkout::new(&[("[file].txt", "base\n"), ("f.txt", "other\n")]).await;
    checkout.write("[file].txt", "staged\n").await;
    checkout.git(&["add", "--all"]).await;
    checkout.write("[file].txt", "working\n").await;
    checkout.write("f.txt", "excluded\n").await;
    let index = checkout.index().await;
    for (flags, expected) in [
        (vec!["--path", "[file].txt"], "+working"),
        (vec!["--path", "[file].txt", "--staged"], "+staged"),
    ] {
        let server = Server::start(true).await;
        let output = checkout.review(&server, &[], &flags).await;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        {
            let uploads = server.fixture.uploads.lock().unwrap();
            assert_eq!(uploads.len(), 1);
            assert_eq!(uploads[0]["base_commit_sha"], checkout.base);
            let patch = uploads[0]["patch"].as_str().unwrap();
            assert!(patch.contains(expected), "{patch}");
            assert!(!patch.contains("excluded"), "{patch}");
            assert_eq!(patch.matches("diff --git ").count(), 1);
        }
        assert_eq!(checkout.index().await, index);
        server.close().await;
    }
}

#[tokio::test]
async fn local_path_refuses_directory_glob_and_traversal_before_http() {
    let checkout = Checkout::new(&[("nested/file.txt", "base\n")]).await;
    checkout.write("nested/file.txt", "changed\n").await;
    let server = Server::start(true).await;
    for path in [
        "nested",
        "nested/*.txt",
        "../file.txt",
        "nested/../nested/file.txt",
        "missing.txt",
    ] {
        let output = checkout.review(&server, &[], &["--path", path]).await;
        assert!(!output.status.success(), "{path}");
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("exact repository-relative tracked file")
        );
    }
    server.assert_no_requests();
    server.close().await;
}

#[tokio::test]
async fn local_path_keeps_secret_preflight_and_can_select_a_deleted_file() {
    let checkout = Checkout::new(&[("selected.txt", "base\n"), ("other.txt", "base\n")]).await;
    let server = Server::start(true).await;
    let secret = "-----BEGIN PRIVATE KEY-----";
    checkout.write("selected.txt", secret).await;
    let refused = checkout
        .review(&server, &[], &["--path", "selected.txt"])
        .await;
    assert!(!refused.status.success());
    assert!(!String::from_utf8_lossy(&refused.stderr).contains(secret));
    server.assert_no_requests();
    tokio::fs::remove_file(checkout.root().join("selected.txt"))
        .await
        .unwrap();
    checkout.write("other.txt", "excluded\n").await;
    let result = checkout
        .review(&server, &[], &["--path", "selected.txt"])
        .await;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    {
        let uploads = server.fixture.uploads.lock().unwrap();
        let patch = uploads[0]["patch"].as_str().unwrap();
        assert!(patch.contains("deleted file mode"));
        assert!(!patch.contains("excluded"));
    }
    server.close().await;
}

#[tokio::test]
async fn local_path_never_expands_a_file_replaced_by_a_directory() {
    let checkout = Checkout::new(&[("selected", "base\n")]).await;
    tokio::fs::remove_file(checkout.root().join("selected"))
        .await
        .unwrap();
    checkout
        .write("selected/other.txt", "must not leave the checkout\n")
        .await;
    checkout.git(&["add", "--all"]).await;
    let index = checkout.index().await;
    let server = Server::start(true).await;
    let output = checkout.review(&server, &[], &["--path", "selected"]).await;
    assert!(!output.status.success());
    server.assert_no_requests();
    assert_eq!(checkout.index().await, index);
    server.close().await;
}

#[tokio::test]
async fn local_review_keeps_new_objects_out_of_the_checkout_and_refuses_before_upload() {
    let checkout = Checkout::new(&[
        ("a.txt", "base\n"),
        ("b.txt", "keep\n"),
        (".gitignore", "ignored/\n"),
    ])
    .await;
    checkout.write("a.txt", "tracked change\n").await;
    checkout.write("new file.txt", "fresh\n").await;
    checkout.write("ignored/out", "not reviewed\n").await;
    let tracked_blob = checkout.blob_id("a.txt").await;
    let untracked_blob = checkout.blob_id("new file.txt").await;
    assert!(!checkout.has_object(&tracked_blob).await);
    assert!(!checkout.has_object(&untracked_blob).await);
    let index = checkout.index().await;

    let server = Server::start(true).await;
    let tracked = checkout.review(&server, &[], &[]).await;
    assert!(
        tracked.status.success(),
        "{}",
        String::from_utf8_lossy(&tracked.stderr)
    );
    assert!(!checkout.has_object(&tracked_blob).await);
    assert_eq!(checkout.index().await, index);
    {
        let uploads = server.fixture.uploads.lock().unwrap();
        assert_eq!(uploads.len(), 1);
        let patch = uploads[0]["patch"].as_str().unwrap();
        assert!(patch.contains("+tracked change"));
        assert!(!patch.contains("+fresh"));
    }

    checkout.write("a.txt", "untracked selection\n").await;
    checkout.write("new file.txt", "included\n").await;
    let tracked_blob = checkout.blob_id("a.txt").await;
    let untracked_blob = checkout.blob_id("new file.txt").await;
    assert!(!checkout.has_object(&tracked_blob).await);
    assert!(!checkout.has_object(&untracked_blob).await);
    let included = checkout
        .review(&server, &[], &["--include-untracked"])
        .await;
    assert!(
        included.status.success(),
        "{}",
        String::from_utf8_lossy(&included.stderr)
    );
    assert!(!checkout.has_object(&tracked_blob).await);
    assert!(!checkout.has_object(&untracked_blob).await);
    assert_eq!(checkout.index().await, index);
    {
        let uploads = server.fixture.uploads.lock().unwrap();
        assert_eq!(uploads.len(), 2);
        let patch = uploads[1]["patch"].as_str().unwrap();
        assert!(patch.contains("+included"));
        assert!(!patch.contains("not reviewed"));
    }

    checkout.write("a.txt", "staged bytes\n").await;
    checkout.git(&["add", "a.txt"]).await;
    checkout.write("a.txt", "unstaged bytes\n").await;
    let unstaged_blob = checkout.blob_id("a.txt").await;
    let staged_index = checkout.index().await;
    let staged = checkout.review(&server, &[], &["--staged"]).await;
    assert!(
        staged.status.success(),
        "{}",
        String::from_utf8_lossy(&staged.stderr)
    );
    assert!(!checkout.has_object(&unstaged_blob).await);
    assert_eq!(checkout.index().await, staged_index);
    {
        let uploads = server.fixture.uploads.lock().unwrap();
        let patch = uploads[2]["patch"].as_str().unwrap();
        assert!(patch.contains("+staged bytes"));
        assert!(!patch.contains("+unstaged bytes"));
    }
    server.close().await;

    let secret = format!("-----BEGIN PRIVATE KEY-----\n{}\n", "a".repeat(64));
    checkout.write("a.txt", &secret).await;
    let secret_blob = checkout.blob_id("a.txt").await;
    assert!(!checkout.has_object(&secret_blob).await);
    let server = Server::start(true).await;
    let refused = checkout.review(&server, &[], &[]).await;
    assert_eq!(refused.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&refused.stderr).contains(&secret));
    assert!(!checkout.has_object(&secret_blob).await);
    assert_eq!(checkout.index().await, staged_index);
    server.assert_no_requests();
    server.close().await;
}
