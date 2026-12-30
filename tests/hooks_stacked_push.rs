//! Integration tests for concurrent stacked pre-push hook reviews (#171) and
//! accepted review ID preservation when reading fails or times out (#156).

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::Output;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use tokio::process::Command;

const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
const REPOSITORY: &str = "0190f3a0-0000-7000-8000-000000000022";
const TOKEN: &str = "hook-stacked-test-token";

type ReadBehavior = Arc<dyn Fn(&str, usize) -> ReadStep + Send + Sync>;

#[derive(Clone)]
struct ConsoleState {
    source_lookups: Arc<AtomicUsize>,
    uploads: Arc<Mutex<Vec<Value>>>,
    review_ids: Vec<String>,
    read_behavior: ReadBehavior,
    read_counts: Arc<Mutex<HashMap<String, usize>>>,
}

enum ReadStep {
    Json {
        status: &'static str,
        findings: Value,
        delay: Duration,
    },
    Error {
        code: StatusCode,
        detail: &'static str,
    },
    Stall,
}

async fn serve_console(
    review_ids: Vec<&str>,
    read_behavior: impl Fn(&str, usize) -> ReadStep + Send + Sync + 'static,
) -> (String, Arc<AtomicUsize>, Arc<Mutex<Vec<Value>>>) {
    let source_lookups = Arc::new(AtomicUsize::new(0));
    let uploads = Arc::new(Mutex::new(Vec::new()));
    let state = ConsoleState {
        source_lookups: Arc::clone(&source_lookups),
        uploads: Arc::clone(&uploads),
        review_ids: review_ids.into_iter().map(str::to_owned).collect(),
        read_behavior: Arc::new(read_behavior),
        read_counts: Arc::new(Mutex::new(HashMap::new())),
    };

    let app = Router::new()
        .route(
            &format!("/api/v1/organizations/{ORG}/review-repository-source"),
            get(
                |State(state): State<ConsoleState>, Query(query): Query<HashMap<String, String>>| async move {
                    state.source_lookups.fetch_add(1, Ordering::SeqCst);
                    assert_eq!(query["host"], "github.com");
                    assert_eq!(query["provider"], "github");
                    assert_eq!(query["full_name"], "acme/web");
                    Json(json!({ "repository_id": REPOSITORY }))
                },
            ),
        )
        .route(
            &format!("/api/v1/organizations/{ORG}/repositories/{REPOSITORY}/patch-reviews"),
            post(
                |State(state): State<ConsoleState>, Json(body): Json<Value>| async move {
                    let mut uploads = state.uploads.lock().unwrap();
                    let idx = uploads.len();
                    uploads.push(body);
                    let review_id = state.review_ids[idx % state.review_ids.len()].clone();
                    Json(json!({
                        "review_id": review_id,
                        "existing": false,
                        "patch_digest": "a".repeat(64),
                    }))
                },
            ),
        )
        .route(
            &format!("/api/v1/organizations/{ORG}/reviews/{{review_id}}"),
            get(
                |State(state): State<ConsoleState>, Path(review_id): Path<String>| async move {
                    let attempt = {
                        let mut counts = state.read_counts.lock().unwrap();
                        let entry = counts.entry(review_id.clone()).or_insert(0);
                        let current = *entry;
                        *entry += 1;
                        current
                    };
                    match (state.read_behavior)(&review_id, attempt) {
                        ReadStep::Json {
                            status,
                            findings,
                            delay,
                        } => {
                            if !delay.is_zero() {
                                tokio::time::sleep(delay).await;
                            }
                            let code_status = if status == "COMPLETED" {
                                "COMPLETED"
                            } else {
                                "RUNNING"
                            };
                            (
                                StatusCode::OK,
                                Json(json!({
                                    "id": review_id,
                                    "kind": "PATCH",
                                    "status": status,
                                    "assessment_count": 0,
                                    "assessments": [],
                                    "code_assessment": {
                                        "id": "0190f3a0-0000-7000-8000-000000000066",
                                        "status": code_status,
                                        "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
                                        "head_commit_sha": "89abcdef0123456789abcdef0123456789abcdef",
                                        "findings": findings,
                                    },
                                })),
                            )
                                .into_response()
                        }
                        ReadStep::Error { code, detail } => {
                            (code, Json(json!({ "detail": detail }))).into_response()
                        }
                        ReadStep::Stall => {
                            tokio::time::sleep(Duration::from_secs(600)).await;
                            StatusCode::GATEWAY_TIMEOUT.into_response()
                        }
                    }
                },
            ),
        )
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (origin, source_lookups, uploads)
}

fn serious_finding() -> Value {
    json!([{
        "id": "0190f3a0-0000-7000-8000-000000000055",
        "severity": "SERIOUS",
        "risk_domain": "logic",
        "claim": "Orders are dropped on retry. The handler acknowledges first.",
        "impact": "orders are lost",
        "lifecycle_state": "ACTIVE",
        "evidence_refs": [{
            "kind": "CODE",
            "label": "handler",
            "repository_path": "orders.rs",
            "start_line": 1,
        }],
    }])
}

struct Checkout {
    temporary: tempfile::TempDir,
    base: String,
}

impl Checkout {
    async fn new() -> Self {
        let checkout = Self {
            temporary: tempfile::tempdir().unwrap(),
            base: String::new(),
        };
        tokio::fs::create_dir_all(checkout.root()).await.unwrap();
        tokio::fs::write(checkout.temporary.path().join("gitconfig"), "")
            .await
            .unwrap();
        checkout.git(&["init", "-q", "-b", "main"]).await;
        checkout.git(&["config", "user.name", "Hook test"]).await;
        checkout
            .git(&["config", "user.email", "hook@example.test"])
            .await;
        checkout
            .git(&["remote", "add", "origin", "https://github.com/acme/web.git"])
            .await;
        let base = checkout.commit("orders.rs", "fn main() {}\n").await;
        checkout
            .git(&["update-ref", "refs/remotes/origin/main", &base])
            .await;
        checkout
            .git(&[
                "symbolic-ref",
                "refs/remotes/origin/HEAD",
                "refs/remotes/origin/main",
            ])
            .await;
        Self { base, ..checkout }
    }

    fn root(&self) -> PathBuf {
        self.temporary.path().join("repo")
    }

    fn environment(&self, command: &mut Command) {
        command
            .current_dir(self.root())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", self.temporary.path().join("gitconfig"))
            .env("PROOFLINE_NO_UPDATE_CHECK", "1")
            .env_remove("PROOFLINE_HOOK");
    }

    async fn git(&self, args: &[&str]) -> String {
        let mut command = Command::new("git");
        command.args(args);
        self.environment(&mut command);
        let output = command.output().await.unwrap();
        assert!(output.status.success(), "git {args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    }

    async fn commit(&self, path: &str, text: &str) -> String {
        tokio::fs::write(self.root().join(path), text)
            .await
            .unwrap();
        self.git(&["add", path]).await;
        self.git(&["commit", "-qm", path]).await;
        self.git(&["rev-parse", "HEAD"]).await
    }

    async fn branch_commit(&self, branch: &str, path: &str, text: &str) -> String {
        self.git(&["checkout", "-q", "-B", branch, &self.base])
            .await;
        self.commit(path, text).await
    }

    async fn proofline(&self, origin: &str, args: &[&str], stdin: &str) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_proofline"));
        command
            .env("PROOFLINE_TOKEN", TOKEN)
            .args(["--base-url", origin, "--org", ORG])
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        self.environment(&mut command);
        let mut child = command.spawn().unwrap();
        let mut input = child.stdin.take().unwrap();
        tokio::io::AsyncWriteExt::write_all(&mut input, stdin.as_bytes())
            .await
            .unwrap();
        drop(input);
        child.wait_with_output().await.unwrap()
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn review_url(origin: &str, review_id: &str) -> String {
    format!("{origin}/orgs/by-id/{ORG}/reviews/{review_id}")
}

/// Stacked 3-branch push resolves the repository once, uploads all three in
/// order, polls concurrently (finishing in ~1 poll interval rather than 3x),
/// names branches on progress output, and reports in strict push order even
/// when branch 3 finishes before branch 1.
#[tokio::test]
async fn stacked_pre_push_resolves_once_polls_concurrently_and_preserves_order() {
    let checkout = Checkout::new().await;
    let a = checkout
        .branch_commit("live-a", "a.rs", "fn a() {}\n")
        .await;
    let b = checkout
        .branch_commit("live-b", "b.rs", "fn b() {}\n")
        .await;
    let c = checkout
        .branch_commit("live-c", "c.rs", "fn c() {}\n")
        .await;

    let id_a = "0190f3a0-0000-7000-8000-000000000301";
    let id_b = "0190f3a0-0000-7000-8000-000000000302";
    let id_c = "0190f3a0-0000-7000-8000-000000000303";
    let (origin, lookups, uploads) = serve_console(vec![id_a, id_b, id_c], move |id, attempt| {
        // Branch C finishes immediately on read 0; branches A & B stay PENDING
        // on read 0 and finish on read 1 (at ~5s concurrently instead of ~10s
        // serially).
        if id == id_c || attempt >= 1 {
            ReadStep::Json {
                status: "COMPLETED",
                findings: json!([]),
                delay: Duration::ZERO,
            }
        } else {
            ReadStep::Json {
                status: "PENDING",
                findings: json!([]),
                delay: Duration::ZERO,
            }
        }
    })
    .await;

    let input = format!(
        "refs/heads/live-a {a} refs/heads/live-a {}\n\
         refs/heads/live-b {b} refs/heads/live-b {}\n\
         refs/heads/live-c {c} refs/heads/live-c {}\n",
        checkout.base, checkout.base, checkout.base
    );

    let started = Instant::now();
    let output = checkout
        .proofline(
            &origin,
            &[
                "hook",
                "run",
                "pre-push",
                "origin",
                "https://github.com/acme/web.git",
            ],
            &input,
        )
        .await;
    let elapsed = started.elapsed();
    let text = stderr(&output);

    assert_eq!(output.status.code(), Some(0), "{text}");
    assert_eq!(
        lookups.load(Ordering::SeqCst),
        1,
        "stacked push must resolve repository only once: {text}"
    );
    assert!(
        elapsed < Duration::from_secs(9),
        "A and B should poll concurrently in ~5s rather than serially (~10s), took {elapsed:?}: {text}"
    );

    // Uploads arrived in push order.
    {
        let uploads = uploads.lock().unwrap();
        assert_eq!(uploads.len(), 3);
        assert!(uploads[0]["patch"].as_str().unwrap().contains("fn a()"));
        assert!(uploads[1]["patch"].as_str().unwrap().contains("fn b()"));
        assert!(uploads[2]["patch"].as_str().unwrap().contains("fn c()"));
    }

    // Progress output named the pending branches cleanly (no CR escapes).
    assert!(!text.contains('\r'), "{text:?}");
    assert!(
        text.contains("live-a: PENDING") && text.contains("live-b: PENDING"),
        "expected branch-named progress lines: {text}"
    );

    // Final reports appear in strict push order (live-a, live-b, live-c) even
    // though live-c completed first.
    let pos_a = text
        .find(&format!(
            "Proofline reviewed live-a: COMPLETED {}",
            review_url(&origin, id_a)
        ))
        .unwrap_or_else(|| panic!("missing live-a report: {text}"));
    let pos_b = text
        .find(&format!(
            "Proofline reviewed live-b: COMPLETED {}",
            review_url(&origin, id_b)
        ))
        .unwrap_or_else(|| panic!("missing live-b report: {text}"));
    let pos_c = text
        .find(&format!(
            "Proofline reviewed live-c: COMPLETED {}",
            review_url(&origin, id_c)
        ))
        .unwrap_or_else(|| panic!("missing live-c report: {text}"));
    assert!(
        pos_a < pos_b && pos_b < pos_c,
        "reports out of push order: {text}"
    );
}

/// Mixed stacked push: a secret refusal on branch 1 and an empty branch 2 do
/// not prevent branch 3 from being uploaded and reviewed, and only one repo
/// lookup occurs.
#[tokio::test]
async fn mixed_stacked_push_isolates_local_refusal_and_empty_branch() {
    let checkout = Checkout::new().await;
    let secret_sha = checkout
        .branch_commit(
            "with-secret",
            "secret.py",
            "TOKEN = \"ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"\n",
        )
        .await;
    let clean_sha = checkout
        .branch_commit("clean-branch", "clean.rs", "fn clean() {}\n")
        .await;

    let id_clean = "0190f3a0-0000-7000-8000-000000000311";
    let (origin, lookups, uploads) = serve_console(vec![id_clean], |_, _| ReadStep::Json {
        status: "COMPLETED",
        findings: json!([]),
        delay: Duration::ZERO,
    })
    .await;

    checkout
        .git(&["config", "proofline.hook.pre-push.onIncomplete", "block"])
        .await;

    let input = format!(
        "refs/heads/with-secret {secret_sha} refs/heads/with-secret {}\n\
         refs/heads/empty {} refs/heads/empty {}\n\
         refs/heads/clean-branch {clean_sha} refs/heads/clean-branch {}\n",
        checkout.base, checkout.base, checkout.base, checkout.base
    );

    let output = checkout
        .proofline(
            &origin,
            &[
                "hook",
                "run",
                "pre-push",
                "origin",
                "https://github.com/acme/web.git",
            ],
            &input,
        )
        .await;
    let text = stderr(&output);

    assert_eq!(output.status.code(), Some(1), "{text}");
    assert_eq!(lookups.load(Ordering::SeqCst), 1, "{text}");
    assert_eq!(uploads.lock().unwrap().len(), 1, "{text}");
    assert!(
        text.contains("Proofline could not review with-secret:"),
        "{text}"
    );
    assert!(
        text.contains("Proofline: nothing to review in empty."),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "Proofline reviewed clean-branch: COMPLETED {}",
            review_url(&origin, id_clean)
        )),
        "{text}"
    );
    assert!(text.contains("no complete review"), "{text}");
}

/// Issue #156: once the server accepts a patch, an HTTP 502 on the first read
/// still prints the review URL and `proofline findings --review <id>` command.
#[tokio::test]
async fn accepted_review_id_is_preserved_when_first_read_returns_502() {
    let checkout = Checkout::new().await;
    let head = checkout
        .branch_commit("live-a", "a.rs", "fn a() {}\n")
        .await;
    let review_id = "0190f3a0-0000-7000-8000-000000000321";
    let (origin, _, _) = serve_console(vec![review_id], |_, _| ReadStep::Error {
        code: StatusCode::BAD_GATEWAY,
        detail: "bad gateway",
    })
    .await;

    let input = format!(
        "refs/heads/live-a {head} refs/heads/live-a {}\n",
        checkout.base
    );

    for (policy, expected_code) in [("warn", 0), ("block", 1)] {
        checkout
            .git(&["config", "proofline.hook.pre-push.onIncomplete", policy])
            .await;
        let output = checkout
            .proofline(
                &origin,
                &[
                    "hook",
                    "run",
                    "pre-push",
                    "origin",
                    "https://github.com/acme/web.git",
                ],
                &input,
            )
            .await;
        let text = stderr(&output);
        assert_eq!(
            output.status.code(),
            Some(expected_code),
            "{policy}: {text}"
        );
        assert!(
            text.contains("Proofline could not read the review of live-a:"),
            "{policy}: {text}"
        );
        assert!(text.contains("502"), "{policy}: {text}");
        assert!(
            text.contains(&format!(
                "It continues at {}; read it later with `proofline findings --review {review_id}`.",
                review_url(&origin, review_id)
            )),
            "{policy}: {text}"
        );
    }
}

/// Issue #156: if read 1 returns RUNNING with an open SERIOUS finding and read
/// 2 fails with HTTP 502, the hook preserves both the review link AND the
/// observed finding so `mode=block` still blocks.
#[tokio::test]
async fn later_read_502_preserves_review_link_and_earlier_serious_finding() {
    let checkout = Checkout::new().await;
    let head = checkout
        .branch_commit("live-a", "a.rs", "fn a() {}\n")
        .await;
    let review_id = "0190f3a0-0000-7000-8000-000000000331";
    let (origin, _, _) = serve_console(vec![review_id], |_, attempt| {
        if attempt == 0 {
            ReadStep::Json {
                status: "RUNNING",
                findings: serious_finding(),
                delay: Duration::ZERO,
            }
        } else {
            ReadStep::Error {
                code: StatusCode::BAD_GATEWAY,
                detail: "bad gateway",
            }
        }
    })
    .await;

    checkout
        .git(&["config", "proofline.hook.pre-push.mode", "block"])
        .await;
    checkout
        .git(&["config", "proofline.hook.pre-push.onIncomplete", "warn"])
        .await;

    let input = format!(
        "refs/heads/live-a {head} refs/heads/live-a {}\n",
        checkout.base
    );
    let output = checkout
        .proofline(
            &origin,
            &[
                "hook",
                "run",
                "pre-push",
                "origin",
                "https://github.com/acme/web.git",
            ],
            &input,
        )
        .await;
    let text = stderr(&output);

    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(
        text.contains(&format!(
            "It continues at {}; read it later with `proofline findings --review {review_id}`.",
            review_url(&origin, review_id)
        )),
        "{text}"
    );
    assert!(
        text.contains("Orders are dropped on retry."),
        "observed finding must still be printed: {text}"
    );
    assert!(
        text.contains("blocked this push: a finding at or above SERIOUS."),
        "{text}"
    );
}

/// Issue #156: when the hook deadline passes before the first read answers,
/// the accepted review ID and URL are still reported.
#[tokio::test]
async fn deadline_before_first_read_preserves_accepted_review_id() {
    let checkout = Checkout::new().await;
    let head = checkout
        .branch_commit("live-a", "a.rs", "fn a() {}\n")
        .await;
    let review_id = "0190f3a0-0000-7000-8000-000000000341";
    let (origin, _, _) = serve_console(vec![review_id], |_, _| ReadStep::Stall).await;

    checkout
        .git(&["config", "proofline.hook.pre-push.timeout", "1"])
        .await;
    checkout
        .git(&["config", "proofline.hook.pre-push.onIncomplete", "warn"])
        .await;

    let input = format!(
        "refs/heads/live-a {head} refs/heads/live-a {}\n",
        checkout.base
    );
    let output = checkout
        .proofline(
            &origin,
            &[
                "hook",
                "run",
                "pre-push",
                "origin",
                "https://github.com/acme/web.git",
            ],
            &input,
        )
        .await;
    let text = stderr(&output);

    assert_eq!(output.status.code(), Some(0), "{text}");
    assert!(
        text.contains("Proofline did not answer a read of the review before the deadline"),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "It continues at {}; read it later with `proofline findings --review {review_id}`.",
            review_url(&origin, review_id)
        )),
        "{text}"
    );
    assert!(
        text.contains("The push proceeds without a complete review."),
        "{text}"
    );
}

/// Issue #156 exact `pre-commit` reproduction: staged changes uploaded and
/// accepted, then first read returns 502; the hook names the accepted review
/// URL and `findings --review <id>` command rather than dropping the ID.
#[tokio::test]
async fn pre_commit_preserves_accepted_review_id_on_502() {
    let checkout = Checkout::new().await;
    tokio::fs::write(checkout.root().join("orders.rs"), "fn main() { retry() }\n")
        .await
        .unwrap();
    checkout.git(&["add", "orders.rs"]).await;

    let review_id = "0190f3a0-0000-7000-8000-000000000361";
    let (origin, lookups, _) = serve_console(vec![review_id], |_, _| ReadStep::Error {
        code: StatusCode::BAD_GATEWAY,
        detail: "bad gateway",
    })
    .await;

    let output = checkout
        .proofline(&origin, &["hook", "run", "pre-commit"], "")
        .await;
    let text = stderr(&output);

    assert_eq!(output.status.code(), Some(0), "{text}");
    assert_eq!(lookups.load(Ordering::SeqCst), 1, "{text}");
    assert!(
        text.contains("Proofline could not read the review of the staged changes:"),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "It continues at {}; read it later with `proofline findings --review {review_id}`.",
            review_url(&origin, review_id)
        )),
        "{text}"
    );
    assert!(
        text.contains("The commit proceeds without a complete review."),
        "{text}"
    );
}

/// A 5-branch stack respects `MAX_PUSH_REFS` (3), resolves the repository once,
/// reviews the first 3 concurrently, and reports the remaining 2 as skipped.
#[tokio::test]
async fn five_branch_stack_reviews_first_three_and_reports_two_skipped() {
    let checkout = Checkout::new().await;
    let mut lines = String::new();
    for idx in 1..=5 {
        let name = format!("stack-{idx}");
        let file = format!("s{idx}.rs");
        let sha = checkout
            .branch_commit(&name, &file, &format!("fn s{idx}() {{}}\n"))
            .await;
        let _ = writeln!(
            lines,
            "refs/heads/{name} {sha} refs/heads/{name} {}",
            checkout.base
        );
    }

    let ids = vec![
        "0190f3a0-0000-7000-8000-000000000351",
        "0190f3a0-0000-7000-8000-000000000352",
        "0190f3a0-0000-7000-8000-000000000353",
    ];
    let (origin, lookups, uploads) = serve_console(ids, |_, _| ReadStep::Json {
        status: "COMPLETED",
        findings: json!([]),
        delay: Duration::ZERO,
    })
    .await;

    checkout
        .git(&["config", "proofline.hook.pre-push.onIncomplete", "block"])
        .await;

    let output = checkout
        .proofline(
            &origin,
            &[
                "hook",
                "run",
                "pre-push",
                "origin",
                "https://github.com/acme/web.git",
            ],
            &lines,
        )
        .await;
    let text = stderr(&output);

    assert_eq!(output.status.code(), Some(1), "{text}");
    assert_eq!(lookups.load(Ordering::SeqCst), 1, "{text}");
    assert_eq!(uploads.lock().unwrap().len(), 3, "{text}");
    assert!(
        text.contains(
            "Proofline reviews at most 3 branches per push, so 2 more were not reviewed."
        ),
        "{text}"
    );
}
