//! Git hooks against real checkouts: what install and uninstall touch, the
//! exit policy, and the base each pushed branch is reviewed against.

use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::{Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use std::collections::HashMap;
use tokio::process::Command;

const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
const REPOSITORY: &str = "0190f3a0-0000-7000-8000-000000000022";
const REVIEW: &str = "0190f3a0-0000-7000-8000-000000000033";
const TOKEN: &str = "hook-test-token";

type Uploads = Arc<Mutex<Vec<Value>>>;
/// Hook settings, the console's origin, the expected exit code and the
/// messages the output must hold.
type HookCase<'a> = (Vec<(&'a str, &'a str)>, &'a str, i32, &'a [&'a str]);

/// One finding of `severity` in `lifecycle_state`, in the CODE lane's domain
/// catalog when `code_only`.
fn findings(severity: &str, code_only: bool, lifecycle_state: &str) -> Value {
    json!([{
        "id": "0190f3a0-0000-7000-8000-000000000055",
        "severity": severity,
        "risk_domain": if code_only { "logic" } else { "data_integrity" },
        "claim": "Orders are dropped on retry. The handler acknowledges first.",
        "impact": "orders are lost",
        "lifecycle_state": lifecycle_state,
        "evidence_refs": [{
            "kind": "CODE",
            "label": "handler",
            "repository_path": "orders.rs",
            "start_line": 1,
        }],
    }])
}

/// A console whose every patch review completes with one finding of `severity`.
async fn serve(uploads: Uploads, severity: &str, code_only: bool) -> String {
    serve_review(
        uploads,
        "COMPLETED",
        u8::from(!code_only),
        findings(severity, code_only, "ACTIVE"),
        code_only.then_some("COMPLETED"),
    )
    .await
}

/// A console whose every patch review has `status`, counts `assessment_count`
/// assessments, and lists one complete assessment that holds `findings`. With
/// `code_status`, a CODE record in that status holds them instead, beside the
/// assessment only when one is counted.
async fn serve_review(
    uploads: Uploads,
    status: &'static str,
    assessment_count: u8,
    findings: Value,
    code_status: Option<&'static str>,
) -> String {
    serve_reads(
        uploads,
        status,
        assessment_count,
        findings,
        code_status,
        None,
    )
    .await
}

/// As [`serve_review`], but with `script` read `n` returns the findings at
/// `script.1[n]` in place of `findings`, every read past that list waits past
/// any hook timeout, and `script.0` counts the reads that started.
async fn serve_reads(
    uploads: Uploads,
    status: &'static str,
    assessment_count: u8,
    findings: Value,
    code_status: Option<&'static str>,
    script: Option<(Arc<AtomicUsize>, Vec<Value>)>,
) -> String {
    let (reads, script) = script.unzip();
    let reads = reads.unwrap_or_default();
    let app = Router::new()
        .route(
            &format!("/api/v1/organizations/{ORG}/review-repository-source"),
            get(|Query(query): Query<HashMap<String, String>>| async move {
                assert_eq!(query["full_name"], "acme/web");
                // Only github.com holds acme/web, as on the real console.
                if query["host"] == "github.com" {
                    assert_eq!(query["provider"], "github");
                    (
                        axum::http::StatusCode::OK,
                        Json(json!({ "repository_id": REPOSITORY })),
                    )
                } else {
                    (
                        axum::http::StatusCode::NOT_FOUND,
                        Json(json!({ "detail": "repository not found" })),
                    )
                }
            }),
        )
        .route(
            &format!("/api/v1/organizations/{ORG}/repositories/{REPOSITORY}/patch-reviews"),
            post(
                |State(uploads): State<Uploads>, Json(body): Json<Value>| async move {
                    uploads.lock().unwrap().push(body);
                    Json(json!({ "review_id": REVIEW, "existing": false, "patch_digest": "a".repeat(64) }))
                },
            ),
        )
        .route(
            &format!("/api/v1/organizations/{ORG}/reviews/{REVIEW}"),
            get(move || {
                let read = reads.fetch_add(1, Ordering::SeqCst);
                // No script serves the default findings, each step its own, and a
                // script that has run out stalls the read.
                let (findings, stall) = match script.as_ref().map(|script| script.get(read)) {
                    None => (findings.clone(), false),
                    Some(Some(step)) => (step.clone(), false),
                    Some(None) => (findings.clone(), true),
                };
                async move {
                    if stall {
                        tokio::time::sleep(std::time::Duration::from_secs(600)).await;
                    }
                    let mut document = json!({
                        "id": REVIEW,
                        "kind": "PATCH",
                        "status": status,
                        "assessment_count": assessment_count,
                        "assessments": [{
                            "id": "0190f3a0-0000-7000-8000-000000000044",
                            "environment_display_name": "production",
                            "status": "COMPLETED",
                            "findings": findings,
                            "checks": { "receipt_recorded": true, "status": "READY", "families": [] },
                        }],
                    });
                    if let Some(code_status) = code_status {
                        document["code_assessment"] = json!({
                            "id": "0190f3a0-0000-7000-8000-000000000066",
                            "status": code_status,
                            "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
                            "head_commit_sha": "89abcdef0123456789abcdef0123456789abcdef",
                            "findings": document["assessments"][0]["findings"],
                        });
                        if assessment_count == 0 {
                            document["assessments"] = json!([]);
                        } else {
                            document["assessments"][0]["findings"] = json!([]);
                        }
                    }
                    Json(document)
                }
            }),
        )
        .with_state(uploads);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    origin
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

    fn hook(&self, name: &str) -> PathBuf {
        self.root().join(".git/hooks").join(name)
    }

    fn environment(&self, command: &mut Command) {
        command
            .current_dir(self.root())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", self.temporary.path().join("gitconfig"))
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

    /// Run the official framework with the real CLI on PATH, without installing
    /// a Git hook or changing any of the developer's configuration.
    async fn pre_commit(&self, origin: &str) -> Output {
        let protected = [
            self.root().join(".pre-commit-config.yaml"),
            self.root().join(".git/config"),
            self.hook("pre-commit"),
        ];
        let mut before = Vec::new();
        for path in &protected {
            before.push(tokio::fs::read(path).await.unwrap());
        }
        let status = self.git(&["status", "--porcelain"]).await;
        let staged = self.git(&["diff", "--cached"]).await;
        let path = std::env::join_paths(std::iter::once(self.temporary.path().join("bin")).chain(
            std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
        ))
        .unwrap();
        let mut command = Command::new("pre-commit");
        command
            .args([
                "run",
                "proofline-pre-commit",
                "--hook-stage",
                "pre-commit",
                "--color",
                "never",
            ])
            .env("PATH", path)
            .env(
                "PRE_COMMIT_HOME",
                self.temporary.path().join("pre-commit-cache"),
            )
            .env("PROOFLINE_BASE_URL", origin)
            .env("PROOFLINE_ORGANIZATION_ID", ORG)
            .env("PROOFLINE_TOKEN", TOKEN)
            .env_remove("SKIP")
            .stdin(std::process::Stdio::null());
        self.environment(&mut command);
        let output = command
            .output()
            .await
            .expect("install official pre-commit >=3.2.0 on PATH to run the framework integration");
        for (path, bytes) in protected.iter().zip(before) {
            assert_eq!(
                tokio::fs::read(path).await.unwrap(),
                bytes,
                "{} changed",
                path.display()
            );
        }
        assert_eq!(self.git(&["status", "--porcelain"]).await, status);
        assert_eq!(self.git(&["diff", "--cached"]).await, staged);
        assert!(
            !tokio::fs::try_exists(self.hook("pre-commit.legacy"))
                .await
                .unwrap()
        );
        output
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn read(path: &Path) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

#[tokio::test]
async fn install_writes_only_its_own_scripts_and_uninstall_removes_only_them() {
    let checkout = Checkout::new().await;
    let unused = "http://127.0.0.1:9";
    let output = checkout.proofline(unused, &["hooks", "install"], "").await;
    assert!(output.status.success(), "{}", stderr(&output));
    let script = read(&checkout.hook("pre-commit")).unwrap();
    assert!(script.contains("exec proofline hook run pre-commit \"$@\""));
    assert!(read(&checkout.hook("pre-push")).is_some());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(checkout.hook("pre-commit"))
            .unwrap()
            .permissions()
            .mode();
        // The owner's hook must run even when umask removes group/other access.
        assert_eq!(mode & 0o100, 0o100);
    }

    // A second install changes nothing, and the checkout stays clean.
    let again = checkout.proofline(unused, &["hooks", "install"], "").await;
    assert!(stderr(&again).contains("already installed"));
    assert_eq!(read(&checkout.hook("pre-commit")).unwrap(), script);
    assert_eq!(checkout.git(&["status", "--porcelain"]).await, "");

    // Another tool's hook is never replaced or removed.
    let foreign = "#!/bin/sh\nnpx lint-staged\n";
    std::fs::write(checkout.hook("pre-push"), foreign).unwrap();
    let install = checkout
        .proofline(unused, &["hooks", "install", "--pre-push"], "")
        .await;
    assert!(stderr(&install).contains("proofline hook run pre-push \"$@\""));
    let uninstall = checkout
        .proofline(unused, &["hooks", "uninstall"], "")
        .await;
    assert!(uninstall.status.success(), "{}", stderr(&uninstall));
    assert_eq!(read(&checkout.hook("pre-commit")), None);
    assert_eq!(read(&checkout.hook("pre-push")).as_deref(), Some(foreign));

    // A hooks path, as Husky sets, gets the line to add and no file.
    checkout.git(&["config", "core.hooksPath", ".husky"]).await;
    let husky = checkout.proofline(unused, &["hooks", "install"], "").await;
    assert!(husky.status.success(), "{}", stderr(&husky));
    assert!(stderr(&husky).contains("proofline hook run pre-commit \"$@\""));
    assert!(!checkout.root().join(".husky").exists());
    assert_eq!(read(&checkout.hook("pre-commit")), None);
}

#[tokio::test]
async fn the_exit_policy_blocks_only_on_request_and_never_reads_a_gap_as_clean() {
    let checkout = Checkout::new().await;
    let uploads = Uploads::default();
    let origin = serve(uploads.clone(), "SERIOUS", false).await;
    let run = ["hook", "run", "pre-commit"];

    let nothing = checkout.proofline(&origin, &run, "").await;
    assert_eq!(nothing.status.code(), Some(0), "{}", stderr(&nothing));
    assert!(stderr(&nothing).contains("nothing to review"));
    assert!(uploads.lock().unwrap().is_empty());

    tokio::fs::write(checkout.root().join("orders.rs"), "fn main() { retry() }\n")
        .await
        .unwrap();
    checkout.git(&["add", "orders.rs"]).await;
    let unreachable = "http://127.0.0.1:9";
    let warning = serve(Uploads::default(), "WARNING", false).await;
    let unknown = serve(Uploads::default(), "CRITICAL", false).await;
    let code_origin = serve(Uploads::default(), "SERIOUS", true).await;
    let code_warning = serve(Uploads::default(), "WARNING", true).await;
    let code_resolved = serve_review(
        Uploads::default(),
        "COMPLETED",
        0,
        findings("SERIOUS", true, "RESOLVED"),
        Some("COMPLETED"),
    )
    .await;
    let resolved = serve_review(
        Uploads::default(),
        "COMPLETED",
        1,
        findings("SERIOUS", false, "RESOLVED"),
        None,
    )
    .await;
    let code_partial = serve_review(
        Uploads::default(),
        "COMPLETED",
        0,
        findings("SERIOUS", true, "ACTIVE"),
        Some("INCOMPLETE"),
    )
    .await;
    let code_partial_beside_environment = serve_review(
        Uploads::default(),
        "COMPLETED",
        1,
        findings("SERIOUS", true, "ACTIVE"),
        Some("INCOMPLETE"),
    )
    .await;
    let cases: Vec<HookCase<'_>> = vec![
        (
            vec![],
            origin.as_str(),
            0,
            &["SERIOUS  orders.rs:1  Orders are dropped on retry."],
        ),
        (
            vec![],
            code_origin.as_str(),
            0,
            &["Code-only: COMPLETED, 1 findings"],
        ),
        (
            vec![("mode", "block")],
            code_origin.as_str(),
            1,
            &["a finding at or above SERIOUS"],
        ),
        (
            vec![("mode", "block")],
            code_warning.as_str(),
            0,
            &["Code-only: COMPLETED, 1 findings"],
        ),
        (
            vec![("mode", "block"), ("failOn", "WARNING")],
            code_warning.as_str(),
            1,
            &["a finding at or above WARNING"],
        ),
        // As in `ci review`, a resolved CODE finding prints but is not open.
        (
            vec![("mode", "block")],
            code_resolved.as_str(),
            0,
            &["Code-only: COMPLETED, 1 findings"],
        ),
        // So does a resolved environment finding.
        (
            vec![("mode", "block")],
            resolved.as_str(),
            0,
            &["COMPLETED, 1 findings"],
        ),
        // A partial CODE assessment cannot prove the code clean, but the
        // open finding it recorded blocks as a complete one's does, whatever
        // `onIncomplete` says.
        (
            vec![("mode", "block"), ("onIncomplete", "warn")],
            code_partial.as_str(),
            1,
            &["blocked this commit: a finding at or above SERIOUS."],
        ),
        (
            vec![("mode", "block"), ("onIncomplete", "block")],
            code_partial.as_str(),
            1,
            &["a finding at or above SERIOUS and no complete review."],
        ),
        // A complete environment completes the review, so even
        // `onIncomplete=block` names no gap. The partial CODE finding beside
        // it prints and still blocks.
        (
            vec![("mode", "block"), ("onIncomplete", "block")],
            code_partial_beside_environment.as_str(),
            1,
            &[
                "Code-only: INCOMPLETE (incomplete: CODE_ASSESSMENT_STATE_UNAVAILABLE)",
                "blocked this commit: a finding at or above SERIOUS.",
            ],
        ),
        // In `warn` mode the partial finding prints and the commit proceeds.
        (
            vec![("onIncomplete", "warn")],
            code_partial.as_str(),
            0,
            &["SERIOUS  orders.rs:1"],
        ),
        (
            vec![("mode", "block")],
            origin.as_str(),
            1,
            &["git commit --no-verify"],
        ),
        (
            vec![("failOn", "WARNING")],
            origin.as_str(),
            0,
            &["COMPLETED, 1 findings"],
        ),
        (
            vec![],
            unreachable,
            0,
            &["The commit proceeds without a complete review."],
        ),
        (
            vec![("onIncomplete", "block")],
            unreachable,
            1,
            &["no complete review"],
        ),
        // A finding below `failOn` does not block.
        (
            vec![("mode", "block")],
            warning.as_str(),
            0,
            &["WARNING  orders.rs:1"],
        ),
        (
            vec![("mode", "block"), ("failOn", "WARNING")],
            warning.as_str(),
            1,
            &["a finding at or above WARNING"],
        ),
        // `failOn` names one of the two thresholds; the API's other
        // finding levels are refused.
        (
            vec![("failOn", "NOTE")],
            origin.as_str(),
            1,
            &["proofline.hook.pre-commit.failOn is \"NOTE\"; set it to SERIOUS or WARNING"],
        ),
        (
            vec![("failOn", "CRITICAL")],
            origin.as_str(),
            1,
            &["proofline.hook.pre-commit.failOn is \"CRITICAL\"; set it to SERIOUS or WARNING"],
        ),
        // A severity this CLI does not know is never below `failOn`.
        (
            vec![("mode", "block")],
            unknown.as_str(),
            1,
            &["a finding at or above SERIOUS"],
        ),
    ];
    for (settings, server, code, expected) in cases {
        // Fails harmlessly when the section is absent.
        let mut reset = Command::new("git");
        reset.args(["config", "--remove-section", "proofline.hook.pre-commit"]);
        checkout.environment(&mut reset);
        reset.output().await.unwrap();
        for (key, value) in &settings {
            let key = format!("proofline.hook.pre-commit.{key}");
            checkout.git(&["config", &key, value]).await;
        }
        let output = checkout.proofline(server, &run, "").await;
        let text = stderr(&output);
        assert_eq!(output.status.code(), Some(code), "{settings:?}: {text}");
        for expected in expected {
            assert!(text.contains(expected), "{settings:?}: {text}");
        }
        // No CODE record here reads as clean. Only the complete environment
        // beside the partial CODE record has no findings.
        assert!(
            !text.contains("Code-only: COMPLETED, no findings"),
            "{settings:?}: {text}"
        );
    }
    let staged = uploads.lock().unwrap()[0]["patch"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(staged.contains("+fn main() { retry() }"));
}

// The hook's deadline ends the wait for a running review, and the finding its
// last read recorded still blocks. Which read the deadline keeps is tested on
// a paused clock beside `poll_until` in `src/lib.rs`.
#[tokio::test]
async fn a_finding_read_before_the_timeout_still_blocks() {
    let checkout = Checkout::new().await;
    tokio::fs::write(checkout.root().join("orders.rs"), "fn main() { retry() }\n")
        .await
        .unwrap();
    checkout.git(&["add", "orders.rs"]).await;
    // The first read starts at once; the next would start at 5 seconds.
    for (key, value) in [
        ("timeout", "1"),
        ("mode", "block"),
        ("onIncomplete", "warn"),
    ] {
        let key = format!("proofline.hook.pre-commit.{key}");
        checkout.git(&["config", &key, value]).await;
    }
    let reads = Arc::new(AtomicUsize::new(0));
    let origin = serve_reads(
        Uploads::default(),
        "RUNNING",
        0,
        json!([]),
        Some("RUNNING"),
        Some((reads.clone(), vec![findings("SERIOUS", true, "ACTIVE")])),
    )
    .await;
    let output = checkout
        .proofline(&origin, &["hook", "run", "pre-commit"], "")
        .await;
    let text = stderr(&output);
    assert_eq!(reads.load(Ordering::SeqCst), 1, "{text}");
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(text.contains("Review is RUNNING (0s)...\n"), "{text}");
    assert!(!text.contains('\r'), "{text:?}");
    assert!(
        text.contains("blocked this commit: a finding at or above SERIOUS."),
        "{text}"
    );
    assert!(text.contains("was still running when last read"), "{text}");
}

#[tokio::test]
async fn only_a_complete_review_prints_no_findings() {
    let checkout = Checkout::new().await;
    tokio::fs::write(checkout.root().join("orders.rs"), "fn main() { retry() }\n")
        .await
        .unwrap();
    checkout.git(&["add", "orders.rs"]).await;
    // Read the result once, so a running review is still running.
    checkout
        .git(&["config", "proofline.hook.pre-commit.timeout", "0"])
        .await;
    // Each review lists one finished environment that has no findings.
    for (status, assessment_count, complete) in [
        ("COMPLETED", 1, true),
        ("RUNNING", 2, false),
        ("COMPLETED", 2, false),
        ("FAILED", 1, false),
    ] {
        let origin = serve_review(
            Uploads::default(),
            status,
            assessment_count,
            json!([]),
            None,
        )
        .await;
        let output = checkout
            .proofline(&origin, &["hook", "run", "pre-commit"], "")
            .await;
        let text = stderr(&output);
        let case = format!("{status} with {assessment_count} assessments: {text}");
        assert_eq!(output.status.code(), Some(0), "{case}");
        assert!(
            text.contains("  Environment check production: COMPLETED"),
            "{case}"
        );
        assert_eq!(text.contains("no findings"), complete, "{case}");
        assert_eq!(
            text.contains("The commit proceeds without a complete review."),
            !complete,
            "{case}"
        );
    }
    for (status, complete) in [
        ("COMPLETED", true),
        ("INCOMPLETE", false),
        ("FUTURE_STATE", false),
    ] {
        let origin =
            serve_review(Uploads::default(), "COMPLETED", 0, json!([]), Some(status)).await;
        let output = checkout
            .proofline(&origin, &["hook", "run", "pre-commit"], "")
            .await;
        let text = stderr(&output);
        assert_eq!(output.status.code(), Some(0), "{status}: {text}");
        assert!(text.contains("Code-only:"), "{status}: {text}");
        assert_eq!(text.contains("no findings"), complete, "{status}: {text}");
        assert_eq!(
            text.contains("The commit proceeds without a complete review."),
            !complete,
            "{status}: {text}"
        );
    }
}

#[tokio::test]
async fn each_pushed_branch_is_reviewed_against_the_commit_the_remote_has() {
    let checkout = Checkout::new().await;
    let uploads = Uploads::default();
    let origin = serve(uploads.clone(), "SERIOUS", false).await;
    let pushed = checkout
        .commit("orders.rs", "fn main() { pushed() }\n")
        .await;
    let head = checkout
        .commit("orders.rs", "fn main() { local() }\n")
        .await;
    let zero = "0".repeat(40);
    let input = format!(
        "refs/heads/feature {head} refs/heads/feature {zero}\n\
         refs/heads/main {head} refs/heads/main {pushed}\n"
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
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let uploads = uploads.lock().unwrap();
    let bases: Vec<&str> = uploads
        .iter()
        .map(|upload| upload["base_commit_sha"].as_str().unwrap())
        .collect();
    assert_eq!(bases, [checkout.base.as_str(), pushed.as_str()]);
    assert!(
        uploads[1]["patch"]
            .as_str()
            .unwrap()
            .contains("-fn main() { pushed() }")
    );
}

/// Real pushes through the installed hook: the destination ref, not the
/// source, says whether a line is a branch to review or a tag to skip.
#[tokio::test]
async fn a_push_reviews_the_branches_it_updates_and_skips_tags_and_deletions() {
    let checkout = Checkout::new().await;
    let uploads = Uploads::default();
    let origin = serve(uploads.clone(), "SERIOUS", false).await;
    let remote = checkout.temporary.path().join("remote.git");
    checkout
        .git(&["init", "-q", "--bare", remote.to_str().unwrap()])
        .await;
    checkout
        .git(&[
            "remote",
            "set-url",
            "--push",
            "origin",
            remote.to_str().unwrap(),
        ])
        .await;
    checkout
        .git(&["push", "-q", "--no-verify", "origin", "main"])
        .await;
    let bin = checkout.temporary.path().join("bin");
    tokio::fs::create_dir_all(&bin).await.unwrap();
    tokio::fs::copy(
        env!("CARGO_BIN_EXE_proofline"),
        bin.join(format!("proofline{}", std::env::consts::EXE_SUFFIX)),
    )
    .await
    .unwrap();
    let path = std::env::join_paths(std::iter::once(bin).chain(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    )))
    .unwrap();
    let install = checkout
        .proofline(&origin, &["hooks", "install", "--pre-push"], "")
        .await;
    assert!(install.status.success(), "{}", stderr(&install));
    checkout
        .git(&["config", "proofline.hook.pre-push.onIncomplete", "block"])
        .await;
    let head = checkout
        .commit("orders.rs", "fn main() { pushed() }\n")
        .await;
    checkout.git(&["tag", "v3", &head]).await;
    let push = async |refspecs: &[&str]| {
        uploads.lock().unwrap().clear();
        let mut command = Command::new("git");
        command
            .args(["push", "-q", "origin"])
            .args(refspecs)
            .env("PATH", &path)
            .env("PROOFLINE_BASE_URL", &origin)
            .env("PROOFLINE_ORGANIZATION_ID", ORG)
            .env("PROOFLINE_TOKEN", TOKEN);
        checkout.environment(&mut command);
        let output = command.output().await.unwrap();
        assert!(output.status.success(), "{refspecs:?}: {}", stderr(&output));
        uploads
            .lock()
            .unwrap()
            .iter()
            .map(|upload| upload["base_commit_sha"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };

    // A revision pushed to a tag is no review, beside a branch or alone.
    assert_eq!(push(&["HEAD:refs/tags/v1"]).await, Vec::<String>::new());
    assert_eq!(
        push(&["HEAD:refs/heads/feature", "HEAD:refs/tags/v2"]).await,
        std::slice::from_ref(&checkout.base)
    );
    // A lightweight tag pushed as a new branch is reviewed as a new branch.
    assert_eq!(
        push(&["refs/tags/v3:refs/heads/release"]).await,
        std::slice::from_ref(&checkout.base)
    );
    assert_eq!(
        push(&[":refs/tags/v1", ":refs/heads/feature"]).await,
        Vec::<String>::new()
    );
}

#[tokio::test]
#[ignore = "requires official pre-commit >=3.2.0 on PATH; run this suite with --include-ignored"]
async fn the_pre_commit_framework_preserves_selection_policy_and_existing_configuration() {
    let checkout = Checkout::new().await;
    let base = checkout
        .commit(
            ".pre-commit-config.yaml",
            include_str!("fixtures/pre-commit-config.yaml"),
        )
        .await;
    checkout
        .git(&["update-ref", "refs/remotes/origin/main", &base])
        .await;
    checkout
        .git(&["config", "fixture.preserved", "existing value"])
        .await;
    tokio::fs::write(
        checkout.hook("pre-commit"),
        "#!/bin/sh\n# Existing developer hook.\nexit 0\n",
    )
    .await
    .unwrap();
    let bin = checkout.temporary.path().join("bin");
    tokio::fs::create_dir_all(&bin).await.unwrap();
    tokio::fs::copy(
        env!("CARGO_BIN_EXE_proofline"),
        bin.join(format!("proofline{}", std::env::consts::EXE_SUFFIX)),
    )
    .await
    .unwrap();
    let uploads = Uploads::default();
    let complete = serve(uploads.clone(), "SERIOUS", false).await;
    let empty = checkout.pre_commit(&complete).await;
    let text = String::from_utf8_lossy(&empty.stdout);
    assert_eq!(empty.status.code(), Some(0), "{empty:?}");
    assert!(text.contains("nothing to review"), "{empty:?}");
    assert!(uploads.lock().unwrap().is_empty());

    tokio::fs::write(
        checkout.root().join("orders.rs"),
        "fn main() { staged() }\n",
    )
    .await
    .unwrap();
    tokio::fs::write(
        checkout.root().join("not a remote.rs"),
        "fn second() { staged_second() }\n",
    )
    .await
    .unwrap();
    checkout.git(&["add", "orders.rs", "not a remote.rs"]).await;
    tokio::fs::write(
        checkout.root().join("orders.rs"),
        "fn main() { unstaged() }\n",
    )
    .await
    .unwrap();
    let staged = checkout.pre_commit(&complete).await;
    assert_eq!(staged.status.code(), Some(0), "{staged:?}");
    {
        let uploads = uploads.lock().unwrap();
        // Appended filenames would be interpreted as a Git remote, preventing
        // this actual CLI upload. The two paths must stay in one staged review.
        assert_eq!(uploads.len(), 1);
        assert_eq!(uploads[0]["base_commit_sha"], base);
        assert_eq!(uploads[0]["trigger_source"], "HOOK_PRE_COMMIT");
        let patch = uploads[0]["patch"].as_str().unwrap();
        assert!(patch.contains("+fn main() { staged() }"));
        assert!(patch.contains("+fn second() { staged_second() }"));
        assert!(!patch.contains("unstaged()"));
    }

    for (setting, expected_exit) in [("warn", 0), ("block", 1)] {
        checkout
            .git(&["config", "proofline.hook.pre-commit.onIncomplete", setting])
            .await;
        let origin = serve_review(Uploads::default(), "INCOMPLETE", 1, json!([]), None).await;
        let output = checkout.pre_commit(&origin).await;
        let text = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.code(), Some(expected_exit), "{output:?}");
        assert!(text.contains("INCOMPLETE"), "{output:?}");
        assert!(!text.contains("no findings"), "{output:?}");
        if setting == "warn" {
            assert!(text.contains("without a complete review"), "{output:?}");
        } else {
            assert!(text.contains("git commit --no-verify"), "{output:?}");
        }
    }
    checkout
        .git(&["config", "proofline.hook.pre-commit.mode", "block"])
        .await;
    let blocked = checkout.pre_commit(&complete).await;
    assert_eq!(blocked.status.code(), Some(1), "{blocked:?}");
    assert!(String::from_utf8_lossy(&blocked.stdout).contains("a finding at or above SERIOUS"));
}

/// `PATH` with a stand-in for `ssh -G` first, and the file it logs each call's
/// arguments to, next to `tokens`, the Proofline tokens it was given. As in
/// SSH, aliases are case-sensitive. `github-work` and `Work-GitHub` stand for
/// github.com, as `shared` does for the user `git` and `custom-port` on port
/// 2222 unless the call names another; `github-443` stands for GitHub's SSH
/// over port 443, which github.com itself uses, and `gitlab-work` for
/// gitlab.com. Other hosts stand for themselves.
#[cfg(unix)]
async fn ssh_alias_path(checkout: &Checkout) -> (std::ffi::OsString, PathBuf) {
    use std::os::unix::fs::PermissionsExt as _;
    let bin = checkout.temporary.path().join("ssh-bin");
    tokio::fs::create_dir_all(&bin).await.unwrap();
    let ssh = bin.join("ssh");
    tokio::fs::write(
        &ssh,
        "#!/bin/sh\n[ \"$1\" = -G ] || exit 1\nbin=$(dirname \"$0\")\n\
         echo \"$*\" >> \"$bin/calls\"\n\
         echo \"${PROOFLINE_TOKEN-none} ${PROOFLINE_ID_TOKEN-none}\" >> \"$bin/tokens\"\n\
         given=; [ \"$2\" = -p ] && given=$3\nfor to; do :; done\n\
         host=${to#*@} user=${to%@*} port=22\nname=$host\n\
         case $host in\n\
         github-work | Work-GitHub) name=github.com ;;\n\
         shared) [ \"$user\" = git ] && name=github.com ;;\n\
         custom-port) name=github.com port=2222 ;;\n\
         github-443 | github.com) name=ssh.github.com port=443 ;;\n\
         gitlab-work) name=gitlab.com ;;\n\
         esac\n\
         printf 'user git\\nhostname %s\\nport %s\\n' \"$name\" \"${given:-$port}\"\n",
    )
    .await
    .unwrap();
    tokio::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o755))
        .await
        .unwrap();
    let path = std::env::join_paths(std::iter::once(bin.clone()).chain(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    )))
    .unwrap();
    (path, bin.join("calls"))
}

/// The CLI with `path` as its `PATH`.
#[cfg(unix)]
async fn proofline_on(
    checkout: &Checkout,
    path: &std::ffi::OsStr,
    origin: &str,
    args: &[&str],
) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .env("PROOFLINE_TOKEN", TOKEN)
        .env("PATH", path)
        .args(["--base-url", origin, "--org", ORG])
        .args(args)
        .stdin(std::process::Stdio::null());
    checkout.environment(&mut command);
    command.output().await.unwrap()
}

/// A console that finds no repository on any host, and each lookup it was
/// asked for, in order, as `<host> <provider>`.
async fn serve_missing() -> (String, Arc<Mutex<Vec<String>>>) {
    let hosts = Arc::new(Mutex::new(Vec::new()));
    let asked = hosts.clone();
    let app = Router::new().route(
        &format!("/api/v1/organizations/{ORG}/review-repository-source"),
        get(move |Query(query): Query<HashMap<String, String>>| {
            asked
                .lock()
                .unwrap()
                .push(format!("{} {}", query["host"], query["provider"]));
            async {
                (
                    axum::http::StatusCode::NOT_FOUND,
                    Json(json!({ "detail": "repository not found" })),
                )
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (origin, hosts)
}

async fn stage_a_change(checkout: &Checkout) {
    tokio::fs::write(checkout.root().join("orders.rs"), "fn main() { retry() }\n")
        .await
        .unwrap();
    checkout.git(&["add", "orders.rs"]).await;
}

// GitHub's SSH over port 443 (`Host github.com`, `HostName ssh.github.com`)
// keeps a github.com remote's lookup: the remote's own host comes first, and
// SSH is not asked about a host the console knows.
#[cfg(unix)]
#[tokio::test]
async fn ssh_over_port_443_keeps_the_github_com_lookup() {
    let checkout = Checkout::new().await;
    let uploads = Uploads::default();
    let origin = serve(uploads.clone(), "WARNING", true).await;
    let (path, calls) = ssh_alias_path(&checkout).await;
    stage_a_change(&checkout).await;
    checkout
        .git(&["remote", "set-url", "origin", "git@github.com:acme/web.git"])
        .await;
    let output = proofline_on(&checkout, &path, &origin, &["hook", "run", "pre-commit"]).await;
    let text = stderr(&output);
    assert!(!text.contains("could not review"), "{text}");
    assert_eq!(uploads.lock().unwrap().len(), 1);
    assert_eq!(
        read(&calls),
        None,
        "ssh was asked about a host the console knows"
    );
}

// Git connects through SSH, which resolves an alias in the SSH config, so a
// remote the console doesn't know is looked up again on the host the alias
// stands for: whether the remote names the alias, the alias stands for
// GitHub's SSH over port 443, Git rewrites a github.com remote to it, or
// --repo names it.
#[cfg(unix)]
#[tokio::test]
async fn an_ssh_host_alias_is_looked_up_on_the_host_it_stands_for() {
    let checkout = Checkout::new().await;
    let uploads = Uploads::default();
    let origin = serve(uploads.clone(), "WARNING", true).await;
    let (path, _) = ssh_alias_path(&checkout).await;
    stage_a_change(&checkout).await;
    let hook =
        async || proofline_on(&checkout, &path, &origin, &["hook", "run", "pre-commit"]).await;
    let mut outputs = Vec::new();
    for remote in [
        "git@github-work:acme/web.git",
        "git@github-443:acme/web.git",
    ] {
        checkout.git(&["remote", "set-url", "origin", remote]).await;
        outputs.push(hook().await);
    }
    checkout
        .git(&["remote", "set-url", "origin", "git@github.com:acme/web.git"])
        .await;
    checkout
        .git(&[
            "config",
            "url.git@github-work:.insteadOf",
            "git@github.com:",
        ])
        .await;
    outputs.push(hook().await);
    outputs.push(
        proofline_on(
            &checkout,
            &path,
            &origin,
            &[
                "review",
                "--staged",
                "--no-wait",
                "--repo",
                "git@github-work:acme/web.git",
            ],
        )
        .await,
    );
    for output in &outputs {
        let text = stderr(output);
        assert!(!text.contains("404"), "{text}");
        assert!(!text.contains("could not review"), "{text}");
    }
    assert_eq!(uploads.lock().unwrap().len(), 4);
}

// SSH matches `Host` patterns by case, and its configuration can turn on the
// user and the port, so `ssh -G` gets the remote's as Git hands them to SSH.
#[cfg(unix)]
#[tokio::test]
async fn ssh_is_asked_about_the_remote_as_it_is_written() {
    let checkout = Checkout::new().await;
    let uploads = Uploads::default();
    let origin = serve(uploads.clone(), "WARNING", true).await;
    let (path, calls) = ssh_alias_path(&checkout).await;
    stage_a_change(&checkout).await;
    for remote in [
        "git@Work-GitHub:acme/web.git",
        "git@shared:acme/web.git",
        "ssh://git@custom-port:22/acme/web.git",
        // The password, which SSH takes no part of, stays out of its arguments.
        "ssh://git:hunter2@Work-GitHub/acme/web.git",
    ] {
        checkout.git(&["remote", "set-url", "origin", remote]).await;
        let output = proofline_on(&checkout, &path, &origin, &["hook", "run", "pre-commit"]).await;
        let text = stderr(&output);
        assert!(!text.contains("could not review"), "{remote}: {text}");
    }
    assert_eq!(uploads.lock().unwrap().len(), 4);
    assert_eq!(
        read(&calls).unwrap().lines().collect::<Vec<_>>(),
        [
            "-G -- git@Work-GitHub",
            "-G -- git@shared",
            "-G -p 22 -- git@custom-port",
            "-G -- git@Work-GitHub",
        ]
    );
}

// `ssh -G` runs the configuration's `Match exec` commands, which have no use
// for the credentials the CLI reads from its environment.
#[cfg(unix)]
#[tokio::test]
async fn ssh_is_not_given_proofline_tokens() {
    let checkout = Checkout::new().await;
    let uploads = Uploads::default();
    let origin = serve(uploads.clone(), "WARNING", true).await;
    let (path, calls) = ssh_alias_path(&checkout).await;
    stage_a_change(&checkout).await;
    checkout
        .git(&[
            "remote",
            "set-url",
            "origin",
            "git@github-work:acme/web.git",
        ])
        .await;
    let mut command = Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .env("PROOFLINE_TOKEN", TOKEN)
        .env("PROOFLINE_ID_TOKEN", "id-token")
        .env("PATH", &path)
        .args(["--base-url", &origin, "--org", ORG])
        .args(["hook", "run", "pre-commit"])
        .stdin(std::process::Stdio::null());
    checkout.environment(&mut command);
    let output = command.output().await.unwrap();
    assert_eq!(uploads.lock().unwrap().len(), 1, "{}", stderr(&output));
    assert_eq!(
        read(&calls.with_file_name("tokens")).as_deref(),
        Some("none none\n")
    );
}

// When neither the alias nor the host SSH resolves it to holds the
// repository, the message names both, for commands and hooks alike. The
// second lookup guesses the provider from the resolved host, so an alias
// for gitlab.com is looked up as GitLab there.
#[cfg(unix)]
#[tokio::test]
async fn a_repository_missing_on_both_hosts_names_both() {
    let checkout = Checkout::new().await;
    let (origin, hosts) = serve_missing().await;
    let (path, _) = ssh_alias_path(&checkout).await;
    stage_a_change(&checkout).await;
    for (alias, resolved, provider) in [
        ("github-work", "github.com", "github"),
        ("gitlab-work", "gitlab.com", "gitlab"),
    ] {
        let remote = format!("git@{alias}:acme/web.git");
        checkout
            .git(&["remote", "set-url", "origin", &remote])
            .await;
        for args in [
            &["hook", "run", "pre-commit"][..],
            &["findings", "--pr", "1"],
        ] {
            hosts.lock().unwrap().clear();
            let text = stderr(&proofline_on(&checkout, &path, &origin, args).await);
            let named = format!(
                "looked up acme/web on host {alias} and on host {resolved}, its SSH host: "
            );
            assert!(text.contains(&named), "{text}");
            assert!(text.contains("HTTP 404: repository not found"), "{text}");
            assert_eq!(
                *hosts.lock().unwrap(),
                [
                    format!("{alias} github"),
                    format!("{alias} gitlab"),
                    format!("{alias} git"),
                    format!("{resolved} {provider}")
                ]
            );
        }
    }
    // Port 22 spelled out names no other lookup, so the host is asked once.
    checkout
        .git(&[
            "remote",
            "set-url",
            "origin",
            "ssh://git@github.com:22/acme/web.git",
        ])
        .await;
    hosts.lock().unwrap().clear();
    proofline_on(&checkout, &path, &origin, &["findings", "--pr", "1"]).await;
    assert_eq!(*hosts.lock().unwrap(), ["github.com github"]);
}

// A host no SSH config resolves is looked up only as written; when the
// console finds no repository there, the message names the repository and
// host, for commands and hooks alike, whether or not the host settles the
// provider.
#[tokio::test]
async fn a_repository_the_console_cannot_find_is_named_with_its_host() {
    let checkout = Checkout::new().await;
    let (origin, hosts) = serve_missing().await;
    stage_a_change(&checkout).await;
    for (remote, named, asked) in [
        (
            "git@unknown-alias.invalid:acme/web.git",
            "registers no repository acme/web on unknown-alias.invalid ",
            &[
                "unknown-alias.invalid github",
                "unknown-alias.invalid gitlab",
                "unknown-alias.invalid git",
            ][..],
        ),
        (
            "https://github.com/acme/web.git",
            "looked up acme/web on host github.com: ",
            &["github.com github"],
        ),
    ] {
        checkout.git(&["remote", "set-url", "origin", remote]).await;
        for args in [
            &["hook", "run", "pre-commit"][..],
            &["findings", "--pr", "1"],
        ] {
            hosts.lock().unwrap().clear();
            let text = stderr(&checkout.proofline(&origin, args, "").await);
            assert!(text.contains(named), "{text}");
            assert_eq!(*hosts.lock().unwrap(), asked);
        }
    }
}
