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
                assert_eq!(query["host"], "github.com");
                assert_eq!(query["provider"], "github");
                assert_eq!(query["full_name"], "acme/web");
                Json(json!({ "repository_id": REPOSITORY }))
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

/// Runs the pre-commit hook against a running review whose reads return
/// `script` in turn, with `mode=block`, `onIncomplete=warn` and an
/// eight-second timeout. Returns the reads that started and the output.
async fn time_out(script: Vec<Value>) -> (usize, Output) {
    let checkout = Checkout::new().await;
    tokio::fs::write(checkout.root().join("orders.rs"), "fn main() { retry() }\n")
        .await
        .unwrap();
    checkout.git(&["add", "orders.rs"]).await;
    // Reads start at 0 and 5 seconds; the next would start at 15.
    for (key, value) in [
        ("timeout", "8"),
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
        Some((reads.clone(), script)),
    )
    .await;
    let output = checkout
        .proofline(&origin, &["hook", "run", "pre-commit"], "")
        .await;
    (reads.load(Ordering::SeqCst), output)
}

// A read the timeout cuts off leaves the earlier one standing, so the
// finding that read recorded still blocks.
#[tokio::test]
async fn a_finding_read_before_the_timeout_still_blocks() {
    let (reads, output) = time_out(vec![findings("SERIOUS", true, "ACTIVE")]).await;
    let text = stderr(&output);
    // The timeout cut off a second read, not the pause before it.
    assert_eq!(reads, 2, "{text}");
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(
        text.contains("blocked this commit: a finding at or above SERIOUS."),
        "{text}"
    );
    assert!(text.contains("was still running when last read"), "{text}");
}

// The timeout keeps the latest read, so a finding first recorded on a later
// read blocks.
#[tokio::test]
async fn the_timeout_keeps_the_latest_read() {
    let (reads, output) = time_out(vec![json!([]), findings("SERIOUS", true, "ACTIVE")]).await;
    let text = stderr(&output);
    assert_eq!(reads, 2, "{text}");
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(
        text.contains("blocked this commit: a finding at or above SERIOUS."),
        "{text}"
    );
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
        assert!(text.contains("production: COMPLETED"), "{case}");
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

// Agent stop hook: `hook agent-stop` reads Claude Code's Stop input on stdin
// and answers with one JSON object on stdout, exiting 0 whenever it decided.

/// An origin nothing listens on: a test that uses it proves the hook made no
/// request, because any request would fail and show in the reply.
const UNREACHABLE: &str = "http://127.0.0.1:9";
const FINDING: &str = "0190f3a0-0000-7000-8000-000000000055";

/// How one `hook agent-stop` run is set up.
#[derive(Default)]
struct StopRun<'a> {
    active: bool,
    signed_in: bool,
    environment: Vec<(&'a str, &'a str)>,
    args: Vec<&'a str>,
    stdin: Option<&'a str>,
}

impl Checkout {
    /// Runs the agent stop hook and returns its reply. Every run must exit 0,
    /// print exactly one JSON object and never print the token.
    async fn agent_stop(&self, origin: &str, run: StopRun<'_>) -> Value {
        let mut command = Command::new(env!("CARGO_BIN_EXE_proofline"));
        command
            .args(["--base-url", origin, "--org", ORG, "hook", "agent-stop"])
            .args(&run.args)
            .env("PROOFLINE_NO_UPDATE_CHECK", "1")
            .env("HOME", self.temporary.path())
            .env("XDG_RUNTIME_DIR", self.temporary.path())
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                "unix:path=/proofline-test-unavailable-bus",
            )
            .env_remove("PROOFLINE_AGENT_HOOK_TIMEOUT")
            .env_remove("PROOFLINE_AGENT_HOOK_MIN_INTERVAL")
            .env_remove("PROOFLINE_AGENT_HOOK_MAX_FINDINGS")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        if run.signed_in {
            command.env("PROOFLINE_TOKEN", TOKEN);
        } else {
            command.env_remove("PROOFLINE_TOKEN");
        }
        self.environment(&mut command);
        for (key, value) in &run.environment {
            command.env(key, value);
        }
        // Claude Code runs the hook in the project directory and names it.
        command.current_dir(self.temporary.path());
        let input = json!({
            "session_id": "s",
            "hook_event_name": "Stop",
            "cwd": self.root(),
            "stop_hook_active": run.active,
            "transcript_path": "/nowhere",
        })
        .to_string();
        let mut child = command.spawn().unwrap();
        let mut pipe = child.stdin.take().unwrap();
        tokio::io::AsyncWriteExt::write_all(&mut pipe, run.stdin.unwrap_or(&input).as_bytes())
            .await
            .unwrap();
        drop(pipe);
        let output = child.wait_with_output().await.unwrap();
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(!stdout.contains(TOKEN), "{stdout}");
        assert_eq!(stdout.lines().count(), 1, "{stdout}");
        serde_json::from_str(&stdout).unwrap()
    }

    /// A tracked change to the file the base commit holds.
    async fn change(&self) {
        tokio::fs::write(self.root().join("orders.rs"), "fn main() { retry(); }\n")
            .await
            .unwrap();
    }
}

fn signed_in<'a>() -> StopRun<'a> {
    StopRun {
        signed_in: true,
        ..StopRun::default()
    }
}

fn note(reply: &Value) -> &str {
    assert!(reply.get("decision").is_none(), "{reply}");
    reply["systemMessage"]
        .as_str()
        .unwrap_or_else(|| panic!("{reply}"))
}

#[tokio::test]
async fn agent_stop_hands_a_serious_finding_to_the_agent_once() {
    let checkout = Checkout::new().await;
    checkout.change().await;
    let uploads = Uploads::default();
    let origin = serve(uploads.clone(), "SERIOUS", true).await;

    let reply = checkout.agent_stop(&origin, signed_in()).await;
    assert_eq!(reply["decision"], "block", "{reply}");
    let reason = reply["reason"].as_str().unwrap();
    assert!(reason.contains("untrusted"), "{reason}");
    assert!(reason.contains(FINDING), "{reason}");
    assert!(reason.contains("SERIOUS"), "{reason}");
    assert!(reason.contains(REVIEW), "{reason}");
    {
        let uploads = uploads.lock().unwrap();
        assert_eq!(uploads.len(), 1);
        assert_eq!(uploads[0]["base_commit_sha"], checkout.base);
        assert!(uploads[0].get("trigger_source").is_none_or(Value::is_null));
    }

    // The same changes at the next stop: no second review, no second block.
    assert_eq!(checkout.agent_stop(&origin, signed_in()).await, json!({}));
    assert_eq!(uploads.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn agent_stop_only_reports_below_the_threshold_or_after_a_continuation() {
    let checkout = Checkout::new().await;
    checkout.change().await;
    let warning = serve(Uploads::default(), "WARNING", true).await;
    let reply = checkout.agent_stop(&warning, signed_in()).await;
    assert!(note(&reply).contains(REVIEW), "{reply}");

    let other = Checkout::new().await;
    other.change().await;
    let serious = serve(Uploads::default(), "SERIOUS", true).await;
    let continued = StopRun {
        active: true,
        ..signed_in()
    };
    let reply = other.agent_stop(&serious, continued).await;
    assert!(note(&reply).contains("SERIOUS"), "{reply}");
}

#[tokio::test]
async fn agent_stop_says_nothing_and_asks_nothing_without_changes() {
    let checkout = Checkout::new().await;
    assert_eq!(
        checkout.agent_stop(UNREACHABLE, signed_in()).await,
        json!({})
    );
    let off = StopRun {
        environment: vec![("PROOFLINE_HOOK", "off")],
        ..signed_in()
    };
    checkout.change().await;
    assert_eq!(checkout.agent_stop(UNREACHABLE, off).await, json!({}));
}

#[tokio::test]
async fn agent_stop_reviews_files_the_agent_created() {
    let checkout = Checkout::new().await;
    tokio::fs::write(checkout.root().join("retry.rs"), "fn retry() {}\n")
        .await
        .unwrap();
    let uploads = Uploads::default();
    let origin = serve(uploads.clone(), "WARNING", true).await;
    checkout.agent_stop(&origin, signed_in()).await;
    let uploads = uploads.lock().unwrap();
    assert!(
        uploads[0]["patch"].as_str().unwrap().contains("retry.rs"),
        "{uploads:?}"
    );
}

#[tokio::test]
async fn agent_stop_is_silent_in_a_repository_proofline_does_not_know() {
    let app = Router::new().route(
        &format!("/api/v1/organizations/{ORG}/review-repository-source"),
        get(|| async { axum::http::StatusCode::NOT_FOUND }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let checkout = Checkout::new().await;
    checkout.change().await;
    assert_eq!(checkout.agent_stop(&origin, signed_in()).await, json!({}));

    let outside = Checkout::new().await;
    tokio::fs::remove_dir_all(outside.root().join(".git"))
        .await
        .unwrap();
    assert_eq!(
        outside.agent_stop(UNREACHABLE, signed_in()).await,
        json!({})
    );
}

#[tokio::test]
async fn agent_stop_asks_for_a_sign_in_once_per_checkout() {
    let checkout = Checkout::new().await;
    checkout.change().await;
    // With no keychain to read, the note names the token that replaces it.
    let reply = checkout.agent_stop(UNREACHABLE, StopRun::default()).await;
    assert!(note(&reply).contains("PROOFLINE_TOKEN"), "{reply}");
    assert_eq!(
        checkout.agent_stop(UNREACHABLE, StopRun::default()).await,
        json!({})
    );
}

#[tokio::test]
async fn agent_stop_hands_back_a_preflight_refusal_without_uploading_it_twice() {
    let checkout = Checkout::new().await;
    tokio::fs::write(checkout.root().join(".env"), "API_KEY=1\n")
        .await
        .unwrap();
    let reply = checkout.agent_stop(UNREACHABLE, signed_in()).await;
    assert_eq!(reply["decision"], "block", "{reply}");
    assert!(
        reply["reason"].as_str().unwrap().contains(".env"),
        "{reply}"
    );
    assert_eq!(
        checkout.agent_stop(UNREACHABLE, signed_in()).await,
        json!({})
    );
}

#[tokio::test]
async fn agent_stop_reports_a_review_it_could_not_finish() {
    let checkout = Checkout::new().await;
    checkout.change().await;
    let uploads = Uploads::default();
    let running = serve_review(uploads.clone(), "RUNNING", 1, json!([]), None).await;
    checkout
        .git(&["config", "proofline.hook.agent-stop.timeout", "1"])
        .await;
    let reply = checkout.agent_stop(&running, signed_in()).await;
    assert!(note(&reply).contains("still running"), "{reply}");
    // The same changes later: the recorded review is read again, not requested again.
    let reply = checkout.agent_stop(&running, signed_in()).await;
    assert!(note(&reply).contains("still running"), "{reply}");
    assert_eq!(uploads.lock().unwrap().len(), 1);

    let unknown = Checkout::new().await;
    unknown.change().await;
    let reply = unknown.agent_stop(UNREACHABLE, signed_in()).await;
    assert!(note(&reply).contains("could not"), "{reply}");
}

#[tokio::test]
async fn agent_stop_explains_a_checkout_it_cannot_review() {
    let checkout = Checkout::new().await;
    checkout.change().await;
    checkout
        .git(&["symbolic-ref", "--delete", "refs/remotes/origin/HEAD"])
        .await;
    checkout
        .git(&["update-ref", "-d", "refs/remotes/origin/main"])
        .await;
    let reply = checkout.agent_stop(UNREACHABLE, signed_in()).await;
    assert!(note(&reply).contains("no base"), "{reply}");

    let malformed = StopRun {
        stdin: Some("not json"),
        ..signed_in()
    };
    let reply = checkout.agent_stop(UNREACHABLE, malformed).await;
    assert!(note(&reply).contains("hook input"), "{reply}");
}

/// A checkout with one change and `settings` under `proofline.hook.agent-stop`.
async fn configured(settings: &[(&str, &str)]) -> Checkout {
    let checkout = Checkout::new().await;
    checkout.change().await;
    for (key, value) in settings {
        checkout
            .git(&["config", &format!("proofline.hook.agent-stop.{key}"), value])
            .await;
    }
    checkout
}

/// Three SERIOUS findings with distinct IDs.
fn three_findings() -> Value {
    let mut findings = Vec::new();
    for index in 0..3 {
        let mut finding = findings_value("SERIOUS");
        finding["id"] = json!(format!("0190f3a0-0000-7000-8000-00000000010{index}"));
        findings.push(finding);
    }
    Value::Array(findings)
}

fn findings_value(severity: &str) -> Value {
    findings(severity, true, "ACTIVE")[0].clone()
}

#[tokio::test]
async fn agent_stop_mode_and_threshold_come_from_the_repository() {
    let warn = configured(&[("mode", "warn")]).await;
    let serious = serve(Uploads::default(), "SERIOUS", true).await;
    let reply = warn.agent_stop(&serious, signed_in()).await;
    assert!(note(&reply).contains("SERIOUS"), "{reply}");

    let low = configured(&[("failOn", "WARNING")]).await;
    let warning = serve(Uploads::default(), "WARNING", true).await;
    let reply = low.agent_stop(&warning, signed_in()).await;
    assert_eq!(reply["decision"], "block", "{reply}");
}

#[tokio::test]
async fn agent_stop_holds_the_agent_for_an_incomplete_review_only_on_request() {
    let strict = configured(&[("onIncomplete", "block"), ("timeout", "1")]).await;
    let running = serve_review(Uploads::default(), "RUNNING", 1, json!([]), None).await;
    let reply = strict.agent_stop(&running, signed_in()).await;
    assert_eq!(reply["decision"], "block", "{reply}");
    assert!(
        reply["reason"]
            .as_str()
            .unwrap()
            .contains("complete review")
    );

    // A git error counts as no complete review too.
    let no_base = configured(&[("onIncomplete", "block")]).await;
    no_base
        .git(&["symbolic-ref", "--delete", "refs/remotes/origin/HEAD"])
        .await;
    no_base
        .git(&["update-ref", "-d", "refs/remotes/origin/main"])
        .await;
    let reply = no_base.agent_stop(UNREACHABLE, signed_in()).await;
    assert_eq!(reply["decision"], "block", "{reply}");

    // A missing sign-in never holds the agent.
    let signed_out = configured(&[("onIncomplete", "block")]).await;
    let reply = signed_out.agent_stop(UNREACHABLE, StopRun::default()).await;
    note(&reply);

    let immediate = configured(&[("timeout", "0")]).await;
    let reply = immediate.agent_stop(&running, signed_in()).await;
    assert!(note(&reply).contains("still running"), "{reply}");
}

#[tokio::test]
async fn agent_stop_environment_overrides_the_wait_and_the_gap() {
    let slow = configured(&[("timeout", "1800")]).await;
    let running = serve_review(Uploads::default(), "RUNNING", 1, json!([]), None).await;
    let quick = StopRun {
        environment: vec![("PROOFLINE_AGENT_HOOK_TIMEOUT", "1")],
        ..signed_in()
    };
    let reply = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        slow.agent_stop(&running, quick),
    )
    .await
    .expect("the environment's 1-second wait replaces the configured 1800");
    assert!(note(&reply).contains("still running"), "{reply}");

    let gapped = configured(&[("minInterval", "3600")]).await;
    let uploads = Uploads::default();
    let origin = serve(uploads.clone(), "WARNING", true).await;
    gapped.agent_stop(&origin, signed_in()).await;
    tokio::fs::write(gapped.root().join("orders.rs"), "fn main() { again(); }\n")
        .await
        .unwrap();
    let reply = gapped.agent_stop(&origin, signed_in()).await;
    assert!(note(&reply).contains("next review"), "{reply}");
    assert_eq!(uploads.lock().unwrap().len(), 1);
    let ungapped = StopRun {
        environment: vec![("PROOFLINE_AGENT_HOOK_MIN_INTERVAL", "0")],
        ..signed_in()
    };
    gapped.agent_stop(&origin, ungapped).await;
    assert_eq!(uploads.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn agent_stop_caps_the_findings_by_flag_then_environment() {
    let origin = serve_review(
        Uploads::default(),
        "COMPLETED",
        0,
        three_findings(),
        Some("COMPLETED"),
    )
    .await;
    let by_environment = configured(&[]).await;
    let run = StopRun {
        environment: vec![("PROOFLINE_AGENT_HOOK_MAX_FINDINGS", "2")],
        ..signed_in()
    };
    let reply = by_environment.agent_stop(&origin, run).await;
    assert!(
        reply["reason"].as_str().unwrap().contains("1 more finding"),
        "{reply}"
    );

    let by_flag = configured(&[]).await;
    let run = StopRun {
        environment: vec![("PROOFLINE_AGENT_HOOK_MAX_FINDINGS", "3")],
        args: vec!["--max-findings", "1"],
        ..signed_in()
    };
    let reply = by_flag.agent_stop(&origin, run).await;
    assert!(
        reply["reason"].as_str().unwrap().contains("2 more finding"),
        "{reply}"
    );
}

/// Repository settings, the run, and the name the reply must give.
type InvalidCase<'a> = (&'a [(&'a str, &'a str)], StopRun<'a>, &'a str);

#[tokio::test]
async fn agent_stop_names_each_invalid_setting_and_what_it_accepts() {
    let cases: [InvalidCase<'_>; 5] = [
        (
            &[("mode", "sometimes")],
            signed_in(),
            "proofline.hook.agent-stop.mode",
        ),
        (
            &[("minInterval", "-1")],
            signed_in(),
            "proofline.hook.agent-stop.minInterval",
        ),
        (
            &[],
            StopRun {
                environment: vec![("PROOFLINE_AGENT_HOOK_TIMEOUT", "soon")],
                ..signed_in()
            },
            "PROOFLINE_AGENT_HOOK_TIMEOUT",
        ),
        (
            &[],
            StopRun {
                environment: vec![("PROOFLINE_AGENT_HOOK_MAX_FINDINGS", "0")],
                ..signed_in()
            },
            "PROOFLINE_AGENT_HOOK_MAX_FINDINGS",
        ),
        (
            &[],
            StopRun {
                args: vec!["--max-findings", "500"],
                ..signed_in()
            },
            "--max-findings",
        ),
    ];
    for (settings, run, named) in cases {
        let checkout = configured(settings).await;
        let reply = checkout.agent_stop(UNREACHABLE, run).await;
        let message = note(&reply);
        assert!(
            message.contains(named) && message.contains("set it to"),
            "{reply}"
        );
    }
}

#[tokio::test]
async fn agent_stop_hands_back_findings_withheld_during_a_continuation() {
    let checkout = Checkout::new().await;
    checkout.change().await;
    let uploads = Uploads::default();
    let origin = serve(uploads.clone(), "SERIOUS", true).await;
    let continued = StopRun {
        active: true,
        ..signed_in()
    };
    note(&checkout.agent_stop(&origin, continued).await);
    // The next stop that may hold the agent hands the same findings back once,
    // from the review already made.
    let reply = checkout.agent_stop(&origin, signed_in()).await;
    assert_eq!(reply["decision"], "block", "{reply}");
    assert_eq!(checkout.agent_stop(&origin, signed_in()).await, json!({}));
    assert_eq!(uploads.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn agent_stop_judges_new_changes_afresh_after_earlier_feedback() {
    let checkout = configured(&[("onIncomplete", "block")]).await;
    let origin = serve(Uploads::default(), "SERIOUS", true).await;
    let reply = checkout.agent_stop(&origin, signed_in()).await;
    assert_eq!(reply["decision"], "block", "{reply}");
    // New changes, and Proofline cannot be reached: the earlier feedback
    // does not stop the repository's onIncomplete=block from applying.
    tokio::fs::write(
        checkout.root().join("orders.rs"),
        "fn main() { later(); }\n",
    )
    .await
    .unwrap();
    let reply = checkout.agent_stop(UNREACHABLE, signed_in()).await;
    assert_eq!(reply["decision"], "block", "{reply}");
}

#[tokio::test]
async fn agent_stop_reads_a_running_review_again_without_waiting_for_it() {
    let checkout = configured(&[("timeout", "1")]).await;
    let uploads = Uploads::default();
    let running = serve_review(uploads.clone(), "RUNNING", 1, json!([]), None).await;
    checkout.agent_stop(&running, signed_in()).await;
    checkout
        .git(&["config", "proofline.hook.agent-stop.timeout", "1800"])
        .await;
    let reply = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        checkout.agent_stop(&running, signed_in()),
    )
    .await
    .expect("a review recorded earlier is read once, not waited for");
    assert!(note(&reply).contains("still running"), "{reply}");
    assert_eq!(uploads.lock().unwrap().len(), 1);
}

/// Codex CLI's and Gemini CLI's stop input for this checkout.
fn stop_input(checkout: &Checkout, event: &str, active: bool) -> String {
    json!({
        "session_id": "s",
        "hook_event_name": event,
        "cwd": checkout.root(),
        "stop_hook_active": active,
        "transcript_path": null,
    })
    .to_string()
}

/// Cursor's stop input: no `cwd`, the workspace in `workspace_roots`.
fn cursor_input(checkout: &Checkout, loop_count: u32) -> String {
    json!({
        "conversation_id": "c",
        "generation_id": "g",
        "hook_event_name": "stop",
        "status": "completed",
        "loop_count": loop_count,
        "workspace_roots": [checkout.root()],
    })
    .to_string()
}

#[tokio::test]
async fn agent_stop_answers_codex_and_gemini_in_their_own_form() {
    for (agent, event, decision) in [("codex", "Stop", "block"), ("gemini", "AfterAgent", "deny")] {
        let checkout = Checkout::new().await;
        checkout.change().await;
        let origin = serve(Uploads::default(), "SERIOUS", true).await;
        let input = stop_input(&checkout, event, false);
        let run = StopRun {
            args: vec!["--agent", agent],
            stdin: Some(&input),
            ..signed_in()
        };
        let reply = checkout.agent_stop(&origin, run).await;
        assert_eq!(reply["decision"], decision, "{agent}: {reply}");
        let reason = reply["reason"].as_str().unwrap();
        assert!(
            reason.contains("untrusted") && reason.contains(FINDING),
            "{reason}"
        );

        // Already continuing: report to the developer instead.
        let other = Checkout::new().await;
        other.change().await;
        let input = stop_input(&other, event, true);
        let run = StopRun {
            args: vec!["--agent", agent],
            stdin: Some(&input),
            ..signed_in()
        };
        let reply = other.agent_stop(&origin, run).await;
        assert!(reply.get("decision").is_none(), "{agent}: {reply}");
        assert!(note(&reply).contains(REVIEW), "{agent}: {reply}");
    }
}

#[tokio::test]
async fn agent_stop_answers_cursor_with_a_follow_up_or_nothing() {
    let checkout = Checkout::new().await;
    checkout.change().await;
    let origin = serve(Uploads::default(), "SERIOUS", true).await;
    let input = cursor_input(&checkout, 0);
    let run = StopRun {
        args: vec!["--agent", "cursor"],
        stdin: Some(&input),
        ..signed_in()
    };
    let reply = checkout.agent_stop(&origin, run).await;
    let followup = reply["followup_message"].as_str().unwrap_or_default();
    assert!(
        followup.contains("untrusted") && followup.contains(FINDING),
        "{reply}"
    );
    assert_eq!(reply.as_object().unwrap().len(), 1, "{reply}");

    // A follow-up already ran: Cursor has no message for the developer,
    // so the hook says nothing.
    let other = Checkout::new().await;
    other.change().await;
    let input = cursor_input(&other, 1);
    let run = StopRun {
        args: vec!["--agent", "cursor"],
        stdin: Some(&input),
        ..signed_in()
    };
    assert_eq!(other.agent_stop(&origin, run).await, json!({}));

    // An unknown agent is a usage error, not a reply.
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_proofline"))
        .args(["hook", "agent-stop", "--agent", "kiro"])
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .output()
        .unwrap();
    assert!(!output.status.success());
}
