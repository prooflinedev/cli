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
        // A suite run from a pre-commit hook must not read as a push.
        for (name, _) in std::env::vars_os() {
            let name_text = name.to_string_lossy();
            if name_text.starts_with("PRE_COMMIT") || name_text.starts_with("PREK_") {
                command.env_remove(name);
            }
        }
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
        self.proofline_with(origin, args, stdin, &[]).await
    }

    async fn proofline_with(
        &self,
        origin: &str,
        args: &[&str],
        stdin: &str,
        variables: &[(&str, &str)],
    ) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_proofline"));
        self.environment(&mut command);
        command
            .envs(variables.iter().copied())
            .env("PROOFLINE_TOKEN", TOKEN)
            .args(["--base-url", origin, "--org", ORG])
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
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

const UNUSED: &str = "http://127.0.0.1:9";
const PRE_COMMIT_SCRIPT: &str =
    "#!/usr/bin/env bash\n# File generated by pre-commit: https://pre-commit.com\n";
const LEFTHOOK_SCRIPT: &str = "#!/bin/sh\nif [ \"$LEFTHOOK\" = \"0\" ]; then\n  exit 0\nfi\n";

impl Checkout {
    /// Writes `text` to `path` in the checkout and returns `path`.
    async fn file(&self, path: &str, text: &str) -> PathBuf {
        let path = self.root().join(path);
        tokio::fs::create_dir_all(path.parent().unwrap())
            .await
            .unwrap();
        tokio::fs::write(&path, text).await.unwrap();
        path
    }

    async fn install(&self, args: &[&str], stdin: &str) -> String {
        let mut command = vec!["hooks", "install"];
        command.extend(args);
        let output = self.proofline(UNUSED, &command, stdin).await;
        let text = stderr(&output);
        assert!(output.status.success(), "{text}");
        text
    }
}

/// `--print` writes nothing, where no hook manager runs the hook too.
#[tokio::test]
async fn install_print_writes_no_script() {
    let checkout = Checkout::new().await;
    let text = checkout.install(&["--pre-push", "--print"], "").await;
    assert!(text.contains("pre-push was not written."), "{text}");
    assert!(text.contains("exec proofline hook run pre-push"), "{text}");
    assert!(read(&checkout.hook("pre-push")).is_none());

    // An existing hook is named, never replaced.
    tokio::fs::write(checkout.hook("pre-push"), "#!/bin/sh\nmake lint\n")
        .await
        .unwrap();
    let text = checkout.install(&["--pre-push", "--print"], "").await;
    assert!(
        text.contains("already exists, so it would be left unchanged. Add this line to it:"),
        "{text}"
    );
    assert_eq!(
        read(&checkout.hook("pre-push")).unwrap(),
        "#!/bin/sh\nmake lint\n"
    );
}

/// Where the manager already runs Proofline, `--print` names the script it
/// would remove and removes nothing.
#[tokio::test]
async fn install_print_removes_nothing() {
    let checkout = Checkout::new().await;
    checkout.install(&["--pre-push"], "").await;
    let native = read(&checkout.hook("pre-push")).unwrap();
    tokio::fs::write(checkout.hook("pre-push.legacy"), &native)
        .await
        .unwrap();
    tokio::fs::write(checkout.hook("pre-push"), PRE_COMMIT_SCRIPT)
        .await
        .unwrap();
    checkout
        .file(".pre-commit-config.yaml", "repos: []\n")
        .await;
    checkout.install(&["--pre-push", "--yes"], "").await;
    tokio::fs::write(checkout.hook("pre-push.legacy"), &native)
        .await
        .unwrap();
    let text = checkout.install(&["--pre-push", "--print"], "").await;
    assert!(text.contains("would be removed"), "{text}");
    assert!(!text.contains("Removed"), "{text}");
    assert!(read(&checkout.hook("pre-push.legacy")).is_some());
}

/// The preview names the script that install removes beside the manager, so
/// the developer sees it before they confirm, and `--print` names it too.
#[tokio::test]
async fn the_preview_names_the_script_install_removes() {
    let checkout = Checkout::new().await;
    checkout.install(&["--pre-push"], "").await;
    tokio::fs::rename(checkout.hook("pre-push"), checkout.hook("pre-push.legacy"))
        .await
        .unwrap();
    tokio::fs::write(checkout.hook("pre-push"), PRE_COMMIT_SCRIPT)
        .await
        .unwrap();
    checkout
        .file(".pre-commit-config.yaml", "repos: []\n")
        .await;
    let named = "pre-push.legacy is Proofline's own pre-push hook. It is removed with this change.";

    let text = checkout.install(&["--pre-push", "--print"], "").await;
    assert!(
        text.contains("pre-push.legacy is Proofline's own pre-push hook, and would be removed."),
        "{text}"
    );
    assert!(read(&checkout.hook("pre-push.legacy")).is_some());

    let text = checkout.install(&["--pre-push"], "n\n").await;
    let (preview, _) = text.split_once("[y/N]").unwrap();
    assert!(preview.contains(named), "{text}");
    assert!(read(&checkout.hook("pre-push.legacy")).is_some());
}

/// One run can add one hook and find the other already in the config. The
/// preview names the scripts of both, a "no" removes neither, and a yes
/// removes both.
#[tokio::test]
async fn a_no_removes_no_script_for_a_hook_already_in_the_config() {
    let checkout = Checkout::new().await;
    checkout.install(&[], "").await;
    let native = read(&checkout.hook("pre-commit")).unwrap();
    for name in ["pre-commit", "pre-push"] {
        tokio::fs::rename(
            checkout.hook(name),
            checkout.hook(&format!("{name}.legacy")),
        )
        .await
        .unwrap();
        tokio::fs::write(checkout.hook(name), PRE_COMMIT_SCRIPT)
            .await
            .unwrap();
    }
    checkout
        .file(".pre-commit-config.yaml", "repos: []\n")
        .await;
    checkout.install(&["--pre-commit", "--yes"], "").await;
    tokio::fs::write(checkout.hook("pre-commit.legacy"), &native)
        .await
        .unwrap();

    let text = checkout.install(&[], "n\n").await;
    let (preview, _) = text.split_once("[y/N]").unwrap();
    for name in ["pre-commit", "pre-push"] {
        assert!(
            preview.contains(&format!(
                "{name}.legacy is Proofline's own {name} hook. It is removed with this change."
            )),
            "{text}"
        );
        assert!(read(&checkout.hook(&format!("{name}.legacy"))).is_some());
    }
    assert!(!text.contains("Removed"), "{text}");

    let text = checkout.install(&["--yes"], "").await;
    for name in ["pre-commit", "pre-push"] {
        assert!(
            text.contains(&format!("Removed the {name} hook at")),
            "{text}"
        );
        assert!(read(&checkout.hook(&format!("{name}.legacy"))).is_none());
    }
}

/// lefthook keeps the script it replaced as `NAME.old`, which the preview
/// names too.
#[tokio::test]
async fn the_preview_names_the_script_lefthook_kept() {
    let checkout = Checkout::new().await;
    checkout.install(&["--pre-push"], "").await;
    tokio::fs::rename(checkout.hook("pre-push"), checkout.hook("pre-push.old"))
        .await
        .unwrap();
    tokio::fs::write(checkout.hook("pre-push"), LEFTHOOK_SCRIPT)
        .await
        .unwrap();
    checkout.file("lefthook.yml", "# Hooks\n").await;
    let text = checkout.install(&["--pre-push"], "n\n").await;
    let (preview, _) = text.split_once("[y/N]").unwrap();
    assert!(
        preview.contains(
            "pre-push.old is Proofline's own pre-push hook. It is removed with this change."
        ),
        "{text}"
    );
    assert!(read(&checkout.hook("pre-push.old")).is_some());
}

/// lefthook keeps a replaced script as `NAME.old` and restores it when it is
/// uninstalled, so uninstalling Proofline removes it.
#[tokio::test]
async fn uninstall_removes_the_script_lefthook_kept() {
    let checkout = Checkout::new().await;
    checkout.install(&["--pre-push"], "").await;
    tokio::fs::rename(checkout.hook("pre-push"), checkout.hook("pre-push.old"))
        .await
        .unwrap();
    tokio::fs::write(checkout.hook("pre-push"), LEFTHOOK_SCRIPT)
        .await
        .unwrap();
    let output = checkout
        .proofline(UNUSED, &["hooks", "uninstall", "--pre-push"], "")
        .await;
    let text = stderr(&output);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("pre-push.old"), "{text}");
    assert!(read(&checkout.hook("pre-push.old")).is_none());
}

/// A configuration file alone installs nothing, so the script Git runs is
/// still the one to write.
#[tokio::test]
async fn install_writes_a_script_when_a_manager_is_configured_but_not_installed() {
    let checkout = Checkout::new().await;
    let config = checkout
        .file(".pre-commit-config.yaml", "repos: []\n")
        .await;
    let text = checkout.install(&["--pre-push"], "").await;
    assert!(text.contains("Installed the pre-push hook"), "{text}");
    assert!(read(&checkout.hook("pre-push")).is_some());
    assert_eq!(read(&config).unwrap(), "repos: []\n");
}

#[tokio::test]
async fn install_adds_proofline_to_the_configuration_of_the_pre_commit_that_runs_the_hook() {
    let checkout = Checkout::new().await;
    tokio::fs::write(checkout.hook("pre-push"), PRE_COMMIT_SCRIPT)
        .await
        .unwrap();
    let config = checkout
        .file(
            ".pre-commit-config.yaml",
            "# Checks\nrepos:\n  - repo: local\n    hooks:\n      - id: lint\n        name: Lint\n        entry: make lint\n        language: system\n",
        )
        .await;
    let text = checkout.install(&["--pre-push", "--yes"], "").await;
    assert!(
        text.contains("pre-commit runs the pre-push hook from .pre-commit-config.yaml. Add Proofline to it:\n+   - repo: local"),
        "{text}"
    );
    assert!(text.contains("Updated .pre-commit-config.yaml."), "{text}");
    let edited = read(&config).unwrap();
    assert!(
        edited.starts_with(
            "# Checks\nrepos:\n  - repo: local\n    hooks:\n      - id: proofline-pre-push\n"
        ),
        "{edited}"
    );
    assert!(edited.ends_with("      - id: lint\n        name: Lint\n        entry: make lint\n        language: system\n"), "{edited}");
    assert!(
        edited.contains("exec proofline hook run pre-push'\n        language: system\n        stages: [pre-push]\n"),
        "{edited}"
    );
    assert_eq!(read(&checkout.hook("pre-push")).unwrap(), PRE_COMMIT_SCRIPT);

    let text = checkout.install(&["--pre-push", "--yes"], "").await;
    assert!(
        text.contains(".pre-commit-config.yaml already runs Proofline for the pre-push hook."),
        "{text}"
    );
    assert_eq!(read(&config).unwrap(), edited);
}

/// Without `--yes`, the change is written only after a yes.
#[tokio::test]
async fn install_asks_before_it_changes_a_configuration() {
    let checkout = Checkout::new().await;
    tokio::fs::write(checkout.hook("pre-push"), PRE_COMMIT_SCRIPT)
        .await
        .unwrap();
    let config = checkout
        .file(".pre-commit-config.yaml", "repos: []\n")
        .await;
    for answer in ["", "n\n"] {
        let text = checkout.install(&["--pre-push"], answer).await;
        assert!(text.contains("Write this change? [y/N]"), "{text}");
        assert!(
            text.contains(".pre-commit-config.yaml was not changed."),
            "{text}"
        );
        assert_eq!(read(&config).unwrap(), "repos: []\n");
    }
    let text = checkout.install(&["--pre-push", "--print"], "y\n").await;
    assert!(!text.contains("Write this change?"), "{text}");
    assert!(text.contains("+   - repo: local"), "{text}");
    assert_eq!(read(&config).unwrap(), "repos: []\n");

    let text = checkout.install(&["--pre-push"], "y\n").await;
    assert!(text.contains("Updated .pre-commit-config.yaml."), "{text}");
    assert!(read(&config).unwrap().contains("id: proofline-pre-push"));
}

/// prek 0.6 installs through Git's configuration-based hooks, and reads
/// pre-commit's configuration file.
#[tokio::test]
async fn install_configures_prek_when_git_runs_it_for_the_hook() {
    let checkout = Checkout::new().await;
    checkout
        .git(&["config", "hook.prek-managed-pre-push.event", "pre-push"])
        .await;
    checkout
        .git(&[
            "config",
            "hook.prek-managed-pre-push.command",
            "exec prek hook-impl --hook-type=pre-push --",
        ])
        .await;
    let config = checkout
        .file(".pre-commit-config.yaml", "repos: []\n")
        .await;
    let text = checkout.install(&["--pre-push", "--yes"], "").await;
    assert!(
        text.contains("prek runs the pre-push hook from .pre-commit-config.yaml."),
        "{text}"
    );
    assert!(read(&config).unwrap().contains("stages: [pre-push]"));
    assert!(read(&checkout.hook("pre-push")).is_none());
}

/// Git runs prek's configuration hook beside `.git/hooks/pre-push`, so a
/// script this CLI wrote earlier would review each push a second time.
#[tokio::test]
async fn install_and_uninstall_remove_a_native_script_beside_prek() {
    const COMMAND: &str = "exec prek hook-impl --hook-type=pre-push --";
    let checkout = Checkout::new().await;
    checkout.install(&["--pre-push"], "").await;
    let native = read(&checkout.hook("pre-push")).unwrap();
    checkout
        .git(&["config", "hook.prek-managed-pre-push.event", "pre-push"])
        .await;
    checkout
        .git(&["config", "hook.prek-managed-pre-push.command", COMMAND])
        .await;
    let config = checkout
        .file(".pre-commit-config.yaml", "repos: []\n")
        .await;
    let text = checkout.install(&["--pre-push", "--yes"], "").await;
    assert!(text.contains("Removed the pre-push hook at"), "{text}");
    assert!(read(&config).unwrap().contains("stages: [pre-push]"));
    assert!(read(&checkout.hook("pre-push")).is_none());

    // Uninstall removes such a script too, where prek runs the hook.
    tokio::fs::write(checkout.hook("pre-push"), &native)
        .await
        .unwrap();
    let output = checkout
        .proofline(UNUSED, &["hooks", "uninstall", "--pre-push"], "")
        .await;
    let text = stderr(&output);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("Removed the pre-push hook at"), "{text}");
    assert!(
        text.contains(".pre-commit-config.yaml runs Proofline for the pre-push hook."),
        "{text}"
    );
    assert!(read(&checkout.hook("pre-push")).is_none());
}

/// A hook installed with `--config` reads that file, so that file is edited.
#[tokio::test]
async fn install_edits_the_configuration_the_hook_was_installed_with() {
    let checkout = Checkout::new().await;
    tokio::fs::write(
        checkout.hook("pre-push"),
        "#!/usr/bin/env bash\n# File generated by prek\nARGS=(hook-impl --config=ci/hooks.yaml --hook-type=pre-push)\n",
    )
    .await
    .unwrap();
    let root = checkout
        .file(".pre-commit-config.yaml", "repos: []\n")
        .await;
    let custom = checkout.file("ci/hooks.yaml", "repos: []\n").await;
    let text = checkout.install(&["--pre-push", "--yes"], "").await;
    assert!(
        text.contains("prek runs the pre-push hook from ci/hooks.yaml."),
        "{text}"
    );
    assert!(read(&custom).unwrap().contains("stages: [pre-push]"));
    assert_eq!(read(&root).unwrap(), "repos: []\n");
}

/// prek reads `prek.toml` before `.pre-commit-config.yaml`. Proofline does
/// not edit it, and says what to add rather than edit a file prek ignores.
#[tokio::test]
async fn install_does_not_edit_a_file_prek_ignores_for_prek_toml() {
    const COMMAND: &str = "exec prek hook-impl --hook-type=pre-push --";
    let checkout = Checkout::new().await;
    checkout
        .git(&["config", "hook.prek-managed-pre-push.event", "pre-push"])
        .await;
    checkout
        .git(&["config", "hook.prek-managed-pre-push.command", COMMAND])
        .await;
    let yaml = checkout
        .file(".pre-commit-config.yaml", "repos: []\n")
        .await;
    let toml = checkout.file("prek.toml", "repos = []\n").await;
    let text = checkout.install(&["--pre-push", "--yes"], "").await;
    assert!(
        text.contains("prek reads prek.toml, which Proofline does not change."),
        "{text}"
    );
    assert!(!text.contains("Updated"), "{text}");
    assert_eq!(read(&yaml).unwrap(), "repos: []\n");
    assert_eq!(read(&toml).unwrap(), "repos = []\n");
}

/// The entry written runs under `sh`. Without the CLI on PATH it lets the
/// push through with a message, unless the repository blocks incomplete
/// reviews.
#[tokio::test]
async fn the_written_entry_runs_under_sh_without_the_cli() {
    let checkout = Checkout::new().await;
    tokio::fs::write(checkout.hook("pre-push"), PRE_COMMIT_SCRIPT)
        .await
        .unwrap();
    let config = checkout
        .file(".pre-commit-config.yaml", "repos: []\n")
        .await;
    checkout.install(&["--pre-push", "--yes"], "").await;
    let text = read(&config).unwrap();
    let entry = text
        .lines()
        .find_map(|line| line.trim().strip_prefix("entry: "))
        .unwrap()
        .to_owned();
    let run = || {
        let mut command = Command::new("sh");
        command.arg("-c").arg(&entry).env("PATH", "/usr/bin:/bin");
        checkout.environment(&mut command);
        command.output()
    };
    let output = run().await.unwrap();
    assert!(output.status.success());
    assert!(
        stderr(&output)
            .contains("proofline is not on PATH, so Proofline did not review this push."),
        "{}",
        stderr(&output)
    );
    checkout
        .git(&["config", "proofline.hook.pre-push.onIncomplete", "block"])
        .await;
    let output = run().await.unwrap();
    assert_eq!(output.status.code(), Some(1));
}

#[tokio::test]
async fn install_joins_an_existing_lefthook_section() {
    let checkout = Checkout::new().await;
    tokio::fs::write(checkout.hook("pre-push"), LEFTHOOK_SCRIPT)
        .await
        .unwrap();
    let config = checkout
        .file(
            "lefthook.yml",
            "pre-push:\n  parallel: true\n  commands:\n    lint:\n      run: make lint\n",
        )
        .await;
    let text = checkout.install(&["--pre-push", "--yes"], "").await;
    assert!(text.contains("Updated lefthook.yml."), "{text}");
    let edited = read(&config).unwrap();
    assert!(
        edited.starts_with("pre-push:\n  parallel: true\n  commands:\n    proofline:\n      run: command -v proofline"),
        "{edited}"
    );
    assert!(
        edited.ends_with("exec proofline hook run pre-push\n      use_stdin: true\n    lint:\n      run: make lint\n"),
        "{edited}"
    );
}

#[tokio::test]
async fn install_edits_lefthook_toml_in_its_own_syntax() {
    let checkout = Checkout::new().await;
    tokio::fs::write(checkout.hook("pre-push"), LEFTHOOK_SCRIPT)
        .await
        .unwrap();
    let config = checkout
        .file(".config/lefthook.toml", "[pre-push]\nparallel = true\n")
        .await;
    let text = checkout.install(&["--pre-push", "--yes"], "").await;
    assert!(text.contains("Updated .config/lefthook.toml."), "{text}");
    let edited = read(&config).unwrap();
    assert!(
        edited.starts_with("[pre-push]\nparallel = true\n\n[pre-push.commands.proofline]\nrun = 'command -v proofline"),
        "{edited}"
    );
    assert!(
        edited.ends_with("exec proofline hook run pre-push'\nuse_stdin = true\n"),
        "{edited}"
    );
}

/// lefthook keeps Git's push input from a command without `use_stdin`.
#[tokio::test]
async fn install_reports_a_lefthook_push_command_without_stdin() {
    let checkout = Checkout::new().await;
    tokio::fs::write(checkout.hook("pre-push"), LEFTHOOK_SCRIPT)
        .await
        .unwrap();
    let text =
        "pre-push:\n  commands:\n    proofline:\n      run: proofline hook run pre-push {1} {2}\n";
    let config = checkout.file("lefthook.yml", text).await;
    let output = checkout.install(&["--pre-push", "--yes"], "").await;
    assert!(output.contains("without `use_stdin: true`"), "{output}");
    assert!(
        output.contains("lefthook.yml already runs Proofline"),
        "{output}"
    );
    assert_eq!(read(&config).unwrap(), text);
}

/// A configuration Proofline cannot change safely gets the entries to add.
#[tokio::test]
async fn install_prints_the_entries_for_a_lefthook_section_of_jobs() {
    let checkout = Checkout::new().await;
    tokio::fs::write(checkout.hook("pre-push"), LEFTHOOK_SCRIPT)
        .await
        .unwrap();
    let text = "pre-push:\n  jobs:\n    - run: make lint\n";
    let config = checkout.file("lefthook.yml", text).await;
    let output = checkout.install(&["--pre-push", "--yes"], "").await;
    assert!(
        output.contains("which Proofline cannot change safely"),
        "{output}"
    );
    assert!(output.contains("use_stdin: true"), "{output}");
    assert_eq!(read(&config).unwrap(), text);
}

/// Husky 9 points Git at `.husky/_`, which it regenerates, and runs the
/// scripts in `.husky`.
#[tokio::test]
async fn install_writes_husky_scripts_where_husky_runs_them() {
    let checkout = Checkout::new().await;
    checkout.file(".husky/_/h", "#!/usr/bin/env sh\n").await;
    checkout
        .git(&["config", "core.hooksPath", ".husky/_"])
        .await;
    let text = checkout.install(&["--pre-push"], "").await;
    assert!(text.contains("Installed the pre-push hook"), "{text}");
    let script = read(&checkout.root().join(".husky/pre-push")).unwrap();
    assert!(script.contains("exec proofline hook run pre-push \"$@\""));
    assert!(read(&checkout.root().join(".husky/_/pre-push")).is_none());

    let output = checkout
        .proofline(UNUSED, &["hooks", "uninstall", "--pre-push"], "")
        .await;
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(read(&checkout.root().join(".husky/pre-push")).is_none());
}

/// pre-commit keeps the script it replaces as `NAME.legacy` and runs it.
#[tokio::test]
async fn install_and_uninstall_remove_a_script_a_manager_kept() {
    let checkout = Checkout::new().await;
    checkout.install(&["--pre-push"], "").await;
    let native = read(&checkout.hook("pre-push")).unwrap();
    tokio::fs::rename(checkout.hook("pre-push"), checkout.hook("pre-push.legacy"))
        .await
        .unwrap();
    tokio::fs::write(checkout.hook("pre-push"), PRE_COMMIT_SCRIPT)
        .await
        .unwrap();
    checkout
        .file(".pre-commit-config.yaml", "repos: []\n")
        .await;
    let text = checkout.install(&["--pre-push", "--yes"], "").await;
    assert!(text.contains("Removed the pre-push hook at"), "{text}");
    assert!(read(&checkout.hook("pre-push.legacy")).is_none());

    // Uninstall removes it as well, when it is still there.
    tokio::fs::write(checkout.hook("pre-push.legacy"), &native)
        .await
        .unwrap();
    let output = checkout
        .proofline(UNUSED, &["hooks", "uninstall", "--pre-push"], "")
        .await;
    let text = stderr(&output);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("Removed the pre-push hook"), "{text}");
    assert!(
        text.contains(".pre-commit-config.yaml runs Proofline for the pre-push hook. Remove its Proofline entries to stop them."),
        "{text}"
    );
    assert!(read(&checkout.hook("pre-push.legacy")).is_none());
    assert_eq!(read(&checkout.hook("pre-push")).unwrap(), PRE_COMMIT_SCRIPT);
}

/// pre-commit's variables for a push of `branch` from `from` to `to`.
fn pre_commit_push<'a>(
    branch: &'a str,
    from: Option<&'a str>,
    to: Option<&'a str>,
) -> Vec<(&'static str, &'a str)> {
    let mut variables = vec![
        ("PRE_COMMIT", "1"),
        ("PRE_COMMIT_LOCAL_BRANCH", branch),
        ("PRE_COMMIT_REMOTE_BRANCH", branch),
        ("PRE_COMMIT_REMOTE_NAME", "origin"),
        ("PRE_COMMIT_REMOTE_URL", "https://github.com/acme/web.git"),
    ];
    variables.extend(from.map(|from| ("PRE_COMMIT_FROM_REF", from)));
    variables.extend(to.map(|to| ("PRE_COMMIT_TO_REF", to)));
    variables
}

async fn pre_push_with(checkout: &Checkout, origin: &str, variables: &[(&str, &str)]) -> Output {
    checkout
        .proofline_with(origin, &["hook", "run", "pre-push"], "", variables)
        .await
}

/// pre-commit and prek keep Git's ref lines from the hook and describe the
/// push in variables instead.
#[tokio::test]
async fn a_push_through_pre_commit_is_reviewed_from_its_variables() {
    let checkout = Checkout::new().await;
    let uploads = Uploads::default();
    let origin = serve(uploads.clone(), "SERIOUS", false).await;
    let head = checkout
        .commit("orders.rs", "fn main() { pushed() }\n")
        .await;
    checkout
        .git(&["config", "proofline.hook.pre-push.mode", "block"])
        .await;
    let variables = pre_commit_push("refs/heads/main", Some(&checkout.base), Some(&head));
    let output = pre_push_with(&checkout, &origin, &variables).await;
    let text = stderr(&output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(text.contains("Proofline reviewed main"), "{text}");
    assert!(
        text.contains("blocked this push: a finding at or above SERIOUS"),
        "{text}"
    );
    let uploads = uploads.lock().unwrap();
    assert_eq!(uploads.len(), 1);
    assert_eq!(uploads[0]["base_commit_sha"], checkout.base);
    assert_eq!(uploads[0]["trigger_source"], "HOOK_PRE_PUSH");
    assert!(
        uploads[0]["patch"]
            .as_str()
            .unwrap()
            .contains("+fn main() { pushed() }")
    );
}

/// pre-commit names the parent of a new branch's first new commit. When the
/// branch merged the default branch, that base would add the merged changes
/// to the review, so the base is the merge-base, as with Git's own lines.
#[tokio::test]
async fn a_new_branch_through_pre_commit_is_reviewed_against_its_merge_base() {
    let checkout = Checkout::new().await;
    let uploads = Uploads::default();
    let origin = serve(uploads.clone(), "SERIOUS", false).await;
    checkout.git(&["switch", "-q", "-c", "feature"]).await;
    checkout.commit("feature.rs", "fn feature() {}\n").await;
    checkout.git(&["switch", "-q", "main"]).await;
    let upstream = checkout.commit("upstream.rs", "fn upstream() {}\n").await;
    checkout
        .git(&["update-ref", "refs/remotes/origin/main", &upstream])
        .await;
    checkout.git(&["switch", "-q", "feature"]).await;
    checkout.git(&["merge", "-q", "--no-edit", "main"]).await;
    let head = checkout.git(&["rev-parse", "HEAD"]).await;
    let variables = pre_commit_push("refs/heads/feature", Some(&checkout.base), Some(&head));
    let output = pre_push_with(&checkout, &origin, &variables).await;
    assert!(output.status.success(), "{}", stderr(&output));
    let uploads = uploads.lock().unwrap();
    assert_eq!(uploads.len(), 1);
    assert_eq!(uploads[0]["base_commit_sha"], upstream.as_str());
    let patch = uploads[0]["patch"].as_str().unwrap();
    assert!(patch.contains("+fn feature() {}"), "{patch}");
    assert!(!patch.contains("upstream"), "{patch}");
}

/// For the first push of a repository, prek names only the commit pushed and
/// pre-commit only the branches. Either is read like a new branch, which
/// needs a base on the remote.
#[tokio::test]
async fn a_first_push_through_pre_commit_or_prek_is_read_as_a_new_branch() {
    let checkout = Checkout::new().await;
    let uploads = Uploads::default();
    let origin = serve(uploads.clone(), "SERIOUS", false).await;
    let head = checkout.git(&["rev-parse", "HEAD"]).await;
    checkout
        .git(&["update-ref", "-d", "refs/remotes/origin/HEAD"])
        .await;
    checkout
        .git(&["update-ref", "-d", "refs/remotes/origin/main"])
        .await;
    let prek = pre_commit_push("refs/heads/main", None, Some(&head));
    let pre_commit = pre_commit_push("refs/heads/main", None, None);
    for variables in [prek, pre_commit] {
        let output = pre_push_with(&checkout, &origin, &variables).await;
        let text = stderr(&output);
        assert!(output.status.success(), "{text}");
        assert!(text.contains("no base to review against"), "{text}");
        assert!(!text.contains("stages: [pre-push]"), "{text}");
    }
    assert!(uploads.lock().unwrap().is_empty());
}

/// prek names only the commit for a branch the remote lacks. With a default
/// branch to compare to, the branch is reviewed against its merge-base.
#[tokio::test]
async fn a_new_branch_through_prek_without_a_base_is_reviewed_against_the_default_branch() {
    let checkout = Checkout::new().await;
    let uploads = Uploads::default();
    let origin = serve(uploads.clone(), "WARNING", false).await;
    checkout.git(&["switch", "-q", "-c", "feature"]).await;
    let head = checkout.commit("feature.rs", "fn feature() {}\n").await;
    let mut variables = pre_commit_push("refs/heads/feature", None, Some(&head));
    variables.push(("PREK_HOOK_STAGE", "pre-push"));
    let output = pre_push_with(&checkout, &origin, &variables).await;
    let text = stderr(&output);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("Proofline reviewed feature"), "{text}");
    let uploads = uploads.lock().unwrap();
    assert_eq!(uploads.len(), 1);
    assert_eq!(uploads[0]["base_commit_sha"], checkout.base);
    assert!(
        uploads[0]["patch"]
            .as_str()
            .unwrap()
            .contains("+fn feature() {}")
    );
}

/// lefthook's command passes no remote, since lefthook pastes it into a shell
/// unquoted. The remote is then the one `git push` uses for the branch.
#[tokio::test]
async fn without_arguments_the_push_remote_of_the_branch_is_used() {
    let checkout = Checkout::new().await;
    let uploads = Uploads::default();
    let origin = serve(uploads.clone(), "WARNING", false).await;
    checkout
        .git(&[
            "remote",
            "set-url",
            "origin",
            "https://github.com/acme/elsewhere.git",
        ])
        .await;
    checkout
        .git(&[
            "remote",
            "add",
            "upstream",
            "https://github.com/acme/web.git",
        ])
        .await;
    checkout
        .git(&["config", "branch.main.pushRemote", "upstream"])
        .await;
    let head = checkout
        .commit("orders.rs", "fn main() { upstream() }\n")
        .await;
    let lines = format!("refs/heads/main {head} refs/heads/main {}\n", checkout.base);
    let output = checkout
        .proofline_with(&origin, &["hook", "run", "pre-push"], &lines, &[])
        .await;
    let text = stderr(&output);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("Proofline reviewed main"), "{text}");
    assert_eq!(uploads.lock().unwrap().len(), 1);
}

/// Git's own lines skip a tag, so a tag pre-commit names first is not
/// reviewed either, and is no gap. The note says branches pushed with it were
/// not seen.
#[tokio::test]
async fn a_tag_named_first_by_pre_commit_is_not_reviewed_and_named() {
    let checkout = Checkout::new().await;
    let uploads = Uploads::default();
    let origin = serve(uploads.clone(), "SERIOUS", false).await;
    let head = checkout
        .commit("orders.rs", "fn main() { tagged() }\n")
        .await;
    checkout
        .git(&["config", "proofline.hook.pre-push.onIncomplete", "block"])
        .await;
    let variables = pre_commit_push("refs/tags/v1", Some(&checkout.base), Some(&head));
    let output = pre_push_with(&checkout, &origin, &variables).await;
    let text = stderr(&output);
    assert!(output.status.success(), "{text}");
    assert!(
        text.contains("pre-commit passed only a tag, which Proofline does not review. If this push also includes branches, Proofline did not review them: push them before the tag."),
        "{text}"
    );
    assert!(uploads.lock().unwrap().is_empty());
}

/// Other local branches the remote lacks may be in the same push, which the
/// hook cannot see. It names them rather than read as a complete review.
#[tokio::test]
async fn branches_pre_commit_did_not_pass_are_named() {
    let checkout = Checkout::new().await;
    let uploads = Uploads::default();
    let origin = serve(uploads.clone(), "WARNING", false).await;
    checkout.git(&["switch", "-q", "-c", "topic"]).await;
    checkout.commit("topic.rs", "fn topic() {}\n").await;
    checkout.git(&["switch", "-q", "main"]).await;
    let head = checkout
        .commit("orders.rs", "fn main() { pushed() }\n")
        .await;
    let variables = pre_commit_push("refs/heads/main", Some(&checkout.base), Some(&head));
    let output = pre_push_with(&checkout, &origin, &variables).await;
    let text = stderr(&output);
    assert!(output.status.success(), "{text}");
    assert!(
        text.contains("pre-commit passes the hook only the first branch of a push. If this push also includes topic, Proofline did not review it."),
        "{text}"
    );
    assert_eq!(uploads.lock().unwrap().len(), 1);

    // prek says so in its own name.
    let mut prek = variables.clone();
    prek.push(("PREK_HOOK_STAGE", "pre-push"));
    let output = pre_push_with(&checkout, &origin, &prek).await;
    let text = stderr(&output);
    assert!(output.status.success(), "{text}");
    assert!(
        text.contains("prek passes the hook only the first branch of a push. If this push also includes topic,"),
        "{text}"
    );
    assert_eq!(uploads.lock().unwrap().len(), 2);

    // A branch the remote has is not named.
    checkout
        .git(&["update-ref", "refs/remotes/origin/topic", "topic"])
        .await;
    let output = pre_push_with(&checkout, &origin, &variables).await;
    let text = stderr(&output);
    assert!(
        !text.contains("passes the hook only the first branch"),
        "{text}"
    );
}

/// A branch whose commits were just reviewed is not named, under any name it
/// was pushed as, nor is another branch at the same commit.
#[tokio::test]
async fn a_branch_pushed_under_another_name_is_not_named() {
    let checkout = Checkout::new().await;
    let uploads = Uploads::default();
    let origin = serve(uploads.clone(), "WARNING", false).await;
    checkout.git(&["switch", "-q", "-c", "work"]).await;
    let head = checkout.commit("work.rs", "fn work() {}\n").await;
    checkout.git(&["branch", "backup"]).await;
    let mut variables = pre_commit_push("refs/heads/main", Some(&checkout.base), Some(&head));
    variables.retain(|(name, _)| *name != "PRE_COMMIT_LOCAL_BRANCH");
    variables.push(("PRE_COMMIT_LOCAL_BRANCH", "refs/heads/work"));
    let output = pre_push_with(&checkout, &origin, &variables).await;
    let text = stderr(&output);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("Proofline reviewed main"), "{text}");
    assert!(
        !text.contains("passes the hook only the first branch"),
        "{text}"
    );
}

/// In a single-branch clone, a pushed branch has no tracking branch. pre-commit
/// still names the remote's commit, which is the base, as with Git's lines.
#[tokio::test]
async fn a_branch_the_remote_has_without_a_tracking_branch_is_reviewed_from_the_remote_commit() {
    let checkout = Checkout::new().await;
    let uploads = Uploads::default();
    let origin = serve(uploads.clone(), "WARNING", false).await;
    checkout.git(&["switch", "-q", "-c", "feature"]).await;
    let pushed = checkout.commit("feature.rs", "fn feature() {}\n").await;
    let head = checkout.commit("later.rs", "fn later() {}\n").await;
    let variables = pre_commit_push("refs/heads/feature", Some(&pushed), Some(&head));
    let output = pre_push_with(&checkout, &origin, &variables).await;
    assert!(output.status.success(), "{}", stderr(&output));
    let uploads = uploads.lock().unwrap();
    assert_eq!(uploads.len(), 1);
    assert_eq!(uploads[0]["base_commit_sha"], pushed.as_str());
    let patch = uploads[0]["patch"].as_str().unwrap();
    assert!(patch.contains("+fn later() {}"), "{patch}");
    assert!(!patch.contains("feature()"), "{patch}");
}

/// Without `pass_filenames: false`, pre-commit passes file names as
/// arguments; its variables still name the remote.
#[tokio::test]
async fn a_hook_managers_remote_wins_over_its_arguments() {
    let checkout = Checkout::new().await;
    let uploads = Uploads::default();
    let origin = serve(uploads.clone(), "WARNING", false).await;
    let head = checkout
        .commit("orders.rs", "fn main() { named() }\n")
        .await;
    let variables = pre_commit_push("refs/heads/main", Some(&checkout.base), Some(&head));
    let output = checkout
        .proofline_with(
            &origin,
            &["hook", "run", "pre-push", "orders.rs"],
            "",
            &variables,
        )
        .await;
    let text = stderr(&output);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("Proofline reviewed main"), "{text}");
    assert_eq!(uploads.lock().unwrap().len(), 1);
}

/// Git runs the hook even when the push updates nothing. A `PRE_COMMIT`
/// variable left in the environment does not turn that into a gap.
#[tokio::test]
async fn an_up_to_date_push_with_leaked_pre_commit_variables_is_not_a_gap() {
    let checkout = Checkout::new().await;
    let uploads = Uploads::default();
    let origin = serve(uploads.clone(), "SERIOUS", false).await;
    checkout
        .git(&["config", "proofline.hook.pre-push.onIncomplete", "block"])
        .await;
    let output = checkout
        .proofline_with(
            &origin,
            &[
                "hook",
                "run",
                "pre-push",
                "origin",
                "https://github.com/acme/web.git",
            ],
            "",
            &[("PRE_COMMIT", "1")],
        )
        .await;
    let text = stderr(&output);
    assert!(output.status.success(), "{text}");
    assert!(!text.contains("not review"), "{text}");
    assert!(uploads.lock().unwrap().is_empty());
}

/// Git pushes to a `pushurl` or an `insteadOf` rewrite and passes that URL.
/// It is still Git's push, so leaked pre-commit variables name nothing: not
/// the remote, not the repository.
#[tokio::test]
async fn leaked_pre_commit_variables_are_ignored_when_git_runs_the_hook() {
    let checkout = Checkout::new().await;
    let uploads = Uploads::default();
    let origin = serve(uploads.clone(), "WARNING", false).await;
    checkout
        .git(&["config", "proofline.hook.pre-push.onIncomplete", "block"])
        .await;
    checkout
        .git(&["config", "remote.origin.pushurl", "/srv/git/web.git"])
        .await;
    let leaked = [
        ("PRE_COMMIT", "1"),
        ("PRE_COMMIT_REMOTE_NAME", "bogus"),
        ("PRE_COMMIT_REMOTE_URL", "https://github.com/other/repo.git"),
    ];
    let args = ["hook", "run", "pre-push", "origin", "/srv/git/web.git"];
    let output = checkout.proofline_with(&origin, &args, "", &leaked).await;
    let text = stderr(&output);
    assert!(output.status.success(), "{text}");
    assert!(!text.contains("not review"), "{text}");

    let head = checkout
        .commit("orders.rs", "fn main() { leaked() }\n")
        .await;
    let lines = format!("refs/heads/main {head} refs/heads/main {}\n", checkout.base);
    let output = checkout
        .proofline_with(&origin, &args, &lines, &leaked)
        .await;
    let text = stderr(&output);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("Proofline reviewed main"), "{text}");
    assert_eq!(uploads.lock().unwrap().len(), 1);
}

/// lefthook with `use_stdin: true` passes Git's lines but not its arguments.
/// Git's lines still decide, so leaked pre-commit variables name nothing.
#[tokio::test]
async fn leaked_pre_commit_variables_are_ignored_beside_gits_lines() {
    let checkout = Checkout::new().await;
    let uploads = Uploads::default();
    let origin = serve(uploads.clone(), "WARNING", false).await;
    let head = checkout
        .commit("orders.rs", "fn main() { leaked() }\n")
        .await;
    let lines = format!("refs/heads/main {head} refs/heads/main {}\n", checkout.base);
    let leaked = [
        ("PRE_COMMIT", "1"),
        ("PRE_COMMIT_REMOTE_NAME", "bogus"),
        ("PRE_COMMIT_REMOTE_URL", "https://github.com/other/repo.git"),
    ];
    let output = checkout
        .proofline_with(&origin, &["hook", "run", "pre-push"], &lines, &leaked)
        .await;
    let text = stderr(&output);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("Proofline reviewed main"), "{text}");
    assert_eq!(uploads.lock().unwrap().len(), 1);
}

/// lefthook without `use_stdin` and without a terminal gives the hook an
/// empty pipe and no arguments. While the remote lacks HEAD, that is a push
/// the hook cannot see, never one with nothing to update.
#[tokio::test]
async fn empty_input_without_gits_arguments_is_not_a_clean_push() {
    let checkout = Checkout::new().await;
    let uploads = Uploads::default();
    let origin = serve(uploads.clone(), "WARNING", false).await;
    checkout
        .git(&["config", "proofline.hook.pre-push.onIncomplete", "block"])
        .await;
    let head = checkout
        .commit("orders.rs", "fn main() { hidden() }\n")
        .await;
    let output = checkout
        .proofline_with(&origin, &["hook", "run", "pre-push"], "", &[])
        .await;
    let text = stderr(&output);
    assert!(!output.status.success(), "{text}");
    assert!(text.contains("use_stdin: true"), "{text}");

    // With `use_stdin`, lefthook passes the same for a push with nothing to
    // update, which is clean once the remote has HEAD.
    checkout
        .git(&["update-ref", "refs/remotes/origin/main", &head])
        .await;
    let output = checkout
        .proofline_with(&origin, &["hook", "run", "pre-push"], "", &[])
        .await;
    let text = stderr(&output);
    assert!(output.status.success(), "{text}");
    assert!(!text.contains("not review"), "{text}");
    assert!(uploads.lock().unwrap().is_empty());
}

/// On a branch with unpushed commits, `git push origin main` with nothing to
/// send looks to lefthook's command like a hidden push. The hook stays on the
/// safe side, and its message must not blame a `use_stdin` that is already set.
#[tokio::test]
async fn an_up_to_date_push_beside_unpushed_commits_says_it_may_have_nothing_to_send() {
    let checkout = Checkout::new().await;
    let uploads = Uploads::default();
    let origin = serve(uploads.clone(), "WARNING", false).await;
    checkout
        .git(&["config", "proofline.hook.pre-push.onIncomplete", "block"])
        .await;
    let main = checkout.git(&["rev-parse", "HEAD"]).await;
    checkout
        .git(&["update-ref", "refs/remotes/origin/main", main.trim()])
        .await;
    checkout.git(&["switch", "-c", "topic"]).await;
    checkout
        .commit("orders.rs", "fn main() { unpushed() }\n")
        .await;
    let output = checkout
        .proofline_with(&origin, &["hook", "run", "pre-push"], "", &[])
        .await;
    let text = stderr(&output);
    assert!(!output.status.success(), "{text}");
    assert!(
        text.contains("If that is already set, this push had nothing to send"),
        "{text}"
    );
    assert!(uploads.lock().unwrap().is_empty());
}

/// Run by hand or at another stage, pre-commit names no push: that is a gap,
/// never a clean push.
#[tokio::test]
async fn pre_commit_without_a_push_leaves_it_unreviewed() {
    let checkout = Checkout::new().await;
    let uploads = Uploads::default();
    let origin = serve(uploads.clone(), "SERIOUS", false).await;
    checkout
        .git(&["config", "proofline.hook.pre-push.onIncomplete", "block"])
        .await;
    let output = pre_push_with(&checkout, &origin, &[("PRE_COMMIT", "1")]).await;
    let text = stderr(&output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(text.contains("could not review this push"), "{text}");
    assert!(text.contains("stages: [pre-push]"), "{text}");
    assert!(uploads.lock().unwrap().is_empty());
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

/// A real `git push` through pre-commit's pre-push stage: the hook reads the
/// push from pre-commit's variables, and names the branch pre-commit did not
/// pass.
#[tokio::test]
#[ignore = "requires official pre-commit >=3.2.0 on PATH; run this suite with --include-ignored"]
async fn a_git_push_through_the_pre_commit_framework_is_reviewed() {
    let checkout = Checkout::new().await;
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
    let config = checkout
        .commit(
            ".pre-commit-config.yaml",
            "repos:\n  - repo: local\n    hooks:\n      - id: proofline-pre-push\n        name: Proofline\n        entry: proofline hook run pre-push\n        language: system\n        stages: [pre-push]\n        minimum_pre_commit_version: '3.2.0'\n        pass_filenames: false\n        always_run: true\n        require_serial: true\n        verbose: true\n",
        )
        .await;
    checkout
        .git(&["push", "-q", "--no-verify", "origin", "main"])
        .await;
    checkout
        .git(&["update-ref", "refs/remotes/origin/main", &config])
        .await;
    checkout
        .git(&["config", "proofline.hook.pre-push.mode", "block"])
        .await;
    checkout.git(&["switch", "-q", "-c", "topic"]).await;
    checkout.commit("topic.rs", "fn topic() {}\n").await;
    checkout.git(&["switch", "-q", "main"]).await;
    checkout
        .commit("orders.rs", "fn main() { pushed() }\n")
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
    let cache = checkout.temporary.path().join("pre-commit-cache");
    let mut install = Command::new("pre-commit");
    install
        .args(["install", "--hook-type", "pre-push"])
        .env("PATH", &path)
        .env("PRE_COMMIT_HOME", &cache);
    checkout.environment(&mut install);
    let installed = install
        .output()
        .await
        .expect("install official pre-commit >=3.2.0 on PATH to run the framework integration");
    assert!(installed.status.success(), "{installed:?}");

    let uploads = Uploads::default();
    let origin = serve(uploads.clone(), "SERIOUS", false).await;
    let mut push = Command::new("git");
    push.current_dir(checkout.root())
        .args(["push", "origin", "main", "topic"])
        .env("PATH", &path)
        .env("PRE_COMMIT_HOME", &cache)
        .env("PROOFLINE_BASE_URL", &origin)
        .env("PROOFLINE_ORGANIZATION_ID", ORG)
        .env("PROOFLINE_TOKEN", TOKEN)
        .stdin(std::process::Stdio::null());
    checkout.environment(&mut push);
    let output = push.output().await.unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        stderr(&output)
    );
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(
        text.contains("blocked this push: a finding at or above SERIOUS"),
        "{text}"
    );
    assert!(
        text.contains("If this push also includes topic, Proofline did not review it."),
        "{text}"
    );
    let uploads = uploads.lock().unwrap();
    assert_eq!(uploads.len(), 1);
    assert_eq!(uploads[0]["base_commit_sha"], config.as_str());
}
