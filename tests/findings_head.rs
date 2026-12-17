//! `proofline findings` and the head commit of the review it reads, against a
//! loopback console: `--review` with `--head`, a head search whose summary and
//! detail disagree, the checkout's HEAD, and every output format.

use std::path::Path;
use std::process::Output;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, Uri, header};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Value, json};
use tokio::process::Command;

const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
const REPOSITORY: &str = "0190f3a0-0000-7000-8000-000000000022";
const REVIEW: &str = "0190f3a0-0000-7000-8000-000000000033";
const ASSESSMENT: &str = "0190f3a0-0000-7000-8000-000000000044";
const FINDING: &str = "0190f3a0-0000-7000-8000-000000000101";
const TOKEN: &str = "pld_findingsheadtesttoken";
/// Appears only in the finding, so output that holds it printed the findings.
const CLAIM: &str = "Receipt replay marker 7731";
const COMMIT_A: &str = "0123456789abcdef0123456789abcdef01234567";
const COMMIT_B: &str = "89abcdef0123456789abcdef0123456789abcdef";
/// An abbreviation of `COMMIT_A`, which is not a full SHA.
const SHORT_COMMIT: &str = "0123456789ab";

#[derive(Clone)]
struct Console {
    summary_head: String,
    detail: Value,
    reads: Arc<Mutex<Vec<String>>>,
}

impl Console {
    fn reads(&self) -> Vec<String> {
        self.reads.lock().unwrap().clone()
    }

    fn detail_path() -> String {
        format!("/api/v1/organizations/{ORG}/reviews/{REVIEW}")
    }
}

/// A completed pull-request review with one open finding. `head` is what the
/// server reports for it; `None` leaves the field out, as when the review
/// recorded none.
fn detail(head: Option<&str>) -> Value {
    let mut document = json!({
        "id": REVIEW,
        "kind": "PULL_REQUEST",
        "status": "COMPLETED",
        "repository_full_name": "acme/app",
        "pull_request_number": 42,
        "run_number": 7,
        "assessment_count": 1,
        "assessments": [{
            "id": ASSESSMENT,
            "environment_display_name": "production",
            "status": "COMPLETED",
            "findings": [{
                "id": FINDING,
                "severity": "WARNING",
                "risk_domain": "data_integrity",
                "claim": CLAIM,
                "impact": "The customer can be charged twice.",
                "lifecycle_state": "ACTIVE",
                "remediation": "Make the receipt idempotent.",
                "evidence_refs": [],
            }],
            "checks": { "receipt_recorded": true, "status": "READY", "families": [] },
        }],
    });
    if let Some(head) = head {
        document["head_commit_sha"] = json!(head);
    }
    document
}

async fn list(State(console): State<Console>, headers: HeaderMap, uri: Uri) -> Json<Value> {
    assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
    console.reads.lock().unwrap().push(uri.to_string());
    Json(json!({
        "items": [{
            "id": REVIEW,
            "kind": "PULL_REQUEST",
            "status": "COMPLETED",
            "created_at": "2026-10-01T00:00:00Z",
            "head_commit_sha": console.summary_head,
            "pull_request_number": 42,
            "repository_id": REPOSITORY,
            "run_number": 7,
        }],
        "next_cursor": null,
        "truncated": false,
        "filters": {
            "repositories": [{ "id": REPOSITORY, "name": "acme/app" }],
            "environments": [],
            "authors": [],
        },
    }))
}

async fn read(State(console): State<Console>, headers: HeaderMap, uri: Uri) -> Json<Value> {
    assert_eq!(headers[header::AUTHORIZATION], format!("Bearer {TOKEN}"));
    console.reads.lock().unwrap().push(uri.to_string());
    Json(console.detail)
}

async fn serve(summary_head: &str, detail: Value) -> (String, Console) {
    let console = Console {
        summary_head: summary_head.to_owned(),
        detail,
        reads: Arc::default(),
    };
    let app = Router::new()
        .route(&format!("/api/v1/organizations/{ORG}/reviews"), get(list))
        .route(
            &format!("/api/v1/organizations/{ORG}/reviews/{{id}}"),
            get(read),
        )
        .with_state(console.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (origin, console)
}

/// The variables that point Git at a repository other than the one in the
/// working directory. Git sets them for a hook, so a child that inherits them
/// there would read and write the caller's repository.
const GIT_ENVIRONMENT: [&str; 6] = [
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
];

/// Runs the real binary. With `path`, the command finds Git there; without
/// it, `PATH` is empty, so a command that needs Git or a checkout fails.
async fn findings(origin: &str, directory: &Path, path: Option<&str>, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_proofline"));
    for name in GIT_ENVIRONMENT {
        command.env_remove(name);
    }
    command
        .args(["--base-url", origin, "--org", ORG, "findings"])
        .args(args)
        .env("PROOFLINE_TOKEN", TOKEN)
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/proofline-test-unavailable-bus",
        )
        .env("PATH", path.unwrap_or(""))
        .current_dir(directory)
        .kill_on_drop(true);
    tokio::time::timeout(Duration::from_secs(15), command.output())
        .await
        .unwrap()
        .unwrap()
}

/// A read with no Git and no checkout: the review ID and head are all it has.
async fn outside_a_checkout(origin: &str, args: &[&str]) -> Output {
    findings(origin, &std::env::temp_dir(), None, args).await
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// The command printed a review, with the finding in it.
fn assert_printed(output: &Output) {
    assert_eq!(output.status.code(), Some(0), "{}", stderr(output));
    assert!(stdout(output).contains(CLAIM), "{}", stdout(output));
}

/// The command refused the review: exit 1, nothing on stdout, and an error
/// that names the head asked for and the head Proofline returned.
fn assert_refused(output: &Output, requested: &str, returned: &str) {
    let (out, err) = (stdout(output), stderr(output));
    assert_eq!(output.status.code(), Some(1), "{err}");
    assert!(out.is_empty(), "{out}");
    assert!(!err.contains(CLAIM), "{err}");
    let expected = format!(
        "error: proofline asked for the review of {requested}, but the server returned head commit {returned}"
    );
    assert!(err.contains(&expected), "{err}");
}

#[tokio::test]
async fn head_with_a_review_id_reads_the_review_outside_a_checkout() {
    let (origin, console) = serve(COMMIT_A, detail(Some(COMMIT_A))).await;
    for format in [None, Some("--json"), Some("--sarif")] {
        let mut args = vec!["--review", REVIEW, "--head", COMMIT_A];
        args.extend(format);
        let output = outside_a_checkout(&origin, &args).await;
        assert_printed(&output);
        match format {
            Some("--json") => {
                let document: Value = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(document["review"]["id"], REVIEW);
                assert_eq!(document["outcome"], "COMPLETED");
            }
            Some(_) => {
                let document: Value = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(document["version"], "2.1.0");
            }
            None => assert!(stdout(&output).contains("COMPLETED"), "{}", stdout(&output)),
        }
    }
    // The review is read directly: no review list, no repository lookup.
    assert_eq!(console.reads(), vec![Console::detail_path(); 3]);
}

#[tokio::test]
async fn review_id_alone_still_reads_any_review_including_one_without_a_head() {
    for head in [Some(COMMIT_B), None] {
        let (origin, console) = serve(COMMIT_A, detail(head)).await;
        for format in [None, Some("--json")] {
            let mut args = vec!["--review", REVIEW];
            args.extend(format);
            assert_printed(&outside_a_checkout(&origin, &args).await);
        }
        assert_eq!(console.reads(), vec![Console::detail_path(); 2]);
    }
}

#[tokio::test]
async fn a_review_id_with_another_or_no_head_is_refused_in_every_format() {
    let other = COMMIT_B.to_ascii_uppercase();
    for (head, returned) in [
        (Some(COMMIT_B), COMMIT_B),
        // The server's spelling is quoted back, not the normalized one.
        (Some(other.as_str()), other.as_str()),
        (None, "none"),
        (Some("main"), "main"),
        (Some(""), ""),
    ] {
        let (origin, console) = serve(COMMIT_A, detail(head)).await;
        for format in [None, Some("--json"), Some("--sarif")] {
            let mut args = vec!["--review", REVIEW, "--head", COMMIT_A];
            args.extend(format);
            let output = outside_a_checkout(&origin, &args).await;
            assert_refused(&output, COMMIT_A, returned);
        }
        assert_eq!(console.reads(), vec![Console::detail_path(); 3]);
    }
}

#[tokio::test]
async fn a_patch_reviews_revision_id_is_not_a_head_commit() {
    // The server derives a patch review's head from its base and patch digest,
    // so no commit has that ID even when the caller passes the same one.
    let mut patch = detail(Some(COMMIT_A));
    patch["kind"] = json!("PATCH");
    patch["pull_request_number"] = Value::Null;
    let (origin, _) = serve(COMMIT_A, patch).await;
    for format in [None, Some("--json"), Some("--sarif")] {
        let mut args = vec!["--review", REVIEW, "--head", COMMIT_A];
        args.extend(format);
        let output = outside_a_checkout(&origin, &args).await;
        assert_refused(&output, COMMIT_A, &format!("patch:{COMMIT_A}"));
    }
    // The review ID alone still reads it.
    for format in [None, Some("--json")] {
        let mut args = vec!["--review", REVIEW];
        args.extend(format);
        assert_printed(&outside_a_checkout(&origin, &args).await);
    }
}

#[tokio::test]
async fn a_head_search_refuses_a_detail_at_another_commit_in_every_format() {
    // The summary row names commit A and the detail for the same review ID
    // names commit B: the reproduction from #123.
    let (origin, console) = serve(COMMIT_A, detail(Some(COMMIT_B))).await;
    let dir = std::env::temp_dir();
    for format in [None, Some("--json")] {
        let mut args = vec!["--repo", "acme/app", "--head", COMMIT_A];
        args.extend(format);
        let output = findings(&origin, &dir, None, &args).await;
        assert_refused(&output, COMMIT_A, COMMIT_B);
    }
    // The search found the review, so the detail was read: refusing is the
    // check's doing, not a failed search.
    let reads = console.reads();
    assert!(reads.iter().any(|read| read.contains("/reviews/0190")));
    assert!(reads.iter().any(|read| read.contains("search=0123")));

    // A detail with no head at all is refused the same way.
    let (origin, _) = serve(COMMIT_A, detail(None)).await;
    let output = findings(
        &origin,
        &dir,
        None,
        &["--repo", "acme/app", "--head", COMMIT_A],
    )
    .await;
    assert_refused(&output, COMMIT_A, "none");
}

#[tokio::test]
async fn equivalent_hexadecimal_heads_match_in_either_letter_case() {
    let upper = COMMIT_A.to_ascii_uppercase();
    let dir = std::env::temp_dir();
    for (summary, read, requested) in [
        (COMMIT_A, COMMIT_A, upper.as_str()),
        (COMMIT_A, upper.as_str(), COMMIT_A),
        (upper.as_str(), COMMIT_A, COMMIT_A),
        (upper.as_str(), upper.as_str(), upper.as_str()),
    ] {
        let (origin, _) = serve(summary, detail(Some(read))).await;
        let by_search = findings(
            &origin,
            &dir,
            None,
            &["--repo", "acme/app", "--head", requested],
        )
        .await;
        assert_printed(&by_search);
        let by_id = outside_a_checkout(&origin, &["--review", REVIEW, "--head", requested]).await;
        assert_printed(&by_id);
    }
}

/// A repository whose HEAD is a real commit, for the default selection.
struct Checkout {
    directory: tempfile::TempDir,
    head: String,
}

impl Checkout {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("gitconfig"), "").unwrap();
        let checkout = Self {
            directory,
            head: String::new(),
        };
        std::fs::create_dir_all(checkout.root()).unwrap();
        checkout.git(&["init", "-q", "-b", "main"]);
        checkout.git(&[
            "-c",
            "user.name=Findings Head Test",
            "-c",
            "user.email=findings-head@example.test",
            "commit",
            "--allow-empty",
            "-qm",
            "base",
        ]);
        let head = checkout.git(&["rev-parse", "HEAD"]).trim().to_owned();
        Self { head, ..checkout }
    }

    fn root(&self) -> std::path::PathBuf {
        self.directory.path().join("repo")
    }

    fn git(&self, args: &[&str]) -> String {
        git_in(&self.root(), &self.directory.path().join("gitconfig"), args)
    }
}

/// Runs Git in `directory` with no inherited repository variables and with
/// only the empty `config` file for its settings.
fn git_in(directory: &Path, config: &Path, args: &[&str]) -> String {
    let mut command = std::process::Command::new("git");
    for name in GIT_ENVIRONMENT {
        command.env_remove(name);
    }
    let output = command
        .args(args)
        .current_dir(directory)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", config)
        .output()
        .unwrap();
    assert!(output.status.success(), "git {args:?}: {}", stderr(&output));
    String::from_utf8(output.stdout).unwrap()
}

/// The child half of `a_caller_repository_in_the_environment_is_left_alone`.
/// Run alone it builds the fixture and reads the checkout's head the way the
/// other tests do, so a parent that points Git at another repository sees
/// whether either helper honors that.
#[tokio::test]
#[ignore = "run as a child process by a_caller_repository_in_the_environment_is_left_alone"]
async fn fixture_in_a_hook_environment() {
    let checkout = Checkout::new();
    let path = std::env::var("PATH").unwrap();
    let (origin, _) = serve(&checkout.head, detail(Some(&checkout.head))).await;
    let output = findings(
        &origin,
        &checkout.root(),
        Some(&path),
        &["--repo", "acme/app"],
    )
    .await;
    assert_printed(&output);
}

/// Git sets `GIT_DIR` and `GIT_WORK_TREE` for a hook, and a test run there
/// must not commit to the repository that is running the hook. The variables
/// are set on a child process, because they would race with the other tests
/// if set on this one.
#[test]
fn a_caller_repository_in_the_environment_is_left_alone() {
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("gitconfig");
    std::fs::write(&config, "").unwrap();
    let caller = directory.path().join("caller");
    std::fs::create_dir_all(&caller).unwrap();
    git_in(&caller, &config, &["init", "-q", "-b", "main"]);
    let unborn = |caller: &Path| {
        let mut command = std::process::Command::new("git");
        for name in GIT_ENVIRONMENT {
            command.env_remove(name);
        }
        let status = command
            .args(["rev-parse", "--verify", "--quiet", "HEAD"])
            .current_dir(caller)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", &config)
            .output()
            .unwrap()
            .status;
        !status.success()
    };
    assert!(unborn(&caller), "the caller's repository starts empty");

    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "fixture_in_a_hook_environment",
            "--test-threads=1",
        ])
        .env("GIT_DIR", caller.join(".git"))
        .env("GIT_WORK_TREE", &caller)
        .output()
        .unwrap();

    assert!(
        unborn(&caller),
        "the fixture committed to the caller's repository"
    );
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        stderr(&output)
    );
}

#[tokio::test]
async fn the_checkouts_head_is_the_default_and_is_checked_the_same_way() {
    let checkout = Checkout::new();
    let path = std::env::var("PATH").unwrap();
    let run = |origin: String| {
        let (root, path) = (checkout.root(), path.clone());
        async move { findings(&origin, &root, Some(&path), &["--repo", "acme/app"]).await }
    };

    let (origin, console) = serve(&checkout.head, detail(Some(&checkout.head))).await;
    assert_printed(&run(origin).await);
    assert!(
        console
            .reads()
            .iter()
            .any(|read| read.contains(&format!("search={}", checkout.head)))
    );

    // The summary names the checkout's commit; the detail names another.
    let (origin, _) = serve(&checkout.head, detail(Some(COMMIT_B))).await;
    assert_refused(&run(origin).await, &checkout.head, COMMIT_B);
    let (origin, _) = serve(&checkout.head, detail(None)).await;
    assert_refused(&run(origin).await, &checkout.head, "none");

    // The review ID with no --head names no commit, so the checkout's HEAD is
    // not consulted.
    let (origin, _) = serve(&checkout.head, detail(Some(COMMIT_B))).await;
    let output = findings(
        &origin,
        &checkout.root(),
        Some(&path),
        &["--review", REVIEW],
    )
    .await;
    assert_printed(&output);
}

#[tokio::test]
async fn a_pull_request_and_a_head_stay_separate_choices() {
    let (origin, console) = serve(COMMIT_A, detail(Some(COMMIT_A))).await;
    for args in [
        vec!["--pr", "42", "--head", COMMIT_A],
        vec!["--pr", "42", "--review", REVIEW],
        vec!["--pr", "42", "--review", REVIEW, "--head", COMMIT_A],
    ] {
        let output = outside_a_checkout(&origin, &args).await;
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(stdout(&output).is_empty());
        assert!(
            stderr(&output).contains("cannot be used with"),
            "{}",
            stderr(&output)
        );
    }
    // A head that is not a full SHA is refused before any read.
    for head in ["main", SHORT_COMMIT] {
        let output = outside_a_checkout(&origin, &["--review", REVIEW, "--head", head]).await;
        assert_eq!(output.status.code(), Some(1), "{head}");
        assert!(stdout(&output).is_empty());
    }
    assert!(console.reads().is_empty());
}

#[tokio::test]
async fn wait_applies_the_same_head_check() {
    let wait = ["--review", REVIEW, "--head", COMMIT_A, "--wait"];
    let (origin, _) = serve(COMMIT_A, detail(Some(COMMIT_A))).await;
    assert_printed(&outside_a_checkout(&origin, &wait).await);
    for head in [Some(COMMIT_B), None] {
        let (origin, _) = serve(COMMIT_A, detail(head)).await;
        let output = outside_a_checkout(&origin, &wait).await;
        assert_refused(&output, COMMIT_A, head.unwrap_or("none"));
    }
}

#[tokio::test]
async fn an_audit_review_and_an_upper_case_request_are_checked_too() {
    let mut audit = detail(Some(COMMIT_B));
    audit["audit_mode"] = json!("CODE_ONLY");
    let (origin, _) = serve(COMMIT_A, audit).await;
    // The requested head is quoted in the normalized lower case.
    let upper = COMMIT_A.to_ascii_uppercase();
    let output = outside_a_checkout(&origin, &["--review", REVIEW, "--head", &upper]).await;
    assert_refused(&output, COMMIT_A, COMMIT_B);
}
