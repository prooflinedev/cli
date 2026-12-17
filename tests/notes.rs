//! End-to-end integration tests for `proofline notes` (`attach`, `show`,
//! `verify`) using real temporary Git repositories and a local mock Proofline
//! HTTP console.

use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::{Arc, Mutex};

use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::{Json, Router};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::process::Command;
use uuid::Uuid;

const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
const REVIEW_A: &str = "0190f3a0-0000-7000-8000-000000000033";
const REVIEW_B: &str = "0190f3a0-0000-7000-8000-000000000034";
const ASSESSMENT: &str = "0190f3a0-0000-7000-8000-000000000044";
const CODE_ASSESSMENT: &str = "0190f3a0-0000-7000-8000-000000000055";
const FINDING: &str = "0190f3a0-0000-7000-8000-000000000099";
const CODE_FINDING: &str = "0190f3a0-0000-7000-8000-00000000009a";
const TOKEN: &str = "pld_notessynthetictoken";
const PRIVATE_VALUE: &str = "super-secret-prod-rds-hostname-never-in-git";
const WITHHELD_MARKER: &str = "[withheld: environment value]";

#[derive(Clone)]
struct Console {
    reviews: Arc<Mutex<std::collections::HashMap<Uuid, Value>>>,
    requests: Arc<Mutex<Vec<(Method, String)>>>,
}

impl Console {
    fn new(entries: Vec<(&str, Value)>) -> Self {
        let mut map = std::collections::HashMap::new();
        for (id, value) in entries {
            map.insert(id.parse::<Uuid>().unwrap(), value);
        }
        Self {
            reviews: Arc::new(Mutex::new(map)),
            requests: Arc::default(),
        }
    }

    fn request_count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
}

async fn get_review(
    State(console): State<Console>,
    AxumPath((organization, review)): AxumPath<(String, Uuid)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    console
        .requests
        .lock()
        .unwrap()
        .push((method.clone(), uri.path().to_owned()));
    let expected_auth = format!("Bearer {TOKEN}");
    if headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        != Some(expected_auth.as_str())
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if method != Method::GET || organization != ORG {
        return StatusCode::NOT_FOUND.into_response();
    }
    let body = console.reviews.lock().unwrap().get(&review).cloned();
    body.map_or_else(
        || StatusCode::NOT_FOUND.into_response(),
        |doc| Json(doc).into_response(),
    )
}

async fn serve(console: Console) -> String {
    let app = Router::new()
        .route(
            "/api/v1/organizations/{organization}/reviews/{review}",
            any(get_review),
        )
        .with_state(console);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

fn binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_proofline"))
}

async fn git(dir: &Path, args: &[&str]) -> Output {
    Command::new("git")
        .arg("-C")
        .arg(dir)
        .stdin(std::process::Stdio::null())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(args)
        .output()
        .await
        .unwrap()
}

async fn git_ok(dir: &Path, args: &[&str]) -> String {
    let out = git(dir, args).await;
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

async fn init_repo_with_commits(count: usize) -> (TempDir, Vec<String>) {
    let dir = TempDir::new().unwrap();
    git_ok(dir.path(), &["init", "-b", "main"]).await;
    let mut shas = Vec::new();
    for idx in 1..=count {
        let file = dir.path().join(format!("file-{idx}.txt"));
        std::fs::write(&file, format!("content {idx}\n")).unwrap();
        git_ok(dir.path(), &["add", "."]).await;
        git_ok(
            dir.path(),
            &[
                "-c",
                "user.name=Test Author",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-m",
                &format!("commit {idx}"),
            ],
        )
        .await;
        let sha = git_ok(dir.path(), &["rev-parse", "HEAD"]).await;
        shas.push(sha);
    }
    (dir, shas)
}

async fn run_cli_with_env(
    dir: &Path,
    home: &Path,
    base_url: Option<&str>,
    token: Option<&str>,
    extra_env: &[(&str, &str)],
    args: &[&str],
) -> Output {
    let mut cmd = Command::new(binary());
    cmd.current_dir(dir)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("PROOFLINE_NO_UPDATE_CHECK", "1");
    for (key, value) in extra_env {
        cmd.env(key, value);
    }
    if let Some(url) = base_url {
        cmd.args(["--base-url", url, "--org", ORG]);
    }
    if let Some(tok) = token {
        cmd.env("PROOFLINE_TOKEN", tok);
    }
    cmd.args(args);
    cmd.output().await.unwrap()
}

async fn run_cli(
    dir: &Path,
    home: &Path,
    base_url: Option<&str>,
    token: Option<&str>,
    args: &[&str],
) -> Output {
    run_cli_with_env(dir, home, base_url, token, &[], args).await
}

fn pr_review_json(
    review_id: &str,
    head: &str,
    base: &str,
    complete: bool,
    serious: u64,
    repo_name: &str,
    evidence_path: &str,
) -> Value {
    let findings = if serious > 0 {
        json!([
            {
                "id": FINDING,
                "finding_fingerprint": "fp-iam-001",
                "severity": "SERIOUS",
                "risk_domain": "iam_permissions",
                "claim": format!("Wildcard policy exposes {PRIVATE_VALUE}"),
                "impact": format!("Direct compromise of {PRIVATE_VALUE}"),
                "lifecycle_state": "OPEN",
                "remediation": format!("Restrict IAM access to {PRIVATE_VALUE}"),
                "evidence_refs": [
                    {
                        "kind": "repository_file",
                        "label": PRIVATE_VALUE,
                        "provenance_status": "VERIFIED_REPOSITORY_READ",
                        "repository_path": evidence_path,
                        "start_line": 10,
                        "end_line": 20,
                        "commit_sha": head,
                        "companion_repository": null
                    }
                ],
                "rule_refs": []
            }
        ])
    } else {
        json!([])
    };

    json!({
        "id": review_id,
        "kind": "PULL_REQUEST",
        "status": "COMPLETED",
        "assessment_count": 1,
        "assessments": [
            {
                "id": ASSESSMENT,
                "environment_display_name": "production",
                "status": if complete { "COMPLETED" } else { "INCOMPLETE" },
                "findings": findings,
                "checks": {
                    "receipt_recorded": complete,
                    "status": "READY",
                    "families": [
                        {
                            "name": "iam",
                            "outcome": "READY",
                            "lifecycle": "GATING",
                            "detail": null,
                            "unresolved_reason": null
                        }
                    ]
                },
                "incompleteness_kind": if complete { Value::Null } else { json!("MISSING_CHECK_RECEIPT") },
                "reason_codes": null,
                "release_evidence_gap": null
            }
        ],
        "code_assessment": {
            "id": CODE_ASSESSMENT,
            "status": "COMPLETED",
            "base_commit_sha": base,
            "head_commit_sha": head,
            "findings": [
                {
                    "id": CODE_FINDING,
                    "finding_fingerprint": "fp-code-001",
                    "severity": "WARNING",
                    "risk_domain": "error_handling",
                    "claim": format!("Code prose {PRIVATE_VALUE}"),
                    "impact": format!("Code impact {PRIVATE_VALUE}"),
                    "lifecycle_state": "OPEN",
                    "remediation": null,
                    "evidence_refs": [
                        {
                            "kind": "repository_file",
                            "label": PRIVATE_VALUE,
                            "provenance_status": "VERIFIED_REPOSITORY_READ",
                            "repository_path": "src/handler.rs",
                            "start_line": 42,
                            "end_line": 42,
                            "commit_sha": head,
                            "companion_repository": null
                        }
                    ],
                    "rule_refs": []
                }
            ],
            "incompleteness_kind": null,
            "reason_codes": null
        },
        "base_commit_sha": base,
        "head_commit_sha": head,
        "open_items": {
            "open_findings": serious,
            "serious_findings": serious
        },
        "pull_request_number": 42,
        "repository_id": "0190f3a0-0000-7000-8000-000000000077",
        "repository_full_name": repo_name,
        "run_number": 1,
        "subjects": [],
        "environment_coverage": "CHECKED"
    })
}

#[tokio::test]
async fn attach_show_verify_roundtrip_is_privacy_bounded_idempotent_and_offline_verifiable() {
    let (repo, shas) = init_repo_with_commits(2).await;
    let home = TempDir::new().unwrap();
    let (base, head) = (&shas[0], &shas[1]);

    let console = Console::new(vec![(
        REVIEW_A,
        pr_review_json(REVIEW_A, head, base, true, 1, "acme/infra", "infra/iam.tf"),
    )]);
    let url = serve(console).await;

    // 1. Attach with ONLY GIT_COMMITTER_* set (no GIT_AUTHOR_*, no git config)
    //    and custom --remote upstream so sync hint honors --remote.
    let attach = run_cli_with_env(
        repo.path(),
        home.path(),
        Some(&url),
        Some(TOKEN),
        &[
            ("GIT_COMMITTER_NAME", "CI Bot"),
            ("GIT_COMMITTER_EMAIL", "ci@example.com"),
        ],
        &[
            "notes", "attach", "--remote", "upstream", "--review", REVIEW_A,
        ],
    )
    .await;
    assert_eq!(
        attach.status.code(),
        Some(0),
        "attach stderr: {}",
        String::from_utf8_lossy(&attach.stderr)
    );
    let attach_text = String::from_utf8_lossy(&attach.stdout);
    assert!(attach_text.contains("git push upstream refs/notes/proofline"));

    // 2. Verify raw Git note and `git log --notes=proofline` contain ZERO private prose/values
    let raw_note = git_ok(
        repo.path(),
        &["notes", "--ref", "refs/notes/proofline", "show", head],
    )
    .await;
    assert!(!raw_note.contains(PRIVATE_VALUE));
    assert!(raw_note.contains("infra/iam.tf"));
    assert!(raw_note.contains("src/handler.rs"));
    let log_out = git_ok(repo.path(), &["log", "--notes=proofline", "-1"]).await;
    assert!(log_out.contains(REVIEW_A));
    assert!(!log_out.contains(PRIVATE_VALUE));

    // 3. Re-attaching the exact same review is idempotent (even if digest is uppercase)
    let upper_note = {
        let mut v: Value = serde_json::from_str(&raw_note).unwrap();
        let up = v["digest_sha256"].as_str().unwrap().to_ascii_uppercase();
        v["digest_sha256"] = json!(up);
        serde_json::to_string_pretty(&v).unwrap()
    };
    let tmp = home.path().join("upper.json");
    std::fs::write(&tmp, upper_note).unwrap();
    git_ok(
        repo.path(),
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "notes",
            "--ref",
            "refs/notes/proofline",
            "add",
            "-f",
            "--no-stripspace",
            "-F",
            tmp.to_str().unwrap(),
            head,
        ],
    )
    .await;

    let second = run_cli(
        repo.path(),
        home.path(),
        Some(&url),
        Some(TOKEN),
        &["notes", "attach", "--review", REVIEW_A, "--json"],
    )
    .await;
    assert_eq!(second.status.code(), Some(0));
    let second_json: Value = serde_json::from_slice(&second.stdout).unwrap();
    assert_eq!(second_json["status"], "unchanged");

    // 4. `notes show` and `notes verify` run 100% offline (even with non-English LANG)
    let show = run_cli_with_env(
        repo.path(),
        home.path(),
        None,
        None,
        &[("LANG", "de_DE.UTF-8")],
        &["notes", "show", "--json"],
    )
    .await;
    assert_eq!(show.status.code(), Some(0));
    let show_json: Value = serde_json::from_slice(&show.stdout).unwrap();
    assert_eq!(show_json["valid"], true);
    assert_eq!(show_json["note"]["receipt"]["review_id"], REVIEW_A);

    let verify_ok = run_cli(
        repo.path(),
        home.path(),
        None,
        None,
        &["notes", "verify", "--json"],
    )
    .await;
    assert_eq!(verify_ok.status.code(), Some(0));

    let verify_threshold = run_cli(
        repo.path(),
        home.path(),
        None,
        None,
        &["notes", "verify", "--fail-on", "serious", "--json"],
    )
    .await;
    assert_eq!(verify_threshold.status.code(), Some(3));
    let verify_json: Value = serde_json::from_slice(&verify_threshold.stdout).unwrap();
    assert_eq!(verify_json["threshold_reached"], 1);
}

#[tokio::test]
async fn attach_refuses_overwrite_without_force_and_replaces_with_force() {
    let (repo, shas) = init_repo_with_commits(2).await;
    let home = TempDir::new().unwrap();
    let (base, head) = (&shas[0], &shas[1]);

    let console = Console::new(vec![
        (
            REVIEW_A,
            pr_review_json(REVIEW_A, head, base, true, 1, "acme/infra", "infra/a.tf"),
        ),
        (
            REVIEW_B,
            pr_review_json(REVIEW_B, head, base, true, 0, "acme/infra", "infra/b.tf"),
        ),
    ]);
    let url = serve(console).await;

    let first = run_cli(
        repo.path(),
        home.path(),
        Some(&url),
        Some(TOKEN),
        &["notes", "attach", "--review", REVIEW_A],
    )
    .await;
    assert_eq!(first.status.code(), Some(0));

    let refused = run_cli(
        repo.path(),
        home.path(),
        Some(&url),
        Some(TOKEN),
        &["notes", "attach", "--review", REVIEW_B],
    )
    .await;
    assert_eq!(refused.status.code(), Some(1));
    let refused_err = String::from_utf8_lossy(&refused.stderr);
    assert!(refused_err.contains("hint:"));
    assert!(refused_err.contains("--force"));

    let replaced = run_cli(
        repo.path(),
        home.path(),
        Some(&url),
        Some(TOKEN),
        &["notes", "attach", "--review", REVIEW_B, "--force", "--json"],
    )
    .await;
    assert_eq!(replaced.status.code(), Some(0));
    let replaced_json: Value = serde_json::from_slice(&replaced.stdout).unwrap();
    assert_eq!(replaced_json["status"], "replaced");
    assert_eq!(replaced_json["note"]["receipt"]["review_id"], REVIEW_B);
}

#[tokio::test]
async fn verify_detects_copied_note_commit_mismatch_and_modified_checksum() {
    let (repo, shas) = init_repo_with_commits(3).await;
    let home = TempDir::new().unwrap();
    let (c1, c2, c3) = (&shas[0], &shas[1], &shas[2]);

    let console = Console::new(vec![(
        REVIEW_A,
        pr_review_json(REVIEW_A, c2, c1, true, 1, "acme/infra", "infra/iam.tf"),
    )]);
    let url = serve(console).await;

    let attached = run_cli(
        repo.path(),
        home.path(),
        Some(&url),
        Some(TOKEN),
        &["notes", "attach", "--review", REVIEW_A],
    )
    .await;
    assert_eq!(attached.status.code(), Some(0));

    // Simulate a rebase/cherry-pick carrying the note blob onto commit c3
    git_ok(
        repo.path(),
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "notes",
            "--ref",
            "refs/notes/proofline",
            "copy",
            c2,
            c3,
        ],
    )
    .await;
    let mismatch = run_cli(
        repo.path(),
        home.path(),
        None,
        None,
        &["notes", "verify", c3, "--json"],
    )
    .await;
    assert_eq!(mismatch.status.code(), Some(2));
    let mismatch_json: Value = serde_json::from_slice(&mismatch.stdout).unwrap();
    assert_eq!(mismatch_json["invalid"], 1);
    assert!(
        mismatch_json["commits"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("commit mismatch")
    );

    // Modify the stored JSON on c2 (flip serious_findings 1 -> 0)
    let raw = git_ok(
        repo.path(),
        &["notes", "--ref", "refs/notes/proofline", "show", c2],
    )
    .await;
    let modified = raw.replace("\"serious_findings\": 1", "\"serious_findings\": 0");
    assert_ne!(raw, modified);
    let tmp_note = home.path().join("modified.json");
    std::fs::write(&tmp_note, modified).unwrap();
    git_ok(
        repo.path(),
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "notes",
            "--ref",
            "refs/notes/proofline",
            "add",
            "-f",
            "--no-stripspace",
            "-F",
            tmp_note.to_str().unwrap(),
            c2,
        ],
    )
    .await;

    let check_modified = run_cli(
        repo.path(),
        home.path(),
        None,
        None,
        &["notes", "verify", c2, "--json"],
    )
    .await;
    assert_eq!(check_modified.status.code(), Some(2));
    let modified_json: Value = serde_json::from_slice(&check_modified.stdout).unwrap();
    assert_eq!(modified_json["invalid"], 1);
    assert!(
        modified_json["commits"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("checksum mismatch")
    );
}

#[tokio::test]
async fn verify_three_dot_range_checks_only_head_side_and_exit_precedence_holds() {
    let (repo, shas) = init_repo_with_commits(2).await;
    let home = TempDir::new().unwrap();
    let c2 = shas[1].clone();

    // Create a diverged branch `feat` off c2, and add a commit on `main` (base side)
    git_ok(repo.path(), &["checkout", "-b", "feat"]).await;
    std::fs::write(repo.path().join("feat.txt"), "feat\n").unwrap();
    git_ok(repo.path(), &["add", "."]).await;
    git_ok(
        repo.path(),
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "-m",
            "feat commit",
        ],
    )
    .await;
    let feat_sha = git_ok(repo.path(), &["rev-parse", "HEAD"]).await;

    git_ok(repo.path(), &["checkout", "main"]).await;
    std::fs::write(repo.path().join("main-side.txt"), "main\n").unwrap();
    git_ok(repo.path(), &["add", "."]).await;
    git_ok(
        repo.path(),
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "-m",
            "main diverged commit",
        ],
    )
    .await;

    let console = Console::new(vec![(
        REVIEW_A,
        pr_review_json(
            REVIEW_A,
            &feat_sha,
            &c2,
            true,
            0,
            "acme/infra",
            "infra/iam.tf",
        ),
    )]);
    let url = serve(console.clone()).await;

    // Bad --ref must fail locally before making any HTTP call
    let bad_ref = run_cli(
        repo.path(),
        home.path(),
        Some(&url),
        None,
        &[
            "notes",
            "attach",
            "--ref",
            "refs/heads/main",
            "--review",
            REVIEW_A,
        ],
    )
    .await;
    assert_eq!(bad_ref.status.code(), Some(1));
    assert_eq!(console.request_count(), 0);

    // Attach note ONLY on feat_sha (main's diverged commit has NO note)
    let attached = run_cli(
        repo.path(),
        home.path(),
        Some(&url),
        Some(TOKEN),
        &["notes", "attach", "--review", REVIEW_A],
    )
    .await;
    assert_eq!(attached.status.code(), Some(0));

    // `main...feat` must resolve merge-base(main, feat) and verify ONLY `feat_sha`
    let verify_three_dot = run_cli(
        repo.path(),
        home.path(),
        None,
        None,
        &["notes", "verify", "main...feat", "--json"],
    )
    .await;
    assert_eq!(
        verify_three_dot.status.code(),
        Some(0),
        "three-dot output: {}",
        String::from_utf8_lossy(&verify_three_dot.stdout)
    );
    let three_dot_json: Value = serde_json::from_slice(&verify_three_dot.stdout).unwrap();
    assert_eq!(three_dot_json["verified"], 1);
    assert_eq!(three_dot_json["commits"][0]["commit"], feat_sha);
}

#[tokio::test]
async fn withheld_code_beside_env_wait_timeout_missing_open_items_and_bidi_sanitization() {
    let (repo, shas) = init_repo_with_commits(2).await;
    let home = TempDir::new().unwrap();
    let (base, head) = (&shas[0], &shas[1]);

    // 1. Review with COMPLETED env assessment + withheld CODE finding + bidi/ANSI in repo name
    let mut withheld_review = pr_review_json(
        REVIEW_A,
        head,
        base,
        true,
        1,
        "acme/\u{202E}evil\u{1b}[31m",
        "infra/iam.tf",
    );
    withheld_review["code_assessment"]["findings"][0]["risk_domain"] = json!(WITHHELD_MARKER);

    // 2. Running review (for `--wait --timeout 0` -> exit 4 Unavailable)
    let mut running_review =
        pr_review_json(REVIEW_B, head, base, true, 0, "acme/infra", "infra/iam.tf");
    running_review["status"] = json!("RUNNING");

    let console = Console::new(vec![
        (REVIEW_A, withheld_review),
        (REVIEW_B, running_review),
    ]);
    let url = serve(console).await;

    // `--wait --timeout 0` on a RUNNING review exits 4 (Unavailable), NOT exit 1
    let timed_out = run_cli(
        repo.path(),
        home.path(),
        Some(&url),
        Some(TOKEN),
        &[
            "notes",
            "attach",
            "--review",
            REVIEW_B,
            "--wait",
            "--timeout",
            "0",
        ],
    )
    .await;
    assert_eq!(
        timed_out.status.code(),
        Some(4),
        "stderr: {}",
        String::from_utf8_lossy(&timed_out.stderr)
    );
    assert!(!String::from_utf8_lossy(&timed_out.stderr).contains("rerun with `--wait`"));

    // Withheld code beside complete environment is refused without --allow-incomplete
    let refused = run_cli(
        repo.path(),
        home.path(),
        Some(&url),
        Some(TOKEN),
        &["notes", "attach", "--review", REVIEW_A],
    )
    .await;
    assert_eq!(refused.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("--allow-incomplete"));

    // Archived with --allow-incomplete -> exits 2 (NotComplete), and raw note has ZERO bidi/ESC
    let archived = run_cli(
        repo.path(),
        home.path(),
        Some(&url),
        Some(TOKEN),
        &[
            "notes",
            "attach",
            "--review",
            REVIEW_A,
            "--allow-incomplete",
        ],
    )
    .await;
    assert_eq!(archived.status.code(), Some(2));

    let raw_note = git_ok(
        repo.path(),
        &["notes", "--ref", "refs/notes/proofline", "show", head],
    )
    .await;
    assert!(!raw_note.contains('\u{202E}'));
    assert!(!raw_note.contains('\u{1b}'));
    assert!(raw_note.contains("CODE_ASSESSMENT_UNAVAILABLE"));

    // Offline `verify` reports `incomplete` (exit 2)
    let verified = run_cli(
        repo.path(),
        home.path(),
        None,
        None,
        &["notes", "verify", "--json"],
    )
    .await;
    assert_eq!(verified.status.code(), Some(2));
    let verified_json: Value = serde_json::from_slice(&verified.stdout).unwrap();
    assert_eq!(verified_json["incomplete"], 1);
}

#[tokio::test]
async fn pr_without_open_items_exits_four_and_corrupt_notes_ref_fails_loudly() {
    let (repo, shas) = init_repo_with_commits(2).await;
    let home = TempDir::new().unwrap();
    let (base, head) = (&shas[0], &shas[1]);

    let mut no_open = pr_review_json(REVIEW_A, head, base, true, 0, "acme/infra", "infra/iam.tf");
    no_open["open_items"] = Value::Null;

    let console = Console::new(vec![(REVIEW_A, no_open)]);
    let url = serve(console).await;

    let attached = run_cli(
        repo.path(),
        home.path(),
        Some(&url),
        Some(TOKEN),
        &["notes", "attach", "--review", REVIEW_A],
    )
    .await;
    assert_eq!(attached.status.code(), Some(0));

    // PR receipt without open_items + --fail-on -> exit 4 (Unavailable, matching `ci review`)
    let unmeasurable = run_cli(
        repo.path(),
        home.path(),
        None,
        None,
        &["notes", "verify", "--fail-on", "serious", "--json"],
    )
    .await;
    assert_eq!(unmeasurable.status.code(), Some(4));
    let unmeasurable_json: Value = serde_json::from_slice(&unmeasurable.stdout).unwrap();
    assert_eq!(unmeasurable_json["unavailable"], 1);

    // Corrupt notes ref (ref pointing to a blob instead of a commit/tree) must exit 1, not "missing"
    let blob_oid = git_ok(repo.path(), &["hash-object", "-w", "--stdin"]).await;
    git_ok(
        repo.path(),
        &["update-ref", "refs/notes/corrupt", &blob_oid],
    )
    .await;
    let corrupt = run_cli(
        repo.path(),
        home.path(),
        None,
        None,
        &["notes", "verify", "--ref", "refs/notes/corrupt"],
    )
    .await;
    assert_eq!(corrupt.status.code(), Some(1));
}
