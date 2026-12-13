//! `proofline review --preview`: the local snapshot, its manifest, and the
//! boundaries that keep a preview offline.

use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::process::Command;
use tokio::sync::oneshot;

const ORG: &str = "0190f3a0-0000-7000-8000-000000000001";
const REPOSITORY: &str = "0190f3a0-0000-7000-8000-000000000022";
const REVIEW: &str = "0190f3a0-0000-7000-8000-000000000033";
const TOKEN: &str = "review-preview-test-token";

struct Checkout {
    temporary: tempfile::TempDir,
    base: String,
}

impl Checkout {
    async fn new(files: &[(&str, &str)]) -> Self {
        let checkout = Self {
            temporary: tempfile::tempdir().unwrap(),
            base: String::new(),
        };
        tokio::fs::create_dir_all(checkout.root()).await.unwrap();
        tokio::fs::write(checkout.config(), "").await.unwrap();
        checkout.git(&["init", "-q", "-b", "main"]).await;
        checkout.git(&["config", "user.name", "Preview test"]).await;
        checkout
            .git(&["config", "user.email", "preview@example.test"])
            .await;
        for (path, text) in files {
            checkout.write(path, text).await;
        }
        checkout.git(&["add", "--all"]).await;
        checkout
            .git(&["commit", "--allow-empty", "-qm", "base"])
            .await;
        let base = checkout.string(&["rev-parse", "HEAD"]).await;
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

    async fn string(&self, args: &[&str]) -> String {
        String::from_utf8(self.git(args).await)
            .unwrap()
            .trim()
            .to_owned()
    }

    async fn index(&self) -> Vec<u8> {
        let path = self
            .string(&["rev-parse", "--path-format=absolute", "--git-path", "index"])
            .await;
        tokio::fs::read(path).await.unwrap()
    }

    async fn blob_id(&self, path: &str) -> String {
        self.string(&["hash-object", "--no-filters", "--", path])
            .await
    }

    async fn has_object(&self, sha: &str) -> bool {
        let mut command = Command::new("git");
        command
            .current_dir(self.root())
            .args(["cat-file", "-e", sha]);
        self.git_environment(&mut command);
        command.output().await.unwrap().status.success()
    }

    async fn expected_patch(&self, stage: Option<&str>) -> String {
        if let Some(add) = stage {
            self.git(&["add", add]).await;
        }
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
                "--ignore-submodules=none",
                "--submodule=short",
                "--src-prefix=a/",
                "--dst-prefix=b/",
                &self.base,
                "--",
            ])
            .await,
        )
        .unwrap()
    }

    async fn preview(&self, args: &[&str]) -> Output {
        self.cli(args, &[]).await
    }

    async fn cli(&self, args: &[&str], environment: &[(&str, &Path)]) -> Output {
        self.cli_inner(args, environment, true).await
    }

    async fn cli_with_update_check(&self, args: &[&str], environment: &[(&str, &Path)]) -> Output {
        self.cli_inner(args, environment, false).await
    }

    async fn cli_inner(
        &self,
        args: &[&str],
        environment: &[(&str, &Path)],
        skip_update_check: bool,
    ) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_proofline"));
        command
            .current_dir(self.root())
            .env_remove("PROOFLINE_TOKEN")
            .env("HOME", self.temporary.path())
            .env("XDG_CACHE_HOME", self.temporary.path().join("cache"))
            .args(args);
        if skip_update_check {
            command.env("PROOFLINE_NO_UPDATE_CHECK", "1");
        } else {
            command.env_remove("PROOFLINE_NO_UPDATE_CHECK");
        }
        self.git_environment(&mut command);
        for (key, value) in environment {
            command.env(key, value);
        }
        tokio::time::timeout(
            std::time::Duration::from_secs(30),
            command.kill_on_drop(true).output(),
        )
        .await
        .unwrap()
        .unwrap()
    }
}

fn shared_indexes(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut shared = Vec::new();
    for entry in std::fs::read_dir(root.join(".git")).unwrap().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("sharedindex.") {
            shared.push((name, std::fs::read(entry.path()).unwrap()));
        }
    }
    shared.sort();
    shared
}

fn shared_index_metadata(root: &Path) -> Vec<(String, std::time::SystemTime, u64)> {
    let mut shared = Vec::new();
    for entry in std::fs::read_dir(root.join(".git")).unwrap().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("sharedindex.") {
            let metadata = entry.metadata().unwrap();
            shared.push((name, metadata.modified().unwrap(), metadata.len()));
        }
    }
    shared.sort();
    shared
}

fn manifest(output: &Output) -> Value {
    assert!(
        output.status.success() || output.status.code() == Some(1),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[tokio::test]
async fn the_manifest_matches_the_shared_patch_and_isolates_every_selection() {
    let checkout = Checkout::new(&[
        ("a.txt", "one\ntwo\n"),
        ("b.txt", "keep\n"),
        (".gitignore", "ignored/\n"),
    ])
    .await;
    checkout.write("a.txt", "one\nTWO\n").await;
    checkout.write("new file.txt", "fresh\n").await;
    checkout.write("ignored/out", "not reviewed\n").await;
    let tracked_blob = checkout.blob_id("a.txt").await;
    let untracked_blob = checkout.blob_id("new file.txt").await;
    assert!(!checkout.has_object(&tracked_blob).await);
    assert!(!checkout.has_object(&untracked_blob).await);
    let index = checkout.index().await;

    let tracked = checkout.preview(&["review", "--preview", "--json"]).await;
    assert!(tracked.status.success());
    let tracked_manifest = manifest(&tracked);
    assert_eq!(tracked_manifest["schema"], "proofline.review-preview.v1");
    assert_eq!(tracked_manifest["selection"], "TRACKED");
    assert_eq!(tracked_manifest["path"], Value::Null);
    assert_eq!(tracked_manifest["changed_files"], 1);
    assert_eq!(
        tracked_manifest["files"],
        json!([{"old": "a.txt", "new": "a.txt"}])
    );
    assert_eq!(
        tracked_manifest["preflight"],
        json!({"status": "PASSED", "code": null})
    );
    assert_eq!(tracked_manifest["upload_performed"], false);
    assert!(!checkout.has_object(&tracked_blob).await);
    assert_eq!(checkout.index().await, index);

    let untracked = checkout
        .preview(&["review", "--preview", "--json", "--include-untracked"])
        .await;
    assert!(untracked.status.success());
    let untracked_manifest = manifest(&untracked);
    assert_eq!(untracked_manifest["selection"], "INCLUDE_UNTRACKED");
    assert_eq!(untracked_manifest["changed_files"], 2);
    assert!(!checkout.has_object(&untracked_blob).await);
    assert_eq!(checkout.index().await, index);

    let expected_all = checkout.expected_patch(Some("--all")).await;
    checkout.git(&["reset", "--mixed", "-q", "HEAD"]).await;
    assert_eq!(
        untracked_manifest["patch_sha256"],
        digest(expected_all.as_bytes())
    );
    assert_eq!(untracked_manifest["patch_bytes"], expected_all.len());

    checkout.write("a.txt", "staged\n").await;
    checkout.git(&["add", "a.txt"]).await;
    checkout.write("a.txt", "unstaged\n").await;
    let expected_staged = checkout.expected_patch(None).await;
    let staged_index = checkout.index().await;
    let staged = checkout
        .preview(&["review", "--preview", "--json", "--staged"])
        .await;
    assert!(staged.status.success());
    let staged_manifest = manifest(&staged);
    assert_eq!(staged_manifest["selection"], "STAGED");
    assert_eq!(staged_manifest["changed_files"], 1);
    assert_eq!(
        staged_manifest["patch_sha256"],
        digest(expected_staged.as_bytes())
    );
    assert_eq!(checkout.index().await, staged_index);

    let expected_tracked = checkout.expected_patch(Some("-u")).await;
    let after = checkout.preview(&["review", "--preview", "--json"]).await;
    assert!(after.status.success());
    let after_manifest = manifest(&after);
    assert_eq!(
        after_manifest["patch_sha256"],
        digest(expected_tracked.as_bytes())
    );
    assert_eq!(after_manifest["patch_bytes"], expected_tracked.len());
}

#[tokio::test]
async fn empty_and_blocked_previews_report_their_local_state_without_upload() {
    let checkout = Checkout::new(&[("a.txt", "base\n")]).await;
    let empty = checkout.preview(&["review", "--preview", "--json"]).await;
    assert!(empty.status.success());
    let empty = manifest(&empty);
    assert_eq!(empty["preflight"], json!({"status": "EMPTY", "code": null}));
    assert_eq!(empty["changed_files"], 0);
    assert_eq!(empty["patch_bytes"], 0);
    assert_eq!(
        empty["patch_sha256"],
        digest(b""),
        "the empty patch has the SHA-256 of zero bytes"
    );
    assert_eq!(empty["files"], json!([]));
    assert_eq!(empty["upload_performed"], false);

    let secret = "AKIAABCDEFGHIJKLMNOP";
    checkout.write("a.txt", &format!("token {secret}\n")).await;
    let blocked = checkout.preview(&["review", "--preview", "--json"]).await;
    assert_eq!(blocked.status.code(), Some(1));
    let blocked_manifest = manifest(&blocked);
    assert_eq!(
        blocked_manifest["preflight"],
        json!({"status": "BLOCKED", "code": "SECRET"})
    );
    assert_eq!(blocked_manifest["patch_sha256"], Value::Null);
    assert_eq!(blocked_manifest["upload_performed"], false);
    for output in [&blocked.stdout, &blocked.stderr] {
        assert!(!String::from_utf8_lossy(output).contains(secret));
    }
    let index = checkout.index().await;

    checkout.write("a.txt", "base\n").await;
    checkout.write(".env", "not a secret detector test\n").await;
    let sensitive = checkout
        .preview(&["review", "--preview", "--json", "--include-untracked"])
        .await;
    assert_eq!(sensitive.status.code(), Some(1));
    assert_eq!(
        manifest(&sensitive)["preflight"],
        json!({"status": "BLOCKED", "code": "SENSITIVE_PATH"})
    );
    tokio::fs::remove_file(checkout.root().join(".env"))
        .await
        .unwrap();

    checkout.write("a.txt", "base\n").await;
    let invalid = checkout
        .preview(&["review", "--preview", "--json", "--allow-path", "../a.txt"])
        .await;
    assert_eq!(invalid.status.code(), Some(1));
    assert_eq!(
        manifest(&invalid)["preflight"],
        json!({"status": "BLOCKED", "code": "INVALID_ALLOW_PATH"})
    );
    assert_eq!(checkout.index().await, index);

    checkout.write("a.txt", "base\n").await;
    let missing = checkout
        .preview(&["review", "--preview", "--json", "--path", "missing.txt"])
        .await;
    assert_eq!(missing.status.code(), Some(1));
    assert!(missing.stdout.is_empty(), "no partial manifest");
    assert!(
        String::from_utf8_lossy(&missing.stderr).contains("exact repository-relative tracked file")
    );
}

#[tokio::test]
async fn a_preview_makes_no_http_requests_and_skips_update_discovery() {
    let checkout = Checkout::new(&[("a.txt", "base\n")]).await;
    checkout.write("a.txt", "changed\n").await;
    let (origin, requests, server) = counting_server().await;
    let ca = Path::new("/no-such/proofline-ca.pem");
    let output = checkout
        .cli_with_update_check(
            &[
                "--base-url",
                &origin,
                "--ca-cert",
                ca.to_str().unwrap(),
                "review",
                "--preview",
                "--json",
            ],
            &[],
        )
        .await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(requests.load(Ordering::SeqCst), 0);
    assert!(!checkout.temporary.path().join("cache/proofline").exists());

    let rejected = checkout
        .cli_with_update_check(
            &["--base-url", &origin, "review", "--preview", "--pr", "1"],
            &[],
        )
        .await;
    assert_eq!(rejected.status.code(), Some(1));
    assert_eq!(requests.load(Ordering::SeqCst), 0);
    assert!(!checkout.temporary.path().join("cache/proofline").exists());
    server.close().await;
}

#[tokio::test]
async fn every_disallowed_preview_combination_is_refused_before_network_or_update() {
    let checkout = Checkout::new(&[("a.txt", "base\n")]).await;
    checkout.write("a.txt", "changed\n").await;
    let (origin, requests, server) = counting_server().await;
    let finding = "0190f3a0-0000-7000-8000-000000000044";
    let cases = [
        vec!["review", "--preview", "--pr", "1"],
        vec!["review", "--preview", "--commit", "HEAD"],
        vec!["review", "--preview", "--range", "HEAD~1..HEAD"],
        vec![
            "review",
            "--preview",
            "--commit",
            "HEAD",
            "--files",
            "a.txt",
        ],
        vec!["review", "--preview", "--verify", finding],
        vec!["review", "--preview", "--full", "--pr", "1"],
        vec!["review", "--preview", "--no-wait"],
        vec!["review", "--preview", "--fail-on", "serious"],
        vec!["review", "--preview", "--schema"],
        vec!["review", "--preview", "--repo", "acme/web"],
        vec!["review", "--preview", "--timeout", "5"],
        vec!["review", "--preview", "--staged", "--include-untracked"],
    ];
    for case in cases {
        let mut args = vec!["--base-url", &origin];
        args.extend(case.iter());
        let output = checkout.cli_with_update_check(&args, &[]).await;
        assert_eq!(output.status.code(), Some(1), "{case:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("cannot be used"),
            "{case:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            !checkout.temporary.path().join("cache/proofline").exists(),
            "{case:?} wrote update state"
        );
    }
    assert_eq!(requests.load(Ordering::SeqCst), 0);
    server.close().await;
}

#[cfg(unix)]
#[tokio::test]
async fn literal_filter_driver_names_cannot_bypass_the_preview_refusal() {
    use std::os::unix::fs::PermissionsExt as _;

    for name in ["unspecified", "unset", "set"] {
        for kind in ["clean", "process"] {
            let checkout = Checkout::new(&[("a.txt", "base\n")]).await;
            let sentinel = checkout.temporary.path().join(format!("{name}-{kind}-ran"));
            let filter = checkout.temporary.path().join(format!("{name}-{kind}.sh"));
            tokio::fs::write(
                &filter,
                format!(
                    "#!/bin/sh\ncat >/dev/null\ntouch '{}'\nexit 1\n",
                    sentinel.display()
                ),
            )
            .await
            .unwrap();
            tokio::fs::set_permissions(&filter, std::fs::Permissions::from_mode(0o755))
                .await
                .unwrap();
            checkout
                .git(&[
                    "config",
                    &format!("filter.{name}.{kind}"),
                    filter.to_str().unwrap(),
                ])
                .await;
            checkout
                .write(".gitattributes", &format!("*.txt filter={name}\n"))
                .await;
            checkout.write("a.txt", "changed\n").await;

            let output = checkout.preview(&["review", "--preview", "--json"]).await;
            assert_eq!(output.status.code(), Some(1), "{name}/{kind}");
            assert!(output.stdout.is_empty(), "{name}/{kind} emitted a manifest");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("filter driver named"),
                "{name}/{kind}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(!sentinel.exists(), "{name}/{kind} executed the filter");
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn a_preview_refuses_external_filters_without_running_them_and_staged_stays_usable() {
    let checkout = Checkout::new(&[("a.txt", "base\n")]).await;
    let sentinel = checkout.root().join("filter-ran");
    let filter = checkout.root().join("filter.sh");
    tokio::fs::write(
        &filter,
        format!("#!/bin/sh\ncat >/dev/null\ntouch {}\n", sentinel.display()),
    )
    .await
    .unwrap();
    let mut permissions = tokio::fs::metadata(&filter).await.unwrap().permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        permissions.set_mode(0o755);
    }
    tokio::fs::set_permissions(&filter, permissions)
        .await
        .unwrap();
    checkout
        .git(&["config", "filter.sentinel.clean", filter.to_str().unwrap()])
        .await;
    checkout
        .write(".gitattributes", "*.txt filter=sentinel\n")
        .await;
    checkout.write("a.txt", "filtered\n").await;
    let index = checkout.index().await;

    let refused = checkout.preview(&["review", "--preview", "--json"]).await;
    assert_eq!(refused.status.code(), Some(1));
    assert!(
        refused.stdout.is_empty(),
        "no manifest for a failed snapshot"
    );
    assert!(String::from_utf8_lossy(&refused.stderr).contains("external Git filter"));
    assert!(!sentinel.exists(), "the preview ran the clean filter");
    assert_eq!(checkout.index().await, index);

    checkout.git(&["add", "a.txt"]).await;
    assert!(sentinel.exists(), "staging is where the filter runs");
    tokio::fs::remove_file(&sentinel).await.unwrap();
    let staged = checkout
        .preview(&["review", "--preview", "--json", "--staged"])
        .await;
    assert!(
        staged.status.success(),
        "{}",
        String::from_utf8_lossy(&staged.stderr)
    );
    assert!(!sentinel.exists(), "staged preview ran the clean filter");
    let staged = manifest(&staged);
    assert_eq!(staged["selection"], "STAGED");
}

#[tokio::test]
async fn split_indexes_worktrees_and_escaped_paths_keep_the_original_stores_untouched() {
    let checkout = Checkout::new(&[("a.txt", "base\n")]).await;
    checkout.git(&["update-index", "--split-index"]).await;
    let shared = shared_indexes(&checkout.root());
    let metadata = shared_index_metadata(&checkout.root());
    let index = checkout.index().await;
    checkout.write("a.txt", "split\n").await;
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    let output = checkout.preview(&["review", "--preview", "--json"]).await;
    assert!(output.status.success());
    assert_eq!(checkout.index().await, index);
    assert_eq!(shared_indexes(&checkout.root()), shared);
    assert_eq!(shared_index_metadata(&checkout.root()), metadata);

    let worktree = checkout.temporary.path().join("linked");
    checkout
        .git(&[
            "worktree",
            "add",
            "-q",
            worktree.to_str().unwrap(),
            "-b",
            "linked",
        ])
        .await;
    tokio::fs::write(worktree.join("a.txt"), "linked\n")
        .await
        .unwrap();
    let worktree_index = checkout
        .string(&[
            "-C",
            worktree.to_str().unwrap(),
            "rev-parse",
            "--path-format=absolute",
            "--git-path",
            "index",
        ])
        .await;
    let index = tokio::fs::read(&worktree_index).await.unwrap();
    let blob = checkout
        .string(&[
            "-C",
            worktree.to_str().unwrap(),
            "hash-object",
            "--no-filters",
            "--",
            "a.txt",
        ])
        .await;
    assert!(!checkout.has_object(&blob).await);
    let mut command = Command::new(env!("CARGO_BIN_EXE_proofline"));
    command
        .current_dir(&worktree)
        .env_remove("PROOFLINE_TOKEN")
        .env("PROOFLINE_NO_UPDATE_CHECK", "1")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", checkout.config())
        .args(["review", "--preview", "--json"]);
    let output = command.output().await.unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!checkout.has_object(&blob).await);
    assert_eq!(tokio::fs::read(worktree_index).await.unwrap(), index);

    checkout.write("space name \u{202e}.txt", "unicode\n").await;
    let escaped = checkout
        .preview(&[
            "review",
            "--preview",
            "--json",
            "--include-untracked",
            "--path",
            "space name \u{202e}.txt",
        ])
        .await;
    assert!(escaped.status.success());
    let stdout = String::from_utf8(escaped.stdout).unwrap();
    assert!(stdout.contains("\\u202e"));
    assert!(!stdout.contains('\u{202e}'));
    let escaped = serde_json::from_str::<Value>(&stdout).unwrap();
    assert_eq!(escaped["path"], "space name \u{202e}.txt");
    assert_eq!(escaped["files"][0]["new"], "space name \u{202e}.txt");
}

#[tokio::test]
async fn a_separate_git_directory_keeps_its_index_and_object_store_unchanged() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().join("repo");
    let git_dir = temporary.path().join("git-dir");
    tokio::fs::create_dir_all(&root).await.unwrap();
    let mut checkout = Checkout {
        temporary,
        base: String::new(),
    };
    checkout
        .git(&[
            "init",
            "-q",
            "-b",
            "main",
            &format!("--separate-git-dir={}", git_dir.display()),
            root.to_str().unwrap(),
        ])
        .await;
    checkout.git(&["config", "user.name", "Preview test"]).await;
    checkout
        .git(&["config", "user.email", "preview@example.test"])
        .await;
    checkout.write("a.txt", "base\n").await;
    checkout.git(&["add", "a.txt"]).await;
    checkout.git(&["commit", "-qm", "base"]).await;
    checkout.base = checkout.string(&["rev-parse", "HEAD"]).await;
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
    let index_path = checkout
        .string(&["rev-parse", "--path-format=absolute", "--git-path", "index"])
        .await;
    let index = tokio::fs::read(&index_path).await.unwrap();
    checkout.write("a.txt", "separate\n").await;
    let blob = checkout.blob_id("a.txt").await;
    assert!(!checkout.has_object(&blob).await);
    let output = checkout.preview(&["review", "--preview", "--json"]).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(manifest(&output)["changed_files"], 1);
    assert_eq!(tokio::fs::read(index_path).await.unwrap(), index);
    assert!(!checkout.has_object(&blob).await);
}

#[tokio::test]
async fn existing_alternates_and_packed_objects_stay_readable_and_unchanged() {
    let shared = Checkout::new(&[("a.txt", "base\n"), ("b.txt", "keep\n")]).await;
    shared.git(&["gc", "--quiet"]).await;
    let alternate = Checkout {
        temporary: tempfile::tempdir().unwrap(),
        base: shared.base.clone(),
    };
    tokio::fs::create_dir_all(alternate.root()).await.unwrap();
    tokio::fs::write(alternate.config(), "").await.unwrap();
    alternate.git(&["init", "-q", "-b", "main"]).await;
    alternate
        .git(&["config", "user.name", "Preview test"])
        .await;
    alternate
        .git(&["config", "user.email", "preview@example.test"])
        .await;
    let alternates = alternate.root().join(".git/objects/info/alternates");
    tokio::fs::create_dir_all(alternates.parent().unwrap())
        .await
        .unwrap();
    tokio::fs::write(
        &alternates,
        format!("{}\n", shared.root().join(".git/objects").display()),
    )
    .await
    .unwrap();
    alternate.write("a.txt", "base\n").await;
    alternate.write("b.txt", "keep\n").await;
    alternate
        .git(&["update-ref", "refs/heads/main", &shared.base])
        .await;
    alternate
        .git(&["symbolic-ref", "HEAD", "refs/heads/main"])
        .await;
    alternate.git(&["reset", "--hard", "-q"]).await;
    alternate
        .git(&["update-ref", "refs/remotes/origin/main", &shared.base])
        .await;
    alternate
        .git(&[
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/main",
        ])
        .await;
    let shared_before = std::fs::read_dir(shared.root().join(".git/objects"))
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name())
        .collect::<Vec<_>>();
    alternate.write("a.txt", "alternate change\n").await;
    let blob = alternate.blob_id("a.txt").await;
    assert!(!alternate.has_object(&blob).await);
    let output = alternate.preview(&["review", "--preview", "--json"]).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(manifest(&output)["changed_files"], 1);
    assert!(!alternate.has_object(&blob).await);
    assert!(!shared.has_object(&blob).await);
    let shared_after = std::fs::read_dir(shared.root().join(".git/objects"))
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name())
        .collect::<Vec<_>>();
    assert_eq!(shared_before, shared_after);
}

#[cfg(unix)]
#[tokio::test]
async fn preview_git_subprocesses_carry_the_offline_policy() {
    use std::os::unix::fs::PermissionsExt as _;

    let checkout = Checkout::new(&[("a.txt", "base\n")]).await;
    checkout.write("a.txt", "changed\n").await;
    let real_git = String::from_utf8(
        Command::new("sh")
            .args(["-c", "command -v git"])
            .output()
            .await
            .unwrap()
            .stdout,
    )
    .unwrap();
    let real_git = real_git.trim();
    let bin = checkout.temporary.path().join("bin");
    tokio::fs::create_dir_all(&bin).await.unwrap();
    let log = checkout.temporary.path().join("git-environment.log");
    let wrapper = bin.join("git");
    tokio::fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\nprintf 'allow=[%s] lazy=[%s] argv=%s\\n' \"$GIT_ALLOW_PROTOCOL\" \"$GIT_NO_LAZY_FETCH\" \"$*\" >> '{}'\nexec '{}' \"$@\"\n",
            log.display(),
            real_git
        ),
    )
    .await
    .unwrap();
    tokio::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755))
        .await
        .unwrap();
    let path = std::env::join_paths(std::iter::once(bin).chain(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    )))
    .unwrap();
    let output = checkout
        .cli(
            &["review", "--preview", "--json"],
            &[("PATH", Path::new(&path))],
        )
        .await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let log = tokio::fs::read_to_string(&log).await.unwrap();
    assert!(!log.is_empty());
    for line in log.lines() {
        assert!(
            line.contains("allow=[]"),
            "transport was not blocked: {line}"
        );
        assert!(
            line.contains("lazy=[1]"),
            "lazy fetching was not blocked: {line}"
        );
    }
    assert!(
        log.lines()
            .any(|line| line.contains("add") || line.contains("diff"))
    );
}

#[cfg(unix)]
#[tokio::test]
async fn a_preview_fails_closed_when_a_required_object_is_missing() {
    use std::os::unix::fs::PermissionsExt as _;

    let checkout = Checkout::new(&[("a.txt", "base\n")]).await;
    let blob = checkout.string(&["rev-parse", "HEAD:a.txt"]).await;
    let (directory, name) = blob.split_at(2);
    let object = checkout
        .root()
        .join(".git/objects")
        .join(directory)
        .join(name);
    assert!(object.exists());
    tokio::fs::remove_file(&object).await.unwrap();
    checkout
        .git(&["config", "remote.origin.promisor", "true"])
        .await;
    checkout
        .git(&["config", "remote.origin.url", "sentinel::missing"])
        .await;
    checkout.write("a.txt", "changed\n").await;

    let bin = checkout.temporary.path().join("bin");
    tokio::fs::create_dir_all(&bin).await.unwrap();
    let sentinel = checkout.temporary.path().join("transport-ran");
    let helper = bin.join("git-remote-sentinel");
    tokio::fs::write(
        &helper,
        format!("#!/bin/sh\ntouch '{}'\nexit 1\n", sentinel.display()),
    )
    .await
    .unwrap();
    tokio::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755))
        .await
        .unwrap();
    let path = std::env::join_paths(std::iter::once(bin).chain(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    )))
    .unwrap();
    let output = checkout
        .cli(
            &["review", "--preview", "--json"],
            &[("PATH", Path::new(&path))],
        )
        .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty(), "no partial manifest");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("lazy fetching disabled") || stderr.contains("could not fetch"),
        "{stderr}"
    );
    assert!(!sentinel.exists(), "the transport helper ran");
}

#[tokio::test]
async fn normal_review_uploads_the_same_patch_the_preview_hashes() {
    let checkout = Checkout::new(&[("a.txt", "base\n"), ("b.txt", "keep\n")]).await;
    checkout.write("a.txt", "shared patch\n").await;
    let preview = checkout.preview(&["review", "--preview", "--json"]).await;
    assert!(preview.status.success());
    let preview = manifest(&preview);

    let (origin, uploads, server) = review_server().await;
    let output = checkout
        .cli(
            &[
                "--base-url",
                &origin,
                "--org",
                ORG,
                "review",
                "--repo",
                "acme/web",
                "--no-wait",
            ],
            &[("PROOFLINE_TOKEN", Path::new(TOKEN))],
        )
        .await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    {
        let uploads = uploads.lock().unwrap();
        assert_eq!(uploads.len(), 1);
        let patch = uploads[0]["patch"].as_str().unwrap();
        assert_eq!(preview["patch_bytes"], patch.len());
        assert_eq!(preview["patch_sha256"], digest(patch.as_bytes()));
        assert_eq!(preview["changed_files"], 1);
    }
    server.close().await;
}

struct CountingServer {
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl CountingServer {
    async fn close(self) {
        self.stop.send(()).unwrap();
        self.task.await.unwrap();
    }
}

async fn counting_server() -> (String, Arc<AtomicUsize>, CountingServer) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let requests = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&requests);
    let (stop, mut stopped) = oneshot::channel();
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stopped => break,
                accepted = listener.accept() => {
                    if accepted.is_ok() {
                        observed.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
        }
    });
    (origin, requests, CountingServer { stop, task })
}

struct ReviewServer {
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl ReviewServer {
    async fn close(self) {
        self.stop.send(()).unwrap();
        self.task.await.unwrap();
    }
}

async fn review_server() -> (String, Arc<Mutex<Vec<Value>>>, ReviewServer) {
    let uploads = Arc::new(Mutex::new(Vec::new()));
    let state = Arc::clone(&uploads);
    let app = Router::new()
        .route(
            &format!("/api/v1/organizations/{ORG}/repository-names"),
            get(|| async {
                Json(json!({
                    "repositories": [{"id": REPOSITORY, "full_name": "acme/web"}],
                }))
            }),
        )
        .route(
            &format!("/api/v1/organizations/{ORG}/repositories/{REPOSITORY}/patch-reviews"),
            post(
                |State(state): State<Arc<Mutex<Vec<Value>>>>, Json(body): Json<Value>| async move {
                    state.lock().unwrap().push(body);
                    Json(json!({
                        "review_id": REVIEW,
                        "existing": false,
                        "patch_digest": "a".repeat(64),
                        "verify": [],
                    }))
                },
            ),
        )
        .with_state(state)
        .fallback(|| async { StatusCode::NOT_FOUND });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move { stopped.await.unwrap() })
            .await
            .unwrap();
    });
    (origin, uploads, ReviewServer { stop, task })
}
