//! Read-only, resource-bounded inspection of immutable local Git commits and
//! blobs.
//!
//! Every subprocess runs with network protocols disabled
//! (`-c protocol.allow=never`, `GIT_ALLOW_PROTOCOL=""`, `GIT_NO_LAZY_FETCH=1`,
//! `GIT_TERMINAL_PROMPT=0`), replacement objects ignored
//! (`--no-replace-objects`), bounded stdout/stderr streaming, a single
//! per-command timeout, and explicit child termination and reaping.

use std::path::Path;
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt as _};
use tokio::process::{Child, Command};

use super::{GitError, RemoteRepository, commit_sha};
use crate::text::one_line;

const DEFAULT_INSPECTION_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_TREE_OUTPUT_BYTES: usize = 64 * 1024;
const MAX_BLOB_BYTES: u64 = 16 * 1024 * 1024;
const MAX_STDERR_BYTES: usize = 16 * 1024;
const MAX_STDERR_DRAIN_BYTES: usize = 1024 * 1024;

/// Resource bounds for read-only local Git object inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InspectionLimits {
    pub(crate) timeout: Duration,
    pub(crate) max_tree_output_bytes: usize,
    pub(crate) max_blob_bytes: u64,
}

impl Default for InspectionLimits {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_INSPECTION_TIMEOUT,
            max_tree_output_bytes: MAX_TREE_OUTPUT_BYTES,
            max_blob_bytes: MAX_BLOB_BYTES,
        }
    }
}

/// A single literal tree entry resolved from an immutable Git commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TreeObject {
    RegularBlob { oid: String },
    Absent,
    Unsupported { mode: String, kind: String },
}

fn local_inspection_command(dir: &Path, args: &[&str]) -> Command {
    let mut command = Command::new("git");
    command
        .arg("-C")
        .arg(dir)
        .args(["-c", "protocol.allow=never", "--no-replace-objects"])
        .args(args)
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ALLOW_PROTOCOL", "")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    command
}

async fn terminate_and_reap(child: &mut Child) {
    let _ = child.start_kill();
    let _ = child.wait().await;
}

async fn read_bounded(
    mut reader: impl AsyncRead + Unpin,
    limit: u64,
    on_limit: impl FnOnce() -> GitError,
    mut on_chunk: impl FnMut(&[u8]),
) -> Result<(), GitError> {
    let (mut total, mut buf) = (0_u64, [0_u8; 8_192]);
    loop {
        let read = reader
            .read(&mut buf)
            .await
            .map_err(|error| GitError::Unavailable(one_line(&error.to_string())))?;
        if read == 0 {
            return Ok(());
        }
        total = total.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
        if total > limit {
            return Err(on_limit());
        }
        if let Some(slice) = buf.get(..read) {
            on_chunk(slice);
        }
    }
}

async fn run_bounded(
    mut command: Command,
    label: &str,
    timeout: Duration,
    stdout_limit: u64,
    on_stdout_limit: impl FnOnce() -> GitError,
    on_stdout: impl FnMut(&[u8]),
) -> Result<(ExitStatus, String), GitError> {
    let mut child = command
        .spawn()
        .map_err(|error| GitError::Unavailable(one_line(&error.to_string())))?;
    let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
        terminate_and_reap(&mut child).await;
        return Err(GitError::Unavailable("missing subprocess pipe".to_owned()));
    };
    let mut stderr_bytes = Vec::new();
    let stderr_limit = u64::try_from(MAX_STDERR_DRAIN_BYTES).unwrap_or(u64::MAX);
    let run = async {
        let out = read_bounded(stdout, stdout_limit, on_stdout_limit, on_stdout);
        let err = read_bounded(
            stderr,
            stderr_limit,
            || GitError::OutputTooLarge {
                command: one_line(label),
                limit: MAX_STDERR_DRAIN_BYTES,
            },
            |chunk| {
                let take = chunk
                    .len()
                    .min(MAX_STDERR_BYTES.saturating_sub(stderr_bytes.len()));
                if let Some(slice) = chunk.get(..take) {
                    stderr_bytes.extend_from_slice(slice);
                }
            },
        );
        tokio::try_join!(out, err)?;
        child
            .wait()
            .await
            .map_err(|error| GitError::Unavailable(one_line(&error.to_string())))
    };
    match tokio::time::timeout(timeout, run).await {
        Ok(Ok(status)) => Ok((
            status,
            one_line(String::from_utf8_lossy(&stderr_bytes).trim()),
        )),
        Ok(Err(error)) => {
            terminate_and_reap(&mut child).await;
            Err(error)
        }
        Err(_) => {
            terminate_and_reap(&mut child).await;
            Err(GitError::TimedOut {
                command: one_line(label),
            })
        }
    }
}

async fn run_local_bytes(
    dir: &Path,
    args: &[&str],
    limits: InspectionLimits,
) -> Result<(ExitStatus, Vec<u8>, String), GitError> {
    let (mut stdout, label, max_bytes) = (Vec::new(), args.join(" "), limits.max_tree_output_bytes);
    let limit = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    let (status, stderr) = run_bounded(
        local_inspection_command(dir, args),
        &label,
        limits.timeout,
        limit,
        || GitError::OutputTooLarge {
            command: one_line(&label),
            limit: max_bytes,
        },
        |chunk| stdout.extend_from_slice(chunk),
    )
    .await?;
    Ok((status, stdout, stderr))
}

async fn run_local_line(
    dir: &Path,
    args: &[&str],
    limits: InspectionLimits,
) -> Result<String, GitError> {
    let (status, stdout, stderr) = run_local_bytes(dir, args, limits).await?;
    if !status.success() {
        return Err(GitError::Failed {
            command: one_line(&args.join(" ")),
            stderr,
        });
    }
    Ok(String::from_utf8_lossy(&stdout).trim().to_owned())
}

/// Resolves a hosted remote URL in `dir` under bounded inspection limits.
pub(crate) async fn remote_repository_in(
    dir: &Path,
    remote: &str,
    limits: InspectionLimits,
) -> Result<RemoteRepository, GitError> {
    let url = run_local_line(dir, &["remote", "get-url", "--", remote], limits).await?;
    RemoteRepository::parse(&url).ok_or(GitError::UnknownRemote)
}

fn has_partial_clone_config(raw: &[u8]) -> bool {
    raw.split(|&byte| byte == 0)
        .filter(|entry| !entry.is_empty())
        .any(|entry| {
            let text = String::from_utf8_lossy(entry);
            let (key, value) = text
                .split_once('\n')
                .map_or_else(|| (text.as_ref(), None), |(key, value)| (key, Some(value)));
            let key = key.to_ascii_lowercase();
            if key == "extensions.partialclone"
                || (key.starts_with("remote.") && key.ends_with(".partialclonefilter"))
            {
                return value.is_some_and(|val| !val.trim().is_empty());
            }
            key.starts_with("remote.")
                && key.ends_with(".promisor")
                && value.is_none_or(|val| {
                    !matches!(
                        val.trim().to_ascii_lowercase().as_str(),
                        "false" | "no" | "off" | "0" | ""
                    )
                })
        })
}

async fn has_promisor_pack(pack_dir: &Path) -> Result<bool, GitError> {
    let pack_err = |error: std::io::Error| {
        GitError::Unavailable(one_line(&format!(
            "could not read Git pack directory: {error}"
        )))
    };
    let mut entries = match tokio::fs::read_dir(pack_dir).await {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(pack_err(error)),
    };
    while let Some(entry) = entries.next_entry().await.map_err(pack_err)? {
        if entry
            .path()
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("promisor"))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Refuses partial or promisor clones where local-only object access cannot be
/// guaranteed across Git versions. Shallow clones remain allowed.
pub(crate) async fn ensure_no_partial_clone(
    dir: &Path,
    limits: InspectionLimits,
) -> Result<(), GitError> {
    let config_args = [
        "config",
        "--null",
        "--get-regexp",
        r"^(extensions\.partialclone|remote\..*\.(promisor|partialclonefilter))$",
    ];
    let (status, stdout, stderr) = run_local_bytes(dir, &config_args, limits).await?;
    match status.code() {
        Some(0) if has_partial_clone_config(&stdout) => return Err(GitError::PartialClone),
        Some(0 | 1) => {}
        _ => {
            return Err(GitError::Failed {
                command: "config --null --get-regexp".to_owned(),
                stderr,
            });
        }
    }
    let pack_args = [
        "rev-parse",
        "--path-format=absolute",
        "--git-path",
        "objects/pack",
    ];
    let pack_dir = run_local_line(dir, &pack_args, limits).await?;
    if has_promisor_pack(Path::new(&pack_dir)).await? {
        return Err(GitError::PartialClone);
    }
    Ok(())
}

/// Resolves `HEAD` once in `dir` without consulting replacement objects.
pub(crate) async fn head_in(dir: &Path, limits: InspectionLimits) -> Result<String, GitError> {
    let args = ["rev-parse", "--verify", "--quiet", "HEAD^{commit}"];
    commit_sha(&run_local_line(dir, &args, limits).await?)
}

/// Returns whether immutable commit `commit` is locally present in `dir`.
pub(crate) async fn commit_exists(
    dir: &Path,
    commit: &str,
    limits: InspectionLimits,
) -> Result<bool, GitError> {
    let sha = commit_sha(commit)?;
    let spec = format!("{sha}^{{commit}}");
    let (status, stdout, stderr) =
        run_local_bytes(dir, &["rev-parse", "--verify", "--quiet", &spec], limits).await?;
    match status.code() {
        Some(0) => Ok(commit_sha(String::from_utf8_lossy(&stdout).trim())? == sha),
        Some(1) => Ok(false),
        _ => Err(GitError::Failed {
            command: format!("rev-parse --verify --quiet {spec}"),
            stderr,
        }),
    }
}

/// Resolves one literal repository-relative `path` in immutable `commit`'s tree.
pub(crate) async fn tree_object(
    dir: &Path,
    commit: &str,
    path: &str,
    limits: InspectionLimits,
) -> Result<TreeObject, GitError> {
    let sha = commit_sha(commit)?;
    let args = [
        "--literal-pathspecs",
        "ls-tree",
        "-z",
        "--full-tree",
        &sha,
        "--",
        path,
    ];
    let (status, stdout, stderr) = run_local_bytes(dir, &args, limits).await?;
    if !status.success() {
        return Err(GitError::Failed {
            command: "ls-tree".to_owned(),
            stderr,
        });
    }
    parse_tree_object(&stdout, path)
}

fn parse_tree_object(output: &[u8], path: &str) -> Result<TreeObject, GitError> {
    for entry in output.split(|&byte| byte == 0).filter(|e| !e.is_empty()) {
        let Some(sep) = entry.iter().position(|&byte| byte == b'\t') else {
            return Err(GitError::InvalidTreeEntry);
        };
        let (meta, rest) = entry.split_at(sep);
        if rest.get(1..).ok_or(GitError::InvalidTreeEntry)? != path.as_bytes() {
            continue;
        }
        let meta = std::str::from_utf8(meta).map_err(|_| GitError::InvalidTreeEntry)?;
        let mut parts = meta.split(' ');
        let (Some(mode), Some(kind), Some(raw_oid), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(GitError::InvalidTreeEntry);
        };
        let oid = commit_sha(raw_oid)?;
        return Ok(match (mode, kind) {
            ("100644" | "100755", "blob") => TreeObject::RegularBlob { oid },
            _ => TreeObject::Unsupported {
                mode: mode.to_owned(),
                kind: kind.to_owned(),
            },
        });
    }
    Ok(TreeObject::Absent)
}

/// Computes the lowercase SHA-256 digest of raw immutable Git blob `oid`,
/// enforcing both a size pre-check and a streaming byte cap.
pub(crate) async fn blob_sha256(
    dir: &Path,
    oid: &str,
    limits: InspectionLimits,
) -> Result<String, GitError> {
    let oid = commit_sha(oid)?;
    let size_text = run_local_line(dir, &["cat-file", "-s", &oid], limits).await?;
    let size = size_text.parse::<u64>().map_err(|_| GitError::Failed {
        command: "cat-file -s".to_owned(),
        stderr: one_line(&format!("unreadable blob size: {size_text}")),
    })?;
    if size > limits.max_blob_bytes {
        return Err(GitError::BlobTooLarge {
            limit: limits.max_blob_bytes,
        });
    }
    blob_sha256_streaming(dir, &oid, limits).await
}

async fn blob_sha256_streaming(
    dir: &Path,
    oid: &str,
    limits: InspectionLimits,
) -> Result<String, GitError> {
    let (mut hasher, max_bytes) = (Sha256::new(), limits.max_blob_bytes);
    let (status, stderr) = run_bounded(
        local_inspection_command(dir, &["cat-file", "blob", oid]),
        "cat-file blob",
        limits.timeout,
        max_bytes,
        || GitError::BlobTooLarge { limit: max_bytes },
        |chunk| hasher.update(chunk),
    )
    .await?;
    if !status.success() {
        return Err(GitError::Failed {
            command: "cat-file blob".to_owned(),
            stderr,
        });
    }
    Ok(format!("{:x}", hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(dir: &Path, args: &[&str]) -> String {
        let output = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "git {args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn init_repo(dir: &Path) {
        run(dir, &["init", "-q", "-b", "main"]);
        run(dir, &["config", "user.email", "dev@example.com"]);
        run(dir, &["config", "user.name", "dev"]);
    }

    fn hash_object(dir: &Path, bytes: &[u8]) -> String {
        let mut child = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["hash-object", "-w", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(child.stdin.as_mut().unwrap(), bytes).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    fn clone_repo(origin: &Path, dest: &Path, flag: &str) {
        let url = url::Url::from_file_path(origin).unwrap().to_string();
        let out = std::process::Command::new("git")
            .args(["clone", "--quiet", flag, &url])
            .arg(dest)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
    }

    fn commit_file(dir: &Path, path: &str, bytes: &[u8], msg: &str) -> String {
        if let Some(parent) = Path::new(path).parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(dir.join(parent)).unwrap();
        }
        std::fs::write(dir.join(path), bytes).unwrap();
        run(dir, &["add", "--", path]);
        run(dir, &["commit", "-qm", msg]);
        run(dir, &["rev-parse", "HEAD"]).trim().to_owned()
    }

    #[tokio::test]
    async fn local_inspection_handles_literal_paths_crlf_filters_and_non_regular_entries() {
        let repo = tempfile::tempdir().unwrap();
        let dir = repo.path();
        init_repo(dir);
        for (k, v) in [
            ("core.autocrlf", "true"),
            ("core.quotePath", "true"),
            ("filter.poison.smudge", "exit 1"),
        ] {
            run(dir, &["config", k, v]);
        }
        std::fs::write(dir.join(".gitattributes"), "*.txt filter=poison\n").unwrap();

        // Use NTFS-valid glob characters on Windows so Git's default
        // `core.protectNTFS` `verify_path()` remains enabled while still
        // exercising `--literal-pathspecs` against a decoy glob match.
        #[cfg(windows)]
        let weird_path = "dir/file [1].txt";
        #[cfg(not(windows))]
        let weird_path = "dir/file [1] *?.txt";

        let crlf_bytes = b"line one\r\nline two\r\n";
        let raw_oid = hash_object(dir, crlf_bytes);
        run(
            dir,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("100644,{raw_oid},{weird_path}"),
            ],
        );
        let (decoy_path, dash_path, unicode_path) =
            ("dir/file 1.txt", "-leading-dash.txt", "dir/caf\u{00e9}.txt");
        std::fs::create_dir_all(dir.join("dir")).unwrap();
        std::fs::write(dir.join(decoy_path), b"decoy\n").unwrap();
        std::fs::write(dir.join(dash_path), b"dash\n").unwrap();
        std::fs::write(dir.join(unicode_path), b"utf8\n").unwrap();

        let sub = dir.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        init_repo(&sub);
        commit_file(&sub, "inner.txt", b"sub\n", "sub");
        run(
            dir,
            &[
                "add",
                "--",
                ".gitattributes",
                decoy_path,
                dash_path,
                unicode_path,
                "sub",
            ],
        );
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dash_path, dir.join("link.txt")).unwrap();
            run(dir, &["add", "link.txt"]);
        }
        run(dir, &["commit", "-qm", "initial"]);

        let limits = InspectionLimits::default();
        let commit = head_in(dir, limits).await.unwrap();
        assert!(commit_exists(dir, &commit, limits).await.unwrap());
        assert_eq!(
            tree_object(dir, &commit, weird_path, limits).await.unwrap(),
            TreeObject::RegularBlob {
                oid: raw_oid.clone()
            }
        );
        assert_eq!(
            blob_sha256(dir, &raw_oid, limits).await.unwrap(),
            format!("{:x}", Sha256::digest(crlf_bytes))
        );
        for regular in [decoy_path, dash_path, unicode_path] {
            assert!(matches!(
                tree_object(dir, &commit, regular, limits).await.unwrap(),
                TreeObject::RegularBlob { .. }
            ));
        }
        for absent in ["missing.txt", "sub/inner.txt"] {
            assert_eq!(
                tree_object(dir, &commit, absent, limits).await.unwrap(),
                TreeObject::Absent
            );
        }
        for (path, mode, kind) in [("dir", "040000", "tree"), ("sub", "160000", "commit")] {
            assert_eq!(
                tree_object(dir, &commit, path, limits).await.unwrap(),
                TreeObject::Unsupported {
                    mode: mode.to_owned(),
                    kind: kind.to_owned(),
                }
            );
        }
        #[cfg(unix)]
        assert_eq!(
            tree_object(dir, &commit, "link.txt", limits).await.unwrap(),
            TreeObject::Unsupported {
                mode: "120000".to_owned(),
                kind: "blob".to_owned(),
            }
        );
    }

    #[tokio::test]
    async fn local_inspection_defeats_git_replace_objects() {
        let repo = tempfile::tempdir().unwrap();
        let dir = repo.path();
        init_repo(dir);
        let original = b"authentic source bytes\n";
        let commit = commit_file(dir, "app.py", original, "initial");
        let limits = InspectionLimits::default();
        let TreeObject::RegularBlob { oid } =
            tree_object(dir, &commit, "app.py", limits).await.unwrap()
        else {
            panic!("expected regular blob");
        };
        let spoof_oid = hash_object(dir, b"spoofed bytes\n");
        run(dir, &["replace", &oid, &spoof_oid]);
        assert_eq!(run(dir, &["cat-file", "blob", &oid]), "spoofed bytes\n");
        assert_eq!(
            blob_sha256(dir, &oid, limits).await.unwrap(),
            format!("{:x}", Sha256::digest(original))
        );
    }

    #[tokio::test]
    async fn partial_clone_detection_refuses_promisor_repos_and_allows_shallow_clones() {
        let root = tempfile::tempdir().unwrap();
        let origin = root.path().join("origin");
        std::fs::create_dir_all(&origin).unwrap();
        init_repo(&origin);
        run(&origin, &["config", "uploadpack.allowFilter", "true"]);
        let first_commit = commit_file(&origin, "a.txt", b"v1\n", "c1");
        commit_file(&origin, "a.txt", b"v2\n", "c2");
        let limits = InspectionLimits::default();

        let partial = root.path().join("partial");
        clone_repo(&origin, &partial, "--filter=blob:none");
        assert!(matches!(
            ensure_no_partial_clone(&partial, limits).await,
            Err(GitError::PartialClone)
        ));

        for (name, setup) in [
            (
                "multi",
                vec![
                    ("remote.origin.promisor", "false"),
                    ("remote.backup.promisor", "true"),
                ],
            ),
            (
                "legacy",
                vec![
                    ("core.repositoryformatversion", "1"),
                    ("extensions.partialClone", "origin"),
                ],
            ),
        ] {
            let sub = root.path().join(name);
            std::fs::create_dir_all(&sub).unwrap();
            init_repo(&sub);
            if name == "multi" {
                run(&sub, &["config", "remote.origin.promisor", "false"]);
                assert!(ensure_no_partial_clone(&sub, limits).await.is_ok());
            }
            for (k, v) in setup {
                run(&sub, &["config", k, v]);
            }
            assert!(matches!(
                ensure_no_partial_clone(&sub, limits).await,
                Err(GitError::PartialClone)
            ));
        }

        let pack_only = root.path().join("pack-only");
        let pack_dir = pack_only.join(".git").join("objects").join("pack");
        std::fs::create_dir_all(&pack_dir).unwrap();
        init_repo(&pack_only);
        std::fs::write(pack_dir.join("pack-dummy.promisor"), b"").unwrap();
        assert!(matches!(
            ensure_no_partial_clone(&pack_only, limits).await,
            Err(GitError::PartialClone)
        ));

        let shallow = root.path().join("shallow");
        clone_repo(&origin, &shallow, "--depth=1");
        assert!(ensure_no_partial_clone(&shallow, limits).await.is_ok());
        assert!(
            !commit_exists(&shallow, &first_commit, limits)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn blob_sha256_enforces_precheck_and_streaming_limits() {
        let repo = tempfile::tempdir().unwrap();
        let dir = repo.path();
        init_repo(dir);
        let commit = commit_file(dir, "big.bin", &vec![b'x'; 256], "big");
        let limits = InspectionLimits::default();
        let TreeObject::RegularBlob { oid } =
            tree_object(dir, &commit, "big.bin", limits).await.unwrap()
        else {
            panic!("expected blob");
        };
        let tight = InspectionLimits {
            max_blob_bytes: 64,
            ..limits
        };
        assert!(matches!(
            blob_sha256(dir, &oid, tight).await,
            Err(GitError::BlobTooLarge { limit: 64 })
        ));
        assert!(matches!(
            blob_sha256_streaming(dir, &oid, tight).await,
            Err(GitError::BlobTooLarge { limit: 64 })
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bounded_subprocess_terminates_reaps_and_sanitizes_errors() {
        let mut command = Command::new("sh");
        command
            .args(["-c", "echo $$; exec sleep 30"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut captured = Vec::new();
        let Err(GitError::TimedOut { command }) = run_bounded(
            command,
            "sleep\u{1b}[31m",
            Duration::from_millis(150),
            1024,
            || GitError::BlobTooLarge { limit: 1024 },
            |chunk| captured.extend_from_slice(chunk),
        )
        .await
        else {
            panic!("expected timeout error");
        };
        assert!(!command.contains('\u{1b}'));
        let pid: u32 = String::from_utf8_lossy(&captured).trim().parse().unwrap();
        let alive = std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success();
        assert!(
            !alive,
            "timed-out child {pid} survived or remained unreaped"
        );
    }

    #[tokio::test]
    async fn sha256_git_repository_format_is_supported() {
        let repo = tempfile::tempdir().unwrap();
        let dir = repo.path();
        run(dir, &["init", "-q", "--object-format=sha256", "-b", "main"]);
        run(dir, &["config", "user.email", "dev@example.com"]);
        run(dir, &["config", "user.name", "dev"]);
        let body = b"sha256 repo content\n";
        let commit = commit_file(dir, "mod.rs", body, "init");
        let limits = InspectionLimits::default();
        assert_eq!(commit.len(), 64);
        assert!(commit_exists(dir, &commit, limits).await.unwrap());
        let TreeObject::RegularBlob { oid } =
            tree_object(dir, &commit, "mod.rs", limits).await.unwrap()
        else {
            panic!("expected regular blob");
        };
        assert_eq!(oid.len(), 64);
        assert_eq!(
            blob_sha256(dir, &oid, limits).await.unwrap(),
            format!("{:x}", Sha256::digest(body))
        );
    }
}
